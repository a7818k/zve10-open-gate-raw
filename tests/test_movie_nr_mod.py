"""Cortex-A5 Thumb Unicorn tests for MovieNR.mod (ILCE-6400 FW 2.00 public updater, 8.2.5.7).

Covers:
1. SMOD v2 packaging of ``mods/ilce_6400_8257/MovieNR.mod`` (ON/OFF + two options: "Movie NR"
   Off|Stock, "2nd NR block" Stock|Off).
2. A synthetic av-cam image holding the ORIL header, the NR GOT slot and an NR working copy:
   ON clears only the six on/off bytes, OFF restores the saved bytes byte for byte, per-unit
   switch values are restored as found; wrong build, wrong GOT value and non-0/1 switches write
   nothing (always runs).
3. Real firmware (skipped unless the retail ``av-cam.bin`` is unpacked under
   ``firmware/extracted_a6400/``): Sony's ``NR::CalcOnOff`` (0x6397CA1A) runs unmodified on the
   patched memory; for ApiIdx 7 (the movie live view in QEMU) it returns the stock switches before
   ON, all zero after ON, and the stock switches again after OFF.
4. Mutation: a package rebuilt with a wrong GOT slot address must fail closed (skipped unless
   ``arm-linux-gnueabi-gcc`` is available).
6. Second NR block (image-quality-2, 2026-11-30): with "2nd NR block" = Off, Sony's CAMNRSTL on/off
   (0x63975820, ApiIdx 1/2) returns all twelve outputs 0 for every bank 0..7 and query up to
   65,534 (0xFFFF still passes the four q >= t gates: test_query_65535_boundary), and Sony's
   SetNrOnOff (0x63975A4C) publishes 00 00 00 00 01 00 (the state of Sony's own CamNrOnOff == 1 path);
   OFF and option changes restore the unit's words; a CamShadow save while ON keeps Backup stock.
5. Persistence (nr-persist, 2026-11-30): while ON, CamShadow's pointer to the working copy
   (0x64542568) holds the Backup RAM live copy of the property, so Sony's own
   ``CamShadowWriteBackup`` (0x638F1738, run here on the retail image) copies Backup onto itself
   and never stores the cleared switches; Backup RAM is only ever mapped read-only.
"""
from __future__ import annotations

import hashlib
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as A

from project_paths import PROJECT_ROOT
from src.a6400.mod_manager.smod import parse_smod

MOD_PATH = PROJECT_ROOT / "mods/ilce_6400_8257/MovieNR.mod"
MOD_SHA = "bbb0f391a3e147fd64d645087e163b4c317429cab3f8c5ee4524d465c0936f92"
BUILD_SCRIPT = PROJECT_ROOT / "mods/movie_nr/build_wsl.sh"
AVCAM_PATH = (
    PROJECT_ROOT
    / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
)
AVCAM_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

B = 0x635C6000
VA2PA = 0x60000000
GOT_SLOT = 0x645A6B04  # GOT base 0x645A21E4 + 0x4920, read by NR::CalcOnOff
WORK = 0x64338B70  # NR tuning working copy (Backup property 0x3002E, filled at boot)
WORK_LEN = 0x3100
STOCK8 = bytes.fromhex("0101010101000201")  # packaged Backup.bin bytes 0x36448..
FN_CALC_ONOFF = 0x6397CA1A
LOGGER = 0x6393FF0C
FN_STL_ONOFF = 0x63975820  # CAMNRSTL on/off (switches +0xA60.., gates +0x1B00.. / +0x2FA0)
FN_SET_NR_ONOFF = 0x63975A4C  # SetNrOnOff: hardware enables for the CAMNRSTL block
OPT_OFF = 140  # submenu option bytes in the mod BSS
# packaged Backup.bin 0x3002E (offset 0x36448) block-2 bytes = QEMU live working copy (run o1)
S2_STOCK = {
    0x0A60: bytes.fromhex("0101010101000000020100000103 0000".replace(" ", "")),
    0x1B00: bytes.fromhex("ffffffffffffffffffff000000000000"),
    0x1B10: bytes.fromhex("00040010100510051005000000000000"),
    0x1B20: bytes.fromhex("f0020010f003f003f003000000000000"),
    0x1B30: bytes.fromhex("f0020010f003f003f003000000000000"),
    0x1B40: bytes.fromhex("f0020010f003f003f003000000000000"),
    0x2FA0: bytes.fromhex("00000010000000000000000000000000"),
}
S2_RANGES = [(off, 16) for off in S2_STOCK]

# CamShadow (Backup shadow manager): index 130 of its id and pointer tables is the NR working copy
CS_PTR = 0x64542568  # pointer table 0x64542360 + 130*4
CS_ID_NTSC = 0x64541FFC  # id table 0x64541DF4 + 130*4 -> 0x0003002E
CS_ID_PAL = 0x645422AC  # id table 0x645420A4 + 130*4 -> 0x000300D7
IS_PAL = 0x6448FBB4  # byte: 0 NTSC, 1 PAL
BK_VA = 0x62E80000  # Backup RAM image, PA 0x02E80000
BK_SIZE = 0x118484
LIVE = {0: 0x36448, 1: 0x4ADD4}  # live data of 0x3002E / 0x300D7 in the Backup image
FN_CS_WRITE = 0x638F1738  # CamShadowWriteBackup(bkid)
FN_BK_WRITE = 0x635DD650  # Backup_write(subsys, bkid, src) service stub
CS_TRACE = (0x638F0CE8, 0x638F0CD8)  # CamShadow trace helpers (OS calls behind them)
OS_STUBS = range(0x635DD3A0, 0x635DD760)  # liro service stubs (Backup_* and OS); others return 0

MOD_BASE = 0x40AB3000
STOP = 0x3F000000
STACK = 0x20000000
OUT = 0x21000000

_AVCAM_CACHE: dict[str, bytes] = {}


def _retail_avcam() -> bytes | None:
    if "img" not in _AVCAM_CACHE:
        if not AVCAM_PATH.is_file():
            return None
        _AVCAM_CACHE["img"] = AVCAM_PATH.read_bytes()
    return _AVCAM_CACHE["img"]


def _mod_parts(blob: bytes):
    magic, ver, flags, _name, code_sz, _fnv, bss, on_off, off_off, hooks = struct.unpack_from(
        "<III32s6I", blob, 0
    )
    assert magic == 0x444F4D53 and ver == 2 and hooks == 0
    return blob[68 : 68 + code_sz], bss, on_off, off_off, flags


def _with_work(image: bytes, first8: bytes = STOCK8) -> bytes:
    img = bytearray(image)
    o = WORK - B
    img[o : o + 8] = first8
    for i in range(8, 64):  # some recognisable tuning bytes after the switches
        img[o + i] = (i * 7) & 0xFF
    return bytes(img)


def _with_s2(image: bytes, s2: dict[int, bytes] | None = None) -> bytes:
    img = bytearray(image)
    for off, val in (s2 or S2_STOCK).items():
        img[WORK - B + off : WORK - B + off + len(val)] = val
    return bytes(img)


def _synthetic_image(first8: bytes = STOCK8, pal: int = 0) -> bytes:
    size = (GOT_SLOT - B) + 0x100
    img = bytearray(size)
    struct.pack_into("<III", img, 0, 0xEA00000A, 0x4C49524F, 4)
    struct.pack_into("<II", img, 0xB8, 0x644D3380, 0x000CEE64)
    struct.pack_into("<I", img, GOT_SLOT - B, WORK)
    struct.pack_into("<I", img, CS_PTR - B, WORK)
    struct.pack_into("<I", img, CS_ID_NTSC - B, 0x0003002E)
    struct.pack_into("<I", img, CS_ID_PAL - B, 0x000300D7)
    img[IS_PAL - B] = pal
    return _with_s2(_with_work(bytes(img), first8))


def _backup_for(image: bytes) -> bytes:
    """Backup RAM in sync with the image: both live copies hold the image's working copy."""
    bk = bytearray(BK_SIZE)
    work = image[WORK - B : WORK - B + WORK_LEN]
    for off in LIVE.values():
        bk[off : off + WORK_LEN] = work
    return bytes(bk)


class Machine:
    def __init__(self, mod_blob: bytes, image: bytes, backup: bytes | None = None):
        self.code, self.bss, self.on_off, self.off_off, _ = _mod_parts(mod_blob)
        sm = 68 + len(self.code)
        self.cfg_off = struct.unpack_from("<I", mod_blob, sm + 8)[0] if mod_blob[sm : sm + 4] == b"SMNU" else 0
        self.image_len = len(image)
        mu = self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        self.img_size = (len(image) + 0xFFF) & ~0xFFF
        mu.mem_map(B, self.img_size)
        mu.mem_write(B, image)
        mu.mem_map(MOD_BASE, (len(self.code) + self.bss + 0x1FFF) & ~0xFFF)
        mu.mem_write(MOD_BASE, self.code)
        mu.mem_map(STOP, 0x1000)
        mu.mem_map(STACK, 0x100000)
        mu.mem_map(OUT, 0x10000)
        self.bk_size = (BK_SIZE + 0xFFF) & ~0xFFF
        mu.mem_map(BK_VA, self.bk_size)
        mu.mem_write(BK_VA, backup if backup is not None else _backup_for(image))
        self.backup_prots: list[int] = []
        self.log = b""
        self.fds: dict[int, str] = {}
        self.next_fd = 3
        self.mapped_pas: list[int] = []
        self.fail_write_pages: set[int] = set()  # PAs whose writable mmap2 fails (transient write error)
        mu.hook_add(uc.UC_HOOK_INTR, self._svc)

    def _svc(self, mu, _intno, _ud):
        nr = mu.reg_read(A.UC_ARM_REG_R7)
        a = [mu.reg_read(r) for r in (A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2,
                                      A.UC_ARM_REG_R3, A.UC_ARM_REG_R4, A.UC_ARM_REG_R5)]
        ret = 0
        if nr == 5:
            path = bytes(mu.mem_read(a[0], 64)).split(b"\0")[0].decode()
            if path in ("/dev/mem", "/tmp_bt/mods/movie_nr.log"):
                ret = self.next_fd
                self.fds[ret] = path
                self.next_fd += 1
            else:
                ret = -2
        elif nr == 4:
            if self.fds.get(a[0]) == "/tmp_bt/mods/movie_nr.log":
                self.log += bytes(mu.mem_read(a[1], a[2]))
            ret = a[2]
        elif nr == 6:
            self.fds.pop(a[0], None)
        elif nr == 192:
            if self.fds.get(a[4]) != "/dev/mem":
                raise AssertionError("mmap2 on something other than /dev/mem")
            self.mapped_pas.append(a[5] << 12)
            va = (a[5] << 12) + VA2PA
            if (a[2] & 2) and (a[5] << 12) in self.fail_write_pages:
                ret = -12  # ENOMEM: the write cannot be made
            elif BK_VA <= va < BK_VA + self.bk_size:
                self.backup_prots.append(a[2])
                if a[2] != 1:
                    raise AssertionError(f"Backup RAM page {va:#x} mapped with prot {a[2]}")
                ret = va
            else:
                ret = va if B <= va < B + self.img_size else -22
        elif nr == 91:
            ret = 0
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        mu.reg_write(A.UC_ARM_REG_R0, ret & 0xFFFFFFFF)

    def _call(self, off: int, reason: int) -> str:
        before = len(self.log)
        mu = self.mu
        mu.reg_write(A.UC_ARM_REG_R0, reason)
        mu.reg_write(A.UC_ARM_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        mu.emu_start((MOD_BASE + off) | 1, STOP, count=2_000_000)
        assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        return self.log[before:].decode()

    def on(self) -> str:
        return self._call(self.on_off, 1)

    def set_opts(self, mov: int, stl: int) -> None:
        self.mu.mem_write(MOD_BASE + len(self.code) + OPT_OFF, bytes((mov, stl)))

    def cfg(self) -> str:
        return self._call(self.cfg_off, 2)

    def s2(self) -> dict[int, bytes]:
        return {off: bytes(self.mu.mem_read(WORK + off, n)) for off, n in S2_RANGES}

    def _sony(self, fn: int, regs: tuple) -> None:
        mu = self.mu

        def hook(m, addr, _size, _ud):
            if addr == LOGGER:
                m.reg_write(A.UC_ARM_REG_PC, m.reg_read(A.UC_ARM_REG_LR))

        h = mu.hook_add(uc.UC_HOOK_CODE, hook)
        try:
            for r, v in zip((A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2, A.UC_ARM_REG_R3), regs):
                mu.reg_write(r, v)
            mu.reg_write(A.UC_ARM_REG_SP, STACK + 0x80000)
            mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(fn | 1, STOP, count=10_000)
            assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        finally:
            mu.hook_del(h)

    def sony_stl(self, bank: int, query: int) -> tuple[bytes, bytes]:
        """Sony's CAMNRSTL on/off for ApiIdx 2, then SetNrOnOff on its outputs.
        Returns (out+6..+13 and out+0xFC..+0xFF as 12 bytes, the six hardware enables)."""
        mu = self.mu
        out, par, hw = OUT, OUT + 0x400, OUT + 0x800
        mu.mem_write(OUT, b"\xAA" * 0x1000)
        mu.mem_write(par, b"\0" * 0x80)
        mu.mem_write(par + 0x44, struct.pack("<I", 2))
        mu.mem_write(par + 0x5C, bytes((bank,)))
        mu.mem_write(par + 0x5E, struct.pack("<H", query))
        self._sony(FN_STL_ONOFF, (out + 6, out + 0xFC, par))
        sw = bytes(mu.mem_read(out + 6, 8)) + bytes(mu.mem_read(out + 0xFC, 4))
        self._sony(FN_SET_NR_ONOFF, (hw, out + 6, out + 0xFC, 2))
        return sw, bytes(mu.mem_read(hw, 6))

    def off(self) -> str:
        return self._call(self.off_off, 0)

    def image(self) -> bytes:
        return bytes(self.mu.mem_read(B, self.image_len))

    def work8(self) -> bytes:
        return bytes(self.mu.mem_read(WORK, 8))

    def backup(self) -> bytes:
        return bytes(self.mu.mem_read(BK_VA, BK_SIZE))

    def cs_slot(self) -> int:
        return struct.unpack("<I", self.mu.mem_read(CS_PTR, 4))[0]

    def sony_cs_write(self, bkid: int) -> list[tuple[int, int]]:
        """Sony's CamShadowWriteBackup(bkid) on the same memory. Backup_write is modelled: it copies
        the 12,544 B source into the property's live copy in Backup RAM. Returns (id, src) calls."""
        mu = self.mu
        calls: list[tuple[int, int]] = []

        def hook(m, addr, _size, _ud):
            if addr == FN_BK_WRITE:
                bkid_, src = m.reg_read(A.UC_ARM_REG_R1), m.reg_read(A.UC_ARM_REG_R2)
                calls.append((bkid_, src))
                off = {0x0003002E: LIVE[0], 0x000300D7: LIVE[1]}[bkid_]
                m.mem_write(BK_VA + off, bytes(m.mem_read(src, WORK_LEN)))
                m.reg_write(A.UC_ARM_REG_R0, WORK_LEN)
            elif addr in OS_STUBS:  # e.g. Backup_write_multi of other subsystems after the save
                m.reg_write(A.UC_ARM_REG_R0, 0)
            if addr in (LOGGER,) + CS_TRACE or addr in OS_STUBS:
                m.reg_write(A.UC_ARM_REG_PC, m.reg_read(A.UC_ARM_REG_LR))

        h = mu.hook_add(uc.UC_HOOK_CODE, hook)
        try:
            mu.reg_write(A.UC_ARM_REG_R0, bkid)
            mu.reg_write(A.UC_ARM_REG_SP, STACK + 0x80000)
            mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(FN_CS_WRITE | 1, STOP, count=20_000)
            assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        finally:
            mu.hook_del(h)
        return calls

    def bss_state(self) -> dict:
        v = struct.unpack("<7I", self.mu.mem_read(MOD_BASE + len(self.code), 28))
        return dict(zip(("magic", "active", "saved0", "saved4", "apply_count", "err", "cs_live_va"), v))

    def sony_calc_onoff(self, api_idx: int) -> bytes:
        """Sony's NR::CalcOnOff(out, ctx, ApiIdx) on the same memory; returns out[0..5]."""
        mu = self.mu
        mu.mem_write(OUT, b"\xAA" * 0x200)
        ctx = OUT + 0x100
        mu.mem_write(ctx, b"\0" * 0x100)  # ctx+0x9C = ISO 3-stage index 0

        def hook(m, addr, _size, _ud):
            if addr == LOGGER:
                m.reg_write(A.UC_ARM_REG_PC, m.reg_read(A.UC_ARM_REG_LR))

        h = mu.hook_add(uc.UC_HOOK_CODE, hook)
        try:
            mu.reg_write(A.UC_ARM_REG_R0, OUT)
            mu.reg_write(A.UC_ARM_REG_R1, ctx)
            mu.reg_write(A.UC_ARM_REG_R2, api_idx)
            mu.reg_write(A.UC_ARM_REG_SP, STACK + 0x80000)
            mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(FN_CALC_ONOFF | 1, STOP, count=10_000)
            assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        finally:
            mu.hook_del(h)
        return bytes(mu.mem_read(OUT, 6))


class TestMovieNrPackaging(unittest.TestCase):
    def test_smod_header(self) -> None:
        blob = MOD_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(blob).hexdigest(), MOD_SHA)
        info = parse_smod(blob, MOD_PATH.name).to_dict()
        self.assertEqual((info["version"], info["name"], info["hook_count"]), (2, "Movie NR", 0))
        self.assertFalse(info["has_reloc"])
        code, bss, on_off, off_off, flags = _mod_parts(blob)
        self.assertEqual(bss, 144)
        self.assertTrue(flags & 0x20)  # SMNU submenu
        sm = 68 + len(code)
        magic, cnt, bss_off, _r, cfg_off = struct.unpack_from("<IBBHI", blob, sm)
        self.assertEqual((blob[sm : sm + 4], cnt, bss_off), (b"SMNU", 2, OPT_OFF))
        self.assertIn(b"Movie NR", blob[sm:])
        self.assertIn(b"2nd NR block", blob[sm:])
        self.assertTrue(on_off & 1 and off_off & 1 and cfg_off & 1)


class TestMovieNrSynthetic(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.blob = MOD_PATH.read_bytes()

    def test_on_clears_only_the_switches_off_restores(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        log = m.on()
        self.assertIn(" st=ok ", log, log)
        self.assertEqual(m.work8(), bytes(6) + STOCK8[6:])
        changed = [i for i, (x, y) in enumerate(zip(img, m.image())) if x != y]
        self.assertTrue(changed)
        self.assertTrue(all(WORK - B <= i < WORK - B + 6 or CS_PTR - B <= i < CS_PTR - B + 4 for i in changed),
                        [hex(i) for i in changed])
        self.assertEqual(m.bss_state()["active"], 1)
        self.assertEqual(m.cs_slot(), BK_VA + LIVE[0])
        self.assertIn(" st=ok ", m.off())
        self.assertEqual(m.image(), img)
        self.assertEqual(m.bss_state()["active"], 0)

    def test_per_unit_switches_are_restored_as_found(self) -> None:
        first8 = bytes.fromhex("0100010101010302")
        img = _synthetic_image(first8)
        m = Machine(self.blob, img)
        m.on()
        self.assertEqual(m.work8(), bytes(6) + first8[6:])
        m.off()
        self.assertEqual(m.image(), img)

    def test_on_twice_and_off_when_inactive(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        self.assertIn("not active", m.off())
        self.assertEqual(m.image(), img)
        m.on()
        after = m.image()
        self.assertIn(" st=ok ", m.on())
        self.assertEqual(m.image(), after)
        self.assertEqual(m.bss_state()["saved0"], struct.unpack("<I", STOCK8[:4])[0])
        m.off()
        self.assertEqual(m.image(), img)

    def test_wrong_build_header(self) -> None:
        img = bytearray(_synthetic_image())
        struct.pack_into("<I", img, 0xB8, 0x644F1000)  # captured 8.2.6.0 header
        m = Machine(self.blob, bytes(img))
        self.assertIn("err=oril_hdr", m.on())
        self.assertEqual(m.image(), bytes(img))
        self.assertEqual(m.bss_state()["err"], 2)

    def test_wrong_got_value(self) -> None:
        img = bytearray(_synthetic_image())
        struct.pack_into("<I", img, GOT_SLOT - B, WORK + 0x40)
        m = Machine(self.blob, bytes(img))
        self.assertIn("err=got", m.on())
        self.assertEqual(m.image(), bytes(img))

    def test_switch_not_0_or_1_blocks_write(self) -> None:
        for bad in (bytes.fromhex("0101020101000201"), bytes.fromhex("01010101ff000201"),
                    bytes.fromhex("0101010101070201")):
            with self.subTest(bad=bad.hex()):
                img = _synthetic_image(bad)
                m = Machine(self.blob, img)
                self.assertIn("err=preflight", m.on())
                self.assertEqual(m.image(), img)

    def test_pages_mapped_and_backup_read_only(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        bk = m.backup()
        m.on()
        m.off()
        pas = set(m.mapped_pas)
        avcam = {0x035C6000, (GOT_SLOT - VA2PA) & ~0xFFF, (CS_PTR - VA2PA) & ~0xFFF,
                 (CS_ID_NTSC - VA2PA) & ~0xFFF, (IS_PAL - VA2PA) & ~0xFFF}
        avcam |= {p for p in range((WORK - VA2PA) & ~0xFFF, WORK - VA2PA + WORK_LEN, 0x1000)}
        live_pa = BK_VA - VA2PA + LIVE[0]
        backup = {p for p in range(live_pa & ~0xFFF, live_pa + WORK_LEN, 0x1000)}
        self.assertEqual(pas, avcam | backup)
        self.assertTrue(m.backup_prots and set(m.backup_prots) == {1})
        self.assertEqual(m.backup(), bk)
        self.assertEqual(m.image(), img)

    def test_pal_uses_the_pal_live_copy(self) -> None:
        img = _synthetic_image(pal=1)
        m = Machine(self.blob, img)
        self.assertIn(" st=ok ", m.on())
        self.assertEqual(m.cs_slot(), BK_VA + LIVE[1])
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.image(), img)

    def test_cs_slot_not_the_working_copy_blocks(self) -> None:
        img = bytearray(_synthetic_image())
        struct.pack_into("<I", img, CS_PTR - B, WORK + 0x40)
        m = Machine(self.blob, bytes(img))
        self.assertIn("err=cs_tab", m.on())
        self.assertEqual(m.image(), bytes(img))
        self.assertEqual(m.bss_state()["err"], 8)

    def test_cs_id_mismatch_blocks(self) -> None:
        img = bytearray(_synthetic_image())
        struct.pack_into("<I", img, CS_ID_NTSC - B, 0x0003002F)
        m = Machine(self.blob, bytes(img))
        self.assertIn("err=cs_tab", m.on())
        self.assertEqual(m.image(), bytes(img))

    def test_is_pal_not_0_or_1_blocks(self) -> None:
        img = _synthetic_image(pal=2)
        m = Machine(self.blob, img)
        self.assertIn("err=cs_pal", m.on())
        self.assertEqual(m.image(), img)

    def test_working_copy_out_of_sync_with_backup_blocks(self) -> None:
        img = _synthetic_image()
        bk = bytearray(_backup_for(img))
        bk[LIVE[0] + WORK_LEN - 4] ^= 0x01  # last word differs
        m = Machine(self.blob, img, bytes(bk))
        self.assertIn("err=cs_sync", m.on())
        self.assertEqual(m.image(), img)
        self.assertEqual(m.bss_state()["err"], 9)
        bk2 = bytearray(_backup_for(img))
        bk2[LIVE[0]] = 0  # e.g. "NR off" already stored in Backup by an earlier build
        m2 = Machine(self.blob, img, bytes(bk2))
        self.assertIn("err=cs_sync", m2.on())
        self.assertEqual(m2.image(), img)

    def test_off_leaves_a_slot_someone_else_moved(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.on()
        m.mu.mem_write(CS_PTR, struct.pack("<I", 0x64400000))
        log = m.off()
        self.assertIn("cs_err=moved", log)
        self.assertEqual(m.cs_slot(), 0x64400000)
        self.assertEqual(m.work8(), STOCK8)


class TestMovieNrSecondBlockSynthetic(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.blob = MOD_PATH.read_bytes()

    def _changed(self, a: bytes, b: bytes) -> list[int]:
        return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]

    def test_default_options_leave_block_two_alone(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        self.assertIn(" mov=o stl=s st=ok ", m.on())
        self.assertEqual(m.s2(), S2_STOCK)
        m.off()
        self.assertEqual(m.image(), img)

    def test_block_two_off_writes_only_its_words_and_restores(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.set_opts(1, 1)  # Movie NR Stock, 2nd NR block Off
        log = m.on()
        self.assertIn(" mov=s stl=o st=ok ", log, log)
        self.assertEqual(m.work8(), STOCK8)
        s2 = m.s2()
        self.assertEqual(s2[0x0A60], bytes(6) + S2_STOCK[0x0A60][6:])
        self.assertEqual((s2[0x1B00], s2[0x1B10]), (bytes(16), bytes(16)))
        for off in (0x1B20, 0x1B30, 0x1B40, 0x2FA0):
            self.assertEqual(s2[off], b"\xff" * 16)
        allowed = [(WORK - B + off, n) for off, n in S2_RANGES] + [(CS_PTR - B, 4)]
        for i in self._changed(img, m.image()):
            self.assertTrue(any(a <= i < a + n for a, n in allowed), hex(i))
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.image(), img)

    def test_option_changes_while_on(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.on()  # defaults: block 1 off, block 2 stock
        m.set_opts(0, 1)
        self.assertIn(" mov=o stl=o st=ok ", m.cfg())
        self.assertEqual(m.work8()[:6], bytes(6))
        self.assertEqual(m.s2()[0x1B20], b"\xff" * 16)
        m.set_opts(1, 0)
        self.assertIn(" mov=s stl=s st=ok ", m.cfg())
        self.assertEqual(m.work8(), STOCK8)
        self.assertEqual(m.s2(), S2_STOCK)
        self.assertEqual(m.cs_slot(), BK_VA + LIVE[0])  # still ON: redirect kept
        m.off()
        self.assertEqual(m.image(), img)
        m.set_opts(0, 1)
        self.assertEqual(m.cfg(), "")  # not active: an option change writes nothing
        self.assertEqual(m.image(), img)

    def test_odd_block_two_switch_keeps_block_two_stock(self) -> None:
        s2 = dict(S2_STOCK)
        s2[0x0A60] = bytes.fromhex("0102010101000000020100000103 0000".replace(" ", ""))
        img = _with_s2(_synthetic_image(), s2)
        m = Machine(self.blob, img)
        m.set_opts(0, 1)
        self.assertIn(" mov=o stl=x st=ok ", m.on())
        self.assertEqual(m.s2(), s2)
        self.assertEqual(m.work8()[:6], bytes(6))
        m.off()
        self.assertEqual(m.image(), img)

    def test_out_of_range_options(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.set_opts(7, 9)  # unknown values: block 1 Off (the mod's default), block 2 Stock
        self.assertIn(" mov=o stl=s st=ok ", m.on())
        self.assertEqual(m.s2(), S2_STOCK)
        m.off()
        self.assertEqual(m.image(), img)


WORK_PAGE = (WORK - VA2PA) & ~0xFFF  # page of the block-1 switches
CS_PAGE = (CS_PTR - VA2PA) & ~0xFFF  # page of CamShadow's pointer slot
LIVE_VA0 = BK_VA + LIVE[0]
FOREIGN = 0x64400000


class TestMovieNrCamShadowOwnership(unittest.TestCase):
    """PR #863 review (2026-11-30): the CamShadow redirect is re-read on every ON and option change,
    a restore that fails is kept pending and retried, and an OFF that could not restore says so.
    Invariant checked throughout: the switches are cleared only while CamShadow points at Backup."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.blob = MOD_PATH.read_bytes()

    def _protected(self, m: Machine) -> None:
        if m.work8()[:6] != STOCK8[:6] or m.s2() != S2_STOCK:
            self.assertEqual(m.cs_slot(), LIVE_VA0, "NR state changed while CamShadow points at the working copy")

    def test_on_after_off_found_the_slot_moved_back(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        self.assertIn(" st=ok ", m.on())
        m.mu.mem_write(CS_PTR, struct.pack("<I", WORK))  # e.g. a CamShadow re-init while ON
        self.assertIn(" st=ok ", m.off())
        self.assertEqual(m.image(), img)
        log = m.on()
        self.assertIn(" st=ok ", log, log)
        self.assertEqual(m.work8(), bytes(6) + STOCK8[6:])
        self._protected(m)
        self.assertIn(f" cs={LIVE_VA0:08x}", log)  # the slot value read, not a remembered one
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.image(), img)

    def test_option_change_after_the_slot_moved_back_reprotects(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.on()  # defaults: block 1 off
        m.mu.mem_write(CS_PTR, struct.pack("<I", WORK))
        m.set_opts(0, 1)
        log = m.cfg()
        self.assertIn("cs_lost", log, log)
        self.assertIn(" st=ok ", log, log)
        self._protected(m)
        self.assertEqual(m.cs_slot(), LIVE_VA0)
        self.assertEqual(m.work8()[:6], bytes(6))
        self.assertEqual(m.s2()[0x1B20], b"\xff" * 16)
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.image(), img)

    def test_option_change_with_a_foreign_slot_restores_and_stops(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.on()
        m.mu.mem_write(CS_PTR, struct.pack("<I", FOREIGN))
        m.set_opts(0, 1)
        log = m.cfg()
        self.assertIn("cs_lost", log, log)
        self.assertIn("err=cs_tab", log, log)
        want = bytearray(img)
        struct.pack_into("<I", want, CS_PTR - B, FOREIGN)
        self.assertEqual(m.image(), bytes(want))  # switches back to stock, the foreign slot left alone
        self.assertEqual(m.bss_state()["active"], 0)
        self.assertIn("not active", m.off())

    def test_failed_slot_restore_is_reported_and_retried(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.on()
        m.fail_write_pages.add(CS_PAGE)
        log = m.off()
        self.assertNotIn(" st=ok", log, log)
        self.assertIn(" st=fail", log, log)
        self.assertEqual(m.work8(), STOCK8)
        self.assertEqual(m.cs_slot(), LIVE_VA0)  # still redirected: harmless, and retried
        log2 = m.off()  # a second OFF must not claim success without restoring
        self.assertNotIn(" st=ok", log2, log2)
        self.assertNotIn("not active", log2, log2)
        m.fail_write_pages.clear()
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.image(), img)
        self.assertIn("not active", m.off())

    def test_on_after_a_failed_slot_restore_keeps_the_redirect(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.on()
        m.fail_write_pages.add(CS_PAGE)
        m.off()
        m.fail_write_pages.clear()
        log = m.on()
        self.assertIn(" st=ok ", log, log)
        self.assertEqual(m.work8(), bytes(6) + STOCK8[6:])
        self._protected(m)
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.image(), img)

    def test_failed_word_restore_keeps_the_redirect_and_is_retried(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.set_opts(0, 1)
        m.on()
        m.fail_write_pages.add(WORK_PAGE)
        log = m.off()
        self.assertIn(" st=fail", log, log)
        self.assertNotIn(" st=ok", log, log)
        self._protected(m)
        self.assertEqual(m.cs_slot(), LIVE_VA0)  # switches not back yet: the redirect stays
        log2 = m.off()
        self.assertIn(" st=fail", log2, log2)
        self.assertNotIn("not active", log2, log2)
        log3 = m.on()  # an ON in between must not take the cleared words for the unit's stock
        self.assertNotIn(" st=ok", log3, log3)
        self._protected(m)
        m.fail_write_pages.clear()
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.image(), img)

    def test_on_after_a_failed_word_restore_saves_the_stock_words(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob, img)
        m.on()
        m.fail_write_pages.add(WORK_PAGE)
        m.off()
        m.fail_write_pages.clear()
        log = m.on()
        self.assertIn(" st=ok ", log, log)
        self.assertEqual(m.bss_state()["saved0"], struct.unpack("<I", STOCK8[:4])[0])
        self._protected(m)
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.image(), img)


class TestMovieNrRealFirmwareUnicorn(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        img = _retail_avcam()
        if img is None:
            raise unittest.SkipTest("Extracted ILCE-6400 retail 2.00 av-cam.bin not staged locally")
        if hashlib.sha256(img).hexdigest() != AVCAM_SHA:
            raise AssertionError("staged av-cam.bin is not the 8.2.5.7 retail image")
        o = GOT_SLOT - B
        assert struct.unpack_from("<I", img, o)[0] == WORK, "retail GOT slot moved"
        cls.img = _with_s2(_with_work(img))
        cls.blob = MOD_PATH.read_bytes()

    QUERIES = (0, 1, 751, 752, 1007, 1008, 1023, 1024, 1295, 1296, 4095, 4096, 4097, 30000, 65534)

    def _stock_gates(self, bank: int, q: int) -> tuple[bytes, bytes]:
        """Independent model of the stock CAMNRSTL on/off outputs (from the packaged tables)."""
        sw = S2_STOCK[0x0A60]
        t = {off: struct.unpack_from("<H", S2_STOCK[off], 2 * bank)[0] for off in S2_STOCK if off != 0x0A60}
        out6 = [sw[0], int(q >= t[0x1B20]), int(q < t[0x1B10]), int(q >= t[0x2FA0]), sw[3], sw[2], sw[1],
                int(q < t[0x1B00])]
        outfc = [int(q >= t[0x1B30]), int(q >= t[0x1B40]), sw[5], sw[4]]
        return bytes(out6 + outfc), bytes(out6[2:3] + out6[1:2] + outfc[0:1])

    def test_sony_stl_onoff_stock_off_stock(self) -> None:
        m = Machine(self.blob, self.img)
        for bank in range(8):
            for q in self.QUERIES:
                sw, hw = m.sony_stl(bank, q)
                want, hw3 = self._stock_gates(bank, q)
                self.assertEqual(sw, want, (bank, q))
                self.assertEqual(hw[:3], hw3, (bank, q))
                self.assertEqual(hw[3:5], b"\x01\x00")  # pbxh_on 1, pbxh_null 0 (stock)
        m.set_opts(1, 1)
        self.assertIn(" stl=o st=ok ", m.on())
        for bank in range(8):
            for q in self.QUERIES:
                sw, hw = m.sony_stl(bank, q)
                self.assertEqual(sw, bytes(12), (bank, q))  # = Sony's CamNrOnOff == 1 outputs
                self.assertEqual(hw, bytes.fromhex("000000000100"), (bank, q))
        self.assertEqual(m.sony_calc_onoff(7), STOCK8[:6])  # block 1 left stock (option Stock)
        self.assertIn(" st=ok", m.off())
        for bank in range(8):
            for q in self.QUERIES:
                self.assertEqual(m.sony_stl(bank, q)[0], self._stock_gates(bank, q)[0])
        self.assertEqual(m.image(), self.img)

    def test_sony_camshadow_save_with_both_blocks_off(self) -> None:
        m = Machine(self.blob, self.img)
        bk = m.backup()
        m.set_opts(0, 1)
        self.assertIn(" mov=o stl=o st=ok ", m.on())
        self.assertEqual(m.sony_cs_write(0x0003002E), [(0x0003002E, BK_VA + LIVE[0])])
        self.assertEqual(m.backup(), bk)
        m.mu.mem_write(CS_PTR, struct.pack("<I", WORK))  # red check: without the redirect
        m.sony_cs_write(0x0003002E)
        self.assertEqual(m.backup()[LIVE[0] + 0x0A60 : LIVE[0] + 0x0A66], bytes(6))

    def test_sony_calc_onoff_before_on_after_off(self) -> None:
        m = Machine(self.blob, self.img)
        self.assertEqual(m.sony_calc_onoff(7), STOCK8[:6])
        self.assertIn(" st=ok ", m.on())
        for api in (2, 4, 7):
            self.assertEqual(m.sony_calc_onoff(api), bytes(6), f"ApiIdx {api}")
        self.assertIn(" st=ok ", m.off())
        self.assertEqual(m.sony_calc_onoff(7), STOCK8[:6])
        self.assertEqual(m.image(), self.img)

    def test_sony_camshadow_save_while_on_keeps_backup_stock(self) -> None:
        m = Machine(self.blob, self.img)
        bk = m.backup()
        self.assertEqual(m.sony_cs_write(0x0003002E), [(0x0003002E, WORK)])
        self.assertEqual(m.backup(), bk)
        self.assertIn(" st=ok ", m.on())
        self.assertEqual(m.sony_cs_write(0x0003002E), [(0x0003002E, BK_VA + LIVE[0])])
        self.assertEqual(m.backup(), bk)  # Backup copied onto itself: switches stay stock
        self.assertEqual(m.backup()[LIVE[0] : LIVE[0] + 8], STOCK8)
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.cs_slot(), WORK)
        self.assertEqual(m.image(), self.img)

    def test_sony_camshadow_save_after_slot_reset_and_option_change(self) -> None:
        """PR #863 review: CamShadow's slot is put back on the working copy while ON, then an option
        changes. Sony's save must still find Backup's own copy, never the modified working copy."""
        m = Machine(self.blob, self.img)
        bk = m.backup()
        self.assertIn(" st=ok ", m.on())
        m.mu.mem_write(CS_PTR, struct.pack("<I", WORK))
        m.set_opts(0, 1)
        self.assertIn(" st=ok ", m.cfg())
        self.assertEqual(m.sony_cs_write(0x0003002E), [(0x0003002E, BK_VA + LIVE[0])])
        self.assertEqual(m.backup(), bk)
        self.assertIn(" st=ok", m.off())
        self.assertEqual(m.image(), self.img)

    def test_query_65535_boundary(self) -> None:
        """A 16-bit query of 0xFFFF still passes the four "q >= t" gates (t = 0xFFFF is the largest
        table value): block 2 is all-off for queries 0..65,534 only. Documents the limit."""
        m = Machine(self.blob, self.img)
        m.set_opts(1, 1)
        self.assertIn(" stl=o st=ok ", m.on())
        for bank in range(8):
            self.assertEqual(m.sony_stl(bank, 0xFFFE), (bytes(12), bytes.fromhex("000000000100")), bank)
            sw, _hw = m.sony_stl(bank, 0xFFFF)
            self.assertNotEqual(sw, bytes(12), bank)
        m.off()
        self.assertEqual(m.image(), self.img)

    def test_hazard_is_detected_without_the_redirect(self) -> None:
        """Red check: with CamShadow still pointing at the cleared working copy (the earlier
        package's behavior), Sony's save stores the cleared switches in Backup."""
        m = Machine(self.blob, self.img)
        m.on()
        m.mu.mem_write(CS_PTR, struct.pack("<I", WORK))
        m.sony_cs_write(0x0003002E)
        self.assertEqual(m.backup()[LIVE[0] : LIVE[0] + 8], bytes(6) + STOCK8[6:])

    def test_other_api_indices_do_not_read_the_switches(self) -> None:
        m = Machine(self.blob, self.img)
        before = {api: m.sony_calc_onoff(api) for api in (0, 1, 3, 5, 6)}
        m.on()
        self.assertEqual({api: m.sony_calc_onoff(api) for api in (0, 1, 3, 5, 6)}, before)


class TestMovieNrMutation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("arm-linux-gnueabi-gcc") is None or shutil.which("bash") is None:
            raise unittest.SkipTest("arm-linux-gnueabi-gcc not available")
        cls.tmp = tempfile.TemporaryDirectory()
        out = Path(cls.tmp.name) / "got4"
        subprocess.run(["bash", str(BUILD_SCRIPT), str(out), "-DNR_GOT_SLOT_PA=0x045A6B08u"],
                       cwd=PROJECT_ROOT, check=True, capture_output=True)
        cls.blob = (out / "MovieNR.mod").read_bytes()
        out2 = Path(cls.tmp.name) / "cs4"
        subprocess.run(["bash", str(BUILD_SCRIPT), str(out2), "-DCS_PTR_NR_PA=0x0454256Cu"],
                       cwd=PROJECT_ROOT, check=True, capture_output=True)
        cls.blob_cs = (out2 / "MovieNR.mod").read_bytes()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_wrong_got_slot_build_writes_nothing(self) -> None:
        self.assertNotEqual(hashlib.sha256(self.blob).hexdigest(), MOD_SHA)
        img = _synthetic_image()
        m = Machine(self.blob, img)
        self.assertIn("err=got", m.on())
        self.assertEqual(m.image(), img)

    def test_wrong_camshadow_slot_build_writes_nothing(self) -> None:
        img = _synthetic_image()
        m = Machine(self.blob_cs, img)
        self.assertIn("err=cs_tab", m.on())
        self.assertEqual(m.image(), img)


if __name__ == "__main__":
    unittest.main()
