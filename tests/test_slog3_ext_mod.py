"""Cortex-A5 Thumb Unicorn tests for SLog3Ext.mod (ILCE-6400 FW 2.00 public updater, 8.2.5.7).

The mod's own ARM code runs against the retail av-cam image (skipped unless ``av-cam.bin`` is staged
under ``firmware/extracted_a6400/``):
1. SMOD v2 packaging (plain ON/OFF).
2. ON rewrites only words 88..95 of EC record 31 (VA 0x63E3C9D8) with the S-Log3 continuation
   (816 ... 882 << 6); OFF restores the retail record byte for byte; ON twice is a no-op.
3. Fail-closed: wrong build header, curve slot 63 not pointing at the record, any other word of the
   record changed, or the top eight words neither all stock nor all ours -> nothing written.
4. Sony's three-stage EC evaluator (0x63BA88B8) on a work record built from the record in memory
   (codes = record >> 6, knot positions from the exponents, identity middle curve as captured in
   QEMU with PP8): for every input 0..1023 and the live configuration (wide flag 0) the result is
   identical with the mod ON and OFF.
5. Only /dev/mem and the log file are opened; only the ORIL page, the slot page and the record page
   are mapped.
6. Mutation: a build with a wrong record address writes nothing (skipped without arm-linux-gnueabi-gcc).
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

MOD_PATH = PROJECT_ROOT / "mods/ilce_6400_8257/SLog3Ext.mod"
MOD_SHA = "d7df39d4d9482d9d091527b3ccb6a1d788e08903222f4bf4ee0d70b073ba1f8b"
BUILD_SCRIPT = PROJECT_ROOT / "mods/slog3_ext/build_wsl.sh"
AVCAM_PATH = (
    PROJECT_ROOT
    / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
)
AVCAM_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

B = 0x635C6000
VA2PA = 0x60000000
REC31 = 0x63E3C9D8
SLOT63 = 0x64564FC4
STOCK_CODES_88_95 = [803] * 8
EXT_CODES_88_95 = [816, 828, 839, 849, 858, 867, 874, 882]
EC_3STAGE = 0x63BA88B8
EC_FLAGS = 0x64490B59  # override, wide (both 0 in QEMU, PP off and PP8)
MOD_BASE = 0x40AB3000
STOP = 0x3F000000
STACK = 0x20000000
WREC = 0x21000000

_IMG: dict[str, bytes] = {}


def _retail() -> bytes:
    if "img" not in _IMG:
        if not AVCAM_PATH.is_file():
            raise unittest.SkipTest("Extracted ILCE-6400 retail 2.00 av-cam.bin not staged locally")
        img = AVCAM_PATH.read_bytes()
        if hashlib.sha256(img).hexdigest() != AVCAM_SHA:
            raise AssertionError("staged av-cam.bin is not the 8.2.5.7 retail image")
        _IMG["img"] = img
    return _IMG["img"]


def _mod_parts(blob: bytes):
    magic, ver, flags, _name, code_sz, _fnv, bss, on_off, off_off, hooks = struct.unpack_from(
        "<III32s6I", blob, 0
    )
    assert magic == 0x444F4D53 and ver == 2 and hooks == 0
    return blob[68 : 68 + code_sz], bss, on_off, off_off, flags


def _positions(exps):
    out, start = [], 0
    for e, end in zip(exps, (32, 64, 128, 256, 512, 1024, 2048, 4096, 8192)):
        n = 1 << e
        out += [start + (end - start) // n * (i + 1) for i in range(n)]
        start = end
    out[-1] = min(out[-1], 8191)
    return out


class Machine:
    def __init__(self, blob: bytes, image: bytes):
        self.code, self.bss, self.on_off, self.off_off, _ = _mod_parts(blob)
        self.image_len = len(image)
        mu = self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        self.img_size = (len(image) + 0xFFF) & ~0xFFF
        mu.mem_map(B, self.img_size)
        mu.mem_write(B, image)
        mu.mem_map(MOD_BASE, (len(self.code) + self.bss + 0x1FFF) & ~0xFFF)
        mu.mem_write(MOD_BASE, self.code)
        mu.mem_map(STOP, 0x1000)
        mu.mem_map(STACK, 0x100000)
        mu.mem_map(WREC, 0x2000)
        self.log = b""
        self.fds: dict[int, str] = {}
        self.next_fd = 3
        self.opened: list[tuple[str, int]] = []
        self.mapped: list[tuple[int, int]] = []
        self.deny: set[str] = set()
        self.stuck: dict[int, int] = {}  # address -> value the word keeps whatever is written
        self.freeze_after_first_write: set[int] = set()
        self._frozen: dict[int, int] = {}
        self._pending: list[tuple[int, int]] = []
        mu.hook_add(uc.UC_HOOK_INTR, self._svc)

    def inject_write_faults(self) -> None:
        """Model words of record 31 that ignore writes (stuck) or accept only their first write."""
        lo, hi = REC31 + 88 * 4, REC31 + 96 * 4 - 1
        self.mu.hook_add(uc.UC_HOOK_MEM_WRITE, self._on_write, begin=lo, end=hi)
        self.mu.hook_add(uc.UC_HOOK_CODE, self._revert)

    def _on_write(self, _mu, _access, address, _size, value, _ud) -> None:
        if address in self.stuck:
            self._pending.append((address, self.stuck[address]))
        elif address in self.freeze_after_first_write:
            if address in self._frozen:
                self._pending.append((address, self._frozen[address]))
            else:
                self._frozen[address] = value & 0xFFFFFFFF

    def _revert(self, mu, _address, _size, _ud) -> None:
        while self._pending:
            addr, val = self._pending.pop()
            mu.mem_write(addr, struct.pack("<I", val))

    def _svc(self, mu, _intno, _ud):
        nr = mu.reg_read(A.UC_ARM_REG_R7)
        a = [mu.reg_read(r) for r in (A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2,
                                      A.UC_ARM_REG_R3, A.UC_ARM_REG_R4, A.UC_ARM_REG_R5)]
        ret = 0
        if nr == 5:
            path = bytes(mu.mem_read(a[0], 64)).split(b"\0")[0].decode()
            self.opened.append((path, a[1]))
            if path in self.deny:
                ret = -13
            elif path in ("/dev/mem", "/tmp_bt/mods/slog3_ext.log"):
                ret = self.next_fd
                self.fds[ret] = path
                self.next_fd += 1
            else:
                ret = -2
        elif nr == 4:
            if self.fds.get(a[0]) == "/tmp_bt/mods/slog3_ext.log":
                self.log += bytes(mu.mem_read(a[1], a[2]))
            ret = a[2]
        elif nr == 6:
            self.fds.pop(a[0], None)
        elif nr == 192:
            assert self.fds.get(a[4]) == "/dev/mem", "mmap2 on something other than /dev/mem"
            self.mapped.append((a[5] << 12, a[2]))
            va = (a[5] << 12) + VA2PA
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

    def off(self) -> str:
        return self._call(self.off_off, 0)

    def image(self) -> bytes:
        return bytes(self.mu.mem_read(B, self.image_len))

    def record(self) -> list[int]:
        return list(struct.unpack("<105I", self.mu.mem_read(REC31, 420)))

    def sony_ec(self, q: int, wide: int = 0) -> int:
        """Sony's three-stage EC evaluator on a work record built from record 31 in memory."""
        rec = self.record()
        codes, pos = [w >> 6 for w in rec[:96]], _positions(rec[96:])
        work = bytearray(0x800)
        struct.pack_into("<96I", work, 0, *codes)
        struct.pack_into("<96I", work, 0x330, *pos)
        mid = [round(i * 13312 / 27) for i in range(28)]  # identity middle curve (QEMU, PP8: 0, 493 ... 13312)
        struct.pack_into("<28H", work, 0x64E, *mid)
        struct.pack_into("<28H", work, 0x686, *mid)
        struct.pack_into("<H", work, 0x6BE, q)
        work[0x6DB] = 1
        mu = self.mu
        saved = bytes(mu.mem_read(EC_FLAGS, 2))
        mu.mem_write(EC_FLAGS, bytes((0, wide)))
        mu.mem_write(WREC, bytes(work))
        mu.reg_write(A.UC_ARM_REG_R0, WREC)
        mu.reg_write(A.UC_ARM_REG_SP, STACK + 0x80000)
        mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        mu.emu_start(EC_3STAGE | 1, STOP, count=5000)
        assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        mu.mem_write(EC_FLAGS, saved)
        return struct.unpack("<H", mu.mem_read(WREC + 0x6C0, 2))[0]


class TestSLog3ExtPackaging(unittest.TestCase):
    def test_smod_header(self) -> None:
        blob = MOD_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(blob).hexdigest(), MOD_SHA)
        info = parse_smod(blob, MOD_PATH.name).to_dict()
        self.assertEqual((info["version"], info["name"], info["hook_count"]), (2, "S-Log3 Ext", 0))
        self.assertFalse(info["has_reloc"])
        _code, bss, on_off, off_off, flags = _mod_parts(blob)
        self.assertEqual(bss, 16)
        self.assertFalse(flags & 0x20)
        self.assertTrue(on_off & 1 and off_off & 1)


class TestSLog3ExtNoImage(unittest.TestCase):
    def test_dev_mem_open_failure_logs_err_open_and_maps_nothing(self) -> None:
        m = Machine(MOD_PATH.read_bytes(), bytes(0x1000))
        m.deny.add("/dev/mem")
        log = m.on()
        self.assertIn(" err=open", log, log)
        self.assertNotIn("oril", log)
        self.assertEqual(m.mapped, [])
        self.assertEqual(struct.unpack("<I", m.mu.mem_read(MOD_BASE + len(m.code) + 12, 4))[0], 1)


class TestSLog3ExtRetail(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.img = _retail()
        cls.blob = MOD_PATH.read_bytes()
        rec = struct.unpack_from("<105I", cls.img, REC31 - B)
        assert [w >> 6 for w in rec[88:96]] == STOCK_CODES_88_95
        assert struct.unpack_from("<I", cls.img, SLOT63 - B)[0] == REC31

    def test_on_writes_only_the_top_eight_knots_off_restores(self) -> None:
        m = Machine(self.blob, self.img)
        log = m.on()
        self.assertIn(" st=ok w=00000008 ", log, log)
        rec = m.record()
        self.assertEqual([w >> 6 for w in rec[88:96]], EXT_CODES_88_95)
        self.assertTrue(all(w & 63 == 0 for w in rec[88:96]))
        changed = [i for i, (x, y) in enumerate(zip(self.img, m.image())) if x != y]
        self.assertTrue(changed)
        self.assertTrue(all(REC31 - B + 88 * 4 <= i < REC31 - B + 96 * 4 for i in changed))
        codes = [w >> 6 for w in rec[:96]]
        self.assertEqual(codes, sorted(codes))  # still monotone
        self.assertIn(" st=ok w=00000000 ", m.on())  # ON twice: no-op
        self.assertIn(" st=ok w=00000008 ", m.off())
        self.assertEqual(m.image(), self.img)
        self.assertIn(" st=ok w=00000000 ", m.off())  # OFF again: nothing to do

    def test_fail_closed(self) -> None:
        cases = {
            "oril_hdr": (0xB8, struct.pack("<I", 0x644F1000)),
            "slot": (SLOT63 - B, struct.pack("<I", REC31 + 4)),
            "record": (REC31 - B + 40 * 4, struct.pack("<I", 500 << 6)),
            "top_moved": (REC31 - B + 90 * 4, struct.pack("<I", 820 << 6)),
        }
        for err, (off, val) in cases.items():
            with self.subTest(err=err):
                img = bytearray(self.img)
                img[off : off + 4] = val
                m = Machine(self.blob, bytes(img))
                self.assertIn(f"err={err}", m.on())
                self.assertEqual(m.image(), bytes(img))
                self.assertIn(f"err={err}", m.off())
                self.assertEqual(m.image(), bytes(img))

    def test_failed_write_with_verified_rollback(self) -> None:
        """Word 92 keeps the stock value: ON fails, the rollback is read back and reported as done."""
        m = Machine(self.blob, self.img)
        m.inject_write_faults()
        m.stuck[REC31 + 92 * 4] = 803 << 6
        log = m.on()
        self.assertIn(" st=write_err rb=stock ", log, log)
        self.assertEqual(m.image(), self.img)
        self.assertIn(" st=ok w=00000000 ", m.off())  # nothing of ours left to undo

    def test_failed_rollback_is_reported_distinctly(self) -> None:
        """Word 92 refuses ON, word 93 accepts only its first write: the rollback cannot restore 93."""
        m = Machine(self.blob, self.img)
        m.inject_write_faults()
        m.stuck[REC31 + 92 * 4] = 803 << 6
        m.freeze_after_first_write.add(REC31 + 93 * 4)
        log = m.on()
        self.assertNotIn("rb=stock", log, log)
        self.assertIn(" st=write_err rb=fail ", log, log)
        self.assertEqual(m.record()[93] >> 6, EXT_CODES_88_95[5])  # 867 stuck
        self.assertEqual(struct.unpack("<I", m.mu.mem_read(MOD_BASE + len(m.code) + 12, 4))[0], 8)

    def test_off_restores_a_known_partial_application(self) -> None:
        """Top words each either stock or ours (a partial ON): OFF restores stock, ON still refuses."""
        img = bytearray(self.img)
        for i in range(88, 92):
            struct.pack_into("<I", img, REC31 - B + i * 4, EXT_CODES_88_95[i - 88] << 6)
        m = Machine(self.blob, bytes(img))
        self.assertIn("err=top_moved", m.on())
        self.assertEqual(m.image(), bytes(img))
        self.assertIn(" st=ok w=00000008 ", m.off())
        self.assertEqual(m.image(), self.img)

    def test_off_leaves_a_record_someone_else_changed(self) -> None:
        m = Machine(self.blob, self.img)
        m.on()
        m.mu.mem_write(REC31 + 95 * 4, struct.pack("<I", 900 << 6))
        self.assertIn("err=top_moved", m.off())
        self.assertEqual(m.record()[95], 900 << 6)

    def test_sony_ec_evaluator_unchanged_for_the_live_configuration(self) -> None:
        m = Machine(self.blob, self.img)
        stock = [m.sony_ec(q) for q in range(1024)]
        self.assertEqual(m.sony_ec(800), 798)  # QEMU PP8 live: input 800 -> 798
        m.on()
        self.assertEqual([m.sony_ec(q) for q in range(1024)], stock)
        m.off()

    def test_only_dev_mem_and_three_pages(self) -> None:
        m = Machine(self.blob, self.img)
        m.on()
        m.off()
        self.assertEqual({p for p, _f in m.opened}, {"/dev/mem", "/tmp_bt/mods/slog3_ext.log"})
        pages = {pa for pa, _prot in m.mapped}
        self.assertEqual(pages, {0x035C6000, (SLOT63 - VA2PA) & ~0xFFF, (REC31 - VA2PA) & ~0xFFF})
        self.assertTrue(all(prot == 1 for pa, prot in m.mapped if pa != (REC31 - VA2PA) & ~0xFFF))


class TestSLog3ExtMutation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("arm-linux-gnueabi-gcc") is None or shutil.which("bash") is None:
            raise unittest.SkipTest("arm-linux-gnueabi-gcc not available")
        cls.img = _retail()
        cls.tmp = tempfile.TemporaryDirectory()
        out = Path(cls.tmp.name) / "rec4"
        subprocess.run(["bash", str(BUILD_SCRIPT), str(out), "-DREC31_VA=0x63E3C9DCu"],
                       cwd=PROJECT_ROOT, check=True, capture_output=True)
        cls.blob = (out / "SLog3Ext.mod").read_bytes()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_wrong_record_address_writes_nothing(self) -> None:
        self.assertNotEqual(hashlib.sha256(self.blob).hexdigest(), MOD_SHA)
        m = Machine(self.blob, self.img)
        self.assertIn("err=slot", m.on())
        self.assertEqual(m.image(), self.img)


if __name__ == "__main__":
    unittest.main()
