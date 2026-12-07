"""Cortex-A5 Thumb Unicorn tests for BitrateBoost.mod (ILCE-6400 FW 2.00 public updater, 8.2.5.7).

Covers:
1. SMOD v2 + SMNU packaging of ``mods/ilce_6400_8257/BitrateBoost.mod`` (always runs).
2. A synthetic av-cam image holding only the ORIL header and the eight stock
   ``config_start_param_avc`` rows: every option combination writes the expected words and
   OFF restores the image byte for byte; wrong build and foreign words write nothing
   (always runs).
3. Real-firmware end-to-end on the retail ``av-cam.bin`` (skipped unless it is unpacked under
   ``firmware/extracted_a6400/``): the compiled mod runs through emulated ``/dev/mem``
   syscalls, then Sony's unmodified code runs on the same memory:
     * row lookup            0x639C8AF8 .. 0x639C8D0E
     * start-param packing   0x639C8258 .. 0x639C83CE
     * open-complete builder 0x639C9544 .. return
     * QoS setter 0x63D5701E and QoS update 0x639C9FC4 .. return
   for all 48 option combinations (HD x 4K tier x slices x GOP), with byte-exact restore of the
   whole image on OFF; MParam/NParam/NdParam are read from Sony's start message.
4. Mutation: packages rebuilt with a wrong table address must be rejected (skipped unless
   ``arm-linux-gnueabi-gcc`` is available).
"""
from __future__ import annotations

import hashlib
import itertools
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

MOD_PATH = PROJECT_ROOT / "mods/ilce_6400_8257/BitrateBoost.mod"
MOD_SHA = "04813cd26ed7a47d0accc7cf33eebdc0f3aa94f84514aa7982723cbacb5573a8"
BUILD_SCRIPT = PROJECT_ROOT / "mods/bitrate_boost/build_wsl.sh"
AVCAM_PATH = (
    PROJECT_ROOT
    / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
)
AVCAM_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

B = 0x635C6000  # ORIL load VA; PA = VA - 0x60000000
VA2PA = 0x60000000
TABLE = 0x63E24648  # config_start_param_avc row 0
STRIDE = 0x64
TABLE_ROWS = 148

MOD_BASE = 0x40AB3000
STOP = 0x3F000000
STACK = 0x20000000
OBJ = 0x21000000
OUT = 0x21100000
REQ = 0x21180000  # inside the OUT mapping
QOS_MSG = 0x211C0000  # inside the OUT mapping

FN_LOOKUP, FN_LOOKUP_END = 0x639C8AF8, 0x639C8D0E
FN_START_SEG, FN_START_SEG_END = 0x639C8258, 0x639C83CE
FN_OPENCOMP = 0x639C9544
FN_QOS = 0x639C9FC4
FN_QOS_SET = 0x63D5701E
FN_COPY = 0x63AB8098  # blx target used as memcpy(dst, src, n) by the lookup
STUBS = {
    0x63D5676A: 1,  # stream type is AVC
    0x63D5679C: 0,  # is HEVC
    0x63D56752: 0,  # is MPEG-2
    0x63D56938: 0,
    0x639D3D68: 0,  # log context
    0x63D5AD58: 0,  # logger
}

HD_MODES = ((10, 0), (11, 1), (12, 2), (13, 3), (14, 5))  # (row, frame-rate enum), quality 13
K4_MODES = ((0, 2), (1, 3), (4, 5))  # quality 11
HD_LEVEL_STOCK = {10: 0x2A, 11: 0x2A, 12: 0x29, 13: 0x29, 14: 0x29}
HD_PROF_STOCK = {10: 0x012A6401, 11: 0x012A6401, 12: 0x01296401, 13: 0x01296401, 14: 0x01296401}
HD_IDR_SL_STOCK = {10: 0x0400003C, 11: 0x04000030, 12: 0x0400001E, 13: 0x04000018, 14: 0x04000018}
K4_IDR_SL_STOCK = {0: 0x0800001E, 1: 0x08000018, 4: 0x08000018}
# (M, N, Nd) per row: stock, and N for the Short options (largest multiple of M <= N/2; Nd = 2N)
GOP_STOCK = {0: (3, 15, 30), 1: (3, 12, 24), 4: (3, 12, 24),
             10: (3, 30, 60), 11: (3, 24, 48), 12: (3, 15, 30), 13: (3, 12, 24), 14: (3, 12, 24)}
GOP_N_SHORT = {0: 6, 1: 6, 4: 6, 10: 15, 11: 12, 12: 6, 13: 6, 14: 6}


def _gop(row: int, gop: int) -> tuple[int, int, int]:
    if gop == 0:
        return GOP_STOCK[row]
    n = GOP_N_SHORT[row]
    return (1 if gop == 2 else 3), n, 2 * n

K4_EXPECT = {  # tier -> (target, peak/trace, cpb) in bit/s and bit
    0: (97_000_000, 99_999_744, 104_000_000),
    1: (145_499_968, 149_995_520, 155_999_744),
    2: (194_000_000, 199_999_488, 208_000_000),
    3: (232_800_000, 239_992_832, 249_600_000),
}
HD_EXPECT = {True: (97_000_000, 99_999_744, 104_000_000), False: (50_000_000, 59_998_208, 64_000_000)}
H264_HIGH_L51_VCL_MAXBR = 300_000_000  # 1.25 x 240,000 kbit/s
H264_HIGH_L51_VCL_MAXCPB = 300_000_000
# 5 HD rows x 8 words + 3 4K rows x 5 words
WORDS_RESTORED_BY_OFF = 55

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
    code = blob[68 : 68 + code_sz]
    sm_magic, cnt, bss_off, _r, cfg_off = struct.unpack_from("<IBBHI", blob, 68 + code_sz)
    assert sm_magic == 0x554E4D53
    return code, bss, on_off, off_off, cfg_off, flags, cnt, bss_off


def _rate(value: int, scale: int, shift: int) -> int:
    return (value + 1) << (scale + shift)


def _synthetic_image() -> bytes:
    """ORIL header plus the eight stock rows the mod reads; everything else zero."""
    size = (TABLE - B) + TABLE_ROWS * STRIDE
    img = bytearray(size)
    struct.pack_into("<III", img, 0, 0xEA00000A, 0x4C49524F, 4)
    struct.pack_into("<II", img, 0xB8, 0x644D3380, 0x000CEE64)
    for row, frame in HD_MODES:
        o = TABLE - B + row * STRIDE
        struct.pack_into("<II", img, o + 0x00, 4, 0x04380780)
        struct.pack_into("<I", img, o + 0x0C, frame)
        struct.pack_into("<I", img, o + 0x14, 13)
        m_, n_, _nd = GOP_STOCK[row]
        struct.pack_into("<HH", img, o + 0x1C, m_, n_)
        struct.pack_into("<II", img, o + 0x20, HD_IDR_SL_STOCK[row], HD_PROF_STOCK[row])
        struct.pack_into(
            "<6I", img, o + 0x34, 0, 0x000BEBC1, 6, 0x00003937, 4, 0x0003D08F
        )
    for row, frame in K4_MODES:
        o = TABLE - B + row * STRIDE
        struct.pack_into("<II", img, o + 0x00, 4, 0x08700F00)
        struct.pack_into("<I", img, o + 0x0C, frame)
        struct.pack_into("<I", img, o + 0x14, 11)
        m_, n_, _nd = GOP_STOCK[row]
        struct.pack_into("<HH", img, o + 0x1C, m_, n_)
        struct.pack_into("<I", img, o + 0x20, K4_IDR_SL_STOCK[row])
        struct.pack_into("<I", img, o + 0x24, 0x01336401)
        struct.pack_into(
            "<6I", img, o + 0x34, 0, 0x00172068, 7, 0x00002FAE, 5, 0x00031974
        )
    return bytes(img)


class Machine:
    """An av-cam image and the compiled mod in one Thumb Unicorn instance."""

    def __init__(self, mod_blob: bytes, image: bytes):
        self.code, self.bss, self.on_off, self.off_off, self.cfg_off, *_ = _mod_parts(mod_blob)
        self.image_len = len(image)
        mu = self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        self.img_size = (len(image) + 0xFFF) & ~0xFFF
        mu.mem_map(B, self.img_size)
        mu.mem_write(B, image)
        mu.mem_map(MOD_BASE, (len(self.code) + self.bss + 0x1FFF) & ~0xFFF)
        mu.mem_write(MOD_BASE, self.code)
        mu.mem_map(STOP, 0x1000)
        mu.mem_map(STACK, 0x100000)
        mu.mem_map(OBJ, 0x100000)
        mu.mem_map(OUT, 0x100000)
        self.log = b""
        self.fds: dict[int, str] = {}
        self.next_fd = 3
        mu.hook_add(uc.UC_HOOK_INTR, self._svc)
        self._stuck_pending: list[tuple[int, bytes]] = []

    def stick_word(self, va: int) -> None:
        """Make one table word refuse writes: every store to it is undone before the next instruction."""
        mu = self.mu

        def on_write(m, _access, addr, size, _value, _ud):
            if addr <= va < addr + size or va <= addr < va + 4:
                self._stuck_pending.append((va, bytes(m.mem_read(va, 4))))

        def revert(m, _addr, _size, _ud):
            while self._stuck_pending:
                at, old = self._stuck_pending.pop()
                m.mem_write(at, old)

        mu.hook_add(uc.UC_HOOK_MEM_WRITE, on_write, begin=va - 3, end=va + 3)
        mu.hook_add(uc.UC_HOOK_CODE, revert, begin=MOD_BASE, end=MOD_BASE + len(self.code))
        mu.ctl_flush_tb()  # code translated before the hooks were added must see them

    # ---- mod side: emulated Linux syscalls ----
    def _svc(self, mu, _intno, _ud):
        nr = mu.reg_read(A.UC_ARM_REG_R7)
        a = [
            mu.reg_read(r)
            for r in (A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2,
                      A.UC_ARM_REG_R3, A.UC_ARM_REG_R4, A.UC_ARM_REG_R5)
        ]
        ret = 0
        if nr == 5:  # open
            path = bytes(mu.mem_read(a[0], 64)).split(b"\0")[0].decode()
            if path in ("/dev/mem", "/tmp_bt/mods/bitrate_boost.log"):
                ret = self.next_fd
                self.fds[ret] = path
                self.next_fd += 1
            else:
                ret = -2
        elif nr == 4:  # write
            if self.fds.get(a[0]) == "/tmp_bt/mods/bitrate_boost.log":
                self.log += bytes(mu.mem_read(a[1], a[2]))
            ret = a[2]
        elif nr == 6:  # close
            self.fds.pop(a[0], None)
        elif nr == 192:  # mmap2(/dev/mem, pgoff)
            if self.fds.get(a[4]) != "/dev/mem":
                raise AssertionError("mmap2 on something other than /dev/mem")
            va = (a[5] << 12) + VA2PA
            ret = va if B <= va < B + self.img_size else -22
        elif nr == 91:  # munmap
            ret = 0
        else:
            raise AssertionError(f"unexpected syscall {nr}")
        mu.reg_write(A.UC_ARM_REG_R0, ret & 0xFFFFFFFF)

    def set_cfg(self, hd: int, tier: int, sl: int, gop: int = 0) -> None:
        self.mu.mem_write(MOD_BASE + len(self.code) + 4, bytes([hd, tier, sl, gop]))

    def bss_state(self) -> dict:
        v = struct.unpack("<I8s10I", self.mu.mem_read(MOD_BASE + len(self.code), 52))
        keys = ("magic", "cfg", "active", "apply_count", "written", "unchanged",
                "err", "err_idx", "hd", "k4", "sl", "gop")
        return dict(zip(keys, v))

    def _call_mod(self, off: int, reason: int) -> str:
        before = len(self.log)
        mu = self.mu
        mu.reg_write(A.UC_ARM_REG_R0, reason)
        mu.reg_write(A.UC_ARM_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        mu.emu_start((MOD_BASE + off) | 1, STOP, count=2_000_000)
        assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        return self.log[before:].decode()

    def on(self) -> str:
        return self._call_mod(self.on_off, 1)

    def off(self) -> str:
        return self._call_mod(self.off_off, 0)

    def cfg(self) -> str:
        return self._call_mod(self.cfg_off, 2)

    def image(self) -> bytes:
        return bytes(self.mu.mem_read(B, self.image_len))

    def r32(self, va: int) -> int:
        return struct.unpack("<I", self.mu.mem_read(va, 4))[0]

    def row_rates(self, row: int) -> tuple[int, int, int]:
        base = TABLE + row * STRIDE
        w = struct.unpack("<6I", self.mu.mem_read(base + 0x34, 24))
        return _rate(w[1], w[0], 6), _rate(w[3], w[2], 6), _rate(w[5], w[4], 4)

    # ---- Sony side: unmodified firmware code on the same memory ----
    def _sony(self, start: int, end: int, regs: dict, count: int = 400_000) -> None:
        mu = self.mu

        def hook(m, addr, _size, _ud):
            if addr in STUBS:
                m.reg_write(A.UC_ARM_REG_R0, STUBS[addr])
                m.reg_write(A.UC_ARM_REG_PC, m.reg_read(A.UC_ARM_REG_LR))
            elif addr == FN_COPY:
                dst, src, n = (m.reg_read(r) for r in (A.UC_ARM_REG_R0, A.UC_ARM_REG_R1, A.UC_ARM_REG_R2))
                m.mem_write(dst, bytes(m.mem_read(src, n)))
                m.reg_write(A.UC_ARM_REG_PC, m.reg_read(A.UC_ARM_REG_LR))

        h = mu.hook_add(uc.UC_HOOK_CODE, hook)
        try:
            for r, v in regs.items():
                mu.reg_write(r, v)
            mu.reg_write(A.UC_ARM_REG_SP, STACK + 0x80000)
            mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(start | 1, end, count=count)
            assert mu.reg_read(A.UC_ARM_REG_PC) == end, hex(mu.reg_read(A.UC_ARM_REG_PC))
        finally:
            mu.hook_del(h)

    def sony_record_start(self, w: int, h: int, fr: int, quality: int) -> dict:
        """Lookup + start-param packing + open-complete for one record mode, Sony code only."""
        mu = self.mu
        mu.mem_write(OBJ, b"\0" * 0x10000)
        mu.mem_write(OUT, b"\0" * 0x1000)
        req = bytearray(0x88)  # copied by Sony to obj+0x6E4
        struct.pack_into("<HH", req, 0x08, w, h)
        struct.pack_into("<I", req, 0x14, 4)  # stream type XAVC S
        struct.pack_into("<i", req, 0x18, -1)  # rec format id: any
        struct.pack_into("<I", req, 0x1C, 0)  # progressive
        struct.pack_into("<I", req, 0x20, fr)  # frame-rate enum
        struct.pack_into("<I", req, 0x34, quality)  # quality enum
        mu.mem_write(REQ, bytes(req))
        self._sony(FN_LOOKUP, FN_LOOKUP_END, {A.UC_ARM_REG_R0: OBJ, A.UC_ARM_REG_R1: REQ})
        row = self.r32(OBJ + 0x7E0)
        mu.mem_write(OBJ + 0x78C, struct.pack("<I", 2))
        self._sony(FN_START_SEG, FN_START_SEG_END, {A.UC_ARM_REG_R5: OBJ, A.UC_ARM_REG_R4: OUT})
        st = bytes(mu.mem_read(OUT, 0x100))
        packed = struct.unpack_from("<3I", st, 0xAC)
        tgt, peak, cpb = [((x >> 8) + 1) << (k + (x & 0xFF)) for x, k in zip(packed, (6, 6, 4))]
        oc = OUT + 0x800
        self._sony(FN_OPENCOMP, STOP, {A.UC_ARM_REG_R0: OBJ, A.UC_ARM_REG_R1: oc})
        trace, target, cpb_oc = struct.unpack("<3Q", mu.mem_read(oc + 0x18, 24))
        return {
            "row": row, "start_target": tgt, "start_peak": peak, "start_cpb": cpb,
            "profile": st[0x9F], "level": st[0xA0], "slices": st[0x9D], "M": st[0x94],
            "N": struct.unpack_from("<H", st, 0x98)[0], "Nd": struct.unpack_from("<H", st, 0x9A)[0],
            "trace": trace, "target": target, "cpb": cpb_oc,
        }

    def sony_qos(self, qos_set_msg: bytes | None) -> int:
        """Run Sony's QoS setter (optional) and QoS update; return the override target or 0."""
        mu = self.mu
        qos = OBJ + 0xE8A0
        mu.mem_write(qos, b"\0" * 0x100)
        mu.mem_write(QOS_MSG, b"\0" * 0x400)
        if qos_set_msg is not None:
            mu.mem_write(QOS_MSG + 0x200, qos_set_msg)
            self._sony(FN_QOS_SET, STOP, {A.UC_ARM_REG_R0: qos, A.UC_ARM_REG_R1: QOS_MSG + 0x200})
        self._sony(FN_QOS, STOP, {A.UC_ARM_REG_R0: qos, A.UC_ARM_REG_R1: 0,
                                  A.UC_ARM_REG_R2: QOS_MSG + 0x100, A.UC_ARM_REG_R3: QOS_MSG})
        flags, = struct.unpack("<I", mu.mem_read(QOS_MSG, 4))
        word, = struct.unpack("<I", mu.mem_read(QOS_MSG + 0x18, 4))
        if not flags & 0x80:
            return 0
        return ((word >> 8) + 1) << (6 + (word & 0xFF))


def _qos_msg(target: int, trace: int) -> bytes:
    m = bytearray(0x40)
    m[4] = 1  # is_valid_target_bit_rate
    struct.pack_into("<I", m, 8, target)
    m[6] = 1  # is_valid_trace_bit_rate
    struct.pack_into("<I", m, 0x10, trace)
    return bytes(m)


def _row_gop(m: Machine, row: int) -> tuple[int, int, int]:
    base = TABLE + row * STRIDE
    mm, _pad, n, nd = struct.unpack("<BBHH", m.mu.mem_read(base + 0x1C, 6))
    return mm, n, nd


def _check_table(t: unittest.TestCase, m: Machine, hd: bool, tier: int, sl8: bool, gop: int = 0) -> None:
    """Row words only (no Sony code): decoded rates, level, slices and GOP."""
    for row, _fr in HD_MODES:
        t.assertEqual(m.row_rates(row), HD_EXPECT[hd], f"HD row {row}")
        prof = m.r32(TABLE + row * STRIDE + 0x24)
        t.assertEqual((prof >> 16) & 0xFF, 0x33 if hd else HD_LEVEL_STOCK[row])
        t.assertEqual(m.r32(TABLE + row * STRIDE + 0x20) >> 24, 8 if sl8 else 4)
        t.assertEqual(_row_gop(m, row), _gop(row, gop), f"HD row {row} GOP")
    for row, _fr in K4_MODES:
        t.assertEqual(m.row_rates(row), K4_EXPECT[tier], f"4K row {row}")
        t.assertEqual(m.r32(TABLE + row * STRIDE + 0x20) >> 24, 8)
        t.assertEqual(_row_gop(m, row), _gop(row, gop), f"4K row {row} GOP")


def _check_sony(t: unittest.TestCase, m: Machine, hd: bool, tier: int, sl8: bool, gop: int = 0) -> None:
    """Sony's lookup, start-param packing and open-complete on the patched memory."""
    for row, fr in HD_MODES:
        r = m.sony_record_start(1920, 1080, fr, 13)
        t.assertEqual(r["row"], TABLE + row * STRIDE)
        exp = HD_EXPECT[hd]
        t.assertEqual((r["start_target"], r["start_peak"], r["start_cpb"]), exp, f"HD row {row} start msg")
        t.assertEqual((r["target"], r["trace"], r["cpb"]), exp, f"HD row {row} open-complete")
        t.assertEqual(r["level"], 0x33 if hd else HD_LEVEL_STOCK[row])
        t.assertEqual(r["profile"], 100)
        t.assertEqual(r["slices"], 8 if sl8 else 4)
        t.assertEqual((r["M"], r["N"], r["Nd"]), _gop(row, gop), f"HD row {row} start msg GOP")
    for row, fr in K4_MODES:
        r = m.sony_record_start(3840, 2160, fr, 11)
        t.assertEqual(r["row"], TABLE + row * STRIDE)
        exp = K4_EXPECT[tier]
        t.assertEqual((r["start_target"], r["start_peak"], r["start_cpb"]), exp, f"4K row {row} start msg")
        t.assertEqual((r["target"], r["trace"], r["cpb"]), exp, f"4K row {row} open-complete")
        t.assertEqual((r["level"], r["slices"]), (0x33, 8))
        t.assertEqual((r["M"], r["N"], r["Nd"]), _gop(row, gop), f"4K row {row} start msg GOP")
        t.assertLessEqual(r["trace"], H264_HIGH_L51_VCL_MAXBR)
        t.assertLessEqual(r["cpb"], H264_HIGH_L51_VCL_MAXCPB)


def _table_slice(img: bytes) -> slice:
    return slice(TABLE - B, TABLE - B + TABLE_ROWS * STRIDE)


class TestBitrateBoostPackaging(unittest.TestCase):
    def test_smod_header_and_smnu_trailer(self) -> None:
        blob = MOD_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(blob).hexdigest(), MOD_SHA)
        info = parse_smod(blob, MOD_PATH.name).to_dict()
        self.assertEqual((info["version"], info["name"], info["hook_count"]), (2, "Bitrate Boost", 0))
        self.assertFalse(info["has_reloc"])
        code, bss, on_off, off_off, cfg_off, flags, cnt, bss_off = _mod_parts(blob)
        self.assertEqual((len(code), bss, cnt, bss_off), (3860, 64, 4, 4))
        self.assertTrue(flags & 0x20)  # SMOD_V2_FLAG_SUBMENU
        self.assertTrue(on_off & 1 and off_off & 1 and cfg_off & 1)  # Thumb entry points
        for label in (b"HD 24-60p", b"4K 24-30p", b"HD Slices", b"100 Mbps", b"Stock 50 Mbps",
                      b"Stock 100 Mbps", b"150 Mbps", b"200 Mbps", b"240 Mbps", b"Stock (4)", b"8 (as 120p)",
                      b"GOP", b"Short", b"Short no-B"):
            self.assertIn(label, blob)


class TestBitrateBoostSyntheticTable(unittest.TestCase):
    """The mod alone on a constructed image: runs without firmware."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.blob = MOD_PATH.read_bytes()
        cls.img = _synthetic_image()

    def test_all_configs_then_restore(self) -> None:
        for hd_c, tier, sl_c, gop in itertools.product((0, 1), range(4), (0, 1), range(3)):
            with self.subTest(hd=hd_c, tier=tier, sl=sl_c, gop=gop):
                m = Machine(self.blob, self.img)
                m.set_cfg(hd_c, tier, sl_c, gop)
                log = m.on()
                self.assertIn(" st=ok ", log, log)
                self.assertIn(f" gop={gop} ", log, log)
                hd = hd_c == 0
                sl8 = hd and sl_c == 1
                _check_table(self, m, hd, tier, sl8, gop)
                st = m.bss_state()
                self.assertEqual((st["active"], st["err"], st["hd"], st["k4"], st["sl"], st["gop"]),
                                 (1, 0, int(hd), tier, int(sl8), gop))
                self.assertEqual(st["written"] + st["unchanged"], WORDS_RESTORED_BY_OFF)
                self.assertIn(" st=ok ", m.off())
                self.assertEqual(m.image(), self.img)

    def test_out_of_range_gop_cfg_is_stock(self) -> None:
        m = Machine(self.blob, self.img)
        m.set_cfg(1, 0, 0, 7)
        self.assertIn(" gop=0 ", m.on())
        self.assertEqual(m.image(), self.img)

    def test_off_on_stock_writes_nothing(self) -> None:
        m = Machine(self.blob, self.img)
        self.assertIn("st=ok w=0 ", m.off())
        self.assertEqual(m.image(), self.img)

    def test_wrong_build_header(self) -> None:
        img = bytearray(self.img)
        struct.pack_into("<I", img, 0xB8, 0x644F1000)  # captured 8.2.6.0 header
        m = Machine(self.blob, bytes(img))
        m.set_cfg(0, 3, 1)
        self.assertIn("err=oril_hdr", m.on())
        self.assertEqual(m.image(), bytes(img))
        self.assertEqual(m.bss_state()["err"], 2)

    def test_foreign_word_blocks_all_writes(self) -> None:
        for row, off in ((4, 0x48), (14, 0x24), (10, 0x00), (0, 0x3C), (12, 0x1C), (1, 0x20)):
            with self.subTest(row=row, off=off):
                img = bytearray(self.img)
                struct.pack_into("<I", img, TABLE - B + row * STRIDE + off, 0x12345678)
                m = Machine(self.blob, bytes(img))
                m.set_cfg(0, 2, 1, 1)
                self.assertIn("err=preflight", m.on())
                self.assertEqual(m.image(), bytes(img))
                self.assertIn("err=preflight", m.off())
                self.assertEqual(m.image(), bytes(img))


    def test_rollback_continues_past_a_failed_restore_write(self) -> None:
        """A word that refuses writes fails the apply and its own restore; every other word is still restored."""
        m = Machine(self.blob, self.img)
        m.set_cfg(0, 3, 1, 1)  # HD 100M, 4K 240, 8 slices, short GOP
        self.assertIn(" st=ok ", m.on())
        stuck = TABLE + 10 * STRIDE + 0x1C  # row 10 (HD 59.94p) M/N word, 8th write of the loop
        boosted = m.r32(stuck)
        self.assertNotEqual(boosted, GOP_STOCK[10][0] | GOP_STOCK[10][1] << 16)
        m.stick_word(stuck)
        m.set_cfg(0, 2, 1, 0)  # GOP back to stock: the apply must write the stuck word and fail
        log = m.cfg()
        img = bytearray(m.image())
        o = stuck - B
        self.assertEqual(bytes(img[o : o + 4]), struct.pack("<I", boosted))
        img[o : o + 4] = self.img[o : o + 4]
        self.assertEqual(bytes(img), self.img, "rows after the failed restore write were not restored: " + log)
        self.assertIn(" st=write_err rb=fail ", log, log)
        self.assertIn(" rbf=1 ", log, log)  # exactly one restore word failed ...
        self.assertIn(" rbat=08 ", log, log)  # ... the 8th of the write loop, row 10 M/N
        self.assertIn(" bad=1 ", log, log)  # the read-back of all 55 words finds that one only
        st = m.bss_state()
        self.assertEqual((st["err"], st["active"]), (6, 0))


class TestBitrateBoostRealFirmwareUnicorn(unittest.TestCase):
    """Retail av-cam.bin from Update_ILCE6400V200 (8.2.5.7) with Sony's own code."""

    @classmethod
    def setUpClass(cls) -> None:
        img = _retail_avcam()
        if img is None:
            raise unittest.SkipTest("Extracted ILCE-6400 retail 2.00 av-cam.bin not staged locally")
        if hashlib.sha256(img).hexdigest() != AVCAM_SHA:
            raise AssertionError("staged av-cam.bin is not the 8.2.5.7 retail image")
        cls.img = img
        cls.blob = MOD_PATH.read_bytes()

    def _assert_only_table_changed(self, m: Machine, max_bytes: int) -> None:
        cur = m.image()
        sl = _table_slice(cur)
        self.assertEqual(cur[: sl.start], self.img[: sl.start])
        self.assertEqual(cur[sl.stop :], self.img[sl.stop :])
        diff = sum(1 for a, b in zip(cur[sl], self.img[sl]) if a != b)
        self.assertLessEqual(diff, max_bytes)

    def test_stock_values_without_mod(self) -> None:
        m = Machine(self.blob, self.img)
        _check_sony(self, m, hd=False, tier=0, sl8=False)

    def test_all_configs_then_restore(self) -> None:
        count = 0
        for hd_c, tier, sl_c, gop in itertools.product((0, 1), range(4), (0, 1), range(3)):
            with self.subTest(hd=hd_c, tier=tier, sl=sl_c, gop=gop):
                m = Machine(self.blob, self.img)
                m.set_cfg(hd_c, tier, sl_c, gop)
                log = m.on()
                self.assertIn(" st=ok ", log, log)
                hd = hd_c == 0
                sl8 = hd and sl_c == 1
                _check_sony(self, m, hd=hd, tier=tier, sl8=sl8, gop=gop)
                st = m.bss_state()
                self.assertEqual((st["active"], st["err"], st["hd"], st["k4"], st["sl"], st["gop"]),
                                 (1, 0, int(hd), tier, int(sl8), gop))
                self._assert_only_table_changed(m, WORDS_RESTORED_BY_OFF * 4)
                self.assertIn(" st=ok ", m.off())
                self.assertEqual(m.image(), self.img, f"restore failed for cfg {hd_c}{tier}{sl_c}{gop}")
                count += 1
        _check_sony(self, Machine(self.blob, self.img), hd=False, tier=0, sl8=False)
        self.assertEqual(count, 48)

    def test_cfg_change_while_on_and_off(self) -> None:
        m = Machine(self.blob, self.img)
        m.set_cfg(0, 1, 0)
        m.on()
        _check_sony(self, m, hd=True, tier=1, sl8=False)
        m.set_cfg(1, 3, 1)
        self.assertIn("BB_ON rsn=2", m.cfg())
        _check_sony(self, m, hd=False, tier=3, sl8=False)
        m.set_cfg(0, 2, 1)
        m.cfg()
        _check_sony(self, m, hd=True, tier=2, sl8=True)
        m.set_cfg(0, 2, 1, 2)
        self.assertIn(" gop=2 ", m.cfg())
        _check_sony(self, m, hd=True, tier=2, sl8=True, gop=2)
        m.set_cfg(1, 0, 0, 1)
        m.cfg()
        _check_sony(self, m, hd=False, tier=0, sl8=False, gop=1)
        m.off()
        self.assertEqual(m.image(), self.img)
        self.assertEqual(m.cfg(), "")  # an option change while OFF does nothing
        self.assertEqual(m.image(), self.img)

    def test_on_twice_is_idempotent(self) -> None:
        m = Machine(self.blob, self.img)
        m.set_cfg(0, 2, 0)
        m.on()
        img1 = m.image()
        self.assertIn("st=ok w=0 ", m.on())
        self.assertEqual(m.image(), img1)

    def test_wrong_build_header(self) -> None:
        img = bytearray(self.img)
        struct.pack_into("<I", img, 0xB8, 0x644F1000)  # captured 8.2.6.0 header
        m = Machine(self.blob, bytes(img))
        m.set_cfg(0, 3, 1)
        self.assertIn("err=oril_hdr", m.on())
        self.assertEqual(m.image(), bytes(img))

    def test_foreign_word_blocks_all_writes(self) -> None:
        for row, off in ((4, 0x48), (14, 0x24), (10, 0x00), (0, 0x3C)):
            with self.subTest(row=row, off=off):
                img = bytearray(self.img)
                struct.pack_into("<I", img, TABLE - B + row * STRIDE + off, 0x12345678)
                m = Machine(self.blob, bytes(img))
                m.set_cfg(0, 2, 1)
                self.assertIn("err=preflight", m.on())
                self.assertEqual(m.image(), bytes(img))

    def test_qos_update_without_message_leaves_start_params(self) -> None:
        m = Machine(self.blob, self.img)
        self.assertEqual(m.sony_qos(None), 0)

    def test_qos_message_clamps_target_to_trace(self) -> None:
        """min(target, trace) at 0x639CA06C, only after a SET_QOS_PARAM message."""
        m = Machine(self.blob, self.img)
        self.assertEqual(m.sony_qos(_qos_msg(200_000_000, 99_999_744)), 99_999_744)
        self.assertEqual(m.sony_qos(_qos_msg(200_000_000, 200_000_000)), 200_000_000)
        self.assertEqual(m.sony_qos(_qos_msg(97_000_000, 99_999_744)), 97_000_000)


class TestBitrateBoostMutation(unittest.TestCase):
    """Packages rebuilt with a wrong table address must fail closed."""

    MUTANTS = (("plus4", 0x03E2464C), ("nextrow", 0x03E24648 + STRIDE))

    @classmethod
    def setUpClass(cls) -> None:
        if shutil.which("arm-linux-gnueabi-gcc") is None or shutil.which("bash") is None:
            raise unittest.SkipTest("arm-linux-gnueabi-gcc not available")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.blobs = {}
        for name, pa in cls.MUTANTS:
            out = Path(cls.tmp.name) / name
            subprocess.run(
                ["bash", str(BUILD_SCRIPT), str(out), f"-DBB_ROW_BASE_PA={pa:#010x}u"],
                cwd=PROJECT_ROOT, check=True, capture_output=True,
            )
            cls.blobs[name] = (out / "BitrateBoost.mod").read_bytes()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_wrong_address_builds_write_nothing(self) -> None:
        images = [("synthetic", _synthetic_image())]
        retail = _retail_avcam()
        if retail is not None:
            images.append(("retail", retail))
        for (name, blob), (img_name, img) in itertools.product(self.blobs.items(), images):
            with self.subTest(mutant=name, image=img_name):
                self.assertNotEqual(hashlib.sha256(blob).hexdigest(), MOD_SHA)
                m = Machine(blob, img)
                m.set_cfg(0, 2, 1)
                self.assertIn("err=preflight", m.on())
                self.assertEqual(m.image(), img)
                with self.assertRaises(AssertionError):
                    _check_table(self, m, hd=True, tier=2, sl8=True)
                if img_name == "retail":
                    with self.assertRaises(AssertionError):
                        _check_sony(self, m, hd=True, tier=2, sl8=True)


if __name__ == "__main__":
    unittest.main()
