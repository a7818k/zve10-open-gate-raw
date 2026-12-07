"""Offline Unicorn and byte-level verification for CamPig/CamCore ``v_step`` and Patch B wrap-around."""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

from a6400.avcam.og_patch_specs import (
    AVCAM_ORIL_BASE,
    AVCAM_PHYS_DELTA,
    FE_REC_0A_VA,
    FE_REC_19_VA,
    resolve_dd8f8d0c_path,
    verify_oril_dd8f8d0c,
)

# Pinned dd8f8d0c VAs
Q14_STEP_PHASE_VA = 0x635C8518
EXL_HELPER_BUILD_ALL_A_VA = 0x63CE28BC
PRINTF_STUB_VA = 0x6394EC5C

PATCH_B_V2_ASPECT_SITES = (
    (0x6376F4F2, "U16", struct.pack("<H", 0x2101), struct.pack("<H", 0x2100)),
    (0x63CE28AE, "U16", struct.pack("<H", 0x2101), struct.pack("<H", 0x2100)),
    (FE_REC_0A_VA + 0x2F0, "U32", struct.pack("<I", 1), struct.pack("<I", 0)),
    (FE_REC_19_VA + 0x2F0, "U32", struct.pack("<I", 1), struct.pack("<I", 0)),
)


def _setup_unicorn(image: bytes) -> Uc:
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(AVCAM_ORIL_BASE, (len(image) + 0xFFF) & ~0xFFF)
    uc.mem_write(AVCAM_ORIL_BASE, image)
    cpacr = uc.reg_read(UC_ARM_REG_C1_C0_2)
    uc.reg_write(UC_ARM_REG_C1_C0_2, cpacr | (0xF << 20))
    uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
    return uc


def _run_q14_step_phase(
    image: bytes, out_w: int, out_h: int, in_w: int, in_h: int
) -> tuple[int, int, int, int]:
    uc = _setup_unicorn(image)
    stack = 0x70000000
    data = 0x70010000
    uc.mem_map(stack, 0x10000)
    uc.mem_map(data, 0x1000)

    sp = stack + 0x8000
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_R0, out_w)
    uc.reg_write(UC_ARM_REG_R1, out_h)
    s_h = struct.unpack("<I", struct.pack("<f", 1.0 / in_w))[0]
    s_v = struct.unpack("<I", struct.pack("<f", 1.0 / in_h))[0]
    uc.reg_write(UC_ARM_REG_R2, s_h)
    uc.reg_write(UC_ARM_REG_R3, s_v)
    uc.mem_write(sp, struct.pack("<IIII", data, data + 4, data + 8, data + 12))

    stop = 0x7000F000
    uc.reg_write(UC_ARM_REG_LR, stop | 1)
    uc.emu_start(Q14_STEP_PHASE_VA | 1, stop, count=5000)
    return struct.unpack("<IIii", uc.mem_read(data, 16))


def _run_cd0ef0_shadow(
    image: bytes, in_w: int, in_h: int, out_w: int, out_h: int, cam_mode: int = 2
) -> tuple[int, tuple[int, ...], tuple[int, ...]]:
    uc = _setup_unicorn(image)
    stack = 0x70000000
    data = 0x70010000
    uc.mem_map(stack, 0x10000)
    uc.mem_map(data, 0x4000)

    r6 = data + 0x000
    uc.mem_write(r6 + 0x24, struct.pack("<I", in_w))
    uc.mem_write(r6 + 0x28, struct.pack("<I", 1))
    uc.mem_write(r6 + 0x44, struct.pack("<I", in_h))

    r7 = data + 0x100
    uc.mem_write(r7, struct.pack("<III", in_w, in_h, 0))

    out_sz = data + 0x200
    uc.mem_write(out_sz, struct.pack("<II", out_w, out_h))

    in_sz = data + 0x300
    uc.mem_write(in_sz + 0x20, struct.pack("<II", in_w, in_h))

    r3_ptr = data + 0x400
    shadow = data + 0x1000

    sp = stack + 0x8000
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.reg_write(UC_ARM_REG_R0, r6)
    uc.reg_write(UC_ARM_REG_R1, cam_mode)
    uc.reg_write(UC_ARM_REG_R2, r7)
    uc.reg_write(UC_ARM_REG_R3, r3_ptr)
    uc.mem_write(
        sp,
        struct.pack("<IIIIIIIIII", out_sz, 0, 0, 0, 0, 0, 0, in_sz, out_sz, shadow),
    )
    uc.mem_write(PRINTF_STUB_VA, struct.pack("<H", 0x4770))

    stop = 0x7000F000
    uc.reg_write(UC_ARM_REG_LR, stop | 1)
    uc.emu_start(EXL_HELPER_BUILD_ALL_A_VA | 1, stop, count=50000)
    ret = uc.reg_read(UC_ARM_REG_R0)
    d_blk = struct.unpack_from("<19I", uc.mem_read(shadow + 0x3D8, 19 * 4))
    c_blk = struct.unpack_from("<10I", uc.mem_read(shadow + 0x340, 10 * 4))
    return ret, d_blk, c_blk


class TestOgCampigVstep(unittest.TestCase):
    """Verify CamPig/CamCore v_step math, [r5, #0x1b8] propagation, and dd8f8d0c aspect sites."""

    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.image = resolve_dd8f8d0c_path().read_bytes()
        except FileNotFoundError as exc:
            raise unittest.SkipTest(str(exc)) from exc
        verify_oril_dd8f8d0c(cls.image)

    def test_dd8f8d0c_stock_bytes_at_aspect_sites(self) -> None:
        for va, kind, stock, patched in PATCH_B_V2_ASPECT_SITES:
            off = va - AVCAM_ORIL_BASE
            pa = va - AVCAM_PHYS_DELTA
            self.assertGreater(pa, 0)
            self.assertEqual(self.image[off : off + len(stock)], stock, f"{va:#x} ({kind})")
            self.assertNotEqual(stock, patched)

    def test_unicorn_vstep_stock_vs_fullgate_4k(self) -> None:
        h_st, v_st, hp_st, vp_st = _run_q14_step_phase(self.image, 3840, 2160, 6000, 3376)
        h_pt, v_pt, hp_pt, vp_pt = _run_q14_step_phase(self.image, 3840, 2160, 6000, 4000)

        self.assertEqual((h_st, v_st, hp_st, vp_st), (25600, 25607, 4608, 4611))
        self.assertEqual((h_pt, v_pt, hp_pt, vp_pt), (25600, 30340, 4608, 6978))
        self.assertAlmostEqual(v_pt / v_st, 4000 / 3376, places=4)

    def test_unicorn_cd0ef0_r5_1b8_propagation(self) -> None:
        ret_st, d_st, c_st = _run_cd0ef0_shadow(self.image, 2000, 3376, 1920, 1080)
        ret_pt, d_pt, c_pt = _run_cd0ef0_shadow(self.image, 2000, 4000, 1920, 1080)

        self.assertEqual(ret_st, 1)
        self.assertEqual(ret_pt, 1)
        # CamCore +0x150D0 (shadow +0x414) upper 16 bits reflect [r5, #0x1b8] (3437 -> 4061)
        self.assertEqual((d_st[15] >> 16) + 624, d_pt[15] >> 16)
        # CamPig +0x00C20 (shadow +0x340) lower 16 bits reflect [r5, #0x1b8] + 3 (3379 -> 4003)
        self.assertEqual((c_st[0] & 0xFFFF) + 624, c_pt[0] & 0xFFFF)


if __name__ == "__main__":
    unittest.main()
