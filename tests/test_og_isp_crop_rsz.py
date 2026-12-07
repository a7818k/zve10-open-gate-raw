"""Unit tests and bounded Unicorn/byte-level verification for ``og_isp_crop_rsz``."""
from __future__ import annotations

import hashlib
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[1] / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from a6400.avcam.og_isp_crop_rsz import (
    CAMCORE_MAX_HSIZ_NR,
    CAM_PIG_CORE_MMIO_TABLES,
    EC_ASPECT_BOUNDS,
    IMAGER_ASPECT_RATIOS,
    calc_exl_crop,
    calc_q14_resizer_step_phase,
    calc_q16_q17_crop_step,
    calc_rsz_window,
    solve_isp_crop_rsz_geometry,
    validate_ec_waku,
)

ORIL_BASE = 0x635C6000
EXPECTED_AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"


def _find_avcam_bin() -> Path | None:
    rel = Path("artifacts/qemu-a6400/capture-20261117/run/av-cam.bin")
    repo_root = Path(__file__).resolve().parents[1]
    cand = repo_root / rel
    if cand.is_file():
        return cand
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--git-common-dir"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        main_root = Path(out).resolve().parent
        cand2 = main_root / rel
        if cand2.is_file():
            return cand2
    except Exception:
        pass
    return None


class TestOgIspCropRszModel(unittest.TestCase):
    """Clean-room unit tests for ISP crop, aspect, and resizer geometry."""

    def test_imager_aspect_ratios(self) -> None:
        self.assertEqual(IMAGER_ASPECT_RATIOS[0], (16, 9))
        self.assertEqual(IMAGER_ASPECT_RATIOS[1], (3, 2))
        self.assertEqual(IMAGER_ASPECT_RATIOS[4], (17, 9))
        self.assertEqual(IMAGER_ASPECT_RATIOS[6], (4, 3))

    def test_ec_waku_bounds(self) -> None:
        self.assertEqual(EC_ASPECT_BOUNDS[0], (320, 240))
        self.assertEqual(EC_ASPECT_BOUNDS[1], (352, 240))
        self.assertEqual(EC_ASPECT_BOUNDS[2], (384, 208))
        self.assertTrue(validate_ec_waku(1, 10, 350, 10, 230))
        self.assertFalse(validate_ec_waku(1, 10, 352, 10, 230))
        self.assertFalse(validate_ec_waku(2, 10, 300, 200, 200))

    def test_mmio_tables_structure(self) -> None:
        self.assertEqual(len(CAM_PIG_CORE_MMIO_TABLES), 13)
        for copy_fn, start_off, end_off, tbl_va, offsets in CAM_PIG_CORE_MMIO_TABLES:
            self.assertEqual((end_off - start_off) // 4, len(offsets))
            self.assertGreater(copy_fn, ORIL_BASE)
            self.assertGreater(tbl_va, ORIL_BASE)
            for off in offsets:
                self.assertTrue(
                    0x00300 <= off <= 0x03FFF or 0x12000 <= off <= 0x15FFF,
                    f"Unexpected MMIO offset 0x{off:05x}",
                )

    def test_3_2_to_1920x1080_anamorphic_mode10(self) -> None:
        sol = solve_isp_crop_rsz_geometry(1996, 1332, 1920, 1080, anamorphic_3_2=True)
        self.assertEqual((sol.crop_w, sol.crop_h), (1996, 1332))
        self.assertEqual((sol.crop_x_offset, sol.crop_y_offset), (0, 0))
        self.assertEqual(sol.pre_bin_h, 1)
        self.assertLessEqual(sol.rsz_in_w, CAMCORE_MAX_HSIZ_NR)
        self.assertTrue(sol.anamorphic)
        self.assertEqual((sol.par_num, sol.par_den), (27, 32))
        self.assertEqual(sol.q14.h_step_q14, 17032)
        self.assertEqual(sol.q14.v_step_q14, 20206)
        self.assertTrue(sol.h_window.valid)
        self.assertTrue(sol.v_window.valid)

    def test_3_2_to_1920x1080_anamorphic_6k_and_5k(self) -> None:
        # 6000x4000 full-gate 3:2 -> pre_bin_h = 3 (2000 <= 2240)
        sol6k = solve_isp_crop_rsz_geometry(6000, 4000, 1920, 1080, anamorphic_3_2=True)
        self.assertEqual((sol6k.crop_w, sol6k.crop_h), (6000, 4000))
        self.assertEqual(sol6k.pre_bin_h, 3)
        self.assertEqual((sol6k.rsz_in_w, sol6k.rsz_in_h), (2000, 4000))
        self.assertEqual((sol6k.par_num, sol6k.par_den), (27, 32))

        # 6000x3376 16:9 readout -> 5064x3376 3:2 horizontal crop
        sol5k = solve_isp_crop_rsz_geometry(6000, 3376, 1920, 1080, anamorphic_3_2=True)
        self.assertEqual((sol5k.crop_w, sol5k.crop_h), (5064, 3376))
        self.assertEqual(sol5k.crop_x_offset, 468)
        self.assertEqual(sol5k.crop_y_offset, 0)
        self.assertEqual(sol5k.pre_bin_h, 3)
        self.assertLessEqual(sol5k.rsz_in_w, CAMCORE_MAX_HSIZ_NR)

    def test_3_2_to_1920x1080_square_pixel_crop(self) -> None:
        sol = solve_isp_crop_rsz_geometry(6000, 4000, 1920, 1080, anamorphic_3_2=False)
        self.assertEqual((sol.crop_w, sol.crop_h), (6000, 3374))
        self.assertEqual(sol.crop_y_offset, 312)
        self.assertFalse(sol.anamorphic)
        self.assertEqual((sol.par_num, sol.par_den), (1, 1))


class TestOgIspCropRszFirmwareVerification(unittest.TestCase):
    """Byte-level and bounded Unicorn verification against ``av-cam.bin``."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.avcam_path = _find_avcam_bin()
        if cls.avcam_path is None:
            raise unittest.SkipTest("av-cam.bin not present in workspace")
        cls.data = cls.avcam_path.read_bytes()
        if hashlib.sha256(cls.data).hexdigest() != EXPECTED_AVCAM_SHA256:
            raise unittest.SkipTest("av-cam.bin SHA-256 mismatch")

    def test_mmio_tables_and_ec_bounds_bytes(self) -> None:
        for _, _, _, tbl_va, offsets in CAM_PIG_CORE_MMIO_TABLES:
            raw = struct.unpack_from(f"<{len(offsets)}I", self.data, tbl_va - ORIL_BASE)
            self.assertEqual(raw, offsets, f"MMIO table mismatch at 0x{tbl_va:08x}")

        for aspect_id, va in ((0, 0x63E7CF48), (1, 0x63E7CF4C), (2, 0x63E7CE84)):
            w, h = struct.unpack_from("<2H", self.data, va - ORIL_BASE)
            self.assertEqual((w, h), EC_ASPECT_BOUNDS[aspect_id])

    def test_unicorn_parity_q14_rsz_crop(self) -> None:
        from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
        from unicorn.arm_const import (
            UC_ARM_REG_FPEXC,
            UC_ARM_REG_LR,
            UC_ARM_REG_R0,
            UC_ARM_REG_R1,
            UC_ARM_REG_R2,
            UC_ARM_REG_R3,
            UC_ARM_REG_SP,
        )

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(ORIL_BASE, 0x01400000)
        uc.mem_write(ORIL_BASE, self.data)
        uc.mem_write(0x6393FF0C, b"\x70\x47")  # stub logger bx lr
        scratch = 0x70000000
        uc.mem_map(scratch, 0x00100000)
        uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        sentinel = ORIL_BASE + 0x100
        sp = scratch + 0x80000
        buf = scratch + 0x10000

        # 1. Verify 0x635c8518 + 0x6375f740 for 1996x1332 -> 1920x1080 & 1620x1080
        for in_w, in_h, out_w, out_h in ((1996, 1332, 1920, 1080), (1996, 1332, 1620, 1080)):
            uc.mem_write(sp, struct.pack("<4I", buf, buf + 4, buf + 8, buf + 12))
            uc.reg_write(UC_ARM_REG_R0, out_w)
            uc.reg_write(UC_ARM_REG_R1, out_h)
            uc.reg_write(UC_ARM_REG_R2, struct.unpack("<I", struct.pack("<f", 1.0 / in_w))[0])
            uc.reg_write(UC_ARM_REG_R3, struct.unpack("<I", struct.pack("<f", 1.0 / in_h))[0])
            uc.reg_write(UC_ARM_REG_SP, sp)
            uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
            uc.emu_start(0x635C8518 | 1, sentinel, count=5000)
            h_step, v_step, h_ph, v_ph = struct.unpack("<2I2i", uc.mem_read(buf, 16))
            py_q14 = calc_q14_resizer_step_phase(out_w, out_h, 1.0 / in_w, 1.0 / in_h)
            self.assertEqual((h_step, v_step, h_ph, v_ph), (
                py_q14.h_step_q14, py_q14.v_step_q14, py_q14.h_phase_q14, py_q14.v_phase_q14
            ))

            # 0x6375f740 on horizontal axis (r0=start_out=0, r1=out_w)
            uc.mem_write(sp, struct.pack("<6I", h_step, in_w, buf, buf + 4, buf + 8, buf + 12))
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_R1, out_w)
            uc.reg_write(UC_ARM_REG_R2, 1)
            uc.reg_write(UC_ARM_REG_R3, h_ph & 0xFFFFFFFF)
            uc.reg_write(UC_ARM_REG_SP, sp)
            uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
            uc.emu_start(0x6375F740 | 1, sentinel, count=5000)
            rv = uc.reg_read(UC_ARM_REG_R0)
            rem, start, init_ph, span = struct.unpack("<4I", uc.mem_read(buf, 16))
            py_win = calc_rsz_window(out_w, 0, 1, h_ph, h_step, in_w)
            self.assertEqual((bool(rv), rem, start, init_ph, span), (
                py_win.valid, py_win.phase_rem, py_win.start_px, py_win.init_phase_q14, py_win.span_px
            ))

        # 2. Verify 0x6375f464
        for in_w, in_h, out_w, out_h, denom in ((6000, 4000, 0, 2, 50), (1996, 1332, 0, 2, 50)):
            uc.mem_write(sp, struct.pack("<5I", denom, buf, buf + 4, buf + 8, buf + 12))
            uc.reg_write(UC_ARM_REG_R0, in_w)
            uc.reg_write(UC_ARM_REG_R1, in_h)
            uc.reg_write(UC_ARM_REG_R2, out_w)
            uc.reg_write(UC_ARM_REG_R3, out_h)
            uc.reg_write(UC_ARM_REG_SP, sp)
            uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
            uc.emu_start(0x6375F464 | 1, sentinel, count=5000)
            rv = uc.reg_read(UC_ARM_REG_R0)
            outs = struct.unpack("<4I", uc.mem_read(buf, 16))
            py_q16 = calc_q16_q17_crop_step(in_w, in_h, out_w, out_h, denom)
            self.assertEqual((bool(rv), *outs), (
                py_q16.valid, py_q16.h_step, py_q16.h_phase, py_q16.v_step, py_q16.v_phase
            ))

        # 3. Verify ExlHelper_CalcCrop (0x63cd0866)
        for cam_mode, aspect in ((0, 0), (0, 1), (3, 0), (3, 1), (6, 0), (10, 0)):
            uc.mem_write(buf, b"\x00" * 32)
            uc.mem_write(sp, struct.pack("<I", buf))
            uc.reg_write(UC_ARM_REG_R0, cam_mode)
            uc.reg_write(UC_ARM_REG_R1, aspect)
            uc.reg_write(UC_ARM_REG_R2, 100)
            uc.reg_write(UC_ARM_REG_R3, 100)
            uc.reg_write(UC_ARM_REG_SP, sp)
            uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
            uc.emu_start(0x63CD0866 | 1, sentinel, count=5000)
            regs = struct.unpack("<8I", uc.mem_read(buf, 32))
            py_exl = calc_exl_crop(cam_mode, aspect, 100, 100)
            self.assertEqual(regs, py_exl.regs)


if __name__ == "__main__":
    unittest.main()
