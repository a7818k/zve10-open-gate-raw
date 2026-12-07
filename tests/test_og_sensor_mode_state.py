"""Unit tests and bounded Unicorn/byte-level verification for og_sensor_mode_state."""
from __future__ import annotations

import os
import struct
import unittest
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

from src.a6400.avcam.og_sensor_mode_state import (
    ADDRESS_PINS,
    AVCAM_ORIL_BASE,
    AVCAM_PHYS_DELTA,
    BSS_INDICATORS,
    FE_STOCK_MAX_V,
    IMX284_MODES,
    evaluate_fe_camout_boundary,
    extract_modes_from_image,
    mode_by_drive_key,
    mode_by_index,
    select_movie_drive_key,
    va_to_pa,
)

_MAIN_REPO_ARTIFACTS = Path(r"C:\Users\Administrator\Desktop\a6400 project\artifacts")
_LOCAL_ARTIFACTS = Path(__file__).resolve().parents[1] / "artifacts"


def _find_image(rel_path: str) -> Path | None:
    for root in (_LOCAL_ARTIFACTS, _MAIN_REPO_ARTIFACTS):
        cand = root / rel_path
        if cand.is_file():
            return cand
    return None


CAM_IMAGE_PATH = _find_image("hardware/av-cam-camera-original.bin")
MAP_IMAGE_PATH = _find_image("qemu-a6400/capture-20261117/run/av-cam.bin")


class TestSensorModeModel(unittest.TestCase):
    """Clean-room model unit tests."""

    def test_19_modes_complete_and_unique(self) -> None:
        self.assertEqual(len(IMX284_MODES), 19)
        indices = [m.index for m in IMX284_MODES]
        self.assertEqual(indices, list(range(19)))
        drive_keys = [m.drive_key for m in IMX284_MODES]
        self.assertEqual(len(set(drive_keys)), 19)
        for m in IMX284_MODES:
            self.assertIn(m.adc_bits, (11, 12, 14))
            self.assertIn(m.channels, (1, 2))
            self.assertTrue(0 <= m.reglist_col <= 12)
            self.assertIs(mode_by_index(m.index), m)
            self.assertIs(mode_by_drive_key(m.drive_key), m)
            self.assertIs(mode_by_drive_key(0x2000 | m.drive_key), m)

    def test_reg_0001_full_gate_vs_16_9_window(self) -> None:
        full_gate_cols = {m.reglist_col for m in IMX284_MODES if m.is_full_gate_3_2}
        win_16_9_cols = {m.reglist_col for m in IMX284_MODES if m.is_16_9_window}
        self.assertEqual(full_gate_cols, {3, 4, 8, 12})
        self.assertEqual(win_16_9_cols, {6, 7, 9, 10, 11})
        self.assertTrue(mode_by_index(10).is_full_gate_3_2)
        self.assertTrue(mode_by_index(16).is_16_9_window)
        self.assertTrue(mode_by_index(17).is_16_9_window)

    def test_movie_drive_key_dispatch(self) -> None:
        self.assertEqual(select_movie_drive_key(2, is_4k=True), 0x201F)
        self.assertEqual(select_movie_drive_key(2, is_4k=False), 0x2007)
        self.assertEqual(select_movie_drive_key(3, is_4k=True, pal_mode=True), 0x2089)
        self.assertEqual(select_movie_drive_key(3, is_4k=False, pal_mode=True), 0x2005)
        self.assertEqual(select_movie_drive_key(4, is_4k=True), 0x2013)
        self.assertEqual(select_movie_drive_key(4, is_4k=False), 0x2005)
        self.assertEqual(select_movie_drive_key(2, is_4k=True, open_gate_mode10=True), 0x2044)

    def test_bss_pa_translation(self) -> None:
        for bss in BSS_INDICATORS.values():
            self.assertEqual(bss.pa_dd8f8d0c, bss.va_dd8f8d0c - AVCAM_PHYS_DELTA)
            self.assertGreaterEqual(bss.pa_dd8f8d0c, 0x04000000)
        with self.assertRaises(ValueError):
            va_to_pa(0x1000)

    def test_fe_camout_boundary(self) -> None:
        stock = evaluate_fe_camout_boundary(FE_STOCK_MAX_V, reg_0001=0x41, dy=0)
        self.assertTrue(stock.within_stock_fe_envelope)
        self.assertFalse(stock.triggers_lost_camout_v)

        plus8 = evaluate_fe_camout_boundary(3453, reg_0001=0x41, dy=8)
        self.assertFalse(plus8.within_stock_fe_envelope)
        self.assertTrue(plus8.triggers_lost_camout_v)

        unguarded_6k = evaluate_fe_camout_boundary(4069, reg_0001=0x40, dy=624, s_ele_guarded=False)
        self.assertFalse(unguarded_6k.triggers_lost_camout_v)
        self.assertFalse(unguarded_6k.full_gate_6k_ready)

        ready_6k = evaluate_fe_camout_boundary(4069, reg_0001=0x40, dy=624, s_ele_guarded=True)
        self.assertTrue(ready_6k.full_gate_6k_ready)


@unittest.skipUnless(CAM_IMAGE_PATH and MAP_IMAGE_PATH, "av-cam.bin artifacts not present")
class TestAvcamBinaryAndUnicorn(unittest.TestCase):
    """Byte-level cross-build verification and bounded Unicorn execution."""

    cam_img: bytes
    map_img: bytes

    @classmethod
    def setUpClass(cls) -> None:
        assert CAM_IMAGE_PATH is not None and MAP_IMAGE_PATH is not None
        cls.cam_img = CAM_IMAGE_PATH.read_bytes()
        cls.map_img = MAP_IMAGE_PATH.read_bytes()

    def test_anchor_0x63905c9c_pinned_in_both_builds(self) -> None:
        pin = ADDRESS_PINS["anchor_movie_dk_dispatch"]
        assert pin.va_90d515cf is not None
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

        cam_off = pin.va_dd8f8d0c - AVCAM_ORIL_BASE
        map_off = pin.va_90d515cf - AVCAM_ORIL_BASE
        cam_insns = list(md.disasm(self.cam_img[cam_off : cam_off + 12], pin.va_dd8f8d0c))
        map_insns = list(md.disasm(self.map_img[map_off : map_off + 12], pin.va_90d515cf))

        self.assertEqual([(i.mnemonic, i.op_str) for i in cam_insns[:4]], [
            ("subs", "r2, r0, #2"),
            ("cmp", "r2, #3"),
            ("bhi", f"#0x{pin.va_dd8f8d0c + 0x4c:x}"),
            ("tbb", "[pc, r2]"),
        ])
        self.assertEqual([(i.mnemonic, i.op_str) for i in map_insns[:4]], [
            ("subs", "r2, r0, #2"),
            ("cmp", "r2, #3"),
            ("bhi", f"#0x{pin.va_90d515cf + 0x4c:x}"),
            ("tbb", "[pc, r2]"),
        ])

    def test_extract_all_19_modes_both_builds(self) -> None:
        cam_modes = extract_modes_from_image(self.cam_img, build="dd8f8d0c")
        map_modes = extract_modes_from_image(self.map_img, build="90d515cf")
        self.assertEqual(cam_modes, IMX284_MODES)
        self.assertEqual(map_modes, IMX284_MODES)

    def _run_reglist_apply_unicorn(self, mode_idx: int) -> dict[int, int]:
        """Execute REGLIST_APPLY_FN (0x6379D618) in dd8f8d0c via Unicorn."""
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        # Map 32 MiB covering 0x63500000..0x65500000 + stack 0x61000000..0x61010000
        uc.mem_map(0x63500000, 0x02000000)
        uc.mem_write(AVCAM_ORIL_BASE, self.cam_img)
        uc.mem_map(0x61000000, 0x10000)
        uc.reg_write(UC_ARM_REG_SP, 0x61008000)

        # Fake C_ImagerCtrl_IMX284 object at 0x61001000 with ntpal_flag (+0x254) = 0
        obj_va = 0x61001000
        uc.mem_write(obj_va + 0x254, b"\x00")
        stop_va = 0x6379D652
        uc.reg_write(UC_ARM_REG_R0, obj_va)
        uc.reg_write(UC_ARM_REG_R1, mode_idx)
        uc.reg_write(UC_ARM_REG_LR, stop_va | 1)

        fn_va = ADDRESS_PINS["reglist_apply"].va_dd8f8d0c
        uc.emu_start(fn_va | 1, stop_va, count=5000)

        # Read staged reg 0x0001 and Y_START / Y_SIZE cells
        return {
            0x0001: uc.mem_read(0x645A1FBC, 1)[0],
            0x000A: uc.mem_read(0x645A1FE8, 1)[0],
            0x000B: uc.mem_read(0x645A1ED0, 1)[0],
            0x000C: uc.mem_read(0x645A1DAC, 1)[0],
            0x000D: uc.mem_read(0x645A1F24, 1)[0],
        }

    def test_unicorn_reglist_apply_mode16_and_mode10(self) -> None:
        m16 = self._run_reglist_apply_unicorn(16)
        self.assertEqual(m16[0x0001], 0x41)
        self.assertEqual(m16[0x000A] | (m16[0x000B] << 8), 342)
        self.assertEqual(m16[0x000C] | (m16[0x000D] << 8), 3396)

        m10 = self._run_reglist_apply_unicorn(10)
        self.assertEqual(m10[0x0001], 0x40)
        self.assertEqual(m10[0x000A] | (m10[0x000B] << 8), 106)
        self.assertEqual(m10[0x000C] | (m10[0x000D] << 8), 1132)

    def test_unicorn_rt_t14_populate_mode16(self) -> None:
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(0x63500000, 0x02000000)
        uc.mem_write(AVCAM_ORIL_BASE, self.cam_img)
        uc.mem_map(0x61000000, 0x10000)

        sp = 0x61008000
        # Push stack args: [sp+0x00]=cfg_entry, [sp+0x04]=drive_key, [sp+0x08]=flag
        cfg_va = ADDRESS_PINS["table_config"].va_dd8f8d0c + 16 * 0x20
        size_row_va = ADDRESS_PINS["table_size_rows"].va_dd8f8d0c + 16 * 0x4C
        uc.mem_write(sp + 0x00, struct.pack("<I", cfg_va))
        uc.mem_write(sp + 0x04, struct.pack("<I", 0x1F))
        uc.mem_write(sp + 0x08, struct.pack("<I", 0))
        uc.reg_write(UC_ARM_REG_SP, sp)

        out_rt_t14 = 0x61002000
        timing_va = ADDRESS_PINS["table_timing_ntsc"].va_dd8f8d0c + 16 * 0x18
        stop_va = 0x61004000
        uc.mem_write(stop_va, b"\x00\xbf\x00\xbf")

        uc.reg_write(UC_ARM_REG_R0, out_rt_t14)
        uc.reg_write(UC_ARM_REG_R1, size_row_va)
        uc.reg_write(UC_ARM_REG_R2, timing_va)
        uc.reg_write(UC_ARM_REG_R3, timing_va)
        uc.reg_write(UC_ARM_REG_LR, stop_va | 1)

        fn_va = ADDRESS_PINS["rt_t14_populate"].va_dd8f8d0c
        uc.emu_start(fn_va | 1, stop_va, count=500)

        h1, v1 = struct.unpack("<II", uc.mem_read(out_rt_t14 + 0x08, 8))
        v_act = struct.unpack("<I", uc.mem_read(out_rt_t14 + 0x50, 4))[0]
        h2, v2 = struct.unpack("<II", uc.mem_read(out_rt_t14 + 0x68, 8))
        self.assertEqual((h1, v1), (862, 1740))
        self.assertEqual((h2, v2), (862, 1740))
        self.assertEqual(v_act, 3376)


if __name__ == "__main__":
    unittest.main()
