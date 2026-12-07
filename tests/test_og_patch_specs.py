"""Offline stock-byte and Unicorn verification tests for ``og_patch_specs``."""
from __future__ import annotations

import struct
import unittest

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

from src.a6400.avcam import og_patch_specs as ops

Q14_STEP_PHASE_VA = 0x635C8518
REGLIST_APPLY_FN = 0x6379D618
FE_SELECTOR_MAIN_FN = 0x63771D78
FE_SELECTOR_AUX_FN = 0x63771DE4
RT_T14_POPULATE_FN = 0x63CF0018

STAGING_REG01_VA = 0x645A1FBC
STAGING_Y_START_LO = 0x645A1FE8
STAGING_Y_START_HI = 0x645A1ED0
STAGING_Y_SIZE_LO = 0x645A1DAC
STAGING_Y_SIZE_HI = 0x645A1F24


class TestOgPatchSpecs(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.avcam_path = ops.resolve_dd8f8d0c_path()
        except FileNotFoundError as exc:
            raise unittest.SkipTest(str(exc)) from exc
        cls.image = cls.avcam_path.read_bytes()
        ops.verify_oril_dd8f8d0c(cls.image)

    def test_patch_b_stock_bytes_and_spec_roundtrip(self) -> None:
        spec = ops.build_patch_b_spec(self.image, include_bss=True)
        ops.verify_spec_against_image(spec, self.image)

        # 1 (reg 0x0001) + 4 (Y_START/Y_SIZE) + 132 (FE) + 2 (size_rows)
        # + 6 (rcv_desc) + 16 (timing ROM) + 1 (S-Ele) + 10 (rt_t14 BSS) = 172
        self.assertEqual(len(spec.sites), 172)

        text = ops.render_spec(spec)
        oril, parsed = ops.parse_spec_text(text)
        self.assertEqual(oril, (ops.AVCAM_PHYS_BASE, ops.ORIL_DATA_VA, ops.ORIL_DATA_SZ))
        self.assertEqual(len(parsed), len(spec.sites))

    def test_patch_b_unicorn_verification(self) -> None:
        spec = ops.build_patch_b_spec(self.image, include_bss=True)
        patched = bytearray(self.image)
        ops.apply_spec_to_image(patched, spec, include_bss=False)

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        map_size = (len(patched) + 0xFFF) & ~0xFFF
        uc.mem_map(ops.AVCAM_ORIL_BASE, map_size, UC_PROT_ALL)
        uc.mem_write(ops.AVCAM_ORIL_BASE, bytes(patched))

        scratch_va = 0x70000000
        uc.mem_map(scratch_va, 0x4000, UC_PROT_ALL)
        stop_sentinel = scratch_va + 0x3F00
        uc.mem_write(stop_sentinel, b"\x00\xbf\x00\xbf")

        # 1. REGLIST_APPLY_FN (0x6379D618) with mode_idx=16 -> col 11
        obj_va = scratch_va + 0x100
        uc.mem_write(obj_va + 0x254, b"\x00")
        uc.reg_write(UC_ARM_REG_SP, scratch_va + 0x2000)
        uc.reg_write(UC_ARM_REG_LR, stop_sentinel | 1)
        uc.reg_write(UC_ARM_REG_R0, obj_va)
        uc.reg_write(UC_ARM_REG_R1, 16)
        uc.emu_start(REGLIST_APPLY_FN | 1, stop_sentinel, timeout=500_000, count=50_000)

        self.assertEqual(uc.mem_read(STAGING_REG01_VA, 1)[0], 0x40)
        y_start = uc.mem_read(STAGING_Y_START_LO, 1)[0] | (uc.mem_read(STAGING_Y_START_HI, 1)[0] << 8)
        y_size = uc.mem_read(STAGING_Y_SIZE_LO, 1)[0] | (uc.mem_read(STAGING_Y_SIZE_HI, 1)[0] << 8)
        self.assertEqual(y_start, 30)
        self.assertEqual(y_size, 4020)

        # 2. FE selectors (0x63771D78 and 0x63771DE4) for variants 10 and 25
        for fn_va in (FE_SELECTOR_MAIN_FN, FE_SELECTOR_AUX_FN):
            for variant in (10, 25):
                uc.mem_write(obj_va + 8, struct.pack("<I", variant))
                uc.reg_write(UC_ARM_REG_SP, scratch_va + 0x2000)
                uc.reg_write(UC_ARM_REG_LR, stop_sentinel | 1)
                uc.reg_write(UC_ARM_REG_R0, obj_va)
                uc.emu_start(fn_va | 1, stop_sentinel, timeout=100_000, count=5_000)
                ret_va = uc.reg_read(UC_ARM_REG_R0)
                v002 = struct.unpack("<H", uc.mem_read(ret_va + 0x002, 2))[0]
                v00a = struct.unpack("<H", uc.mem_read(ret_va + 0x00A, 2))[0]
                v20e = struct.unpack("<H", uc.mem_read(ret_va + 0x20E, 2))[0]
                self.assertEqual((v002, v00a, v20e), (4066, 4016, 6888))

        # 3. RT_T14_POPULATE_FN (0x63CF0018) for mode 16 (24p) and mode 17 (25p)
        fake_m18 = scratch_va + 0x500
        uc.mem_write(fake_m18, b"\x00")
        expected_hv = {16: (731, 2052), 17: (701, 2052)}
        for mode_idx in (16, 17):
            out_t14 = scratch_va + 0x600 + mode_idx * 0x80
            size_row_va = ops.SIZE_ROWS_VA + mode_idx * ops.SIZE_ROWS_STRIDE
            timing_row_va = ops.TIMING_NTSC_VA + mode_idx * ops.TIMING_ROM_STRIDE
            sp = scratch_va + 0x2000
            uc.mem_write(sp + 4, struct.pack("<II", 0xCAFEBABE, 0x00001234))
            uc.reg_write(UC_ARM_REG_SP, sp)
            uc.reg_write(UC_ARM_REG_LR, stop_sentinel | 1)
            uc.reg_write(UC_ARM_REG_R0, out_t14)
            uc.reg_write(UC_ARM_REG_R1, size_row_va)
            uc.reg_write(UC_ARM_REG_R2, timing_row_va)
            uc.reg_write(UC_ARM_REG_R3, fake_m18)
            uc.emu_start(RT_T14_POPULATE_FN | 1, stop_sentinel, timeout=100_000, count=5_000)

            h1, v1 = struct.unpack("<II", uc.mem_read(out_t14 + ops.RT_T14_H1_OFF, 8))
            h2, v2 = struct.unpack("<II", uc.mem_read(out_t14 + ops.RT_T14_H2_OFF, 8))
            vact = struct.unpack("<I", uc.mem_read(out_t14 + ops.RT_T14_VACTIVE_OFF, 4))[0]
            self.assertEqual((h1, v1), expected_hv[mode_idx])
            self.assertEqual((h2, v2), expected_hv[mode_idx])
            self.assertEqual(vact, 4000)

        # 4. S-Ele guard at 0x63907870 (patched from str r7, [r7] 0x603F to nop 0xBF00)
        uc.reg_write(UC_ARM_REG_R7, 0)
        uc.emu_start(ops.SELE_GUARD_VA | 1, ops.SELE_GUARD_VA + 2, timeout=10_000, count=1)
        self.assertEqual(uc.reg_read(UC_ARM_REG_PC), ops.SELE_GUARD_VA + 2)

    def test_patch_a_stock_bytes_and_spec_roundtrip(self) -> None:
        spec = ops.build_patch_a_spec(self.image, include_bss=True)
        ops.verify_spec_against_image(spec, self.image)
        self.assertEqual(len(spec.sites), 37)

        text = ops.render_spec(spec)
        oril, parsed = ops.parse_spec_text(text)
        self.assertEqual(oril, (ops.AVCAM_PHYS_BASE, ops.ORIL_DATA_VA, ops.ORIL_DATA_SZ))
        self.assertEqual(len(parsed), 37)

    def test_patch_a_unicorn_verification(self) -> None:
        spec = ops.build_patch_a_spec(self.image, include_bss=True)
        patched = bytearray(self.image)
        ops.apply_spec_to_image(patched, spec, include_bss=False)

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        map_size = (len(patched) + 0xFFF) & ~0xFFF
        uc.mem_map(ops.AVCAM_ORIL_BASE, map_size, UC_PROT_ALL)
        uc.mem_write(ops.AVCAM_ORIL_BASE, bytes(patched))

        scratch_va = 0x70000000
        uc.mem_map(scratch_va, 0x4000, UC_PROT_ALL)
        stop_sentinel = scratch_va + 0x3F00
        uc.mem_write(stop_sentinel, b"\x00\xbf\x00\xbf")

        # 1. CamCore drive_key=0x44 lookup (0x63771C78) returns uncropped 1996x1332 descriptor
        key_struct = scratch_va + 0x100
        uc.mem_write(key_struct, struct.pack("<III", 0x44, 0, 0))
        uc.reg_write(UC_ARM_REG_SP, scratch_va + 0x2000)
        uc.reg_write(UC_ARM_REG_LR, stop_sentinel | 1)
        uc.reg_write(UC_ARM_REG_R0, key_struct)
        uc.emu_start(0x63771C78 | 1, stop_sentinel, timeout=100_000, count=500)
        desc_va = uc.reg_read(UC_ARM_REG_R0)
        self.assertEqual(desc_va, ops.CAMCORE_0X44_BASE_VA)
        self.assertEqual(bytes(uc.mem_read(desc_va + 0x3C, 20)), ops.CAMCORE_0X44_UNCROP_3C_50)
        self.assertEqual(bytes(uc.mem_read(desc_va + 0x80, 20)), ops.CAMCORE_0X44_UNCROP_6C_80_94)
        self.assertEqual(bytes(uc.mem_read(desc_va + 0xD0, 16)), ops.CAMCORE_0X44_UNCROP_D0)
        self.assertEqual(struct.unpack("<HH", uc.mem_read(desc_va + 0x108 + 0x164 + 0x24, 4)), (1339, 1983))
        self.assertEqual(struct.unpack("<I", uc.mem_read(desc_va + 0x108 + 0x1E8, 4))[0], 0)

        # 2. Verify patched Thumb instructions execute expected r0=0x44 / r1=0
        for va in (
            0x63909E1C,
            0x63909E30,
            0x63909E74,
            0x63909F10,
            0x63909F24,
            0x63909FA6,
            0x63D4DA98,
            0x63D4DAAC,
            0x63D4DAC8,
        ):
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.emu_start(va | 1, va + 2, timeout=10_000, count=1)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0x44, f"r0 != 0x44 at 0x{va:08x}")

        for va in (0x6376F4F2, 0x63CE28AE):
            uc.reg_write(UC_ARM_REG_R1, 1)
            uc.emu_start(va | 1, va + 2, timeout=10_000, count=1)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R1), 0, f"r1 != 0 at 0x{va:08x}")

        # 3. Execute ExlHelper_CalcCrop (0x63CE2232 in dd8f8d0c) with output_aspect=0 (3:2) vs 1 (16:9)
        def run_calc_crop(aspect: int) -> tuple[int, ...]:
            out_buf = scratch_va + 0x400
            sp = scratch_va + 0x2000
            uc.mem_write(sp, struct.pack("<I", out_buf))
            uc.reg_write(UC_ARM_REG_SP, sp)
            uc.reg_write(UC_ARM_REG_LR, stop_sentinel | 1)
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_R1, aspect)
            uc.reg_write(UC_ARM_REG_R2, 16)
            uc.reg_write(UC_ARM_REG_R3, 12)
            uc.emu_start(0x63CE2232 | 1, stop_sentinel, timeout=100_000, count=500)
            return struct.unpack("<8I", uc.mem_read(out_buf, 32))

        self.assertNotEqual(run_calc_crop(0)[0], run_calc_crop(1)[0])

    def test_patch_b_v2_stock_bytes_and_spec_roundtrip(self) -> None:
        spec = ops.build_patch_b_v2_spec(self.image, include_bss=True)
        ops.verify_spec_against_image(spec, self.image)

        # 172 (Patch B v1) + 2 (ExlHelper_CalcCrop) + 2 (FE +0x2F0 output_aspect) = 176
        self.assertEqual(len(spec.sites), 176)

        text = ops.render_spec(spec)
        oril, parsed = ops.parse_spec_text(text)
        self.assertEqual(oril, (ops.AVCAM_PHYS_BASE, ops.ORIL_DATA_VA, ops.ORIL_DATA_SZ))
        self.assertEqual(len(parsed), 176)

    def test_patch_b_v2_unicorn_vstep_and_aspect(self) -> None:
        spec = ops.build_patch_b_v2_spec(self.image, include_bss=True)
        patched = bytearray(self.image)
        ops.apply_spec_to_image(patched, spec, include_bss=False)

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        map_size = (len(patched) + 0xFFF) & ~0xFFF
        uc.mem_map(ops.AVCAM_ORIL_BASE, map_size, UC_PROT_ALL)
        uc.mem_write(ops.AVCAM_ORIL_BASE, bytes(patched))
        uc.reg_write(UC_ARM_REG_C1_C0_2, uc.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

        scratch_va = 0x70000000
        uc.mem_map(scratch_va, 0x4000, UC_PROT_ALL)
        stop_sentinel = scratch_va + 0x3F00
        uc.mem_write(stop_sentinel, b"\x00\xbf\x00\xbf")

        # 1. Verify patched ExlHelper_CalcCrop callers set r1 = 0 (3:2)
        for va, _note in ops.EXL_CALC_CROP_ASPECT_CALLER_SITES:
            uc.reg_write(UC_ARM_REG_R1, 1)
            uc.emu_start(va | 1, va + 2, timeout=10_000, count=1)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R1), 0, f"r1 != 0 at 0x{va:08x}")

        # 2. Verify FE selectors return records with output_aspect == 0 (3:2) at +0x2F0
        obj_va = scratch_va + 0x100
        for fn_va in (FE_SELECTOR_MAIN_FN, FE_SELECTOR_AUX_FN):
            for variant in (10, 25):
                uc.mem_write(obj_va + 8, struct.pack("<I", variant))
                uc.reg_write(UC_ARM_REG_SP, scratch_va + 0x2000)
                uc.reg_write(UC_ARM_REG_LR, stop_sentinel | 1)
                uc.reg_write(UC_ARM_REG_R0, obj_va)
                uc.emu_start(fn_va | 1, stop_sentinel, timeout=100_000, count=5_000)
                ret_va = uc.reg_read(UC_ARM_REG_R0)
                aspect = struct.unpack("<I", uc.mem_read(ret_va + ops.CAMCORE_OUTPUT_ASPECT_OFF, 4))[0]
                self.assertEqual(aspect, 0)

        # 3. Verify Q14StepPhase (0x635C8518) v_step ratio ~= 4000 / 3376 (~1.185x)
        def run_q14(in_w: int, in_h: int) -> tuple[int, int, int, int]:
            out_ptr = scratch_va + 0x400
            sp = scratch_va + 0x2000
            uc.mem_write(sp, struct.pack("<IIII", out_ptr, out_ptr + 4, out_ptr + 8, out_ptr + 12))
            uc.reg_write(UC_ARM_REG_SP, sp)
            uc.reg_write(UC_ARM_REG_LR, stop_sentinel | 1)
            uc.reg_write(UC_ARM_REG_R0, 3840)
            uc.reg_write(UC_ARM_REG_R1, 2160)
            uc.reg_write(UC_ARM_REG_R2, struct.unpack("<I", struct.pack("<f", 1.0 / in_w))[0])
            uc.reg_write(UC_ARM_REG_R3, struct.unpack("<I", struct.pack("<f", 1.0 / in_h))[0])
            uc.emu_start(Q14_STEP_PHASE_VA | 1, stop_sentinel, timeout=100_000, count=5_000)
            return struct.unpack("<IIii", uc.mem_read(out_ptr, 16))

        h_st, v_st, hp_st, vp_st = run_q14(6000, 3376)
        h_pt, v_pt, hp_pt, vp_pt = run_q14(6000, 4000)
        self.assertEqual((h_st, v_st, hp_st, vp_st), (25600, 25607, 4608, 4611))
        self.assertEqual((h_pt, v_pt, hp_pt, vp_pt), (25600, 30340, 4608, 6978))
        self.assertAlmostEqual(v_pt / v_st, 4000 / 3376, places=4)


if __name__ == "__main__":
    unittest.main()
