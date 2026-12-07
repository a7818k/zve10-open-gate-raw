"""Unit tests and bounded Unicorn/byte-level verification for og_venc_dim_chain."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import unittest

_SRC = str(Path(__file__).resolve().parent.parent / "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from a6400.avcam.og_venc_dim_chain import (
    GATE_B_MISS,
    GateBRow,
    RecFmtRow,
    STOCK_GATE_B_TABLE,
    STOCK_REC_FMT_TABLE,
    build_tkhd_payload_tail,
    classify_height,
    dmm_vpi_plane_calc,
    dram_stride_align_bank_avoid,
    enc_open_validate,
    evaluate_open_gate_chain,
    gate_b_lookup,
    get_picture_size,
    rec_fmt_lookup,
    vdf_width_1920_gate,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
MAIN_REPO = Path(r"C:\Users\Administrator\Desktop\a6400 project")
AVCAM_MAP_REL = Path("artifacts/qemu-a6400/capture-20261117/run/av-cam.bin")
AVCAM_CAM_REL = Path("artifacts/hardware/av-cam-camera-original.bin")
LIBMPR_UPD_REL = Path(
    "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so"
)
LIBMPR_CAP_REL = Path("artifacts/dumps/a6400-live-lib/libmpr.so")


def _find_asset(rel: Path) -> Path | None:
    for root in (REPO_ROOT, MAIN_REPO):
        cand = root / rel
        if cand.is_file():
            return cand
    return None


class TestOgVencDimChainModel(unittest.TestCase):
    def test_get_picture_size(self) -> None:
        self.assertEqual(get_picture_size(2), (1920, 1080))
        self.assertEqual(get_picture_size(3), (3840, 2160))
        self.assertIsNone(get_picture_size(4))
        self.assertIsNone(get_picture_size(10))
        self.assertIsNone(get_picture_size(11))
        self.assertIsNone(get_picture_size(13))

    def test_enc_open_validate(self) -> None:
        ok = enc_open_validate(2, 0x200, 0)
        self.assertTrue(ok.ok)
        self.assertEqual((ok.width, ok.height, ok.val3_out, ok.buf_class, ok.sub_type), (1920, 1080, 2, 0x20, 0x44))

        bad_res = enc_open_validate(4, 0x200, 0)
        self.assertFalse(bad_res.ok)
        self.assertEqual(bad_res.error_code, 5)

        bad_ct = enc_open_validate(3, 0xDEAD, 20)
        self.assertFalse(bad_ct.ok)
        self.assertEqual(bad_ct.val3_out, 0xFF)

    def test_gate_b_and_rec_fmt_stock_vs_opengate(self) -> None:
        self.assertEqual(gate_b_lookup(1920, 1080, 1), 12)
        self.assertEqual(gate_b_lookup(3840, 2160, 1), 14)
        self.assertEqual(gate_b_lookup(1620, 1080, 1), GATE_B_MISS)
        self.assertEqual(gate_b_lookup(3240, 2160, 1), GATE_B_MISS)

        self.assertEqual(rec_fmt_lookup(1920, 1080, 1), 3)
        self.assertEqual(rec_fmt_lookup(3840, 2160, 1), 0)
        self.assertEqual(rec_fmt_lookup(1620, 1080, 1), -1)
        self.assertEqual(rec_fmt_lookup(3240, 2160, 1), -1)

    def test_height_classifier_and_stride_align(self) -> None:
        self.assertEqual(classify_height(1920, 1080), 2)
        self.assertEqual(classify_height(3240, 2160), 2)
        self.assertEqual(classify_height(640, 480), 0)
        self.assertEqual(classify_height(800, 480), 4)
        self.assertEqual(classify_height(2560, 1440), 6)

        self.assertEqual(dram_stride_align_bank_avoid(1620), 1664)
        self.assertEqual(dram_stride_align_bank_avoid(1920), 1920)
        self.assertEqual(dram_stride_align_bank_avoid(2048), 2176)
        self.assertEqual(dram_stride_align_bank_avoid(3240), 3264)

    def test_tkhd_payload_tail(self) -> None:
        self.assertEqual(build_tkhd_payload_tail(1620, 1080).hex(), "0654000004380000")
        self.assertEqual(build_tkhd_payload_tail(3240, 2160).hex(), "0ca8000008700000")

    def test_evaluate_open_gate_chain_blockers_and_patched(self) -> None:
        rep_1620_stock = evaluate_open_gate_chain(1620, 1080)
        self.assertFalse(rep_1620_stock.all_gates_ok)
        self.assertEqual(rep_1620_stock.blockers, ("gate_b_miss_0x32000002", "rec_fmt_tbl_miss"))

        rep_3240_stock = evaluate_open_gate_chain(3240, 2160)
        self.assertFalse(rep_3240_stock.all_gates_ok)
        self.assertEqual(
            rep_3240_stock.blockers,
            ("gate_b_miss_0x32000002", "rec_fmt_tbl_miss", "width_gt_1920_gate"),
        )

        og_gb = STOCK_GATE_B_TABLE + (GateBRow(1620, 1080, 1, 12), GateBRow(3240, 2160, 1, 14))
        og_rf = STOCK_REC_FMT_TABLE + (RecFmtRow(1620, 1080, 1, 1, 3), RecFmtRow(3240, 2160, 1, 2, 0))
        rep_3240_ok = evaluate_open_gate_chain(
            3240, 2160, gate_b_table=og_gb, rec_fmt_table=og_rf, bufsel_override=0x44, bypass_1920_gate=True
        )
        self.assertTrue(rep_3240_ok.all_gates_ok)
        self.assertEqual(rep_3240_ok.tkhd_be_dims.hex(), "0ca8000008700000")

    def test_map_jsonl_is_english_and_well_formed(self) -> None:
        map_path = REPO_ROOT / "docs/avcam-map/og-venc-dim-chain-map.jsonl"
        lines = [line for line in map_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertGreaterEqual(len(lines), 25)
        for line in lines:
            row = json.loads(line)
            self.assertIn("id", row)
            self.assertIn("status", row)
            self.assertIn(row["status"], ("OFFLINE", "INFERENCE"))
            self.assertTrue(all(ord(ch) < 128 for ch in line))


class TestOgVencDimChainUnicorn(unittest.TestCase):
    def test_avcam_unicorn_parity(self) -> None:
        avcam_map = _find_asset(AVCAM_MAP_REL)
        avcam_cam = _find_asset(AVCAM_CAM_REL)
        if avcam_map is None or avcam_cam is None:
            self.skipTest("av-cam.bin reference images not present locally")

        from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
        from unicorn.arm_const import (
            UC_ARM_REG_LR,
            UC_ARM_REG_R0,
            UC_ARM_REG_R1,
            UC_ARM_REG_R2,
            UC_ARM_REG_R3,
            UC_ARM_REG_SP,
        )

        blob = avcam_map.read_bytes()
        cam_blob = avcam_cam.read_bytes()
        base = 0x635C6000
        stack = 0x7EFF0000
        scratch = 0x20000000
        ret_addr = 0x635C6000

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        map_sz = ((len(blob) + 0xFFF) // 0x1000) * 0x1000
        uc.mem_map(base, map_sz, 7)
        uc.mem_write(base, blob)
        uc.mem_map(stack, 0x10000, 3)
        uc.mem_map(scratch, 0x10000, 3)

        # 1. Verify vdf_width_1920_gate (0x63C9D13A map / 0x63CAEADA cam)
        self.assertEqual(blob[0x63C9D13A - base : 0x63C9D13A - base + 10], cam_blob[0x63CAEADA - base : 0x63CAEADA - base + 10])
        for r1, r2, r3_w, r0_w in [(6, 0, 1620, 1620), (6, 0, 3240, 3240), (6, 1, 3240, 1620), (5, 0, 3240, 3240)]:
            sp = stack + 0x8000
            uc.mem_write(sp, struct.pack("<I", r0_w))
            uc.reg_write(UC_ARM_REG_SP, sp)
            uc.reg_write(UC_ARM_REG_R1, r1)
            uc.reg_write(UC_ARM_REG_R2, r2)
            uc.reg_write(UC_ARM_REG_R3, r3_w)
            uc.reg_write(UC_ARM_REG_LR, ret_addr | 1)
            uc.emu_start(0x63C9D13A | 1, ret_addr, count=200)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), vdf_width_1920_gate(r1, r2, r3_w, r0_w))

        # 2. Verify dram_stride_align_bank_avoid (0x63D3C23A map / 0x63D4DC66 cam)
        self.assertEqual(blob[0x63D3C23A - base : 0x63D3C23A - base + 16], cam_blob[0x63D4DC66 - base : 0x63D4DC66 - base + 16])
        for w in (1620, 1920, 2560, 3240, 3840):
            uc.reg_write(UC_ARM_REG_SP, stack + 0x8000)
            uc.reg_write(UC_ARM_REG_R0, w)
            uc.reg_write(UC_ARM_REG_LR, ret_addr | 1)
            uc.emu_start(0x63D3C23A | 1, ret_addr, count=200)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), dram_stride_align_bank_avoid(w))

        # 3. Verify dmm_vpi_plane_calc (0x63CD0866 map / 0x63CE2232 cam)
        for mode, wide, w, h in [(3, 0, 1920, 1080), (3, 1, 3840, 2160), (6, 0, 1620, 1080)]:
            sp = stack + 0x8000
            out_ptr = scratch + 0x100
            uc.mem_write(sp, struct.pack("<I", out_ptr))
            uc.reg_write(UC_ARM_REG_SP, sp)
            uc.reg_write(UC_ARM_REG_R0, mode)
            uc.reg_write(UC_ARM_REG_R1, wide)
            uc.reg_write(UC_ARM_REG_R2, w)
            uc.reg_write(UC_ARM_REG_R3, h)
            uc.reg_write(UC_ARM_REG_LR, ret_addr | 1)
            uc.emu_start(0x63CD0866 | 1, ret_addr, count=2000)
            got = struct.unpack("<8I", uc.mem_read(out_ptr, 32))
            self.assertEqual(got, dmm_vpi_plane_calc(mode, wide, w, h))

    def test_libmpr_get_picture_size_unicorn_parity(self) -> None:
        upd_lib = _find_asset(LIBMPR_UPD_REL)
        cap_lib = _find_asset(LIBMPR_CAP_REL)
        if upd_lib is None or cap_lib is None:
            self.skipTest("libmpr.so reference images not present locally")

        from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP

        upd = upd_lib.read_bytes()
        cap = cap_lib.read_bytes()
        self.assertEqual(upd[0x87F6AC:0x87F6AC + 16], cap[0x87022C:0x87022C + 16])

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        base = 0x07000000
        uc.mem_map(base, ((len(upd) + 0xFFF) // 0x1000) * 0x1000, 7)
        uc.mem_write(base, upd)
        stack = 0x7EFF0000
        uc.mem_map(stack, 0x10000, 3)
        ret_addr = base

        for vres in (0, 1, 2, 3, 5, 6, 7, 8, 9, 12):
            w_ptr = stack + 0x100
            h_ptr = stack + 0x104
            uc.reg_write(UC_ARM_REG_SP, stack + 0x8000)
            uc.reg_write(UC_ARM_REG_R0, vres)
            uc.reg_write(UC_ARM_REG_R1, w_ptr)
            uc.reg_write(UC_ARM_REG_R2, h_ptr)
            uc.reg_write(UC_ARM_REG_LR, ret_addr | 1)
            uc.emu_start((base + 0x87F6AC) | 1, ret_addr, count=200)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 1)
            w = struct.unpack("<H", uc.mem_read(w_ptr, 2))[0]
            h = struct.unpack("<H", uc.mem_read(h_ptr, 2))[0]
            self.assertEqual((w, h), get_picture_size(vres))


if __name__ == "__main__":
    unittest.main()
