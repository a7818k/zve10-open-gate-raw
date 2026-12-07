"""Byte-exact and bounded Unicorn verification for libmpr.so container dimension source."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
MAIN_REPO = Path(r"C:\Users\Administrator\Desktop\a6400 project")
LIBMPR_CAP_REL = Path("artifacts/dumps/a6400-live-lib/libmpr.so")
LIBMPR_UPD_REL = Path(
    "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libmpr.so"
)

CAP_SHA256_PREFIX = "bb31351cbd546d88"
UPD_SHA256_PREFIX = "40a86215a4a03d30"


def _find_asset(rel: Path) -> Path | None:
    for root in (REPO_ROOT, MAIN_REPO):
        cand = root / rel
        if cand.is_file():
            return cand
    return None


class TestOgMprDimSource(unittest.TestCase):
    def test_map_jsonl_and_spec_english_only(self) -> None:
        map_path = REPO_ROOT / "docs/avcam-map/og-mpr-dim-source-map.jsonl"
        spec_path = REPO_ROOT / "docs/avcam-map/og-mpr-dim-source-spec.md"
        lines = [ln for ln in map_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 18)
        for ln in lines:
            row = json.loads(ln)
            self.assertIn("id", row)
            self.assertIn(row["status"], ("OFFLINE", "INFERENCE"))
            self.assertTrue(all(ord(ch) < 128 for ch in ln))
        spec_text = spec_path.read_text(encoding="utf-8")
        self.assertIn("[OFFLINE]", spec_text)
        self.assertTrue(all(ord(ch) < 128 for ch in spec_text))

    def test_cross_build_byte_exact_prologues(self) -> None:
        cap_p = _find_asset(LIBMPR_CAP_REL)
        upd_p = _find_asset(LIBMPR_UPD_REL)
        if cap_p is None or upd_p is None:
            self.skipTest("libmpr.so reference images not present locally")

        cap = cap_p.read_bytes()
        upd = upd_p.read_bytes()
        self.assertTrue(hashlib.sha256(cap).hexdigest().startswith(CAP_SHA256_PREFIX))
        self.assertTrue(hashlib.sha256(upd).hexdigest().startswith(UPD_SHA256_PREFIX))

        pairs = [
            ("KKAD::SetWriteUnitInfo", 0x613558, 0x6229D8),
            ("KKAD::CreateMovie", 0x612C30, 0x6220B0),
            ("KKAD::SetOpenRecParam", 0x610CF4, 0x620174),
            ("XavcFileCreator::SetParam4OpenRecFile", 0x5E4358, 0x5F37D8),
            ("XavcFileCreator::OpenRecFile", 0x5E4118, 0x5F3598),
            ("xavcIfo_CommonRec::OpenRecFile", 0x91220C, 0x92168C),
            ("mp4FileLib_If::OpenRecFile", 0x7D4204, 0x7E3684),
            ("mp4FileLib_Rec::OpenRecFile", 0x7C9940, 0x7D8DC0),
            ("mp4FileLib_Rec::CreateNewMovieResource", 0x7C9AD8, 0x7D8F58),
            ("mp4FileLib_Rec::AddAVCSeqParamSet", 0x7CB288, 0x7DA708),
            ("Ff4RecIf::AddVideoTrack", 0x7DB59C, 0x7EAA1C),
            ("Ff4RecIf::AddStsdVideoInfo", 0x7DB744, 0x7EABC4),
            ("mp4lib_add_video_track", 0x7E539C, 0x7F481C),
            ("mp4lib_add_stsd_video_info", 0x7E5E54, 0x7F52D4),
            ("mp4lib_avc1_box_writer", 0x818924, 0x827DA4),
            ("mp4_trak_copy_tkhd_fields", 0x820EF6, 0x830376),
            ("mp4_tkhd_box_builder", 0x827DB8, 0x837238),
            ("mp4_tkhd_payload_serializer", 0x827B24, 0x836FA4),
            ("mp4Ifo_AVISequence::GetInconsistencyMp4RegisterInfo", 0x830674, 0x83FAF4),
        ]
        for name, cap_off, upd_off in pairs:
            self.assertEqual(
                cap[cap_off : cap_off + 12],
                upd[upd_off : upd_off + 12],
                f"Prologue mismatch for {name}",
            )

    def test_unicorn_dim_source_chain(self) -> None:
        cap_p = _find_asset(LIBMPR_CAP_REL)
        if cap_p is None:
            self.skipTest("captured libmpr.so not present locally")

        from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
        from unicorn.arm_const import (
            UC_ARM_REG_LR,
            UC_ARM_REG_PC,
            UC_ARM_REG_R0,
            UC_ARM_REG_R1,
            UC_ARM_REG_R2,
            UC_ARM_REG_R3,
            UC_ARM_REG_R4,
            UC_ARM_REG_R5,
            UC_ARM_REG_R7,
            UC_ARM_REG_R8,
            UC_ARM_REG_SP,
        )

        cap = cap_p.read_bytes()
        base = 0x07000000
        map_sz = ((len(cap) + 0xFFF) // 0x1000) * 0x1000
        stack = 0x7EFF0000
        scratch = 0x20000000
        ret_addr = base + 0x1000

        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(base, map_sz, 7)
        uc.mem_write(base, cap)
        uc.mem_map(stack, 0x10000, 3)
        uc.mem_map(scratch, 0x10000, 3)

        # 1. KKAD::SetWriteUnitInfo slice (0x61367A..0x61368A): [unit+0x28/+0x2c] -> [r4+0x3c4/+0x3c8]
        for packed_wh in (0x04380654, 0x08700CA8):
            unit_ptr = scratch + 0x100
            kkad_obj = scratch + 0x200
            uc.mem_write(unit_ptr, b"\x00" * 0x40)
            uc.mem_write(unit_ptr + 4, bytes([1]))  # [unit+5] != 0
            uc.mem_write(unit_ptr + 5, bytes([1]))
            uc.mem_write(unit_ptr + 0x28, struct.pack("<II", 0x11223344, packed_wh))
            uc.mem_write(kkad_obj, b"\x00" * 0x400)
            uc.reg_write(UC_ARM_REG_R3, unit_ptr)
            uc.reg_write(UC_ARM_REG_R4, kkad_obj)
            uc.emu_start((base + 0x61367A) | 1, base + 0x61368A, count=20)
            got_3c4, got_3c8 = struct.unpack("<II", uc.mem_read(kkad_obj + 0x3C4, 8))
            self.assertEqual((got_3c4, got_3c8), (0x11223344, packed_wh))

        # 2. XavcFileCreator::SetParam4OpenRecFile (0x5E4358): copies 56B -> [this+0x68] = packed_wh
        stubs_hook = None
        written_boxes: list[tuple[int, bytes]] = []

        def _hook_code(uc_inst: Uc, address: int, size: int, _user_data: object) -> None:
            off = address - base
            if off in (0x5E1840, 0x5E17A4, 0x809A84):
                uc_inst.reg_write(UC_ARM_REG_R0, 0)
                uc_inst.reg_write(UC_ARM_REG_PC, uc_inst.reg_read(UC_ARM_REG_LR))
            elif off == 0x7F0D06:
                dst = uc_inst.reg_read(UC_ARM_REG_R1)
                sz = struct.unpack("<I", uc_inst.mem_read(uc_inst.reg_read(UC_ARM_REG_SP), 4))[0]
                uc_inst.mem_write(dst, b"\x00" * sz)
                uc_inst.reg_write(UC_ARM_REG_R0, 0)
                uc_inst.reg_write(UC_ARM_REG_PC, uc_inst.reg_read(UC_ARM_REG_LR))
            elif off == 0x809A9A:
                src = uc_inst.reg_read(UC_ARM_REG_R2)
                sz = struct.unpack("<I", uc_inst.mem_read(uc_inst.reg_read(UC_ARM_REG_SP), 4))[0]
                written_boxes.append((src, bytes(uc_inst.mem_read(src, sz))))
                uc_inst.reg_write(UC_ARM_REG_R0, 0)
                uc_inst.reg_write(UC_ARM_REG_PC, uc_inst.reg_read(UC_ARM_REG_LR))
            elif off == 0x7F0CCE:
                dst = uc_inst.reg_read(UC_ARM_REG_R1)
                sz = uc_inst.reg_read(UC_ARM_REG_R2)
                src = struct.unpack("<I", uc_inst.mem_read(uc_inst.reg_read(UC_ARM_REG_SP), 4))[0]
                data = bytes(uc_inst.mem_read(src, sz))
                uc_inst.mem_write(dst, data)
                written_boxes.append((dst, data))
                uc_inst.reg_write(UC_ARM_REG_R0, 0)
                uc_inst.reg_write(UC_ARM_REG_PC, uc_inst.reg_read(UC_ARM_REG_LR))

        stubs_hook = uc.hook_add(UC_HOOK_CODE, _hook_code)
        try:
            fc_obj = scratch + 0x1000
            param_in = scratch + 0x1200
            uc.mem_write(fc_obj, b"\x00" * 0x100)
            uc.mem_write(param_in, b"\x00" * 0x38)
            uc.mem_write(param_in + 0x20, struct.pack("<I", 0x08700CA8))  # 3240x2160
            uc.reg_write(UC_ARM_REG_SP, stack + 0x8000)
            uc.reg_write(UC_ARM_REG_R0, fc_obj)
            uc.reg_write(UC_ARM_REG_R1, param_in)
            uc.reg_write(UC_ARM_REG_LR, ret_addr | 1)
            uc.emu_start((base + 0x5E4358) | 1, ret_addr, count=200)
            self.assertEqual(struct.unpack("<I", uc.mem_read(fc_obj + 0x68, 4))[0], 0x08700CA8)

            # 3. mp4FileLib_Rec::CreateNewMovieResource display width calc (0x7C9E42..0x7C9E5C)
            for w, h, exp_w16 in [(1440, 1080, 0x07800000), (1620, 1080, 0x06540000), (3240, 2160, 0x0CA80000)]:
                rec_obj = scratch + 0x2000
                frame_r7 = scratch + 0x2200
                uc.mem_write(rec_obj + 0x64, struct.pack("<HH", w, h))
                uc.reg_write(UC_ARM_REG_R4, rec_obj)
                uc.reg_write(UC_ARM_REG_R7, frame_r7)
                uc.emu_start((base + 0x7C9E42) | 1, base + 0x7C9E5C, count=20)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R8), exp_w16)
                self.assertEqual(struct.unpack("<I", uc.mem_read(frame_r7 + 0x30, 4))[0], h)

            # 4. mp4lib_avc1_box_writer (0x818924) for 1620x1080 and 3240x2160
            for w, h in [(1620, 1080), (3240, 2160)]:
                written_boxes.clear()
                in_stsd = scratch + 0x3000
                out_avc1 = scratch + 0x3100
                uc.mem_write(in_stsd, struct.pack("<HHHH", w, h, 0x0048, 0x0048))
                uc.reg_write(UC_ARM_REG_SP, stack + 0x8000)
                uc.reg_write(UC_ARM_REG_R0, scratch + 0x3200)
                uc.reg_write(UC_ARM_REG_R1, in_stsd)
                uc.reg_write(UC_ARM_REG_R2, 0x12345678)
                uc.reg_write(UC_ARM_REG_R3, out_avc1)
                uc.reg_write(UC_ARM_REG_LR, ret_addr | 1)
                uc.emu_start((base + 0x818924) | 1, ret_addr, count=200)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0)
                self.assertEqual(len(written_boxes), 1)
                tag, r2_val, hdr_w, hres, vres = struct.unpack("<IIHHH", written_boxes[0][1][:14])
                self.assertEqual((tag, r2_val, hdr_w, hres, vres), (0x0E, 0x12345678, w, 0x48, 0x48))

            # 4b. mp4FileLib_Rec::AddAVCSeqParamSet width gate (0x7CB2F8..0x7CB382/0x7CB390)
            for w, h, expect_reject in [(1920, 1080, False), (3840, 2160, False), (1620, 1080, True), (3240, 2160, True)]:
                rec_obj = scratch + 0x3400
                frame_r7 = scratch + 0x3600
                uc.mem_write(rec_obj, b"\x00" * 0x120)
                uc.mem_write(rec_obj + 0x64, struct.pack("<HH", w, h))
                uc.reg_write(UC_ARM_REG_R4, rec_obj)
                uc.reg_write(UC_ARM_REG_R7, frame_r7)
                uc.emu_start((base + 0x7CB2F8) | 1, base + (0x7CB382 if expect_reject else 0x7CB390), count=50)
                self.assertEqual(uc.reg_read(UC_ARM_REG_PC), base + (0x7CB382 if expect_reject else 0x7CB390))
                if not expect_reject:
                    self.assertEqual(struct.unpack("<HHHH", uc.mem_read(frame_r7 + 8, 8)), (w, h, 0x48, 0))

            # 5. mp4_tkhd_payload_serializer (0x827B24) for 1620x1080 and 3240x2160
            for w, h, exp_be in [
                (1620, 1080, b"\x06\x54\x00\x00\x04\x38\x00\x00"),
                (3240, 2160, b"\x0c\xa8\x00\x00\x08\x70\x00\x00"),
            ]:
                written_boxes.clear()
                tkhd_obj = scratch + 0x4000
                uc.mem_write(tkhd_obj, b"\x00" * 0x70)
                uc.mem_write(tkhd_obj + 0x5C, struct.pack("<II", w << 16, h << 16))
                sp = stack + 0x8000
                uc.mem_write(sp, struct.pack("<II", tkhd_obj, 0))
                uc.reg_write(UC_ARM_REG_SP, sp)
                uc.reg_write(UC_ARM_REG_R0, scratch + 0x4200)
                uc.reg_write(UC_ARM_REG_R1, 0)
                uc.reg_write(UC_ARM_REG_R2, 0)
                uc.reg_write(UC_ARM_REG_R3, 0)
                uc.reg_write(UC_ARM_REG_LR, ret_addr | 1)
                uc.emu_start((base + 0x827B24) | 1, ret_addr, count=400)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 0)
                payload = next(data for _dst, data in written_boxes if len(data) == 0x54)
                self.assertEqual(payload[0x4C:0x54], exp_be)
        finally:
            uc.hook_del(stubs_hook)


if __name__ == "__main__":
    unittest.main()
