"""Unit tests for ``tools/research/qemu_opengate_runner.py``."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest

from src.a6400.avcam import og_patch_specs as ops
from tools.research import avcam_xbuild as xbuild
from tools.research import qemu_opengate_runner as runner


class _BitWriter:
    def __init__(self) -> None:
        self._bits: list[int] = []

    def write_bits(self, value: int, count: int) -> None:
        for shift in range(count - 1, -1, -1):
            self._bits.append((value >> shift) & 1)

    def write_ue(self, value: int) -> None:
        code = value + 1
        bits = code.bit_length()
        self.write_bits(0, bits - 1)
        self.write_bits(code, bits)

    def to_bytes(self) -> bytes:
        while len(self._bits) % 8 != 0:
            self._bits.append(0)
        out = bytearray()
        for idx in range(0, len(self._bits), 8):
            byte = 0
            for bit in self._bits[idx : idx + 8]:
                byte = (byte << 1) | bit
            out.append(byte)
        return bytes(out)


def _build_sps_nal(width: int, height: int, *, profile_idc: int = 100, level_idc: int = 51) -> bytes:
    """Build a valid H.264 Baseline/High SPS NAL encoding ``width`` x ``height``."""
    mb_w = (width + 15) // 16
    mb_h = (height + 15) // 16
    crop_r = (mb_w * 16 - width) // 2
    crop_b = (mb_h * 16 - height) // 2
    has_crop = 1 if (crop_r or crop_b) else 0

    bw = _BitWriter()
    bw.write_bits(profile_idc, 8)
    bw.write_bits(0x00, 8)
    bw.write_bits(level_idc, 8)
    bw.write_ue(0)  # sps_id
    if profile_idc in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135):
        bw.write_ue(1)  # chroma_format_idc = 4:2:0
        bw.write_ue(0)  # bit_depth_luma_minus8
        bw.write_ue(0)  # bit_depth_chroma_minus8
        bw.write_bits(0, 1)  # qpprime_y_zero_transform_bypass_flag
        bw.write_bits(0, 1)  # seq_scaling_matrix_present_flag
    bw.write_ue(0)  # log2_max_frame_num_minus4
    bw.write_ue(0)  # pic_order_cnt_type
    bw.write_ue(0)  # log2_max_pic_order_cnt_lsb_minus4
    bw.write_ue(2)  # max_num_ref_frames
    bw.write_bits(0, 1)  # gaps_in_frame_num_value_allowed_flag
    bw.write_ue(mb_w - 1)
    bw.write_ue(mb_h - 1)
    bw.write_bits(1, 1)  # frame_mbs_only_flag
    bw.write_bits(1, 1)  # direct_8x8_inference_flag
    bw.write_bits(has_crop, 1)
    if has_crop:
        bw.write_ue(0)
        bw.write_ue(crop_r)
        bw.write_ue(0)
        bw.write_ue(crop_b)
    bw.write_bits(0, 1)  # vui_parameters_present_flag
    bw.write_bits(1, 1)  # rbsp_stop_one_bit
    return b"\x67" + bw.to_bytes()


def _box(box_type: bytes, payload: bytes) -> bytes:
    return struct.pack(">I4s", 8 + len(payload), box_type) + payload


def _build_synthetic_mp4(
    path: Path,
    *,
    tkhd_size: tuple[int, int],
    avc1_size: tuple[int, int],
    sps_size: tuple[int, int],
) -> Path:
    sps = _build_sps_nal(*sps_size)
    avcc_body = bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1]) + struct.pack(">H", len(sps)) + sps + b"\x00"
    avcc = _box(b"avcC", avcc_body)

    # avc1 visual sample entry: 78-byte header + child boxes
    avc1_hdr = bytearray(78)
    struct.pack_into(">H", avc1_hdr, 6, 1)  # data_reference_index
    struct.pack_into(">HH", avc1_hdr, 24, avc1_size[0], avc1_size[1])
    avc1 = _box(b"avc1", bytes(avc1_hdr) + avcc)

    stsd = _box(b"stsd", struct.pack(">II", 0, 1) + avc1)
    stbl = _box(b"stbl", stsd)
    minf = _box(b"minf", stbl)
    mdia = _box(b"mdia", minf)

    # tkhd v0: 84 bytes payload; width/height at +76/+80 (16.16 fixed-point)
    tkhd_body = bytearray(84)
    struct.pack_into(">II", tkhd_body, 76, tkhd_size[0] << 16, tkhd_size[1] << 16)
    tkhd = _box(b"tkhd", bytes(tkhd_body))

    trak = _box(b"trak", tkhd + mdia)
    moov = _box(b"moov", trak)
    ftyp = _box(b"ftyp", b"mp42\x00\x00\x00\x00mp42isom")
    path.write_bytes(ftyp + moov)
    return path


class TestSpecTranslation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.dd_img = runner.resolve_repo_artifact(runner.ORIL_IDENTITIES["dd8f8d0c"]["rel_image"]).read_bytes()
            cls.tr_rev = runner.load_xbuild_translator(reverse=True)
            cls.tr_fwd = runner.load_xbuild_translator(reverse=False)
        except FileNotFoundError as exc:
            raise unittest.SkipTest(str(exc)) from exc

    def test_patch_a_and_b_v2_roundtrip_dd8f8d0c_90d515cf(self) -> None:
        for name, spec in (
            ("patch_a", ops.build_patch_a_spec(self.dd_img, include_bss=True)),
            ("patch_b_v2", ops.build_patch_b_v2_spec(self.dd_img, include_bss=True)),
        ):
            with self.subTest(spec=name):
                dd_text = ops.render_spec(spec)
                to_90 = runner.translate_spec_text(
                    dd_text,
                    source_build="dd8f8d0c",
                    target_build="90d515cf",
                    translator=self.tr_rev,
                )
                self.assertEqual(to_90.site_count, len(spec.sites))
                self.assertEqual(to_90.target_oril, (ops.AVCAM_PHYS_BASE, 0x644D3380, 0x000CEE64))

                back_dd = runner.translate_spec_text(
                    to_90.spec_text,
                    source_build="90d515cf",
                    target_build="dd8f8d0c",
                    translator=self.tr_fwd,
                )
                self.assertEqual(back_dd.site_count, len(spec.sites))
                self.assertEqual(back_dd.target_oril, (ops.AVCAM_PHYS_BASE, ops.ORIL_DATA_VA, ops.ORIL_DATA_SZ))

                _, orig_parsed = ops.parse_spec_text(dd_text)
                _, rt_parsed = ops.parse_spec_text(back_dd.spec_text)
                self.assertEqual(rt_parsed, orig_parsed)

    def test_fail_closed_on_oril_mismatch(self) -> None:
        bad_spec = "ORIL 0x035c6000 0xdeadbeef 0x00001000\nU16 0x0376f4f2 0x2101 0x2100\n"
        with self.assertRaises(runner.SpecTranslationError):
            runner.translate_spec_text(
                bad_spec,
                source_build="dd8f8d0c",
                target_build="90d515cf",
                translator=self.tr_rev,
            )

    def test_fail_closed_on_unmatched_site(self) -> None:
        class _NullTranslator:
            old = self.tr_rev.old
            new = self.tr_rev.new

            def translate(self, va: int) -> xbuild.Translation:
                return xbuild.Translation(va, None, "unmatched-function", "synthetic")

        dd_text = ops.render_spec(ops.build_patch_a_spec(self.dd_img, include_bss=False))
        with self.assertRaises(runner.SpecTranslationError) as ctx:
            runner.translate_spec_text(
                dd_text,
                source_build="dd8f8d0c",
                target_build="90d515cf",
                translator=_NullTranslator(),  # type: ignore[arg-type]
            )
        self.assertIn("unmatched site", str(ctx.exception))


class TestReadinessEvaluation(unittest.TestCase):
    def _write_trace(self, path: Path, events: list[dict]) -> Path:
        path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        return path

    def test_pass_on_scaled_vstep_clean_logs_and_matching_mp4(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            trace = self._write_trace(
                tdir / "trace.jsonl",
                [
                    {"type": "mem", "pa": "0xf3000f08", "rw": "W", "size": 4, "val": "0x00000000"},
                    {"type": "mem", "pa": "0xf31150d8", "rw": "W", "size": 4, "val": hex((30340 << 16) | 25600)},
                ],
            )
            serial = tdir / "serial.log"
            serial.write_text("av-cam: recording started\nav-cam: recording stopped\n", encoding="utf-8")
            mp4 = _build_synthetic_mp4(
                tdir / "C0001.MP4",
                tkhd_size=(3840, 2160),
                avc1_size=(3840, 2160),
                sps_size=(3840, 2160),
            )
            report = runner.evaluate_opengate_run(
                trace_jsonl=trace,
                log_paths=(serial,),
                mp4_path=mp4,
                expected_size=(3840, 2160),
                expected_v_step_min=29000,
                require_ffprobe=False,
            )
            self.assertTrue(report["ready_for_camera_transfer"])
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["failures"], [])

    def test_fail_on_unscaled_vstep_wrap_around(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            trace = self._write_trace(
                tdir / "trace.jsonl",
                [
                    {"type": "mem", "pa": "0xf31150d8", "rw": "W", "size": 4, "val": hex((25607 << 16) | 25600)},
                ],
            )
            mp4 = _build_synthetic_mp4(
                tdir / "C0001.MP4",
                tkhd_size=(3840, 2160),
                avc1_size=(3840, 2160),
                sps_size=(3840, 2160),
            )
            report = runner.evaluate_opengate_run(
                trace_jsonl=trace,
                mp4_path=mp4,
                expected_size=(3840, 2160),
                expected_v_step_min=29000,
                require_ffprobe=False,
            )
            self.assertFalse(report["ready_for_camera_transfer"])
            self.assertEqual(report["status"], "FAIL")
            self.assertTrue(any("v_step_q14=25607" in f for f in report["failures"]))

    def test_fail_on_lost_camout_v_and_sps_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            trace = self._write_trace(
                tdir / "trace.jsonl",
                [
                    {"type": "mem", "pa": "0xf30150d8", "rw": "W", "size": 4, "val": hex((30340 << 16) | 25600)},
                ],
            )
            serial = tdir / "serial.log"
            serial.write_text("cxd90045_fe: Lost CAMOUT_V (expected 4000, got 3376)\n", encoding="utf-8")
            mp4 = _build_synthetic_mp4(
                tdir / "C0001.MP4",
                tkhd_size=(1620, 1080),
                avc1_size=(1620, 1080),
                sps_size=(1920, 1080),
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc = runner.main(
                    [
                        "evaluate",
                        "--trace-jsonl",
                        str(trace),
                        "--log",
                        str(serial),
                        "--mp4",
                        str(mp4),
                        "--width",
                        "1620",
                        "--height",
                        "1080",
                        "--skip-ffprobe",
                        "--out-json",
                        str(tdir / "out.json"),
                    ]
                )
            self.assertEqual(rc, 1)
            report = json.loads((tdir / "out.json").read_text(encoding="utf-8"))
            self.assertFalse(report["ready_for_camera_transfer"])
            self.assertFalse(report["checks"]["fatal_logs"]["passed"])
            self.assertFalse(report["checks"]["mp4_container"]["passed"])

    def test_sps_cropped_3_2_dimensions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mp4 = _build_synthetic_mp4(
                Path(tmp) / "OG32.MP4",
                tkhd_size=(1620, 1080),
                avc1_size=(1620, 1080),
                sps_size=(1620, 1080),
            )
            res = runner.inspect_mp4_clip(mp4, expected_size=(1620, 1080), require_ffprobe=False)
            self.assertTrue(res["passed"])
            self.assertEqual(res["sps"]["width"], 1620)
            self.assertEqual(res["sps"]["height"], 1080)

    def test_analyze_mmio_trace_q12_dual_stripe_resizer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            og_trace = self._write_trace(
                tdir / "og_q12.jsonl",
                [
                    {"type": "mem", "pa": "0xf3011204", "rw": "W", "size": 4, "val": hex((4016 << 16) | 3096)},
                    {"type": "mem", "pa": "0xf301120c", "rw": "W", "size": 4, "val": hex((2388 << 16) | 2016)},
                    {"type": "mem", "pa": "0xf3011210", "rw": "W", "size": 4, "val": hex((6888 << 16) | 6281)},
                    {"type": "mem", "pa": "0xf3111204", "rw": "W", "size": 4, "val": hex((4016 << 16) | 3096)},
                    {"type": "mem", "pa": "0xf311120c", "rw": "W", "size": 4, "val": hex((2388 << 16) | 2016)},
                    {"type": "mem", "pa": "0xf3111210", "rw": "W", "size": 4, "val": hex((6888 << 16) | 6281)},
                ],
            )
            ok = runner.analyze_mmio_trace(og_trace, expected_v_step_min=6500, expected_v_step_max=7200)
            self.assertTrue(ok["passed"], ok)
            self.assertEqual(ok["tracked_writes"]["campig+0x11210"], "0x1ae81889")
            self.assertEqual(ok["tracked_writes"]["camcore+0x11210"], "0x1ae81889")

            stock_trace = self._write_trace(
                tdir / "stock_q12.jsonl",
                [
                    {"type": "mem", "pa": "0xf3111204", "rw": "W", "size": 4, "val": hex((3392 << 16) | 3096)},
                    {"type": "mem", "pa": "0xf311120c", "rw": "W", "size": 4, "val": hex((2388 << 16) | 2016)},
                    {"type": "mem", "pa": "0xf3111210", "rw": "W", "size": 4, "val": hex((5818 << 16) | 6281)},
                ],
            )
            fail = runner.analyze_mmio_trace(stock_trace, expected_v_step_min=6500, expected_v_step_max=7200)
            self.assertFalse(fail["passed"])
            self.assertIn("v_step_q12=5818", fail["detail"])


if __name__ == "__main__":
    unittest.main()
