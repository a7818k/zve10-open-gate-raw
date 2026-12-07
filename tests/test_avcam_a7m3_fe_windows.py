#!/usr/bin/env python3
"""Tests for ``tools.research.avcam_a7m3_fe_windows``.

The synthetic tests build a tiny image in memory.  The real-image test reads a
local ``av-cam.bin`` (ILCE-7M3 4.04) when one is present and skips otherwise;
set ``A7M3_AVCAM_BIN`` to point at it.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import unittest

from tools.research import avcam_a7m3_fe_windows as fw

ROOT = Path(__file__).resolve().parents[1]
CANDIDATES = (
    os.environ.get("A7M3_AVCAM_BIN", ""),
    str(ROOT / "artifacts" / "tests" / "a7m3-qemu-data" / "av-cam.bin"),
    str(ROOT / "artifacts" / "qemu-a7m3-4.04" / "data" / "av-cam.bin"),
)


def _real_image() -> bytes | None:
    for c in CANDIDATES:
        if c and Path(c).is_file():
            data = Path(c).read_bytes()
            if hashlib.sha256(data).hexdigest() == fw.IMAGE_SHA256_404:
                return data
    return None


class SyntheticTests(unittest.TestCase):
    BASE = 0x1000

    def test_parse_window_accepts_consistent_descriptor(self) -> None:
        blob = struct.pack("<10H", 6048, 4064, 0, 32, 6024, 4024, 12, 44, 6000, 4000)
        w = fw.parse_window(blob, 0)
        self.assertIsNotNone(w)
        self.assertEqual((w.out_w, w.out_h), (6000, 4000))
        self.assertAlmostEqual(w.aspect, 1.5)

    def test_parse_window_rejects_out_larger_than_valid(self) -> None:
        blob = struct.pack("<10H", 100, 100, 0, 0, 50, 50, 0, 0, 60, 40)
        self.assertIsNone(fw.parse_window(blob, 0))

    def test_parse_window_rejects_offset_overflow(self) -> None:
        blob = struct.pack("<10H", 100, 100, 0, 0, 100, 100, 50, 0, 60, 40)
        self.assertIsNone(fw.parse_window(blob, 0))

    def test_fe_records_walks_by_stride(self) -> None:
        stride, n = 0x40, 3
        data = bytearray(0x200)
        for i in range(n):
            struct.pack_into("<10H", data, 0x20 + i * stride, 200 + i, 100, 0, 0, 200 + i, 100, 0, 0, 190, 90)
        recs = fw.fe_records(bytes(data), table_va=self.BASE + 0x20, stride=stride, count=n, base=self.BASE)
        self.assertEqual([r.windows[0].read_w for r in recs], [200, 201, 202])

    def test_thumb_store_target_resolves_pic_store(self) -> None:
        # 0x00: ldr r2,[pc,#8] ; 0x02: add r2,pc ; 0x04: str.w r1,[r2,#0xc0] ; 0x08..: pad ; 0x0c: literal
        data = bytearray(0x40)
        struct.pack_into("<HH", data, 0, 0x4A02, 0x447A)
        struct.pack_into("<HH", data, 4, 0xF8C2, 0x10C0)
        lit_va = ((self.BASE + 0 + 4) & ~3) + 2 * 4
        struct.pack_into("<I", data, lit_va - self.BASE, 0x100)
        got = fw._thumb_store_target(bytes(data), self.BASE, base=self.BASE)
        # r2 = 0x100 + (0x1002 + 4) ; store = r2 + 0xc0
        self.assertEqual(got, (0x100 + self.BASE + 2 + 4 + 0xC0, 0xC0))


@unittest.skipIf(_real_image() is None, "ILCE-7M3 4.04 av-cam.bin not present locally")
class RealImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = _real_image()

    def test_full_frame_still_and_apsc_windows(self) -> None:
        recs = fw.fe_records(self.data)
        self.assertEqual(len(recs), 30)
        self.assertTrue(all(r.windows for r in recs))
        w4 = recs[4].windows[0]
        self.assertEqual((w4.read_w, w4.read_h, w4.valid_w, w4.valid_h, w4.out_w, w4.out_h),
                         (6048, 4064, 6024, 4024, 6000, 4000))
        w15 = recs[15].windows[0]
        self.assertEqual((w15.read_w, w15.read_h, w15.out_w, w15.out_h), (4032, 2976, 3936, 2624))
        self.assertEqual(recs[10].windows[0].out_h, 3376)

    def test_ee_rate_handlers_store_into_liroseq_block(self) -> None:
        got = {h.command_id: h.store_va - fw.LIROSEQ_PARAM_VA for h in fw.ee_rate_handlers(self.data)}
        self.assertEqual(got, {0x40E1: 0xB4, 0x410D: 0xB8, 0x40EB: 0xBC, 0x40EC: 0xC0})


if __name__ == "__main__":
    unittest.main()
