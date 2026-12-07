#!/usr/bin/env python3
"""Tests for ``tools.research.avcam_a7m3_sensor_timing``."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import unittest

from tools.research import avcam_a7m3_sensor_timing as st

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
            if hashlib.sha256(data).hexdigest() == st.IMAGE_SHA256_404:
                return data
    return None


class SyntheticTests(unittest.TestCase):
    def test_mode_math(self) -> None:
        m = st.Mode(8, 0, 525, 2288, 525, 2, 72)
        self.assertAlmostEqual(m.frame_us, 16683.33, places=1)
        self.assertAlmostEqual(m.fps, 59.94, places=2)
        self.assertEqual(m.unit_period_q8, 0x0E96)  # 3734, the value upstream read as a V-total
        self.assertEqual(m.rt_entry_va, st.RT_T18_VA + 8 * 0x34)
        self.assertIsNone(st.Mode(27, 0, 1, 1, 0, 2, 72).fps)

    def test_modes_reads_layout(self) -> None:
        base = st.TIMING_VA
        size = st.CLOCK_VA - base + 8
        buf = bytearray(size)
        struct.pack_into("<HH", buf, st.CLOCK_VA - base, 72, 72)
        struct.pack_into("<4I", buf, 0, 455, 3300, 0, 910)
        buf[st.DESC_VA - base + 1] = 2
        m = st.modes(bytes(buf), base=base, count=1)[0]
        self.assertEqual((m.hmax, m.vmax, m.lines_per_unit, m.clock_mhz), (455, 3300, 2, 72))


@unittest.skipIf(_real_image() is None, "ILCE-7M3 4.04 av-cam.bin not present locally")
class RealImageTests(unittest.TestCase):
    def test_known_modes(self) -> None:
        ms = st.modes(_real_image())
        self.assertEqual(len(ms), 47)
        self.assertEqual(ms[0].clock_mhz, 72)
        self.assertEqual((ms[8].hmax, ms[8].vmax), (525, 2288))
        self.assertEqual((ms[19].record_va, ms[19].hmax, ms[19].vmax), (0x63E21120, 455, 3300))
        self.assertAlmostEqual(ms[19].fps, 47.952, places=3)
        self.assertAlmostEqual(ms[0].fps, 59.940, places=3)


if __name__ == "__main__":
    unittest.main()
