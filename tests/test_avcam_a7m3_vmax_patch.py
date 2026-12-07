#!/usr/bin/env python3
"""Tests for ``tools.research.avcam_a7m3_vmax_patch``."""
from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest

from tools.research import avcam_a7m3_sensor_timing as st
from tools.research import avcam_a7m3_vmax_patch as vp

ROOT = Path(__file__).resolve().parents[1]


def _synthetic() -> bytes:
    buf = bytearray(st.TIMING_STRIDE * st.MODE_COUNT)
    for n in range(st.MODE_COUNT):
        struct.pack_into("<4I", buf, n * st.TIMING_STRIDE, 455, 3300, 0, 910)
    struct.pack_into("<I", buf, 27 * st.TIMING_STRIDE + 4, 1)
    return bytes(buf)


class VmaxPatchTests(unittest.TestCase):
    def test_parse_spec(self) -> None:
        self.assertEqual(vp.parse_spec("19=4064, 22=0x1000"), {19: 4064, 22: 0x1000})
        for bad in ("19", "47=100", "19=1", "19=70000"):
            with self.assertRaises(ValueError):
                vp.parse_spec(bad)

    def test_apply_changes_only_vmax_words(self) -> None:
        data = _synthetic()
        out, log = vp.apply(data, {19: 4064}, base=st.TIMING_VA)
        diff = [i for i in range(len(data)) if data[i] != out[i]]
        off = 19 * st.TIMING_STRIDE + 4
        self.assertTrue(diff and all(off <= i < off + 4 for i in diff))
        self.assertEqual(log[0]["old"], 3300)
        self.assertEqual(log[0]["va"], "0x63e21124")

    def test_apply_refuses_empty_record(self) -> None:
        with self.assertRaises(ValueError):
            vp.apply(_synthetic(), {27: 100}, base=st.TIMING_VA)

    def test_main_refuses_foreign_image(self) -> None:
        with tempfile.TemporaryDirectory() as t:
            src = Path(t, "in.bin")
            src.write_bytes(_synthetic())
            self.assertEqual(vp.main([str(src), str(Path(t, "o.bin")), "--set", "19=4064"]), 2)

    def test_run_sh_patches_only_the_run_copy(self) -> None:
        text = (ROOT / "emulators" / "qemu-a6400" / "run.sh").read_text()
        block = text[text.index('if [ -n "${AVCAM_MODE_VMAX:-}" ]'):]
        block = block[:block.index("\nfi\n")]
        self.assertIn("tools.research.avcam_a7m3_vmax_patch", block)
        self.assertNotIn("$D/av-cam.bin", block)


if __name__ == "__main__":
    unittest.main()
