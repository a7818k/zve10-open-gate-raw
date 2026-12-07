"""Offline tests for ILCE-6100 V1.00 Patch A v4 and Patch B v2 ``ram_patch_ctl`` specs."""
from __future__ import annotations

import os
from pathlib import Path
import struct
import unittest

from project_paths import PROJECT_ROOT
from src.a6400.avcam import og_patch_specs_a6100 as og61


def _find_a6100_avcam() -> Path | None:
    env = os.environ.get("A6100_V100_AVCAM")
    for cand in (
        Path(env) if env else None,
        PROJECT_ROOT / "artifacts/analysis/a6100/av-cam.bin",
        Path(r"\\wsl.localhost\Ubuntu\home\alex\a6100-qemu-inputs\av-cam.bin"),
    ):
        if cand is not None and cand.is_file():
            return cand
    return None


class TestOgPatchSpecsA6100(unittest.TestCase):
    def test_real_a6100_patch_a_and_b_v2_specs(self) -> None:
        av_path = _find_a6100_avcam()
        if av_path is None:
            self.skipTest("ILCE-6100 V1.00 av-cam.bin not staged locally")

        image = av_path.read_bytes()

        spec_a = og61.build_patch_a_spec(image)
        self.assertEqual(len(spec_a.sites), 41)
        text_a = og61.format_spec(spec_a)
        self.assertIn("ORIL 0x035c6000 0x644f1000 0x000d0798", text_a)
        self.assertLess(len(text_a.encode("utf-8")), og61.RAM_PATCH_SPEC_BUF_SIZE)

        spec_b = og61.build_patch_b_spec(image)
        self.assertEqual(len(spec_b.sites), 172)

        spec_b2 = og61.build_patch_b_v2_spec(image)
        self.assertEqual(len(spec_b2.sites), 176)
        text_b2 = og61.format_spec(spec_b2)
        self.assertIn("ORIL 0x035c6000 0x644f1000 0x000d0798", text_b2)
        self.assertLess(len(text_b2.encode("utf-8")), og61.RAM_PATCH_SPEC_BUF_SIZE)

        # Verify Patch B v2 sets FE[6]+0x2F0 and FE[9]+0x2F0 output_aspect 1 -> 0
        aspect_sites = [s for s in spec_b2.sites if s.group == "camcore_4k_output_aspect"]
        self.assertEqual(len(aspect_sites), 2)
        for s in aspect_sites:
            self.assertEqual(struct.unpack("<I", s.stock)[0], 1)
            self.assertEqual(struct.unpack("<I", s.patched)[0], 0)


if __name__ == "__main__":
    unittest.main()
