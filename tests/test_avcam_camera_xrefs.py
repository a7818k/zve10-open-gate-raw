"""tools/research/avcam_camera_xrefs.py: camera-build citations and the other-build line filter."""
from pathlib import Path
import shutil
import unittest

from tools.research import avcam_camera_xrefs as cx
from tools.research import avcam_xbuild as xb

FIXTURE = Path(__file__).resolve().parents[1] / "artifacts" / "tests" / "avcam-camera-xrefs-fixture"


class HarvestTests(unittest.TestCase):
    def setUp(self):
        FIXTURE.mkdir(parents=True, exist_ok=True)
        (FIXTURE / "a.md").write_text(
            "Function `0x6379D618` applies the reglist; also 0x6379D618 again.\n"
            "The other build (90d515cf) has it at 0x6375AAAA.\n"
            "ILCE-6400A 1.01 uses 0x6375BBBB.\n"
            "Out of range 0x62000000 and 0x65000000.\n"
            "Table 0x6454c484 and RW 0x64200EFC.\n",
            encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(FIXTURE, ignore_errors=True)

    def test_collects_camera_lines_and_skips_other_builds(self):
        cites, skipped = cx.harvest(FIXTURE, ("a.md",))
        self.assertEqual(sorted(cites), [0x6379D618, 0x64200EFC, 0x6454C484])
        self.assertEqual(len(cites[0x6379D618]), 1)            # one citation per line
        self.assertEqual(cites[0x6379D618][0]["source"], "a.md:1")
        self.assertEqual(skipped, 2)

    def test_only_validated_methods_are_usable(self):
        T = xb.Translation
        self.assertTrue(cx.usable(T(1, 2, "function-exact")))
        self.assertTrue(cx.usable(T(1, 2, "code-window")))
        self.assertTrue(cx.usable(T(1, 2, "data-bracketed", "a..b delta +0x4 bytes-equal")))
        self.assertFalse(cx.usable(T(1, 2, "data-bracketed", "a..b delta +0x4 bytes-differ")))
        self.assertFalse(cx.usable(T(1, None, "unmatched-function")))


if __name__ == "__main__":
    unittest.main()
