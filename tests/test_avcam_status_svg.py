"""Tests for tracked av-cam.bin denominators and deterministic SVG rendering."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import avcam_dashboard as dashboard  # noqa: E402
from tools.research import render_avcam_status as renderer  # noqa: E402


class AvcamStatusSvgTests(unittest.TestCase):
    def test_tracked_shards_validate_against_denominators(self) -> None:
        base = dashboard.load_denominators(renderer.DEFAULT_MAP_DIR)
        shards = dashboard.load_shards(renderer.DEFAULT_MAP_DIR)
        dashboard.validate(shards, base)
        self.assertEqual(len(base["commands"]), 285)
        self.assertEqual(len(base["tags"]), 748)
        self.assertEqual(len(base["mmio"]), 174)
        self.assertEqual(base["function_count"], 58144)

    def test_svg_renders_deterministically_as_valid_xml(self) -> None:
        svg = renderer.render_svg(renderer.DEFAULT_MAP_DIR)
        root = ET.fromstring(svg)
        self.assertTrue(root.tag.endswith("svg"))
        self.assertIn("ILCE-6400 av-cam.bin Deep-Analysis Progress", svg)
        self.assertEqual(svg, renderer.render_svg(renderer.DEFAULT_MAP_DIR))


if __name__ == "__main__":
    unittest.main()
