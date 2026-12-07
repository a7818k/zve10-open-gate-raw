"""Unit tests for the libObj.so Phase 0 scanner, shards, dashboard, and SVG renderer."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from tools.research import libobj_dashboard as dashboard
from tools.research import libobj_domains as domains
from tools.research import libobj_indexer as indexer
from tools.research import libobj_shards as shards
from tools.research import render_libobj_status as renderer
from tests.test_libmpr_phase0 import _make_synthetic_elf

ROOT = Path(__file__).resolve().parents[1]
TRACKED_MAP = ROOT / "docs" / "libobj-map"


class TestLibobjPhase0(unittest.TestCase):
    def test_synthetic_elf_pipeline(self) -> None:
        elf = _make_synthetic_elf()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            img_path = td_path / "libObj.so"
            img_path.write_bytes(elf)
            out_dir = td_path / "out"
            db_path = indexer.build_index(img_path, out_dir)
            counts = shards.build_shards(db_path, out_dir)
            self.assertEqual(counts["exports"], 1)
            self.assertEqual(counts["imports"], 1)
            self.assertEqual(counts["tags"], 2)
            self.assertEqual(counts["functions"], 1)
            summary = dashboard.write(out_dir)
            self.assertEqual(summary["overall_pct"], 0.0)
            svg = renderer.render_svg(out_dir)
            self.assertIn("0.00%", svg)

    def test_tracked_map_validates_and_matches_svg(self) -> None:
        summary = dashboard.compute_summary(TRACKED_MAP)
        self.assertEqual(summary["metrics"]["abi"]["denominator"], len(domains.ABI_CONTRACTS))
        self.assertEqual(summary["metrics"]["exports"]["denominator"], 1853)
        self.assertEqual(summary["metrics"]["imports"]["denominator"], 1919)
        self.assertEqual(summary["metrics"]["tags"]["denominator"], 1548)
        self.assertEqual(summary["metrics"]["functions"]["denominator"], 60213)
        self.assertEqual(renderer.main(["--check"]), 0)

    def test_fail_closed_on_tampered_shard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "shards").mkdir()
            (td_path / "denominators.json").write_text(
                (TRACKED_MAP / "denominators.json").read_text(encoding="utf-8"), encoding="utf-8"
            )
            for p in (TRACKED_MAP / "shards").glob("O*.json"):
                (td_path / "shards" / p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
            o2b = td_path / "shards" / "O2B_movie_encoder_mpracsr.json"
            data = json.loads(o2b.read_text(encoding="utf-8"))
            data["exports"].pop()
            o2b.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(dashboard.DashboardError):
                dashboard.compute_summary(td_path)


if __name__ == "__main__":
    unittest.main()
