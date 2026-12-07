"""Unit tests for the DFE output-path Phase 0 scanner, shards, dashboard and SVG renderer."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest

from tools.research import dfeout_dashboard as dashboard
from tools.research import dfeout_domains as domains
from tools.research import dfeout_indexer as indexer
from tools.research import dfeout_scan as scan
from tools.research import dfeout_shards as shards
from tools.research import render_dfeout_status as renderer

ROOT = Path(__file__).resolve().parents[1]
TRACKED_MAP = ROOT / "docs" / "dfeout-map"
BASE = scan.ORIL_BASE


def _synthetic_image() -> bytes:
    """Two Thumb functions at BASE+0x00 and BASE+0x10.

    fn0: ldr r0,[pc,#4] (=0xFC0A7000); movs r1,#5; str r1,[r0,#8]; bx lr
    fn1: ldr r0,[pc,#4] (=0xFC0E1100); str r0,[r1,#0]; bx lr; nop
    """
    buf = bytearray(0x40)
    struct.pack_into("<HHHH", buf, 0x00, 0x4801, 0x2105, 0x6081, 0x4770)
    struct.pack_into("<I", buf, 0x08, 0xFC0A7000)
    struct.pack_into("<HHHH", buf, 0x10, 0x4801, 0x6008, 0x4770, 0xBF00)
    struct.pack_into("<I", buf, 0x18, 0xFC0E1100)
    struct.pack_into("<HH", buf, 0x20, 0xF7FF, 0xFFEE)  # bl fn0 from fn2
    struct.pack_into("<H", buf, 0x24, 0x4770)
    return bytes(buf)


def _synthetic_avcam_db(path: Path, data: bytes) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE function(va INTEGER PRIMARY KEY, size INTEGER NOT NULL, region TEXT NOT NULL,
                              origins TEXT NOT NULL);
        CREATE TABLE call_edge(site_va INTEGER, caller_va INTEGER, callee_va INTEGER, kind TEXT);
        CREATE TABLE string(va INTEGER PRIMARY KEY, text TEXT NOT NULL);
        CREATE TABLE string_ref(function_va INTEGER, string_va INTEGER, via TEXT, site_va INTEGER);
        CREATE TABLE mmio_ref(function_va INTEGER, address INTEGER, page INTEGER);
        """
    )
    conn.executemany("INSERT INTO meta VALUES (?, ?)", [
        ("image_sha256", hashlib.sha256(data).hexdigest()), ("oril_base", hex(BASE)),
    ])
    conn.executemany("INSERT INTO function VALUES (?, ?, 'code', 'prologue')", [
        (BASE, 0x0C), (BASE + 0x10, 0x0C), (BASE + 0x20, 0x06),
    ])
    conn.execute("INSERT INTO call_edge VALUES (?, ?, ?, 'bl')", (BASE + 0x20, BASE + 0x20, BASE))
    conn.executemany("INSERT INTO string VALUES (?, ?)", [
        (BASE + 0x30, "Mwrap start"), (BASE + 0x34, "LiveView enter"), (BASE + 0x38, "unrelated"),
    ])
    conn.execute("INSERT INTO string_ref VALUES (?, ?, 'ldr', ?)", (BASE + 0x20, BASE + 0x34, BASE + 0x20))
    conn.commit()
    conn.close()


class TestDfeoutScan(unittest.TestCase):
    def test_literal_base_store_and_passed_base(self) -> None:
        data = _synthetic_image()
        sites, stats = scan.scan_functions(data, [(BASE, 0x0C), (BASE + 0x10, 0x0C)])
        self.assertEqual(stats.functions_scanned, 2)
        writes = [s for s in sites if s.kind == "write"]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0].address, 0xFC0A7008)
        self.assertEqual(writes[0].value, 5)
        self.assertEqual(writes[0].width, 4)
        bases = [s for s in sites if s.kind == "base"]
        self.assertEqual([(b.function_va, b.address) for b in bases], [(BASE + 0x10, 0xFC0E1100)])

    def test_call_clobbers_argument_registers(self) -> None:
        # 0x0 ldr r0,[pc,#8] (-> 0xC); 0x2 bl 0x6; 0x6 str r1,[r0,#0]; 0x8 bx lr; 0xC .word
        buf = bytearray(0x10)
        struct.pack_into("<HHHHH", buf, 0, 0x4802, 0xF000, 0xF800, 0x6001, 0x4770)
        struct.pack_into("<I", buf, 0x0C, 0xFC0A7000)
        sites, _ = scan.scan_functions(bytes(buf), [(BASE, 0x0C)])
        self.assertFalse([s for s in sites if s.kind in ("read", "write")])

    def test_domains_cover_every_page_and_contract(self) -> None:
        self.assertEqual(len({p.page for p in domains.PAGES}), len(domains.PAGES))
        for p in domains.PAGES:
            self.assertIn(p.domain, domains.DOMAIN_IDS)
            self.assertEqual(p.page & 0xFFF, 0)
        self.assertEqual(len({c[0] for c in domains.CONTRACTS}), len(domains.CONTRACTS))
        self.assertEqual(domains.classify_string("Ofmt_Mwrap enable"), "O2B")
        self.assertEqual(domains.classify_string("RdcW0 start"), "O2C")
        self.assertIsNone(domains.classify_string("battery level"))

    def test_register_windows_override_the_page_domain(self) -> None:
        windows = domains.REGISTER_WINDOWS
        for w in windows:
            self.assertIn(w.domain, domains.DOMAIN_IDS)
            self.assertTrue(w.evidence)
            self.assertEqual(domains.page_of(w.start), domains.page_of(w.end - 1))
        for a, b in zip(windows, windows[1:]):
            self.assertLessEqual(a.end, b.start)
        # TrsSgc (E8102): id 0 sits on the O1B page 0xFC0A1000, ids 1/2 on pages that
        # are not target pages; all three windows belong to O2B.
        self.assertEqual(domains.domain_for_address(0xFC0A1500), "O2B")
        self.assertEqual(domains.domain_for_address(0xFC0A152C), "O2B")
        self.assertEqual(domains.domain_for_address(0xFC0A1530), "O1B")
        self.assertEqual(domains.domain_for_address(0xFC0A14FC), "O1B")
        self.assertEqual(domains.domain_for_address(0xFC0AB510), "O2B")
        self.assertTrue(domains.is_target(0xFC0A2524))
        self.assertFalse(domains.is_target(0xFC0A2530))
        self.assertIsNone(domains.domain_for_address(0xFC0AB000))
        self.assertNotIn(0xFC0AB000, domains.PAGE_BY_ADDR)


class TestDfeoutPipeline(unittest.TestCase):
    def test_synthetic_pipeline_and_state_carry_over(self) -> None:
        data = _synthetic_image()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            img = td_path / "av-cam.bin"
            img.write_bytes(data)
            db = td_path / "avcam_map.sqlite"
            _synthetic_avcam_db(db, data)
            out = td_path / "out"
            map_out = td_path / "map"
            dfe_db = indexer.build_index(img, db, out)
            counts = shards.build_shards(dfe_db, map_out)
            self.assertEqual(counts["registers"], 1)
            self.assertEqual(counts["functions"], 2)
            self.assertEqual(counts["strings"], 2)
            self.assertEqual(counts["pages"], len(domains.PAGES))
            self.assertEqual(counts["contracts"], len(domains.CONTRACTS))
            chains = [json.loads(line) for line in (out / "call-chains.jsonl").read_text().splitlines()]
            fn0 = next(c for c in chains if c["accessor"] == f"0x{BASE:08x}")
            self.assertEqual(fn0["roots"][0]["va"], f"0x{BASE + 0x20:08x}")
            summary = dashboard.write(map_out)
            self.assertEqual(summary["overall_pct"], 0.0)
            self.assertIn("0.00%", renderer.render_svg(map_out))
            # tracked shards hold no string text
            o2b = json.loads((map_out / "shards" / "O2B_formatter_output_mwrap.json").read_text())
            self.assertNotIn("Mwrap start", json.dumps(o2b))

            # promote one register with evidence; a rebuild keeps it
            reg = o2b["registers"][0]
            reg["state"], reg["evidence"] = "LOCATED", ["E0000:test"]
            (map_out / "shards" / "O2B_formatter_output_mwrap.json").write_text(json.dumps(o2b))
            shards.build_shards(dfe_db, map_out)
            again = json.loads((map_out / "shards" / "O2B_formatter_output_mwrap.json").read_text())
            self.assertEqual(again["registers"][0]["state"], "LOCATED")
            self.assertGreater(dashboard.compute_summary(map_out)["overall_pct"], 0.0)

    def test_image_hash_mismatch_fails_closed(self) -> None:
        data = _synthetic_image()
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            img = td_path / "av-cam.bin"
            img.write_bytes(data + b"\x00")
            db = td_path / "avcam_map.sqlite"
            _synthetic_avcam_db(db, data)
            with self.assertRaises(indexer.IndexError_):
                indexer.build_index(img, db, td_path / "out")


class TestDfeoutTrackedMap(unittest.TestCase):
    def test_tracked_map_validates_and_matches_svg(self) -> None:
        summary = dashboard.compute_summary(TRACKED_MAP)
        self.assertEqual(summary["image_sha256"],
                         "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e")
        self.assertEqual(summary["metrics"]["contracts"]["denominator"], len(domains.CONTRACTS))
        self.assertEqual(summary["metrics"]["pages"]["denominator"], len(domains.PAGES))
        self.assertEqual(renderer.main(["--check", "--map-dir", str(TRACKED_MAP),
                                        "--out", str(ROOT / "docs" / "images" / "dfeout-status.svg")]), 0)

    def test_fail_closed_on_tampered_shard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "shards").mkdir()
            (td_path / "denominators.json").write_text(
                (TRACKED_MAP / "denominators.json").read_text(encoding="utf-8"), encoding="utf-8")
            for p in (TRACKED_MAP / "shards").glob("O*.json"):
                (td_path / "shards" / p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
            target = td_path / "shards" / "O1A_dfetop_irq_status.json"
            data = json.loads(target.read_text(encoding="utf-8"))
            data["registers"].pop()
            target.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(dashboard.DashboardError):
                dashboard.compute_summary(td_path)

    def test_promotion_without_evidence_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "shards").mkdir()
            (td_path / "denominators.json").write_text(
                (TRACKED_MAP / "denominators.json").read_text(encoding="utf-8"), encoding="utf-8")
            for p in (TRACKED_MAP / "shards").glob("O*.json"):
                (td_path / "shards" / p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
            target = td_path / "shards" / "O2B_formatter_output_mwrap.json"
            data = json.loads(target.read_text(encoding="utf-8"))
            data["contracts"][0]["state"] = "SPEC_READY"
            data["contracts"][0]["evidence"] = []
            target.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(dashboard.DashboardError):
                dashboard.compute_summary(td_path)


if __name__ == "__main__":
    unittest.main()
