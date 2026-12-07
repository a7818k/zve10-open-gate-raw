"""Verify the bounded E8155 store order and its public per-writer manifest."""

import csv
import hashlib
import json
import re
import struct
import unittest
from pathlib import Path

from tools.research.dfeout_domains import domain_for_address


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs/evidence/manifests/8155-dfeout-60p-writers.csv"
REFERENCE = ROOT / "artifacts/analysis/dfeout-preview-census/stock-combined/movie60"


class StockWriterRoots(unittest.TestCase):
    def test_public_manifest(self):
        with MANIFEST.open(newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 355)
        self.assertEqual(len({r["writer_pc"] for r in rows}), 355)
        self.assertEqual(sum(int(r["distinct_addresses"]) for r in rows), 1205)
        self.assertEqual(sum(int(r["store_count"]) for r in rows), 29374)
        first = [int(r["first_store_rank"]) for r in rows]
        self.assertEqual(first, sorted(set(first)))
        self.assertEqual(first[0], 1)
        self.assertEqual(max(int(r["last_store_rank"]) for r in rows), 29374)
        for r in rows:
            self.assertTrue(r["firmware_roots"])
            self.assertLessEqual(int(r["first_us"]), int(r["last_us"]))

    def test_original_store_order(self):
        log, events = REFERENCE / "trace.txt", REFERENCE / "events.jsonl"
        if not log.is_file() or not events.is_file():
            self.skipTest("local E8143 stock joint MOVIE reference required")
        with events.open() as stream:
            marker, = [e["monotonic"] for line in stream
                       if (e := json.loads(line))["event"] == "movie"]
        pattern = re.compile(r"t=([\d.]+) cpu=\d+ STORE pc=(\w+) addr=(\w+) val=(\w+)")
        by_pc = {}
        digest = hashlib.sha256()
        rank = 0
        with log.open() as stream:
            for line in stream:
                match = pattern.search(line)
                if match is None:
                    continue
                elapsed = float(match[1]) - marker
                if not 0 <= elapsed <= 11.5:
                    continue
                pc, addr, value = (int(field, 16) for field in match.groups()[1:])
                domain = domain_for_address(addr)
                if domain is None:
                    continue
                rank += 1
                digest.update(struct.pack("<III", pc, addr, value))
                by_pc.setdefault(pc, []).append((rank, round(elapsed * 1_000_000), addr, domain))
        self.assertEqual(digest.hexdigest(),
                         "534d8d924de5ba19bd3d5026d6330e2959478fc98771290d7b59d594799a4acb")
        with MANIFEST.open(newline="") as stream:
            for r in csv.DictReader(stream):
                stores = by_pc.pop(int(r["writer_pc"], 16))
                self.assertEqual(stores[0][:2], (int(r["first_store_rank"]), int(r["first_us"])))
                self.assertEqual(stores[-1][:2], (int(r["last_store_rank"]), int(r["last_us"])))
                self.assertEqual(len(stores), int(r["store_count"]))
                self.assertEqual(len({s[2] for s in stores}), int(r["distinct_addresses"]))
                self.assertEqual({s[3] for s in stores}, set(r["domains"].split("|")))
        self.assertEqual(by_pc, {})
