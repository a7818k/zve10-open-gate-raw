"""Guards for the committed ``[ERROR]`` severity-tag ledgers (E4027).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) by the
orchestrator's merge of six band files and committed as
``docs/avcam-map/error-site-ledger.jsonl`` /
``error-consumers.jsonl`` / ``error-untagged-census.jsonl``.  CI has no
firmware image, so this test checks the committed artifacts' internal
consistency and the facts the evidence record claims about them.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "avcam-map" / "error-site-ledger.jsonl"
CONSUMERS = ROOT / "docs" / "avcam-map" / "error-consumers.jsonl"
CENSUS = ROOT / "docs" / "avcam-map" / "error-untagged-census.jsonl"
IMAGE_SHA8 = "dd8f8d0c"
STUB = "0x63c26e94"
LOGGERS = {"0x63d6c718", "0x63b2cbc4", "0x6394ec5c"}
ORPHANS = {"0x63f73a3f", "0x63f73a6c"}
BANDS = {1: 63, 2: 34, 3: 34, 4: 42, 5: 45, 6: 52}
PREFIXES = {
    "[RC]": 141,
    "[SDF]": 79,
    "[SFRA]": 20,
    "[MC]": 14,
    "[SFRS]": 8,
    "[ERROR]": 4,
    "[VEF]": 2,
    "[VDF]": 1,
    "FW: [ERROR]": 1,
}
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ErrorTagLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(LEDGER)
        cls.consumers = load(CONSUMERS)
        cls.census = load(CENSUS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 270)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 270)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 96)
        self.assertEqual(len({r["fn_va"] for r in self.rows}), 126)
        self.assertEqual(len(self.consumers), 126)
        self.assertEqual(len({c["fn_va"] for c in self.consumers}), 126)
        self.assertEqual(sum(c["sites"] for c in self.consumers), 270)
        self.assertEqual(sum(len(r["stack_args"]) for r in self.rows), 494)
        self.assertEqual(sum(1 for r in self.rows if r["sink_chain"]), 63)
        for band, count in BANDS.items():
            with self.subTest(band=band):
                self.assertEqual(sum(1 for r in self.rows if r["band"] == band), count)

    def test_rows_are_self_consistent(self) -> None:
        adds = [int(r["add_va"], 16) for r in self.rows]
        self.assertEqual(adds, sorted(adds))
        self.assertEqual(len(adds), len(set(adds)))
        for r in self.rows:
            with self.subTest(site=r["add_va"]):
                self.assertTrue(r["text"])
                self.assertIn("ERROR", r["text"])
                self.assertIs(r["tagged"], True)
                self.assertIn(r["transfer_kind"], {"bl", "b", "b.w"})
                self.assertIn(r["sink"], {"discard-stub", "logger"})
                self.assertIn(IMAGE_SHA8, r["notes"].lower())
                self.assertLess(int(r["ldr_va"], 16), int(r["add_va"], 16))
                start, size = int(r["fn_va"], 16), r["fn_size"]
                self.assertLessEqual(start, int(r["ldr_va"], 16))
                self.assertLess(int(r["ldr_va"], 16), start + size)
                self.assertLess(int(r["add_va"], 16), start + size)
                for word in r["stack_args"]:
                    self.assertRegex(word["offset"], STACK_RE)
                    self.assertTrue(word["source"])
                for field in ("r0", "r1", "r2", "r3", "gate"):
                    self.assertTrue(r[field])

    def test_sink_chains_end_where_recorded(self) -> None:
        for r in self.rows:
            with self.subTest(site=r["add_va"]):
                if r["transfer_kind"] == "bl" or r["terminal_va"] == r["transfer_target"]:
                    self.assertEqual(r["sink_chain"], [])
                    self.assertEqual(r["terminal_va"], r["transfer_target"])
                else:
                    self.assertTrue(r["sink_chain"])
                    self.assertNotEqual(r["transfer_target"], STUB)
                    self.assertNotIn(r["transfer_target"], LOGGERS)
                if r["sink"] == "discard-stub":
                    self.assertEqual(r["terminal_va"], STUB)
                else:
                    self.assertIn(r["terminal_va"], LOGGERS)
                if r["transfer_target"] == STUB:
                    self.assertEqual(r["sink"], "discard-stub")

    def test_site_prefix_census(self) -> None:
        counts: dict[str, int] = {}
        for r in self.rows:
            key = r["text"].split("]")[0] + "]"
            counts[key] = counts.get(key, 0) + 1
        self.assertEqual(counts, PREFIXES)

    def test_consumers_match_the_sites(self) -> None:
        per_fn: dict[str, int] = {}
        for r in self.rows:
            per_fn[r["fn_va"]] = per_fn.get(r["fn_va"], 0) + 1
        self.assertEqual({c["fn_va"] for c in self.consumers}, set(per_fn))
        for c in self.consumers:
            with self.subTest(fn=c["fn_va"]):
                self.assertEqual(c["sites"], per_fn[c["fn_va"]])
                self.assertGreater(c["fn_size"], 0)
                for field in ("subsystem", "identity", "role", "inputs", "outputs", "returns", "notes"):
                    self.assertTrue(c[field])
                self.assertIn(IMAGE_SHA8, c["notes"].lower())
                self.assertIn(c["sink"], {"discard-stub", "logger", "discard-stub+logger"})
                self.assertIsInstance(c["calls"], list)
                for call in c["calls"]:
                    self.assertRegex(call, r"^0x[0-9a-f]{8}$")
                    self.assertNotEqual(call, "0x00000000")

    def test_the_two_orphans_are_not_counted(self) -> None:
        strings = {r["string_va"] for r in self.rows} | {r["string_va"] for r in self.census}
        self.assertEqual(len(strings & ORPHANS), 0)
        self.assertEqual(len(strings), 96 + 140)

    def test_untagged_census(self) -> None:
        self.assertEqual(len(self.census), 551)
        self.assertEqual(len({r["add_va"] for r in self.census}), 551)
        self.assertEqual(len({r["string_va"] for r in self.census}), 140)
        self.assertEqual(sum(1 for r in self.census if r["indexed"]), 6)
        adds = [int(r["add_va"], 16) for r in self.census]
        self.assertEqual(adds, sorted(adds))
        tagged_strings = {r["string_va"] for r in self.rows}
        for r in self.census:
            with self.subTest(site=r["add_va"]):
                self.assertTrue("[ERROR]" in r["text"] or "ERROR!:" in r["text"])
                self.assertIn(IMAGE_SHA8, r["notes"].lower())
                self.assertNotIn(r["string_va"], tagged_strings)
                self.assertEqual(len(r["tags"]), 0) if not r["indexed"] else None
                self.assertLess(int(r["ldr_va"], 16), int(r["add_va"], 16))
                if r["fn_va"]:
                    start = int(r["fn_va"], 16)
                    self.assertLessEqual(start, int(r["ldr_va"], 16))


if __name__ == "__main__":
    unittest.main()
