"""Guards for the untagged ``[ERROR]``-severity site ledger (E4030).

The ledger covers the part of ``error-untagged-census.jsonl`` below the
``[RC]`` band (consumer functions under ``0x63a00000``): ``[SDF]`` 100 sites,
``[ERROR]`` 16, ``[VDF]`` 4 and six ``FW: ... ERROR!`` texts that the string
extractor dropped.  CI has no firmware image, so this test checks the committed
artifacts' internal consistency and the facts the evidence record claims.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AVCAM = ROOT / "docs" / "avcam-map"
LEDGER = AVCAM / "error-untagged-site-ledger.jsonl"
CONSUMERS = AVCAM / "error-untagged-consumers.jsonl"
CENSUS = AVCAM / "error-untagged-census.jsonl"
TAGGED_LEDGER = AVCAM / "error-site-ledger.jsonl"
IMAGE_SHA8 = "dd8f8d0c"
BANDS = {"USDF": 100, "UTAIL": 26}
PREFIXES = {"[SDF]": 100, "[ERROR]": 16, "[VDF]": 4, "FW:": 6}
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")
VA_RE = re.compile(r"^0x[0-9a-f]{8}$")


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def prefix(text: str) -> str:
    for key in PREFIXES:
        if text.startswith(key):
            return key
    return text.split("]")[0] + "]"


class ErrorUntaggedLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(LEDGER)
        cls.consumers = load(CONSUMERS)
        cls.census = load(CENSUS)
        cls.tagged = load(TAGGED_LEDGER)

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 126)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 126)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 84)
        self.assertEqual(len({r["fn_va"] for r in self.rows}), 58)
        self.assertEqual(len(self.consumers), 58)
        self.assertEqual(len({c["fn_va"] for c in self.consumers}), 58)
        self.assertEqual(sum(c["sites"] for c in self.consumers), 126)
        for band, count in BANDS.items():
            with self.subTest(band=band):
                self.assertEqual(sum(1 for r in self.rows if r["band"] == band), count)

    def test_rows_are_self_consistent(self) -> None:
        adds = [int(r["add_va"], 16) for r in self.rows]
        self.assertEqual(adds, sorted(adds))
        for r in self.rows:
            with self.subTest(site=r["add_va"]):
                self.assertTrue(r["text"])
                self.assertIs(r["tagged"], False)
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
                for field in ("r0", "r1", "r2", "r3", "gate", "terminal_va", "transfer_va"):
                    self.assertTrue(r[field])
                self.assertRegex(r["terminal_va"], VA_RE)

    def test_sink_chains_end_where_recorded(self) -> None:
        stub = "0x63c26e94"
        for r in self.rows:
            with self.subTest(site=r["add_va"]):
                if r["transfer_kind"] == "bl" or r["terminal_va"] == r["transfer_target"]:
                    self.assertEqual(r["sink_chain"], [])
                    self.assertEqual(r["terminal_va"], r["transfer_target"])
                else:
                    self.assertTrue(r["sink_chain"])
                if r["sink"] == "discard-stub":
                    self.assertEqual(r["terminal_va"], stub)
                if r["transfer_target"] == stub:
                    self.assertEqual(r["sink"], "discard-stub")

    def test_site_prefix_census(self) -> None:
        counts: dict[str, int] = {}
        for r in self.rows:
            key = prefix(r["text"])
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
                    self.assertRegex(call, VA_RE)
                    self.assertNotEqual(call, "0x00000000")

    def test_no_overlap_with_the_tagged_ledger(self) -> None:
        self.assertEqual({r["add_va"] for r in self.rows} & {r["add_va"] for r in self.tagged}, set())

    def test_the_slice_is_exactly_the_census_band(self) -> None:
        band = {r["add_va"] for r in self.census if int(r["fn_va"], 16) < 0x63A00000}
        self.assertEqual(len(band), 126)
        self.assertEqual({r["add_va"] for r in self.rows}, band)
        self.assertEqual({r["string_va"] for r in self.rows},
                         {r["string_va"] for r in self.census if int(r["fn_va"], 16) < 0x63A00000})


if __name__ == "__main__":
    unittest.main()
