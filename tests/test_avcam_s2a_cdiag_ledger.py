"""Guards for the committed `[CDIAG]` site ledger and consumer contracts (E4026).

The ledgers are generated from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) by the
orchestrator's merge of six band files and committed as
``docs/avcam-map/cdiag-site-ledger.jsonl`` / ``cdiag-consumers.jsonl`` /
``cdiag-untagged-census.jsonl``.  CI has no firmware image, so this test checks
the committed artifacts' internal consistency and the facts the evidence record
claims about them.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "avcam-map" / "cdiag-site-ledger.jsonl"
CONSUMERS = ROOT / "docs" / "avcam-map" / "cdiag-consumers.jsonl"
CENSUS = ROOT / "docs" / "avcam-map" / "cdiag-untagged-census.jsonl"
PREFIX = "[CDIAG]"
STUB = "0x63c26e94"
IMAGE_SHA8 = "dd8f8d0c"
# four functions whose index row starts 2 B after the true `cmp r1,#2` entry
PRE_PROLOGUE = {"0x63a0fcb4", "0x63a0fd9c", "0x63a100a8", "0x63a10190"}
UNTAGGED_SITES = {"0x63a0f346", "0x63a10126", "0x63a101e2", "0x63a1028a", "0x63a103ba"}
DEAD_STRINGS = {"0x63f71365", "0x63f7161e"}


def conversions(text: str) -> int:
    return len(re.findall(r"%(?!%)[-+ #0-9.]*[diouxXeEfgGaAcspn]", text))


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class CdiagSiteLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(LEDGER)
        cls.consumers = load(CONSUMERS)
        cls.census = load(CENSUS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 49)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 39)
        self.assertEqual(len({r["fn_va"] for r in self.rows}), 29)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 49)
        self.assertEqual(sum(1 for r in self.rows if r["tagged"]), 44)
        self.assertEqual(len(self.consumers), 29)
        self.assertEqual(len({c["fn_va"] for c in self.consumers}), 29)
        self.assertEqual(len(self.census), 46)
        self.assertEqual(len({r["string_va"] for r in self.census}), 33)

    def test_rows_are_self_consistent(self) -> None:
        adds = [int(r["add_va"], 16) for r in self.rows]
        self.assertEqual(adds, sorted(adds))
        self.assertEqual(len(adds), len(set(adds)))
        for r in self.rows:
            with self.subTest(site=r["add_va"]):
                self.assertTrue(r["text"].startswith(PREFIX) or "[CDIAG]" in r["text"])
                self.assertEqual(r["transfer_target"], STUB)
                self.assertIn(r["transfer_kind"], {"bl"})
                self.assertEqual(r["band"] in {"core-ops", "ctrlif", "jpegdec", "jpegenc"}, True)
                self.assertIsInstance(r["stack_args"], list)
                for word in r["stack_args"]:
                    self.assertRegex(word["offset"], r"^sp\+0x[0-9a-f]+$")
                self.assertIn(IMAGE_SHA8, r["notes"].lower())

    def test_sites_lie_in_their_recorded_function(self) -> None:
        for r in self.rows:
            with self.subTest(site=r["add_va"]):
                start, size = int(r["fn_va"], 16), r["fn_size"]
                self.assertLessEqual(start, int(r["ldr_va"], 16))
                self.assertLess(int(r["ldr_va"], 16), start + size)
                self.assertLess(int(r["add_va"], 16), start + size)

    def test_pre_prologue_entries_are_recorded(self) -> None:
        entries = {r["fn_va"] for r in self.rows}
        self.assertLessEqual(PRE_PROLOGUE, entries)
        self.assertNotIn("0x63a0fcb6", entries)
        self.assertNotIn("0x63a0fd9e", entries)
        self.assertNotIn("0x63a100aa", entries)
        self.assertNotIn("0x63a10192", entries)

    def test_untagged_rows_are_the_five_known_sites(self) -> None:
        untagged = {r["add_va"] for r in self.rows if not r["tagged"]}
        self.assertEqual(untagged, UNTAGGED_SITES)
        for r in self.rows:
            if r["add_va"] in UNTAGGED_SITES:
                text = (r["notes"] + " ".join(str(v) for v in r.values())).lower()
                self.assertTrue("no string row" in text or "no row in the map db" in text)

    def test_discard_stub_and_dead_strings(self) -> None:
        self.assertTrue(all(r["transfer_target"] == STUB for r in self.rows))
        self.assertFalse(DEAD_STRINGS & {r["string_va"] for r in self.rows})
        self.assertFalse(DEAD_STRINGS & {r["string_va"] for r in self.census})

    def test_consumers_cover_the_ledger_functions(self) -> None:
        self.assertEqual({c["fn_va"] for c in self.consumers}, {r["fn_va"] for r in self.rows})
        for c in self.consumers:
            with self.subTest(function=c["fn_va"]):
                self.assertGreater(c["fn_size"], 0)
                self.assertTrue(c["identity"])
                self.assertTrue(c["role"])
                self.assertIsInstance(c["calls"], list)

    def test_census_is_disjoint_and_complete(self) -> None:
        ledger_adds = {r["add_va"] for r in self.rows}
        census_adds = [int(r["add_va"], 16) for r in self.census]
        self.assertEqual(census_adds, sorted(census_adds))
        self.assertEqual(len(census_adds), len(set(census_adds)))
        self.assertFalse(ledger_adds & {r["add_va"] for r in self.census})
        self.assertFalse({r["string_va"] for r in self.rows} & {r["string_va"] for r in self.census})
        # 49 ledger sites + 46 censused = the 95-site [CDIAG] family
        self.assertEqual(len(self.rows) + len(self.census), 95)
        for r in self.census:
            with self.subTest(site=r["add_va"]):
                self.assertTrue(r["text"].startswith(PREFIX))
                self.assertFalse(r["tagged"])
                self.assertEqual(r["state"], "unmapped")

    def test_conversion_counts_match_the_formats(self) -> None:
        histogram: dict[int, int] = {}
        for r in self.rows:
            n = conversions(r["text"])
            histogram[n] = histogram.get(n, 0) + 1
        self.assertEqual(sum(histogram.values()), 49)
        self.assertEqual(sorted(histogram), [0, 1, 2, 3, 4, 5, 6])


if __name__ == "__main__":
    unittest.main()
