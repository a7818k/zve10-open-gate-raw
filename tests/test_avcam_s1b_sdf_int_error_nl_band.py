"""Guards for the committed `[SDF][INT_ERROR]` band ledger and its consumer/source table (E4033).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) by three band workers and
their red-team, then merged and committed as ``docs/avcam-map/sdf-int-error-site-ledger.jsonl`` /
``sdf-int-error-consumers.jsonl``. CI has no firmware image, so this test checks the committed
artifacts' internal consistency and the facts the evidence record claims about them.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "avcam-map" / "sdf-int-error-site-ledger.jsonl"
CONSUMERS = ROOT / "docs" / "avcam-map" / "sdf-int-error-consumers.jsonl"
STUB = "0x63c26e94"
MACRO_FORMAT = "0x63ede99d"
PREFIX = "0x63ede9ec"
BANDS = {"assert-macro": 725, "develop-resize": 33, "jpeg-tanz-encode": 16,
         "jpeg-tanz-ready": 11, "jpeg-sort": 7, "split-encode": 4, "ccnr-encode": 1}
MERGE_POINTS = {"0x636dec92": 8, "0x636df19a": 5, "0x636def04": 4, "0x636df316": 2}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class SdfIntErrorLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(LEDGER)
        cls.consumers = load(CONSUMERS)
        cls.asserts = [r for r in cls.rows if r["band"] == "assert-macro"]
        cls.oneshots = [r for r in cls.rows if r["band"] != "assert-macro"]

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 797)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 50)
        self.assertEqual(len({r["fn_va"] for r in self.rows}), 293)
        self.assertEqual(len({r["ldr_va"] for r in self.rows}), 797)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 797)
        self.assertEqual(len(self.asserts), 725)
        self.assertEqual(len(self.oneshots), 72)
        self.assertEqual(len({r["fn_va"] for r in self.oneshots}), 16)
        self.assertEqual({r["band"]: len([x for x in self.rows if x["band"] == r["band"]]) for r in self.rows}, BANDS)

    def test_sorted_and_formats(self) -> None:
        order = [int(r["ldr_va"], 16) for r in self.rows]
        self.assertEqual(order, sorted(order))
        self.assertEqual({r["string_va"] for r in self.asserts}, {MACRO_FORMAT})
        for row in self.rows:
            self.assertTrue(row["text"].startswith("[SDF][INT_ERROR]"))
            # the texts end in 0x0a in the image: the extractor rejects them, the ledger drops the newline
            self.assertFalse(any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in row["text"]))
            self.assertNotIn("\n", row["text"])

    def test_single_discard_sink(self) -> None:
        self.assertEqual({r["transfer_target"] for r in self.rows}, {STUB})
        kinds = {"bl": len([r for r in self.rows if r["transfer_kind"] == "bl"]),
                 "tail-b": len([r for r in self.rows if r["transfer_kind"] == "tail-b"])}
        self.assertEqual(kinds, {"bl": 778, "tail-b": 19})
        one = {"bl": len([r for r in self.oneshots if r["transfer_kind"] == "bl"]),
               "tail-b": len([r for r in self.oneshots if r["transfer_kind"] == "tail-b"])}
        self.assertEqual(one, {"bl": 53, "tail-b": 19})
        # the four shared merge points carry the 19 tail-b sites; each count is stated in the row notes
        for merge, count in MERGE_POINTS.items():
            tail = [r for r in self.oneshots if r["transfer_kind"] == "tail-b" and merge in r["notes"]]
            self.assertEqual(len(tail), count, merge)
            for row in tail:
                self.assertIn(f"{count} sites of this ledger land there", row["notes"])

    def test_macro_provenance(self) -> None:
        lines = {r["line"] for r in self.asserts}
        self.assertEqual(len(lines), 554)
        self.assertEqual((min(lines), max(lines)), (25, 3869))
        self.assertEqual(len({r["fn_str"] for r in self.asserts}), 127)
        self.assertEqual(len({r["file_str"] for r in self.asserts}), 67)
        for row in self.asserts:
            self.assertIsInstance(row["line"], int)
            self.assertTrue(row["file_str"].endswith(".cpp"), row["file_str"])
            self.assertTrue(row["code_src"] and row["fn_str_va"] and row["file_str_va"])
            self.assertNotIn("left by the caller", row["code_src"])
            self.assertFalse(row["gate"].startswith("none"), row["ldr_va"])
            self.assertIn("image sha256 dd8f8d0c", row["notes"])
        # one function name and one file per host function (zero functions carry two)
        by_fn: dict[str, set[str]] = {}
        for row in self.asserts:
            by_fn.setdefault(row["fn_va"], set()).add((row["fn_str"], row["file_str"]))
        self.assertTrue(all(len(v) == 1 for v in by_fn.values()))

    def test_consumers(self) -> None:
        kinds = {k: len([r for r in self.consumers if r["kind"] == k]) for k in
                 ("stub", "macro", "source-table")}
        self.assertEqual(kinds, {"stub": 1, "macro": 1, "source-table": 67})
        stub = next(r for r in self.consumers if r["kind"] == "stub")
        self.assertEqual((stub["fn_va"], stub["fn_size"]), (STUB, 8))
        macro = next(r for r in self.consumers if r["kind"] == "macro")
        self.assertEqual(macro["fn_va"], MACRO_FORMAT)
        self.assertIn("725", macro["identity"] + macro["role"])
        self.assertIn(PREFIX, macro["role"])
        tables = [r for r in self.consumers if r["kind"] == "source-table"]
        self.assertEqual(sum(r["site_count"] for r in tables), 725)
        self.assertEqual(sum(r["host_functions"] for r in tables), 293)
        self.assertEqual(len({r["file_va"] for r in tables}), 67)
        names = {(f["va"], f["text"]) for r in tables for f in r["functions"]}
        self.assertEqual(len(names), 293)
        self.assertEqual(len({text for _, text in names}), 127)
        self.assertEqual(sum(f["sites"] for r in tables for f in r["functions"]), 725)

    def test_tables_match_the_ledger(self) -> None:
        tables = {r["file_va"]: r for r in self.consumers if r["kind"] == "source-table"}
        for file_va, table in tables.items():
            sites = [r for r in self.asserts if r["file_str_va"] == file_va]
            self.assertEqual(len(sites), table["site_count"], table["file"])
            self.assertEqual({r["fn_str_va"] for r in sites},
                             {f["va"] for f in table["functions"]}, table["file"])
            self.assertEqual({r["fn_va"] for r in sites}, {r["fn_va"] for r in sites})
            self.assertEqual(len({r["fn_va"] for r in sites}), table["host_functions"], table["file"])
        for row in self.asserts:
            self.assertIn(row["file_str_va"], tables)
            table = tables[row["file_str_va"]]
            self.assertEqual(table["file"], row["file_str"])
            self.assertEqual({f["va"]: f["text"] for f in table["functions"]}[row["fn_str_va"]], row["fn_str"])

    def test_extractor_defect_statement(self) -> None:
        # every format VA sits in the newline cluster above the DB-mapped tag range
        for row in self.rows:
            self.assertGreaterEqual(int(row["string_va"], 16), 0x63EDD6E2)
            self.assertLessEqual(int(row["string_va"], 16), 0x63EE3E4C)
            self.assertRegex(row["notes"], r"0x0a|newline|extract_strings")

    def test_prefix_is_recorded(self) -> None:
        self.assertTrue(all(PREFIX in r["notes"] for r in self.asserts if "0x63ede9ec" in r["notes"]))
        self.assertEqual(len([r for r in self.asserts if PREFIX in r["notes"]]), 637)


if __name__ == "__main__":
    unittest.main()
