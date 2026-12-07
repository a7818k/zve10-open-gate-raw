"""Guards for the committed `[ADF][DBGCMD]` site ledger (E4015).

The ledger is generated from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) by the
scratch builder under ``loop/scratch/avcam-map/s2a/`` and committed as
``docs/avcam-map/dbgcmd-site-ledger.jsonl``. CI has no firmware image, so this
test checks the committed artifact's internal consistency and the facts the
evidence record claims about it.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "avcam-map" / "dbgcmd-site-ledger.jsonl"
PREFIX = "[ADF][DBGCMD]"
STUB = "0x63c26e94"
ROW_LESS_HANDLERS = {"0x6360c71c", "0x6360cda8", "0x6360e26c", "0x6360e414"}
NEW_HANDLER_CONSOLE_NAMES = 27


class DbgcmdSiteLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = [json.loads(line) for line in LEDGER.read_text(encoding="utf-8").splitlines()
                    if line.strip()]

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 136)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 122)
        self.assertEqual(len({r["handler_va"] for r in self.rows}), 101)
        self.assertEqual(sum(1 for r in self.rows if r["newline_terminated"]), 45)

    def test_rows_are_self_consistent(self) -> None:
        keys = [(int(r["string_va"], 16), int(r["ldr_va"], 16)) for r in self.rows]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), len(set(keys)))
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertTrue(r["text"].startswith(PREFIX))
                self.assertEqual(r["text"].endswith("\n"), r["newline_terminated"])
                self.assertEqual(int(r["target"], 16),
                                 (int(r["pool_word"], 16) + int(r["add_va"], 16) + 4) & 0xFFFFFFFF)
                self.assertEqual(r["bl_target"], STUB)
                self.assertIn(r["handler_basis"],
                              {"mid-body", "at-function-start", "table-row-at-ldr",
                               "index-row-2-late", "omitted-ldr-of-next"})

    def test_newline_strings_are_invisible_to_the_index(self) -> None:
        new = [r for r in self.rows if r["newline_terminated"]]
        self.assertEqual(len({r["string_va"] for r in new}), 33)
        self.assertEqual(len({r["handler_va"] for r in new}), 28)
        for r in new:
            with self.subTest(string=r["string_va"]):
                self.assertFalse(r["index_string"])
                self.assertFalse(r["index_string_ref"])
                self.assertTrue(r["handler_behavior"])

    def test_indexed_rows_stay_the_e4014_set(self) -> None:
        old = [r for r in self.rows if not r["newline_terminated"]]
        self.assertEqual(len(old), 91)
        self.assertEqual(len({r["string_va"] for r in old}), 89)
        self.assertTrue(all(r["index_string"] for r in old))
        self.assertEqual(sum(1 for r in old if r["index_string_ref"]), 29)

    def test_console_rows(self) -> None:
        row_less = {r["handler_va"] for r in self.rows if r["console_slot_va"] is None}
        self.assertEqual(row_less, ROW_LESS_HANDLERS)
        new = [r for r in self.rows if r["newline_terminated"]]
        names = {r["console_name"] for r in new if r["console_name"]}
        self.assertEqual(len(names), NEW_HANDLER_CONSOLE_NAMES)
        self.assertIn("ssreqp", names)
        self.assertIn("eboot", names)


if __name__ == "__main__":
    unittest.main()
