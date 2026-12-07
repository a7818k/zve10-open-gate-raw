"""Guards for the committed untagged `[CDIAG]` site ledger and consumer contracts (E4031).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) by the
orchestrator's merge of three band files plus two follow-up files and committed as
``docs/avcam-map/cdiag-untagged-site-ledger.jsonl`` / ``cdiag-untagged-consumers.jsonl``.
CI has no firmware image, so this test checks the committed artifacts' internal
consistency and the facts the evidence record claims about them.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "avcam-map" / "cdiag-untagged-site-ledger.jsonl"
CONSUMERS = ROOT / "docs" / "avcam-map" / "cdiag-untagged-consumers.jsonl"
CENSUS = ROOT / "docs" / "avcam-map" / "cdiag-untagged-census.jsonl"
TAGGED = ROOT / "docs" / "avcam-map" / "cdiag-site-ledger.jsonl"
TAGGED_CONSUMERS = ROOT / "docs" / "avcam-map" / "cdiag-consumers.jsonl"
IMAGE_SHA8 = "dd8f8d0c"
STUB = "0x63c26e94"
BANDS = {"core-ops", "ctrlif", "jpegdec", "jpegenc", "task", "cmpdata"}
# the seven sites of the two `[ERR][CDIAG]` formats the E4026 first-token census missed
EXTRAS = {("0x63a0f77c", "0x63a0f780"), ("0x63a0f984", "0x63a0f986"), ("0x63a0f9b8", "0x63a0f9ba"),
          ("0x63a0fa12", "0x63a0fa18"), ("0x63a0fb82", "0x63a0fb84"), ("0x63a0fbd0", "0x63a0fbd2"),
          ("0x63a0fbda", "0x63a0fbe0")}
# documented true extents where the Phase-0 table is wrong (E4031 section 5)
TRUE_EXTENT = {"0x63a0f390": 716, "0x63a0fa74": 476, "0x63a0ffc4": 128, "0x63a1089c": 36, "0x63a1093c": 404}
NEW_CONSUMERS = {"0x63a0f6d8", "0x63a0fa74", "0x63a0fe2c", "0x63a10220", "0x63a1089c", "0x63a1093c"}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class CdiagUntaggedLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(LEDGER)
        cls.consumers = load(CONSUMERS)
        cls.census = load(CENSUS)
        cls.tagged = load(TAGGED)

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 53)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 35)
        self.assertEqual(len({r["fn_va"] for r in self.rows}), 16)
        self.assertEqual(len({r["ldr_va"] for r in self.rows}), 53)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 53)
        self.assertEqual(len(self.consumers), 6)
        self.assertEqual({c["fn_va"] for c in self.consumers}, NEW_CONSUMERS)
        self.assertFalse({c["fn_va"] for c in self.consumers} &
                         {c["fn_va"] for c in load(TAGGED_CONSUMERS)})

    def test_completeness_arithmetic(self) -> None:
        # E4026 tagged ledger 49 sites / 39 strings plus this ledger 53 / 35 = the whole
        # `[CDIAG]`-containing LDR+ADD surface: 102 sites / 74 formats.
        self.assertEqual(len(self.tagged), 49)
        self.assertEqual(len({r["string_va"] for r in self.tagged}), 39)
        self.assertEqual(len(self.tagged) + len(self.rows), 102)
        self.assertEqual(len({r["string_va"] for r in self.tagged} |
                             {r["string_va"] for r in self.rows}), 74)
        self.assertFalse({(r["ldr_va"], r["add_va"]) for r in self.tagged} &
                         {(r["ldr_va"], r["add_va"]) for r in self.rows})

    def test_census_coverage_and_extras(self) -> None:
        census = {(r["ldr_va"], r["add_va"]): r for r in self.census}
        rows = {(r["ldr_va"], r["add_va"]): r for r in self.rows}
        self.assertEqual(len(census), 46)
        self.assertEqual(set(rows) - set(census), EXTRAS)
        for key, c in census.items():
            with self.subTest(site=key):
                r = rows[key]
                self.assertEqual(r["string_va"], c["string_va"])
                self.assertEqual(r["text"], c["text"])
        # the only fn_va correction among census rows is the TSK entry
        for key, c in census.items():
            if rows[key]["fn_va"] != c["fn_va"]:
                self.assertEqual((key, c["fn_va"], rows[key]["fn_va"]),
                                 (("0x63a1089c", "0x63a108a0"), "0x63a1089e", "0x63a1089c"))

    def test_rows_are_self_consistent(self) -> None:
        ldr = [int(r["ldr_va"], 16) for r in self.rows]
        self.assertEqual(ldr, sorted(ldr))
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertIs(r["tagged"], False)
                self.assertIn("[CDIAG]", r["text"])
                self.assertTrue(r["text"].endswith("\n"))
                self.assertEqual(r["transfer_kind"], "bl")
                self.assertEqual(r["transfer_target"], STUB)
                self.assertIn(r["band"], BANDS)
                self.assertIsInstance(r["stack_args"], list)
                for word in r["stack_args"]:
                    self.assertRegex(word["offset"], r"^sp\+0x[0-9a-f]+$")
                    self.assertIn("value", word)
                self.assertIn(IMAGE_SHA8, r["notes"].lower())

    def test_sites_lie_in_their_recorded_function(self) -> None:
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                start, size = int(r["fn_va"], 16), r["fn_size"]
                self.assertLessEqual(start, int(r["ldr_va"], 16))
                self.assertLess(int(r["ldr_va"], 16), start + size)
                self.assertLess(int(r["add_va"], 16), start + size)

    def test_extent_corrections(self) -> None:
        sizes = {r["fn_va"]: r["fn_size"] for r in self.rows}
        for fn, size in TRUE_EXTENT.items():
            self.assertEqual(sizes[fn], size)
        for c in self.consumers:
            self.assertEqual(c["fn_size"], sizes[c["fn_va"]])

    def test_two_err_prefixed_formats_are_included(self) -> None:
        texts = {r["string_va"]: r["text"] for r in self.rows}
        self.assertIn("[ERR][CDIAG][CTRLIF]NOT SUPPORTED -- COMMAND ID [0x%08X] [%s]\n",
                      texts.values())
        self.assertIn("[ERR][CDIAG][CTRLIF]NOT SUPPORTED(SENS_SET_DATA) -- MODE ID [0x%08X] [%s]\n",
                      texts.values())
        self.assertEqual(sum(1 for r in self.rows if r["text"].startswith("[ERR][CDIAG]")), 7)

    def test_no_text_survives_the_discard_stub(self) -> None:
        for r in self.rows:
            self.assertIn("0x63c26e94", r["transfer_target"])
            self.assertTrue(r["notes"])


if __name__ == "__main__":
    unittest.main()
