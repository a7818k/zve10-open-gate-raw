"""Guards for the newline-terminated ``[VDF-ABT]`` band (E4036).

The family has no ``string`` row: ``tools/research/avcam_image.py extract_strings``
accepts ``0x20..0x7e`` only, so both formats (they end ``0x0a``) are invisible to the
map DB.  The two ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and
committed as ``docs/avcam-map/vdf-abt-nl-{a,b}-{site-ledger,consumers}.jsonl``.  CI has
no firmware image, so this test checks the committed artifacts' internal consistency,
the facts the evidence record claims about them, and that no site re-claims a site of
another committed ledger.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"

LEDGERS = {
    "a": MAP / "vdf-abt-nl-a-site-ledger.jsonl",
    "b": MAP / "vdf-abt-nl-b-site-ledger.jsonl",
}
CONSUMERS = {
    "a": MAP / "vdf-abt-nl-a-consumers.jsonl",
    "b": MAP / "vdf-abt-nl-b-consumers.jsonl",
}

IMAGE_SHA8 = "dd8f8d0c"
STUB = "0x63c26e94"
FORMAT_4 = "[VDF-ABT]%s %s %dcd:0x%x\n"
FORMAT_6 = "[VDF-ABT]%s %s %dcd:0x%x,cid:%x,mid:%x\n"
TEXT_VAS = {"0x63ef0115": FORMAT_4, "0x63ef0cf5": FORMAT_6}
JOIN_ROWS = {
    "0x6371c296": "0x6371c2ce",
    "0x6372856a": "0x63728688",
    "0x6373398c": "0x637339c0",
    "0x63733a5c": "0x63733a90",
}
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")
EXTENT_RE = re.compile(
    r"(?:[Rr])outine extent 0x([0-9a-f]+)-0x([0-9a-f]+) \((\d+) B\): "
    r"the index row 0x([0-9a-f]+) size (\d+) "
)


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class VdfAbtNewlineBandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sites = {band: load(path) for band, path in LEDGERS.items()}
        cls.cons = {band: load(path) for band, path in CONSUMERS.items()}
        cls.all_sites = cls.sites["a"] + cls.sites["b"]
        cls.all_cons = cls.cons["a"] + cls.cons["b"]

    def test_cut_is_complete_and_disjoint(self) -> None:
        self.assertEqual(len(self.all_sites), 282)
        self.assertEqual(len(self.sites["a"]), 141)
        self.assertEqual(len(self.sites["b"]), 141)
        keys = [row["ldr_va"] for row in self.all_sites]
        self.assertEqual(len(set(keys)), 282, "an LDR site appears twice")
        self.assertEqual(
            {row["string_va"] for row in self.all_sites},
            set(TEXT_VAS),
            "the family has exactly two formats",
        )
        for row in self.all_sites:
            self.assertEqual(row["text"], TEXT_VAS[row["string_va"]])
            self.assertEqual(row["band"], f"vdf-abt-nl-{row['band'].split('-')[-1]}")

    def test_format_census(self) -> None:
        counts = {row["text"]: 0 for row in self.all_sites}
        for row in self.all_sites:
            counts[row["text"]] += 1
        self.assertEqual(counts[FORMAT_4], 277)
        self.assertEqual(counts[FORMAT_6], 5)
        self.assertEqual(
            sum(1 for row in self.sites["a"] if row["text"] == FORMAT_6), 1
        )
        self.assertEqual(
            sum(1 for row in self.sites["b"] if row["text"] == FORMAT_6), 4
        )

    def test_transfers_end_at_the_discard_stub(self) -> None:
        kinds = {"bl": 0, "b": 0, "b.w": 0}
        for row in self.all_sites:
            self.assertEqual(row["terminal_va"], STUB)
            self.assertEqual(row["sink"], "discard-stub")
            kinds[row["transfer_kind"]] += 1
            join = JOIN_ROWS.get(row["ldr_va"])
            if join is None:
                self.assertEqual(row["sink_chain"], [], row["ldr_va"])
                self.assertEqual(row["transfer_target"], STUB, row["ldr_va"])
            else:
                self.assertEqual(row["sink_chain"], [join], row["ldr_va"])
                self.assertEqual(row["transfer_target"], join, row["ldr_va"])
        self.assertEqual(kinds, {"bl": 277, "b": 4, "b.w": 1})

    def test_stack_arguments_match_the_format(self) -> None:
        for row in self.all_sites:
            offsets = [slot["offset"] for slot in row["stack_args"]]
            for offset in offsets:
                self.assertRegex(offset, STACK_RE)
            self.assertIn("sp+0x0", offsets, row["ldr_va"])
            if row["text"] == FORMAT_6:
                self.assertIn("sp+0x4", offsets, row["ldr_va"])
                self.assertIn("sp+0x8", offsets, row["ldr_va"])
            else:
                self.assertNotIn("sp+0x4", offsets, row["ldr_va"])
                self.assertNotIn("sp+0x8", offsets, row["ldr_va"])
            for slot in row["stack_args"]:
                self.assertRegex(slot["value"], r"0x6[0-9a-f]{7}")

    def test_every_site_lies_in_its_declared_extent(self) -> None:
        for row in self.all_sites:
            fn, size, site = int(row["fn_va"], 16), row["fn_size"], int(row["ldr_va"], 16)
            self.assertGreaterEqual(site, fn)
            self.assertLess(site, fn + size, row["ldr_va"])
            self.assertNotEqual(fn & 1, 1, "fn_va is not halfword aligned")

    def test_extent_sentence_agrees_with_the_fields(self) -> None:
        corrected = 0
        for row in self.all_sites:
            match = EXTENT_RE.search(row["notes"])
            self.assertIsNotNone(match, row["ldr_va"])
            entry, end, size, index_entry, index_size = match.groups()
            self.assertEqual(int(entry, 16), int(row["fn_va"], 16), row["ldr_va"])
            self.assertEqual(int(end, 16) - int(entry, 16), int(size), row["ldr_va"])
            self.assertEqual(int(size), row["fn_size"], row["ldr_va"])
            if "spans 0x" in row["notes"]:
                # rewritten sentence: the index row may differ from the true entry
                if int(entry, 16) == int(index_entry, 16):
                    self.assertIn("starts", row["notes"], row["ldr_va"])
                else:
                    corrected += 1
                    self.assertIn("B before the index row", row["notes"], row["ldr_va"])
            else:
                # untouched sentence: entry and extent are the index row's
                self.assertEqual(int(entry, 16), int(index_entry, 16), row["ldr_va"])
                self.assertEqual(int(index_size), row["fn_size"], row["ldr_va"])
        self.assertGreater(corrected, 0, "no late index entry was recorded")
        self.assertGreater(corrected, 0, "no late index entry was recorded")

    def test_consumers_cover_every_site(self) -> None:
        for band in ("a", "b"):
            ledger_fns = {row["fn_va"] for row in self.sites[band]}
            consumer_fns = {row["fn_va"] for row in self.cons[band]}
            self.assertEqual(ledger_fns, consumer_fns, band)
            self.assertEqual(len(self.cons[band]), len(consumer_fns), band)
            self.assertEqual(sum(row["sites"] for row in self.cons[band]), 141, band)
            for row in self.cons[band]:
                self.assertEqual(row["band"], f"vdf-abt-nl-{band}")
                self.assertEqual(row["subsystem"], "[VDF-ABT]")
                self.assertGreater(row["sites"], 0)
        self.assertIn(IMAGE_SHA8, json.dumps(self.all_sites), "notes must name the image")
        self.assertEqual(len(self.all_cons), 161)
        self.assertEqual(len({row["fn_va"] for row in self.all_cons}), 161)

    def test_no_site_is_claimed_by_another_ledger(self) -> None:
        claimed: dict[str, str] = {}
        for path in sorted(MAP.glob("*.jsonl")):
            if path.name.startswith("vdf-abt-nl-"):
                continue
            for row in load(path):
                for key in ("ldr_va", "string_va"):
                    if key in row:
                        claimed.setdefault(row[key], path.name)
        overlaps = [row["ldr_va"] for row in self.all_sites if row["ldr_va"] in claimed]
        self.assertEqual(overlaps, [], "VDF-ABT site re-claimed from another ledger")
        for text_va in TEXT_VAS:
            self.assertNotIn(text_va, claimed, "VDF-ABT text already in another ledger")


if __name__ == "__main__":
    unittest.main()
