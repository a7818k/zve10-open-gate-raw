"""Guards for the newline-terminated ``[jpg]`` band (E4037/E4038).

The image has exactly four ``[jpg]`` texts and all four end ``0x0a``.  ``extract_strings``
accepts ``0x20..0x7e`` only, so neither has a ``string``/``string_tag`` row and the map DB
cannot see the family.  The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``)
and committed as ``docs/avcam-map/jpg-nl-{a,b}-{site-ledger,consumers}.jsonl``.  CI has no
firmware image, so this test checks the committed artifacts' internal consistency, the facts
the two evidence records claim about them, and that no site re-claims a site of another
committed ledger.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"

LEDGERS = {
    "a": MAP / "jpg-nl-a-site-ledger.jsonl",
    "b": MAP / "jpg-nl-b-site-ledger.jsonl",
}
CONSUMERS = {
    "a": MAP / "jpg-nl-a-consumers.jsonl",
    "b": MAP / "jpg-nl-b-consumers.jsonl",
}

IMAGE_SHA8 = "dd8f8d0c"
STUB = "0x63c26e94"
TEXT_VAS = {
    "0x63f7021f": "[jpg][err]%s(%d): %s\n",
    "0x63f7024b": "[jpg]%s: 0x%08X(%u)\n",
    "0x63f7030a": "[jpg]%s\n",
    "0x63f70489": "[jpg][err][%s] %s(%d): %s\n",
}
TEXT_SITES = {"0x63f7021f": 149, "0x63f7024b": 151, "0x63f7030a": 10, "0x63f70489": 15}
# The five invocations that reuse a pair-loaded format pointer and have no LDR+ADD pair.
REUSE_TRANSFERS = {
    "0x63a0a7fe", "0x63a0a80c", "0x63a0a89a", "0x63a0a8a8", "0x63a0ad8e",
}
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class JpgNewlineBandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sites = {band: load(path) for band, path in LEDGERS.items()}
        cls.cons = {band: load(path) for band, path in CONSUMERS.items()}
        cls.all_sites = cls.sites["a"] + cls.sites["b"]
        cls.all_cons = cls.cons["a"] + cls.cons["b"]

    def test_cut_is_complete_and_disjoint(self) -> None:
        self.assertEqual(len(self.sites["a"]), 160)
        self.assertEqual(len(self.sites["b"]), 165)
        self.assertEqual(len(self.all_sites), 325)
        for row in self.sites["a"]:
            self.assertLess(int(row["ldr_va"], 16), 0x63A092F0, row["ldr_va"])
        for row in self.sites["b"]:
            self.assertGreaterEqual(int(row["ldr_va"], 16), 0x63A092F0, row["ldr_va"])
        self.assertEqual(
            {row["string_va"] for row in self.all_sites},
            set(TEXT_VAS),
            "the family has exactly four formats",
        )
        for row in self.all_sites:
            self.assertEqual(row["text"], TEXT_VAS[row["string_va"]])
            self.assertEqual(row["band"], f"jpg-nl-{row['band'].split('-')[-1]}")

    def test_format_census(self) -> None:
        counts = {row["text"]: 0 for row in self.all_sites}
        for row in self.all_sites:
            counts[row["text"]] += 1
        for text_va, expected in TEXT_SITES.items():
            self.assertEqual(counts[TEXT_VAS[text_va]], expected, text_va)
        self.assertEqual(sum(1 for row in self.sites["b"] if "reuse_of" in row), 5)

    def test_one_row_per_invocation(self) -> None:
        transfers = [row["transfer_va"] for row in self.all_sites]
        self.assertEqual(len(set(transfers)), 325, "a transfer appears twice")
        reuse = {row["transfer_va"] for row in self.all_sites if "reuse_of" in row}
        self.assertEqual(reuse, REUSE_TRANSFERS)
        pairs = {(row["ldr_va"], row["add_va"]) for row in self.all_sites if "reuse_of" not in row}
        for row in self.all_sites:
            if "reuse_of" in row:
                self.assertIn((row["ldr_va"], row["add_va"]), pairs, "reuse row lacks its loading pair")
                self.assertIn(row["ldr_va"], row["reuse_of"], "reuse_of must name the loading pair")

    def test_transfers_end_at_the_discard_stub(self) -> None:
        kinds = {"bl": 0, "b": 0, "b.w": 0}
        for row in self.all_sites:
            self.assertEqual(row["terminal_va"], STUB)
            self.assertEqual(row["sink"], "discard-stub")
            kinds[row["transfer_kind"]] += 1
            if row["sink_chain"]:
                self.assertTrue(row["sink_chain"], row["transfer_va"])
                self.assertNotEqual(row["transfer_target"], STUB, row["transfer_va"])
            else:
                self.assertIn(STUB, row["transfer_target"].replace("#", ""), row["transfer_va"])
        self.assertEqual(kinds, {"bl": 300, "b": 24, "b.w": 1})

    def test_stack_arguments_are_well_formed(self) -> None:
        for row in self.all_sites:
            for slot in row["stack_args"]:
                self.assertRegex(slot["offset"], STACK_RE)
                self.assertTrue(slot["value"])

    def test_every_site_lies_in_its_declared_extent(self) -> None:
        for row in self.all_sites:
            fn, size, site = int(row["fn_va"], 16), row["fn_size"], int(row["ldr_va"], 16)
            self.assertGreaterEqual(site, fn)
            self.assertLess(site, fn + size, row["ldr_va"])
            self.assertNotEqual(fn & 1, 1, "fn_va is not halfword aligned")

    def test_consumers_cover_every_site(self) -> None:
        for band, expected in (("a", 160), ("b", 165)):
            ledger_fns = {row["fn_va"] for row in self.sites[band]}
            consumer_fns = {row["fn_va"] for row in self.cons[band]}
            self.assertEqual(ledger_fns, consumer_fns, band)
            self.assertEqual(len(self.cons[band]), len(consumer_fns), band)
            self.assertEqual(len(self.cons[band]), 29, band)
            self.assertEqual(sum(row["sites"] for row in self.cons[band]), expected, band)
            for row in self.cons[band]:
                self.assertEqual(row["band"], f"jpg-nl-{band}")
                self.assertEqual(row["subsystem"], "[jpg]")
                self.assertGreater(row["sites"], 0)
        self.assertEqual(len({row["fn_va"] for row in self.all_cons}), 58)
        self.assertIn(IMAGE_SHA8, json.dumps(self.all_sites), "notes must name the image")

    def test_no_site_is_claimed_by_another_ledger(self) -> None:
        claimed: dict[str, str] = {}
        for path in sorted(MAP.glob("*.jsonl")):
            if path.name.startswith("jpg-nl-"):
                continue
            for row in load(path):
                for key in ("ldr_va", "string_va"):
                    if key in row:
                        claimed.setdefault(row[key], path.name)
        overlaps = [row["ldr_va"] for row in self.all_sites if row["ldr_va"] in claimed]
        self.assertEqual(overlaps, [], "jpg site re-claimed from another ledger")
        for text_va in TEXT_VAS:
            self.assertNotIn(text_va, claimed, "jpg text already in another ledger")


if __name__ == "__main__":
    unittest.main()
