"""Guards for the remaining newline-terminated ``[SDF]`` bands (E4034).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and
committed as ``docs/avcam-map/sdf-nl-plain-*.jsonl`` and
``docs/avcam-map/sdf-nl-debug-*.jsonl``.  CI has no firmware image, so this test
checks the committed artifacts' internal consistency, the facts the evidence
record claims about them, and that no site of this slice re-claims a site
already mapped by E4030.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
PLAIN_LEDGER = MAP / "sdf-nl-plain-site-ledger.jsonl"
PLAIN_CONSUMERS = MAP / "sdf-nl-plain-consumers.jsonl"
DEBUG_LEDGER = MAP / "sdf-nl-debug-site-ledger.jsonl"
DEBUG_CONSUMERS = MAP / "sdf-nl-debug-consumers.jsonl"
OLD_ERROR_LEDGER = MAP / "error-untagged-site-ledger.jsonl"

IMAGE_SHA8 = "dd8f8d0c"
STUB = "0x63c26e94"
TEXT_LO = 0x63EDD6E2
TEXT_HI = 0x63EE3DAC
PLAIN_BANDS = {"plain": 254}
DEBUG_BANDS = {"debug": 98, "ccnr-encode": 6, "encode-jpeg-with-work": 3, "scn-encode": 2, "elsewhere": 1}
ZERO_REF = {"0x63ee01c0", "0x63ee3d66"}
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class SdfNewlineRemainderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.plain = load(PLAIN_LEDGER)
        cls.plain_consumers = load(PLAIN_CONSUMERS)
        cls.debug = load(DEBUG_LEDGER)
        cls.debug_consumers = load(DEBUG_CONSUMERS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.plain), 254)
        self.assertEqual(len({r["string_va"] for r in self.plain}), 184)
        self.assertEqual(len({r["fn_va"] for r in self.plain}), 65)
        self.assertEqual(len(self.plain_consumers), 65)
        self.assertEqual(sum(c["sites"] for c in self.plain_consumers), 254)

        self.assertEqual(len(self.debug), 110)
        self.assertEqual(len({r["string_va"] for r in self.debug}), 12)
        self.assertEqual(len({r["fn_va"] for r in self.debug}), 45)
        self.assertEqual(len(self.debug_consumers), 45)
        self.assertEqual(sum(c["sites"] for c in self.debug_consumers), 110)

        self.assertEqual(len(self.plain) + len(self.debug), 364)
        self.assertEqual(len({r["string_va"] for r in self.plain + self.debug}), 196)

    def test_band_partition(self) -> None:
        for rows, expected in ((self.plain, PLAIN_BANDS), (self.debug, DEBUG_BANDS)):
            counts: dict[str, int] = {}
            for r in rows:
                counts[r["band"]] = counts.get(r["band"], 0) + 1
            self.assertEqual(counts, expected)

    def test_rows_are_self_consistent(self) -> None:
        for rows in (self.plain, self.debug):
            adds = [int(r["add_va"], 16) for r in rows]
            self.assertEqual(adds, sorted(adds))
            self.assertEqual(len(adds), len(set(adds)))
            ldrs = [int(r["ldr_va"], 16) for r in rows]
            self.assertEqual(len(ldrs), len(set(ldrs)))
            for r in rows:
                with self.subTest(site=r["ldr_va"]):
                    self.assertTrue(r["text"].startswith("[SDF]"))
                    self.assertTrue(r["text"].endswith("\n"))
                    self.assertNotIn("\x00", r["text"])
                    ldr, add = int(r["ldr_va"], 16), int(r["add_va"], 16)
                    string = int(r["string_va"], 16)
                    start, size = int(r["fn_va"], 16), r["fn_size"]
                    self.assertLess(ldr, add)
                    self.assertLessEqual(add - ldr, 0x400)
                    self.assertLessEqual(start, ldr)
                    self.assertLess(ldr, start + size)
                    self.assertLess(add, start + size)
                    self.assertGreaterEqual(string, TEXT_LO)
                    self.assertLessEqual(string, TEXT_HI)
                    self.assertIn(r["transfer_kind"], {"bl", "b", "b.w"})
                    self.assertEqual(r["sink"], "discard-stub")
                    self.assertEqual(r["terminal_va"], STUB)
                    if r["transfer_kind"] == "b":
                        self.assertEqual(len(r["sink_chain"]), 1)
                        self.assertEqual(r["transfer_target"], r["sink_chain"][0])
                        self.assertNotEqual(r["transfer_target"], STUB)
                    else:
                        self.assertEqual(r["sink_chain"], [])
                        self.assertEqual(r["transfer_target"], STUB)
                    self.assertIs(r["tagged"], False)
                    self.assertIn(IMAGE_SHA8, r["notes"].lower())
                    for word in r["stack_args"]:
                        self.assertRegex(word["offset"], STACK_RE)
                        self.assertTrue(word["source"])
                    for field in ("r0", "r1", "r2", "r3", "gate"):
                        self.assertTrue(r[field])

    def test_transfer_kinds(self) -> None:
        kinds: dict[str, int] = {}
        for r in self.plain + self.debug:
            kinds[r["transfer_kind"]] = kinds.get(r["transfer_kind"], 0) + 1
        self.assertEqual(kinds, {"bl": 326, "b": 17, "b.w": 21})
        self.assertEqual(sum(1 for r in self.plain + self.debug if r["sink_chain"]), 17)

    def test_does_not_reclaim_e4030(self) -> None:
        old = load(OLD_ERROR_LEDGER)
        old_ldr = {r["ldr_va"] for r in old}
        old_strings = {r["string_va"] for r in old}
        mine = self.plain + self.debug
        self.assertEqual(len({r["ldr_va"] for r in mine} & old_ldr), 0)
        self.assertEqual(len({r["string_va"] for r in mine} & old_strings), 0)

    def test_zero_reference_strings_are_absent(self) -> None:
        strings = {r["string_va"] for r in self.plain + self.debug}
        self.assertEqual(strings & ZERO_REF, set())

    def test_consumers_match_the_sites(self) -> None:
        for rows, consumers in ((self.plain, self.plain_consumers), (self.debug, self.debug_consumers)):
            per_fn: dict[tuple[str, str], int] = {}
            for r in rows:
                key = (r["fn_va"], r["band"])
                per_fn[key] = per_fn.get(key, 0) + 1
            seen: dict[tuple[str, str], int] = {}
            for c in consumers:
                key = (c["fn_va"], c["band"])
                seen[key] = seen.get(key, 0) + c["sites"]
            self.assertEqual(seen, per_fn)
            for c in consumers:
                with self.subTest(fn=c["fn_va"]):
                    self.assertGreater(c["fn_size"], 0)
                    self.assertIn(IMAGE_SHA8, c["notes"].lower())
                    self.assertEqual(c["sink"], "discard-stub")
                    self.assertIsInstance(c["calls"], list)
                    for call in c["calls"]:
                        self.assertRegex(call, r"^0x[0-9a-f]{8}$")
                        self.assertNotEqual(call, "0x00000000")
                    for field in ("subsystem", "identity", "role", "inputs", "outputs", "returns", "notes"):
                        self.assertTrue(c[field])

    def test_true_entries_cover_their_site(self) -> None:
        """Twenty-two index rows start late (15 debug, 7 plain), so the ledger keeps the true entry."""
        for r in self.plain + self.debug:
            with self.subTest(site=r["ldr_va"]):
                self.assertLessEqual(int(r["fn_va"], 16), int(r["ldr_va"], 16))
                for c in (self.plain_consumers if r in self.plain else self.debug_consumers):
                    if c["fn_va"] == r["fn_va"]:
                        self.assertEqual(c["fn_size"], r["fn_size"])
                        break


if __name__ == "__main__":
    unittest.main()
