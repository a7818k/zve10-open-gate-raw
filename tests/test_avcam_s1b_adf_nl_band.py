"""Guards for the newline-terminated ``[ADF]`` band (E4035).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and
committed as ``docs/avcam-map/adf-nl-a..d-{site-ledger,consumers}.jsonl``.  CI
has no firmware image, so this test checks the committed artifacts' internal
consistency, the facts the evidence record claims about them, and that no site
of this slice re-claims a site already mapped by E4015 (``[ADF][DBGCMD]``).
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
BANDS = ("a", "b", "c", "d")
DBGCMD_LEDGER = MAP / "dbgcmd-site-ledger.jsonl"

IMAGE_SHA8 = "dd8f8d0c"
STUB = "0x63c26e94"
TEXT_LO = 0x63E99D9B
TEXT_HI = 0x63EAD248
SITES = {"a": 271, "b": 272, "c": 272, "d": 272}
TEXTS = {"a": 213, "b": 241, "c": 245, "d": 265}
FUNCTIONS = {"a": 186, "b": 189, "c": 196, "d": 159}
TOTAL_SITES = 1087
TOTAL_TEXTS = 964
FAMILY_NEWLINE_TEXTS = 1027
ZERO_REFERENCE_TEXTS = 30
DBGCMD_TEXTS = 33
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")
CONVERSION_RE = re.compile(r"%(?!%)[-+ #0-9.*hlLzjt]*[diouxXeEfFgGaAcspn]")


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class AdfNewlineBandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.ledgers = {b: load(MAP / f"adf-nl-{b}-site-ledger.jsonl") for b in BANDS}
        cls.consumers = {b: load(MAP / f"adf-nl-{b}-consumers.jsonl") for b in BANDS}
        cls.rows = [row for b in BANDS for row in cls.ledgers[b]]

    def test_counts(self) -> None:
        for b in BANDS:
            with self.subTest(band=b):
                self.assertEqual(len(self.ledgers[b]), SITES[b])
                self.assertEqual(len({r["string_va"] for r in self.ledgers[b]}), TEXTS[b])
                self.assertEqual(len({r["fn_va"] for r in self.ledgers[b]}), FUNCTIONS[b])
                self.assertEqual(sum(c["sites"] for c in self.consumers[b]), SITES[b])
        self.assertEqual(len(self.rows), TOTAL_SITES)
        self.assertEqual(len({r["string_va"] for r in self.rows}), TOTAL_TEXTS)
        self.assertEqual(len({r["string_va"] for r in self.rows}) + ZERO_REFERENCE_TEXTS + DBGCMD_TEXTS,
                         FAMILY_NEWLINE_TEXTS)

    def test_band_partition(self) -> None:
        for b in BANDS:
            counts: dict[str, int] = {}
            for r in self.ledgers[b]:
                counts[r["band"]] = counts.get(r["band"], 0) + 1
            self.assertEqual(counts, {f"adf-nl-{b}": SITES[b]})

    def test_rows_are_self_consistent(self) -> None:
        adds = [int(r["add_va"], 16) for r in self.rows]
        self.assertEqual(len(adds), len(set(adds)))
        ldrs = [int(r["ldr_va"], 16) for r in self.rows]
        self.assertEqual(len(ldrs), len(set(ldrs)))
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertTrue(r["text"].startswith("[ADF]"))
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
                self.assertLess(int(r["transfer_va"], 16), start + size)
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
                conversions = CONVERSION_RE.findall(r["text"])
                self.assertEqual(len(r["stack_args"]), max(0, len(conversions) - 3))
                offsets = [word["offset"] for word in r["stack_args"]]
                self.assertEqual(offsets, [f"sp+0x{4 * i:x}" for i in range(len(offsets))])
                for word in r["stack_args"]:
                    self.assertRegex(word["offset"], STACK_RE)
                    self.assertTrue(word["source"].startswith("0x"))
                for field in ("r0", "r1", "r2", "r3", "gate"):
                    self.assertTrue(r[field])

    def test_does_not_reclaim_e4015(self) -> None:
        old = load(DBGCMD_LEDGER)
        old_ldr = {r["ldr_va"] for r in old}
        old_strings = {r["string_va"] for r in old}
        self.assertEqual(len({r["ldr_va"] for r in self.rows} & old_ldr), 0)
        self.assertEqual(len({r["string_va"] for r in self.rows} & old_strings), 0)

    def test_consumers_match_the_sites(self) -> None:
        for b in BANDS:
            per_fn: dict[tuple[str, str], int] = {}
            for r in self.ledgers[b]:
                key = (r["fn_va"], r["band"])
                per_fn[key] = per_fn.get(key, 0) + 1
            seen: dict[tuple[str, str], int] = {}
            for c in self.consumers[b]:
                key = (c["fn_va"], c["band"])
                seen[key] = seen.get(key, 0) + c["sites"]
            self.assertEqual(seen, per_fn)
            for c in self.consumers[b]:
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
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertLessEqual(int(r["fn_va"], 16), int(r["ldr_va"], 16))
                for c in self.consumers[r["band"][-1]]:
                    if c["fn_va"] == r["fn_va"]:
                        self.assertEqual(c["fn_size"], r["fn_size"])
                        break


if __name__ == "__main__":
    unittest.main()
