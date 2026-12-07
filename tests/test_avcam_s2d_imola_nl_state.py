"""Guards for the newline-terminated Imola common-state band (E4055).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/imola-nl-state-{site-ledger,consumers}.jsonl``.  CI has no firmware image, so
this test checks the committed artifacts' internal consistency and the facts the evidence record
claims about them:

* 34 sites / 34 distinct texts / 10 host functions;
* every text starts with one of the five prefixes of the band and ends in a newline;
* no duplicate site, no duplicate text address;
* every transfer is ``bl 0x63d6c784`` (the live wrapper, not the ``0x63c26e94`` stub);
* the corrected entries (0x639cc638, 0x639cccb4, 0x639cdb70) and the corrected extent of 0x639cdc34;
* the three index rows that start two bytes late (0x639cc63a, 0x639cccb6, 0x639cdb72) are gone;
* the refuted phrasings of the verifier report are gone;
* one consumer row per host function, with the same keys as the E4032 consumer ledger.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
LEDGER = MAP / "imola-nl-state-site-ledger.jsonl"
CONSUMERS = MAP / "imola-nl-state-consumers.jsonl"
EVIDENCE = ROOT / "docs" / "evidence" / "4055-avcam-s2d-imola-nl-state.md"

SITES = 34
TEXTS = 34
FUNCTIONS = 10
PREFIXES = ("[IMLCMNSTATE]", "[IMLCMN    ]", "[IMLADEC   ]", "execute_msg", "handler")
LIVE_WRAPPER = "0x63d6c784"
STUB = "0x63c26e94"
HEX = re.compile(r"^0x[0-9a-f]+$")
FN_SIZES = {152: 2, 184: 2, 196: 2, 316: 3, 348: 1, 504: 2, 612: 3, 620: 3, 656: 15, 1060: 1}
FN_VAS = {
    "0x639ca448", "0x639ca640", "0x639ca8a4", "0x639cc638", "0x639cc820",
    "0x639cc8b8", "0x639cccb4", "0x639cd0d8", "0x639cdb70", "0x639cdc34",
}
# fn_va -> (fn_size, end address) for the entries this record corrected, and for the extent of 0x639cdc34
CORRECTED = {
    "0x639cc638": (184, 0x639cc6f0),
    "0x639cccb4": (1060, 0x639cd0d8),
    "0x639cdb70": (196, 0x639cdc34),
    "0x639cdc34": (316, 0x639cdd70),
}
# index rows that start two bytes late; they must not survive as fn_va
LATE_ENTRIES = ("0x639cc63a", "0x639cccb6", "0x639cdb72")
# phrasings the verifier refuted; they must not come back in the ledgers or the consumers
REFUTED_LEDGER = (
    "entry+0x12", "entry+0xc", "entry+0xe", "entry+0xd", "22 B routine", "Index extent is 8 B",
    "DISAGREEMENT", "none of the three has an indexed BL caller", "sole in-image caller: bl at 0x639ccee8 in 0x639cccb6",
)
REFUTED_RECORD = (
    "all four are the same byte", "All 34 band sites therefore", "branch to `0x639ccabc` (nine)",
    "(182, not 190)", "22 B routine", "4,680 bytes", "Status:** `verified`",
)
BANDS = {
    "imola-common-create": 2,
    "imola-common-fw": 1,
    "imola-common-remove": 3,
    "imola-dec-exec": 2,
    "imola-dec-open": 3,
    "imola-state-clk": 4,
    "imola-state-event": 15,
    "imola-state-finalize": 3,
    "imola-state-init": 1,
}
SITE_KEYS = {
    "band", "tagged", "string_va", "text", "subsystem", "ldr_va", "add_va", "fn_va", "fn_size",
    "transfer_va", "transfer_kind", "transfer_target", "r0", "r1", "r2", "r3", "stack_args",
    "gate", "reachable_by", "notes",
}
CONSUMER_KEYS = {
    "fn_va", "fn_size", "subsystem", "identity", "role", "inputs", "outputs", "calls", "returns",
    "notes",
}
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ImolaNewlineStateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(LEDGER)
        cls.consumers = load(CONSUMERS)
        cls.evidence = EVIDENCE.read_text(encoding="utf-8")
        cls.ledger_text = LEDGER.read_text(encoding="utf-8")
        cls.consumer_text = CONSUMERS.read_text(encoding="utf-8")

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), SITES)
        self.assertEqual(len({r["string_va"] for r in self.rows}), TEXTS)
        self.assertEqual({r["fn_va"] for r in self.rows}, FN_VAS)
        self.assertEqual(len(self.consumers), FUNCTIONS)
        counts: dict[str, int] = {}
        for r in self.rows:
            counts[r["band"]] = counts.get(r["band"], 0) + 1
        self.assertEqual(counts, BANDS)
        sizes: dict[int, int] = {}
        for r in self.rows:
            sizes[r["fn_size"]] = sizes.get(r["fn_size"], 0) + 1
        self.assertEqual(sizes, FN_SIZES)

    def test_required_keys(self) -> None:
        for r in self.rows:
            with self.subTest(site=r.get("ldr_va")):
                self.assertEqual(set(r), SITE_KEYS)
        for c in self.consumers:
            with self.subTest(fn=c.get("fn_va")):
                self.assertEqual(set(c), CONSUMER_KEYS)

    def test_rows_are_self_consistent(self) -> None:
        ldrs = [int(r["ldr_va"], 16) for r in self.rows]
        adds = [int(r["add_va"], 16) for r in self.rows]
        strings = [int(r["string_va"], 16) for r in self.rows]
        self.assertEqual(len(ldrs), len(set(ldrs)))
        self.assertEqual(len(adds), len(set(adds)))
        self.assertEqual(len(strings), len(set(strings)))
        self.assertEqual(ldrs, sorted(ldrs))
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertTrue(r["text"].startswith(PREFIXES), r["text"][:24])
                self.assertTrue(r["text"].endswith("\n"))
                self.assertNotIn("\x00", r["text"])
                self.assertFalse(r["tagged"])
                for key in ("ldr_va", "add_va", "string_va", "fn_va", "transfer_va"):
                    self.assertRegex(r[key], HEX)
                self.assertRegex(r["transfer_target"], HEX)
                self.assertGreaterEqual(int(r["add_va"], 16), int(r["ldr_va"], 16))
                self.assertIsInstance(r["fn_size"], int)
                self.assertGreater(r["fn_size"], 0)
                self.assertGreaterEqual(int(r["ldr_va"], 16), int(r["fn_va"], 16))
                self.assertLess(int(r["ldr_va"], 16), int(r["fn_va"], 16) + r["fn_size"])
                self.assertEqual(r["transfer_kind"], "bl")
                self.assertEqual(r["transfer_target"], LIVE_WRAPPER)
                self.assertNotEqual(r["transfer_target"], STUB)
                self.assertTrue(r["r0"] and r["r1"] and r["r2"] and r["r3"])
                self.assertTrue(r["gate"] and r["reachable_by"] and r["notes"])
                self.assertIn("dd8f8d0c", r["notes"])
                self.assertIsInstance(r["stack_args"], list)
                for arg in r["stack_args"]:
                    self.assertEqual(set(arg), {"offset", "source"})
                    self.assertRegex(arg["offset"], STACK_RE)
                    self.assertTrue(arg["source"])

    def test_prefix_distribution(self) -> None:
        counts = {p: 0 for p in PREFIXES}
        for r in self.rows:
            for p in PREFIXES:
                if r["text"].startswith(p):
                    counts[p] += 1
                    break
            else:  # pragma: no cover - guarded above
                self.fail(f"no prefix: {r['text'][:24]!r}")
        self.assertEqual(counts, {"[IMLCMNSTATE]": 22, "[IMLCMN    ]": 5, "[IMLADEC   ]": 3,
                                  "execute_msg": 2, "handler": 2})

    def test_corrected_entries(self) -> None:
        by_fn = {c["fn_va"]: c for c in self.consumers}
        self.assertEqual(set(by_fn), FN_VAS)
        for va, (size, end) in CORRECTED.items():
            with self.subTest(fn=va):
                self.assertEqual(int(va, 16) + size, end)
                if va in by_fn:
                    self.assertEqual(by_fn[va]["fn_size"], size)
                    self.assertIn("CORRECTED", by_fn[va]["notes"])
        for r in self.rows:
            if r["fn_va"] in CORRECTED:
                self.assertEqual(r["fn_size"], CORRECTED[r["fn_va"]][0], r["ldr_va"])
        fn_keys = {r["fn_va"] for r in self.rows} | {c["fn_va"] for c in self.consumers}
        for late in LATE_ENTRIES:
            self.assertNotIn(late, fn_keys)

    def test_consumers_match_sites(self) -> None:
        by_fn = {c["fn_va"]: c for c in self.consumers}
        for r in self.rows:
            c = by_fn[r["fn_va"]]
            self.assertEqual(c["fn_size"], r["fn_size"], r["fn_va"])
        # the dispatcher carries 15 sites and its extent is the index row, exact
        self.assertEqual(sum(1 for r in self.rows if r["fn_va"] == "0x639cc8b8"), 15)
        self.assertEqual(by_fn["0x639cc8b8"]["fn_size"], 656)
        self.assertEqual(sum(1 for r in self.rows if r["fn_va"] == "0x639cdc34"), 3)
        self.assertIn("state byte [r1+2]", " ".join(r["gate"] for r in self.rows))
        self.assertIn("0x639cd0d8", self.evidence)

    def test_refuted_phrases_absent(self) -> None:
        for bad in REFUTED_LEDGER:
            with self.subTest(ledger=bad):
                self.assertNotIn(bad, self.ledger_text)
                self.assertNotIn(bad, self.consumer_text)
        for bad in REFUTED_RECORD:
            with self.subTest(record=bad):
                self.assertNotIn(bad, self.evidence)

    def test_evidence_record(self) -> None:
        self.assertIn("dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209", self.evidence)
        self.assertIn("Status:** `revised`", self.evidence)
        for name in ("imola-nl-state-site-ledger.jsonl", "imola-nl-state-consumers.jsonl"):
            self.assertIn(name, self.evidence)
        for va in ("0x639cc8b8", "0x63c26e94", "0x639cc638", "0x639cccb4", "0x639cdb70", "0x639cdc34"):
            self.assertIn(va, self.evidence)
        self.assertIn("1,919 instructions", self.evidence)
        self.assertIn("4,648 bytes", self.evidence)
        self.assertIn("14 B routine", self.evidence)


if __name__ == "__main__":
    unittest.main()
