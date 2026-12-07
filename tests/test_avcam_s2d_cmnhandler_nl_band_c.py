"""Guards for the committed newline-terminated `[CMNHANDLER]` band-c ledgers (E4050).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/cmnhandler-nl-c-*.jsonl``. CI has no firmware image, so this test checks the
committed artifacts' internal consistency and the facts the evidence record claims about them.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
SITES = MAP / "cmnhandler-nl-c-site-ledger.jsonl"
CONS = MAP / "cmnhandler-nl-c-consumers.jsonl"
EVIDENCE = ROOT / "docs" / "evidence" / "4050-avcam-s2d-cmnhandler-nl-band-c.md"
IMAGE_SHA = "dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209"
LIVE_LOGGER = "0x63d6c784"
DISCARD_STUB = "0x63c26e94"
# 0x63d6c784 -> 0x639e2b60 -> 0x639e2b10; 0x639e2b60 also calls 0x639e2854, but as a sibling of
# 0x639e2b10 and not through it (0x639e2b10 is 80 B, 0x639e2b10..0x639e2b60, and never calls it).
SINK_CHAIN = ["0x63d6c784", "0x639e2b60"]
TERMINAL_VA = "0x639e2b10"
SIBLING_VA = "0x639e2854"
D1_ENTRY = "0x639c1b10"
D1_SIZE = 32
D1_END = 0x639c1b30
SITE_FNS = {"0x639c1844": 2, "0x639c18ac": 1, "0x639c18e8": 7, "0x639c1ad4": 1}
EXTENTS = {"0x639c1844": 104, "0x639c18ac": 60, "0x639c18e8": 492, "0x639c1ad4": 60}
# the `stm.w sp,{r4,r8}` that writes sp+0x0/sp+0x4 for each 0x639c18e8 log record
FRAME_STMS = {
    "0x639c18f8": "0x639c190e",
    "0x639c1936": "0x639c193c",
    "0x639c197a": "0x639c197e",
    "0x639c19a6": "0x639c19b6",
    "0x639c19e6": "0x639c19ea",
}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class CmnHandlerNewlineBandCTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(SITES)
        cls.cons = load(CONS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 11)
        self.assertEqual(len({r["ldr_va"] for r in self.rows}), 11)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 11)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 11)
        self.assertEqual(len({r["text"] for r in self.rows}), 11)
        self.assertEqual(len(self.cons), 5)
        self.assertEqual({c["fn_va"] for c in self.cons}, set(SITE_FNS) | {D1_ENTRY})

    def test_sites_are_sorted_and_newline_band(self) -> None:
        ldr = [int(r["ldr_va"], 16) for r in self.rows]
        self.assertEqual(ldr, sorted(ldr))
        self.assertEqual([r["ldr_va"] for r in self.rows],
                         ["0x639c1852", "0x639c187c", "0x639c18c8", "0x639c18f8", "0x639c1936",
                          "0x639c197a", "0x639c19a6", "0x639c19e6", "0x639c1a58", "0x639c1a92",
                          "0x639c1af2"])
        for row in self.rows:
            self.assertEqual(row["band"], "cmnhandler-nl-c")
            self.assertTrue(row["text"].startswith("[CMNHANDLER]"), row["text"])
            self.assertTrue(row["text"].endswith("\n"), row["text"])
            self.assertFalse(row["tagged"])
            literal = row["notes"].split("literal 0x")[1].split(" at ")[0]
            self.assertEqual(row["string_va"], "0x" + format(
                int(row["add_va"], 16) + 4 + int(literal, 16), "x"))

    def test_transfer_and_sink(self) -> None:
        for row in self.rows:
            self.assertEqual(row["transfer_kind"], "bl")
            self.assertEqual(row["transfer_target"], LIVE_LOGGER)
            self.assertNotEqual(row["transfer_target"], DISCARD_STUB)
            self.assertEqual(row["sink"], "logger")
            self.assertEqual(row["sink_chain"], SINK_CHAIN)
            self.assertEqual(row["terminal_va"], TERMINAL_VA)
            # the rejected second edge 0x639e2b10 -> 0x639e2854 must not come back
            self.assertNotIn(SIBLING_VA, row["sink_chain"])
            self.assertIn(SIBLING_VA, row["notes"])
            self.assertIn("sibling", row["notes"])
            self.assertTrue(row["notes"].endswith(IMAGE_SHA), row["ldr_va"])
            self.assertIn("0x63f5559d", row["notes"])

    def test_no_malformed_address(self) -> None:
        for row in self.rows:
            self.assertNotIn("0x0x", json.dumps(row), row["ldr_va"])
        for row in self.cons:
            self.assertNotIn("0x0x", json.dumps(row), row["fn_va"])

    def test_function_counts_and_extents(self) -> None:
        counts: dict[str, int] = {}
        for row in self.rows:
            counts[row["fn_va"]] = counts.get(row["fn_va"], 0) + 1
            self.assertEqual(row["fn_size"], EXTENTS[row["fn_va"]])
        self.assertEqual(counts, SITE_FNS)
        self.assertIn("0x639c1b10..0x639c1b16", self.rows[-1]["notes"])
        self.assertIn(D1_ENTRY, self.rows[-1]["notes"])
        self.assertIn("ev_e8a71159101f801f477a301bbfe66e6e65209deea87a255f182e6626a9a16416",
                      self.rows[-1]["notes"])

    def test_arguments_and_gates(self) -> None:
        for row in self.rows:
            self.assertIn("0x639e2ac4", row["r0"])
            self.assertTrue(row["r1"].split()[0].startswith("0x639c"), row["r1"])
            self.assertTrue(row["stack_args"], row["ldr_va"])
            offsets = [a["offset"] for a in row["stack_args"]]
            self.assertEqual(offsets[:5], ["sp+0x0", "sp+0x4", "sp+0x8", "sp+0xc", "sp+0x10"])
            self.assertEqual(len(offsets), len(set(offsets)), row["ldr_va"])
            for arg in row["stack_args"]:
                self.assertTrue(any(p in arg["source"] for p in ("0x639c", "r")), arg["source"])
        by_ldr = {r["ldr_va"]: r for r in self.rows}
        self.assertEqual(len(by_ldr["0x639c187c"]["stack_args"]), 6)
        self.assertEqual(len(by_ldr["0x639c197a"]["stack_args"]), 9)
        self.assertEqual(len(by_ldr["0x639c1a58"]["stack_args"]), 9)
        self.assertIn("bhi 0x639c1a3e", by_ldr["0x639c1a58"]["gate"])
        self.assertIn("0x639c19c4 beq 0x639c1a78", by_ldr["0x639c1a92"]["gate"])
        # one writer per frame slot: sp+0x0 and sp+0x4 are distinct entries with distinct sources
        for ldr_va, stm in FRAME_STMS.items():
            args = by_ldr[ldr_va]["stack_args"]
            self.assertEqual(args[0]["offset"], "sp+0x0")
            self.assertEqual(args[1]["offset"], "sp+0x4")
            self.assertTrue(args[0]["source"].startswith(stm + " stm.w sp"), args[0]["source"])
            self.assertTrue(args[1]["source"].startswith(stm + " stm.w sp"), args[1]["source"])
            self.assertIn("sp+0x0", args[0]["source"])
            self.assertIn("sp+0x4", args[1]["source"])
        # store cites must not point at a `movs`
        self.assertTrue(by_ldr["0x639c1a58"]["stack_args"][0]["source"].startswith("0x639c1a44 str"))
        self.assertNotIn("0x639c1a42 str", by_ldr["0x639c1a58"]["stack_args"][0]["source"])
        self.assertTrue(by_ldr["0x639c1a92"]["stack_args"][0]["source"].startswith("0x639c1a7e str"))
        self.assertNotIn("0x639c1a7c str", by_ldr["0x639c1a92"]["stack_args"][0]["source"])

    def test_consumer_contracts(self) -> None:
        cons = {c["fn_va"]: c for c in self.cons}
        for fn in SITE_FNS:
            self.assertIn(LIVE_LOGGER, cons[fn]["calls"])
            self.assertTrue(cons[fn]["notes"].endswith(IMAGE_SHA))
            self.assertTrue(cons[fn]["inputs"] and cons[fn]["outputs"] and cons[fn]["returns"])
        # 0x639c18e8: [r1] is the destination buffer; the source pointer/size are 0x639e1550 out-params
        dump = cons["0x639c18e8"]
        self.assertIn("[r1] = DESTINATION buffer", dump["inputs"])
        self.assertNotIn("[r1] = source pointer", dump["inputs"])
        self.assertIn("sp+0x34", dump["inputs"])
        self.assertIn("sp+0x30", dump["inputs"])
        self.assertIn("0x639c1a38 str r4,[r7,#0x10]", dump["outputs"])
        self.assertIn("dst+0x10", dump["outputs"])
        self.assertIn("0x639c1a3a str r4,[r3]", dump["outputs"])
        # 0x639c1b10: D1 destructor, 32 B, ending exactly at 0x639c1b30
        verdict = cons[D1_ENTRY]
        self.assertEqual(verdict["fn_size"], D1_SIZE)
        self.assertEqual(int(verdict["fn_va"], 16) + verdict["fn_size"], D1_END)
        self.assertEqual(int(cons["0x639c1ad4"]["fn_va"], 16) + cons["0x639c1ad4"]["fn_size"],
                         int(verdict["fn_va"], 16))
        self.assertIn("D1", verdict["identity"])
        self.assertIn("NOT a thunk into ImolaDecStop 0x639c1b30", verdict["identity"])
        self.assertNotIn(LIVE_LOGGER, verdict["calls"])
        self.assertEqual(verdict["calls"], ["0x639c9628"])
        self.assertIn("0x6451c480", verdict["outputs"])
        self.assertIn("ev_fa533e1a7ec7f2eb6c6416fbd5c297c8a9535d7a406c1c2235ef47f24f584f0a",
                      verdict["identity"])
        for fact in ("0x639c1b10", "0x6451c478", "0x6451c4a8", "0x6451c4b0", "0x63d60000",
                     "0x63d60004", "0x63d6266a", "0x63d6267c", "0x63d63170", "0x63d63272"):
            self.assertIn(fact, verdict["notes"])
        for typo in ("0x639c63170", "0x63d004"):
            self.assertNotIn(typo, verdict["notes"])
        self.assertTrue(verdict["notes"].endswith(IMAGE_SHA))

    def test_evidence_record(self) -> None:
        text = EVIDENCE.read_text(encoding="utf-8")
        self.assertTrue(text.splitlines()[0].startswith("# E4050 "))
        self.assertIn("- **Status:** `verified`", text)
        self.assertIn(IMAGE_SHA, text)
        for name in ("cmnhandler-nl-c-site-ledger.jsonl", "cmnhandler-nl-c-consumers.jsonl"):
            self.assertIn(name, text)
        # census of section 2: 59 raw, 57 paired, 11 in this slice, 46 outside, 2 orphans
        self.assertIn("**59** raw `[CMNHANDLER]` byte sequences", text)
        self.assertIn("**57** of them", text)
        self.assertIn("**11** lie in the five function bodies", text)
        self.assertIn("**46** outside it", text)
        self.assertIn("two raw strings `0x63f55c86`", text)
        self.assertIn("`0x63f55ca1`", text)
        self.assertNotIn("0x0x", text)
        for fact in ("59", "57", "11", "46", "0x63f55c86", "0x63f55ca1", "0x639c1ad4",
                     "0x639c1b10", "0x639c1b30", "0x63d6c784", "0x63c26e94", "0x639e2854",
                     "0x639e2b10", "0x639e2b60", "0x639c9628", "0x6451c478"):
            self.assertIn(fact, text)


if __name__ == "__main__":
    unittest.main()
