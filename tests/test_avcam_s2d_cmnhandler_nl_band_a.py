"""Guards for the committed newline-terminated [CMNHANDLER] band-a ledgers (E4048).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/cmnhandler-nl-a-*.jsonl``. CI has no firmware image, so this test checks
only the committed artifacts' internal consistency and the claims of the evidence record.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
SITES = MAP / "cmnhandler-nl-a-site-ledger.jsonl"
CONS = MAP / "cmnhandler-nl-a-consumers.jsonl"
EVIDENCE = ROOT / "docs" / "evidence" / "4048-avcam-s2d-cmnhandler-nl-band-a.md"
IMAGE_SHA = "dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209"
BOOT = "0x639c1024"
INIT = "0x639c1180"
LIVE_LOGGER = "0x63d6c784"
DISCARD_STUB = "0x63c26e94"
TERMINAL = "0x639e2b10"
FILE_STRING = "0x63f5559d"
BANDS = {"cmn-vcd-boot": 7, "cmn-init": 14}
EXTENTS = {BOOT: 348, INIT: 640}
ROW_KEYS = ["band", "string_va", "text", "ldr_va", "add_va", "fn_va", "fn_size",
            "transfer_va", "transfer_kind", "transfer_target", "sink", "sink_chain",
            "terminal_va", "r0", "r1", "r2", "r3", "stack_args", "gate", "reachable_by",
            "tagged", "notes"]
HEADER_SLOTS = ["sp+0x0", "sp+0x4", "sp+0x8", "sp+0xc", "sp+0x10"]
# number of 0x%08X conversions in the text, per site in ldr_va order
CONVERSIONS = [0, 2, 2, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class CmnHandlerNewlineBandATest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(SITES)
        cls.cons = load(CONS)

    def test_counts_and_shape(self) -> None:
        self.assertEqual(len(self.rows), 21)
        self.assertEqual(len({r["ldr_va"] for r in self.rows}), 21)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 21)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 21)
        ldr = [int(r["ldr_va"], 16) for r in self.rows]
        self.assertEqual(ldr, sorted(ldr))
        self.assertEqual((min(ldr), max(ldr)), (0x639c103a, 0x639c1368))
        for row in self.rows:
            self.assertEqual(list(row.keys()), ROW_KEYS)
        counts: dict[str, int] = {}
        for row in self.rows:
            counts[row["band"]] = counts.get(row["band"], 0) + 1
        self.assertEqual(counts, BANDS)
        self.assertEqual([r["fn_va"] for r in self.rows].count(BOOT), 7)
        self.assertEqual([r["fn_va"] for r in self.rows].count(INIT), 14)
        self.assertEqual(len(self.cons), 2)
        self.assertEqual({c["fn_va"] for c in self.cons}, {BOOT, INIT})

    def test_texts_and_extents(self) -> None:
        vas = []
        for row in self.rows:
            self.assertTrue(row["text"].startswith("[CMNHANDLER]"), row["text"])
            self.assertTrue(row["text"].endswith("\n"), row["text"])
            self.assertFalse(row["tagged"])
            vas.append(int(row["string_va"], 16))
            self.assertEqual(row["fn_size"], EXTENTS[row["fn_va"]])
        self.assertEqual((min(vas), max(vas)), (0x63f555c8, 0x63f558b3))
        for con in self.cons:
            self.assertEqual(con["fn_size"], EXTENTS[con["fn_va"]])
            self.assertIn("no correction", con["notes"])
            self.assertIn("no conditional branch", con["role"])
            self.assertIn(FILE_STRING, con["identity"])

    def test_transfer_sink_and_gate(self) -> None:
        for row in self.rows:
            self.assertEqual(row["transfer_kind"], "bl")
            self.assertEqual(row["transfer_target"], LIVE_LOGGER)
            self.assertNotEqual(row["transfer_target"], DISCARD_STUB)
            self.assertEqual(row["sink"], "logger")
            self.assertEqual(row["sink_chain"], [LIVE_LOGGER, "0x639e2b60"])
            self.assertEqual(row["terminal_va"], TERMINAL)
            self.assertIn("0x639e2b7c", row["gate"])
            self.assertIn("0x639e2b9c", row["gate"])
            self.assertIn("none in the function body", row["gate"])
            # the two enable bytes are indexed by the sub-category (r5 = r2 = 2), not by r1 = 0x68
            self.assertIn("0x1814", row["gate"])
            self.assertIn("0x187c", row["gate"])
            self.assertIn("(2+0x300)*8+4", row["gate"])
            self.assertIn("(2+0x308+5)*8+4", row["gate"])
            self.assertNotIn("0x1b44", row["gate"] + row["notes"])
            self.assertNotIn("0x1bac", row["gate"] + row["notes"])
            # reachable_by: caller path from call_edge plus the REA evidence id
            self.assertIn("call_edge site 0x", row["reachable_by"])
            self.assertIn("0x63d627b8" if row["fn_va"] == BOOT else "0x63d62786",
                          row["reachable_by"])
            self.assertIn("rea xrefs ev_", row["reachable_by"])
            lo = int(row["fn_va"], 16)
            hi = lo + row["fn_size"]
            for va in (row["ldr_va"], row["add_va"], row["transfer_va"]):
                self.assertTrue(lo <= int(va, 16) < hi, (row["ldr_va"], va))
            self.assertTrue(int(row["transfer_va"], 16) > int(row["add_va"], 16))
            self.assertTrue(row["notes"].endswith(IMAGE_SHA))
            self.assertIn("pair index", row["notes"])

    def test_register_and_stack_contract(self) -> None:
        for row, conversions in zip(self.rows, CONVERSIONS):
            for name in ("r0", "r1", "r2", "r3"):
                self.assertRegex(row[name], r"^0x[0-9a-f]{8} ", (row["ldr_va"], name, row[name]))
            self.assertIn("0x68", row["r1"])
            self.assertIn("0x639e2ac4", row["r0"])
            slots = [a["offset"] for a in row["stack_args"]]
            self.assertEqual(slots[:5], HEADER_SLOTS)
            self.assertEqual(len(slots), 5 + conversions, row["ldr_va"])
            for arg in row["stack_args"]:
                self.assertRegex(arg["source"], r"^0x[0-9a-f]{8} ")
                writer_va = int(arg["source"].split()[0], 16)
                lo = int(row["fn_va"], 16)
                self.assertTrue(lo <= writer_va < lo + row["fn_size"], (row["ldr_va"], arg))
            if conversions == 2:
                self.assertEqual(slots[5:], ["sp+0x14", "sp+0x18"])
            elif conversions == 1:
                self.assertEqual(slots[5:], ["sp+0x14"])
            else:
                # banner sites: r3 is not spare, the sink stores it as the level word
                self.assertIn("0x639e2bb2", row["r3"])
                self.assertNotIn("not read", row["r3"])
            self.assertNotIn("0x1b44", row["r3"])

    def test_consumer_contracts(self) -> None:
        by_fn = {c["fn_va"]: c for c in self.cons}
        boot, init = by_fn[BOOT], by_fn[INIT]
        self.assertIn("ImolaVcdBoot", boot["role"])
        self.assertIn("0x639e15a4", boot["calls"])
        self.assertIn("cmn-vcd-boot", boot["notes"])
        self.assertIn("ImolaInit", init["role"])
        self.assertIn("0x639e12a4", init["calls"])
        self.assertIn("cmn-init", init["notes"])
        # boot: the 0x63c11654 calls take (0x12, 0) and dispatch 0x635dd8f4; nothing rewrites [arg1+0]/[+4]
        self.assertIn("0x639c105c", boot["inputs"])
        self.assertIn("#0x12", boot["inputs"])
        self.assertIn("0x635dd8f4", boot["inputs"])
        self.assertNotIn("#0x10, 1", boot["inputs"])
        self.assertNotIn("are also rewritten", boot["inputs"])
        # init: (0x10, 1) is the identity path, no rewrite; 0x1c-byte request, 0x2c-byte block, nine fields
        self.assertIn("identity path", init["role"])
        self.assertIn("no rewrite", init["role"])
        self.assertIn("0x1c-byte", init["role"])
        self.assertIn("nine configuration fields", init["role"])
        self.assertNotIn("ten configuration", init["role"])
        self.assertIn("+8..+0x19", init["outputs"])
        self.assertIn("unchanged", init["outputs"])
        for con in self.cons:
            self.assertIn("obj+8", con["inputs"])
            self.assertIn("add.w r0,r4,#8", con["inputs"])
            self.assertNotIn("[obj+8]", con["inputs"])
        for con in self.cons:
            self.assertIn("0x63d6c784", con["outputs"])
            self.assertIn("0x639e2b10", con["notes"])
            self.assertIn("0x63d627b8" if con["fn_va"] == BOOT else "0x63d62786", con["notes"])
            self.assertIn(IMAGE_SHA, con["notes"])
            self.assertTrue(con["inputs"] and con["returns"] and con["identity"])

    def test_evidence_record(self) -> None:
        text = EVIDENCE.read_text(encoding="utf-8")
        self.assertTrue(text.splitlines()[0].startswith("# E4048 "))
        for name in ("cmnhandler-nl-a-site-ledger.jsonl", "cmnhandler-nl-a-consumers.jsonl",
                     "4048-avcam-s2d-cmnhandler-nl-band-a.md"):
            self.assertIn(name, text)
        self.assertIn(IMAGE_SHA, text)
        # real census figures: 59 LF strings in the image, 57 with a PIC pair, 21 in band a
        self.assertIn("**59**", text)
        self.assertIn("**57**", text)
        self.assertIn("**21**", text)
        self.assertIn("59** LF", text)
        self.assertIn("57** paired", text)
        self.assertIn("0x63f55c86", text)
        self.assertIn("ImolaEchoBack", text)
        self.assertIn("0x63f55ca1", text)
        self.assertIn("send_other_data_adr", text)
        # gate offsets re-derived from 0x639e2b60
        self.assertIn("logger+0x1814", text)
        self.assertIn("logger+0x187c", text)
        self.assertIn("(2+0x300)*8+4", text)
        self.assertIn("(2+0x308+5)*8+4", text)
        # the identity path of 0x63c11654 in 0x639c1180, not a rewrite
        self.assertIn("identity path", text)
        self.assertIn("0x63c11668", text)
        self.assertIn("no rewrite", text)
        # the request is 0x1c bytes; only the 0x2c-byte stack block comes from +8..+0x19
        self.assertIn("0x1c-byte", text)
        self.assertIn("+8..+0x19", text)
        self.assertNotIn("ten configuration", text)
        for token in (LIVE_LOGGER, DISCARD_STUB, TERMINAL, "0x639e2b60", "0x63d6c7ac",
                      "0x639e2b8c", "0x639e2b9c", "0x63c11654", "0x63d627b8", "0x63d62786",
                      "0x63d613aa", "0x63d613ba", "no correction", "Status: verified"):
            self.assertIn(token, text)


if __name__ == "__main__":
    unittest.main()
