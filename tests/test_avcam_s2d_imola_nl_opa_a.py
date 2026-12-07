"""Guards for the first half of the ``can't …`` OPA texts (E4051).

The two ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/imola-nl-opa-a-{site-ledger,consumers}.jsonl``.  CI has no firmware image, so
this test checks the committed artifacts' internal consistency and the facts the evidence record
(``docs/evidence/4051-avcam-s2d-imola-nl-opa-a.md``) claims about them.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
SITES = MAP / "imola-nl-opa-a-site-ledger.jsonl"
CONSUMERS = MAP / "imola-nl-opa-a-consumers.jsonl"
EVIDENCE = ROOT / "docs" / "evidence" / "4051-avcam-s2d-imola-nl-opa-a.md"
OTHER_LEDGERS = (MAP / "dechandler-nl-site-ledger.jsonl", MAP / "enchandler-nl-site-ledger.jsonl")

IMAGE_SHA8 = "dd8f8d0c"
LIVE_LOGGER = "0x63d6c784"
DISCARD_STUB = "0x63c26e94"
TERMINAL = "0x639e2b10"
LDR_MAX = 0x639C5408
LDR_MIN = 0x639C2DFA
TEXTS = {
    "can't release OPA\n": 18,
    "can't insert map\n": 10,
    "can't find OPA\n": 1,
    "can't push dma330 info queue\n": 1,
}
FUNCTIONS = {
    "0x639c2c68": 1140,
    "0x639c30dc": 728,
    "0x639c33b4": 1152,
    "0x639c38dc": 752,
    "0x639c3bcc": 1672,
    "0x639c4254": 156,
    "0x639c42f0": 156,
    "0x639c4434": 572,
    "0x639c4ec8": 96,
    "0x639c4f28": 2448,
}
SITE_KEYS = {
    "band", "tagged", "string_va", "text", "subsystem", "ldr_va", "add_va", "fn_va", "fn_size",
    "transfer_va", "transfer_kind", "transfer_target", "sink", "sink_chain", "terminal_va",
    "r0", "r1", "r2", "r3", "stack_args", "gate", "reachable_by", "notes",
}
CONSUMER_KEYS = {
    "fn_va", "fn_size", "subsystem", "identity", "role", "inputs", "outputs", "calls", "returns",
    "notes",
}
HEX8 = re.compile(r"^0x[0-9a-f]{8}$")
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")
SUBSYSTEMS = {
    "common/imola_common_api_dec_handler.cpp",
    "common/imola_common_api_enc_handler.cpp",
}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ImolaNewlineOpaATest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(SITES)
        cls.consumers = load(CONSUMERS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 30)
        self.assertEqual(len(self.consumers), 10)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 4)
        self.assertEqual(len({r["ldr_va"] for r in self.rows}), 30)
        self.assertEqual(len({r["fn_va"] for r in self.rows}), 10)
        counts: dict[str, int] = {}
        for r in self.rows:
            counts[r["text"]] = counts.get(r["text"], 0) + 1
        self.assertEqual(counts, TEXTS)

    def test_scope_prefix_and_suffix(self) -> None:
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertTrue(r["text"].startswith("can't "))
                self.assertTrue(r["text"].endswith("\n"))
                self.assertNotIn("\x00", r["text"])
                ldr = int(r["ldr_va"], 16)
                self.assertLessEqual(ldr, LDR_MAX)
                self.assertGreaterEqual(ldr, LDR_MIN)
                self.assertLess(int(r["add_va"], 16), ldr + 8)
                self.assertGreater(int(r["add_va"], 16), ldr)
                ldr_range = (int(r["ldr_va"], 16), int(r["add_va"], 16))
                # 2-byte LDR (imm8*4) or 4-byte LDR.W (imm12); both are adjacent to the ADD
                self.assertIn(ldr_range[1] - ldr_range[0], (2, 4))
                self.assertLessEqual(int(r["fn_va"], 16), ldr)
                self.assertLess(ldr, int(r["fn_va"], 16) + r["fn_size"])

    def _is_ldr_w(self, row: dict) -> bool:
        # only the five LDR.W sites of the slice have a 4-byte gap between ldr and add
        return row["ldr_va"] in {"0x639c3ce2", "0x639c520c", "0x639c52b6", "0x639c535e", "0x639c5408"}

    def test_no_duplicate_site(self) -> None:
        ldrs = [r["ldr_va"] for r in self.rows]
        self.assertEqual(len(ldrs), len(set(ldrs)))
        addrs = [r["add_va"] for r in self.rows]
        self.assertEqual(len(addrs), len(set(addrs)))

    def test_required_keys_and_types(self) -> None:
        for r in self.rows:
            with self.subTest(site=r.get("ldr_va")):
                self.assertEqual(set(r), SITE_KEYS)
                self.assertIs(r["tagged"], False)
                for field in ("string_va", "ldr_va", "add_va", "fn_va", "transfer_va", "transfer_target",
                              "terminal_va", "sink_chain"):
                    if field == "sink_chain":
                        for value in r[field]:
                            self.assertRegex(value, HEX8)
                        continue
                    self.assertRegex(r[field], HEX8)
                self.assertIsInstance(r["fn_size"], int)
                self.assertEqual(r["fn_size"], FUNCTIONS[r["fn_va"]])
                self.assertIn(r["subsystem"], SUBSYSTEMS)
                self.assertEqual(r["sink"], "logger")
                self.assertEqual(r["terminal_va"], TERMINAL)
                self.assertNotEqual(r["transfer_target"], DISCARD_STUB)
                self.assertIn(LIVE_LOGGER, r["sink_chain"])
                self.assertIn(IMAGE_SHA8, r["notes"].lower())
                self.assertIn("pair index agrees", r["notes"])
                for field in ("r0", "r1", "r2", "r3", "gate", "reachable_by", "band", "notes"):
                    self.assertTrue(r[field])
                self.assertEqual([w["offset"] for w in r["stack_args"]],
                                 ["sp+0x0", "sp+0x4", "sp+0x8", "sp+0xc", "sp+0x10"])
                for word in r["stack_args"]:
                    self.assertRegex(word["offset"], STACK_RE)
                    self.assertTrue(word["source"].startswith("0x"))

    def test_transfers(self) -> None:
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertIn(r["transfer_kind"], {"bl", "b"})
                self.assertGreaterEqual(int(r["transfer_va"], 16), int(r["add_va"], 16))
                if r["transfer_kind"] == "bl":
                    self.assertEqual(r["transfer_target"], LIVE_LOGGER)
                    self.assertEqual(r["sink_chain"], [LIVE_LOGGER, "0x639e2b60"])
                else:
                    self.assertRegex(r["transfer_target"], HEX8)
                    self.assertNotEqual(r["transfer_target"], LIVE_LOGGER)
                    self.assertEqual(len(r["sink_chain"]), 3)
                    self.assertEqual(r["sink_chain"][0], r["transfer_target"])
                    self.assertEqual(r["sink_chain"][1], LIVE_LOGGER)
        self.assertEqual(sum(1 for r in self.rows if r["transfer_kind"] == "bl"), 23)
        self.assertEqual(sum(1 for r in self.rows if r["transfer_kind"] == "b"), 7)

    def test_consumers_match_the_sites(self) -> None:
        per_fn: dict[str, int] = {}
        for r in self.rows:
            per_fn[r["fn_va"]] = per_fn.get(r["fn_va"], 0) + 1
        self.assertEqual(set(per_fn), set(FUNCTIONS))
        self.assertEqual({c["fn_va"] for c in self.consumers}, set(FUNCTIONS))
        for c in self.consumers:
            with self.subTest(fn=c["fn_va"]):
                self.assertEqual(set(c), CONSUMER_KEYS)
                self.assertEqual(c["fn_size"], FUNCTIONS[c["fn_va"]])
                self.assertIn(LIVE_LOGGER, c["notes"])
                self.assertNotEqual(c["notes"].count(LIVE_LOGGER), 0)
                self.assertEqual(len(c["calls"]), len(set(c["calls"])))
                for call in c["calls"]:
                    self.assertRegex(call, HEX8)
                    self.assertNotEqual(call, "0x00000000")
                for field in ("subsystem", "identity", "role", "inputs", "outputs", "returns", "notes"):
                    self.assertTrue(c[field])
        self.assertTrue(per_fn)
        self.assertEqual(sum(per_fn.values()), 30)

    def test_corrected_extent_is_flagged(self) -> None:
        dec_start = [c for c in self.consumers if c["fn_va"] == "0x639c4434"]
        self.assertEqual(len(dec_start), 1)
        self.assertEqual(dec_start[0]["fn_size"], 572)
        self.assertIn("CORRECTED EXTENT", dec_start[0]["notes"])
        self.assertIn("578", dec_start[0]["notes"])

    def test_does_not_reclaim_other_newline_bands(self) -> None:
        mine_ldr = {r["ldr_va"] for r in self.rows}
        mine_str = {r["string_va"] for r in self.rows}
        for path in OTHER_LEDGERS:
            if not path.exists():
                continue
            old = load(path)
            self.assertEqual(mine_ldr & {r["ldr_va"] for r in old}, set())
            self.assertEqual(mine_str & {r["string_va"] for r in old}, set())

    def test_corrections_are_applied(self) -> None:
        rows = {r["ldr_va"]: r for r in self.rows}
        self.assertIn("handler+0x828", rows["0x639c512e"]["notes"])
        self.assertIn("handler+0xee4", rows["0x639c520c"]["notes"])
        self.assertNotIn("handler+0x820", rows["0x639c512e"]["notes"])
        self.assertNotIn("handler+0xee0", rows["0x639c520c"]["notes"])
        for r in self.rows:
            self.assertNotIn("inside the release loop", r["notes"])
        by_fn = {c["fn_va"]: c for c in self.consumers}
        for c in self.consumers:
            self.assertNotIn("1 after any", c["returns"])
            self.assertNotIn("one line per failing element", c["outputs"])
        self.assertIn("room", by_fn["0x639c4ec8"]["role"])
        self.assertNotIn("push failed", by_fn["0x639c4ec8"]["role"])
        self.assertNotIn("not used", by_fn["0x639c3bcc"]["inputs"])
        body = EVIDENCE.read_text(encoding="utf-8")
        self.assertIn("9 distinct texts", body)
        self.assertNotIn("13 distinct texts", body)

    def test_evidence_record(self) -> None:
        self.assertTrue(EVIDENCE.exists())
        body = EVIDENCE.read_text(encoding="utf-8")
        self.assertIn("ledger census, transfers and extents verified by an independent verifier", body)
        self.assertIn(IMAGE_SHA8, body)
        self.assertIn("imola-nl-opa-a-site-ledger.jsonl", body)
        self.assertIn("imola-nl-opa-a-consumers.jsonl", body)
        for text in TEXTS:
            self.assertIn(text.rstrip("\n"), body)


if __name__ == "__main__":
    unittest.main()
