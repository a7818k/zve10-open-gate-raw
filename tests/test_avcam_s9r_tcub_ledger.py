"""Guards for the committed `[TCUB]` site ledger (E4025).

The ledger is generated from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) by the
orchestrator's scratch merge of four band files and committed as
``docs/avcam-map/tcub-site-ledger.jsonl``. CI has no firmware image, so this
test checks the committed artifact's internal consistency and the facts the
evidence record claims about it.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "avcam-map" / "tcub-site-ledger.jsonl"
PREFIX = "[TCUB]"
STUB = "0x63c26e94"
IMAGE_SHA8 = "dd8f8d0c"
PIN_CONSUMERS = {
    "0x6370062e", "0x63700660", "0x6370067c", "0x6370069e", "0x637006c4", "0x637006f8",
    "0x63700714", "0x63700b00", "0x63700bd4", "0x63700c38", "0x63700c78",
}
LATE_ENTRIES = {
    # add_va -> true (pre-prologue) entry; the indexed function table is 2 B late
    "0x63700666": "0x63700660", "0x63700682": "0x6370067c",
    "0x637006ca": "0x637006c4", "0x637006fe": "0x637006f8",
    "0x6370071a": "0x63700714", "0x63700bda": "0x63700bd4",
    "0x63700c3e": "0x63700c38", "0x63700c7e": "0x63700c78",
    "0x636fc71a": "0x636fc700", "0x636fc742": "0x636fc728",
    "0x636fc76a": "0x636fc750",
}
STACK_SITES = {"0x636fad2c", "0x636fad8e", "0x636fc13e", "0x63702eee", "0x6370388c"}


def conversions(text: str) -> int:
    return len(re.findall(r"%(?!%)[-+ #0-9.]*[diouxXeEfgGaAcspn]", text))


class TcubSiteLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = [json.loads(line) for line in LEDGER.read_text(encoding="utf-8").splitlines()
                    if line.strip()]

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 83)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 74)
        self.assertEqual(len({r["consumer_va"] for r in self.rows}), 42)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 83)

    def test_rows_are_self_consistent(self) -> None:
        keys = [(int(r["consumer_va"], 16), int(r["add_va"], 16)) for r in self.rows]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), len(set(keys)))
        for r in self.rows:
            with self.subTest(site=r["add_va"]):
                self.assertTrue(r["text"].startswith(PREFIX))
                self.assertEqual(r["string_va"], r["target"])
                self.assertEqual(int(r["target"], 16),
                                 (int(r["pool_word"], 16) + int(r["add_va"], 16) + 4) & 0xFFFFFFFF)
                self.assertEqual(r["format_reg"], "r0")
                self.assertEqual(r["log_target"], STUB)
                self.assertIn(r["log_kind"], {"bl", "b.w"})
                self.assertEqual(r["conversions"], conversions(r["text"]))
                self.assertEqual(len({a["slot"] for a in r["args"]}), len(r["args"]))
                self.assertLessEqual({a["slot"] for a in r["args"]}, {"r1", "r2", "r3"})
                for s in r["stack_args"]:
                    self.assertRegex(s["offset"], r"^sp\+0x[0-9a-f]+$")
                self.assertIn(IMAGE_SHA8, r["notes"].lower())

    def test_conversion_histogram(self) -> None:
        histogram: dict[int, int] = {}
        for r in self.rows:
            histogram[r["conversions"]] = histogram.get(r["conversions"], 0) + 1
        self.assertEqual(histogram, {0: 32, 1: 36, 2: 7, 3: 4, 4: 1, 5: 1, 7: 2})

    def test_every_site_reaches_the_discard_stub(self) -> None:
        self.assertEqual(sum(1 for r in self.rows if r["log_kind"] == "b.w"), 16)
        self.assertEqual(sum(1 for r in self.rows if r["conversions"]), 51)

    def test_late_entries_are_recorded_at_the_true_pre_prologue(self) -> None:
        late = {r["add_va"]: r["consumer_va"] for r in self.rows if r["add_va"] in LATE_ENTRIES}
        self.assertEqual(late, LATE_ENTRIES)
        for r in self.rows:
            self.assertGreaterEqual(int(r["ldr_va"], 16), int(r["consumer_va"], 16))
            self.assertLess(int(r["ldr_va"], 16),
                            int(r["consumer_va"], 16) + r["consumer_size"])

    def test_stack_varargs_are_the_five_long_sites(self) -> None:
        with_stack = {r["add_va"] for r in self.rows if r["stack_args"]}
        self.assertEqual(with_stack, STACK_SITES)
        self.assertEqual(sum(len(r["stack_args"]) for r in self.rows), 16)

    def test_pin_state_band_is_the_reject_table(self) -> None:
        pin = [r for r in self.rows if r["consumer_va"] in PIN_CONSUMERS]
        self.assertEqual(len(pin), 24)
        self.assertEqual(len({r["consumer_va"] for r in pin}), 11)
        titles = " ".join(r["consumer_role"] for r in pin)
        for name in ("ConnectedPinState", "DisconnectedPinState",
                     "WaitConnectCompPinState", "WaitDisconnectCompPinState"):
            self.assertIn(name, titles)
        exec_row = next(r for r in pin if r["add_va"] == "0x63700c7e")
        self.assertIn("-> Exec Disconnect", exec_row["text"])
        self.assertTrue(exec_row["behaviour"].startswith("Not a rejection"))


if __name__ == "__main__":
    unittest.main()
