"""Guards for the committed ``[ERR]`` severity-tag ledgers (E4028).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) by the
orchestrator's merge of six band files and committed as
``docs/avcam-map/err-site-ledger.jsonl`` / ``err-consumers.jsonl``.  CI has no
firmware image, so this test checks the committed artifacts' internal
consistency and the facts the evidence record claims about them.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "docs" / "avcam-map" / "err-site-ledger.jsonl"
CONSUMERS = ROOT / "docs" / "avcam-map" / "err-consumers.jsonl"
IMAGE_SHA8 = "dd8f8d0c"
STUB = "0x63c26e94"
LIVE_LOGGER = "0x635dd470"
LOGGER_TARGETS = {"0x6363e408": 18, "0x63d6c784": 2}
ORPHAN = "0x63efc720"
BANDS = {1: 34, 2: 34, 3: 33, 4: 35, 5: 35, 6: 31}
TRANSFERS = {"bl": 196, "b": 5, "b.w": 1}
PREFIXES = {
    "[SFRS]": 76,
    "[ADF]": 74,
    "[CDiag CdCtrlCore]": 12,
    "[ERR]": 12,
    "[SFR]": 9,
    "[TCUB]": 4,
    "[SFRA]": 4,
    "[CODEC V   ]": 2,
    "[CDiag CdMsgIf]": 2,
    "DEBUG:[INT SYS HS]": 1,
    "[SYSV]": 1,
    "[ABB]": 1,
    "[CDiag CdCtrlIf]": 1,
    "[CDiag CdMemDec]": 1,
    "[CDiag CdMemEnc]": 1,
    "[CDiag CdMemMgr]": 1,
}
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ErrTagLedgerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(LEDGER)
        cls.consumers = load(CONSUMERS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), 202)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 202)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 190)
        self.assertEqual(len({r["fn_va"] for r in self.rows}), 135)
        self.assertEqual(len(self.consumers), 135)
        self.assertEqual(len({c["fn_va"] for c in self.consumers}), 135)
        self.assertEqual(sum(c["sites"] for c in self.consumers), 202)
        self.assertEqual(sum(len(r["stack_args"]) for r in self.rows), 135)
        self.assertEqual(sum(1 for r in self.rows if r["sink_chain"]), 25)
        self.assertEqual(sum(1 for r in self.rows if r["sink"] == "discard-stub"), 182)
        self.assertEqual(sum(1 for r in self.rows if r["sink"] == "logger"), 20)
        for band, count in BANDS.items():
            with self.subTest(band=band):
                self.assertEqual(sum(1 for r in self.rows if r["band"] == band), count)

    def test_rows_are_self_consistent(self) -> None:
        adds = [int(r["add_va"], 16) for r in self.rows]
        self.assertEqual(adds, sorted(adds))
        self.assertEqual(len(adds), len(set(adds)))
        for r in self.rows:
            with self.subTest(site=r["add_va"]):
                self.assertIn("ERR", r["text"])
                self.assertIs(r["tagged"], True)
                self.assertIn(r["transfer_kind"], TRANSFERS)
                self.assertIn(IMAGE_SHA8, r["notes"].lower())
                self.assertLess(int(r["ldr_va"], 16), int(r["add_va"], 16))
                start, size = int(r["fn_va"], 16), r["fn_size"]
                self.assertLessEqual(start, int(r["ldr_va"], 16))
                self.assertLess(int(r["ldr_va"], 16), start + size)
                self.assertLess(int(r["add_va"], 16), start + size)
                for word in r["stack_args"]:
                    self.assertRegex(word["offset"], STACK_RE)
                    self.assertTrue(word["source"])
                for field in ("r0", "r1", "r2", "r3", "gate"):
                    self.assertTrue(r[field])

    def test_sink_classification(self) -> None:
        kinds = {k: 0 for k in TRANSFERS}
        for r in self.rows:
            with self.subTest(site=r["add_va"]):
                kinds[r["transfer_kind"]] += 1
                if r["terminal_va"] == r["transfer_target"]:
                    self.assertEqual(r["sink_chain"], [])
                else:
                    self.assertTrue(r["sink_chain"])
                    self.assertEqual(r["sink_chain"][0], r["transfer_target"])
                if r["sink"] == "discard-stub":
                    self.assertEqual(r["terminal_va"], STUB)
                else:
                    self.assertEqual(r["terminal_va"], LIVE_LOGGER)
                    self.assertIn(r["transfer_target"], LOGGER_TARGETS)
                if r["transfer_target"] == STUB:
                    self.assertEqual(r["sink"], "discard-stub")
        self.assertEqual(kinds, TRANSFERS)
        seen: dict[str, int] = {}
        for r in self.rows:
            if r["sink"] == "logger":
                seen[r["transfer_target"]] = seen.get(r["transfer_target"], 0) + 1
        self.assertEqual(seen, LOGGER_TARGETS)

    def test_text_prefix_census(self) -> None:
        counts: dict[str, int] = {}
        for r in self.rows:
            key = r["text"].split("]")[0] + "]"
            counts[key] = counts.get(key, 0) + 1
        self.assertEqual(counts, PREFIXES)

    def test_consumers_match_the_sites(self) -> None:
        per_fn: dict[str, int] = {}
        strings: dict[str, set[str]] = {}
        for r in self.rows:
            per_fn[r["fn_va"]] = per_fn.get(r["fn_va"], 0) + 1
            strings.setdefault(r["fn_va"], set()).add(r["string_va"])
        self.assertEqual({c["fn_va"] for c in self.consumers}, set(per_fn))
        for c in self.consumers:
            with self.subTest(fn=c["fn_va"]):
                self.assertEqual(c["sites"], per_fn[c["fn_va"]])
                self.assertEqual(sorted(c["site_strings"]), sorted(strings[c["fn_va"]]))
                self.assertGreater(c["fn_size"], 0)
                for field in ("subsystem", "identity", "role", "inputs", "outputs", "returns", "notes"):
                    self.assertTrue(c[field])
                self.assertIn(IMAGE_SHA8, c["notes"].lower())
                self.assertIn(c["sink"], {"discard-stub", "logger", "discard-stub+logger"})
                self.assertIsInstance(c["calls"], list)
                for call in c["calls"]:
                    self.assertRegex(call, r"^0x[0-9a-f]{8}$")
                    self.assertNotEqual(call, "0x00000000")

    def test_the_orphan_is_not_counted(self) -> None:
        strings = {r["string_va"] for r in self.rows}
        self.assertNotIn(ORPHAN, strings)
        self.assertEqual(len(strings), 190)


if __name__ == "__main__":
    unittest.main()
