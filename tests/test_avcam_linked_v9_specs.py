"""Tests for Linked Unicorn Function Scale Engine v9 (E7043)."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_linked_v8_specs as lv8
from tools.research import avcam_linked_v9_specs as lv9

ROOT = Path(__file__).resolve().parents[1]


class LinkedV9UnitTests(unittest.TestCase):
    def test_extract_rich_constants_v9_computes_pairwise_movw_adds_sums(self) -> None:
        # movw r2, #0x409 (f240 4209); adds r2, #0x7e (327e); bx lr (4770)
        code = bytes.fromhex("40f209427e327047")
        va = lv9.BASE + 0x2000
        buf = bytearray(0x2100)
        buf[0x2000 : 0x2000 + len(code)] = code
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        pcs = {ins.address for ins in md.disasm(code, va)}
        vals = lv9.extract_rich_constants_v9(bytes(buf), md, pcs)
        self.assertIn(0x409 + 0x7E, vals)

    def test_check_v9_ledger_validates_all_three_roles(self) -> None:
        recs = [
            {
                "va": "0x6360a714",
                "shard": "9R",
                "from_state": "DECOMPILED",
                "state": "SPEC_READY",
                "roles": [lv9.ROLE_UPGRADE_SR],
                "body_insns": 20,
                "visited_insns": 20,
                "clean_profiles": ["v0_s0a", "v1_s0b"],
            },
            {
                "va": "0x6360b000",
                "shard": "9R",
                "from_state": "UNMAPPED",
                "state": "SPEC_READY",
                "roles": [lv9.ROLE_SPEC_READY],
                "body_insns": 12,
                "visited_insns": 12,
                "clean_profiles": ["v0_s0a", "v0_s0b"],
            },
            {
                "va": "0x6360c000",
                "shard": "9R",
                "from_state": "UNMAPPED",
                "state": "DECOMPILED",
                "roles": [lv9.ROLE_DECOMPILED],
                "body_insns": 34,
                "visited_insns": 18,
                "clean_profiles": ["v0_s0a", "v0_s0b"],
            },
        ]
        counts = lv9.check_v9_ledger(recs, {0x6360A714})
        self.assertEqual(counts[("9R", "DECOMPILED", "SPEC_READY")], 1)
        self.assertEqual(counts[("9R", "UNMAPPED", "SPEC_READY")], 1)
        self.assertEqual(counts[("9R", "UNMAPPED", "DECOMPILED")], 1)


class TrackedLinkedV9LedgerTests(unittest.TestCase):
    def test_tracked_v9_ledgers_are_sorted_and_disjoint(self) -> None:
        prior_dec = lv8._collect_prior_decompiled_9r(
            [str(ROOT / "docs/avcam-map/*decompiled-functions*.jsonl")],
            [
                str(ROOT / "docs/avcam-map/linked-v4-upgrades-1.jsonl"),
                str(ROOT / "docs/avcam-map/linked-v5-upgrades-1.jsonl"),
                str(ROOT / "docs/avcam-map/linked-v6-upgrades-1.jsonl"),
                str(ROOT / "docs/avcam-map/linked-v7-upgrades-1.jsonl"),
                str(ROOT / "docs/avcam-map/linked-v8-upgrades-1.jsonl"),
                str(ROOT / "docs/avcam-map/s4-band-upgrades-*.jsonl"),
            ],
        )
        # Exclude v9's own decompiled ledger from prior_dec when validating upgrades
        v9_dec_path = ROOT / "docs/avcam-map/linked-v9-decompiled-functions-1.jsonl"
        if v9_dec_path.is_file():
            for ln in v9_dec_path.read_text(encoding="utf-8").splitlines():
                if ln.strip():
                    prior_dec.discard(int(json.loads(ln)["va"], 16))
        for fname, is_upg in (
            ("docs/avcam-map/linked-v9-upgrades-1.jsonl", True),
            ("docs/avcam-map/linked-v9-functions-1.jsonl", False),
            ("docs/avcam-map/linked-v9-decompiled-functions-1.jsonl", False),
        ):
            lp = ROOT / fname
            if not lp.is_file():
                continue
            recs = [json.loads(ln) for ln in lp.read_text(encoding="utf-8").splitlines() if ln.strip()]
            counts = lv9.check_v9_ledger(recs, prior_dec if is_upg else None)
            self.assertGreater(sum(counts.values()), 0)


if __name__ == "__main__":
    unittest.main()
