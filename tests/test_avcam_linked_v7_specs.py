"""Tests for Linked Unicorn Function Scale Engine v7 (E7040)."""
from __future__ import annotations

from pathlib import Path
import unittest

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v7_specs as linked_v7

MAP_DIR = Path(__file__).resolve().parents[1] / "docs" / "avcam-map"


class LinkedV7UnitTests(unittest.TestCase):
    def test_check_ledger_validates_upgrade_contract(self) -> None:
        rec = {
            "va": "0x63600100",
            "shard": "9R",
            "from_state": "DECOMPILED",
            "state": "SPEC_READY",
            "roles": [linked_v7.ROLE_UPGRADE_SR],
            "body_insns": 24,
            "visited_insns": 24,
            "clean_profiles": ["v1_s0a", "v2_s2a"],
        }
        tr = linked_v7.check_ledger([rec], {0x63600100})
        self.assertEqual(tr[("9R", "DECOMPILED", "SPEC_READY")], 1)


class TrackedLinkedV7LedgerTests(unittest.TestCase):
    def test_tracked_linked_v7_ledgers_are_valid_and_disjoint(self) -> None:
        v7_paths = sorted(MAP_DIR.glob("linked-v7-*.jsonl"))
        if not v7_paths:
            return
        prior_paths = [
            p for p in sorted(MAP_DIR.glob("*functions*.jsonl"))
            if p not in v7_paths
        ]
        prior_dec_vas: set[int] = set()
        for p in prior_paths:
            for rec in leaf_specs.read_ledger(p):
                if rec.get("state") == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
        for upg_p in (
            sorted(MAP_DIR.glob("linked-v4-upgrades-*.jsonl"))
            + sorted(MAP_DIR.glob("linked-v5-upgrades-*.jsonl"))
            + sorted(MAP_DIR.glob("linked-v6-upgrades-*.jsonl"))
            + sorted(MAP_DIR.glob("s4-band-upgrades-*.jsonl"))
        ):
            for rec in leaf_specs.read_ledger(upg_p):
                prior_dec_vas.discard(int(rec["va"], 16))
        all_v7: list[dict] = []
        for p in v7_paths:
            all_v7.extend(leaf_specs.read_ledger(p))
        all_v7.sort(key=lambda r: int(r["va"], 16))
        transitions = linked_v7.check_ledger(all_v7, prior_dec_vas)
        self.assertGreater(sum(transitions.values()), 0)


if __name__ == "__main__":
    unittest.main()
