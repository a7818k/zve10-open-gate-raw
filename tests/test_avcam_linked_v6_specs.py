"""Tests for Linked Unicorn Function Scale Engine v6 (E7038)."""
from __future__ import annotations

from pathlib import Path
import unittest

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v6_specs as linked_v6

MAP_DIR = Path(__file__).resolve().parents[1] / "docs" / "avcam-map"


class LinkedV6UnitTests(unittest.TestCase):
    def test_check_ledger_validates_roles_and_disjointness(self) -> None:
        rec_sr = {
            "va": "0x63600000",
            "shard": "9R",
            "from_state": "UNMAPPED",
            "state": "SPEC_READY",
            "roles": [linked_v6.ROLE_SPEC_READY],
            "body_insns": 16,
            "visited_insns": 16,
            "clean_profiles": ["s0_a", "s2_a"],
        }
        rec_upg = {
            "va": "0x63600100",
            "shard": "9R",
            "from_state": "DECOMPILED",
            "state": "SPEC_READY",
            "roles": [linked_v6.ROLE_UPGRADE_SR],
            "body_insns": 35,
            "visited_insns": 35,
            "clean_profiles": ["s0_a", "s1_a", "s2_a"],
        }
        tr = linked_v6.check_ledger([rec_sr, rec_upg], [], {0x63600100})
        self.assertEqual(tr[("9R", "UNMAPPED", "SPEC_READY")], 1)
        self.assertEqual(tr[("9R", "DECOMPILED", "SPEC_READY")], 1)


class TrackedLinkedV6LedgerTests(unittest.TestCase):
    def test_tracked_linked_v6_ledgers_are_valid_disjoint_and_counted(self) -> None:
        v6_paths = sorted(MAP_DIR.glob("linked-v6-*.jsonl"))
        if not v6_paths:
            return
        prior_paths = [
            p for p in sorted(MAP_DIR.glob("*functions*.jsonl"))
            if p not in v6_paths
        ]
        prior_unmapped: list[dict] = []
        prior_dec_vas: set[int] = set()
        for p in prior_paths:
            for rec in leaf_specs.read_ledger(p):
                if rec.get("state") == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
                prior_unmapped.append(rec)
        for upg_p in (
            sorted(MAP_DIR.glob("linked-v4-upgrades-*.jsonl"))
            + sorted(MAP_DIR.glob("linked-v5-upgrades-*.jsonl"))
            + sorted(MAP_DIR.glob("s4-band-upgrades-*.jsonl"))
        ):
            for rec in leaf_specs.read_ledger(upg_p):
                prior_dec_vas.discard(int(rec["va"], 16))
        all_v6: list[dict] = []
        for p in v6_paths:
            all_v6.extend(leaf_specs.read_ledger(p))
        all_v6.sort(key=lambda r: int(r["va"], 16))
        transitions = linked_v6.check_ledger(all_v6, prior_unmapped, prior_dec_vas)
        self.assertGreater(sum(transitions.values()), 0)


if __name__ == "__main__":
    unittest.main()
