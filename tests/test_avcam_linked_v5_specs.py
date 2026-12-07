"""Tests for Linked Unicorn Function Scale Engine v5 (E7036)."""
from __future__ import annotations

from pathlib import Path
import unittest

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v5_specs as linked_v5

MAP_DIR = Path(__file__).resolve().parents[1] / "docs" / "avcam-map"


class LinkedV5UnitTests(unittest.TestCase):
    def test_logger_pc_filter_and_ledger_validation(self) -> None:
        self.assertTrue(linked_v5._in_logger(0x636C8ED0))
        self.assertTrue(linked_v5._in_logger(0x6393FF20))
        self.assertFalse(linked_v5._in_logger(0x635DF02C))

        rec_sr = {
            "va": "0x63700000",
            "shard": "9R",
            "from_state": "UNMAPPED",
            "state": "SPEC_READY",
            "roles": [linked_v5.ROLE_SPEC_READY],
            "body_insns": 12,
            "visited_insns": 12,
            "clean_profiles": ["low_a", "bss_b"],
        }
        rec_upg = {
            "va": "0x63700100",
            "shard": "9R",
            "from_state": "DECOMPILED",
            "state": "SPEC_READY",
            "roles": [linked_v5.ROLE_UPGRADE_SR],
            "body_insns": 18,
            "visited_insns": 18,
            "clean_profiles": ["eq_r23", "trc_a"],
        }
        tr = linked_v5.check_ledger([rec_sr, rec_upg], [], {0x63700100})
        self.assertEqual(tr[("9R", "UNMAPPED", "SPEC_READY")], 1)
        self.assertEqual(tr[("9R", "DECOMPILED", "SPEC_READY")], 1)

        with self.assertRaises(ValueError):
            linked_v5.check_ledger([rec_upg], [], set())


class TrackedLinkedV5LedgerTests(unittest.TestCase):
    def test_tracked_linked_v5_ledgers_are_valid_disjoint_and_counted(self) -> None:
        v5_paths = sorted(MAP_DIR.glob("linked-v5-*.jsonl"))
        if not v5_paths:
            return
        prior_paths = [
            p for p in sorted(MAP_DIR.glob("*functions*.jsonl"))
            if p not in v5_paths
            and not p.name.startswith("linked-v6-")
            # E6022 relists six VAs that linked-v5 already promoted.
            and p.name != "s4-band-functions-4.jsonl"
        ]
        prior_unmapped: list[dict] = []
        prior_dec_vas: set[int] = set()
        for p in prior_paths:
            for rec in leaf_specs.read_ledger(p):
                if rec.get("state") == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
                prior_unmapped.append(rec)
        for upg_p in sorted(MAP_DIR.glob("linked-v4-upgrades-*.jsonl")) + sorted(MAP_DIR.glob("s4-band-upgrades-*.jsonl")):
            for rec in leaf_specs.read_ledger(upg_p):
                prior_dec_vas.discard(int(rec["va"], 16))
        all_v5: list[dict] = []
        for p in v5_paths:
            all_v5.extend(leaf_specs.read_ledger(p))
        all_v5.sort(key=lambda r: int(r["va"], 16))
        transitions = linked_v5.check_ledger(all_v5, prior_unmapped, prior_dec_vas)
        self.assertGreater(sum(transitions.values()), 0)


if __name__ == "__main__":
    unittest.main()
