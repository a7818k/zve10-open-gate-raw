"""Tests for Shard 9R Linked Unicorn v5 [TAG] Consumer & Table-Walker Engine (E7037)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest

from tools.research import avcam_s9r_tag_v2_specs as tag_v2

ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = ROOT / tag_v2.LEDGER
SHARD_PATH = ROOT / tag_v2.SHARD_PATH


class S9RTagV2UnitTests(unittest.TestCase):
    def test_check_tag_v2_ledger_validates_receipt_and_coverage(self) -> None:
        rec = {
            "tag": "BR",
            "evidence": "E7037",
            "from_state": "LOCATED",
            "state": "SPEC_READY",
            "string_count": 44,
            "site_count": 44,
            "consumer_count": 1,
            "replayed_consumers": 1,
            "sites": [{"string_va": "0x63f008a2", "function_va": "0x63845a4c", "site_va": "0x63845a66", "via": "table-walker:0x64537a08"}],
            "consumers": [
                {
                    "va": "0x63845a4c",
                    "entry_va": "0x63845a4c",
                    "grade": "SPEC_READY",
                    "mode": "spec_ready",
                    "body_insns": 20,
                    "visited_insns": 20,
                    "cond_branches": 2,
                    "direct_callees": [],
                    "clean_profiles": ["low_a", "low_b"],
                    "body_sha256": "a" * 64,
                    "receipt_sha256": "b" * 64,
                }
            ],
        }
        rec["receipt_sha256"] = hashlib.sha256(
            json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        shard = {"items": {"tags": [{"tag": "BR", "state": "SPEC_READY"}]}}
        counts = tag_v2.check_tag_v2_ledger([rec], shard)
        self.assertEqual(counts[("LOCATED", "SPEC_READY")], 1)

        bad_rec = dict(rec)
        bad_rec["receipt_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            tag_v2.check_tag_v2_ledger([bad_rec], shard)


class TrackedS9RTagV2LedgerTests(unittest.TestCase):
    def test_tracked_s9r_tag_v2_ledger_matches_shard(self) -> None:
        if not LEDGER_PATH.is_file():
            return
        records = [json.loads(line) for line in LEDGER_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        counts = tag_v2.check_tag_v2_ledger(records, shard)
        self.assertGreater(sum(counts.values()), 0)


if __name__ == "__main__":
    unittest.main()
