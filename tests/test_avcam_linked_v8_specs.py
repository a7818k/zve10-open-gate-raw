"""Tests for Linked Unicorn Function Scale Engine v8 (E7042)."""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_linked_v8_specs as lv8

ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = ROOT / "docs/avcam-map/linked-v8-upgrades-1.jsonl"


class LinkedV8UnitTests(unittest.TestCase):
    def test_extract_rich_constants_v8_includes_pc_relative_scalar_literals(self) -> None:
        # ldr r2, [pc, #4] (0x4a01); cmp r3, r2 (0x4293); bx lr (0x4770); nop (0xbf00); .word 0x12345678
        code = bytes.fromhex("014a9342704700bf78563412")
        va = lv8.BASE + 0x1000
        buf = bytearray(0x1100)
        buf[0x1000 : 0x1000 + len(code)] = code
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        pcs = {va, va + 2, va + 4}
        vals = lv8.extract_rich_constants_v8(bytes(buf), md, pcs)
        self.assertIn(0x12345678, vals)

    def test_check_ledger_validates_v8_upgrade_record_and_rejects_missing_prior(self) -> None:
        rec = {
            "va": "0x6360a714",
            "shard": "9R",
            "from_state": "DECOMPILED",
            "state": "SPEC_READY",
            "roles": [lv8.ROLE_UPGRADE_SR],
            "body_insns": 20,
            "visited_insns": 20,
            "clean_profiles": ["v0_s0a", "v0_m_0x20010008_0x1"],
        }
        counts = lv8.check_ledger([rec], {0x6360A714})
        self.assertEqual(counts[("9R", "DECOMPILED", "SPEC_READY")], 1)
        with self.assertRaises(ValueError):
            lv8.check_ledger([rec], set())


class TrackedLinkedV8LedgerTests(unittest.TestCase):
    def test_tracked_v8_upgrade_ledger_is_sorted_and_disjoint_from_prior_upgrades(self) -> None:
        if not LEDGER_PATH.is_file():
            return
        records = [json.loads(line) for line in LEDGER_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        prior_dec = lv8._collect_prior_decompiled_9r(
            [str(ROOT / "docs/avcam-map/*decompiled-functions*.jsonl")],
            [
                str(ROOT / "docs/avcam-map/linked-v4-upgrades-1.jsonl"),
                str(ROOT / "docs/avcam-map/linked-v5-upgrades-1.jsonl"),
                str(ROOT / "docs/avcam-map/linked-v6-upgrades-1.jsonl"),
                str(ROOT / "docs/avcam-map/linked-v7-upgrades-1.jsonl"),
                str(ROOT / "docs/avcam-map/s4-band-upgrades-*.jsonl"),
            ],
        )
        counts = lv8.check_ledger(records, prior_dec)
        self.assertGreater(counts[("9R", "DECOMPILED", "SPEC_READY")], 0)


if __name__ == "__main__":
    unittest.main()
