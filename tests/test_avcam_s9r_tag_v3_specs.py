"""Tests for Shard 9R Polymorphic Vtable + Site-Local Sub-Function [TAG] Engine v3 (E7041)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest

from tools.research import avcam_s9r_tag_v3_specs as tag_v3

ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = ROOT / tag_v3.LEDGER
SHARD_PATH = ROOT / tag_v3.SHARD_PATH


class S9RTagV3UnitTests(unittest.TestCase):
    def test_pack_width_preserves_little_endian_lanes(self) -> None:
        self.assertEqual(tag_v3._pack_width(0x12345678, 1), b"\x78")
        self.assertEqual(tag_v3._pack_width(0x12345678, 2), b"\x78\x56")
        self.assertEqual(tag_v3._pack_width(0x12345678, 4), b"\x78\x56\x34\x12")

    def test_unsatisfiable_partition_detector_marks_exhaustive_bitmask_fallthrough(self) -> None:
        from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

        # Synthetic Thumb-2 exhaustive partition over 0..5 ((0x15 | 0x2a) == 0x3f):
        # cmp r1, #5; push {r3, lr}; bhi +0x10; movs r2, #1; lsls.w r3, r2, r1;
        # ands.w r0, r3, #0x15; bne +0x10; tst.w r3, #0x2a; bne +0xc; nop
        code = bytes.fromhex("052908b508d8012212fa01f313f0150008d113f02a0f06d100bf")
        va = tag_v3.BASE + 0x2DD84C
        buf = bytearray(va - tag_v3.BASE + len(code) + 16)
        buf[va - tag_v3.BASE : va - tag_v3.BASE + len(code)] = code
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        pcs = {ins.address for ins in md.disasm(code, va)}
        dead_edge = (va + 0x16, va + 0x18)
        found = tag_v3.find_unsatisfiable_partition_edges(bytes(buf), md, pcs, [dead_edge])
        self.assertEqual(found, {dead_edge})

    def test_check_tag_v3_ledger_validates_spec_ready_contract(self) -> None:
        rec = {
            "tag": "SCALAR_INFRA-NOF",
            "evidence": "E7041",
            "from_state": "DECOMPILED",
            "state": "SPEC_READY",
            "string_count": 1,
            "site_count": 1,
            "consumer_count": 1,
            "replayed_consumers": 1,
            "sites": [{"string_va": "0x63f64000", "function_va": "0x63a8c058", "site_va": "0x63a8c07c", "via": "pic1k"}],
            "consumers": [
                {
                    "va": "0x63a8c058",
                    "entry_va": "0x63a8c054",
                    "site_va": "0x63a8c07c",
                    "grade": "SPEC_READY",
                    "mode": "spec_ready",
                    "body_insns": 18,
                    "visited_insns": 18,
                    "cond_branches": 0,
                    "direct_callees": ["0x63c154f4"],
                    "clean_profiles": ["v1_s0a", "v2_s2a"],
                    "body_sha256": "a" * 64,
                    "receipt_sha256": "b" * 64,
                }
            ],
        }
        rec["receipt_sha256"] = hashlib.sha256(
            json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        shard = {"items": {"tags": [{"tag": "SCALAR_INFRA-NOF", "state": "SPEC_READY"}]}}
        counts = tag_v3.check_tag_v3_ledger([rec], shard)
        self.assertEqual(counts[("DECOMPILED", "SPEC_READY")], 1)


class TrackedS9RTagV3LedgerTests(unittest.TestCase):
    def test_tracked_s9r_tag_v3_ledger_matches_shard(self) -> None:
        if not LEDGER_PATH.is_file():
            return
        records = [json.loads(line) for line in LEDGER_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        counts = tag_v3.check_tag_v3_ledger(records, shard)
        self.assertGreater(sum(counts.values()), 0)


if __name__ == "__main__":
    unittest.main()
