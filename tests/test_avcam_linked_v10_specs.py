"""Tests for Linked Unicorn Function Scale Engine v10 (E7047)."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_linked_v10_specs as lv10

ROOT = Path(__file__).resolve().parents[1]


class LinkedV10UnitTests(unittest.TestCase):
    def test_compute_literal_pool_vas_detects_ldr_and_vldr_pc_targets(self) -> None:
        buf = bytearray(0x200)
        # At offset 0x10 (VA = BASE + 0x10): ldr r0, [pc, #0x10] -> pool at ((BASE+0x14)&~3)+0x10 = BASE+0x24
        struct.pack_into("<H", buf, 0x10, 0x4804)
        # At offset 0x40 (VA = BASE + 0x40): vldr d0, [pc, #0x20] -> hw0=0xED9F, hw1=0x0B08 -> pool at BASE+0x64..+0x6A
        struct.pack_into("<HH", buf, 0x40, 0xED9F, 0x0B08)
        # Pad buffer to at least (CODE_END - BASE) only in slice view via monkeypatch on CODE_END:
        orig_end = lv10.CODE_END
        try:
            lv10.CODE_END = lv10.BASE + len(buf)
            pool_vas = lv10.compute_literal_pool_vas(bytes(buf))
        finally:
            lv10.CODE_END = orig_end
        self.assertIn(lv10.BASE + 0x24, pool_vas)
        self.assertIn(lv10.BASE + 0x26, pool_vas)
        self.assertIn(lv10.BASE + 0x64, pool_vas)
        self.assertIn(lv10.BASE + 0x68, pool_vas)

    def test_extract_rich_constants_v10_extracts_pc_literal_and_bit_index(self) -> None:
        # cmp.w r1, #0x80 (f1b1 0f80); ldr r2, [pc, #4] (4a01); bx lr (4770); nop; nop; .word 0x1234
        code = bytes.fromhex("b1f1800f014a704700bf00bf34120000")
        va = lv10.BASE + 0x1000
        buf = bytearray(0x1100)
        buf[0x1000 : 0x1000 + len(code)] = code
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        pcs = {ins.address for ins in md.disasm(code[:8], va)}
        vals = lv10.extract_rich_constants_v10(bytes(buf), md, pcs)
        self.assertIn(0x1234, vals)
        self.assertIn(7, vals)  # bit index of 0x80 == 1 << 7

    def test_check_v10_ledger_validates_slot5_band_and_roles(self) -> None:
        recs = [
            {
                "va": "0x63c50100",
                "shard": "9R",
                "from_state": "DECOMPILED",
                "state": "SPEC_READY",
                "roles": [lv10.ROLE_UPGRADE_SR],
                "body_insns": 24,
                "visited_insns": 24,
                "clean_profiles": ["bf0_s0", "bf2_1s"],
            },
            {
                "va": "0x63c60200",
                "shard": "9R",
                "from_state": "UNMAPPED",
                "state": "SPEC_READY",
                "roles": [lv10.ROLE_SPEC_READY],
                "body_insns": 10,
                "visited_insns": 10,
                "clean_profiles": ["bf0_s0", "bf0_pb"],
            },
            {
                "va": "0x63c70300",
                "shard": "9R",
                "from_state": "UNMAPPED",
                "state": "DECOMPILED",
                "roles": [lv10.ROLE_DECOMPILED],
                "body_insns": 42,
                "visited_insns": 20,
                "clean_profiles": ["bf0_s0", "bf0_pb"],
            },
        ]
        counts = lv10.check_v10_ledger(recs, {0x63C50100})
        self.assertEqual(counts[("9R", "DECOMPILED", "SPEC_READY")], 1)
        self.assertEqual(counts[("9R", "UNMAPPED", "SPEC_READY")], 1)
        self.assertEqual(counts[("9R", "UNMAPPED", "DECOMPILED")], 1)


class TrackedLinkedV10LedgerTests(unittest.TestCase):
    def test_tracked_v10_ledgers_are_sorted_disjoint_and_in_slot5_band(self) -> None:
        map_dir = ROOT / "docs/avcam-map"
        prior_dec = lv10.collect_prior_decompiled_non_s4(map_dir)
        # Collect all prior SPEC_READY VAs outside v10 to prove 0 double-counting:
        prior_sr: set[int] = set()
        for fp in sorted(map_dir.glob("*.jsonl")):
            if fp.name.startswith(("linked-v10-", "linked-v11-", "camera-build", "live-mmio", "s9r-tag-contracts", "dbgcmd-")):
                continue
            for ln in fp.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                obj = json.loads(ln)
                if "va" not in obj:
                    continue
                st = obj.get("state") or obj.get("grade") or ""
                if st == "SPEC_READY" or (not st and any(k in fp.name for k in ("upgrades", "leaf", "dag"))):
                    raw_va = obj["va"]
                    if isinstance(raw_va, (str, int)):
                        prior_sr.add(raw_va if isinstance(raw_va, int) else int(raw_va, 16))

        found_any = False
        seen_v10: set[int] = set()
        for fname, is_upg in (
            ("docs/avcam-map/linked-v10-upgrades-1.jsonl", True),
            ("docs/avcam-map/linked-v10-functions-1.jsonl", False),
            ("docs/avcam-map/linked-v10-decompiled-functions-1.jsonl", False),
        ):
            lp = ROOT / fname
            if not lp.is_file():
                continue
            found_any = True
            recs = [json.loads(ln) for ln in lp.read_text(encoding="utf-8").splitlines() if ln.strip()]
            counts = lv10.check_v10_ledger(recs, prior_dec if is_upg else None)
            self.assertGreater(sum(counts.values()), 0)
            for r in recs:
                va = int(r["va"], 16)
                self.assertGreaterEqual(va, 0x63C40000)
                self.assertLess(va, lv10.TRUE_TEXT_END)
                self.assertNotIn(va, prior_sr, f"{r['va']} already SPEC_READY in prior ledger")
                self.assertNotIn(va, seen_v10, f"{r['va']} duplicated across v10 ledgers")
                seen_v10.add(va)
        self.assertTrue(found_any, "Expected at least one tracked linked-v10-*.jsonl ledger")


if __name__ == "__main__":
    unittest.main()
