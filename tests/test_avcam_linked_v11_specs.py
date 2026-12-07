"""Tests for Linked Unicorn Function Scale Engine v11 (E7049)."""
from __future__ import annotations

import json
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_linked_v11_specs as lv11

ROOT = Path(__file__).resolve().parents[1]


class LinkedV11UnitTests(unittest.TestCase):
    def test_decode_local_cfg_v11_accepts_tail_call_and_tbb_switch(self) -> None:
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True

        # 1) Unconditional `b.w` tail-call to an indexed external function at BASE + 0x200:
        # movs r0, #1 (01 20); b.w .+0xfc -> target BASE + 0x200 (00 f0 fc b8)
        entry_va = lv11.BASE + 0x100
        target_va = lv11.BASE + 0x200
        disp = target_va - (entry_va + 2 + 4)
        # Thumb-2 unconditional B.W encoding for small positive even offset < 2048: hw0=0xF000, hw1=0xB800 | (disp >> 1)
        code_tc = struct.pack("<HHH", 0x2001, 0xF000, 0xB800 | ((disp >> 1) & 0x7FF))
        buf = bytearray(0x400)
        buf[0x100 : 0x100 + len(code_tc)] = code_tc
        cfg_tc = lv11.decode_local_cfg_v11(bytes(buf), md, entry_va, entry_va + 0x10, {target_va})
        self.assertIsNotNone(cfg_tc)
        assert cfg_tc is not None
        self.assertIn(entry_va, cfg_tc[0])
        self.assertIn(target_va, cfg_tc[2])

        # 2) Bounded `cmp r0, #1; bhi out; tbb [pc, r0]` switch:
        # 0x300: cmp r0, #1     (01 28)
        # 0x302: bhi 0x310      (05 d8)  -> PC+4+10 = 0x310
        # 0x304: tbb [pc, r0]   (df e8 00 f0)
        # 0x308: .byte 2, 4     -> 0x308 + 4 = 0x30c, 0x308 + 8 = 0x310
        # 0x30a: nop            (00 bf)
        # 0x30c: movs r0, #7    (07 20)
        # 0x30e: bx lr          (70 47)
        # 0x310: movs r0, #0    (00 20)
        # 0x312: bx lr          (70 47)
        sw = bytes.fromhex("012805d8dfe800f0020400bf0720704700207047")
        buf[0x300 : 0x300 + len(sw)] = sw
        sw_va = lv11.BASE + 0x300
        cfg_sw = lv11.decode_local_cfg_v11(bytes(buf), md, sw_va, sw_va + len(sw), set())
        self.assertIsNotNone(cfg_sw)
        assert cfg_sw is not None
        self.assertIn(sw_va + 0x0C, cfg_sw[0])
        self.assertIn(sw_va + 0x10, cfg_sw[0])
        self.assertIn((sw_va + 4, sw_va + 0x0C), cfg_sw[1])
        self.assertIn((sw_va + 4, sw_va + 0x10), cfg_sw[1])

    def test_extract_1hop_callee_constants_discovers_enum_accessor_imms(self) -> None:
        # Callee at BASE + 0x400: movs r3, #0x24 (24 23); str r3, [r0] (03 60); bx lr (70 47)
        buf = bytearray(0x500)
        callee_va = lv11.BASE + 0x400
        buf[0x400:0x406] = bytes.fromhex("242303607047")
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        imms = lv11.extract_1hop_callee_constants(bytes(buf), md, [callee_va])
        self.assertIn(0x24, imms)

    def test_check_v11_ledger_validates_transitions_and_rodata_bounds(self) -> None:
        recs = [
            {
                "va": "0x63c50100",
                "shard": "9R",
                "from_state": "DECOMPILED",
                "state": "SPEC_READY",
                "roles": [lv11.ROLE_UPGRADE_SR],
                "body_insns": 14,
                "visited_insns": 14,
                "clean_profiles": ["u0_bf2_s0", "u2_bf2_1s"],
            },
            {
                "va": "0x63dcb992",
                "shard": "9R",
                "from_state": "UNMAPPED",
                "state": "LOCATED",
                "roles": [lv11.ROLE_LOCATED_RODATA],
                "section": ".rodata",
                "body_sha256": "a" * 64,
            },
        ]
        counts = lv11.check_v11_ledger(recs, {0x63C50100})
        self.assertEqual(counts[("9R", "DECOMPILED", "SPEC_READY")], 1)
        self.assertEqual(counts[("9R", "UNMAPPED", "LOCATED")], 1)

        # Reject code SPEC_READY >= TRUE_TEXT_END:
        bad_code = [
            {
                "va": "0x63dc8000",
                "shard": "9R",
                "from_state": "DECOMPILED",
                "state": "SPEC_READY",
                "roles": [lv11.ROLE_UPGRADE_SR],
                "body_insns": 4,
                "visited_insns": 4,
                "clean_profiles": ["a", "b"],
            }
        ]
        with self.assertRaises(ValueError):
            lv11.check_v11_ledger(bad_code, {0x63DC8000})


class TrackedLinkedV11LedgerTests(unittest.TestCase):
    def test_tracked_v11_ledgers_are_sorted_disjoint_and_in_slot5_band(self) -> None:
        map_dir = ROOT / "docs/avcam-map"
        v11_files = (
            ("docs/avcam-map/linked-v11-upgrades-1.jsonl", True),
            ("docs/avcam-map/linked-v11-functions-1.jsonl", False),
            ("docs/avcam-map/linked-v11-decompiled-functions-1.jsonl", False),
            ("docs/avcam-map/linked-v11-located-1.jsonl", False),
        )
        if not any((ROOT / fn).is_file() for fn, _ in v11_files):
            return

        prior_dec = lv11.collect_prior_decompiled_v11(map_dir)
        prior_sr: set[int] = set()
        prior_any_unm: set[int] = set()
        for fp in sorted(map_dir.glob("*.jsonl")):
            if fp.name.startswith(("linked-v11-", "linked-v12-", "camera-build", "live-mmio", "s9r-tag-contracts", "dbgcmd-")):
                continue
            for ln in fp.read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                obj = json.loads(ln)
                raw_va = obj.get("va")
                if not isinstance(raw_va, (str, int)):
                    continue
                va = raw_va if isinstance(raw_va, int) else int(raw_va, 16)
                prior_any_unm.add(va)
                st = obj.get("state") or obj.get("grade") or ""
                if st == "SPEC_READY" or (not st and any(k in fp.name for k in ("upgrades", "leaf", "dag"))):
                    prior_sr.add(va)

        seen_v11: set[int] = set()
        for fname, is_upg in v11_files:
            lp = ROOT / fname
            if not lp.is_file():
                continue
            recs = [json.loads(ln) for ln in lp.read_text(encoding="utf-8").splitlines() if ln.strip()]
            counts = lv11.check_v11_ledger(recs, prior_dec if is_upg else None)
            self.assertGreater(sum(counts.values()), 0)
            for r in recs:
                va = int(r["va"], 16)
                self.assertGreaterEqual(va, lv11.SLOT5_MIN)
                self.assertLess(va, lv11.SLOT5_MAX)
                self.assertNotIn(va, seen_v11, f"{r['va']} duplicated across v11 ledgers")
                if is_upg:
                    self.assertLess(va, lv11.TRUE_TEXT_END)
                    self.assertNotIn(va, prior_sr, f"{r['va']} already SPEC_READY in prior ledger")
                else:
                    self.assertNotIn(va, prior_any_unm, f"{r['va']} already present in prior ledger")
                seen_v11.add(va)


if __name__ == "__main__":
    unittest.main()
