import json
from pathlib import Path
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as linked_v2

ROOT = Path(__file__).resolve().parents[1]
MAP_DIR = ROOT / "docs" / "avcam-map"


class LocalCfgV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        self.md.detail = True

    def test_decodes_tbb_switch_and_records_required_arm_edges(self) -> None:
        # 0x635c6000: cmp r0, #1      (01 28)
        # 0x635c6002: bhi #0x635c6010 (05 d8)
        # 0x635c6004: tbb [pc, r0]    (df e8 00 f0)
        # 0x635c6008: .byte 1, 3      (01 03 -> +2=0x635c600a, +6=0x635c600e)
        # 0x635c600a: movs r0, #10    (0a 20)
        # 0x635c600c: bx lr           (70 47)
        # 0x635c600e: bx lr           (70 47)
        # 0x635c6010: movs r0, #0     (00 20)
        # 0x635c6012: bx lr           (70 47)
        code = bytes.fromhex("012805d8dfe800f001030a207047704700207047")
        cfg = linked_v2.decode_local_cfg_v2(code, self.md, 0x635C6000, 0x635C6014, base=0x635C6000)
        self.assertIsNotNone(cfg)
        pcs, req_edges, _callees, cmp_imms, branch_sites = cfg
        self.assertEqual(branch_sites, 2)
        self.assertIn((0x635C6004, 0x635C600A), req_edges)
        self.assertIn((0x635C6004, 0x635C600E), req_edges)
        self.assertIn(0x635C6010, pcs)
        self.assertIn(0, cmp_imms)
        self.assertIn(1, cmp_imms)

    def test_finds_rodata_vtable_base(self) -> None:
        buf = bytearray(64)
        # Non-code word at +0, followed by three Thumb code pointers at +4, +8, +12
        buf[0:4] = (0x00000000).to_bytes(4, "little")
        buf[4:8] = (0x63600001).to_bytes(4, "little")
        buf[8:12] = (0x63600021).to_bytes(4, "little")
        buf[12:16] = (0x63600041).to_bytes(4, "little")
        base_va = linked_v2.CODE_END
        img = bytes(linked_v2.CODE_END - linked_v2.BASE) + bytes(buf)
        self.assertEqual(linked_v2.find_vtable_base(img, base_va + 12), base_va + 4)


class TrackedLinkedV2LedgerTests(unittest.TestCase):
    def test_tracked_linked_v2_ledgers_are_valid_disjoint_and_counted(self) -> None:
        v2_paths = sorted(MAP_DIR.glob("linked-v2-functions*.jsonl")) + sorted(
            MAP_DIR.glob("linked-decompiled-functions*.jsonl")
        )
        if not v2_paths:
            return
        prior_paths = (
            [MAP_DIR / "setting-functions.jsonl", MAP_DIR / "leaf-functions.jsonl"]
            + sorted(MAP_DIR.glob("dag-functions*.jsonl"))
            + sorted(MAP_DIR.glob("linked-functions*.jsonl"))
        )
        prior: list[dict] = []
        for p in prior_paths:
            if p.is_file():
                prior.extend(leaf_specs.read_ledger(p))
        records: list[dict] = []
        for p in v2_paths:
            records.extend(leaf_specs.read_ledger(p))
        records.sort(key=lambda r: int(r["va"], 16))
        sr_counts, dec_counts = linked_v2.check_ledger(records, prior)

        shards = {}
        for sh_path in sorted((MAP_DIR / "shards").glob("S*.json")):
            data = json.loads(sh_path.read_text(encoding="utf-8"))
            shards[data["domain"]] = data["functions"]
        for dom, n in sr_counts.items():
            self.assertGreaterEqual(shards[dom]["spec_ready"], n)
        for dom, n in dec_counts.items():
            self.assertGreaterEqual(shards[dom]["decompiled"] + shards[dom]["spec_ready"], sr_counts.get(dom, 0) + n)


if __name__ == "__main__":
    unittest.main()
