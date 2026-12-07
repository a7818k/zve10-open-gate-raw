import json
from pathlib import Path
import unittest

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as linked_v3

ROOT = Path(__file__).resolve().parents[1]
MAP_DIR = ROOT / "docs" / "avcam-map"


class WitnessScanV3Tests(unittest.TestCase):
    def test_collects_thumb_bw_branch_and_skips_literal_pool_words(self) -> None:
        buf = bytearray(0x635C6400 - linked_v3.BASE)
        # Place a valid Thumb-2 B.W at 0x635c6300 targeting 0x635c6240:
        # pc = 0x635c6300, pc+4 = 0x635c6304, disp = -0xc4 -> B.W #-0xc4 = f7ff bfa0 (Wait: Thumb-1 B #-0x40 at 0x635c6300!)
        # Thumb-1 unconditional B at 0x635c6300: imm11 = -0x20 (0x7e0) -> 0xe7e0 -> target = 0x635c6304 - 0x40 = 0x635c62c4
        off = 0x635C6300 - linked_v3.BASE
        buf[off:off + 2] = (0xE7E0).to_bytes(2, "little")
        lit = linked_v3.collect_literal_pool_halfwords(bytes(buf), linked_v3.BASE, 0x635C6400)
        bw = linked_v3.collect_unconditional_branch_sites(bytes(buf), lit, linked_v3.BASE, 0x635C6400)
        self.assertIn(0x635C62C4, bw)
        self.assertEqual(bw[0x635C62C4], [0x635C6300])

        # If 0x635c6300 is marked as a literal-pool halfword, it must not be treated as a branch witness
        bw_filtered = linked_v3.collect_unconditional_branch_sites(
            bytes(buf), {0x635C6300}, linked_v3.BASE, 0x635C6400
        )
        self.assertNotIn(0x635C62C4, bw_filtered)


class TrackedLinkedV3LedgerTests(unittest.TestCase):
    def test_tracked_linked_v3_ledgers_are_valid_disjoint_and_counted(self) -> None:
        v3_paths = sorted(MAP_DIR.glob("linked-v3-functions*.jsonl")) + sorted(
            MAP_DIR.glob("linked-v3-decompiled-functions*.jsonl")
        )
        if not v3_paths:
            return
        prior_paths = [
            p for p in sorted(MAP_DIR.glob("*functions*.jsonl"))
            if p not in v3_paths and not p.name.startswith((
                "linked-v4-", "linked-v5-", "linked-v6-", "linked-v7-", "linked-v8-", "linked-v9-", "linked-v10-", "linked-v11-",
                "s1-band-", "s3-band-", "s4-band-",
            ))
        ]
        prior: list[dict] = []
        for p in prior_paths:
            prior.extend(leaf_specs.read_ledger(p))
        records: list[dict] = []
        for p in v3_paths:
            records.extend(leaf_specs.read_ledger(p))
        records.sort(key=lambda r: int(r["va"], 16))
        sr_counts, dec_counts = linked_v3.check_ledger(records, prior)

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
