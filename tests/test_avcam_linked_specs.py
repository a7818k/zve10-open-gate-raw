"""Offline unit and structural ledger tests for tools.research.avcam_linked_specs."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.research import avcam_leaf_specs as leaf_specs  # noqa: E402
from tools.research import avcam_linked_specs as linked_specs  # noqa: E402


class LocalCfgTests(unittest.TestCase):
    def setUp(self) -> None:
        self.md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        self.md.detail = True

    def test_decodes_branching_body_and_tracks_conditional_edges(self) -> None:
        # cbz r0, +0x06; movs r0, #7; bx lr; movs r0, #1; bx lr
        code = bytes.fromhex("08b10720704701207047")
        res = linked_specs.decode_local_cfg(code, self.md, 0x1000, 0x1000 + len(code), base=0x1000)
        self.assertIsNotNone(res)
        pcs, cond_edges, _callees, _imms = res
        self.assertEqual(len(pcs), 5)
        self.assertEqual(cond_edges, [(0x1000, 0x1006, 0x1002)])

    def test_rejects_svc_and_indirect_bx_register(self) -> None:
        svc_code = bytes.fromhex("00df7047")
        self.assertIsNone(linked_specs.decode_local_cfg(svc_code, self.md, 0x1000, 0x1004, base=0x1000))
        bx_r1 = bytes.fromhex("08477047")
        self.assertIsNone(linked_specs.decode_local_cfg(bx_r1, self.md, 0x1000, 0x1004, base=0x1000))


class TrackedLinkedLedgerTests(unittest.TestCase):
    def test_tracked_linked_ledgers_are_valid_disjoint_and_counted(self) -> None:
        map_dir = ROOT / "docs" / "avcam-map"
        linked_files = sorted(map_dir.glob("linked-functions*.jsonl"))
        if not linked_files:
            return
        records = []
        for path in linked_files:
            records.extend(leaf_specs.read_ledger(path))
        records.sort(key=lambda r: int(r["va"], 16))
        prior = (
            leaf_specs.read_ledger(map_dir / "setting-functions.jsonl")
            + leaf_specs.read_ledger(map_dir / "leaf-functions.jsonl")
        )
        for dag_file in sorted(map_dir.glob("dag-functions*.jsonl")):
            prior.extend(leaf_specs.read_ledger(dag_file))
        linked_by_shard = linked_specs.check_ledger(records, prior)

        dag_count_9r = sum(
            1
            for df in sorted(map_dir.glob("dag-functions*.jsonl"))
            for r in leaf_specs.read_ledger(df)
            if r["shard"] == "9R"
        )
        leaf_count_9r = sum(1 for r in leaf_specs.read_ledger(map_dir / "leaf-functions.jsonl") if r["shard"] == "9R")
        s9r = json.loads((map_dir / "shards" / "S9R_residue.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(
            s9r["functions"]["spec_ready"],
            linked_by_shard.get("9R", 0) + dag_count_9r + leaf_count_9r,
        )


if __name__ == "__main__":
    unittest.main()
