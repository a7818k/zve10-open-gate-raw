"""Tests for the Thumb-2 call-DAG contract prover and av-cam DAG ledger tool.

All instruction tests use synthetic Thumb-2 machine code written for this test
module; no proprietary firmware bytes are included.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import avcam_dag_specs as dag_specs  # noqa: E402
from tools.research import avcam_leaf_specs as leaf_specs  # noqa: E402
from tools.research import thumb_dag_contract as dag  # noqa: E402
from tools.research import thumb_leaf_contract as leaf  # noqa: E402

try:
    import unicorn  # noqa: F401
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

BASE = 0x20000
# Synthetic Thumb-2 fixture layout at BASE = 0x20000:
# +0x00 root_witness: push {r4, lr}; bl caller_fn (+0x0a); pop {r4, pc}
#   bytes: 10b5 00f002f8 10bd                                (8 B, 0x00..0x08)
# +0x08 pad: nop                                             (2 B, 0x08..0x0a)
# +0x0a caller_fn: push {r4, lr}; mov r4, r0; adds r0, r1, #1; bl scale4 (+0x1a);
#                  str r0, [r4]; mov r0, r4; pop {r4, pc}
#   10b5 0446 481c 00f003f8 2060 2046 10bd                   (16 B, 0x0a..0x1a)
# +0x1a scale4: lsls r0, r0, #2; bx lr
#   8000 7047                                                (4 B, 0x1a..0x1e)
# +0x1e stack_caller: push {r4, lr}; sub sp, #8; mov r0, sp; bl init_pair (+0x2e);
#                     ldr r0, [sp, #4]; add sp, #8; pop {r4, pc}
#   10b5 82b0 6846 00f003f8 0198 02b0 10bd                   (16 B, 0x1e..0x2e)
# +0x2e init_pair: cbz r0, +0x38; movs r2, #7; str r2, [r0]; str r1, [r0, #4]; bx lr; bx lr
#   18b1 0722 0260 4160 7047 7047                            (12 B, 0x2e..0x3a)
# +0x3a bad_escape: sub sp, #8; mov r0, sp; add sp, #8; bx lr
#   82b0 6846 02b0 7047                                      (8 B, 0x3a..0x42)
# +0x42 self_recurse: push {r4, lr}; bl self_recurse (+0x42); pop {r4, pc}
#   10b5 fff7fdff 10bd                                       (8 B, 0x42..0x4a)
# +0x4a indirect_fn: push {r4, lr}; blx r1; pop {r4, pc}
#   10b5 8847 10bd                                           (6 B, 0x4a..0x50)
# +0x50 witness2: push {r4, lr}; bl stack_caller (+0x1e); pop {r4, pc}
#   10b5 fff7e4ff 10bd                                       (8 B, 0x50..0x58)
# +0x58 tbb_switch: cmp r0, #2; bhi +0x6e; tbb [pc, r0]; .byte 2, 4, 6, 0;
#   +0x64: movs r0, #10; bx lr; +0x68: movs r0, #20; bx lr;
#   +0x6c: movs r0, #30; bx lr; +0x70: movs r0, #0; bx lr
#   bytes: 0228 08d8 dfe800f0 02040600 0a207047 14207047 1e207047 00207047 (28 B, 0x58..0x74)
# +0x74 pre_true_entry: adds r0, r0, #5; nop (4 B, 0x74..0x78)
# +0x78 pre_indexed_row: push {r4, lr}; lsls r0, r0, #1; pop {r4, pc} (6 B, 0x78..0x7e)
# +0x7e pad (2 B, 0x7e..0x80)
# +0x80 non-code .data section (4-byte aligned): pointers to (tbb_switch | 1) and (pre_true_entry | 1)
CODE = bytes.fromhex(
    "10b500f002f810bd"
    "00bf"
    "10b50446481c00f003f82060204610bd"
    "80007047"
    "10b582b0684600f003f8019802b010bd"
    "18b107220260416070477047"
    "82b0684602b07047"
    "10b5fff7fdff10bd"
    "10b5884710bd"
    "10b5fff7e4ff10bd"
    "022808d8dfe800f0020406000a207047142070471e20704700207047"
    "053000bf"
    "10b5400010bd"
    "00bf"
) + int.to_bytes((BASE + 0x58) | 1, 4, "little") + int.to_bytes((BASE + 0x74) | 1, 4, "little")

ROOT_WITNESS = BASE + 0x00
CALLER_FN = BASE + 0x0A
SCALE4 = BASE + 0x1A
STACK_CALLER = BASE + 0x1E
INIT_PAIR = BASE + 0x2E
BAD_ESCAPE = BASE + 0x3A
SELF_RECURSE = BASE + 0x42
INDIRECT_FN = BASE + 0x4A
WITNESS2 = BASE + 0x50
TBB_SWITCH = BASE + 0x58
PRE_TRUE_ENTRY = BASE + 0x74
PRE_INDEXED_ROW = BASE + 0x78
END_CODE = BASE + 0x80


class FakeDagIndex:
    def __init__(self) -> None:
        starts = [ROOT_WITNESS, CALLER_FN, SCALE4, STACK_CALLER, INIT_PAIR,
                  BAD_ESCAPE, SELF_RECURSE, INDIRECT_FN, WITNESS2,
                  TBB_SWITCH, PRE_INDEXED_ROW]
        ends = starts[1:] + [END_CODE]
        self.rows = {s: (e - s, "code", "prologue") for s, e in zip(starts, ends)}
        self.callers = {
            CALLER_FN: [(ROOT_WITNESS + 2, ROOT_WITNESS)],
            SCALE4: [(CALLER_FN + 6, CALLER_FN)],
            STACK_CALLER: [(WITNESS2 + 2, WITNESS2)],
            INIT_PAIR: [(STACK_CALLER + 6, STACK_CALLER)],
        }
        self.code = [(BASE, END_CODE)]

    def shard(self, _va: int) -> str:
        return "9R"

    def in_code(self, address: int) -> bool:
        return BASE <= address < END_CODE


class DagContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.image = leaf.CodeImage(CODE, BASE)
        self.index = FakeDagIndex()

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_proves_direct_call_chain_in_unicorn_without_stubs(self) -> None:
        row = dag_specs.examine(self.image, self.index, [], BASE, END_CODE, CALLER_FN)
        self.assertEqual(row["status"], "proven")
        self.assertEqual(row["callees"], [f"{SCALE4:#010x}"])
        self.assertEqual(row["max_call_depth"], 1)
        self.assertIn("u32[r0]=r1*4+4", row["contract"])
        self.assertIn("ret r0=r0", row["contract"])
        rec = dag_specs.ledger_record(row)
        self.assertEqual(rec["roles"], {"dag": ["E7001"]})
        self.assertEqual(dag_specs.check_ledger([rec]), {"9R": 1})

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_proves_stack_local_buffer_passed_to_callee_with_null_guard(self) -> None:
        row = dag_specs.examine(self.image, self.index, [], BASE, END_CODE, STACK_CALLER)
        self.assertEqual(row["status"], "proven")
        self.assertEqual(row["callees"], [f"{INIT_PAIR:#010x}"])
        self.assertEqual(row["paths"], 1)
        self.assertIn("ret r0=r1", row["contract"])

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_proves_uncited_depth_zero_leaf_and_rejects_when_cited(self) -> None:
        row = dag_specs.examine(self.image, self.index, [], BASE, END_CODE, SCALE4)
        self.assertEqual(row["status"], "proven")
        self.assertEqual(row["max_call_depth"], 0)
        cited_row = dag_specs.examine(self.image, self.index, [SCALE4], BASE, END_CODE, SCALE4)
        self.assertEqual((cited_row["status"], cited_row["reason"]), ("rejected", "already-cited"))

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_proves_tbb_switch_with_data_pointer_witness(self) -> None:
        row = dag_specs.examine(self.image, self.index, [], BASE, END_CODE, TBB_SWITCH)
        self.assertEqual(row["status"], "proven")
        self.assertEqual(row["paths"], 4)
        self.assertEqual(row["entry_witness"]["kind"], "data-pointer")

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_proves_pre_prologue_entry_and_enforces_entry_va_disjointness(self) -> None:
        row = dag_specs.examine(self.image, self.index, [], BASE, END_CODE, PRE_INDEXED_ROW)
        self.assertEqual(row["status"], "proven")
        self.assertEqual(row["entry_va"], f"{PRE_TRUE_ENTRY:#010x}")
        self.assertEqual(row["entry_witness"]["prologue_offset"], 4)
        self.assertIn("r0*2+0xa", row["contract"])
        rec = dag_specs.ledger_record(row)
        self.assertEqual(rec["entry_va"], f"{PRE_TRUE_ENTRY:#010x}")
        self.assertEqual(dag_specs.check_ledger([rec]), {"9R": 1})
        with self.assertRaises(ValueError):
            dag_specs.check_ledger([rec], prior_records=[{"va": f"{PRE_TRUE_ENTRY:#010x}"}])

    def test_rejects_dangling_stack_address_returned_in_r0(self) -> None:
        with self.assertRaises(leaf.Reject) as ctx:
            dag.derive_dag(self.image, BAD_ESCAPE, BAD_ESCAPE + 8, BASE, END_CODE)
        self.assertEqual(ctx.exception.reason, "stack-address-escapes")

    def test_rejects_recursion_and_indirect_calls(self) -> None:
        with self.assertRaises(leaf.Reject) as rec_ctx:
            dag.derive_dag(self.image, SELF_RECURSE, SELF_RECURSE + 8, BASE, END_CODE)
        self.assertEqual(rec_ctx.exception.reason, "call-depth")

        with self.assertRaises(leaf.Reject) as ind_ctx:
            dag.derive_dag(self.image, INDIRECT_FN, INDIRECT_FN + 6, BASE, END_CODE)
        self.assertEqual(ind_ctx.exception.reason, "indirect-call")

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_proves_thumb_blx_imm_to_arm_callee(self) -> None:
        # +0x00 Thumb entry: push {r4, lr}; blx +0x0c; pop {r4, pc}
        #   10b5 00f004e8 10bd 00bf 00bf (12 B)
        # +0x0c ARM callee: add r0, r0, #9; bx lr
        #   090080e2 1eff2fe1 (8 B)
        arm_mix = bytes.fromhex("10b500f004e810bd00bf00bf090080e21eff2fe1")
        mix_img = leaf.CodeImage(arm_mix, BASE)
        dc, proof = dag.prove_dag(mix_img, BASE, BASE + 12, BASE, BASE + len(arm_mix), random_cases=8)
        self.assertEqual(dc.callees, (BASE + 0x0C,))
        self.assertIn("ret r0=r0+9", proof.text)


class TrackedDagLedgerTests(unittest.TestCase):
    """Offline structural checks for docs/avcam-map/dag-functions*.jsonl."""

    def test_tracked_dag_ledgers_are_valid_disjoint_and_counted(self) -> None:
        dag_files = sorted((ROOT / "docs" / "avcam-map").glob("dag-functions*.jsonl"))
        if not dag_files:
            return
        records = []
        for path in dag_files:
            records.extend(leaf_specs.read_ledger(path))
        records.sort(key=lambda rec: int(rec["va"], 16))
        prior = (leaf_specs.read_ledger(ROOT / dag_specs.SETTING_LEDGER)
                 + leaf_specs.read_ledger(ROOT / dag_specs.LEAF_LEDGER))
        dag_by_shard = dag_specs.check_ledger(records, prior)
        leaf_by_shard = leaf_specs.check_ledger(leaf_specs.read_ledger(ROOT / dag_specs.LEAF_LEDGER))

        shard_dir = ROOT / "docs" / "avcam-map" / "shards"
        spec_ready_counts = {}
        for path in shard_dir.glob("S*.json"):
            payload = json.loads(path.read_text(encoding="utf-8"))
            spec_ready_counts[payload["domain"]] = payload["functions"]["spec_ready"]
        for shard, count in dag_by_shard.items():
            self.assertGreaterEqual(
                spec_ready_counts[shard],
                count + leaf_by_shard.get(shard, 0),
                shard,
            )


if __name__ == "__main__":
    unittest.main()
