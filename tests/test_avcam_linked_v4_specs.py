import json
from pathlib import Path
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v4_specs as linked_v4

ROOT = Path(__file__).resolve().parents[1]
MAP_DIR = ROOT / "docs" / "avcam-map"


class LinkedV4DecodeTests(unittest.TestCase):
    def test_translates_lma_data_vtable_slot_to_runtime_vma(self) -> None:
        off_lma = linked_v4.DATA_LMA_START - linked_v4.BASE
        img = bytearray(off_lma + 32)
        img[off_lma + 4:off_lma + 8] = (0x63600101).to_bytes(4, "little")
        img[off_lma + 8:off_lma + 12] = (0x63600121).to_bytes(4, "little")
        vptr = linked_v4.resolve_vptr_v4(bytes(img), {"slot": f"{linked_v4.DATA_LMA_START + 8:#010x}"})
        self.assertEqual(vptr, (linked_v4.DATA_LMA_START + 4) - linked_v4.DATA_LMA_DELTA)

    def test_decodes_stack_frame_and_field_access_specs(self) -> None:
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        # push {r4, lr} (10 b5), sub sp, #0x10 (84 b0), ldr r2, [r0, #8] (82 68), strb r2, [r1, #3] (ca 70), pop {r4, pc} (10 bd)
        code = bytes.fromhex("10b584b08268ca7010bd")
        img = code + bytes(64)
        pcs = {linked_v4.BASE + o for o in (0, 2, 4, 6, 8)}
        frame, fields = linked_v4.decode_frame_and_fields(img, md, pcs)
        self.assertEqual(frame, 8 + 16)
        self.assertIn("r4:r0+8", fields)
        self.assertIn("w1:r1+3", fields)


class TrackedLinkedV4LedgerTests(unittest.TestCase):
    def test_tracked_linked_v4_ledgers_are_valid_disjoint_and_counted(self) -> None:
        v4_paths = sorted(MAP_DIR.glob("linked-v4-*.jsonl"))
        if not v4_paths:
            return
        prior_paths = [
            p for p in sorted(MAP_DIR.glob("*functions*.jsonl"))
            if p not in v4_paths and not p.name.startswith((
                "linked-v5-", "linked-v6-", "linked-v7-", "linked-v8-", "linked-v9-", "linked-v10-", "linked-v11-",
                "s1-band-", "s3-band-", "s4-band-",
            ))
        ]
        prior_unmapped: list[dict] = []
        prior_dec_vas: set[int] = set()
        for p in prior_paths:
            for rec in leaf_specs.read_ledger(p):
                if rec.get("state") == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
                prior_unmapped.append(rec)
        all_v4: list[dict] = []
        for p in v4_paths:
            all_v4.extend(leaf_specs.read_ledger(p))
        all_v4.sort(key=lambda r: int(r["va"], 16))
        transitions = linked_v4.check_ledger(all_v4, prior_unmapped, prior_dec_vas)
        self.assertGreater(sum(transitions.values()), 0)


if __name__ == "__main__":
    unittest.main()
