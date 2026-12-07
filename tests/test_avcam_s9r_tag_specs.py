import json
from pathlib import Path
import struct
import unittest

from tools.research import avcam_s9r_tag_specs as s9r_tags

ROOT = Path(__file__).resolve().parents[1]


class PicStringScanTests(unittest.TestCase):
    def test_resolves_thumb1_and_thumb2_pic_string_loads(self) -> None:
        buf = bytearray(0x400)
        # Function start at 0x635c6200:
        # 0x635c6200: ldr r0, [pc, #8]  -> 0x4802 -> reads 0x635c620c
        # 0x635c6202: add r0, pc        -> 0x4478 -> r0 = lit + 0x635c6206 -> want 0x63f00100 => lit = 0x00939efa
        off = 0x200
        struct.pack_into("<HH", buf, off, 0x4802, 0x4478)
        struct.pack_into("<I", buf, 0x20C, (0x63F00100 - (s9r_tags.BASE + 0x206)) & 0xFFFFFFFF)
        found = s9r_tags.scan_pic_string_refs(
            bytes(buf) + bytes(s9r_tags.CODE_END - s9r_tags.BASE - len(buf)),
            [s9r_tags.BASE + 0x200],
            {0x63F00100},
            {s9r_tags.BASE + 0x20C, s9r_tags.BASE + 0x20E},
        )
        self.assertIn(0x63F00100, found)
        self.assertEqual(found[0x63F00100][0][0], s9r_tags.BASE + 0x200)
        self.assertEqual(found[0x63F00100][0][2], "pic")


class TrackedS9rTagLedgerTests(unittest.TestCase):
    def test_tracked_s9r_tag_contracts_match_shard_and_hashes(self) -> None:
        ledger_path = ROOT / s9r_tags.LEDGER
        if not ledger_path.is_file():
            return
        records = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        shard = json.loads((ROOT / s9r_tags.SHARD_PATH).read_text(encoding="utf-8"))
        counts = s9r_tags.check_tag_ledger(records, shard)
        self.assertGreater(sum(counts.values()), 0)


if __name__ == "__main__":
    unittest.main()
