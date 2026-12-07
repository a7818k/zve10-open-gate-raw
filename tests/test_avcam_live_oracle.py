"""Offline unit tests for tools.research.avcam_live_oracle (no USB/camera access)."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import struct
import tempfile
import unittest

from tools.research import avcam_live_oracle as oracle


@dataclass
class _StubRes:
    old: int
    new: int | None
    method: str
    detail: str = ""


class _StubTranslator:
    def __init__(self, mapping: dict[int, tuple[int | None, str]]) -> None:
        self._map = mapping

    def translate(self, va: int) -> _StubRes:
        new, method = self._map.get(va, (None, "no-anchor"))
        return _StubRes(old=va, new=new, method=method)


class TestAvcamLiveOracle(unittest.TestCase):
    def test_plan_rejects_forbidden_dram_and_bad_xbuild(self) -> None:
        manifest = {
            "oril_targets": [
                {"label": "verified_bss", "domain": "1C", "va_map": "0x641d5100", "length": 64},
                {"label": "unmatched_bss", "domain": "9R", "va_map": "0x64200000", "length": 64},
            ],
            "phys_targets": [
                {"label": "forbidden_dram", "domain": "1C", "kind": "mmio", "page_pa": "0x10000000", "offsets": ["0x0"], "length": 64},
                {"label": "allowed_clkgen", "domain": "1A", "kind": "mmio", "page_pa": "0xF2915000", "offsets": ["0x0"], "length": 64},
                {"label": "go_mmio_no_flag", "domain": "1C", "kind": "mmio", "page_pa": "0xF0102000", "offsets": ["0x0"], "length": 64},
            ],
        }
        tr = _StubTranslator({
            0x641D5100: (0x641F1100, "data-anchor"),
            0x64200000: (0x6421C000, "data-delta-changes"),
        })
        plan = oracle.build_plan(manifest, translator=tr, allow_go={0x041F1000})
        labels = [op["label"] for op in plan["accepted"]]
        self.assertEqual(labels, ["verified_bss", "allowed_clkgen"])
        self.assertEqual(plan["skipped_count"], 3)

    def test_export_extracts_thumb_pointers_and_mmio(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "map.sqlite"
            conn = sqlite3.connect(str(db_path))
            conn.execute("CREATE TABLE function (va INTEGER PRIMARY KEY)")
            conn.execute("INSERT INTO function (va) VALUES (?)", (0x63601000,))
            conn.commit()
            conn.close()

            # 8 bytes: one Thumb pointer 0x63611001, one zero word
            raw_bss = struct.pack("<II", 0x63611001, 0x00000000)
            raw_mmio = struct.pack("<IIII", 0x00000001, 0x00000000, 0xCAFEBABE, 0x00000000)
            receipt = {
                "reads": [
                    {
                        "label": "bss_tbl",
                        "domain": "2A",
                        "kind": "oril",
                        "page_pa": "0x041F1000",
                        "offset": "0x100",
                        "length": 8,
                        "policy_level": "ALLOWED",
                        "va_map": "0x641D5100",
                        "va_cam": "0x641F1100",
                        "hex": raw_bss.hex(),
                    },
                    {
                        "label": "clkgen",
                        "domain": "1A",
                        "kind": "mmio",
                        "page_pa": "0xF2915000",
                        "offset": "0x000",
                        "length": 16,
                        "policy_level": "ALLOWED",
                        "hex": raw_mmio.hex(),
                    },
                ]
            }
            receipt_path = root / "receipt.json"
            receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

            rev_tr = _StubTranslator({0x63611001: (0x63601001, "function-exact")})
            rows = oracle.extract_bss_pointers(receipt, rev_tr, {0x63601000}, "E9999")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["target_va_map"], "0x63601000")
            self.assertEqual(rows[0]["indexed_func"], "yes")

            mmio = oracle.extract_mmio_records(receipt, "E9999")
            self.assertEqual(len(mmio), 1)
            self.assertEqual(mmio[0]["nonzero_words"], {"0x000": "0x00000001", "0x008": "0xcafebabe"})

            tsv, jsonl = oracle.export_artifacts(receipt_path, root / "docs", db_path, "E9999", use_xbuild=False)
            self.assertTrue(tsv.is_file())
            self.assertTrue(jsonl.is_file())


if __name__ == "__main__":
    unittest.main()
