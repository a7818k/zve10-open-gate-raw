"""Unit tests for tools.research.pack_mod_v2.pack_targets_table."""
from __future__ import annotations

import struct
import unittest

from tools.research.pack_mod_v2 import pack_targets_table


class TestPackTargetsTable(unittest.TestCase):
    def _base_spec(self, *, bss_idx_off: int | str = 0, orig_hex: str = "2de9f04788b04ff014080122") -> dict:
        return {
            "bss_idx_off": bss_idx_off,
            "targets": [
                {
                    "oril_b8": "0x644f1000",
                    "oril_bc": "0x000d0798",
                    "hooks": [
                        {
                            "lib": "libObj.so",
                            "offset": "0x200",
                            "orig_hex": orig_hex,
                            "handler_sym": "handler",
                        }
                    ],
                    "word_patches": [],
                }
            ],
        }

    def test_accepts_hex_string_bss_idx_off(self) -> None:
        blob = pack_targets_table(self._base_spec(bss_idx_off="0x10"), {"handler": 1}, code_len=64, bss_size=32)
        magic, target_count, _flags, bss_off, _res = struct.unpack_from("<IHHII", blob, 0)
        self.assertEqual(magic, 0x31544754)
        self.assertEqual(target_count, 1)
        self.assertEqual(bss_off, 0x10)

    def test_rejects_orig_hex_longer_than_16_bytes(self) -> None:
        spec = self._base_spec(orig_hex="00" * 18)
        with self.assertRaisesRegex(ValueError, "1..16 bytes"):
            pack_targets_table(spec, {"handler": 1}, code_len=64, bss_size=32)

    def test_rejects_duplicate_oril_signatures(self) -> None:
        spec = self._base_spec()
        spec["targets"].append(dict(spec["targets"][0]))
        with self.assertRaisesRegex(ValueError, "duplicates ORIL"):
            pack_targets_table(spec, {"handler": 1}, code_len=64, bss_size=32)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
