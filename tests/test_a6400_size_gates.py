"""Tests for tools.research.a6400_size_gates (ILCE-6400 FW 2.00, 8.2.5.7).

The decoders always run on synthetic bytes. The Unicorn replay of Sony's code runs only when the
retail images are unpacked under ``firmware/extracted_a6400/``.
"""
from __future__ import annotations

import struct
import unittest

from tools.research import a6400_size_gates as gates


class DecoderTests(unittest.TestCase):
    def test_gate_b_rows(self):
        blob = struct.pack("<HHB3xI", 1920, 1080, 1, 12) + struct.pack("<HHB3xI", 3840, 2160, 0, 13)
        rows = gates.decode_gate_b_table(blob)
        self.assertEqual([(r["w"], r["h"], r["flag"], r["size_id"]) for r in rows],
                         [(1920, 1080, 1, 12), (3840, 2160, 0, 13)])

    def test_rec_fmt_stops_at_sentinel(self):
        blob = struct.pack("<8H", 1920, 1080, 1, 0, 1, 0, 3, 0) + struct.pack("<8H", 0, 0, 0, 0, 0, 0, 0xFFFF, 0xFFFF)
        rows = gates.decode_rec_fmt_table(blob)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["w"], rows[0]["h"], rows[0]["id"]), (1920, 1080, 3))

    def test_size_argument(self):
        self.assertEqual(gates._size("2560x1440"), (2560, 1440))


class RunSentinelTests(unittest.TestCase):
    """``_run`` must reach the return sentinel; a stop on the instruction budget is an error."""

    CODE = 0x1000

    def _uc(self, thumb: bytes):
        try:
            from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, Uc
        except ImportError as exc:  # pragma: no cover
            self.skipTest(f"needs unicorn: {exc}")
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(0, 0x2000, 7)
        uc.mem_write(self.CODE, thumb)
        uc.mem_map(gates.STACK, 0x10000, 3)
        return uc

    def test_routine_that_returns(self):
        from unicorn.arm_const import UC_ARM_REG_R0
        uc = self._uc(bytes.fromhex("0720" "7047"))  # movs r0, #7 ; bx lr
        gates._run(uc, self.CODE, {}, limit=10)
        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 7)

    def test_budget_exhaustion_raises(self):
        uc = self._uc(bytes.fromhex("0720" "fee7"))  # movs r0, #7 ; b .
        with self.assertRaisesRegex(RuntimeError, "return sentinel"):
            gates._run(uc, self.CODE, {}, limit=50)


@unittest.skipUnless(gates.DEFAULT_LIBMPR.is_file() and gates.DEFAULT_AVCAM.is_file(),
                     "retail 8.2.5.7 images not unpacked under firmware/extracted_a6400/")
class RetailReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import unicorn  # noqa: F401
            import elftools  # noqa: F401
        except ImportError as exc:  # pragma: no cover
            raise unittest.SkipTest(f"needs unicorn and pyelftools: {exc}")
        cls.res = gates.replay(gates.DEFAULT_LIBMPR, gates.DEFAULT_AVCAM, gates.DEFAULT_SIZES)

    def lookup(self, w, h, flag):
        return next(g for g in self.res["gate_b"] if (g["w"], g["h"], g["flag"]) == (w, h, flag))

    def test_stock_sizes_resolve(self):
        self.assertEqual(self.lookup(1920, 1080, 1)["size_id"], 12)
        self.assertEqual(self.lookup(1920, 1080, 0)["size_id"], 11)
        self.assertEqual(self.lookup(3840, 2160, 0)["size_id"], 13)
        self.assertEqual(self.lookup(3840, 2160, 1)["size_id"], 14)

    def test_candidate_sizes_rejected(self):
        for w, h in ((2560, 1440), (2880, 1620), (3240, 2160), (3840, 2560)):
            for flag in (0, 1):
                g = self.lookup(w, h, flag)
                self.assertEqual(g["ret"], gates.GATE_B_MISS, (w, h, flag))
                self.assertIsNone(g["size_id"])
                self.assertTrue(g["logged"])

    def test_table_has_no_candidate_rows(self):
        sizes = {(r["w"], r["h"]) for r in self.res["gate_b_table"]}
        self.assertEqual(len(self.res["gate_b_table"]), gates.GATE_B_ROWS)
        self.assertNotIn((2560, 1440), sizes)
        self.assertNotIn((2880, 1620), sizes)

    def test_height_class(self):
        hc = self.res["height_class"]
        self.assertEqual(hc["1920x1080"], 2)
        self.assertEqual(hc["3840x2160"], 2)
        self.assertEqual(hc["1280x720"], 2)
        for size in ("2560x1440", "2880x1620", "2400x1350"):
            self.assertEqual(hc[size], 6)

    def test_rec_fmt_has_no_candidate_rows(self):
        sizes = {(r["w"], r["h"]) for r in self.res["rec_fmt_tbl"]}
        self.assertEqual(len(self.res["rec_fmt_tbl"]), 19)
        self.assertIn((1920, 1080), sizes)
        self.assertNotIn((2560, 1440), sizes)
        self.assertNotIn((2880, 1620), sizes)


if __name__ == "__main__":
    unittest.main()
