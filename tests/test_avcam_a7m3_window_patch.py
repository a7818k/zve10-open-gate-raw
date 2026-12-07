#!/usr/bin/env python3
"""Tests for ``tools.research.avcam_a7m3_window_patch`` (synthetic image)."""
from __future__ import annotations

import struct
import unittest

from tools.research import avcam_a7m3_sensor_timing as st
from tools.research import avcam_a7m3_window_patch as wp

BASE = 0x1000
TABLE_VA = 0x2000
FE_VA = 0x3000
SIZE = 0x16000


def _image() -> bytes:
    """Synthetic image: timing table at st.TIMING_VA - base, a 3-row sensor
    table, 30 FE records and register entries {u16 reg, u8 value, u8}."""
    buf = bytearray(SIZE)
    base = st.TIMING_VA - 0x8000  # puts the timing table at file offset 0x8000
    for n in range(st.MODE_COUNT):
        struct.pack_into("<4I", buf, 0x8000 + n * st.TIMING_STRIDE, 525, 2860, 0, 836)
    entries = 0x100
    table = TABLE_VA - BASE
    for i, reg in enumerate((0x0728, 0x002C, 0x0001)):
        struct.pack_into("<HBB", buf, entries + 4 * i, reg, 0, 0)
        struct.pack_into("<I", buf, table + i * wp.TABLE_STRIDE, base + entries + 4 * i + 2)
        buf[table + i * wp.TABLE_STRIDE + 4:table + (i + 1) * wp.TABLE_STRIDE] = bytes(range(i * 20, i * 20 + 20))
    for n in range(wp.FE_COUNT):
        struct.pack_into("<10H", buf, FE_VA - BASE + n * wp.FE_STRIDE, 100 + n, 200 + n, 0, 0, 0, 0, 0, 0, 0, 0)
    return bytes(buf), base


class WindowPatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data, self.base = _image()
        # rebase the table/FE addresses onto the same synthetic base
        self.table_va = TABLE_VA - BASE + self.base
        self.fe_va = FE_VA - BASE + self.base

    def test_table_rows(self) -> None:
        rows = wp.table_rows(self.data, base=self.base, va=self.table_va)
        self.assertEqual(sorted(rows), [0x0001, 0x002C, 0x0728])

    def test_apply_copies_column_record_and_vmax(self) -> None:
        plan = wp.Plan(src_col=0, dst_col=14, regs=(0x0728, 0x002C), src_rec=4,
                       dst_recs=(10, 26), mode=28, vmax=3400)
        out, log = wp.apply(self.data, plan, base=self.base, table_va=self.table_va, fe_va=self.fe_va)
        rows = wp.table_rows(out, base=self.base, va=self.table_va)
        self.assertEqual(out[rows[0x0728] + 14], out[rows[0x0728] + 0])
        self.assertEqual(out[rows[0x002C] + 14], out[rows[0x002C] + 0])
        self.assertEqual(out[rows[0x0001] + 14], self.data[rows[0x0001] + 14])  # untouched
        for rec in (10, 26):
            off = self.fe_va - self.base + rec * wp.FE_STRIDE
            self.assertEqual(struct.unpack_from("<2H", out, off), (104, 204))
        self.assertEqual(struct.unpack_from("<I", out, 0x8000 + 28 * st.TIMING_STRIDE + 4)[0], 3400)
        self.assertEqual([e["kind"] for e in log], ["table", "table", "fe", "fe", "vmax"])
        changed = [i for i in range(len(out)) if out[i] != self.data[i]]
        self.assertLessEqual(len(changed), 2 + 2 * wp.FE_DESC_BYTES + 4)

    def test_missing_register_refused(self) -> None:
        plan = wp.Plan(src_col=0, dst_col=14, regs=(0x0999,), src_rec=4, dst_recs=(10,), mode=28, vmax=3400)
        with self.assertRaises(ValueError):
            wp.apply(self.data, plan, base=self.base, table_va=self.table_va, fe_va=self.fe_va)

    def test_preset_shape(self) -> None:
        p = wp.PRESETS["tall32"]
        self.assertEqual((p.src_col, p.dst_col, p.src_rec, p.dst_recs, p.mode), (0, 14, 4, (10, 26), 28))


if __name__ == "__main__":
    unittest.main()
