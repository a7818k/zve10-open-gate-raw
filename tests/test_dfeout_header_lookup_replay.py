"""E8101: DFE drive-mode header lookup and the methods that play its register scripts.

Original-code Unicorn replays on ILCE-6400 2.00 ``av-cam.bin`` (SHA-256 90d515cf...):

* ``0x637899bc(_, drive)`` returns exactly 13 header records for drive IDs 0..255,
  with no interception and no device access. It is the a6400 counterpart of ZV-E10
  ``0x637a6e88`` ("DFE mode table entry").
* ``Ifmt_LnkSgc`` slot [3] ``0x63783ca4`` plays the script in header ``+0x08``
  (unit 0) / ``+0x0c`` (unit 1); ``Img_imgSgc`` slot [3] ``0x63784c9c`` plays
  ``+0x18``; ``Ofmt_Mwrap`` slot [3] plays ``+0x38`` for id 0 / sub 0. Each script
  is written in table order before anything else the method writes.

Boundaries: MMIO is RAM-backed; the logger is intercepted where reached. After its
script, ``Ifmt_LnkSgc`` slot [3] dereferences the sub-object pointer at ``this+0x18``,
which the constructor zeroes and the runtime attaches later, and faults at
``0x63783dfc``; that fault is asserted, not hidden. The ``+0x00`` and ``+0x54``
slots are not covered: their players are not verified.
"""
from __future__ import annotations

import struct
import unittest

from unicorn import UcError
from unicorn.arm_const import UC_ARM_REG_PC

from tests import test_dfeout_o2b_outsgc_mwrap_replay as e8100
from tests.test_dfeout_o2b_outsgc_mwrap_replay import ARG, LOGGER, OBJ, ORIL_BASE, SCRATCH_BASE, _Machine

LOOKUP = 0x637899BC
LNKSGC_CTOR, LNKSGC_SLOT3 = 0x63783B84, 0x63783CA4
IMGSGC_CTOR, IMGSGC_SLOT3 = 0x63784B9C, 0x63784C9C
MWRAP_CTOR, MWRAP_SLOT3 = 0x63785D98, 0x63CD9906
LNKSGC_FAULT_PC = 0x63783DFC

DRIVE_TO_HEADER_SPECIAL = {
    0x00: 0x6452CDEC, 0x04: 0x6452C748, 0x68: 0x6452C748, 0x16: 0x6452D0D0, 0x2B: 0x6452D0D0,
    0x17: 0x6452CB58, 0x18: 0x6452CB58, 0x1A: 0x6452C810, 0x1C: 0x6452CC48, 0x1D: 0x6452C680,
    0x1E: 0x6452CD10, 0x38: 0x6452CEB4, 0x3A: 0x6452C914, 0x3F: 0x6452D1C0, 0x56: 0x6452D1C0,
    0x47: 0x6452CF7C, 0x58: 0x6452CF7C,
}
DEFAULT_HEADER = 0x6452C9DC
HEADERS = sorted(set(DRIVE_TO_HEADER_SPECIAL.values()) | {DEFAULT_HEADER})
IMGSGC_HEADERS = [0x6452C748, 0x6452C914, 0x6452CB58, 0x6452CC48, 0x6452CDEC, 0x6452CF7C, 0x6452D0D0]
LNKSGC_UNIT1_HEADERS = [0x6452D1C0]


class TestDfeoutHeaderLookupReplay(unittest.TestCase):
    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        e8100.TestDfeoutO2bOutSgcMwrapReplay.setUpClass()
        cls.blob = e8100.TestDfeoutO2bOutSgcMwrapReplay.blob

    def _u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - ORIL_BASE)[0]

    def _script(self, va: int) -> list[tuple[int, int]]:
        out = []
        while self._u32(va + 8 * len(out)):
            out.append((self._u32(va + 8 * len(out)), self._u32(va + 8 * len(out) + 4)))
        return out

    def _play(self, ctor: int, slot3: int, inst: int, sub: int, header: int) -> tuple[list, int | None, _Machine]:
        m = _Machine(self.blob)
        m.mu.mem_write(SCRATCH_BASE, bytes(0x1000))
        m.w32(OBJ + 8, inst)
        m.call("ctor", ctor, OBJ, inst, sub)
        self.assertTrue(m.reached_stop())
        m.w32(ARG + 4, header)
        fault = None
        try:
            m.call("s3", slot3, OBJ, ARG, count=200000)
        except UcError:
            fault = m.mu.reg_read(UC_ARM_REG_PC) & ~1
        return [(a, v) for k, a, v in m.of("s3") if k == "W"], fault, m

    def test_lookup_returns_exactly_the_thirteen_headers(self) -> None:
        m = _Machine(self.blob)
        for drive in range(256):
            ret = m.call("lk", LOOKUP, 0, drive)
            self.assertTrue(m.reached_stop(), drive)
            self.assertEqual(ret, DRIVE_TO_HEADER_SPECIAL.get(drive, DEFAULT_HEADER), hex(drive))
        self.assertEqual(m.events, [])
        self.assertEqual(m.stub_hits, [])
        self.assertEqual(len(HEADERS), 13)

    def test_lnksgc_slot3_plays_header_plus_0x08_and_0x0c(self) -> None:
        for inst, off, headers in ((0, 0x08, HEADERS), (1, 0x0C, LNKSGC_UNIT1_HEADERS)):
            for header in headers:
                script = self._script(self._u32(header + off))
                self.assertGreaterEqual(len(script), 70)
                writes, fault, _m = self._play(LNKSGC_CTOR, LNKSGC_SLOT3, inst, 0, header)
                self.assertEqual(writes[:len(script)], script, (inst, hex(header)))
                self.assertEqual(fault, LNKSGC_FAULT_PC)

    def test_imgsgc_slot3_plays_header_plus_0x18(self) -> None:
        for header in HEADERS:
            ptr = self._u32(header + 0x18)
            if header not in IMGSGC_HEADERS:
                self.assertFalse(ORIL_BASE <= ptr < ORIL_BASE + len(self.blob), hex(header))
                continue
            script = self._script(ptr)
            writes, fault, m = self._play(IMGSGC_CTOR, IMGSGC_SLOT3, 0, 0, header)
            self.assertIsNone(fault)
            self.assertTrue(m.reached_stop())
            self.assertEqual(writes[:len(script)], script, hex(header))
            self.assertEqual({va for _l, va, _r in m.stub_hits} - {LOGGER}, set())

    def test_mwrap_slot3_plays_header_plus_0x38_for_sub0(self) -> None:
        for header in HEADERS:
            script = self._script(self._u32(header + 0x38))
            self.assertEqual(len(script), 25)
            writes, fault, m = self._play(MWRAP_CTOR, MWRAP_SLOT3, 0, 0, header)
            self.assertIsNone(fault)
            self.assertEqual(writes, script, hex(header))
            self.assertEqual(m.stub_hits, [])

    def test_slot_layout_only_fits_mwrap_sub0(self) -> None:
        # With the lookup's header starts, every header's +0x00/+0x08 and +0x38 hold
        # scripts; read as sub 1 (+0x3c) none of them would.
        for header in HEADERS:
            self.assertFalse(ORIL_BASE <= self._u32(header + 0x3C) < ORIL_BASE + len(self.blob))


if __name__ == "__main__":
    unittest.main()
