"""E8108: every DFE drive-mode header slot is played by vtable slot [3] of one DFECore class.

Original-code Unicorn replays on ILCE-6400 2.00 ``av-cam.bin`` (SHA-256 90d515cf...),
using the header records of the lookup ``0x637899bc`` (E8101):

* Each DFECore constructor installs a vptr whose slot [3] (method ``+0x0C``) reads one
  or more header words, selected by the instance byte ``this+8``, and plays the
  script there through ``0x63789740``.
* ``Ifmt_RcvSgc`` [3] ``0x63cd90ce`` plays ``+0x00`` (unit 0, 13/13 headers) and
  ``+0x04`` (unit 1, the one header that fills it). ``Ofmt_OfSgc`` [3] plays ``+0x24``
  (id 0, 13/13). ``ZpdPre_PreSgc`` [3] plays ``+0x54`` (10/13; the other three are 0).
* The slots of ``Ifmt_LnkSgcSub``, ``Nr_nrSgc``, ``Ofmt_OutSgc``, ``TrsSgc`` and
  ``Ofmt_OfSgc`` ids 1/2 are 0 in all 13 headers; their players write nothing.

Boundaries: MMIO is RAM-backed; the logger ``0x6393ff0c`` is intercepted (the player
logs a null script). ``Ifmt_RcvSgc`` [3] also reads a runtime sub-configuration at
``[arg+8]``; it is zeroed here, so its ``+0x10`` entry is null and the method takes
the branch that skips its ``0xFC016000`` helper ``0x63784764`` (E4006). Both
branches reach the same player call.
"""
from __future__ import annotations

import struct
import unittest

from unicorn import UcError
from unicorn.arm_const import UC_ARM_REG_PC

from tests import test_dfeout_o2b_outsgc_mwrap_replay as e8100
from tests.test_dfeout_header_lookup_replay import HEADERS
from tests.test_dfeout_o2b_outsgc_mwrap_replay import ARG, LOGGER, OBJ, ORIL_BASE, SCRATCH_BASE, _Machine
from tools.research import dfeout_objbase as ob

# class -> (constructor, vptr it installs, slot [3] player, {instance byte: header offset})
CLASSES = {
    "Ifmt_RcvSgc": (0x637847EC, 0x644FAE38, 0x63CD90CE, {0: 0x00, 1: 0x04}),
    "Ifmt_LnkSgc": (0x63783B84, 0x644FAD60, 0x63783CA4, {0: 0x08, 1: 0x0C}),
    "Ifmt_LnkSgcSub": (0x6378417C, 0x644FADA8, 0x63CD8886, {0: 0x10, 1: 0x14}),
    "Img_imgSgc": (0x63784B9C, 0x644FAE98, 0x63784C9C, {0: 0x18, 1: 0x1C}),
    "Nr_nrSgc": (0x63785804, 0x644FAF30, 0x63CD95B6, {0: 0x20}),
    "Ofmt_OfSgc": (0x63786248, 0x644FB008, 0x63CD9AE2, {0: 0x24, 1: 0x28, 2: 0x2C}),
    "Ofmt_OutSgc": (0x63780AC0, 0x644FAC90, 0x63CD7926, {0: 0x30, 1: 0x34}),
    "Ofmt_Mwrap": (0x63785D98, 0x644FAFA0, 0x63CD9906, {0: 0x38, 1: 0x44}),
    "TrsSgc": (0x63787264, 0x644FB180, 0x63CDA8FE, {0: 0x48, 1: 0x4C}),
    "ZpdPre_PreSgc": (0x63780CA4, 0x644FACF0, 0x63CD7C56, {0: 0x54}),
}
EMPTY = ("Ifmt_LnkSgcSub", "Nr_nrSgc", "Ofmt_OutSgc", "TrsSgc")
RCVSGC_UNIT1_HEADERS = [0x6452D1C0]
ZPDPRE_EMPTY_HEADERS = [0x6452C680, 0x6452C810, 0x6452CC48]


class TestDfeoutHeaderSlotPlayersReplay(unittest.TestCase):
    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        e8100.TestDfeoutO2bOutSgcMwrapReplay.setUpClass()
        cls.blob = e8100.TestDfeoutO2bOutSgcMwrapReplay.blob

    def _u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - ORIL_BASE)[0]

    def _script(self, ptr: int) -> list[tuple[int, int]]:
        if not ORIL_BASE <= ptr < ORIL_BASE + len(self.blob):
            return []
        out = []
        while self._u32(ptr + 8 * len(out)):
            out.append((self._u32(ptr + 8 * len(out)), self._u32(ptr + 8 * len(out) + 4)))
        return out

    def _construct(self, name: str, inst: int) -> _Machine:
        ctor = CLASSES[name][0]
        m = _Machine(self.blob)
        m.mu.mem_write(SCRATCH_BASE, bytes(0x1000))
        m.w32(OBJ + 8, inst)
        m.call("ctor", ctor, OBJ, inst, 0)
        self.assertTrue(m.reached_stop(), name)
        return m

    def _play(self, name: str, inst: int, header: int) -> tuple[list[tuple[int, int]], _Machine]:
        m = self._construct(name, inst)
        m.w32(ARG + 4, header)
        m.w32(ARG + 8, ARG + 0x100)  # zeroed runtime sub-configuration (Ifmt_RcvSgc only)
        try:
            m.call("s3", CLASSES[name][2], OBJ, ARG, count=200000)
        except UcError:
            self.fail(f"{name} {inst} {header:#x} faulted at {m.mu.reg_read(UC_ARM_REG_PC):#x}")
        self.assertTrue(m.reached_stop())
        return [(a, v) for k, a, v in m.of("s3") if k == "W"], m

    def test_slot3_of_every_class_is_the_declared_player(self) -> None:
        for name, (_ctor, vptr, player, _slots) in CLASSES.items():
            m = self._construct(name, 0)
            self.assertEqual(m.u32(OBJ), vptr, name)
            self.assertEqual(self._u32(vptr + 0x0C), player | 1, name)

    def test_rcvsgc_plays_header_plus_0x00_and_0x04(self) -> None:
        for header in HEADERS:
            script = self._script(self._u32(header + 0x00))
            self.assertEqual(len(script), 35)
            self.assertEqual({a & ~0xFF for a, _v in script}, {0xFC0A1200})
            writes, m = self._play("Ifmt_RcvSgc", 0, header)
            self.assertEqual(writes, script, hex(header))
            self.assertEqual(m.stub_hits, [])
        for header in HEADERS:
            script = self._script(self._u32(header + 0x04))
            self.assertEqual(bool(script), header in RCVSGC_UNIT1_HEADERS, hex(header))
            writes, _m = self._play("Ifmt_RcvSgc", 1, header)
            self.assertEqual(writes, script, hex(header))

    def test_ofsgc_plays_header_plus_0x24(self) -> None:
        for header in HEADERS:
            script = self._script(self._u32(header + 0x24))
            self.assertEqual(len(script), 19)
            self.assertTrue(all(0xFC0AD000 <= a <= 0xFC0AD654 for a, _v in script))
            writes, m = self._play("Ofmt_OfSgc", 0, header)
            self.assertEqual(writes, script, hex(header))
            self.assertEqual(m.stub_hits, [])

    def test_zpdpre_plays_header_plus_0x54(self) -> None:
        for header in HEADERS:
            script = self._script(self._u32(header + 0x54))
            writes, m = self._play("ZpdPre_PreSgc", 0, header)
            self.assertEqual(writes, script, hex(header))
            if header in ZPDPRE_EMPTY_HEADERS:
                self.assertEqual(script, [])
                self.assertEqual({va for _l, va, _r in m.stub_hits}, {LOGGER})
                continue
            self.assertEqual(len(script), 12)
            self.assertTrue(all(0xFC099100 <= a <= 0xFC09913C for a, _v in script))
            self.assertEqual(m.stub_hits, [])

    def test_empty_slots_write_nothing(self) -> None:
        cases = [(n, i, off) for n in EMPTY for i, off in CLASSES[n][3].items()]
        cases += [("Ofmt_OfSgc", 1, 0x28), ("Ofmt_OfSgc", 2, 0x2C)]
        for name, inst, off in cases:
            for header in HEADERS:
                self.assertEqual(self._u32(header + off), 0, (name, hex(header)))
                writes, m = self._play(name, inst, header)
                self.assertEqual(writes, [], (name, inst, hex(header)))
                self.assertEqual({va for _l, va, _r in m.stub_hits}, {LOGGER})

    def test_objbase_header_slots_match(self) -> None:
        declared = {(s.offset, s.player_method) for s in ob.HEADER_SLOTS}
        replayed = {(off, player) for _c, _v, player, slots in CLASSES.values() for off in slots.values()}
        replayed |= {(0x3C, 0x63CD9906)}  # Mwrap id 0 sub 1 (E8100)
        self.assertEqual(declared, replayed)


if __name__ == "__main__":
    unittest.main()
