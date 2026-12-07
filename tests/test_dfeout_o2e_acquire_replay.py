"""E8111: DFE resource acquire 0x6377f56c, the stage that routes the DFE and starts Mwrap.

Original-code Unicorn replays on ILCE-6400 2.00 ``av-cam.bin`` (SHA-256 90d515cf...),
on the object graph and resources of E8109/E8110:

* ``0x63cd64b6(type, &id)`` finds the resource of ``type`` and calls acquire
  ``0x6377f56c(res, &id)``. Under lock 0x23, acquire refuses a resource whose units
  are already in use, hands out a new id, and marks the units in use.
* It then writes the DFE routing through ``0x63781af0`` and calls ``vptr[0]`` of every
  unit whose bit is set, in the order of the bit table ``0x6452c134``. For the default
  resources this includes ``Ifmt`` (``0xFC0A13DC = 0``), ``ZpdPre`` (``0xFC099100 = 1``),
  ``Ofmt`` (``0xFC0AD600``) and ``Ofmt_Mwrap`` (0, 0) (``0xFC0A0200 = 0x10``,
  ``0xFC0A7000 = 1``).
* ``Start`` (E8109) on the acquired id then makes the unit starts; with ``flags[0]``
  set it first starts ZpdPre (``0xFC098280``, ``0xFC099110``).

Interceptions: the liro.ko lock/unlock imports ``0x635dcfa4``/``0x635dcfc0``, the
logger ``0x6393ff0c`` and ``atexit`` (E8100/E8109 harness). MMIO is RAM-backed. The
order and addresses of the acquire writes do not depend on the read fill; the values
of the read-modify-write registers (crossbar words, RcvSgc ``+0x210``, two ZpdPre
words) are those written over a zero register state.
"""
from __future__ import annotations

import struct
import unittest

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0

from tests import test_dfeout_o2b_outsgc_mwrap_replay as e8100
from tests.test_dfeout_o2b_outsgc_mwrap_replay import LIRO_LOCK, LIRO_UNLOCK, LOGGER, SCRATCH_BASE
from tests.test_dfeout_o2e_channel_start_replay import API_START, ATEXIT, _Graph
from tests.test_dfeout_o2e_resources_replay import BIT_REGISTRY, RESOURCE_INIT

ACQUIRE_BY_TYPE = 0x63CD64B6
ACQUIRE = 0x6377F56C
ROUTING = 0x63781AF0
UNIT_CALL_SITE = 0x6377F62C  # ldr r3, [r0] ; blx [vptr+0] for each registry unit

# Full ordered acquire writes: (stage, address, value).
ACQUIRE_2F = [
    ("route", 0xFC0A0150, 0), ("route", 0xFC0A0154, 0x40000000), ("route", 0xFC0A0158, 0),
    ("route", 0xFC0A015C, 0), ("route", 0xFC0A0160, 0), ("route", 0xFC0A0164, 0), ("route", 0xFC0A0168, 0),
    ("route", 0xFC0A0170, 0), ("route", 0xFC0A0174, 0), ("route", 0xFC0A0178, 0), ("route", 0xFC0A017C, 0),
    ("route", 0xFC0A0180, 0x10000), ("route", 0xFC0A0184, 0), ("route", 0xFC0A0188, 0), ("route", 0xFC0A018C, 0),
    (0, 0xFC0A0000, 0x2), (0, 0xFC0A1300, 1), (0, 0xFC0A13DC, 0), (0, 0xFC0A1210, 0), (0, 0xFC0A1200, 1),
    (21, 0xFC0A0000, 0x80), (21, 0xFC0A0000, 0x8000), (21, 0xFC0A9000, 0x4), (21, 0xFC0A9000, 0x2),
    (21, 0xFC0A8700, 0x100),
]
ACQUIRE_39 = [
    ("route", 0xFC0A3008, 0), ("route", 0xFC0A301C, 1), ("route", 0xFC0A0150, 0x40000), ("route", 0xFC0A0154, 0),
    ("route", 0xFC0A0158, 0), ("route", 0xFC0A015C, 0x2000000), ("route", 0xFC0A0160, 0x20400),
    ("route", 0xFC0A0164, 0x8000000), ("route", 0xFC0A0168, 0), ("route", 0xFC0A0170, 0), ("route", 0xFC0A0174, 0),
    ("route", 0xFC0A0178, 0x100000), ("route", 0xFC0A017C, 0), ("route", 0xFC0A0180, 0), ("route", 0xFC0A0184, 0x80010),
    ("route", 0xFC0A0188, 0), ("route", 0xFC0A018C, 0),
    (23, 0xFC0A0000, 0x80), (23, 0xFC0A0000, 0x1000), (23, 0xFC0AC000, 0x4), (23, 0xFC0AC000, 0x2),
    (24, 0xFC0A0000, 0x80), (24, 0xFC0A0000, 0x2000), (24, 0xFC0AC000, 0x40), (24, 0xFC0AC000, 0x20),
    (0, 0xFC0A0000, 0x2), (0, 0xFC0A1300, 1), (0, 0xFC0A13DC, 0), (0, 0xFC0A1210, 0), (0, 0xFC0A1200, 1),
    (20, 0xFC098808, 0x20000), (20, 0xFC098808, 1), (20, 0xFC098000, 0x40), (20, 0xFC098000, 0x20),
    (20, 0xFC099100, 1), (20, 0xFC098908, 0x20000), (20, 0xFC098008, 0x10), (20, 0xFC0A0000, 0x10),
    (4, 0xFC0A0000, 0x8), (4, 0xFC0A1400, 1), (4, 0xFC0A146C, 0),
    (8, 0xFC0A0200, 1), (8, 0xFC0AD600, 1), (8, 0xFC0AD64C, 0),
    (13, 0xFC0A0200, 0x10), (13, 0xFC0A7000, 1),
]
# Units (mask bits, in registry order) whose vptr[0] acquire calls, and the crossbar words.
ACQUIRED_UNITS = {
    0x36: [0, 8, 13], 0x37: [0, 20, 8, 13], 0x38: [23, 24, 0, 4, 8, 13],
    0x39: [23, 24, 0, 20, 4, 8, 13], 0x48: [0, 1, 20, 8, 13], 0x2F: [0, 21],
}
CROSSBAR = {  # resource -> {0xFC0A0150: v, 0xFC0A0178: v}
    0x36: (0x2000000, 0x20000), 0x37: (0x2000000, 0x20000), 0x48: (0x2000000, 0x20000),
    0x38: (0x40000, 0x100000), 0x39: (0x40000, 0x100000), 0x2F: (0, 0),
}


class TestDfeoutO2eAcquireReplay(unittest.TestCase):
    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        e8100.TestDfeoutO2bOutSgcMwrapReplay.setUpClass()
        cls.blob = e8100.TestDfeoutO2bOutSgcMwrapReplay.blob
        cls.registry = {}
        va = BIT_REGISTRY
        while struct.unpack_from("<I", cls.blob, va + 4 - 0x635C6000)[0]:
            bit, obj = struct.unpack_from("<II", cls.blob, va - 0x635C6000)
            cls.registry[obj] = bit.bit_length() - 1
            va += 8

    def _staged(self, rtype: int, fill: int = 0) -> tuple[_Graph, list[tuple[object, int, int]], int]:
        """Acquire ``rtype``; tag each write with "route" or the mask bit of the unit being acquired."""
        g = _Graph(self.blob, fill=fill)
        g.call4("resources", RESOURCE_INIT)

        def set_route(_uc, _a, _s, _u):
            g.unit = "route"

        def set_unit(uc, _a, _s, _u):
            g.unit = self.registry[uc.reg_read(UC_ARM_REG_R0)]

        g.m.mu.hook_add(UC_HOOK_CODE, set_route, begin=ROUTING, end=ROUTING + 1)
        g.m.mu.hook_add(UC_HOOK_CODE, set_unit, begin=UNIT_CALL_SITE, end=UNIT_CALL_SITE + 1)
        id_out = SCRATCH_BASE + 0x13000
        g.m.w32(id_out, 0)
        g.seq.clear()
        self.assertEqual(g.call4("acquire", ACQUIRE_BY_TYPE, rtype, id_out), 0)
        return g, [(u, a, v) for u, k, a, v in g.seq if k == "W"], g.m.u32(id_out)

    def test_acquire_0x2f_and_0x39_exact_write_order(self) -> None:
        for rtype, expected in ((0x2F, ACQUIRE_2F), (0x39, ACQUIRE_39)):
            g, writes, rid = self._staged(rtype)
            self.assertEqual(writes, expected, hex(rtype))
            self.assertEqual(rid, 1)
            self.assertLessEqual({va for lab, va, _r in g.m.stub_hits if lab == "acquire"},
                                 {LIRO_LOCK, LIRO_UNLOCK, LOGGER, ATEXIT})

    def test_units_and_crossbar_per_resource(self) -> None:
        for rtype, units in ACQUIRED_UNITS.items():
            _g, writes, _rid = self._staged(rtype)
            seen = [u for u in dict.fromkeys(u for u, _a, _v in writes) if u != "route"]
            self.assertEqual(seen, units, hex(rtype))
            route = {a: v for u, a, v in writes if u == "route"}
            self.assertEqual((route.get(0xFC0A0150), route.get(0xFC0A0178)), CROSSBAR[rtype], hex(rtype))
            self.assertIn((0, 0xFC0A13DC, 0), writes)  # Ifmt0 acquire writes the bof register 0
            self.assertEqual((13 in units), (13, 0xFC0A7000, 1) in writes)  # Mwrap (0,0) start

    def test_write_order_does_not_depend_on_the_read_fill(self) -> None:
        # Addresses and order are fixed. Only read-modify-write registers change value with
        # the fill: the crossbar words, 0xFC0A3008, the RcvSgc +0x210 words and two ZpdPre
        # words. The bof store, the DfeTop W1S writes and the Mwrap start are plain stores.
        rmw = set(range(0xFC0A0150, 0xFC0A0190, 4)) | {0xFC0A3008, 0xFC0A1210, 0xFC0A2210, 0xFC098008, 0xFC098908}
        for rtype in ACQUIRED_UNITS:
            _g0, w0, _ = self._staged(rtype, fill=0)
            _g1, w1, _ = self._staged(rtype, fill=0xFFFFFFFF)
            self.assertEqual([(u, a) for u, a, _v in w0], [(u, a) for u, a, _v in w1], hex(rtype))
            changed = {a for (_u, a, v0), (_x, _y, v1) in zip(w0, w1) if v0 != v1}
            self.assertLessEqual(changed, rmw, hex(rtype))
            self.assertNotIn(0xFC0A13DC, changed)
            self.assertNotIn(0xFC0A7000, changed)

    def test_second_acquire_of_overlapping_units_is_refused(self) -> None:
        g, _w, rid = self._staged(0x39)
        self.assertEqual(rid, 1)
        g.seq.clear()
        id_out = SCRATCH_BASE + 0x13004
        self.assertEqual(g.call4("acquire2", ACQUIRE_BY_TYPE, 0x37, id_out), 2)  # shares Ifmt0/Ofmt0/Mwrap
        self.assertEqual(g.seq, [])

    def test_acquire_then_start(self) -> None:
        for flag, expected in ((0, [0xFC0AD610, 0xFC0A1410, 0xFC0A1310, 0xFC0A1210]),
                               (1, [0xFC098280, 0xFC099110, 0xFC0AD610, 0xFC0A1410, 0xFC0A1310, 0xFC0A1210])):
            g, _w, rid = self._staged(0x39)
            flags = SCRATCH_BASE + 0x12000
            g.m.mu.mem_write(flags, bytes([flag]) + bytes(15))
            g.seq.clear()
            self.assertEqual(g.call4("start", API_START, rid, flags, 0), 0)
            self.assertEqual([(a, v) for _u, k, a, v in g.seq if k == "W"], [(a, 1) for a in expected], flag)


if __name__ == "__main__":
    unittest.main()
