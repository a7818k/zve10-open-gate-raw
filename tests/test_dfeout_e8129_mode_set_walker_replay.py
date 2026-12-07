"""E8129 addendum: the mode-set header walker 0x6377ebe0 and what the parameter setup depends on.

Original-code Unicorn replays on ILCE-6400 2.00 ``av-cam.bin`` (SHA-256 90d515cf...), with
the cold object-graph harness of E8109-E8111, extending E8129 (which pins the full
acquire -> parameter setup -> Start sequences for all 19 default drive IDs):

* A cold replay needs the parameter-family initializer ``0x637898c4`` (the avcam index
  starts it at ``0x637898c8``), the counterpart of the ZV-E10 ``0x637a6d90``. It fills the
  per-drive parameter objects that ``0x637897c8`` returns; it touches no device memory.
* The mode-set ``0x6377d57c`` builds its config with ``0x6377d2e8`` (drive, header,
  family) and calls ``0x6377ebe0``, which stores the drive at ``res+8`` and, only when it
  differs from the previous one, calls ``vptr[3]`` of every unit in the resource mask in
  the order of the bit table ``0x6452c134``. Each unit's slot [3] plays its E8108 header
  script.
* Of all writes, only ``0xFC0A13D0`` depends on the parameter block; the LUT/table loads
  are skipped when the unit's ``+0x10`` start bit reads set; ``0xFC0A13DC`` is written
  only by acquire.

Fixtures and interceptions: MMIO is RAM-backed. The parameter block is zeroed (or filled
with 0x11); the sync block holds only the sensor mode and ``sync[4] = 1``. The liro.ko
lock/unlock, the logger and ``atexit`` are intercepted.
"""
from __future__ import annotations

import struct
import unittest

from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1

from tests import test_dfeout_o2b_outsgc_mwrap_replay as e8100
from tests.test_dfeout_o2b_outsgc_mwrap_replay import LIRO_LOCK, LIRO_UNLOCK, LOGGER, ORIL_BASE, SCRATCH_BASE
from tests.test_dfeout_o2e_channel_start_replay import API_SET_SYNC_PARAM, API_START, ATEXIT, DFE_SINGLETON_GOT, _Graph
from tests.test_dfeout_o2e_resources_replay import BIT_REGISTRY, RESOURCE_INIT
from tests.test_dfeout_o2e_acquire_replay import ACQUIRE_BY_TYPE, ROUTING, UNIT_CALL_SITE

FAMILY_INIT = 0x637898C4
HEADER_LOOKUP = 0x637899BC
HEADER_CALL_SITE = 0x6377EC2A  # mov r1, r5 ; ldr r3, [r0] ; ldr r3, [r3, #0xc] ; blx r3
AFTER_HEADERS = 0x6377D64A  # return from 0x6377ebe0 in the mode-set

# sensor mode -> (drive ID, resource, header record)
MODES = {0x01: (0x15, 0x37, 0x6452C9DC), 0x1F: (0x04, 0x39, 0x6452C748)}
# units whose vptr[3] the walker calls, in order (mask bits, E8110)
WALK_ORDER = {0x01: [0, 20, 8, 13], 0x1F: [0, 20, 4, 8, 13]}
# header slot -> unit bit whose vptr[3] plays it (E8108)
SLOT_PLAYED_BY = {0x00: 0, 0x08: 0, 0x54: 20, 0x18: 4, 0x24: 8, 0x38: 13}


class TestDfeoutE8129ModeSetWalkerReplay(unittest.TestCase):
    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        e8100.TestDfeoutO2bOutSgcMwrapReplay.setUpClass()
        cls.blob = e8100.TestDfeoutO2bOutSgcMwrapReplay.blob
        cls.registry = {}
        va = BIT_REGISTRY
        while cls._u32(va + 4):
            cls.registry[cls._u32(va + 4)] = cls._u32(va).bit_length() - 1
            va += 8

    @classmethod
    def _u32(cls, va: int) -> int:
        return struct.unpack_from("<I", cls.blob, va - ORIL_BASE)[0]

    def _script(self, header: int, slot: int) -> list[tuple[int, int]]:
        ptr, out = self._u32(header + slot), []
        while self._u32(ptr + 8 * len(out)):
            out.append((self._u32(ptr + 8 * len(out)), self._u32(ptr + 8 * len(out) + 4)))
        return out

    def _graph(self, fill: int = 0) -> _Graph:
        g = _Graph(self.blob, fill=fill)
        g.call4("resources", RESOURCE_INIT)
        g.call4("families", FAMILY_INIT)
        return g

    def _run(self, sensor_mode: int, fill: int = 0, pfill: int = 0):
        g = self._graph(fill)
        self.assertEqual(g.seq, [])
        drive, rtype, _header = MODES[sensor_mode]

        def route(_uc, _a, _s, _u):
            g.unit = "route"

        def unit(uc, _a, _s, _u):
            g.unit = self.registry[uc.reg_read(UC_ARM_REG_R0)]

        def after(_uc, _a, _s, _u):
            g.unit = "after"

        lookups: list[int] = []
        mu = g.m.mu
        mu.hook_add(UC_HOOK_CODE, route, begin=ROUTING, end=ROUTING + 1)
        mu.hook_add(UC_HOOK_CODE, unit, begin=UNIT_CALL_SITE, end=UNIT_CALL_SITE + 1)
        mu.hook_add(UC_HOOK_CODE, unit, begin=HEADER_CALL_SITE, end=HEADER_CALL_SITE + 1)
        mu.hook_add(UC_HOOK_CODE, after, begin=AFTER_HEADERS, end=AFTER_HEADERS + 1)
        mu.hook_add(UC_HOOK_CODE, lambda uc, _a, _s, _u: lookups.append(uc.reg_read(UC_ARM_REG_R1)),
                    begin=HEADER_LOOKUP, end=HEADER_LOOKUP + 1)
        writes: list[tuple[str, object, int, int]] = []

        def stage(label: str) -> None:
            for u, k, a, v in g.seq:
                if k == "W":
                    writes.append((label, u, a, v))
            g.seq.clear()

        id_out = SCRATCH_BASE + 0x13000
        g.m.w32(id_out, 0)
        self.assertEqual(g.call4("acquire", ACQUIRE_BY_TYPE, rtype, id_out), 0)
        stage("acquire")
        rid = g.m.u32(id_out)
        param, sync, flags = SCRATCH_BASE + 0x10000, SCRATCH_BASE + 0x11000, SCRATCH_BASE + 0x12000
        mu.mem_write(param, bytes([pfill]) * 0x1000)
        mu.mem_write(sync, bytes(0x100))
        g.m.w32(sync, sensor_mode)
        mu.mem_write(sync + 4, b"\x01")
        g.unit = "-"
        self.assertEqual(g.call4("setsync", API_SET_SYNC_PARAM, g.m.u32(DFE_SINGLETON_GOT), rid, param, sync), 0)
        stage("setsync")
        mu.mem_write(flags, bytes(16))
        g.unit = "start"
        self.assertEqual(g.call4("start", API_START, rid, flags, 0), 0)
        for u, k, a, v in g.seq:
            if k == "W":
                writes.append(("start", "start", a, v))
        self.assertEqual(set(lookups), {drive})
        return g, writes

    def test_static_initializers_touch_no_device_memory(self) -> None:
        g = self._graph()
        self.assertEqual(g.seq, [])
        self.assertEqual({va for lab, va, _r in g.m.stub_hits if lab in ("resources", "families")}, set())

    def test_walker_calls_slot3_in_bit_table_order(self) -> None:
        for mode, order in WALK_ORDER.items():
            g, writes = self._run(mode)
            walked = [u for u in dict.fromkeys(u for s, u, _a, _v in writes if s == "setsync") if u != "after"]
            self.assertEqual(walked, order, hex(mode))
            self.assertLessEqual({va for _l, va, _r in g.m.stub_hits}, {LIRO_LOCK, LIRO_UNLOCK, LOGGER, ATEXIT})

    def test_mode_set_plays_the_header_scripts_unit_by_unit(self) -> None:
        for mode, (_drive, _rtype, header) in MODES.items():
            _g, writes = self._run(mode)
            per_unit: dict[object, list[tuple[int, int]]] = {}
            for s, u, a, v in writes:
                if s == "setsync":
                    per_unit.setdefault(u, []).append((a, v))
            for slot, bit in SLOT_PLAYED_BY.items():
                script = self._script(header, slot) if ORIL_BASE <= self._u32(header + slot) < ORIL_BASE + len(self.blob) else []
                if not script:
                    continue
                run = per_unit.get(bit, [])
                self.assertTrue(any(run[i:i + len(script)] == script for i in range(len(run) - len(script) + 1)),
                                (hex(mode), hex(slot)))

    def test_scripts_replay_only_when_the_drive_changes(self) -> None:
        g, _w = self._run(0x1F)
        param, sync = SCRATCH_BASE + 0x10000, SCRATCH_BASE + 0x11000
        counts = []
        for mode in (0x1F, 0x01):
            g.seq.clear()
            g.m.w32(sync, mode)
            self.assertEqual(g.call4("again", API_SET_SYNC_PARAM, g.m.u32(DFE_SINGLETON_GOT), 1, param, sync), 0)
            counts.append(sum(1 for x in g.seq if x[1] == "W"))
        self.assertEqual(counts, [5, 195])

    def test_bof_is_written_only_by_acquire(self) -> None:
        for mode in MODES:
            _g, writes = self._run(mode)
            self.assertEqual([(s, v) for s, _u, a, v in writes if a == 0xFC0A13DC], [("acquire", 0)])

    def test_only_0xfc0a13d0_depends_on_the_parameter_block(self) -> None:
        for mode in MODES:
            _g0, w0 = self._run(mode, pfill=0)
            _g1, w1 = self._run(mode, pfill=0x11)
            self.assertEqual([(s, u, a) for s, u, a, _v in w0], [(s, u, a) for s, u, a, _v in w1])
            self.assertEqual({a for (_s, _u, a, v0), (_x, _y, _z, v1) in zip(w0, w1) if v0 != v1}, {0xFC0A13D0})

    def test_table_loads_need_idle_units(self) -> None:
        # Mode-1 does not depend on the read fill. For sensor mode 0x1f, with every register
        # reading all ones the Ifmt0 LUT (0xFC0B0000) and the Img0 tables (0xFC0B3000/5000/6000,
        # 0xFC0A5004) are skipped after the units read their +0x10 start bit.
        _a, w0 = self._run(0x01, fill=0)
        _b, w1 = self._run(0x01, fill=0xFFFFFFFF)
        self.assertEqual([(s, u, a) for s, u, a, _v in w0], [(s, u, a) for s, u, a, _v in w1])
        _c, z = self._run(0x1F, fill=0)
        _d, o = self._run(0x1F, fill=0xFFFFFFFF)
        pages = lambda ws: {a & ~0xFFF for s, _u, a, _v in ws if s == "setsync"}
        self.assertEqual(pages(z) - pages(o), {0xFC0B0000, 0xFC0B3000, 0xFC0B5000, 0xFC0B6000, 0xFC0A5000})
        self.assertEqual([(s, u, a) for s, u, a, _v in z if s != "setsync"],
                         [(s, u, a) for s, u, a, _v in o if s != "setsync"])


if __name__ == "__main__":
    unittest.main()
