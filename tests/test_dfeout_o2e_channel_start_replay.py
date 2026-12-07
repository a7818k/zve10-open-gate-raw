"""E8109: the stock DFE channel start routine 0x6377f1d0 and the order it arms the DFE units.

Original-code Unicorn replays on ILCE-6400 2.00 ``av-cam.bin`` (SHA-256 90d515cf...):

* The DFE object graph is built by running the original static initializer
  ``0x63780ed4`` (all 37 DFECore constructors). Its only interception is the
  ``atexit`` registration ``0x63ab27c4``; it makes no device access.
* The driver API ``Start`` ``0x63d1fc4e`` (named by its error string in E2865) reaches
  ``0x63d20078`` -> ``0x63cd65b0`` -> ``0x6377f1d0(ch, id, x)``.
* ``0x6377f1d0`` calls method [2] (Start) of each DFE unit whose bit is set in the
  channel unit mask ``ch+0x28``, in a fixed order, from the output side back to the
  input side. Each unit Start sets bit 0 of one ``+0x10``-style control register.
* ``SetSyncParam`` ``0x63d1fff2`` -> mode-set ``0x6377d57c`` makes no device access.

Fixtures and boundaries: MMIO is RAM-backed (all zeros unless stated). The channel
object is the first entry of the static channel table ``0x6452c244`` (its id word is
0); the unit mask at ``ch+0x28`` is written by the test, because the value the camera
uses per mode comes from sensor-driver parameters that are not replayed here.
"""
from __future__ import annotations

import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE, UcError
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2, UC_ARM_REG_CPSR, UC_ARM_REG_FPEXC, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
    UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
)

from tests import test_dfeout_o2b_outsgc_mwrap_replay as e8100
from tests.test_dfeout_o2b_outsgc_mwrap_replay import SCRATCH_BASE, STACK_BASE, STOP_VA, _Machine

ATEXIT = 0x63AB27C4
OBJECT_GRAPH_INIT = 0x63780ED4
DFE_SINGLETON_GOT = 0x645A5368
API_START = 0x63D1FC4E
API_SET_SYNC_PARAM = 0x63D1FFF2
CHANNEL_START = 0x6377F1D0
CHANNEL0 = 0x641E37AC  # first entry of the static channel table 0x6452c244

# Unit Start entry points (method [2]) as reached from 0x6377f1d0.
UNIT_START = {
    0x63CD9C3C: "Ofmt_Swrap", 0x63CD99E4: "Ofmt", 0x63CD7DB4: "CamAif", 0x63CD96D6: "Nr",
    0x63CD932E: "Img", 0x63CD9178: "IfmtSub", 0x63CD8A42: "Ifmt", 0x637871D8: "TrsSgc",
}

# Writes with every unit enabled and an all-zero read fill, in order.
FULL_ORDER = [
    ("Ofmt_Swrap", 0xFC0A7C10), ("Ofmt_Swrap", 0xFC0A7D10),
    ("Ofmt", 0xFC0AD610), ("Ofmt", 0xFC0AE610), ("Ofmt", 0xFC0AF610),
    ("CamAif", 0xFC0A9200), ("CamAif", 0xFC0A9280),
    ("Nr", 0xFC0A1810),
    ("Img", 0xFC0A1410), ("Img", 0xFC0A2410),
    ("IfmtSub", 0xFC0A1910), ("IfmtSub", 0xFC0A2910),
    ("Ifmt", 0xFC0A1310), ("Ifmt", 0xFC0A1210), ("Ifmt", 0xFC0A2310), ("Ifmt", 0xFC0A2210),
    ("CamAif", 0xFC0AC300), ("CamAif", 0xFC0AC380),
    ("TrsSgc", 0xFC0A1510), ("TrsSgc", 0xFC0A2510), ("TrsSgc", 0xFC0AB510),
]

# Channel mask bit -> registers its unit Start writes (value 1 with a zero fill).
BIT_TO_WRITES = {
    0: [0xFC0A1310, 0xFC0A1210], 1: [0xFC0A2310, 0xFC0A2210],
    2: [0xFC0A1910], 3: [0xFC0A2910], 4: [0xFC0A1410], 5: [0xFC0A2410], 6: [0xFC0A1810],
    8: [0xFC0AD610], 9: [0xFC0AE610], 10: [0xFC0AF610], 11: [0xFC0A7C10], 12: [0xFC0A7D10],
    17: [0xFC0A1510], 18: [0xFC0A2510], 19: [0xFC0AB510],
    21: [0xFC0A9200], 22: [0xFC0A9280], 25: [0xFC0AC300], 26: [0xFC0AC380],
}


class _Graph:
    """A machine with the original DFE object graph built by 0x63780ed4."""

    def __init__(self, blob: bytes, fill: int = 0):
        self.m = _Machine(blob, read_fill=fill, extra_stubs={ATEXIT: 0})
        mu = self.m.mu
        mu.reg_write(UC_ARM_REG_C1_C0_2, 0xF00000)  # CPACR: CP10/CP11 (VFP) access
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)  # FPEXC.EN
        self.unit = "-"
        self.seq: list[tuple[str, str, int, int]] = []
        mu.hook_add(UC_HOOK_CODE, self._on_code, begin=0x63780000, end=0x63CE0000)
        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._on_mem, begin=0xFC000000, end=0xFC0FFFFF)
        self.m.call("init", OBJECT_GRAPH_INIT, count=2_000_000)
        assert self.m.reached_stop()
        self.init_events = list(self.m.events)
        self.seq.clear()

    def _on_code(self, uc, address: int, _size: int, _ud: object) -> None:
        if address in UNIT_START and CHANNEL_START <= uc.reg_read(UC_ARM_REG_LR) < CHANNEL_START + 0x202:
            self.unit = UNIT_START[address]

    def _on_mem(self, uc, access: int, address: int, size: int, value: int, _ud: object) -> None:
        if access == UC_MEM_WRITE:
            self.seq.append((self.unit, "W", address, value & 0xFFFFFFFF))
        else:
            self.seq.append((self.unit, "R", address, int.from_bytes(bytes(uc.mem_read(address, size)), "little")))

    def call4(self, label: str, fn: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        mu = self.m.mu
        self.m.label = label
        mu.reg_write(UC_ARM_REG_CPSR, mu.reg_read(UC_ARM_REG_CPSR) & ~((3 << 25) | (0x3F << 10)))
        for reg, v in ((UC_ARM_REG_R0, r0), (UC_ARM_REG_R1, r1), (UC_ARM_REG_R2, r2), (UC_ARM_REG_R3, r3)):
            mu.reg_write(reg, v)
        mu.reg_write(UC_ARM_REG_SP, STACK_BASE + 0x1F000 - 0x40)
        mu.reg_write(UC_ARM_REG_LR, STOP_VA | 1)
        try:
            mu.emu_start(fn | 1, STOP_VA, count=20_000_000)
        except UcError as exc:  # pragma: no cover - reported as a test failure
            raise AssertionError(f"{label} faulted at {mu.reg_read(UC_ARM_REG_PC):#x}") from exc
        assert self.m.reached_stop(), label
        return mu.reg_read(UC_ARM_REG_R0)

    def start(self, mask: int, via_api: bool = False) -> int:
        self.m.w32(CHANNEL0, 0)
        self.m.w32(CHANNEL0 + 0x28, mask)
        if via_api:
            flags = SCRATCH_BASE + 0x12000
            self.m.mu.mem_write(flags, bytes(16))
            return self.call4("start", API_START, 0, flags, 0)
        return self.call4("start", CHANNEL_START, CHANNEL0, 0, 0)

    def writes(self) -> list[tuple[str, int, int]]:
        return [(u, a, v) for u, k, a, v in self.seq if k == "W"]


class TestDfeoutO2eChannelStartReplay(unittest.TestCase):
    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        e8100.TestDfeoutO2bOutSgcMwrapReplay.setUpClass()
        cls.blob = e8100.TestDfeoutO2bOutSgcMwrapReplay.blob

    def _u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - 0x635C6000)[0]

    def test_object_graph_init_touches_no_device_memory(self) -> None:
        g = _Graph(self.blob)
        self.assertEqual(g.init_events, [])
        self.assertEqual({va for _l, va, _r in g.m.stub_hits}, {ATEXIT})
        self.assertEqual(self._u32(0x6452C244), CHANNEL0)

    def test_full_mask_arms_units_in_a_fixed_order(self) -> None:
        g = _Graph(self.blob)
        self.assertEqual(g.start(0xFFFFFFFF), 0)
        self.assertEqual([(u, a) for u, a, _v in g.writes()], FULL_ORDER)
        self.assertEqual({v for _u, _a, v in g.writes()}, {1})
        # The only interception is the atexit registration of a function-local static.
        self.assertEqual({va for lab, va, _r in g.m.stub_hits if lab == "start"}, {ATEXIT})

    def test_driver_api_start_reaches_the_same_sequence(self) -> None:
        g = _Graph(self.blob)
        self.assertEqual(g.start(0xFFFFFFFF, via_api=True), 0)
        self.assertEqual([(u, a) for u, a, _v in g.writes()], FULL_ORDER)

    def test_each_mask_bit_arms_one_unit(self) -> None:
        for bit in range(32):
            g = _Graph(self.blob)
            self.assertEqual(g.start(1 << bit), 0)
            self.assertEqual([(a, v) for _u, a, v in g.writes()],
                             [(a, 1) for a in BIT_TO_WRITES.get(bit, [])], bit)

    def test_empty_mask_touches_no_device_memory(self) -> None:
        g = _Graph(self.blob)
        self.assertEqual(g.start(0), 0)
        self.assertEqual(g.seq, [])

    def test_start_bits_are_read_modify_write(self) -> None:
        # With every register reading all ones, the read-modify-write units keep the
        # other bits; CamAif and TrsSgc first read a status word and then skip.
        g = _Graph(self.blob, fill=0xFFFFFFFF)
        self.assertEqual(g.start(0xFFFFFFFF), 0)
        units = [u for u, _a, _v in g.writes()]
        self.assertNotIn("CamAif", units)
        self.assertNotIn("TrsSgc", units)
        self.assertEqual([(u, a) for u, a, _v in g.writes()],
                         [(u, a) for u, a in FULL_ORDER if u not in ("CamAif", "TrsSgc")])
        self.assertEqual({v for _u, _a, v in g.writes()}, {0xFFFFFFFF})

    def test_mode_set_makes_no_device_access(self) -> None:
        g = _Graph(self.blob)
        dfe = g.m.u32(DFE_SINGLETON_GOT)
        param, sync = SCRATCH_BASE + 0x10000, SCRATCH_BASE + 0x11000
        g.m.mu.mem_write(param, bytes(0x1000))
        g.m.mu.mem_write(sync, bytes(0x100))
        g.m.mu.mem_write(sync + 4, b"\x01")  # takes the header-lookup branch of 0x6377d57c
        lookups: list[int] = []
        g.m.mu.hook_add(UC_HOOK_CODE, lambda uc, _a, _s, _u: lookups.append(uc.reg_read(UC_ARM_REG_R1)),
                        begin=0x637899BC, end=0x637899BD)
        self.assertEqual(g.call4("ssp", API_SET_SYNC_PARAM, dfe, 0, param, sync), 0)
        self.assertTrue(lookups)
        self.assertEqual(g.seq, [])


if __name__ == "__main__":
    unittest.main()
