"""E8102: DFE output-path O2B ``Camera::DFECore::TrsSgc`` object-base register census.

Original-code Unicorn replays on ILCE-6400 2.00 ``av-cam.bin`` (SHA-256 90d515cf...).
The constructor ``0x63787264`` stores a per-instance *bias* (``0xFC000000``,
``0xFC001000`` or ``0xFC00A000`` for ids 0, 1, 2) at ``this+4``. Every register helper
adds ``0xA1500`` to that bias, so the registers sit at ``0xFC0A1500``, ``0xFC0A2500`` and
``0xFC0AB500`` (``+0x00..+0x2C``). The bias page ``0xFC00A000`` itself is never
accessed. These replays construct each instance and run its vtable methods and the
three non-virtual users with a hook on the DFE window ``0xFC000000..0xFC0FFFFF``.

Boundaries (stated, not hidden):

* The constructor replay intercepts nothing (``stub_hits == []``) and covers every
  code instruction of ``0x63787264`` across ids 0..3.
* For the methods, the logger ``0x6393ff0c`` and the ``liro.ko`` lock/unlock import
  stubs ``0x635dcfa4``/``0x635dcfc0`` are intercepted and return 0. Every interception
  is recorded and asserted. Slots [0] and [1] take lock ``0x29`` around a Clkgen bit.
* MMIO is RAM-backed. Read values are fixtures (all zeros, all ones, or a preset word),
  not hardware.

Nothing here claims a physical meaning for a register, a hardware reset value, or the
order of these writes relative to Mwrap start or RdcW0 arming.
"""

from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from unicorn import (UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                     UC_MEM_WRITE, UC_MODE_THUMB, Uc)
from unicorn.arm_const import (UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
                               UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
                               UC_CPU_ARM_CORTEX_A9)

ORIL_BASE = 0x635C6000
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STOP_VA = 0x62000000
STACK_BASE = 0x62100000
SCRATCH_BASE = 0x62200000
OBJ = SCRATCH_BASE + 0x100
ARG = SCRATCH_BASE + 0x400
SUB = SCRATCH_BASE + 0x800
DFE_LO, DFE_HI = 0xFC000000, 0xFC100000

LOGGER = 0x6393FF0C
LIRO_LOCK = 0x635DCFA4
LIRO_UNLOCK = 0x635DCFC0
SCRIPT_PLAYER = 0x63789740

TRS_CTOR = 0x63787264
TRS_CTOR_CODE_END = 0x637872A4  # literal pool 0x637872a4..0x637872b3 follows the code
TRS_GOT_SLOT, TRS_GOT_VALUE = 0x645A4F94, 0x644FB178  # vtable = GOT value + 8
TRS_VTABLE = 0x644FB180
TRS_TYPEINFO, TRS_TYPEINFO_NAME, TRS_BASE_TYPEINFO = 0x6452C518, 0x63EF4CCA, 0x6452C2AC
TRS_VTABLE_SLOTS = (0x63CDA932, 0x63CDAA10, 0x637871D8, 0x63CDA8FE, 0x63CDA9E6,
                    0x63CDA97E, 0x63CDA992, 0x63787310, 0x63787190, 0x63CDA8EC)
TRS_GUARDED_START = 0x637872B4  # non-virtual; callers 0x6377ffde / 0x6378005c in 0x6377ff28
TRS_SET_SIZE = 0x63CDAAE6       # non-virtual; same callers, right before TRS_GUARDED_START
TRS_SET_HIGH = 0x63CDAB18       # non-virtual; three calls in 0x6377ec4c
REG_OFFSET = 0xA1500
OFMT_VTABLE, OFMT_TYPEINFO, OFMT_TYPEINFO_NAME = 0x644FAFD8, 0x6452C4B8, 0x63EF4C01

BIAS = {0: 0xFC000000, 1: 0xFC001000, 2: 0xFC00A000}
REGS = {i: b + REG_OFFSET for i, b in BIAS.items()}  # 0xFC0A1500, 0xFC0A2500, 0xFC0AB500
CLKGEN_BIT_REG = 0xFC021024
CLKGEN_BIT = {0: 8, 1: 9, 2: 10}
DFETOP_SET, DFETOP_CLEAR = 0xFC0A0000, 0xFC0A0004
DFETOP_BIT = {0: 0x0A, 1: 0x0B, 2: 0x17}

STR_LAST_FRAME_NOT_STARTED = 0x63EF42BD  # slot [2]: start bit already set
STR_RESERVED_FOR_START = 0x63EF42E5      # 0x637872b4: start bit already set
STR_RUNNING = 0x63EF430A                 # 0x637872b4: busy bit set
STR_SYNC_MODE = 0x63EF4325               # 0x637872b4: +0x08 bit 0 clear
STR_DUMP_FORMAT = 0x63EF4345             # slot [7]

# The 13 drive-mode header records returned by 0x637899bc (E8101).
HEADERS = (0x6452CDEC, 0x6452C748, 0x6452D0D0, 0x6452CB58, 0x6452C810, 0x6452CC48, 0x6452C680,
           0x6452CD10, 0x6452CEB4, 0x6452C914, 0x6452D1C0, 0x6452CF7C, 0x6452C9DC)

Event = Tuple[str, str, int, int, int]  # (label, kind, address, width bits, value)


def _find_avcam_bin() -> Optional[Path]:
    root = Path(__file__).resolve().parents[1]
    for cand in (
        root / "firmware" / "extracted_a6400" / "firmware.tar_unpacked" / "0700_part_image" / "dev"
        / "nflasha3_unpacked" / "av-cam.bin",
        root / "artifacts" / "qemu-a6400" / "capture-20261117" / "run" / "av-cam.bin",
    ):
        if cand.is_file():
            return cand
    return None


class _Machine:
    def __init__(self, blob: bytes, read_fill: int = 0, stubs: Optional[Dict[int, int]] = None):
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(STOP_VA, 0x1000)
        mu.mem_write(STOP_VA, b"\x00\xbf" * 8)
        mu.mem_map(STACK_BASE, 0x20000)
        mu.mem_map(SCRATCH_BASE, 0x40000)
        mu.mem_map(ORIL_BASE, 0x02000000)
        mu.mem_write(ORIL_BASE, blob)
        mu.mem_map(DFE_LO, DFE_HI - DFE_LO)
        if read_fill:
            mu.mem_write(DFE_LO, struct.pack("<I", read_fill) * ((DFE_HI - DFE_LO) // 4))
        self.mu = mu
        self.events: List[Event] = []
        self.stub_hits: List[Tuple[str, int, int]] = []  # (label, stub VA, r0 at entry)
        self.executed: Set[int] = set()
        self.label = ""
        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._on_mem, begin=DFE_LO, end=DFE_HI - 1)
        mu.hook_add(UC_HOOK_CODE, self._on_code, begin=TRS_CTOR, end=TRS_CTOR_CODE_END - 1)
        for va, ret in (stubs or {}).items():
            mu.hook_add(UC_HOOK_CODE, self._make_stub(va, ret), begin=va, end=va + 1)

    def _on_code(self, _uc: Uc, address: int, _size: int, _ud: object) -> None:
        self.executed.add(address)

    def _on_mem(self, uc: Uc, access: int, address: int, size: int, value: int, _ud: object) -> None:
        if access == UC_MEM_WRITE:
            self.events.append((self.label, "W", address, 8 * size, value & ((1 << (8 * size)) - 1)))
        else:
            cur = int.from_bytes(bytes(uc.mem_read(address, size)), "little")
            self.events.append((self.label, "R", address, 8 * size, cur))

    def _make_stub(self, va: int, ret: int):
        def hook(uc: Uc, address: int, _size: int, _ud: object) -> None:
            self.stub_hits.append((self.label, va, uc.reg_read(UC_ARM_REG_R0)))
            uc.reg_write(UC_ARM_REG_R0, ret)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        return hook

    def call(self, label: str, fn: int, r0: int = 0, r1: int = 0, r2: int = 0, count: int = 20000) -> int:
        mu = self.mu
        self.label = label
        mu.reg_write(UC_ARM_REG_CPSR, mu.reg_read(UC_ARM_REG_CPSR) & ~((3 << 25) | (0x3F << 10)))
        for reg, v in ((UC_ARM_REG_R0, r0), (UC_ARM_REG_R1, r1), (UC_ARM_REG_R2, r2), (UC_ARM_REG_R3, 0)):
            mu.reg_write(reg, v)
        mu.reg_write(UC_ARM_REG_SP, STACK_BASE + 0x1F000)
        mu.reg_write(UC_ARM_REG_LR, STOP_VA | 1)
        mu.emu_start(fn | 1, STOP_VA, count=count)
        return mu.reg_read(UC_ARM_REG_R0)

    def reached_stop(self) -> bool:
        return self.mu.reg_read(UC_ARM_REG_PC) & ~1 == STOP_VA

    def u32(self, va: int) -> int:
        return struct.unpack("<I", bytes(self.mu.mem_read(va, 4)))[0]

    def w32(self, va: int, value: int) -> None:
        self.mu.mem_write(va, struct.pack("<I", value & 0xFFFFFFFF))

    def of(self, label: str) -> List[Tuple[str, int, int]]:
        return [(k, a, v) for lab, k, a, _w, v in self.events if lab == label]

    def stubs_of(self, label: str) -> List[Tuple[int, int]]:
        return [(va, r0) for lab, va, r0 in self.stub_hits if lab == label]


METHOD_STUBS = {LOGGER: 0, LIRO_LOCK: 0, LIRO_UNLOCK: 0}


class TestDfeoutO2bTrsSgcReplay(unittest.TestCase):
    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        path = _find_avcam_bin()
        if path is None:
            raise unittest.SkipTest("local av-cam.bin not present; skipping raw firmware replay")
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != AVCAM_SHA256:
            raise AssertionError(f"unexpected av-cam.bin SHA-256: {digest}")
        cls.blob = data

    def _image_u32(self, va: int) -> int:
        return struct.unpack_from("<I", self.blob, va - ORIL_BASE)[0]

    def _slot(self, slot: int) -> int:
        return self._image_u32(TRS_VTABLE + 4 * slot) & ~1

    def _trs(self, inst: int, fill: int = 0, stubs: Optional[Dict[int, int]] = None) -> _Machine:
        m = _Machine(self.blob, fill, METHOD_STUBS if stubs is None else stubs)
        m.mu.mem_write(SCRATCH_BASE, bytes(0x1000))
        m.call("ctor", TRS_CTOR, OBJ, inst)
        self.assertTrue(m.reached_stop())
        return m

    # ----------------------------------------------------------------- static identity
    def test_vtable_and_rtti_identity(self) -> None:
        self.assertEqual(self._image_u32(TRS_GOT_SLOT), TRS_GOT_VALUE)
        self.assertEqual(TRS_GOT_VALUE + 8, TRS_VTABLE)
        self.assertEqual(self._image_u32(TRS_VTABLE - 8), 0)  # offset-to-top
        self.assertEqual(self._image_u32(TRS_VTABLE - 4), TRS_TYPEINFO)
        self.assertEqual(self._image_u32(TRS_TYPEINFO + 4), TRS_TYPEINFO_NAME)
        self.assertEqual(self._image_u32(TRS_TYPEINFO + 8), TRS_BASE_TYPEINFO)
        self.assertEqual(tuple(self._slot(i) for i in range(10)), TRS_VTABLE_SLOTS)
        self.assertEqual(self._image_u32(TRS_VTABLE + 40), 0)  # end of the 10-slot table
        # E4006 names 0x644fafe8 as the TrsSgc vtable; it is slot [4] of the Ofmt vtable.
        self.assertEqual(self._image_u32(OFMT_VTABLE - 4), OFMT_TYPEINFO)
        self.assertEqual(self._image_u32(OFMT_TYPEINFO + 4), OFMT_TYPEINFO_NAME)
        self.assertEqual(OFMT_VTABLE + 4 * 4, 0x644FAFE8)

    # ----------------------------------------------------------------- constructor
    def test_constructor_replays_with_zero_stubs_and_full_coverage(self) -> None:
        executed: Set[int] = set()
        for inst in (0, 1, 2, 3):
            m = _Machine(self.blob, 0, {})
            m.mu.mem_write(SCRATCH_BASE, bytes(0x1000))
            m.w32(OBJ + 4, 0xA5A5A5A5)
            m.call("ctor", TRS_CTOR, OBJ, inst)
            self.assertTrue(m.reached_stop())
            self.assertEqual(m.stub_hits, [])
            self.assertEqual(m.events, [])
            self.assertEqual(m.u32(OBJ), TRS_VTABLE)
            self.assertEqual(bytes(m.mu.mem_read(OBJ + 8, 2)), bytes((inst, 1)))
            self.assertEqual(m.u32(OBJ + 4), BIAS.get(inst, 0xA5A5A5A5))  # id 3: base not stored
            executed |= m.executed
        from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        code = self.blob[TRS_CTOR - ORIL_BASE:TRS_CTOR_CODE_END - ORIL_BASE]
        insns = {i.address for i in md.disasm(code, TRS_CTOR)}
        self.assertEqual(len(insns), 29)
        self.assertEqual(insns - executed, set())

    # ----------------------------------------------------------------- start / stop
    def test_slot0_start_ungates_clkgen_bit_and_sets_dfetop_bit(self) -> None:
        for inst, regs in REGS.items():
            for fill in (0, 0xFFFFFFFF):
                m = self._trs(inst, fill)
                m.mu.mem_write(OBJ + 9, b"\x00")
                m.call("[0]", self._slot(0), OBJ)
                self.assertTrue(m.reached_stop())
                clk = fill & ~(1 << CLKGEN_BIT[inst])
                self.assertEqual(m.of("[0]"), [
                    ("R", CLKGEN_BIT_REG, fill), ("W", CLKGEN_BIT_REG, clk),
                    ("W", DFETOP_SET, 1 << DFETOP_BIT[inst]),
                    ("W", regs + 0x00, 1)], (inst, fill))
                self.assertEqual(m.stubs_of("[0]"), [(LIRO_LOCK, 0x29), (LIRO_UNLOCK, 0x29)])
                self.assertEqual(m.mu.mem_read(OBJ + 9, 1)[0], 1)

    def test_slot1_stop_clears_and_waits_for_busy_bit16(self) -> None:
        for inst, regs in REGS.items():
            m = self._trs(inst)
            m.call("[1]", self._slot(1), OBJ)
            self.assertTrue(m.reached_stop())
            self.assertEqual(m.of("[1]"), [
                ("W", regs + 0x2C, 0), ("R", regs + 0x10, 0), ("W", regs + 0x10, 0),
                ("W", regs + 0x00, 0), ("R", regs + 0x10, 0),
                ("W", DFETOP_CLEAR, 1 << DFETOP_BIT[inst]),
                ("R", CLKGEN_BIT_REG, 0), ("W", CLKGEN_BIT_REG, 1 << CLKGEN_BIT[inst])], inst)
            self.assertEqual(m.stubs_of("[1]"), [(LIRO_LOCK, 0x29), (LIRO_UNLOCK, 0x29)])
        # With bit 16 of +0x10 held at 1 the wait has no bound.
        m = self._trs(0, fill=0xFFFFFFFF)
        m.call("[1]", self._slot(1), OBJ, count=3000)
        self.assertFalse(m.reached_stop())
        ev = m.of("[1]")
        self.assertEqual(ev[:4], [("W", REGS[0] + 0x2C, 0), ("R", REGS[0] + 0x10, 0xFFFFFFFF),
                                  ("W", REGS[0] + 0x10, 0xFFFFFFFE), ("W", REGS[0] + 0x00, 0)])
        self.assertGreater(len(ev), 50)
        self.assertEqual(set(ev[4:]), {("R", REGS[0] + 0x10, 0xFFFFFFFE)})
        self.assertEqual(m.stubs_of("[1]"), [])  # the lock is taken only after the wait

    # ----------------------------------------------------------------- frame-start request
    def test_slot2_requests_frame_start_and_logs_if_pending(self) -> None:
        for inst, regs in REGS.items():
            m = self._trs(inst)
            m.call("[2]", self._slot(2), OBJ)
            self.assertEqual(m.of("[2]"), [("R", regs + 0x10, 0), ("R", regs + 0x10, 0),
                                           ("W", regs + 0x10, 1)])
            self.assertEqual(m.stubs_of("[2]"), [])
            m.w32(regs + 0x10, 0x00000001)
            m.call("[2]b", self._slot(2), OBJ)
            self.assertEqual(m.stubs_of("[2]b"), [(LOGGER, STR_LAST_FRAME_NOT_STARTED)])
            self.assertEqual(m.of("[2]b")[-1], ("W", regs + 0x10, 1))  # still requested
            m.mu.mem_write(OBJ + 9, b"\x00")
            m.call("[2]c", self._slot(2), OBJ)
            self.assertEqual((m.of("[2]c"), m.stubs_of("[2]c")), ([], []))

    def test_guarded_start_0x637872b4_checks_three_conditions(self) -> None:
        for inst, regs in REGS.items():
            cases = (  # (+0x08, +0x10, expected log string or None)
                (1, 0x00000001, STR_RESERVED_FOR_START),
                (1, 0x00010000, STR_RUNNING),
                (0, 0x00000000, STR_SYNC_MODE),
                (1, 0x00000000, None),
            )
            for plus8, plus10, string in cases:
                m = self._trs(inst)
                m.w32(regs + 0x08, plus8)
                m.w32(regs + 0x10, plus10)
                m.call("g", TRS_GUARDED_START, OBJ)
                self.assertTrue(m.reached_stop())
                if string is None:
                    self.assertEqual(m.stubs_of("g"), [])
                    self.assertEqual(m.of("g"), [("R", regs + 0x10, 0), ("R", regs + 0x10, 0),
                                                 ("R", regs + 0x08, 1), ("R", regs + 0x10, 0),
                                                 ("W", regs + 0x10, 1)])
                else:
                    self.assertEqual(m.stubs_of("g"), [(LOGGER, string)], (inst, plus8, plus10))
                    self.assertNotIn("W", {k for k, _a, _v in m.of("g")})
            m = self._trs(inst)
            m.mu.mem_write(OBJ + 9, b"\x00")
            m.call("g0", TRS_GUARDED_START, OBJ)
            self.assertEqual((m.of("g0"), m.stubs_of("g0")), ([], []))

    # ----------------------------------------------------------------- status, setters, dump
    def test_status_bits_and_setters(self) -> None:
        for inst, regs in REGS.items():
            m = self._trs(inst, 0xFFFFFFFF)
            self.assertEqual(m.call("[5]", self._slot(5), OBJ), 1)
            self.assertEqual(m.of("[5]"), [("R", regs + 0x10, 0xFFFFFFFF)])
            self.assertEqual(m.call("[6]", self._slot(6), OBJ), 1)
            self.assertEqual(m.of("[6]"), [("R", regs + 0x10, 0xFFFFFFFF)])
            m.w32(regs + 0x10, 0x00010000)
            self.assertEqual(m.call("[5]0", self._slot(5), OBJ), 0)
            self.assertEqual(m.call("[6]1", self._slot(6), OBJ), 1)
            # Slot [4](this, src): [this+9] = byte [[src]+0x10]; W +0x2c = byte [src+8].
            for src_id, flag in ((0, 0), (1, 1), (2, 1)):
                m.w32(ARG, SUB)
                m.w32(ARG + 8, src_id)
                m.mu.mem_write(SUB + 0x10, bytes((flag,)))
                label = f"[4]:{src_id}"
                m.call(label, self._slot(4), OBJ, ARG)
                self.assertEqual(m.of(label), [("W", regs + 0x2C, src_id)])
                self.assertEqual(m.mu.mem_read(OBJ + 9, 1)[0], flag)
                self.assertEqual(m.stubs_of(label), [])
            # 0x63cdaae6(this, a, b): +0x20[13:0] = b - 1, +0x20[29:16] = a - 1, +0x24 = a - 1.
            for fill in (0, 0xFFFFFFFF):
                m2 = self._trs(inst, fill)
                m2.call("size", TRS_SET_SIZE, OBJ, 1125, 2000)
                lo = (fill & ~0x3FFF) | (2000 - 1)
                hi = (lo & ~(0x3FFF << 16)) | ((1125 - 1) << 16)
                self.assertEqual(m2.of("size"), [("R", regs + 0x20, fill), ("W", regs + 0x20, lo),
                                                 ("R", regs + 0x20, lo), ("W", regs + 0x20, hi),
                                                 ("W", regs + 0x24, 1125 - 1)])
                m2.call("high", TRS_SET_HIGH, OBJ, 1125)
                self.assertEqual(m2.of("high"), [("R", regs + 0x20, hi), ("W", regs + 0x20, hi),
                                                 ("W", regs + 0x24, 1125 - 1)])
                self.assertEqual(m2.stubs_of("size") + m2.stubs_of("high"), [])

    def test_slot7_dump_reads_and_latches(self) -> None:
        for inst, regs in REGS.items():
            m = self._trs(inst)
            m.call("[7]", self._slot(7), OBJ)
            self.assertTrue(m.reached_stop())
            self.assertEqual(m.of("[7]"), [
                ("R", regs + 0x20, 0),
                ("W", regs + 0x14, 1), ("R", regs + 0x18, 0),
                ("W", regs + 0x14, 1), ("R", regs + 0x18, 0),
                ("R", regs + 0x1C, 0), ("W", regs + 0x1C, 1), ("R", regs + 0x1C, 1), ("W", regs + 0x1C, 0),
                ("R", regs + 0x28, 0),
                ("R", regs + 0x10, 0), ("R", regs + 0x10, 0)])
            self.assertEqual(m.stubs_of("[7]"), [(LOGGER, STR_DUMP_FORMAT)])

    def test_slot3_header_scripts_are_empty_in_all_13_headers(self) -> None:
        for header in HEADERS:
            self.assertEqual((self._image_u32(header + 0x48), self._image_u32(header + 0x4C)), (0, 0))
        for inst in (0, 1, 2):
            for header in HEADERS:
                m = self._trs(inst)
                m.w32(ARG + 4, header)
                m.call("[3]", self._slot(3), OBJ, ARG)
                self.assertTrue(m.reached_stop())
                self.assertEqual(m.of("[3]"), [])
                hits = m.stubs_of("[3]")
                # ids 0/1 hand a null script to the player 0x63789740, which only logs.
                self.assertEqual([va for va, _r0 in hits], [] if inst == 2 else [LOGGER],
                                 (inst, hex(header)))

    def test_bias_page_0xfc00a000_is_never_accessed(self) -> None:
        m = self._trs(2, 0xFFFFFFFF)
        for slot in (2, 4, 5, 6, 7):
            m.w32(ARG, SUB)
            m.call(f"[{slot}]", self._slot(slot), OBJ, ARG)
        m.call("g", TRS_GUARDED_START, OBJ)
        m.call("size", TRS_SET_SIZE, OBJ, 2, 2)
        pages = {a & ~0xFFF for _l, _k, a, _w, _v in m.events}
        self.assertEqual(pages, {0xFC0AB000})


if __name__ == "__main__":
    unittest.main()
