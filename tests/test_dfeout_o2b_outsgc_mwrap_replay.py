"""E8100: DFE output-path O2B object-base census for Ofmt_OutSgc and Ofmt_Mwrap.

Original-code Unicorn replays on ILCE-6400 2.00 ``av-cam.bin`` (SHA-256 90d515cf...).
The register base of both classes is held in the object (``this+4``), so the Phase 0
literal scan of the dfeout map saw no O2B register site. These replays construct each
object with its original constructor and run its vtable methods with a hook on the
DFE window ``0xFC000000..0xFC0FFFFF``, recording every access relative to the base.

Boundaries (stated, not hidden):

* The logger ``0x6393ff0c`` and the ``liro.ko`` lock/unlock import stubs
  ``0x635dcfa4``/``0x635dcfc0`` are intercepted and return 0. Every interception is
  recorded and asserted.
* ``Ofmt_Mwrap`` slot [0] calls the pre-check ``0x637856c8``, which reads a runtime
  manager object that is not populated in the static image. It is replaced by a
  synthesized return of 0 or 1. Both values give the same register writes; the value
  only decides whether the logger is called.
* MMIO is RAM-backed. Read values are fixtures (all zeros or all ones), not hardware.

Nothing here claims an ordering relative to RdcW0 arming or a physical meaning of the
values the scripts write.
"""

from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple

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
DFE_LO, DFE_HI = 0xFC000000, 0xFC100000

LOGGER = 0x6393FF0C
LIRO_LOCK = 0x635DCFA4
LIRO_UNLOCK = 0x635DCFC0
MWRAP_PRECHECK = 0x637856C8
SCRIPT_PLAYER = 0x63789740
MWRAP_STOP = 0x63785DDC
MWRAP_DUMP_FORMAT = 0x63EF4061
MWRAP_STOP_TIMEOUT_STRING = 0x63EF40BF
MWRAP_STOP_LOG_STRING = 0x63EF40F3

OUTSGC_CTOR, OUTSGC_VTABLE = 0x63780AC0, 0x644FAC90
MWRAP_CTOR, MWRAP_VTABLE = 0x63785D98, 0x644FAFA0
DFETOP_SET, DFETOP_CLEAR = 0xFC0A0200, 0xFC0A0204

# Register scripts walked by 0x63789740: (script VA, pointer-slot VA) from a whole-image
# scan for (address, value) pair arrays that hit page 0xFC0A7000.
SCRIPTS: List[Tuple[int, int]] = [
    (0x63E09128, 0x6452CE24), (0x63E09A50, 0x6452CEEC), (0x63E0BAA4, 0x6452C6B8),
    (0x63E0BDAC, 0x6452CC80), (0x63E0C88C, 0x6452C780), (0x63E0D288, 0x6452CB90),
    (0x63E0D358, 0x6452CA14), (0x63E0E988, 0x6452D1F8), (0x63E0F40C, 0x6452CFB4),
    (0x63E10A8C, 0x6452CD48), (0x63E11244, 0x6452C94C), (0x63E117CC, 0x6452C848),
]
SCRIPT_SHARED_SLOT = (0x63E0BAA4, 0x6452D108)  # second pointer to the same script

SCRIPT_ADDRESSES = [
    0xFC0A7008, 0xFC0A700C, 0xFC0A7014, 0xFC0A7018, 0xFC0A701C, 0xFC0A7020, 0xFC0A7024,
    0xFC0A702C, 0xFC0A7060, 0xFC0A7064, 0xFC0A7068, 0xFC0A706C, 0xFC0A7070, 0xFC0A7074,
    0xFC0A70C0, 0xFC0A70C4, 0xFC0A70C8, 0xFC0AD0D0, 0xFC0AD0D4, 0xFC0AD0D8, 0xFC0AD0DC,
    0xFC0A70E0, 0xFC0A70E4, 0xFC0A70E8, 0xFC0A70EC,
]
# Values that differ between scripts: +0x18, +0x1c, +0x2c, +0x64, +0x68, +0x6c, +0x70.
# Every other script entry writes 0, except +0x14, which is always 3.
SCRIPT_VARYING: Dict[int, Tuple[int, int, int, int, int, int, int]] = {
    0x63E09128: (0x20CBA0, 0x2F8, 0, 0x31, 0x17C0, 1, 0),
    0x63E09A50: (0xAB000, 0x200, 1, 0x2C, 0x800, 0, 1),
    0x63E0BAA4: (0x5EDE80, 0x5E8, 0, 0x2D, 0x17A0, 0, 0),
    0x63E0BDAC: (0x11AC50, 0x5F8, 1, 0x2C, 0x17E0, 0, 1),
    0x63E0C88C: (0x27F060, 0x2F8, 0, 0x31, 0x17C0, 1, 0),
    0x63E0D288: (0x909C8, 0x1FC, 0, 0x2C, 0x7F0, 0, 1),
    0x63E0D358: (0x4AA98, 0x1FC, 0, 0x2C, 0x7F0, 0, 1),
    0x63E0E988: (0x3AE00, 0x200, 1, 0x2C, 0x800, 0, 1),
    0x63E0F40C: (0x2F6F40, 0x2F4, 0, 0x31, 0x17A0, 1, 0),
    0x63E10A8C: (0x678F4, 0x1FC, 0, 0x2C, 0x7F0, 0, 1),
    0x63E11244: (0x7E418, 0x1FC, 0, 0x2C, 0x7F0, 0, 1),
    0x63E117CC: (0x3AE00, 0x200, 1, 0x2C, 0x800, 0, 1),
}
VARYING_OFFSETS = (0x18, 0x1C, 0x2C, 0x64, 0x68, 0x6C, 0x70)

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
    def __init__(self, blob: bytes, read_fill: int = 0, extra_stubs: Optional[Dict[int, int]] = None):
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
        self.label = ""
        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._on_mem, begin=DFE_LO, end=DFE_HI - 1)
        stubs = {LOGGER: 0, LIRO_LOCK: 0, LIRO_UNLOCK: 0}
        stubs.update(extra_stubs or {})
        for va, ret in stubs.items():
            mu.hook_add(UC_HOOK_CODE, self._make_stub(va, ret), begin=va, end=va + 1)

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

    def stubs_of(self, label: str) -> List[int]:
        return [va for lab, va, _r0 in self.stub_hits if lab == label]


class TestDfeoutO2bOutSgcMwrapReplay(unittest.TestCase):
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

    def _slot(self, vtable: int, slot: int) -> int:
        return self._image_u32(vtable + 4 * slot) & ~1

    def _outsgc(self, inst: int, fill: int = 0) -> _Machine:
        m = _Machine(self.blob, fill)
        m.mu.mem_write(SCRATCH_BASE, bytes(0x1000))
        m.call("ctor", OUTSGC_CTOR, OBJ, inst)
        self.assertTrue(m.reached_stop())
        return m

    def _mwrap(self, inst: int, sub: int, fill: int = 0, extra: Optional[Dict[int, int]] = None) -> _Machine:
        m = _Machine(self.blob, fill, extra)
        m.mu.mem_write(SCRATCH_BASE, bytes(0x1000))
        m.w32(OBJ + 8, inst)  # base-class constructor field the Mwrap constructor reads
        m.call("ctor", MWRAP_CTOR, OBJ, inst, sub)
        self.assertTrue(m.reached_stop())
        return m

    # ----------------------------------------------------------------- constructors
    def test_constructors_hold_the_base_at_this_plus_4(self) -> None:
        for inst, base in ((0, 0xFC0A7C00), (1, 0xFC0A7D00)):
            m = self._outsgc(inst)
            self.assertEqual(m.u32(OBJ + 4), base)
            self.assertEqual(m.u32(OBJ), OUTSGC_VTABLE)
            self.assertEqual(m.events, [])
        for inst, base in ((0, 0xFC0A7000), (1, 0xFC0A7400)):
            for sub in (0, 1):
                m = self._mwrap(inst, sub)
                self.assertEqual(m.u32(OBJ + 4), base)
                self.assertEqual(m.u32(OBJ), MWRAP_VTABLE)
                self.assertEqual(m.mu.mem_read(OBJ + 8, 2), bytes((inst, sub)))
                self.assertEqual(m.events, [])

    # ----------------------------------------------------------------- Ofmt_OutSgc
    def test_outsgc_method_register_contract(self) -> None:
        for inst, base in ((0, 0xFC0A7C00), (1, 0xFC0A7D00)):
            m = self._outsgc(inst)
            m.call("[0]", self._slot(OUTSGC_VTABLE, 0), OBJ)
            self.assertEqual(m.of("[0]"), [("W", base + 0x00, 1)])
            m.call("[2]", self._slot(OUTSGC_VTABLE, 2), OBJ)
            self.assertEqual(m.of("[2]"), [("R", base + 0x10, 0), ("R", base + 0x10, 0), ("W", base + 0x10, 1)])
            self.assertEqual(m.call("[5]", self._slot(OUTSGC_VTABLE, 5), OBJ), 1)
            self.assertEqual(m.of("[5]"), [("R", base + 0x10, 1)])
            self.assertEqual(m.call("[6]", self._slot(OUTSGC_VTABLE, 6), OBJ), 0)
            self.assertEqual(m.of("[6]"), [("R", base + 0x10, 1)])
            for dest_id in (0, 1, 2):
                m.w32(ARG + 8, dest_id)
                label = f"[4]:{dest_id}"
                m.call(label, self._slot(OUTSGC_VTABLE, 4), OBJ, ARG)
                self.assertEqual(m.of(label), [("W", base + 0x1C, dest_id)])
            m.call("[7]", self._slot(OUTSGC_VTABLE, 7), OBJ)
            self.assertEqual(m.of("[7]"), [
                ("R", base + 0x20, 0), ("R", base + 0x20, 0),
                ("W", base + 0x14, 1), ("R", base + 0x18, 0), ("W", base + 0x14, 1), ("R", base + 0x18, 0),
                ("R", base + 0x10, 1), ("R", base + 0x10, 1)])
            self.assertEqual(m.stubs_of("[7]"), [LOGGER])
            m.call("[1]", self._slot(OUTSGC_VTABLE, 1), OBJ)
            self.assertTrue(m.reached_stop())
            self.assertEqual(m.of("[1]"), [
                ("W", base + 0x1C, 0), ("R", base + 0x10, 1), ("W", base + 0x10, 0),
                ("W", base + 0x00, 0), ("R", base + 0x10, 0)])
            self.assertEqual([lab for lab, _va, _r0 in m.stub_hits], ["[7]"])  # only the dump logs

    def test_outsgc_stop_polls_bit16_of_plus_0x10(self) -> None:
        m = self._outsgc(0, fill=0xFFFFFFFF)
        m.call("[1]", self._slot(OUTSGC_VTABLE, 1), OBJ, count=3000)
        self.assertFalse(m.reached_stop())
        ev = m.of("[1]")
        self.assertEqual(ev[:4], [("W", 0xFC0A7C1C, 0), ("R", 0xFC0A7C10, 0xFFFFFFFF),
                                  ("W", 0xFC0A7C10, 0xFFFFFFFE), ("W", 0xFC0A7C00, 0)])
        self.assertGreater(len(ev), 50)
        self.assertEqual(set(ev[4:]), {("R", 0xFC0A7C10, 0xFFFFFFFE)})

    # ----------------------------------------------------------------- Ofmt_Mwrap
    def test_mwrap_start_slot0_and_slot10(self) -> None:
        for precheck in (0, 1):
            for inst, base in ((0, 0xFC0A7000), (1, 0xFC0A7400)):
                for sub in (0, 1):
                    for fill in (0, 0xFFFFFFFF):
                        m = self._mwrap(inst, sub, fill, {MWRAP_PRECHECK: precheck})
                        m.call("[0]", self._slot(MWRAP_VTABLE, 0), OBJ)
                        self.assertTrue(m.reached_stop())
                        expect = [("W", DFETOP_SET, 1 << (4 + inst))]
                        if sub == 0:
                            expect.append(("W", base + 0x00, 1))
                        else:
                            expect.append(("R", base + 0x04, fill))
                            if not fill & 1:
                                expect.append(("W", base + 0x04, 1))
                        self.assertEqual(m.of("[0]"), expect, (precheck, inst, sub, fill))
                        stubs = [LIRO_LOCK, MWRAP_PRECHECK] + ([LOGGER] if precheck == 0 else []) + [LIRO_UNLOCK]
                        self.assertEqual(m.stubs_of("[0]"), stubs)
                        self.assertEqual(m.mu.mem_read(0x64483B4E + inst, 1)[0], 1)
                        m.mu.mem_write(0x64483B4E + inst, b"\x05")
                        m.call("[10]", self._slot(MWRAP_VTABLE, 10), OBJ)
                        self.assertEqual(m.of("[10]"), [("W", DFETOP_SET, 1 << (4 + inst)),
                                                        ("W", base + 0x00, 1), ("W", base + 0x04, 1)])
                        self.assertEqual(m.stubs_of("[10]"), [])
                        self.assertEqual(m.mu.mem_read(0x64483B4E + inst, 1)[0], 1)  # set, not incremented

    def test_mwrap_status_and_dump_reads(self) -> None:
        for inst, base in ((0, 0xFC0A7000), (1, 0xFC0A7400)):
            for sub, status in ((0, 0x4C), (1, 0x5C)):
                m = self._mwrap(inst, sub, 0xFFFFFFFF)
                self.assertEqual(m.call("[6]", self._slot(MWRAP_VTABLE, 6), OBJ), 1)
                self.assertEqual(m.of("[6]"), [("R", base + status, 0xFFFFFFFF)])
                m.call("[7]", self._slot(MWRAP_VTABLE, 7), OBJ)
                self.assertEqual([a - base for _k, a, _v in m.of("[7]")],
                                 [0x14, 0x40, 0x50, 0x44, 0x54, 0x4C, 0x5C])
                self.assertEqual({k for k, _a, _v in m.of("[7]")}, {"R"})
                self.assertEqual([(va, r0) for lab, va, r0 in m.stub_hits if lab == "[7]"],
                                 [(LOGGER, MWRAP_DUMP_FORMAT)])

    def test_mwrap_stop_0x63785ddc_is_reference_counted(self) -> None:
        # Per-instance start counters (bytes) that slot [0] increments and stop decrements.
        counters = {0: 0x64483B4E, 1: 0x64483B4F}
        for inst, base in ((0, 0xFC0A7000), (1, 0xFC0A7400)):
            for sub, status in ((0, 0x4C), (1, 0x5C)):
                for before in (0, 1, 2):
                    m = self._mwrap(inst, sub)
                    m.mu.mem_write(counters[inst], bytes((before,)))
                    m.call("stop", MWRAP_STOP, OBJ)
                    self.assertTrue(m.reached_stop())
                    expect = [("W", base + 0x00, 0)] if sub == 0 else []
                    expect.append(("R", base + status, 0))
                    if before == 1:
                        expect.append(("W", DFETOP_CLEAR, 1 << (4 + inst)))
                    self.assertEqual(m.of("stop"), expect, (inst, sub, before))
                    self.assertEqual(m.mu.mem_read(counters[inst], 1)[0], max(before - 1, 0))
                    stubs = m.stubs_of("stop")
                    self.assertEqual((stubs[0], stubs[-1]), (LIRO_LOCK, LIRO_UNLOCK))
                    self.assertEqual(set(stubs[1:-1]), {LOGGER})
                    logged = [r0 for lab, va, r0 in m.stub_hits if lab == "stop" and va == LOGGER]
                    # Logged only when stop runs with the start counter already at 0.
                    self.assertEqual(MWRAP_STOP_LOG_STRING in logged, before == 0)

    def test_mwrap_stop_gives_up_after_1001_status_polls(self) -> None:
        for inst, base in ((0, 0xFC0A7000), (1, 0xFC0A7400)):
            for sub, status in ((0, 0x4C), (1, 0x5C)):
                m = self._mwrap(inst, sub, fill=0xFFFFFFFF)
                m.call("stop", MWRAP_STOP, OBJ, count=200000)
                self.assertTrue(m.reached_stop())
                polls = [e for e in m.of("stop") if e == ("R", base + status, 0xFFFFFFFF)]
                self.assertEqual(len(polls), 1001)
                logged = [r0 for lab, va, r0 in m.stub_hits if lab == "stop" and va == LOGGER]
                self.assertIn(MWRAP_STOP_TIMEOUT_STRING, logged)

    def test_mwrap_start_increments_the_counter_stop_decrements(self) -> None:
        counters = {0: 0x64483B4E, 1: 0x64483B4F}
        for inst in (0, 1):
            m = self._mwrap(inst, 0, extra={MWRAP_PRECHECK: 1})
            m.call("[0]", self._slot(MWRAP_VTABLE, 0), OBJ)
            m.call("[0]", self._slot(MWRAP_VTABLE, 0), OBJ)
            self.assertEqual(m.mu.mem_read(counters[inst], 1)[0], 2)
            m.call("stop1", MWRAP_STOP, OBJ)
            self.assertNotIn(("W", DFETOP_CLEAR, 1 << (4 + inst)), m.of("stop1"))
            m.call("stop2", MWRAP_STOP, OBJ)
            self.assertIn(("W", DFETOP_CLEAR, 1 << (4 + inst)), m.of("stop2"))
            self.assertEqual(m.mu.mem_read(counters[inst], 1)[0], 0)

    # ----------------------------------------------------------------- register scripts
    def test_script_player_and_the_twelve_mwrap_scripts(self) -> None:
        for script, slot in SCRIPTS:
            self.assertEqual(self._image_u32(slot), script)
            m = _Machine(self.blob)
            m.call("play", SCRIPT_PLAYER, script)
            self.assertTrue(m.reached_stop())
            self.assertEqual(m.stub_hits, [])
            writes = m.of("play")
            self.assertEqual([k for k, _a, _v in writes], ["W"] * 25)
            self.assertEqual([a for _k, a, _v in writes], SCRIPT_ADDRESSES)
            by_off = {a - 0xFC0A7000: v for _k, a, v in writes if a < 0xFC0A8000}
            self.assertEqual(tuple(by_off[o] for o in VARYING_OFFSETS), SCRIPT_VARYING[script])
            fixed = {o: v for o, v in by_off.items() if o not in VARYING_OFFSETS}
            self.assertEqual(fixed.pop(0x14), 3)
            self.assertEqual(set(fixed.values()), {0})
            self.assertEqual({v for _k, a, v in writes if a >= 0xFC0AD000}, {0})
        self.assertEqual(self._image_u32(SCRIPT_SHARED_SLOT[1]), SCRIPT_SHARED_SLOT[0])

    def test_slot3_plays_a_script_only_for_mwrap_instance_0(self) -> None:
        # The settings object is [arg+4]. Whether a script pointer sits at +0x38 (sub 0)
        # or +0x3c (sub 1) of it is not established statically; both readings are tested.
        for back, sub in ((0x38, 0), (0x3C, 1)):
            for script, slot in SCRIPTS:
                m = self._mwrap(0, sub)
                m.w32(ARG + 4, slot - back)
                m.call("[3]", self._slot(MWRAP_VTABLE, 3), OBJ, ARG)
                self.assertEqual([a for _k, a, _v in m.of("[3]")], SCRIPT_ADDRESSES)
                self.assertEqual(m.stub_hits, [])
                for inst, s in ((0, 1 - sub), (1, 0)):
                    other = self._mwrap(inst, s)
                    other.w32(ARG + 4, slot - back)
                    other.call("[3]", self._slot(MWRAP_VTABLE, 3), OBJ, ARG)
                    self.assertEqual(other.of("[3]"), [])
                    self.assertEqual(other.stubs_of("[3]"), [LOGGER])
                for inst in (0, 1):
                    o = self._outsgc(inst)
                    o.w32(ARG + 4, slot - back)
                    o.call("[3]", self._slot(OUTSGC_VTABLE, 3), OBJ, ARG)
                    self.assertEqual(o.of("[3]"), [])
                    self.assertEqual(o.stubs_of("[3]"), [LOGGER])


if __name__ == "__main__":
    unittest.main()
