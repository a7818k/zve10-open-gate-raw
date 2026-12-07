"""Unicorn original-code replays for O2C RdcW0/RdcW1 and Aif type 3 contracts (E8104).

Proves on original ILCE-6400 v2.00 av-cam.bin bytes (SHA-256 90d515cf..., ORIL
base 0x635c6000) with UC_CPU_ARM_CORTEX_A9 (UC_MODE_THUMB) and zero stubbed
calls (stub_hits == []):

1. Camera::DFECore::RdcW0 (0x63786fb0, vtable 0x644fb0d8) and RdcW1
   (0x63786fd0, vtable 0x644fb148) store [this+4] = 0xFC000000 and program
   0xFC0A8000..0xFC0A8C10 plus DfeTop crossbar 0xFC0A0500..0xFC0A0564.
2. RdcW0 vtable[11] (0x63cda33e), vtable[10] (0x63786b80) across modes 0..7
   (plus out-of-range 8), vtable[0] (0x63cda2d4, start), and vtable[1]
   (0x63cd9cba, stop), along with RdcW1 equivalents (0x63786d70, 0x63cda314),
   establish the exact arming, crossbar, and mode-selection sequences.
3. Comparison with Camera::DFECore::Aif type 3 (0x637801cc(3, 0) -> 0xFC0A9000,
   channel 0 at 0xFC0A9200) and static scan confirming 0xfc0e1000/0xfc0e1100
   absence in ILCE-6400 2.00 av-cam.bin.
4. RdcW0/RdcW1 vtable[7] (0x63786568 / 0x63786588) read 0xFC0A8014 / 0xFC0A8018
   bits [1:0] and pass string VAs 0x63ef42a3 / 0x63ef42b0 to logger 0x6393ff0c
   (stopped at 0x6393ff0c because 0x6393f794 calls osal_uipc.ko).
"""

from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path
from typing import List, Optional, Set, Tuple

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_CPU_ARM_CORTEX_A9,
)

ORIL_BASE = 0x635C6000
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STOP_VA = 0x62000000
STACK_BASE = 0x62100000
STACK_SIZE = 0x00020000
STACK_TOP = STACK_BASE + STACK_SIZE - 0x400
SCRATCH_BASE = 0x62200000
SCRATCH_SIZE = 0x00040000
IMPORT_STUB_LO = 0x635DC000
IMPORT_STUB_HI = 0x635E0000
LOGGER_VA = 0x6393FF0C


def _find_avcam_bin() -> Optional[Path]:
    repo_root = Path(__file__).resolve().parents[1]
    candidates = [
        repo_root
        / "firmware"
        / "extracted_a6400"
        / "firmware.tar_unpacked"
        / "0700_part_image"
        / "dev"
        / "nflasha3_unpacked"
        / "av-cam.bin",
        repo_root / "artifacts" / "qemu-a6400" / "capture-20261117" / "run" / "av-cam.bin",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class TestSyntheticRdcw0CrossbarAndModeMask(unittest.TestCase):
    """Offline CI check verifying Cortex-A9 Thumb-2 RdcW0 base+0xa8000 arithmetic without av-cam.bin."""

    def test_synthetic_rdcw0_base_offset_store_and_mode_mask(self) -> None:
        # add.w r0, r0, #0xa8000; add.w r0, r0, #0x700; mov.w r1, #0x100; str r1, [r0]; bx lr
        code = bytes.fromhex("00f5282000f5e0604ff4807101607047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(0x10000000, 0x1000)
        mu.mem_map(0xFC0A8000, 0x1000)
        mu.mem_write(0x10000000, code + b"\x00\xbf")
        mu.reg_write(UC_ARM_REG_R0, 0xFC000000)
        mu.reg_write(UC_ARM_REG_LR, 0x10000010 | 1)
        mu.emu_start(0x10000000 | 1, 0x10000010)
        val = struct.unpack("<I", bytes(mu.mem_read(0xFC0A8700, 4)))[0]
        self.assertEqual(val, 0x100)


class TestDfeoutO2cRdcw0Replay(unittest.TestCase):
    """Original-code Unicorn replays for O2C RdcW0, RdcW1, and Aif type 3 (E8104)."""

    blob: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        p = _find_avcam_bin()
        if p is None:
            raise unittest.SkipTest("local av-cam.bin not present; skipping raw firmware replay")
        data = p.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != AVCAM_SHA256:
            raise AssertionError(f"unexpected av-cam.bin SHA-256: {digest}")
        cls.blob = data

    def _make_uc(
        self, mmio_pages: Tuple[int, ...] = (0xFC0A0000, 0xFC0A8000, 0xFC0A9000)
    ) -> Tuple[Uc, List[Tuple[str, int, int, int]], List[int]]:
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(STOP_VA, 0x1000)
        mu.mem_write(STOP_VA, b"\x00\xbf" * 8)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(SCRATCH_BASE, SCRATCH_SIZE)
        mu.mem_map(ORIL_BASE, 0x02000000)
        mu.mem_write(ORIL_BASE, self.blob)

        events: List[Tuple[str, int, int, int]] = []
        stub_hits: List[int] = []
        mapped: Set[int] = set()
        for page in mmio_pages:
            base = page & ~0xFFF
            if base not in mapped:
                mu.mem_map(base, 0x1000)
                mapped.add(base)

        if mapped:
            lo = min(mapped)
            hi = max(mapped) + 0x1000

            def _on_mem(uc: Uc, access: int, address: int, size: int, value: int, _ud: object) -> None:
                if (address & ~0xFFF) in mapped:
                    if access == 17:
                        events.append(("W", address, size, value & ((1 << (8 * size)) - 1)))
                    else:
                        cur = int.from_bytes(bytes(uc.mem_read(address, size)), "little")
                        events.append(("R", address, size, cur))

            mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, _on_mem, begin=lo, end=hi - 1)

        oril_end = ORIL_BASE + len(self.blob)

        def _on_code(_uc: Uc, addr: int, _size: int, _ud: object) -> None:
            if addr == STOP_VA:
                return
            if IMPORT_STUB_LO <= addr < IMPORT_STUB_HI or not (ORIL_BASE <= addr < oril_end):
                stub_hits.append(addr)

        mu.hook_add(UC_HOOK_CODE, _on_code)
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_VA | 1)
        return mu, events, stub_hits

    def _u32(self, mu: Uc, va: int) -> int:
        return struct.unpack("<I", bytes(mu.mem_read(va, 4)))[0]

    def _w32(self, mu: Uc, va: int, val: int) -> None:
        mu.mem_write(va, struct.pack("<I", val & 0xFFFFFFFF))

    def _call(
        self,
        mu: Uc,
        fn_va: int,
        r0: int = 0,
        r1: int = 0,
        r2: int = 0,
        r3: int = 0,
        stop: int = STOP_VA,
    ) -> int:
        it_mask = (3 << 25) | (0x3F << 10)
        cpsr = mu.reg_read(UC_ARM_REG_CPSR)
        if cpsr & it_mask:
            mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
        mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        mu.reg_write(UC_ARM_REG_LR, STOP_VA | 1)
        mu.reg_write(UC_ARM_REG_R0, r0)
        mu.reg_write(UC_ARM_REG_R1, r1)
        mu.reg_write(UC_ARM_REG_R2, r2)
        mu.reg_write(UC_ARM_REG_R3, r3)
        mu.emu_start(fn_va | 1, stop, count=8000)
        return mu.reg_read(UC_ARM_REG_R0)

    def test_0xfc0e1000_absent_from_avcam_bin(self) -> None:
        self.assertNotIn(struct.pack("<I", 0xFC0E1000), self.blob)
        self.assertNotIn(struct.pack("<I", 0xFC0E1100), self.blob)

    def test_rdcw0_and_rdcw1_ctors_modes_start_stop_unstubbed(self) -> None:
        mu, events, stub_hits = self._make_uc()
        obj_w0 = SCRATCH_BASE
        obj_w1 = SCRATCH_BASE + 0x100
        cfg_va = SCRATCH_BASE + 0x200

        self._call(mu, 0x63786FB0, obj_w0)
        self._call(mu, 0x63786FD0, obj_w1)
        self.assertEqual(self._u32(mu, obj_w0), 0x644FB0D8)
        self.assertEqual(self._u32(mu, obj_w0 + 4), 0xFC000000)
        self.assertEqual(self._u32(mu, obj_w1), 0x644FB148)
        self.assertEqual(self._u32(mu, obj_w1 + 4), 0xFC000000)

        # RdcW0 vtable[10] (0x63786b80) across modes 0..8
        mode_expectations = {
            0: (0x0, {0xFC0A0504: 0x1C0, 0xFC0A0564: 0x1C0, 0xFC0A8704: 0x1, 0xFC0A8804: 0x1, 0xFC0A8900: 0x1}),
            1: (0x2, {0xFC0A0504: 0x140, 0xFC0A0564: 0x140, 0xFC0A0500: 0x80, 0xFC0A0560: 0x80, 0xFC0A8804: 0x0, 0xFC0A8810: 0x01DF0437, 0xFC0A8800: 0x10000}),
            2: (0x1, {0xFC0A0504: 0x180, 0xFC0A0564: 0x180, 0xFC0A0500: 0x40, 0xFC0A0560: 0x40, 0xFC0A8704: 0x0, 0xFC0A8714: 0xFD1F, 0xFC0A8700: 0x0}),
            3: (0x3, {0xFC0A0504: 0xC0, 0xFC0A0564: 0xC0, 0xFC0A0500: 0x100, 0xFC0A0560: 0x100, 0xFC0A8900: 0x0, 0xFC0A890C: 0x1, 0xFC0A8910: 0x00770437}),
            4: (0x2, {0xFC0A0504: 0x140, 0xFC0A8804: 0x0, 0xFC0A882C: 0x0, 0xFC0A8830: 0x3FFF3FFF}),
            5: (0x2, {0xFC0A0504: 0x140, 0xFC0A8804: 0x0}),
            6: (0x2, {0xFC0A0504: 0x140, 0xFC0A8804: 0x0}),
            7: (0x1, {0xFC0A0504: 0x180, 0xFC0A8704: 0x0, 0xFC0A8700: 0x100, 0xFC0A8734: 0x28A0}),
        }
        for mode, (exp_mode_bits, exp_writes) in mode_expectations.items():
            events.clear()
            mu.mem_write(cfg_va, struct.pack("<III", mode, 1920, 1080))
            self._call(mu, 0x63786B80, obj_w0, cfg_va)
            writes = {addr: val for kind, addr, _sz, val in events if kind == "W"}
            self.assertEqual(self._u32(mu, 0xFC0A8014) & 3, exp_mode_bits)
            for addr, val in exp_writes.items():
                self.assertEqual(writes.get(addr), val, f"mode {mode} addr {addr:#x}")

        # Out-of-range mode 8 -> vtable[11] disables all 3 sub-blocks
        events.clear()
        mu.mem_write(cfg_va, struct.pack("<III", 8, 1920, 1080))
        self._call(mu, 0x63786B80, obj_w0, cfg_va)
        writes = {addr: val for kind, addr, _sz, val in events if kind == "W"}
        self.assertEqual(writes[0xFC0A0504], 0x1C0)
        self.assertEqual(writes[0xFC0A8704], 0x1)

        # RdcW0 vtable[0] (start) and vtable[1] (stop)
        events.clear()
        self._call(mu, 0x63CDA2D4, obj_w0)
        self.assertEqual([(k, a, v) for k, a, _s, v in events], [("W", 0xFC0A8700, 0x100)])

        events.clear()
        self._call(mu, 0x63CD9CBA, obj_w0)
        stop_writes = {a: v for k, a, _s, v in events if k == "W"}
        self.assertEqual(
            stop_writes,
            {
                0xFC0A8704: 0x1,
                0xFC0A8804: 0x1,
                0xFC0A8900: 0x1,
                0xFC0A0504: 0x1C0,
                0xFC0A0564: 0x1C0,
            },
        )

        # RdcW1 vtable[10] mode 7 + vtable[0] + vtable[1]
        events.clear()
        mu.mem_write(cfg_va, struct.pack("<III", 7, 1920, 1080))
        self._call(mu, 0x63786D70, obj_w1, cfg_va)
        self.assertEqual(self._u32(mu, 0xFC0A8018) & 3, 1)
        self.assertEqual(self._u32(mu, 0xFC0A8A00), 0x100)
        self.assertEqual(self._u32(mu, 0xFC0A8A34), 0x28A0)

        events.clear()
        self._call(mu, 0x63CDA314, obj_w1)
        self.assertEqual([(k, a, v) for k, a, _s, v in events], [("W", 0xFC0A8A00, 0x100)])

        events.clear()
        self._call(mu, 0x63CD9CBA, obj_w1)
        w1_stop_writes = {a: v for k, a, _s, v in events if k == "W"}
        self.assertEqual(
            w1_stop_writes,
            {
                0xFC0A8A04: 0x1,
                0xFC0A8B04: 0x1,
                0xFC0A0504: 0xE00,
                0xFC0A0564: 0xE00,
            },
        )
        self.assertEqual(stub_hits, [])

    def test_aif_type3_0xfc0a9200_comparison_unstubbed(self) -> None:
        mu, events, stub_hits = self._make_uc()
        aif3 = SCRATCH_BASE + 0x300
        self._call(mu, 0x637801CC, aif3, 3, 0)
        self.assertEqual(self._u32(mu, aif3), 0x644FAC30)
        self.assertEqual(self._u32(mu, aif3 + 4), 0xFC0A9000)

        events.clear()
        self._call(mu, 0x63CD6B94, aif3)
        self.assertEqual([(k, a, v) for k, a, _s, v in events], [("W", 0xFC0A9000, 0x4), ("W", 0xFC0A9000, 0x2)])

        events.clear()
        self._call(mu, 0x63CD6DA2, aif3)
        w1 = [(k, a, v) for k, a, _s, v in events if k == "W"]
        self.assertEqual(
            w1,
            [("W", 0xFC0A9204, 0x0), ("W", 0xFC0A9200, 0x0), ("W", 0xFC0A9204, 0x40000000)],
        )

        events.clear()
        self._call(mu, 0x637800BC, aif3)
        w2 = [(k, a, v) for k, a, _s, v in events if k == "W"]
        self.assertEqual(w2, [("W", 0xFC0A9200, 0x1)])
        self.assertEqual(stub_hits, [])

    def test_rdcw0_rdcw1_vtable7_status_log_to_logger_entry(self) -> None:
        mu, events, stub_hits = self._make_uc()
        obj_w0 = SCRATCH_BASE
        obj_w1 = SCRATCH_BASE + 0x100
        self._call(mu, 0x63786FB0, obj_w0)
        self._call(mu, 0x63786FD0, obj_w1)
        self._w32(mu, 0xFC0A8014, 0xAB)
        self._w32(mu, 0xFC0A8018, 0xCD)

        events.clear()
        self._call(mu, 0x63786568, obj_w0, stop=LOGGER_VA)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x63EF42A3)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R1), 0x3)
        self.assertEqual([(k, a, v) for k, a, _s, v in events], [("R", 0xFC0A8014, 0xAB)])

        events.clear()
        self._call(mu, 0x63786588, obj_w1, stop=LOGGER_VA)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x63EF42B0)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R1), 0x1)
        self.assertEqual([(k, a, v) for k, a, _s, v in events], [("R", 0xFC0A8018, 0xCD)])
        self.assertEqual(stub_hits, [])
