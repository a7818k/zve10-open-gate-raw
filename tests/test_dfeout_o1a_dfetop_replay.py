"""Unicorn original-code replays for O1A DfeTop 17-code ISR, VIC, and status (E8105).

Proves on original ILCE-6400 v2.00 av-cam.bin bytes (SHA-256 90d515cf..., ORIL
base 0x635c6000) with UC_CPU_ARM_CORTEX_A9 (UC_MODE_THUMB):

1. 0x6377dc08 (17-code DFE top ISR, GIC IRQ 0x85 = 133) across all 16 tbb codes
   (0xFC01FF00 = 0..15, callback table 0x641e3658 zeroed) with stub_hits == [],
   verifying MMIO status reads/clears and VIC ack 0xFC01FF00 = 1; plus
   0xFC01FF00 = 16 stopping at logger 0x6393ff0c (r0 = 0x63ef2287, r1 = 0).
2. 0x6377d9f0(code, cb) across codes 0..15 and 0x6377daae(0) with stub_hits == [],
   verifying all 19 VIC registers on 0xFC01F000 (0xFC01F010, 0xFC01F014,
   0xFC01F01C, and 0xFC01F110..0xFC01F17C).
3. 0x63788cf0 (DFE SRAM bank 0/1 0xFC040000/0xFC060000), 0x639ad62c/0x639ad64c
   (0xFC030000 base-store ctors), 0x6378236c/0x63cd84b2 (0xFC0A0014/020/02C
   W1C status helpers), and 0x6378059c/0x6378621c (bof bit-0 readers on
   0xFC0A112C/0xFC0AD64C) with stub_hits == [].
4. 0x63782130 (pre-lock 0xFC021000..0xFC021014 with stub_hits == [], stopping at
   0x635dcfa4 with r0 = 0x29; invalid mode stopping at logger 0x6393ff0c with
   r0 = 0x63ef2ef3), 0x63780ed4 (stopping at 0x635dd340), and 0x63780910
   (stopping at blx r3).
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
    UC_ARM_REG_PC,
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


class TestSyntheticDfeTopIsr(unittest.TestCase):
    """Offline CI check verifying Cortex-A9 Thumb-2 tbb dispatch and 0xFC01FF00 ack without av-cam.bin."""

    def test_synthetic_tbb_dispatch_and_vic_ack(self) -> None:
        # ldr r1, =0xFC01FF00; ldr r0, [r1]; cmp r0, #1; bhi err; tbb [pc, r0];
        # .byte 0x01, 0x02; movs r2, #0x10; b ack; movs r2, #0x20; b ack; err: movs r2, #0xff;
        # ack: movs r0, #1; str r0, [r1]; mov r0, r2; bx lr
        code = bytes.fromhex(
            "0749"  # ldr r1, [pc, #28] (0x10000020)
            "0868"  # ldr r0, [r1]
            "0128"  # cmp r0, #1
            "06d8"  # bhi +12 -> 0x10000016
            "dfe800f0"  # tbb [pc, r0]
            "0103"  # table[0]=1 (+2 -> 0x1000000e), table[1]=3 (+6 -> 0x10000012)
            "1022"  # movs r2, #0x10
            "02e0"  # b ack (0x10000018)
            "2022"  # movs r2, #0x20
            "00e0"  # b ack (0x10000018)
            "ff22"  # movs r2, #0xff (0x10000016)
            "0120"  # movs r0, #1 (0x10000018)
            "0860"  # str r0, [r1]
            "1046"  # mov r0, r2
            "7047"  # bx lr
            "00ff01fc"  # .word 0xFC01FF00
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(0x10000000, 0x1000)
        mu.mem_map(0xFC01F000, 0x1000)
        mu.mem_write(0x10000000, code)
        for pending, expected_r2 in ((0, 0x10), (1, 0x20), (2, 0xFF)):
            mu.mem_write(0xFC01FF00, struct.pack("<I", pending))
            mu.reg_write(UC_ARM_REG_LR, 0x10000040 | 1)
            mu.emu_start(0x10000000 | 1, 0x10000040)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), expected_r2)
            ack = struct.unpack("<I", bytes(mu.mem_read(0xFC01FF00, 4)))[0]
            self.assertEqual(ack, 1)


class TestDfeoutO1aDfetopReplay(unittest.TestCase):
    """Original-code Unicorn replays for O1A DfeTop ISR, VIC, SRAM, and status (E8105)."""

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
        self,
        mmio_pages: Tuple[int, ...] = (
            0xFC01D000,
            0xFC01F000,
            0xFC021000,
            0xFC02B000,
            0xFC030000,
            0xFC040000,
            0xFC060000,
            0xFC080000,
            0xFC098000,
            0xFC0A0000,
            0xFC0A1000,
            0xFC0AD000,
        ),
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
            stub_hits.append(addr)

        mu.hook_add(UC_HOOK_CODE, _on_code, begin=IMPORT_STUB_LO, end=IMPORT_STUB_HI - 1)
        mu.hook_add(UC_HOOK_CODE, _on_code, begin=0, end=ORIL_BASE - 1)
        mu.hook_add(UC_HOOK_CODE, _on_code, begin=oril_end, end=0xFFFFFFFF)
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
        stack_args: Tuple[int, ...] = (),
        stop: int = STOP_VA,
    ) -> int:
        it_mask = (3 << 25) | (0x3F << 10)
        cpsr = mu.reg_read(UC_ARM_REG_CPSR)
        if cpsr & it_mask:
            mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
        sp = STACK_TOP - 4 * len(stack_args)
        for idx, val in enumerate(stack_args):
            self._w32(mu, sp + 4 * idx, val)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, STOP_VA | 1)
        mu.reg_write(UC_ARM_REG_R0, r0)
        mu.reg_write(UC_ARM_REG_R1, r1)
        mu.reg_write(UC_ARM_REG_R2, r2)
        mu.reg_write(UC_ARM_REG_R3, r3)
        mu.emu_start(fn_va | 1, stop, count=20000)
        return mu.reg_read(UC_ARM_REG_R0)

    def test_dfetop_isr_0x6377dc08_all_17_codes(self) -> None:
        mu, events, stub_hits = self._make_uc()
        # Ensure callback table 0x641e3658[0..15] is zeroed
        mu.mem_write(0x641E3658, b"\x00" * (16 * 4))

        for code in range(16):
            events.clear()
            self._w32(mu, 0xFC01FF00, code)
            if code == 2:
                self._w32(mu, 0xFC098904, 0x1)
            elif code == 3:
                self._w32(mu, 0xFC02BC04, 0x1)
            elif 4 <= code <= 8:
                self._w32(mu, 0xFC01D014 + (code - 4) * 0x10, 0x70001)
            elif code in (9, 15):
                self._w32(mu, 0xFC01F018, 0x84000000)
            elif code == 13:
                self._w32(mu, 0xFC080104, 0x55)
            elif code == 14:
                self._w32(mu, 0xFC080110, 0xAA)

            self._call(mu, 0x6377DC08)
            self.assertEqual(stub_hits, [], f"unexpected stub hit on ISR code {code}")
            self.assertEqual(events[0], ("R", 0xFC01FF00, 4, code))
            self.assertEqual(events[-1], ("W", 0xFC01FF00, 4, 1))

            rw = [(k, a, v) for k, a, _s, v in events]
            if code == 2:
                self.assertIn(("R", 0xFC098904, 0x1), rw)
                self.assertIn(("W", 0xFC098904, 0x1), rw)
            elif code == 3:
                self.assertIn(("R", 0xFC02BC04, 0x1), rw)
                self.assertIn(("W", 0xFC02BC04, 0x1), rw)
            elif 4 <= code <= 8:
                reg = 0xFC01D014 + (code - 4) * 0x10
                self.assertIn(("R", reg, 0x70001), rw)
                self.assertIn(("W", reg, 0x1), rw)
            elif code == 9:
                self.assertIn(("R", 0xFC01F018, 0x84000000), rw)
                self.assertIn(("W", 0xFC01F01C, 0x04000000), rw)
            elif code == 13:
                self.assertIn(("R", 0xFC080104, 0x55), rw)
                self.assertIn(("W", 0xFC080104, 0x55), rw)
            elif code == 14:
                self.assertIn(("R", 0xFC080110, 0xAA), rw)
                self.assertIn(("W", 0xFC080110, 0xAA), rw)
            elif code == 15:
                self.assertIn(("R", 0xFC01F018, 0x84000000), rw)
                self.assertIn(("W", 0xFC01F01C, 0x80000000), rw)

        # 17th case: code 16 (> 0xf) stops at logger 0x6393ff0c with r0 = 0x63ef2287, r1 = 0
        events.clear()
        self._w32(mu, 0xFC01FF00, 16)
        self._call(mu, 0x6377DC08, stop=LOGGER_VA)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), LOGGER_VA)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x63EF2287)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R1), 0)
        self.assertEqual(stub_hits, [])

    def test_vic_register_0x6377d9f0_and_unregister_0x6377daae_unstubbed(self) -> None:
        mu, events, stub_hits = self._make_uc()
        mu.mem_write(0x641E3658, b"\x00" * (16 * 4))

        expected_vic = {
            0: (0xFC01F148, 0x00040000),
            1: (0xFC01F14C, 0x00080000),
            2: (0xFC01F154, 0x00200000),
            3: (0xFC01F158, 0x00400000),
            4: (0xFC01F110, 0x00000010),
            5: (0xFC01F114, 0x00000020),
            6: (0xFC01F118, 0x00000040),
            7: (0xFC01F11C, 0x00000080),
            8: (0xFC01F138, 0x00004000),
            9: (0xFC01F168, 0x04000000),
            10: (0xFC01F15C, 0x00800000),
            11: (0xFC01F160, 0x01000000),
            12: (0xFC01F164, 0x02000000),
            13: (0xFC01F140, 0x00010000),
            14: (0xFC01F144, 0x00020000),
            15: (0xFC01F17C, 0x80000000),
        }

        for code, (slot_reg, en_bit) in expected_vic.items():
            events.clear()
            cb = 0x63780001 + code * 2
            ret = self._call(mu, 0x6377D9F0, code, cb)
            self.assertEqual(ret, 0)
            self.assertEqual(self._u32(mu, 0x641E3658 + 4 * code), cb)
            writes = [(a, v) for k, a, _s, v in events if k == "W"]
            self.assertIn((slot_reg, code), writes)
            self.assertIn((0xFC01F010, en_bit), writes)
            if code == 9:
                self.assertIn((0xFC01F01C, 0x04000000), writes)

        # Unregister code 0 via 0x6377daae(0) -> writes 0xFC01F148 = 0 and 0xFC01F014 = 0x40000
        events.clear()
        ret = self._call(mu, 0x6377DAAE, 0)
        self.assertEqual(ret, 0)
        self.assertEqual(self._u32(mu, 0x641E3658), 0)
        self.assertEqual(
            [(k, a, v) for k, a, _s, v in events if k == "W"],
            [("W", 0xFC01F148, 0x0), ("W", 0xFC01F014, 0x00040000)],
        )
        self.assertEqual(stub_hits, [])

    def test_o1a_leaf_sram_mailbox_and_dfetop_status_unstubbed(self) -> None:
        # 0x63788cf0 uses `itt ls; strls r1, [r5], #4`; run on a Uc without mem-write hook on SRAM
        # (still keeping UC_HOOK_CODE on stubs/non-ORIL) and verify SRAM contents directly.
        mu_sram, _ev_sram, sh_sram = self._make_uc(mmio_pages=())
        mu_sram.mem_map(0xFC040000, 0x1000)
        mu_sram.mem_map(0xFC060000, 0x1000)
        in_arr = SCRATCH_BASE + 0x100
        out_ptr = SCRATCH_BASE + 0x200
        mu_sram.mem_write(in_arr, struct.pack("<II", (1 << 16) | (2 << 4), (5 << 16) | (2 << 4)))

        # 0x63788cf0 -> DFE SRAM bank 0 (0xFC040000) and bank 1 (0xFC060000)
        ret0 = self._call(mu_sram, 0x63788CF0, 0, out_ptr, in_arr, 2, stack_args=(0, 0, 0x00200010, 0, 0, 0x100))
        self.assertEqual(ret0, 8)
        self.assertEqual(self._u32(mu_sram, out_ptr), 0xFF040100)
        self.assertEqual(self._u32(mu_sram, 0xFC040100), 0x10020)
        self.assertEqual(self._u32(mu_sram, 0xFC040104), 0x50020)

        ret1 = self._call(mu_sram, 0x63788CF0, 0, out_ptr, in_arr, 2, stack_args=(1, 0, 0x00200010, 0, 0, 0x200))
        self.assertEqual(ret1, 8)
        self.assertEqual(self._u32(mu_sram, out_ptr), 0xFF060200)
        self.assertEqual(self._u32(mu_sram, 0xFC060200), 0x10020)
        self.assertEqual(self._u32(mu_sram, 0xFC060204), 0x50020)
        self.assertEqual(sh_sram, [])

        mu, events, stub_hits = self._make_uc()

        # 0x639ad62c and 0x639ad64c (0xFC030000 base-store ctors)
        obj1 = SCRATCH_BASE + 0x300
        obj2 = SCRATCH_BASE + 0x340
        self.assertEqual(self._call(mu, 0x639AD62C, obj1), obj1)
        self.assertEqual(self._call(mu, 0x639AD64C, obj2), obj2)

        # 0x6378236c (ISR code 10 helper: 0xFC0A002C & 0xFC0A0014) and 0x63cd84b2 (code 11: 0xFC0A0020)
        self._w32(mu, 0xFC0A0014, 0x123)
        self._w32(mu, 0xFC0A002C, 0x456)
        events.clear()
        self._call(mu, 0x6378236C, 0xFC0A0000)
        self.assertEqual(
            [(k, a, v) for k, a, _s, v in events],
            [
                ("R", 0xFC0A002C, 0x456),
                ("R", 0xFC0A0014, 0x123),
                ("W", 0xFC0A0014, 0x123),
                ("W", 0xFC0A002C, 0x456),
            ],
        )

        self._w32(mu, 0xFC0A0020, 0x789)
        events.clear()
        self._call(mu, 0x63CD84B2)
        self.assertEqual(
            [(k, a, v) for k, a, _s, v in events],
            [("R", 0xFC0A0020, 0x789), ("W", 0xFC0A0020, 0x789)],
        )

        # bof bit-0 readers: 0x6378059c (0xFC0A112C) and 0x6378621c (0xFC0AD64C)
        self._w32(mu, 0xFC0A112C, 0x3)
        self._w32(mu, 0xFC0AD64C, 0x5)
        self.assertEqual(self._call(mu, 0x6378059C, 0xFC000000), 1)
        self.assertEqual(self._call(mu, 0x6378621C, 0xFC000000), 1)
        self.assertEqual(stub_hits, [])

    def test_o1a_stopped_functions_0x63782130_0x63780ed4_0x63780910(self) -> None:
        # 1. 0x63782130(0x48) runs pre-lock 0xFC021000..0xFC021014 with stub_hits == [] and stops at 0x635dcfa4
        mu, events, stub_hits = self._make_uc()
        self._w32(mu, 0xFC021050, 1)
        self._w32(mu, 0xFC021054, 1)
        self._w32(mu, 0xFC021058, 1)
        self._call(mu, 0x63782130, 0x48, stop=0x635DCFA4)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x635DCFA4)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x29)
        self.assertEqual(stub_hits, [])
        writes = [(a, v) for k, a, _s, v in events if k == "W"]
        self.assertIn((0xFC021000, 0x111), writes)
        self.assertIn((0xFC021014, 0x111), writes)

        # 0x63782130(0) hits logger 0x6393ff0c with r0 = 0x63ef2ef3
        mu2, _ev2, sh2 = self._make_uc()
        self._w32(mu2, 0xFC021050, 1)
        self._w32(mu2, 0xFC021054, 1)
        self._w32(mu2, 0xFC021058, 1)
        self._call(mu2, 0x63782130, 0, stop=LOGGER_VA)
        self.assertEqual(mu2.reg_read(UC_ARM_REG_PC), LOGGER_VA)
        self.assertEqual(mu2.reg_read(UC_ARM_REG_R0), 0x63EF2EF3)
        self.assertEqual(sh2, [])

        # 2. 0x63780ed4 stops at import stub 0x635dd340
        mu3, _ev3, sh3 = self._make_uc()
        self._call(mu3, 0x63780ED4, SCRATCH_BASE, stop=0x635DD340)
        self.assertEqual(mu3.reg_read(UC_ARM_REG_PC), 0x635DD340)
        self.assertEqual(sh3, [])

        # 3. 0x63780910 stops at vtable[6] indirect call (STOP_VA)
        mu4, _ev4, sh4 = self._make_uc()
        vt = SCRATCH_BASE + 0x500
        obj = SCRATCH_BASE + 0x600
        mu4.mem_write(vt, struct.pack("<8I", *([STOP_VA | 1] * 8)))
        mu4.mem_write(obj, struct.pack("<III", vt, 0xFC000000, 3))
        self._call(mu4, 0x63780910, obj, stop=STOP_VA)
        self.assertEqual(mu4.reg_read(UC_ARM_REG_PC), STOP_VA)
        self.assertEqual(sh4, [])
