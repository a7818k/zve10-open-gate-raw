"""Unicorn original-code replays for O1A DFE ARM mailbox protocol (E8106).

Proves on original ILCE-6400 v2.00 av-cam.bin bytes (SHA-256 90d515cf..., ORIL
base 0x635c6000) with UC_CPU_ARM_CORTEX_A9 (UC_MODE_THUMB) and stub_hits == []:

1. 0x63d48ebc (mailbox descriptor setup via 0x639ad62c/0x639ad64c) and
   0x63d48dba (base binding [desc+0x0] = [desc+0xc] = 0xFC030000).
2. 0x63d4c0ae (control/status init on 0xFC0300FC + 0xFC0300F4 read-clear) and
   0x63d4c162 (0xFC0300F8 status/ack poll + 0xFC0300F4 timeout read-clear).
3. 0x63d4c1ba (0xFC0300FC bit 16 + 0xFC01E018 = 0x08000000 doorbell + ack 0x00),
   0x63d4c1de (mode 0/1 gate + 0xFC0300FC bit 0 clear returning 1 or 0x63d4c1ba
   fallback returning 0), 0x63d4c258 (bit 20=1, bit 28=0 + 0xFC01E018 doorbell +
   ack 0xFE), and 0x63d4c2de (bit 20=0, bit 28=1 + 0xFC01E018 doorbell + ack 0xFF).
4. 0x63d4c360 / 0x63d4c39a / 0x63d4c3b2 (readers for 0xFC0300F8 / 0xFC0300F0 /
   0xFC0300EC).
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


class TestSyntheticDfeMailbox(unittest.TestCase):
    """Offline CI check verifying Cortex-A9 Thumb-2 mailbox poll and doorbell without av-cam.bin."""

    def test_synthetic_mailbox_doorbell_and_ack_poll(self) -> None:
        # ldr r0, =0xFC0300F8; ldr r1, =0xFC01E018; mov.w r2, #0x08000000; str r2, [r1];
        # ldr r3, [r0]; tst r3, #0x30; bne err; ubfx r0, r3, #8, #8; bx lr; err: movs r0, #0; bx lr
        code = bytes.fromhex(
            "0648"  # ldr r0, [pc, #24] (0x1000001c -> 0xFC0300F8)
            "0749"  # ldr r1, [pc, #28] (0x10000020 -> 0xFC01E018)
            "4ff00062"  # mov.w r2, #0x08000000
            "0a60"  # str r2, [r1]
            "0368"  # ldr r3, [r0]
            "13f0300f"  # tst.w r3, #0x30
            "02d1"  # bne err
            "c3f30720"  # ubfx r0, r3, #8, #8
            "7047"  # bx lr
            "0020"  # movs r0, #0
            "7047"  # bx lr
            "f80003fc"  # 0xFC0300F8
            "18e001fc"  # 0xFC01E018
        )
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(0x10000000, 0x1000)
        mu.mem_map(0xFC01E000, 0x1000)
        mu.mem_map(0xFC030000, 0x1000)
        mu.mem_write(0x10000000, code)

        for status_word, expected_ack in ((0x0000FE00, 0xFE), (0x0000FF00, 0xFF), (0x0000FE10, 0x00)):
            mu.mem_write(0xFC01E018, b"\x00\x00\x00\x00")
            mu.mem_write(0xFC0300F8, struct.pack("<I", status_word))
            mu.reg_write(UC_ARM_REG_LR, 0x10000040 | 1)
            mu.emu_start(0x10000000 | 1, 0x10000040)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), expected_ack)
            doorbell = struct.unpack("<I", bytes(mu.mem_read(0xFC01E018, 4)))[0]
            self.assertEqual(doorbell, 0x08000000)


class TestDfeoutO1aMailboxReplay(unittest.TestCase):
    """Original-code Unicorn replays for O1A DFE ARM mailbox protocol (E8106)."""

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
            0xFC01E000,
            0xFC030000,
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
        count: int = 20000,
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
        mu.emu_start(fn_va | 1, stop, count=count)
        return mu.reg_read(UC_ARM_REG_R0)

    def _setup_desc(self, mu: Uc, desc: int) -> None:
        mu.mem_write(desc, b"\xff" * 0x50)
        ret = self._call(mu, 0x63D48EBC, desc)
        self.assertEqual(ret, desc)
        self._call(mu, 0x63D48DBA, desc + 4)
        self._call(mu, 0x63D48DBA, desc + 0x1C)

    def test_descriptor_setup_0x63d48ebc_and_bind_0x63d48dba(self) -> None:
        mu, events, stub_hits = self._make_uc()
        desc = SCRATCH_BASE + 0x100
        mu.mem_write(desc, b"\xaa" * 0x50)

        ret = self._call(mu, 0x63D48EBC, desc)
        self.assertEqual(ret, desc)
        self.assertEqual(self._u32(mu, desc + 0x00), 0)
        self.assertEqual(self._u32(mu, desc + 0x04), 0)
        self.assertEqual(self._u32(mu, desc + 0x10), 0xFC030000)
        self.assertEqual(self._u32(mu, desc + 0x18), 0xFC030000)
        self.assertEqual(self._u32(mu, desc + 0x1C), 0)
        self.assertEqual(self._u32(mu, desc + 0x28), 0xFC030000)
        for off in range(0x34, 0x50, 4):
            self.assertEqual(self._u32(mu, desc + off), 0)

        self._call(mu, 0x63D48DBA, desc + 4)
        self._call(mu, 0x63D48DBA, desc + 0x1C)
        self.assertEqual(self._u32(mu, desc + 0x04), 0xFC030000)
        self.assertEqual(self._u32(mu, desc + 0x1C), 0xFC030000)
        self.assertEqual(events, [])
        self.assertEqual(stub_hits, [])

    def test_mailbox_init_0x63d4c0ae_and_poll_0x63d4c162(self) -> None:
        mu, events, stub_hits = self._make_uc()
        desc = SCRATCH_BASE + 0x100
        out_f4 = SCRATCH_BASE + 0x200
        out_f8 = SCRATCH_BASE + 0x204
        self._setup_desc(mu, desc)

        # 0x63d4c0ae: read 0xFC0300FC, 0xFC0300F8, read-clear 0xFC0300F4 -> write 0xFC0300FC
        self._w32(mu, 0xFC0300FC, 0x00000000)
        self._w32(mu, 0xFC0300F8, 0x05000000)
        self._w32(mu, 0xFC0300F4, 0xCAFEBABE)
        events.clear()
        ret = self._call(mu, 0x63D4C0AE, desc, 1, 1, 0, stack_args=(out_f4, out_f8))
        self.assertEqual(ret, 0)
        self.assertEqual(self._u32(mu, out_f4), 0xCAFEBABE)
        self.assertEqual(self._u32(mu, out_f8), 0x05000000)
        self.assertEqual(self._u32(mu, 0xFC0300F4), 0)
        self.assertEqual(self._u32(mu, desc + 0x4C), 0x05)
        self.assertEqual(self._u32(mu, 0xFC0300FC), 0x01001011)
        self.assertEqual(
            [(k, a, v) for k, a, _s, v in events],
            [
                ("R", 0xFC0300FC, 0x00000000),
                ("R", 0xFC0300F8, 0x05000000),
                ("R", 0xFC0300F4, 0xCAFEBABE),
                ("W", 0xFC0300F4, 0x00000000),
                ("W", 0xFC0300FC, 0x01001011),
            ],
        )

        # Repeated 0x63d4c0ae with bit0=1 and matching [desc+0x4c] returns 5 without writing 0xFC0300FC
        events.clear()
        ret_dup = self._call(mu, 0x63D4C0AE, desc, 1, 1, 0, stack_args=(out_f4, out_f8))
        self.assertEqual(ret_dup, 5)
        self.assertNotIn("W", [k for k, a, _s, _v in events if a == 0xFC0300FC])

        # 0x63d4c162 match path: expected_ack = 0xAB
        events.clear()
        self._w32(mu, 0xFC0300F8, 0x0000AB00)
        ret_ok = self._call(mu, 0x63D4C162, desc, 0xAB, out_f4, out_f8)
        self.assertEqual(ret_ok, 1)
        self.assertEqual([(k, a, v) for k, a, _s, v in events], [("R", 0xFC0300F8, 0x0000AB00)])

        # 0x63d4c162 timeout path: 0x3e8 polls + final 0xFC0300F8 read + 0xFC0300F4 read-clear
        events.clear()
        self._w32(mu, 0xFC0300F8, 0x0000CD10)
        self._w32(mu, 0xFC0300F4, 0x12345678)
        ret_to = self._call(mu, 0x63D4C162, desc, 0xAB, out_f4, out_f8, count=100000)
        self.assertEqual(ret_to, 0)
        self.assertEqual(self._u32(mu, out_f4), 0x12345678)
        self.assertEqual(self._u32(mu, out_f8), 0x0000CD10)
        self.assertEqual(self._u32(mu, 0xFC0300F4), 0)
        f8_reads = [e for e in events if e[0] == "R" and e[1] == 0xFC0300F8]
        self.assertEqual(len(f8_reads), 0x3E8 + 1)
        self.assertEqual(stub_hits, [])

    def test_mailbox_doorbell_0x63d4c1ba_and_handshakes_0x63d4c258_0x63d4c2de(self) -> None:
        mu, events, stub_hits = self._make_uc()
        desc = SCRATCH_BASE + 0x100
        out_f4 = SCRATCH_BASE + 0x200
        out_f8 = SCRATCH_BASE + 0x204
        self._setup_desc(mu, desc)

        # 1. 0x63d4c1ba: set 0xFC0300FC bit 16, write 0xFC01E018 = 0x08000000, poll 0xFC0300F8 for ack 0x00
        self._w32(mu, 0xFC0300FC, 0x00000001)
        self._w32(mu, 0xFC0300F8, 0x00000000)
        self._w32(mu, 0xFC01E018, 0)
        events.clear()
        ret = self._call(mu, 0x63D4C1BA, desc, out_f4, out_f8)
        self.assertEqual(ret, 1)
        self.assertEqual(self._u32(mu, 0xFC0300FC), 0x00010001)
        self.assertEqual(self._u32(mu, 0xFC01E018), 0x08000000)
        self.assertEqual(
            [(k, a, v) for k, a, _s, v in events],
            [
                ("R", 0xFC0300FC, 0x00000001),
                ("W", 0xFC0300FC, 0x00010001),
                ("W", 0xFC01E018, 0x08000000),
                ("R", 0xFC0300F8, 0x00000000),
            ],
        )

        # 2. 0x63d4c258: bit 20=1, bit 28=0, 0xFC01E018 = 0x08000000, poll 0xFC0300F8 for ack 0xFE
        self._w32(mu, 0xFC0300FC, 0x10010001)
        self._w32(mu, 0xFC0300F8, 0x0000FE00)
        self._w32(mu, 0xFC0300F4, 0xBEEF0001)
        self._w32(mu, 0xFC01E018, 0)
        events.clear()
        ret = self._call(mu, 0x63D4C258, desc, out_f4, out_f8)
        self.assertEqual(ret, 1)
        self.assertEqual(self._u32(mu, out_f4), 0xBEEF0001)
        self.assertEqual(self._u32(mu, out_f8), 0x0000FE00)
        self.assertEqual(self._u32(mu, 0xFC0300FC), 0x00100000)
        self.assertEqual(self._u32(mu, 0xFC01E018), 0x08000000)
        self.assertEqual(
            [(k, a, v) for k, a, _s, v in events],
            [
                ("R", 0xFC0300FC, 0x10010001),
                ("R", 0xFC0300F8, 0x0000FE00),
                ("R", 0xFC0300F4, 0xBEEF0001),
                ("W", 0xFC0300F4, 0x00000000),
                ("W", 0xFC0300FC, 0x10100000),
                ("R", 0xFC0300FC, 0x10100000),
                ("W", 0xFC0300FC, 0x00100000),
                ("W", 0xFC01E018, 0x08000000),
                ("R", 0xFC0300F8, 0x0000FE00),
            ],
        )

        # 3. 0x63d4c2de: bit 20=0, bit 28=1, 0xFC01E018 = 0x08000000, poll 0xFC0300F8 for ack 0xFF
        self._w32(mu, 0xFC0300FC, 0x00110001)
        self._w32(mu, 0xFC0300F8, 0x0000FF00)
        self._w32(mu, 0xFC0300F4, 0xBEEF0002)
        self._w32(mu, 0xFC01E018, 0)
        events.clear()
        ret = self._call(mu, 0x63D4C2DE, desc, out_f4, out_f8)
        self.assertEqual(ret, 1)
        self.assertEqual(self._u32(mu, out_f4), 0xBEEF0002)
        self.assertEqual(self._u32(mu, out_f8), 0x0000FF00)
        self.assertEqual(self._u32(mu, 0xFC0300FC), 0x10000000)
        self.assertEqual(self._u32(mu, 0xFC01E018), 0x08000000)
        self.assertEqual(
            [(k, a, v) for k, a, _s, v in events],
            [
                ("R", 0xFC0300FC, 0x00110001),
                ("R", 0xFC0300F8, 0x0000FF00),
                ("R", 0xFC0300F4, 0xBEEF0002),
                ("W", 0xFC0300F4, 0x00000000),
                ("W", 0xFC0300FC, 0x00000000),
                ("R", 0xFC0300FC, 0x00000000),
                ("W", 0xFC0300FC, 0x10000000),
                ("W", 0xFC01E018, 0x08000000),
                ("R", 0xFC0300F8, 0x0000FF00),
            ],
        )
        self.assertEqual(stub_hits, [])

    def test_mailbox_mode_gate_0x63d4c1de(self) -> None:
        mu, events, stub_hits = self._make_uc()
        desc = SCRATCH_BASE + 0x100
        out_f4 = SCRATCH_BASE + 0x200
        out_f8 = SCRATCH_BASE + 0x204
        self._setup_desc(mu, desc)

        # 1. Bit-0-clear return 1 path (mode == 0, F8 & 0x10 == 0, FC bit 4 == 0)
        self._w32(mu, 0xFC0300FC, 0x00000001)
        self._w32(mu, 0xFC0300F8, 0x00000000)
        self._w32(mu, 0xFC0300F4, 0xCAFE0001)
        self._w32(mu, 0xFC01E018, 0)
        events.clear()
        ret = self._call(mu, 0x63D4C1DE, desc, 0, out_f4, out_f8)
        self.assertEqual(ret, 1)
        self.assertEqual(self._u32(mu, out_f4), 0xCAFE0001)
        self.assertEqual(self._u32(mu, out_f8), 0x00000000)
        self.assertEqual(self._u32(mu, 0xFC0300F4), 0)
        self.assertEqual(self._u32(mu, 0xFC0300FC), 0x00000000)
        self.assertEqual(self._u32(mu, 0xFC01E018), 0)
        self.assertEqual(
            [(k, a, v) for k, a, _s, v in events],
            [
                ("R", 0xFC0300FC, 0x00000001),
                ("R", 0xFC0300F8, 0x00000000),
                ("R", 0xFC0300F4, 0xCAFE0001),
                ("W", 0xFC0300F4, 0x00000000),
                ("R", 0xFC0300FC, 0x00000001),
                ("W", 0xFC0300FC, 0x00000000),
            ],
        )

        # 2. Bit-0-clear return 1 path (mode == 1, F8 & 0x20 == 0, FC bit 4 == 1)
        self._w32(mu, 0xFC0300FC, 0x00000011)
        self._w32(mu, 0xFC0300F8, 0x00000000)
        self._w32(mu, 0xFC0300F4, 0xCAFE0002)
        events.clear()
        ret_m1 = self._call(mu, 0x63D4C1DE, desc, 1, out_f4, out_f8)
        self.assertEqual(ret_m1, 1)
        self.assertEqual(self._u32(mu, out_f4), 0xCAFE0002)
        self.assertEqual(self._u32(mu, out_f8), 0x00000000)
        self.assertEqual(self._u32(mu, 0xFC0300FC), 0x00000010)

        # 3. 0x63d4c1ba fallback return 0 path (mode == 0 with F8 & 0x10 != 0)
        self._w32(mu, 0xFC0300FC, 0x00000001)
        self._w32(mu, 0xFC0300F8, 0x00000010)
        self._w32(mu, 0xFC0300F4, 0xBEEF0003)
        self._w32(mu, 0xFC01E018, 0)
        events.clear()
        ret_fb = self._call(mu, 0x63D4C1DE, desc, 0, out_f4, out_f8, count=100000)
        self.assertEqual(ret_fb, 0)
        # 0x63d4c162 times out (F8 & 0x30 != 0) and re-read-clears 0xFC0300F4 (now 0) into *out_f4
        self.assertEqual(self._u32(mu, out_f4), 0)
        self.assertEqual(self._u32(mu, out_f8), 0x00000010)
        self.assertEqual(self._u32(mu, 0xFC0300F4), 0)
        self.assertEqual(self._u32(mu, 0xFC0300FC), 0x00010001)
        self.assertEqual(self._u32(mu, 0xFC01E018), 0x08000000)
        self.assertIn(("W", 0xFC01E018, 0x08000000), [(k, a, v) for k, a, _s, v in events])

        # 4. 0x63d4c1ba fallback return 0 path (mode outside 0/1 -> immediate ack 0x00)
        self._w32(mu, 0xFC0300FC, 0x00000001)
        self._w32(mu, 0xFC0300F8, 0x00000000)
        self._w32(mu, 0xFC0300F4, 0xBEEF0004)
        self._w32(mu, 0xFC01E018, 0)
        events.clear()
        ret_fb2 = self._call(mu, 0x63D4C1DE, desc, 2, out_f4, out_f8)
        self.assertEqual(ret_fb2, 0)
        self.assertEqual(self._u32(mu, out_f4), 0xBEEF0004)
        self.assertEqual(self._u32(mu, out_f8), 0x00000000)
        self.assertEqual(self._u32(mu, 0xFC0300FC), 0x00010001)
        self.assertEqual(self._u32(mu, 0xFC01E018), 0x08000000)
        self.assertEqual(stub_hits, [])

    def test_mailbox_readers_0x63d4c360_0x63d4c39a_0x63d4c3b2(self) -> None:
        mu, events, stub_hits = self._make_uc()
        desc = SCRATCH_BASE + 0x100
        self._setup_desc(mu, desc)

        self._w32(mu, 0xFC0300F8, 0x00000020)
        self._w32(mu, 0xFC0300F0, 0xAABBCCDD)
        self._w32(mu, 0xFC0300EC, 0x11223344)

        # Null-callback pure read paths
        events.clear()
        self._call(mu, 0x63D4C360, desc)
        self._call(mu, 0x63D4C39A, desc)
        self._call(mu, 0x63D4C3B2, desc)
        self.assertEqual(
            [(k, a, v) for k, a, _s, v in events],
            [
                ("R", 0xFC0300F8, 0x00000020),
                ("R", 0xFC0300F0, 0xAABBCCDD),
                ("R", 0xFC0300EC, 0x11223344),
            ],
        )

        # Callback dispatch paths stopping at STOP_VA (stub_hits == [])
        self._w32(mu, desc + 0x34, 0x101)
        self._w32(mu, desc + 0x38, 0x102)
        self._w32(mu, desc + 0x3C, 0x103)
        self._w32(mu, desc + 0x40, STOP_VA | 1)
        self._w32(mu, desc + 0x44, STOP_VA | 1)
        self._w32(mu, desc + 0x48, STOP_VA | 1)

        for f8_val, expected_status in ((0x10, 0), (0x20, 1), (0x00, 0x80)):
            self._w32(mu, 0xFC0300F8, f8_val)
            self._call(mu, 0x63D4C360, desc, stop=STOP_VA)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), STOP_VA)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x101)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R1), expected_status)

        self._call(mu, 0x63D4C39A, desc, stop=STOP_VA)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), STOP_VA)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x102)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R1), 0xAABBCCDD)

        self._call(mu, 0x63D4C3B2, desc, stop=STOP_VA)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), STOP_VA)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x103)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R1), 0x11223344)
        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
