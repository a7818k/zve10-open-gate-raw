"""Reproduce the two-bank formatter dispatch and receiver register write contracts."""

import struct
import unittest

from tests import test_avcam_s2_s2b_liro_linked_mmio_and_tags as linked

if linked.HAS_DEPS:
    from unicorn import (
        UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
        UC_MEM_READ, UC_MEM_WRITE, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, Uc,
    )
    from unicorn.arm_const import (
        UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
        UC_ARM_REG_SP, UC_CPU_ARM_CORTEX_A9,
    )

ORIL = 0x635C6000
STOP = 0x100000
BUFFER = 0x101000
RECEIVER = 0xFC0F0000

# Entrypoint and byte offset. Each transfers the full incoming word.
DIRECT = (
    (0x6378A6F4, 0x008), (0x6378A700, 0x010), (0x6378A70C, 0x01C),
    (0x6378A718, 0x020), (0x6378A724, 0x024), (0x6378A730, 0x028),
    (0x6378A73C, 0x02C), (0x6378A748, 0x030), (0x6378A754, 0x034),
    (0x6378A760, 0x038), (0x6378A76C, 0x03C), (0x6378A778, 0x040),
    (0x6378A784, 0x044), (0x6378A790, 0x048), (0x6378A79C, 0x04C),
    (0x6378A7A8, 0x050), (0x6378A7B4, 0x054), (0x6378A7C0, 0x058),
    (0x6378A7CC, 0x05C), (0x6378A7D8, 0x060), (0x6378A7E4, 0x064),
    (0x6378A7F0, 0x068), (0x6378A7FC, 0x06C), (0x6378A808, 0x070),
    (0x6378A814, 0x074), (0x6378A82C, 0x084), (0x6378A838, 0x088),
    (0x6378A844, 0x08C), (0x6378A850, 0x090), (0x6378A874, 0x0C4),
    (0x6378A880, 0x0C8), (0x6378A940, 0x14C), (0x6378A94C, 0x150),
    (0x6378A958, 0x154), (0x6378A964, 0x158), (0x6378A970, 0x15C),
    (0x6378A97C, 0x164), (0x6378A988, 0x170), (0x6378A994, 0x174),
    (0x6378A9AC, 0x184), (0x6378A9B8, 0x188), (0x6378A9C4, 0x18C),
    (0x6378A9E8, 0x1C4),
)


@unittest.skipUnless(linked.HAS_DEPS, "requires Unicorn")
class RegisterSetters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        linked.OriginalFirmwareS2bLiroLinkedTests.setUpClass()

    def setUp(self):
        image = linked.OriginalFirmwareS2bLiroLinkedTests.img
        self.mu = mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        # One original code page contains every entry, literal and executed callee.
        page = 0x6378A000
        mu.mem_map(page, 4096, UC_PROT_EXEC | UC_PROT_READ)
        mu.mem_write(page, image[page - ORIL:page - ORIL + 4096])
        mu.mem_map(STOP, 0x3000)
        mu.mem_map(RECEIVER, 4096)
        mu.mem_map(0xFC0A3000, 8192)
        self.events = []
        self.visited = []

        def observe(uc, access, address, width, value, _data):
            if access == UC_MEM_READ:
                value = int.from_bytes(uc.mem_read(address, width), "little")
            self.events.append((uc.reg_read(UC_ARM_REG_PC), access, address, width, value))

        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, observe, begin=0xFC000000, end=0xFFFFFFFF)
        mu.hook_add(UC_HOOK_CODE, lambda uc, va, *_: self.visited.append(va))

    def call(self, entry, arg, pointer=0):
        self.events.clear()
        self.visited.clear()
        self.mu.reg_write(UC_ARM_REG_LR, STOP | 1)
        self.mu.reg_write(UC_ARM_REG_SP, BUFFER + 0x1F00)
        self.mu.reg_write(UC_ARM_REG_R0, arg)
        self.mu.reg_write(UC_ARM_REG_R1, pointer)
        self.mu.emu_start(entry | 1, STOP, count=64)
        self.assertEqual(self.mu.reg_read(UC_ARM_REG_PC), STOP)
        self.assertTrue(all(0x6378A000 <= pc < 0x6378B000 for pc in self.visited))

    def test_receiver_direct_words(self):
        for entry, offset in DIRECT:
            for value in (0xA5963CF0, 0x5A69C30F):
                with self.subTest(entry=hex(entry), value=hex(value)):
                    self.call(entry, value)
                    self.assertEqual(self.events, [(entry + 2, UC_MEM_WRITE, RECEIVER + offset, 4, value)])
                    self.assertEqual(self.mu.mem_read(RECEIVER + offset, 4), struct.pack("<I", value))

    def test_receiver_status_getters(self):
        for entry, offset in (
            (0x6378A820, 0x07C), (0x6378A85C, 0x0B0), (0x6378A868, 0x0B8),
            (0x6378A9A0, 0x17C), (0x6378A9D0, 0x1B0), (0x6378A9DC, 0x1B8),
        ):
            for value in (0xA5963CF0, 0x5A69C30F):
                self.mu.mem_write(RECEIVER + offset, struct.pack("<I", value))
                self.call(entry, 0)
                self.assertEqual(self.events, [(entry + 2, UC_MEM_READ, RECEIVER + offset, 4, value)])
                self.assertEqual(self.mu.reg_read(UC_ARM_REG_R0), value)

    def test_receiver_control_fields(self):
        for entry, read, write, shift, bits in (
            (0x6378A69C, 0x6378A69E, 0x6378A6A4, 24, 2),
            (0x6378A6AC, 0x6378A6AE, 0x6378A6B4, 16, 4),
            (0x6378A6BC, 0x6378A6C0, 0x6378A6C6, 8, 8),
            (0x6378A6D0, 0x6378A6D4, 0x6378A6DA, 0, 8),
        ):
            mask = ((1 << bits) - 1) << shift
            for old in (0, 0xFFFFFFFF, 0xA55A96C3):
                for arg in (0, 0xFFFFFFFF, 0xA5963CF0):
                    self.mu.mem_write(RECEIVER, struct.pack("<I", old))
                    self.call(entry, arg)
                    expected = (old & ~mask) | ((arg << shift) & mask)
                    self.assertEqual(self.events, [
                        (read, UC_MEM_READ, RECEIVER, 4, old),
                        (write, UC_MEM_WRITE, RECEIVER, 4, expected),
                    ])
        for arg in range(8):
            self.call(0x6378A6E4, arg)
            self.assertEqual(self.events, [(0x6378A6EA, UC_MEM_WRITE, RECEIVER + 4, 4, arg & 3)])

    def test_formatter_bank_dispatch(self):
        for bank in (0, 1):
            for first, second, word in ((0x96, 0x3C, 0xDEADBEEF), (0x69, 0xC3, 0x21524110)):
                self.mu.mem_write(BUFFER, struct.pack("<IBB2xI", bank, first, second, word))
                self.call(0x6378A460, 0, BUFFER)
                pcs = (0x6378A41A, 0x6378A432, 0x6378A44A) if bank == 0 else (0x6378A426, 0x6378A43E, 0x6378A456)
                address = 0xFC0A3200 + 0x1000 * bank
                self.assertEqual(self.events, [
                    (pc, UC_MEM_WRITE, address + 4 * index, 4, value)
                    for index, (pc, value) in enumerate(zip(pcs, (first, second, word)))
                ])
