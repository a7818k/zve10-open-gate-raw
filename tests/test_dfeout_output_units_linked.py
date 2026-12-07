"""E8126. Original OutSgc and TrsSgc accessors in the linked ILCE-6400 image."""

import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MEM_READ as R, UC_MEM_WRITE as W
from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests import test_dfeout_o2b_outsgc_mwrap_replay as out
from tests import test_dfeout_o2b_trssgc_replay as trs


class OutputUnits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def setUp(self):
        self.machine = banks.DriverBanks()
        self.machine.setUp()
        self.vm = self.machine.vm
        self.obj = self.machine.scratch + 0x1000
        self.arg = self.obj + 0x100
        self.vm.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xF00000)
        self.vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
        self.logs = []
        self.reads = set()

        def log(uc, _pc, _size, _):
            self.logs.append(tuple(uc.reg_read(reg) for reg in
                                   (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1,
                                    arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)))

        def read(_uc, _kind, address, width, _value, _):
            self.reads.update(range(address, address + width))

        self.vm.hook_add(UC_HOOK_CODE, log, begin=trs.LOGGER, end=trs.LOGGER)
        self.vm.hook_add(UC_HOOK_MEM_READ, read, begin=0x63EE0000, end=0x63F00000)
        self.vm.ctl_flush_tb()

    def word(self, address):
        return struct.unpack("<I", self.vm.mem_read(address, 4))[0]

    def put(self, address, value):
        self.vm.mem_write(address, struct.pack("<I", value))

    def call(self, pc, *args):
        self.logs.clear()
        self.reads.clear()
        return self.machine.call(pc, *args)

    def construct(self, ctor, vtable, index, bias):
        self.vm.mem_write(self.obj, b"\xA5" * 24)
        self.assertEqual(self.call(ctor, self.obj, index), self.obj)
        self.assertEqual((self.word(self.obj), self.word(self.obj + 4)), (vtable, bias))
        self.assertEqual(self.machine.io, [])

    def check_io(self, expected):
        self.assertEqual([(kind, address, width, value) for _, kind, address, width, value in self.machine.io],
                         [(kind, address, 4, value) for kind, address, value in expected])

    def slot(self, number, *args):
        address = self.word(self.word(self.obj) + 4*number)
        self.assertTrue(address & 1)
        return self.call(address & ~1, self.obj, *args)

    def check_format(self, address):
        self.assertIn(address, [x[0] for x in self.logs])
        length = bytes(self.vm.mem_read(address, 512)).index(0)
        self.assertTrue(set(range(address, address + length + 1)) <= self.reads)

    def test_outsgc_slots(self):
        for index, base in enumerate((0xFC0A7C00, 0xFC0A7D00)):
            self.construct(out.OUTSGC_CTOR, out.OUTSGC_VTABLE, index, base)
            self.slot(0)
            self.check_io([(W, base, 1)])
            for before in (0x24600000, 0x13510001):
                self.put(base + 0x10, before)
                self.assertEqual(self.slot(5), before & 1)
                self.check_io([(R, base + 0x10, before)])
                self.assertEqual(self.slot(6), (before >> 16) & 1)
                self.check_io([(R, base + 0x10, before)])
                self.slot(2)
                self.check_io([(R, base + 0x10, before)] * 2 + [(W, base + 0x10, before | 1)])
                if before & 1:
                    self.check_format(0x63EF2D55)
                else:
                    self.assertEqual(self.logs, [])
            for selector in (0, 1, 2, 0xFE):
                self.put(self.arg + 8, 0xABCD0000 | selector)
                self.slot(4, self.arg)
                self.check_io([(W, base + 0x1C, selector)])
            self.put(base + 0x20, 0x12345678)
            self.put(base + 0x18, 0x543210)
            self.put(base + 0x10, 0x2301)
            self.slot(7)
            self.check_io([(R, base + 0x20, 0x12345678)] * 2 +
                          [(W, base + 0x14, 1), (R, base + 0x18, 0x543210)] * 2 +
                          [(R, base + 0x10, 0x2301)] * 2)
            self.slot(1)
            self.check_io([(W, base + 0x1C, 0), (R, base + 0x10, 0x2301),
                           (W, base + 0x10, 0x2300), (W, base, 0), (R, base + 0x10, 0x2300)])
        self.construct(out.OUTSGC_CTOR, out.OUTSGC_VTABLE, 2, 0xA5A5A5A5)

    def test_trssgc_clock_and_selectors(self):
        for index, base in trs.REGS.items():
            self.construct(trs.TRS_CTOR, trs.TRS_VTABLE, index, trs.BIAS[index])
            clk = 0xFF00FF00
            bit = 1 << trs.CLKGEN_BIT[index]
            mask = 1 << trs.DFETOP_BIT[index]
            self.put(trs.CLKGEN_BIT_REG, clk)
            self.slot(0)
            self.check_io([(R, trs.CLKGEN_BIT_REG, clk), (W, trs.CLKGEN_BIT_REG, clk & ~bit),
                           (W, trs.DFETOP_SET, mask), (W, base, 1)])
            self.put(self.arg, self.arg + 0x40)
            for flag, selector in ((0, 0xFE), (1, 2)):
                self.put(self.arg + 0x50, flag)
                self.put(self.arg + 8, 0xABCD0000 | selector)
                self.slot(4, self.arg)
                self.check_io([(W, base + 0x2C, selector)])
                self.assertEqual(bytes(self.vm.mem_read(self.obj + 9, 1)), bytes([flag]))
                if flag == 0:
                    self.slot(2)
                    self.check_io([])
                    self.call(trs.TRS_GUARDED_START, self.obj)
                    self.check_io([])
            for status, mode, diag in ((1, 1, trs.STR_RESERVED_FOR_START),
                                       (0x10000, 1, trs.STR_RUNNING), (0, 0, trs.STR_SYNC_MODE),
                                       (0, 1, None)):
                self.put(base + 0x10, status)
                self.put(base + 8, mode)
                self.assertEqual(self.slot(5), status & 1)
                self.check_io([(R, base + 0x10, status)])
                self.assertEqual(self.slot(6), (status >> 16) & 1)
                self.check_io([(R, base + 0x10, status)])
                self.call(trs.TRS_GUARDED_START, self.obj)
                expected = [(R, base + 0x10, status)]
                if not status & 1:
                    expected.append((R, base + 0x10, status))
                    if not status & 0x10000:
                        expected.append((R, base + 8, mode))
                if diag is None:
                    expected += [(R, base + 0x10, status), (W, base + 0x10, status | 1)]
                else:
                    self.check_format(diag)
                self.check_io(expected)
            for before in (0, 1):
                self.put(base + 0x10, before)
                self.slot(2)
                self.check_io([(R, base + 0x10, before)] * 2 + [(W, base + 0x10, 1)])
                if before:
                    self.check_format(trs.STR_LAST_FRAME_NOT_STARTED)
            self.slot(1)
            self.check_io([(W, base + 0x2C, 0), (R, base + 0x10, 1), (W, base + 0x10, 0),
                           (W, base, 0), (R, base + 0x10, 0), (W, trs.DFETOP_CLEAR, mask),
                           (R, trs.CLKGEN_BIT_REG, clk & ~bit), (W, trs.CLKGEN_BIT_REG, clk)])

    def test_trssgc_dimensions_and_dump(self):
        for index, base in trs.REGS.items():
            self.construct(trs.TRS_CTOR, trs.TRS_VTABLE, index, trs.BIAS[index])
            for seed in (0, 0xFFFFFFFF):
                self.put(base + 0x20, seed)
                self.call(trs.TRS_SET_SIZE, self.obj, 1125, 2000)
                low = (seed & ~0x3FFF) | 1999
                both = (low & ~0x3FFF0000) | (1124 << 16)
                self.check_io([(R, base + 0x20, seed), (W, base + 0x20, low),
                               (R, base + 0x20, low), (W, base + 0x20, both), (W, base + 0x24, 1124)])
                self.call(trs.TRS_SET_HIGH, self.obj, 55)
                high = (both & ~0x3FFF0000) | (54 << 16)
                self.check_io([(R, base + 0x20, both), (W, base + 0x20, high), (W, base + 0x24, 54)])
            for offset in (0x10, 0x18, 0x1C, 0x20, 0x28):
                self.put(base + offset, offset)
            self.slot(7)
            self.check_io([(R, base + 0x20, 0x20)] + [(W, base + 0x14, 1), (R, base + 0x18, 0x18)] * 2 +
                          [(R, base + 0x1C, 0x1C), (W, base + 0x1C, 0x1D),
                           (R, base + 0x1C, 0x1D), (W, base + 0x1C, 0x1C),
                           (R, base + 0x28, 0x28), (R, base + 0x10, 0x10), (R, base + 0x10, 0x10)])

    def test_resource_failure_and_type_names(self):
        for resource_id in (0xFF, 0xABCD):
            self.assertEqual(self.call(0x6377FF28, resource_id, self.arg, self.arg), 3)
            self.check_format(0x63EF2AD1)
            self.assertEqual(self.logs[-1][1], resource_id)
            self.check_io([])
        for ctor, table, descriptor, name in (
            (out.OUTSGC_CTOR, out.OUTSGC_VTABLE, 0x6452C344, 0x63EF44BC),
            (out.MWRAP_CTOR, out.MWRAP_VTABLE, 0x6452C4AC, 0x63EF4BE3),
            (trs.TRS_CTOR, trs.TRS_VTABLE, 0x6452C518, 0x63EF4CCA),
        ):
            self.vm.mem_write(self.obj, bytes(24))
            self.call(ctor, self.obj, 0, 0)
            self.assertEqual(self.word(self.obj), table)
            self.assertEqual(self.word(table - 4), descriptor)
            self.assertEqual(self.word(descriptor + 4), name)
            raw = bytes(self.vm.mem_read(name, 160)).split(b"\0", 1)[0].removeprefix(b"*")
            self.put(self.arg, self.word(descriptor))
            self.put(self.arg + 4, self.arg + 0x40)
            for match in (True, False):
                sample = raw if match else raw[:-1] + bytes([raw[-1] ^ 1])
                self.vm.mem_write(self.arg + 0x40, sample + b"\0")
                self.assertEqual(self.call(0x63AB30D4, descriptor, self.arg), int(match))
                self.assertIn(name + len(raw) - 1, self.reads)
