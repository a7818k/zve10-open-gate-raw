"""Original ILCE-6400 receiver lane counts and internal format classes."""

import unittest

from unicorn import UC_HOOK_CODE, UC_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC, UC_ARM_REG_R0, UC_ARM_REG_R1

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import put, word
from tests.test_dfeout_mode_timing_callers import mode_record, writes


KEY_TABLE = 0x63E12F8C
RECEIVER_ROWS = 0x63E13B78
PHY_MASKS = (0xFC02A04C, 0xFC02A05C)
KEYS = (0x0B, 0x37, 0x68, 0x4E, 0x01, 0x12, 0x08, 0x66, 0x0A, 0x03,
        0x44, 0x05, 0x07, 0x46, 0x0F, 0x13, 0x1F, 0x89, 0x2F)


class ReceiverLaneFormat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def setUp(self):
        self.guest = banks.DriverBanks()
        self.guest.setUp()
        self.vm = self.guest.vm
        runtime = word(self.vm, 0x645A7E8C)
        for offset, value in ((0x7A, 3), (0x7B, 2), (0x7E, 15), (0x7F, 15)):
            self.vm.mem_write(runtime + offset, bytes([value]))
        self.lane_count = []
        for pc, register in ((0x6378A9F4, UC_ARM_REG_R1), (0x637911E4, UC_ARM_REG_R0)):
            self.vm.hook_add(UC_HOOK_CODE, self.observe_count, register, begin=pc, end=pc)

    def observe_count(self, vm, pc, size, register):
        self.lane_count.append(vm.reg_read(register))

    def receiver_writes(self, ordinal, selector, count):
        self.lane_count.clear()
        self.assertEqual(self.guest.call(0x637913B4, 0x641E4330, ordinal, 0), 1)
        self.assertEqual(self.lane_count, [selector, count])
        return {address: value for _, kind, address, width, value in self.guest.io
                if kind == UC_MEM_WRITE and width == 4}

    def test_all_stock_rows_program_eight_lanes(self):
        for ordinal, key in enumerate(KEYS):
            with self.subTest(key=hex(key)):
                self.assertEqual(word(self.vm, KEY_TABLE + ordinal * 4), key)
                self.assertEqual(self.guest.call(0x63CDDE38, 0, key, KEY_TABLE, 19), ordinal)
                writes = self.receiver_writes(ordinal, 0, 8)
                self.assertEqual(tuple(writes[a] for a in PHY_MASKS), (0xF, 0xF))
                self.assertEqual((writes[0xFC0F0050], writes[0xFC0F0150]), (1, 1))

    def test_selector_controls_the_two_physical_masks(self):
        ordinal = KEYS.index(3)
        selector_address = RECEIVER_ROWS + 32 * ordinal + 0x0A
        self.assertEqual(bytes(self.vm.mem_read(selector_address, 1)), b"\x00")
        # Only the lane selector in this VM's copy of the key-3 row changes.
        cases = ((8, 0xF, 0xF), (6, 0x3, 0xF), (4, 0, 0xF),
                 (2, 0, 0xC), (1, 0, 0x8))
        for selector, (count, mask0, mask1) in enumerate(cases):
            with self.subTest(selector=selector):
                self.vm.mem_write(selector_address, bytes([selector]))
                writes = self.receiver_writes(ordinal, selector, count)
                self.assertEqual(tuple(writes[a] for a in PHY_MASKS), (mask0, mask1))
                self.assertEqual(mask0.bit_count() + mask1.bit_count(), count)

    def test_internal_format_classes_across_both_tables(self):
        # A class and its native conversion result describe a software record.
        # Wire packing requires a separate observation of the transmitted data.
        expected = {
            0x2D: (10, {0x0B, 0x37, 0x2F}),
            0x31: (7, {0x68, 0x4E, 0x13, 0x1F, 0x89}),
            0x2C: (9, {0x01, 0x12, 0x08, 0x66, 0x0A, 0x03, 0x44, 0x05, 0x07, 0x46, 0x0F}),
        }
        received_records = []

        def capture_record(vm, pc, size, data):
            received_records.append(vm.reg_read(UC_ARM_REG_R0))

        self.vm.hook_add(UC_HOOK_CODE, capture_record, begin=0x63791420, end=0x63791420)
        for variant, base in enumerate((0x63E1379C, 0x63E13918)):
            for ordinal, key in enumerate(KEYS):
                with self.subTest(variant=variant, key=hex(key)):
                    record = base + 20 * ordinal
                    self.assertEqual(word(self.vm, record + 4), 0)
                    field = word(self.vm, record + 8)
                    self.assertIn(field, expected)
                    result, keys = expected[field]
                    self.assertIn(key, keys)
                    received_records.clear()
                    self.assertEqual(self.guest.call(0x637914B0, ordinal, variant), result)
                    self.assertEqual(received_records, [record])
                    self.assertEqual(self.guest.io, [])

    def test_sensor_initializer_publishes_all_format_classes(self):
        vm = self.vm
        vm.reg_write(UC_ARM_REG_C1_C0_2, 0xF00000)
        vm.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        manager = self.guest.call(0x6378D4C4)
        sensor = word(vm, word(vm, manager) + 0x280)
        initializer = word(vm, word(vm, sensor) + 8)
        self.assertEqual((sensor, initializer), (0x641E4664, 0x63CDE7AD))

        selectors, records, publications = [], [], []

        def observe(vm, pc, _size, _data):
            r0, r1 = vm.reg_read(UC_ARM_REG_R0), vm.reg_read(UC_ARM_REG_R1)
            if pc == 0x6378E85C:
                selectors.append((r0, r1))
            elif pc == 0x63791420:
                records.append((r0, word(vm, r0 + 8)))
            else:
                publications.append((r0, word(vm, r0), r1))

        sites = (0x6378E85C, 0x63791420, 0x63CDE6C4)
        hooks = [vm.hook_add(UC_HOOK_CODE, observe, begin=pc, end=pc) for pc in sites]
        vm.ctl_flush_tb()
        self.guest.call(initializer, sensor, 0, self.guest.scratch + 0x9100)
        for hook in hooks:
            vm.hook_del(hook)
        rows = word(vm, sensor + 0x14)
        self.assertEqual(rows, 0x641E4AE8)
        self.assertEqual(selectors, [(i, 0) for i in range(len(KEYS))])
        self.assertEqual([address for address, _ in records],
                         [0x63E1379C + 20*i for i in range(len(KEYS))])
        codes = {0x2C: 9, 0x2D: 10, 0x31: 7}
        self.assertEqual(publications, [(rows + 0x78*i, key, codes[records[i][1]])
                                        for i, key in enumerate(KEYS)])
        for row, key, code in publications:
            with self.subTest(key=hex(key)):
                self.assertEqual(word(vm, row + 0x64), code)
                status, _, packet = mode_record(self.guest, key)
                self.assertEqual((status, word(vm, packet + 0x30), word(vm, packet + 0x94)),
                                 (0, key, code))

        # In a local copy of one supported mode, replace just the class words
        # in both input tables. Rebuild and export through the same firmware.
        # The class changes the published packet while MIF programming stays equal.
        ordinal = KEYS.index(3)
        mif_scripts = []
        for raw_class, code in ((0x2C, 9), (0x31, 7), (0x2D, 10)):
            with self.subTest(raw_class=hex(raw_class)):
                for base in (0x63E1379C, 0x63E13918):
                    put(vm, base + 20*ordinal + 8, raw_class)
                self.guest.call(initializer, sensor, 0, self.guest.scratch + 0x9100)
                status, _, packet = mode_record(self.guest, 3)
                self.assertEqual((status, word(vm, packet + 0x94)), (0, code))
                self.guest.call(0x637910D8, 0x641E4330, ordinal, 0)
                mif_scripts.append(writes(self.guest))
        self.assertEqual([address for _, address, _ in mif_scripts[0]],
                         [0xF3122130, 0xF3122138, 0xF3122148, 0xF3122160, 0xF3122160,
                          0xF3122144, 0xFC0A3200, 0xFC0A3204, 0xFC0A3208])
        self.assertEqual(mif_scripts, [mif_scripts[0]] * 3)
