"""E8146. Distinguish retained bank-two state and the Swrap allocation input."""

import hashlib
import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_MEM_READ, UC_MEM_WRITE, arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import put, word
from tests.test_dfeout_mode_timing_callers import initialized_guest, mode_record


BANK_TWO = 0xFC0AF000
MODE_TRACES = {
    0x03: (305, 254, 'd3835219a16cc39cbb1af189847ac1d2d2f7a774dabde9f1b929e6d3f2c3af51'),
    0x05: (478, 420, '001b17de5ddf41b08a75e088817bd735a050055133bb40755ee4f7e5beb90bd9'),
    0x46: (478, 420, '574a675224e798cf19680ef932b622d14dbd641e1235d26f0de58a0a07ac899d'),
}


class ResidualOutputControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_public_mode_calls_preserve_two_distinct_bank_states(self):
        for key, expected in MODE_TRACES.items():
            previous = None
            for pattern in (0xA5A50000, 0x5A5A0000):
                with self.subTest(key=key, pattern=pattern):
                    guest, _ = initialized_guest()
                    vm = guest.vm
                    status, sync, params = mode_record(guest, key)
                    self.assertEqual(status, 0)
                    seed = b''.join(struct.pack('<I', pattern + off) for off in range(0, 4096, 4))
                    vm.mem_write(BANK_TWO, seed)
                    vm.mem_write(sync + 4, bytes([1, 1]))
                    slot = guest.scratch + 0xA500
                    vm.mem_write(0x201F00, struct.pack('<3I', slot, 0, 0))

                    self.assertEqual(guest.call(0x63D37FBC, guest.scratch + 0x1000, key, 0, 0), 0)
                    trace = list(guest.io)
                    channel = word(vm, slot)
                    manager = guest.call(0x638A81D0)
                    self.assertEqual(guest.io, [])
                    self.assertEqual(guest.call(0x63D200E8, manager, params, sync), 0)
                    trace.extend(guest.io)
                    put(vm, 0x641E3E94, 1)
                    put(vm, 0x641E3E14, 72)
                    self.assertEqual(guest.call(0x63D1FC34, channel, params, sync), 0)
                    trace.extend(guest.io)
                    self.assertEqual(guest.call(0x63D20078, manager, channel, 0), 0)
                    trace.extend(guest.io)

                    digest = hashlib.sha256(b''.join(struct.pack('<5I', *event) for event in trace)).hexdigest()
                    self.assertEqual((len(trace), sum(e[1] == UC_MEM_WRITE for e in trace), digest), expected)
                    self.assertEqual(sum(0xFC0AD000 <= e[2] < 0xFC0AE000 for e in trace), 30)
                    self.assertFalse(any(BANK_TWO <= e[2] < BANK_TWO + 4096 for e in trace))
                    self.assertEqual(bytes(vm.mem_read(BANK_TWO, 4096)), seed)
                    self.assertEqual((guest.external, guest.service), ([], []))
                    if previous is not None:
                        self.assertEqual(trace, previous)
                    previous = trace

    def test_outsgc_selector_is_independent_of_swrap_allocation(self):
        for wrapper, base in ((0x641E3FF4, 0xFC0A7C00), (0x641E4058, 0xFC0A7D00)):
            for code, count, owner_bits in ((0, 12, 0xFFF), (6, 1, 0x800)):
                previous = None
                for selector in (0, 1, 2):
                    with self.subTest(wrapper=wrapper, count_code=code, selector=selector):
                        guest, _ = initialized_guest()
                        vm = guest.vm
                        arg = guest.scratch + 0x1000
                        put(vm, arg + 4, 0x6452CD10)
                        put(vm, arg + 8, selector)
                        put(vm, base + 0x50, code)
                        child = word(vm, wrapper + 12)
                        write_selector = word(vm, word(vm, child) + 0x10)
                        self.assertEqual(write_selector, 0x63CD79B7)
                        guest.call(write_selector, child, arg)
                        self.assertEqual([(t, a, width, v) for _, t, a, width, v in guest.io],
                                         [(UC_MEM_WRITE, base + 0x1C, 4, selector)])

                        allocations = []

                        def record_call(uc, _pc, _width, _data):
                            allocations.append(tuple(uc.reg_read(reg) for reg in
                                                     (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2)))

                        vm.hook_add(UC_HOOK_CODE, record_call, begin=0x63785A2C, end=0x63785A2C)
                        vm.ctl_flush_tb()
                        configure = word(vm, word(vm, wrapper) + 0x0C)
                        self.assertEqual(configure, 0x63786325)
                        self.assertEqual(guest.call(configure, wrapper, arg), 1)
                        self.assertEqual(allocations, [(0x641E410C, 1, count)])
                        self.assertEqual([e for e in guest.io if e[2] in (base + 0x1C, base + 0x50)],
                                         [(0x63CD7A1C, UC_MEM_READ, base + 0x50, 4, code)])
                        stores = [(a, v) for _, t, a, _, v in guest.io if t == UC_MEM_WRITE]
                        self.assertEqual(len(stores), 11)
                        self.assertEqual(stores[0], (0xFC0A7804, owner_bits))
                        self.assertEqual((guest.external, guest.service), ([], []))
                        if previous is not None:
                            self.assertEqual(guest.io, previous)
                        previous = list(guest.io)
