"""E8155. Original IRQ 136 registration and dispatch for the two still transfers."""

import struct
import unittest

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as arm

from tests.test_dfeout_mode_timing_callers import banks, initialized_guest, put, word, writes


class StillInterruptOrigins(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_registered_still_callback_from_outer_irq(self):
        guest, _ = initialized_guest()
        vm = guest.vm
        vector = 0x641E3658 + 4 * 10
        slots = 0x640BDC88
        low, high = 0x80000, 0x1000
        callback = 0x63D353B3
        self.assertEqual(word(vm, vector), 0)
        self.assertEqual(guest.call(0x637828EC), 0)
        self.assertEqual((word(vm, vector), word(vm, vector + 4)), (0x637825A5, 0x63782499))

        calls = []

        def observe(uc, pc, _width, _data):
            args = tuple(uc.reg_read(reg) for reg in
                         (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_LR))
            calls.append((pc, *args))

        for pc in (0x637825A4, callback & ~1, 0x63D403E0, 0x635DCF30):
            vm.hook_add(UC_HOOK_CODE, observe, begin=pc, end=pc)
        vm.ctl_flush_tb()

        acks = [(0x63782242, 0xFC0A0014, low), (0x6378228A, 0xFC0A002C, high)]
        enabled = [(0x6378225A, 0xFC0A0018, low), (0x637822A2, 0xFC0A0030, high)]
        disabled = [(pc, address, 0) for pc, address, _ in enabled]
        # Both captured registrations use the same event mask and callback.
        for channel in (3, 4):
            with self.subTest(channel=channel):
                self.assertEqual(vm.mem_read(slots, 64), bytes(64))
                self.assertEqual(guest.call(0x63782720, 0x11, callback, 1, channel), 0)
                self.assertEqual(writes(guest), acks + enabled)
                self.assertEqual(vm.mem_read(slots, 64),
                                 struct.pack("<4I", low, high, callback, 0) + bytes(48))

                # The device supplies the interrupt source and the two readbacks.
                put(vm, 0xFC01FF00, 10)
                put(vm, 0xFC0A0014, low)
                put(vm, 0xFC0A002C, high)
                calls.clear()
                guest.call(0x6377DC08, 136, 0x6377DC09, 1, 0x5F4EB580)
                self.assertEqual(writes(guest), acks + disabled + [(0x63CD767E, 0xFC01FF00, 1)])
                self.assertEqual(calls, [
                    (0x637825A4, 0, 0x6377DC09, 0x6377DD63),
                    (callback & ~1, low, 0x64040240, 0x63782691),
                    (0x63D403E0, 4, 0xF01E, 0x63D353C5),
                    (0x635DCF30, 0x16, 0x200, 0x63782691),
                ])
                self.assertEqual(vm.mem_read(slots, 64), bytes(64))
                self.assertEqual(vm.mem_read(0x640BDCE0, 8), bytes(8))
