"""E8155. Original SGC, IIF and formatter branches observed under the two-stage shutter."""

import struct
import unittest

from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import put
from tests.test_dfeout_mode_timing_callers import initialized_guest, writes
from tests.test_dfeout_preview_driver_sequence import trace_digest


class StillWriterBranches(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def check_stores(self, guest, entry, args, count, digest):
        guest.call(entry, *args)
        observed = writes(guest)
        self.assertEqual((len(observed), trace_digest([observed])), (count, digest))
        self.assertEqual((guest.external, guest.service), ([], []))

    def test_sensor_row_zero_programs_both_mif_banks(self):
        guest, _ = initialized_guest()
        self.check_stores(guest, 0x637910D8, (0x641E4330, 0, 0), 15,
                          "42bdcc31b58a2fe0643d70af3bbad5a791b79b09262889a2694d713f3f3a7fd3")
        offsets = (0x130, 0x138, 0x148, 0x160, 0x160, 0x144)
        self.assertEqual([(a, v) for _, a, v in writes(guest)[:12]],
                         [(base + offset, 0) for base in (0xF3122000, 0xF3123000)
                          for offset in offsets])

    def test_iif_control_and_reference_count(self):
        guest, _ = initialized_guest()
        vm = guest.vm
        controller = 0x640BCAB8
        vm.mem_write(controller, struct.pack("<12I", 0x644F9A90, 0xF3120000, 1, 0x640BDC2C,
                                             4, 4, 6, 6, 0x7E0, 0x324, 0, 0))
        self.check_stores(guest, 0x6375A1CC, (controller, 4), 5,
                          "bb0b88384fc4c0cc31766aa749fe0ad2ba229c140b4c5dc57012c1695706d64c")
        self.check_stores(guest, 0x6375A090, (controller, 0x13), 4,
                          "536e8811972b60b0659e5e710c103d2c09f926c763536e4965f5e06cb3f15cc0")

        # Separate reference-count controller. In the still resource-release
        # callback it holds counters (0, 1). The positive branch clears bit 0.
        ref = 0x640BDB78
        put(vm, ref + 0x24, 0)
        put(vm, ref + 0x28, 1)
        put(vm, 0xF3120038, 0x10101)
        guest.call(0x6375BB38, ref, 0)
        self.assertEqual(writes(guest)[0], (0x6375BA20, 0xF3120038, 0x10100))
        self.assertEqual(guest.external, [])
        self.assertEqual(guest.service, [])

    def test_still_sgc_settings(self):
        guest, _ = initialized_guest()
        descriptor = guest.scratch + 0x9800
        guest.vm.mem_write(descriptor, struct.pack("<5I", 0, 0x10000, 0x120000,
                                                  0xFDA, 0x20001))
        self.check_stores(guest, 0x63CD75A0, (0x641E3E08, descriptor), 10,
                          "f1839a0c105c03804a1ac3f18c9c0b44aa76f5e8450aa4a46ee9daba6a8e4227")

        # The second source has 41 halfwords. The last hardware write uses
        # only the low halfword of word 20.
        curve = (
            0x004F0052, 0x0047004A, 0x00410044, 0x003D003F, 0x003A003B,
            0x00360038, 0x00340036, 0x00320034, 0x00310032, 0x002F0030,
            0x002E002E, 0x002D002E, 0x002C002D, 0x002C002C, 0x002B002B,
            0x002A002B, 0x002B002B, 0x002B002B, 0x002B002B, 0x002B002B,
            0x643E002B,
        )
        guest.vm.mem_write(descriptor, struct.pack("<21I", *curve))
        self.check_stores(guest, 0x6377D9A8, (descriptor,), 21,
                          "090925e17e6943a7fcdbffab0ab9ef69f88ad07b99133fbf92f27003f183f166")

    def test_still_formatter_clamp_groups(self):
        guest, _ = initialized_guest()
        vm = guest.vm
        controller, source = guest.scratch + 0x9800, guest.scratch + 0x9900
        vm.mem_write(controller, struct.pack("<4I", 0x644FB1E0, 0xFC000000, 0, 0x644FB1E0))
        vm.mem_write(source, bytes(48))
        # The original still clamp pipeline passes zero halfwords into these
        # setters while the live object at 0x70b3dd5c carries the formatter base.
        for entry, count, digest in (
            (0x63CDC194, 4, "1708e3c734d07a26b9d1a3ee3eec08c90521981e41180654c72af7ac4dec9ca2"),
            (0x63CDC204, 4, "b5fdbc0a6cb1e7d499e4888f568bcdcddef83a02a130b9c4ffb963ddf0fc1d0b"),
        ):
            with self.subTest(entry=hex(entry)):
                self.check_stores(guest, entry, (controller, source), count, digest)

        # The same parent passes four adjacent eight-byte input records to
        # four setters. The complete 32 bytes were captured at the first one.
        vm.mem_write(0x201C28, bytes(32))
        vm.reg_write(arm.UC_ARM_REG_R6, controller)
        vm.reg_write(arm.UC_ARM_REG_SP, 0x201C00)
        guest.io.clear()
        vm.emu_start(0x63955A99, 0x63955AB8, count=2000)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x63955AB8)
        self.assertEqual(trace_digest([writes(guest)]),
                         "8ab7beb201af805f6b72f8567e139d1d95a63249eb12d441ce8a696bd5d20974")
        self.assertEqual((guest.external, guest.service), ([], []))
