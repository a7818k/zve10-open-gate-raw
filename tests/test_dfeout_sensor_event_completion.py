"""E8157. Stock sensor-mode transmission and the two P2S interrupt events."""

import csv
import hashlib
import unittest

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as arm

from project_paths import PROJECT_ROOT
from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import put, word
from tests.test_dfeout_full_system_sensor import SENSOR, decoded_rows
from tests.test_dfeout_mode_timing_callers import writes


RETURN = 0x001FF000
AFTER_TRIGGER = 0x6378B47C
TIMED_SLEEP = 0x00123BF4


class SensorEvents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def replay(self, mode, sources):
        guest = banks.DriverBanks()
        guest.setUp()
        vm = guest.vm
        reg = vm.reg_read
        transfer = SENSOR + 0x288
        guest.call(0x6378B310, transfer)
        self.assertEqual(word(vm, 0x641E3658), 0x6378B245)
        if 1 in sources:
            # Give the other P2S unit a real registered interrupt callback.
            other = guest.scratch + 0x1000
            guest.call(0x63CDD8E0, other, 4)
            guest.call(0x6378B310, other)
            self.assertEqual((word(vm, 0x641E365C), word(vm, other)), (0x6378B20D, 0x40))
        guest.call(0x6378E900, SENSOR, mode)
        vm.mem_write(SENSOR + 0x128, bytes([mode]))

        waits, posted, kinds, send_lists = [], [], [], []
        resuming = False

        def observe(uc, pc, _width, _data):
            nonlocal resuming
            r0, r1 = reg(arm.UC_ARM_REG_R0), reg(arm.UC_ARM_REG_R1)
            if pc == AFTER_TRIGGER:
                if resuming:
                    resuming = False
                    return
                kinds.append(r0)
                if r0 == 2:
                    uc.emu_stop()
            elif pc == TIMED_SLEEP:
                uc.emu_stop()
            elif pc == 0x63CDD970:
                posted.append((r0, r1))
            elif pc == 0x63CDEA1A:
                address = reg(arm.UC_ARM_REG_R2)
                length = {0x6452DE74: 124, 0x6452DDA8: 48}[address]
                records = []
                for i in range(length):
                    ptr = word(vm, address + 4*i)
                    records.append((int.from_bytes(vm.mem_read(ptr, 2), 'little'),
                                    vm.mem_read(ptr + 2, 1)[0]))
                self.assertEqual(word(vm, address + 4*length), 0)
                send_lists.append(records)
            else:
                offset = 0x14 if pc == 0x6378B454 else 0x0C
                waits.append((pc, r0, word(vm, reg(arm.UC_ARM_REG_SP) + offset)))

        for pc in (AFTER_TRIGGER, TIMED_SLEEP, 0x6378B454, 0x6378B3DA, 0x63CDD970, 0x63CDEA1A):
            vm.hook_add(UC_HOOK_CODE, observe, begin=pc, end=pc)
        vm.ctl_flush_tb()
        guest.io.clear()
        guest.harness._call_raw(vm, 0x6379093D, SENSOR)
        for source in sources:
            self.assertEqual(reg(arm.UC_ARM_REG_PC), AFTER_TRIGGER)
            if source is not None:
                # Model only delivery to the handler and the pending source.
                # Preserve the interrupted CPU registers and the handler's RAM effects.
                foreground = vm.context_save()
                put(vm, 0xFC01FF00, source)
                vm.reg_write(arm.UC_ARM_REG_SP, 0x20E800)
                vm.reg_write(arm.UC_ARM_REG_LR, RETURN)
                for register, value in zip(
                    (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3),
                    (136, 0x6377DC09, 1, 0x5F4EB580),
                ):
                    vm.reg_write(register, value)
                vm.emu_start(0x6377DC09, RETURN, count=100_000)
                self.assertEqual(reg(arm.UC_ARM_REG_PC), RETURN)
                vm.context_restore(foreground)
            resuming = True
            vm.emu_start(AFTER_TRIGGER | 1, RETURN, count=5_000_000)
        self.assertEqual((guest.external, guest.service), ([], []))
        return reg(arm.UC_ARM_REG_PC), kinds, waits, posted, writes(guest), send_lists

    def test_both_events_complete_all_original_modes(self):
        manifest = PROJECT_ROOT / 'docs/evidence/manifests/8135-dfeout-sensor-wire.csv'
        with manifest.open() as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 19)
        for row in rows:
            mode = int(row['mode'])
            with self.subTest(mode=mode):
                end_pc, kinds, waits, posted, stores, lists = self.replay(mode, [0, 0])
                self.assertEqual(end_pc, RETURN)
                self.assertEqual(kinds, [2, 2, 0])
                self.assertEqual(waits, [(0x6378B454, 0, 0x10), (0x6378B454, 0, 0x30),
                                         (0x6378B3DA, 0, 0x30), (0x6378B454, 0, 0x10)])
                self.assertEqual(posted, [(0x18, 0x10)] * 2)
                self.assertEqual([(a, v) for pc, a, v in stores if pc in (0x6378B5F6, 0x63CD767E)],
                                 [(0xFC088F04, 1), (0xFC01FF00, 1)] * 2)
                payloads = []
                for pc, address, value in stores:
                    if pc == 0x6378B562:
                        if address == 0xFC088340:
                            payloads.append(bytearray())
                        self.assertEqual(address, 0xFC088340 + len(payloads[-1])*4)
                        payloads[-1].append(value)
                self.assertEqual([len(p) for p in payloads], [251, 45, 124])
                first, second, third = payloads
                self.assertEqual(hashlib.sha256(first + second).hexdigest(), row['sha256_296_payload_bytes'])
                self.assertEqual([decoded_rows(first) + decoded_rows(second), decoded_rows(third)], lists)

    def test_missing_and_other_channel_events_reach_the_real_wait(self):
        for sources, expected, wait_count in [([None], [], 1), ([1], [(0x18, 0x40)], 1),
                                              ([0, None], [(0x18, 0x10)], 2)]:
            with self.subTest(sources=sources):
                end_pc, kinds, waits, posted, stores, _ = self.replay(9, sources)
                self.assertEqual(end_pc, TIMED_SLEEP)
                self.assertEqual(kinds, [2] * len(sources))
                self.assertEqual(len(waits), wait_count)
                self.assertEqual(posted, expected)
                self.assertFalse(any(pc == 0x6378B586 and value == 0 for pc, _, value in stores))
