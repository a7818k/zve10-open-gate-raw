"""E8143. Replay the 120p 100M driver's ordered acquisition, setup and start."""

import hashlib
import struct
import unittest

from tests.test_dfeout_dfetop_linked import put, word
from tests.test_dfeout_diagnostic_references import BASE
from tests.test_dfeout_full_system_routing import CAPTURE
from tests.test_dfeout_mode_timing_callers import banks, initialized_guest, mode_record, writes
from tests.test_dfeout_preview_driver_sequence import trace_digest


class HfrGolden(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_recorded_warm_hfr_setup_and_start(self):
        guest, allocations = initialized_guest()
        vm = guest.vm
        status, sync, param = mode_record(guest, 0x46)
        self.assertEqual(status, 0)
        # The live channel-3 worker's first 0x144 bytes differ from the stock
        # mode record only in these two identical calibration triplets.
        for offset in (0xE2, 0x136):
            vm.mem_write(param + offset, struct.pack("<3H", 2346, 1564, 2819))
        self.assertEqual(hashlib.sha256(vm.mem_read(param, 0x144)).hexdigest(),
                         "9b9643d553709945d597778c219281e78534ce19f8edd03f2988afc5c266a103")
        vm.mem_write(sync, struct.pack("<9I", 0x46, 1, 0, 0, 0xFFFFFFFF, 0, 7, 0, 0))

        slot = guest.scratch + 0xA500
        vm.mem_write(0x201F00, struct.pack("<3I", slot, 0, 0))
        self.assertEqual(guest.call(0x63D37FBC, guest.scratch + 0x1000, 0x46, 0, 0), 0)
        channel = word(vm, slot)
        self.assertEqual(channel, 1)
        acquire = writes(guest)
        self.assertEqual(len(acquire), 46)
        self.assertEqual(trace_digest([acquire]),
                         "960a96f17d553ead82aa50afd01a72d710b42cda251b0508c7d0861916f89ad9")

        manager = guest.call(0x638A81D0)
        self.assertEqual(guest.call(0x63D200E8, manager, param, sync), 0)
        # Live cached mode and effective divisor, followed by the last observed
        # scheduler register value before the parameter call.
        put(vm, 0x641E3E94, 1)
        put(vm, 0x641E3E14, 72)
        put(vm, 0xFC098284, 0x40000000)
        self.assertEqual(guest.call(0x63D1FFF2, manager, channel, param, sync), 0)
        setup = writes(guest)
        self.assertEqual(len(setup), 345)
        self.assertEqual(trace_digest([setup]),
                         "f7ce409c5e9aea0306e1af91c5f2f4557d8caa44447dd57847ab1791ffbd0093")
        self.assertEqual(guest.call(0x63D20078, manager, channel, 0), 0)
        self.assertEqual(writes(guest), [
            (0x637861B0, 0xFC0AD610, 1), (0x63784A50, 0xFC0A1410, 1),
            (0x63783994, 0xFC0A1310, 1), (0x637846B4, 0xFC0A1210, 1)])
        self.assertEqual((allocations, guest.external, guest.service), ([24], [], []))

    def active_ram(self):
        image = CAPTURE.parent / "runHFR/active/active_oril.bin"
        if not image.is_file():
            self.skipTest("local E8143 paused HFR firmware RAM required")
        data = image.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "80e774222518305535b744d1d3def316ee1cd1a6be9cf05879d65ea477d4608b")
        return data

    def test_hfr_iif1_stream(self):
        data = self.active_ram()
        guest, _ = initialized_guest()
        vm = guest.vm
        lo, hi = 0x64000000, 0x645C6000
        vm.mem_write(lo, data[lo - BASE:hi - BASE])
        controller = 0x641D72CC
        iif, stream = word(vm, controller + 4), word(vm, controller + 0x8C)
        self.assertEqual((iif, stream, word(vm, iif + 4)), (0x640BD318, 0x641D77E4, 0xF3121000))
        descriptor = bytes(vm.mem_read(stream, 136))
        self.assertEqual(descriptor, vm.mem_read(0x63E04ED4, 136))
        self.assertEqual(hashlib.sha256(descriptor).hexdigest(),
                         "ea409f485bb76fa6b1c1823e817d4f165625ef0eec7a9477e4d96e4e04bc87ce")
        self.assertEqual(guest.call(0x6375A3F4, iif, stream, 0x64341244, 0), 0xF3123000)
        rows = writes(guest)
        self.assertEqual(len(rows), 40)
        self.assertEqual([pc for pc, _, _ in rows[:34]], [0x63762558] * 15 + [0x63762AC6] * 19)
        self.assertEqual(trace_digest([rows[:34]]),
                         "1da815a54333faeb2c951bac0cbaba93f5dbda6f2d283d8fbb8fb7beb9c88406")
        self.assertEqual(trace_digest([rows]),
                         "f6fd107c0a6686405d9cdae896f1d4845167bc3f307c6f20a9ae537028d4d28a")

    def test_hfr_iif_worker_methods(self):
        data = self.active_ram()
        iif0, iif1, shared, fields = 0x640BCAB8, 0x640BD318, 0x640BDB78, 0x640BDC40
        # The HFR callers pass the same five-word callback descriptor on their stacks.
        descriptor = 0x00443000
        # Each expectation lists the O2D writer PCs absent in the 60p census.
        cases = (
            (0x6375BB38, (shared, 0),
             [(0x6375BA20, 0xF3120038, 0x100)]),
            (0x63CC3664, (fields, 0, descriptor),
             [(0x63CC321A, 0xF3120050, 0), (0x63CC31EC, 0xF3120010, 2)]),
            (0x6375A1CC, (iif0, 4, 0, 0),
             [(0x63CC2D54, 0xF3120300, 0), (0x63CC2E5A, 0xF3120400, 0),
              (0x63CC2F40, 0xF312047C, 0), (0x63CC2C6C, 0xF3120004, 6),
              (0x63CC2CA8, 0xF312000C, 6)]),
            (0x6375A090, (iif1, 0x113, 0, 0x6375A091),
             [(0x63CC2C8A, 0xF3120008, 0x38), (0x63CC2C4E, 0xF3120000, 0x38),
              (0x63CC2D08, 0xF3121200, 1), (0x63CC2D54, 0xF3121300, 1),
              (0x63CC2E5A, 0xF3121400, 1)]),
            (0x6375A090, (iif0, 0x113, 0, 0x6375A091),
             [(0x63CC2C8A, 0xF3120008, 6), (0x63CC2C4E, 0xF3120000, 6),
              (0x63CC2D54, 0xF3120300, 1), (0x63CC2E5A, 0xF3120400, 1)]),
            (0x63CC33FA, (fields, 0x36, descriptor),
             [(0x63CC31EC, 0xF3120010, 2), (0x63CC31FE, 0xF312001C, 0x36),
              (0x63CC31F6, 0xF3120014, 2)]),
            (0x6375A11C, (iif1, 1, 1, 1),
             [(0x63CC2D22, 0xF3121210, 1)]),
            (0x63CC40A2, (shared, 2, 0x6431D650, 0),
             [(0x63CC3222, 0xF3120050, 0)]),
        )
        expected_triples = {row for _, _, rows in cases for row in rows}
        writers = {row[0] for row in expected_triples}
        self.assertEqual((len(expected_triples), len({row[:2] for row in expected_triples}),
                          len(writers)), (21, 17, 15))
        for pc, args, expected in cases:
            with self.subTest(pc=hex(pc), object=hex(args[0])):
                guest, _ = initialized_guest()
                vm = guest.vm
                lo, hi = 0x64000000, 0x645C6000
                vm.mem_write(lo, data[lo - BASE:hi - BASE])
                if pc == 0x6375BB38:
                    # Before the native increment, bank 0 has no reference and
                    # bank 1 has one. The preceding stock IIF write left 0x100.
                    put(vm, shared + 0x24, 0)
                    put(vm, shared + 0x28, 1)
                    put(vm, 0xF3120038, 0x100)
                elif pc in (0x63CC33FA, 0x63CC3664):
                    vm.mem_write(descriptor, struct.pack("<5I", 0x63CB9081, 0, 0, 0, 0))
                elif pc == 0x63CC40A2:
                    out = guest.scratch + 0x1000
                    vm.mem_write(0x201F00, struct.pack("<4I", 0, 0, out, out + 0x14))
                    self.assertEqual(tuple(word(vm, args[2] + n) for n in (0x30, 0x38, 0x3C)),
                                     (0x46, 546, 1100))
                guest.call(pc, *args)
                self.assertEqual([row for row in writes(guest) if row[0] in writers], expected)
