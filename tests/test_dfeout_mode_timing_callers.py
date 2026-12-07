"""E8143. Original sensor-mode records, caller-selected resources and SGC0 timing."""

import hashlib
import struct
import unittest

from unicorn import UC_ERR_WRITE_UNMAPPED, UC_HOOK_CODE, UC_MEM_WRITE, UcError
from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import link_allocation, put, word
from tests.test_dfeout_preview_driver_sequence import trace_digest


def initialized_guest():
    guest = banks.DriverBanks()
    guest.setUp()
    vm = guest.vm
    vm.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xF00000)
    vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    allocations = link_allocation(guest)
    scratch = guest.scratch + 0x9000
    guest.call(0x6375B6D8, 0x640BCAB8, scratch + 0x200, scratch + 0x500)
    sensor = word(vm, word(vm, guest.call(0x6378D4C4)) + 0x280)
    guest.assertEqual((sensor, word(vm, sensor + 4)), (0x641E4664, 19))
    initializer = word(vm, word(vm, sensor) + 8)
    guest.assertEqual(initializer, 0x63CDE7AD)
    guest.call(initializer, sensor, 0, scratch + 0x100)
    return guest, allocations


def writes(guest):
    return [(pc, address, value) for pc, op, address, width, value in guest.io
            if op == UC_MEM_WRITE and width == 4]


def scalar_trace(vm, site, register):
    values = []
    vm.hook_add(UC_HOOK_CODE, lambda uc, *_: values.append(uc.reg_read(register)),
                begin=site, end=site)
    return values


def mode_record(guest, key):
    selector = guest.scratch + 0x9800
    output = guest.scratch + 0xA000
    put(guest.vm, selector, key)
    guest.vm.mem_write(output, bytes(0x200))
    manager = guest.call(0x6378D4C4)
    status = guest.call(0x6378D554, manager, 0, selector, output)
    return status, selector, output


class ModeTimingCallers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_native_records_and_timing_candidates(self):
        guest, _ = initialized_guest()
        matches = {}
        supported = []
        for key in range(1, 0xD0):
            status, _, record = mode_record(guest, key)
            if status:
                self.assertEqual(status, 2)
                continue
            supported.append(key)
            self.assertEqual(word(guest.vm, record + 0x30), key)
            multiplier, = struct.unpack("<H", guest.vm.mem_read(record + 0x18, 2))
            horizontal = word(guest.vm, record + 0x38) & 0xFFFF
            vertical = word(guest.vm, record + 0x3C) & 0xFFFF
            dimensions = horizontal, (vertical * (multiplier or 1)) & 0xFFFF
            if dimensions in ((840, 1430), (546, 1100)):
                matches[key] = dimensions
        self.assertEqual(supported, [1, 3, 5, 7, 8, 10, 11, 15, 18, 19, 31, 47, 55,
                                     68, 70, 78, 102, 104, 137])
        self.assertEqual(matches, {0x05: (840, 1430), 0x46: (546, 1100)})

    def test_timing_and_ranked_driver_writes(self):
        cases = (
            (0x05, 0x17, 1430, 0x03470595, 351,
             "64ebc2e4d02f3fd5cb9679e6842f1f67fa1d0d73cbf43e7bc5168d74d4343ef8"),
            (0x46, 0x3A, 1100, 0x0221044B, 351,
             "77e46134c7de8954eeb0bd32bd94609dd9059cfed4e74a08e70fd80c40094be4"),
            (0x13, 0x00, 2860, 0x03470B2B, 797,
             "0bb4143e17eebe80891f68d6ee1e3b4674eb1f0f5092e5928d045da1ffe69e09"),
        )
        receipts = {}
        for key, drive, vertical, timing, setup_count, digest in cases:
            with self.subTest(key=key):
                guest, allocations = initialized_guest()
                vm = guest.vm
                drives = scalar_trace(vm, 0x637898AC, arm.UC_ARM_REG_R0)
                resources = scalar_trace(vm, 0x63CD64B6, arm.UC_ARM_REG_R0)
                vm.ctl_flush_tb()
                status, sync, param = mode_record(guest, key)
                self.assertEqual(status, 0)
                slot = guest.scratch + 0xA500
                context = guest.scratch + 0x1000
                vm.mem_write(0x201F00, struct.pack("<3I", slot, 0, 0))
                stages = []

                def stage(pc, *args):
                    self.assertEqual(guest.call(pc, *args), 0)
                    self.assertTrue(all(width == 4 for _, op, _, width, _ in guest.io
                                        if op == UC_MEM_WRITE))
                    stages.append(writes(guest))

                stage(0x63D37FBC, context, key, 0, 0)
                channel = word(vm, slot)
                self.assertEqual((drives, resources, channel, word(vm, context + 0x98)),
                                 ([drive], [0x39], 1, 1))
                vm.mem_write(sync + 4, bytes([1, 1]))
                stage(0x63D200E8, guest.call(0x638A81D0), param, sync)
                self.assertEqual(stages[1][17:19],
                                 [(0x63CD7258, 0xFC0A1120, vertical - 1),
                                  (0x63CD726A, 0xFC0A1120, timing)])
                stage(0x63D1FC34, channel, param, sync)
                flags = guest.scratch + 0x9600
                put(vm, flags, 1)
                stage(0x63D1FC4E, channel, flags, 0)
                self.assertEqual(list(map(len, stages)), [46, 25, setup_count, 7])
                self.assertEqual(trace_digest(stages), digest)
                self.assertEqual(allocations, [24])
                receipts[key] = stages

        differences = []
        for slow, fast in zip(receipts[0x05], receipts[0x46]):
            self.assertEqual([row[:2] for row in slow], [row[:2] for row in fast])
            differences.append([i for i, (a, b) in enumerate(zip(slow, fast), 1)
                                if a[2] != b[2]])
        self.assertEqual(differences[0], [])
        self.assertEqual(differences[1], [3, 18, 19, 21])
        self.assertEqual((len(differences[2]), differences[2][0]), (53, 9))
        self.assertEqual(differences[3], [1])

    def test_original_preview_caller_selects_resource(self):
        for state, key, drive, resource, accepted, count, divisor in (
            (0, 0x0A, 0x1A, 0x36, 1, 42, 0),
            (0, 0x0A, 0x1A, 0x36, 1, 42, 72),
            (1, 0x36, 0x2A, 0, 0, 17, 0),
            (2, 0x1E, 0x23, 0, 0, 17, 0),
        ):
            with self.subTest(state=state, divisor=divisor):
                guest, allocations = initialized_guest()
                vm = guest.vm
                context = guest.scratch + 0x1000
                drives = scalar_trace(vm, 0x637898AC, arm.UC_ARM_REG_R0)
                resources = scalar_trace(vm, 0x63CD64B6, arm.UC_ARM_REG_R0)
                vm.ctl_flush_tb()
                put(vm, context + 0x778, state)
                vm.reg_write(arm.UC_ARM_REG_R4, context)
                vm.reg_write(arm.UC_ARM_REG_SP, 0x201C00)
                guest.io.clear()
                vm.emu_start(0x638D41EB, 0x638D4250, count=5_000_000)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x638D4250)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), accepted)
                self.assertEqual((word(vm, context + 0x76C), drives, resources),
                                 (key, [drive], [resource]))
                self.assertEqual((word(vm, context + 0x6BC0), word(vm, context + 0x6BC4)),
                                 (1, accepted))
                self.assertEqual(len(writes(guest)), count)
                self.assertEqual(allocations, [24] if accepted else [])
                self.assertEqual((guest.external, guest.service), ([], []))

                if accepted:
                    divisions = []
                    def watch_divisor(uc, *_):
                        if uc.reg_read(arm.UC_ARM_REG_LR) == 0x6375A7DB:
                            divisions.append(uc.reg_read(arm.UC_ARM_REG_R1))

                    vm.hook_add(UC_HOOK_CODE, watch_divisor,
                                begin=0x635D9B28, end=0x635D9B28)
                    vm.ctl_flush_tb()
                    self.assertEqual(word(vm, 0x645A7EE0), 0x641DCDA4)
                    self.assertEqual(guest.call(0x6375571C), 0)
                    if divisor:
                        put(vm, 0x641DCDA4, divisor)
                        self.assertEqual(guest.call(0x638DBE70, context, 0, 0), 1)
                        self.assertEqual((len(writes(guest)), set(divisions)), (238, {72}))
                        continue
                    with self.assertRaises(UcError) as fault:
                        guest.call(0x638DBE70, context, 0, 0)
                    self.assertEqual(fault.exception.errno, UC_ERR_WRITE_UNMAPPED)
                    self.assertEqual((vm.reg_read(arm.UC_ARM_REG_PC), divisions),
                                     (0x63C01DE6, [0]))
                    self.assertEqual((guest.external, guest.service), ([], []))

    def test_recorded_timing_manager(self):
        for profile_key, fallback, expected_sync, expected_word in (
            (5, True, 0x11, 0x03470595),
            (5, False, 5, 0x03470595),
            (0x46, False, 0x46, 0x0221044B),
        ):
            with self.subTest(profile_key=profile_key, fallback=fallback):
                guest, _ = initialized_guest()
                vm = guest.vm
                guest.call(0x638A6CEC, 2)
                guest.call(0x638A6D30)
                self.assertEqual(guest.call(0x638A6D44), 0)
                if fallback:
                    guest.call(0x638A7418, 0, 0)
                else:
                    status, _, record = mode_record(guest, profile_key)
                    self.assertEqual(status, 0)
                    guest.call(0x638A73BC, record, 0)
                descriptor, sync = 0x6431D650, 0x6431D7A0
                self.assertEqual((word(vm, descriptor + 0x30), word(vm, sync)),
                                 (profile_key, expected_sync))
                actual = []

                def capture(uc, *_):
                    actual.append((uc.reg_read(arm.UC_ARM_REG_R1),
                                   uc.reg_read(arm.UC_ARM_REG_R2)))

                vm.hook_add(UC_HOOK_CODE, capture, begin=0x638A7A0E, end=0x638A7A0E)
                vm.ctl_flush_tb()
                self.assertEqual(guest.call(0x638A7908, 1, 1, 0, 1), 0)
                self.assertEqual(actual, [(descriptor, sync)])
                self.assertEqual(word(vm, 0xFC0A1120), expected_word)
                self.assertEqual(len(writes(guest)), 43)

    def test_recorded_resource_acquisition(self):
        guest, allocations = initialized_guest()
        vm = guest.vm
        # The 60p REC caller's registers at 0x638f4b12 and its 16-byte request
        # constrain the input at 0x638f4aca, just before that request is built.
        inputs = (
            (arm.UC_ARM_REG_R4, 5), (arm.UC_ARM_REG_R6, 3),
            (arm.UC_ARM_REG_R7, 0x6433DBD0), (arm.UC_ARM_REG_R8, 0x6433EE0C),
            (arm.UC_ARM_REG_R9, 0), (arm.UC_ARM_REG_R10, 0x6433D980),
            (arm.UC_ARM_REG_R11, 0), (arm.UC_ARM_REG_SP, 0x201900),
        )
        for register, value in inputs:
            vm.reg_write(register, value)
        resources = scalar_trace(vm, 0x63CD64B6, arm.UC_ARM_REG_R0)
        vm.ctl_flush_tb()
        guest.io.clear()
        vm.emu_start(0x638F4ACB, 0x638F4B16, count=5_000_000)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x638F4B16)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), 0)
        self.assertEqual(resources, [0x39])
        self.assertEqual(word(vm, 0x6433DC84), 1)
        self.assertEqual(bytes(vm.mem_read(0x201900 + 0x490, 16)),
                         struct.pack("<4I", 5, 0, 0, 0x01000000))
        self.assertEqual((allocations, guest.external, guest.service), ([24], [], []))
        sequence = writes(guest)
        self.assertEqual(len(sequence), 46)
        self.assertEqual(trace_digest([sequence]),
                         "960a96f17d553ead82aa50afd01a72d710b42cda251b0508c7d0861916f89ad9")

    def test_recorded_warm_movie_setup_and_start(self):
        guest, allocations = initialized_guest()
        vm = guest.vm
        status, sync, param = mode_record(guest, 5)
        self.assertEqual(status, 0)
        # Both independent recording snapshots have the same two calibration
        # triplets in the first 0x144 bytes of the frame-worker descriptor.
        for offset in (0xE2, 0x136):
            vm.mem_write(param + offset, struct.pack("<3H", 2346, 1564, 2819))
        self.assertEqual(hashlib.sha256(vm.mem_read(param, 0x144)).hexdigest(),
                         "7cf1badfbaf2f0f32fce4aec74d46520f7817a8dce095a66256472ac71ce6442")
        vm.mem_write(sync, struct.pack("<9I", 5, 0x101, 0, 0, 0xFFFFFFFF, 0, 7, 0, 0))

        slot = guest.scratch + 0xA500
        vm.mem_write(0x201F00, struct.pack("<3I", slot, 0, 0))
        self.assertEqual(guest.call(0x63D37FBC, guest.scratch + 0x1000, 5, 0, 0), 0)
        channel = word(vm, slot)
        manager = guest.call(0x638A81D0)
        self.assertEqual(guest.call(0x63D200E8, manager, param, sync), 0)
        self.assertEqual((word(vm, 0x641E3E94), word(vm, 0x641E3E14)), (3, 54))
        # Two RAM receipts record the cached mode and effective divisor. The
        # last guest store before setup records the pre-existing scheduler bit.
        put(vm, 0x641E3E94, 1)
        put(vm, 0x641E3E14, 72)
        put(vm, 0xFC098284, 0x40000000)
        self.assertEqual(guest.call(0x63D1FFF2, manager, channel, param, sync), 0)
        setup = writes(guest)
        self.assertEqual((len(setup), setup[133], setup[-1]), (
            345, (0x63CD6C82, 0xFC098284, 0x40000000),
            (0x63783AC4, 0xFC0A13D0, 0x08C00000)))
        self.assertEqual(trace_digest([setup]),
                         "b721cba893be0b6697fee4fac9c3234ee7972a805e856b8eda7acb89b9cfef79")
        self.assertEqual(guest.call(0x63D20078, manager, channel, 0), 0)
        self.assertEqual(writes(guest), [
            (0x637861B0, 0xFC0AD610, 1), (0x63784A50, 0xFC0A1410, 1),
            (0x63783994, 0xFC0A1310, 1), (0x637846B4, 0xFC0A1210, 1)])
        self.assertEqual((allocations, guest.external, guest.service), ([24], [], []))

    def test_recorded_warm_still_setup_and_start(self):
        guest, allocations = initialized_guest()
        vm = guest.vm
        status, sync, param = mode_record(guest, 0x0B)
        self.assertEqual(status, 0)
        # Stock still manager descriptor at its first channel setup. The two
        # plane records carry identical observed calibration words.
        for offset, value in ((0x24, 0x1814), (0x38, 0x5E8), (0x3C, 0x1034)):
            put(vm, param + offset, value)
        for offset, value in (
            (0xA8, 0x38D2), (0xAC, 0x2A00), (0xB8, 0x819), (0xC0, 0x081A081A),
            (0xCC, 0x01544400), (0xDC, 0x0245571C), (0xE0, 0x092A5400),
            (0xE8, 0x54000245),
        ):
            put(vm, param + offset, value)
            put(vm, param + offset + 0x54, value)
        self.assertEqual(hashlib.sha256(vm.mem_read(param, 0x144)).hexdigest(),
                         "45d853616818fc05156aa6a18332408e6309fb2f53e86501821782030f40eb6b")
        vm.mem_write(sync, struct.pack("<9I", 11, 0x60000101, 0, 0, 0x5F0471D4,
                                       0x60B51E64, 2, 0, 0))
        slot = guest.scratch + 0xA500
        vm.mem_write(0x201F00, struct.pack("<3I", slot, 0, 0))
        self.assertEqual(guest.call(0x63D37FBC, guest.scratch + 0x1000, 11, 0, 0), 0)
        self.assertEqual((len(writes(guest)), trace_digest([writes(guest)])),
                         (46, "960a96f17d553ead82aa50afd01a72d710b42cda251b0508c7d0861916f89ad9"))
        channel = word(vm, slot)
        manager = guest.call(0x638A81D0)
        self.assertEqual(guest.call(0x63D200E8, manager, param, sync), 0)
        put(vm, 0x641E3E94, 1)
        put(vm, 0x641E3E14, 72)
        put(vm, 0xFC098284, 0x40000000)
        self.assertEqual(guest.call(0x63D1FFF2, manager, channel, param, sync), 0)
        self.assertEqual((len(writes(guest)), trace_digest([writes(guest)])),
                         (791, "7086fc6e54c1c47b2ab2e9697cf2cb4faaf36646c16183b95226d7122dd16a7b"))
        self.assertEqual(guest.call(0x63D20078, manager, channel, 0x63D353B3), 0)
        self.assertEqual((len(writes(guest)), trace_digest([writes(guest)])),
                         (8, "ac5e6dc9fb210b88a8a8da8d60a6d790650e4cb711d88aa47499085ba1d60956"))
        self.assertEqual((allocations, guest.external, guest.service), ([24], [], []))

    def test_stock_sensor_mif_and_iif_transfer_callers(self):
        guest, _ = initialized_guest()
        vm = guest.vm
        controller = 0x641E42A4
        self.assertEqual(word(vm, word(vm, controller) + 0xFC), 0x63CDE837)
        self.assertEqual(word(vm, controller + 0x258), 0)
        expected = [
            (0x63CDD79C, 0xF3122130, 0), (0x63CDD7A2, 0xF3122138, 0),
            (0x63CDD7AE, 0xF3122148, 0), (0x63CDD7BC, 0xF3122160, 0),
            (0x63CDD7CA, 0xF3122160, 0), (0x63CDD7A8, 0xF3122144, 0),
            (0x6378A41A, 0xFC0A3200, 0), (0x6378A432, 0xFC0A3204, 1),
            (0x6378A44A, 0xFC0A3208, 0x76543210),
        ]
        for row in (4, 9, 11, 0xFF):
            with self.subTest(row=row):
                vm.mem_write(controller + 0x128, bytes([row]))
                vm.reg_write(arm.UC_ARM_REG_R4, controller)
                vm.reg_write(arm.UC_ARM_REG_SP, 0x201C00)
                guest.io.clear()
                # Run through the sensor worker's own indirect call and return.
                vm.emu_start(0x63790A81, 0x63790A8A, count=5_000_000)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x63790A8A)
                self.assertEqual(writes(guest), [] if row == 0xFF else expected)
                self.assertEqual((guest.external, guest.service), ([], []))

        transfer = 0x640BCB70
        self.assertEqual(word(vm, word(vm, transfer) + 0x1C), 0x63759E7D)
        self.assertEqual(word(vm, word(vm, transfer) + 0x20), 0x63CC1A41)
        guest.call(0x63CBE264, transfer)
        self.assertEqual(writes(guest),
                         [(0x63CC1A3C, 0xF3122404, 1), (0x63CC1A22, 0xF3122004, 0)])
        self.assertEqual((guest.external, guest.service), ([], []))

    def test_stock_formatter_gain_pair(self):
        guest = banks.DriverBanks()
        guest.setUp()
        vm = guest.vm
        descriptor = guest.scratch + 0x1000
        source = guest.scratch + 0x2000
        published = 0x64409E04
        stack = 0x201C00
        put(vm, descriptor + 4, 0xFC000000)
        for low, high, inverse_low, inverse_high in (
            (0x18B, 0x14B, 0xA5E9, 0xC5FE),
            (0x100, 0x100, 0x10000, 0x10000),
        ):
            with self.subTest(low=low, high=high):
                # Exercise the actual publisher through its memcpy return.
                # Use distinct filler bytes to check the entire 496-byte copy.
                record = bytearray(bytes(range(256)) + bytes(range(240)))
                struct.pack_into("<3H", record, 0x1E8, low, 0x100, high)
                vm.mem_write(source, bytes(record))
                vm.reg_write(arm.UC_ARM_REG_R0, source)
                vm.reg_write(arm.UC_ARM_REG_SP, stack)
                vm.emu_start(0x63BE4125, 0x63BE4134, count=10_000)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x63BE4134)
                self.assertEqual(vm.mem_read(published, len(record)), record)

                # Resume at the observed halfword loads in the consumer.
                vm.reg_write(arm.UC_ARM_REG_R4, published)
                vm.reg_write(arm.UC_ARM_REG_SP, stack)
                vm.emu_start(0x63DC4FCB, 0x63DC4FE6, count=40)
                self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x63DC4FE6)
                packed = word(vm, stack + 0x18)
                self.assertEqual(packed, ((high << 2) << 16) | (low << 2))
                self.assertEqual((guest.external, guest.service), ([], []))
                self.assertEqual(guest.call(0x63788E34, descriptor, packed), 0xFC000000)
                self.assertEqual(writes(guest), [
                    (0x63788B5A, 0xFC0A5128, low << 2),
                    (0x63788B66, 0xFC0A512C, high << 2),
                    (0x63788BA6, 0xFC0A5158, low << 2),
                    (0x63788BB2, 0xFC0A515C, high << 2),
                    (0x63788B72, 0xFC0A5130, inverse_low),
                    (0x63788B7E, 0xFC0A5134, inverse_high),
                    (0x63CDC816, 0xFC0A5160, inverse_low),
                    (0x63788BBE, 0xFC0A5164, inverse_high),
                ])

    def test_repeated_iif_stream_tables_and_formatter_copy(self):
        guest, _ = initialized_guest()
        vm = guest.vm
        data = guest.scratch + 0x2000
        # First 33 source words at the stock caller; the final source word
        # at +0x84 is zero in both stable preview and recording RAM receipts.
        params = (
            0x0201025A, 1, 0x30000, 0x01F90259, 0x30000, 0x01F90259, 1,
            0x40004, 0, 5, 0x03700001, 0, 0x201, 0, 1, 0x0208025A, 0,
            0x01F80259, 0x1001C, 0x01F80259, 0, 0x01F80259, 0x0204025A,
            0, 0, 1, 0x01F801F5, 0, 0x1F5, 0, 0, 0, 0x03700001, 0,
        )
        vm.mem_write(data, struct.pack("<34I", *params))
        guest.call(0x63762548, 0xF3120000, data)
        first = writes(guest)
        guest.call(0x63762AB4, 0xF3120000, data)
        second = writes(guest)
        self.assertEqual((len(first), len(second)), (15, 19))
        self.assertEqual(trace_digest([first + second]),
                         "73b0fd7ce0d3e935815a21f8d8791140ffefba0d95212dd88c0e84978ab53ac4")

        # Distinguishable halfwords establish packing order in the 64-word
        # formatter table. This calibration input is a constructed fixture.
        descriptor = guest.scratch + 0x1000
        put(vm, descriptor + 4, 0xFC000000)
        vm.mem_write(data, struct.pack("<128H", *range(128)))
        guest.call(0x63CDBEDA, descriptor, data)
        self.assertEqual([(address, value) for _, address, value in writes(guest)],
                         [(0xFC0A3F00 + 4*i, ((2*i) << 16) | (2*i + 1)) for i in range(64)])
        self.assertEqual((guest.external, guest.service), ([], []))
