"""E8151. The native link-window selector and two stock half-press transactions."""

import hashlib
import json
import re
import struct
import unittest

from unicorn import UC_HOOK_CODE, arm_const as arm

from project_paths import PROJECT_ROOT
from tests.test_dfeout_dfetop_linked import put, word
from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_mode_timing_callers import initialized_guest, mode_record, writes
from tests.test_dfeout_physical_receiver_profile import LANES, LINK, TRAIN, final_words, mismatch, physical_words


ROW = (0xFC0A1350, 0xFC0A1354, 0xFC0A1358, 0xFC0A135C)
REPEATED_VALUE = 0x3FFE3FFE
ROWS = {
    0: (0x63E06C10, 0, ()),
    1: (0x6452D080, 0x63E09D2C, (0, 0x01FB034C, REPEATED_VALUE, REPEATED_VALUE)),
    2: (0x6452D288, 0x63E0CE94, (REPEATED_VALUE, REPEATED_VALUE, 0x000D0351, 0x05F10361)),
    3: (0x6452CC34, 0x63E0F1D8, (0, 0x01FB034C, 0x000D0351, 0x05F10361)),
}
CAPTURE = PROJECT_ROOT / 'artifacts/analysis/dfeout-qemu-8143/still-params'
HASHES = {
    'trace.txt': 'e57ea426c07dc88efaf35ff1e776d707df1342398271e2f89ffb47ae8925e3e1',
    'events.jsonl': '26c858dda9a5f3a4062b12d11ba91de09c212b49b5ab1f48e357f91aff7e1da3',
    'prior-graph.bin': '3f0b6519a61a0d869b26dfac98ada3d68be6b683ef6c05c948f890d67f050655',
    'event-graph.bin': '476c3302f71afb75d08548ea09d6173adfb41318ce89d3dce9f1e1ca2b18b088',
}


def replay(flags, qualified_clock=False, guard_offset=None):
    guest, _ = initialized_guest()
    vm = guest.vm
    status, sync, param = mode_record(guest, 3)
    guest.assertEqual(status, 0)
    slot = guest.scratch + 0xA500
    vm.mem_write(0x201F00, struct.pack('<3I', slot, 0, 0))
    guest.assertEqual(guest.call(0x63D37FBC, guest.scratch + 0x1000, 3, 0, 0), 0)
    channel = word(vm, slot)
    vm.mem_write(sync + 4, bytes(flags))
    manager = guest.call(0x638A81D0)
    guest.assertEqual(guest.call(0x63D200E8, manager, param, sync), 0)
    guest.assertEqual((word(vm, 0x641E3E94), word(vm, 0x641E3E14)), (3, 54))
    if qualified_clock:
        put(vm, 0x641E3E94, 1)
        put(vm, 0x641E3E14, 72)

    guest.assertEqual(guest.call(0x6377D2C4), 0)
    if guard_offset is not None:
        vm.mem_write(0x64040240 + guard_offset, bytes([1]))
        guest.assertEqual(guest.call(0x6377D2C4), 1)
    index = flags[0] + 2 * (flags[1] if guard_offset is None else 0)
    descriptor, script, values = ROWS[index]
    observed = {}
    sites = {
        0x63789760: (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_LR),
        0x63789770: (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R5),
        0x6378977A: (arm.UC_ARM_REG_R0,),
        0x63784046: (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R4),
        0x63784050: (arm.UC_ARM_REG_R0,),
    }

    def observe(uc, pc, _width, _data):
        observed.setdefault(pc, []).append(tuple(uc.reg_read(reg) for reg in sites[pc]))

    for pc in sites:
        vm.hook_add(UC_HOOK_CODE, observe, begin=pc, end=pc)
    vm.ctl_flush_tb()
    guest.assertEqual(guest.call(0x63D1FC34, channel, param, sync), 0)
    guest.assertEqual((guest.external, guest.service), ([], []))
    guest.assertEqual(observed[0x63789760], [(0x37, 0x1E, index, 0x6377D7B7)])
    guest.assertEqual(observed[0x63789770], [(0x6452CD10, index + 0x2E)])
    guest.assertEqual(word(vm, 0x6452CD10 + 0xB8 + 4 * index), descriptor if index else 0)
    guest.assertEqual(observed[0x6378977A], [(descriptor,)])
    guest.assertEqual(observed[0x63784046], [(descriptor, 0x641E406C)])
    guest.assertEqual(word(vm, word(vm, 0x641E406C) + 0x10), 0x63784005)
    guest.assertEqual(word(vm, descriptor + 8), script)
    guest.assertEqual(observed.get(0x63784050, []), [(script,)] if script else [])
    stores = writes(guest)
    guest.assertEqual([(pc, a, v) for pc, a, v in stores if a in ROW],
                      [(0x6378974E, a, v) for a, v in zip(ROW, values)])
    return final_words(stores, TRAIN) | final_words(stores, LINK)


class LinkWindowSelector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_native_descriptor_selection(self):
        physical = physical_words()
        for flags, qualified, size, mismatches in (
            ((0, 0), False, 3, {0xFC0A13D0}),
            ((0, 1), False, 85, set(ROW) | {0xFC0A13D0}),
            ((1, 0), False, 85, {0xFC0A13D0}),
            ((1, 1), False, 85, set(ROW[2:]) | {0xFC0A13D0}),
            ((1, 0), True, 85, set()),
            ((1, 1), True, 85, set(ROW[2:])),
        ):
            with self.subTest(flags=flags, qualified_clock=qualified):
                words = replay(flags, qualified)
                self.assertEqual(len(words), size)
                self.assertEqual(int.from_bytes(words[0xFC0A13D0], 'little'),
                                 0x06720000 if qualified else 0x08980000)
                self.assertEqual(mismatch(words, physical, LANES), mismatches)

    def test_either_guard_byte_suppresses_the_second_flag(self):
        for offset in (0, 0x41):
            with self.subTest(offset=offset):
                result = replay((1, 1), guard_offset=offset)
                self.assertEqual(mismatch(result, physical_words(), LANES), {0xFC0A13D0})

    def test_two_stock_half_press_transitions(self):
        if not all((CAPTURE / name).is_file() for name in HASHES):
            self.skipTest('the E8143 still-params capture is required')
        files = {name: (CAPTURE / name).read_bytes() for name in HASHES}
        self.assertEqual({name: hashlib.sha256(data).hexdigest() for name, data in files.items()}, HASHES)
        for name in ('prior-graph.bin', 'event-graph.bin'):
            graph = files[name]
            self.assertEqual((struct.unpack_from('<I', graph, 0xE94)[0],
                              struct.unpack_from('<I', graph, 0xE14)[0]), (1, 72))
        events = [json.loads(line) for line in files['events.jsonl'].splitlines()]
        edges = {e['event']: e['t'] for e in events if isinstance(e['event'], str)}
        physical = physical_words()
        wanted = replay((1, 1)).keys()
        state = {}
        transactions = []
        next_differences = []
        complete_match = False
        context = None
        row = []
        frame = re.compile(rb'frame_params\s+n=(\d+) .*?r1=([\da-f]+).*?m\[[\da-f]+\]=([\da-f ]+)')
        store = re.compile(rb't=([.\d]+) cpu=\d+ STORE pc=([a-f0-9]+) addr=([a-f0-9]+) val=([a-f0-9]+)')
        for line in files['trace.txt'].splitlines():
            m = frame.search(line)
            if m:
                descriptor_words = m[3].split()
                context = (int(m[1]), int(m[2], 16), int(descriptor_words[12], 16))
            m = store.search(line)
            if m is None:
                continue
            pc, addr, value = (int(m[key], 16) for key in (2, 3, 4))
            if addr not in wanted:
                continue
            if addr == ROW[0]:
                before = state.copy()
                row = []
            state[addr] = value.to_bytes(4, 'little')
            if complete_match and bytes(state[addr][i] for i in LANES) != physical[addr]:
                next_differences.append((float(m[1]), addr, value))
                complete_match = False
            if addr in ROW:
                row.append((pc, addr, value))
            if addr == ROW[-1] and [v for _, _, v in row] == list(ROWS[1][2]):
                self.assertEqual([(pc, a) for pc, a, _ in row], [(0x6378974E, a) for a in ROW])
                self.assertEqual(before.keys(), wanted)
                self.assertEqual(mismatch(before, physical, LANES), set(ROW))
                self.assertEqual(mismatch(state, physical, LANES), set())
                self.assertLess(edges['S1 down'], float(m[1]))
                self.assertLess(float(m[1]), edges['S2 down'])
                transactions.append((context, float(m[1])))
                complete_match = True
        self.assertEqual(transactions, [((117, 2, 3), 936395.610351), ((121, 2, 3), 936395.908475)])
        self.assertEqual(next_differences, [(936395.764534, ROW[0], REPEATED_VALUE),
                                            (936396.064110, ROW[0], REPEATED_VALUE)])
