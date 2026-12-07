"""E8150. Match the retained M-mode observation to stock receiver programs."""

import hashlib
import itertools
import json
import re
import struct
import unittest
from collections import Counter
from typing import NamedTuple

from project_paths import PROJECT_ROOT
from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import word
from tests.test_dfeout_mode_timing_callers import initialized_guest, mode_record, writes


CAPTURE = PROJECT_ROOT / 'docs/dfeout-map/live-mmio-m-mode.jsonl'
CAPTURE_SHA = '062a2a6bdd8aa95346edb44d7cc2cf3fd5742de05f6634f0eef1fc239040916f'
TRAIN = range(0xFC0A1200, 0xFC0A1300)
LINK = range(0xFC0A1300, 0xFC0A1400)
SLVS = range(0xFC0F0000, 0xFC0F0200)
LANES = (0, 3, 0, 3)


class ProfileProgram(NamedTuple):
    key: int
    interface_stores: tuple
    format: tuple[int, int, int]
    receiver: dict[int, bytes]
    link: dict[int, bytes]
    slvs: dict[int, bytes]


def physical_words():
    data = CAPTURE.read_bytes()
    if hashlib.sha256(data).hexdigest() != CAPTURE_SHA:
        raise ValueError('Unrecognized physical M-mode observation')
    words = {}
    for line in data.splitlines():
        entry = json.loads(line)
        if entry['sigbus']:
            continue
        base = int(entry['page_pa'], 16)
        start = int(entry['offset'], 16)
        for offset in range(start, start + entry['length'], 4):
            words[base + offset] = bytes(4)
        for item in entry['nonzero_words']:
            words[base + int(item['off'], 16)] = int(item['val'], 16).to_bytes(4, 'little')
    return words


def mismatch(original, observed, lanes):
    return {address for address, value in original.items()
            if bytes(value[i] for i in lanes) != observed[address]}


def final_words(stores, aperture):
    return {address: value.to_bytes(4, 'little') for _, address, value in stores
            if address in aperture}


def profile_program(ordinal):
    guest, _ = initialized_guest()
    vm = guest.vm
    table = 0x63E12F8C
    key = word(vm, table + ordinal * 4)
    guest.assertEqual(guest.call(0x63CDDE38, 0, key, table, 19), ordinal)
    runtime = word(vm, 0x645A7E8C)
    for offset, value in zip((0x7A, 0x7B, 0x7E, 0x7F), (3, 2, 15, 15)):
        vm.mem_write(runtime + offset, bytes([value]))
    guest.assertEqual(guest.call(0x637913B4, 0x641E4330, ordinal, 0), 1)
    interface_stores = writes(guest)
    slvs = final_words(interface_stores, SLVS)
    guest.assertEqual((len(interface_stores), len(slvs)), (43, 23))

    status, sync, param = mode_record(guest, key)
    guest.assertEqual(status, 0)
    slot = guest.scratch + 0xA500
    vm.mem_write(0x201F00, struct.pack('<3I', slot, 0, 0))
    guest.assertEqual(guest.call(0x63D37FBC, guest.scratch + 0x1000, key, 0, 0), 0)
    channel = word(vm, slot)
    vm.mem_write(sync + 4, bytes([1, 1]))
    manager = guest.call(0x638A81D0)
    guest.assertEqual(guest.call(0x63D200E8, manager, param, sync), 0)
    guest.assertEqual(guest.call(0x63D1FC34, channel, param, sync), 0)
    stores = writes(guest)
    geometry = 0x63E129E8 + ordinal * 76
    profile = (word(vm, geometry + 0x1C) & 0xFFFF, word(vm, geometry + 0x3C) & 0xFFFF,
               vm.mem_read(0x63E12621 + ordinal * 32, 1)[0])
    return ProfileProgram(key, tuple(interface_stores), profile, final_words(stores, TRAIN),
                          final_words(stores, LINK), slvs)


class PhysicalReceiverProfile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_select_profile_then_check_other_banks(self):
        observed = physical_words()
        runs = [profile_program(i) for i in range(19)]
        counts = Counter(run.interface_stores for run in runs)
        self.assertEqual(sorted(counts.values()), [3, 16])
        common, _ = counts.most_common(1)[0]
        formats = {run.format for run in runs if run.interface_stores == common}
        self.assertTrue({(6000, 4000, 12), (1996, 1122, 11), (1752, 986, 11)} <= formats)
        matches = []
        for run in runs:
            self.assertEqual(len(run.receiver), 36)
            for lanes in itertools.product(range(4), repeat=4):
                if not mismatch(run.receiver, observed, lanes):
                    matches.append((run.key, lanes))
        self.assertEqual(matches, [(3, LANES)])
        preview = runs[9]
        self.assertEqual((preview.key, preview.format), (3, (1996, 800, 11)))
        self.assertEqual(len(mismatch(preview.receiver, observed, (0, 1, 2, 3))), 10)
        self.assertEqual(mismatch(preview.slvs, observed, LANES), set())
        self.assertEqual(len(preview.link), 49)
        self.assertEqual(mismatch(preview.link, observed, LANES), {0xFC0A1358, 0xFC0A135C, 0xFC0A13D0})

    def test_two_independent_stock_preview_runs(self):
        captures = PROJECT_ROOT / 'artifacts/analysis/dfeout-qemu-8143'
        traces = (
            ('run60', 935473.194386, 'ebf972f7b75aabaef1bfaa4091f9dcc9b46eacd7120342d69a86379a7b01926d'),
            ('full-idle', 936008.8, 'f20457134501ba28b86e590d832cc421cf37ad2197fc45de194c819ff63d06f4'),
        )
        if not all((captures / name / 'trace.txt').is_file() for name, _, _ in traces):
            self.skipTest('local E8143 full-system preview traces required')
        observed = physical_words()
        preview = profile_program(9)
        wanted = preview.receiver.keys() | preview.link.keys()
        pattern = re.compile(rb't=([.\d]+) cpu=\d+ STORE pc=[0-9a-f]+ addr=([0-9a-f]+) val=([0-9a-f]+)')
        for name, cutoff, digest in traces:
            with self.subTest(run=name):
                raw = (captures / name / 'trace.txt').read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                final = {}
                for event in pattern.finditer(raw):
                    if float(event[1]) < cutoff:
                        addr = int(event[2], 16)
                        if addr in wanted:
                            final[addr] = int(event[3], 16).to_bytes(4, 'little')
                self.assertEqual(set(final), wanted)
                self.assertEqual(mismatch(final, observed, LANES), {0xFC0A1358, 0xFC0A135C})
