"""E8131. Stock SLVS descriptor rows and the scope of OfSgc bank-two programming."""

import csv
import json
import struct
import unittest

from unicorn import UC_MEM_WRITE

from project_paths import PROJECT_ROOT
from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import word
from tests.test_dfeout_header_lookup_replay import HEADERS
from tests.test_dfeout_o2e_resources_replay import RESOURCE_TABLE
from tests.test_dfeout_preview_driver_sequence import GOLDEN, replay


class ModePrograms(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def test_receive_rows_and_runtime_overrides(self):
        machine = banks.DriverBanks()
        machine.setUp()
        vm = machine.vm
        controller = 0x641E42A4
        self.assertEqual(word(vm, controller), 0x644FB4A0)
        obj = controller + 0x8C
        runtime = word(vm, 0x645A7E8C)
        self.assertEqual(runtime, 0x64040460)
        keys = struct.unpack("<19I", vm.mem_read(0x63E12F8C, 19 * 4))
        self.assertEqual(len(set(keys)), 19)
        for live in ((3, 2, 15, 15), (1, 0, 10, 5)):
            for offset, value in zip((0x7A, 0x7B, 0x7E, 0x7F), live):
                vm.mem_write(runtime + offset, bytes([value]))
            for expected, key in enumerate(keys):
                with self.subTest(key=hex(key), live=live):
                    row = machine.call(0x63CDDE38, 0, key, 0x63E12F8C, 19)
                    self.assertEqual(row, expected)
                    for base in (0xFC0F0000, 0xFC02A000, 0xF3122000, 0xF3123000):
                        vm.mem_write(base, bytes(4096))
                    self.assertEqual(machine.call(0x637913B4, obj, row, 0), 1)
                    writes = [(a - 0xFC0F0000, v) for _, op, a, n, v in machine.io
                              if op == UC_MEM_WRITE and n == 4 and 0xFC0F0000 <= a < 0xFC0F0200]
                    self.assertEqual(writes[:2], [(0x50, 0), (0x150, 0)])
                    self.assertEqual(writes[-2:], [(0x50, 1), (0x150, 1)])
                    self.assertEqual([v for a, v in writes if a == 0],
                                     [0, 0, 0, 0, 0x01000000, 0x01030000, 0x0103FF00, 0x0103FFFF])
                    last = dict(writes)
                    for base in (0, 0x100):
                        mode = 0x70 if key in (0x0B, 0x37, 0x2F) else 0x60
                        self.assertEqual((last[base+0x54], last[base+0x88]), (mode, mode))
                        self.assertEqual(last[base+0x84], 4 if mode == 0x70 else 3)
                    self.assertEqual(tuple(last[a] for a in (0xC4, 0x1C4, 0x74, 0x174)), live)
                    self.assertEqual(bytes(vm.mem_read(obj + 0x8C, 4)), bytes([15]) * 4)
        self.assertEqual(machine.call(0x63CDDE38, 0, 0xFE, 0x63E12F8C, 19), 0xFF)
        machine.call(0x637913B4, obj, 0xFF, 0)
        self.assertEqual(machine.io, [])

    def test_capture_is_a_single_configuration(self):
        path = PROJECT_ROOT / "docs/dfeout-map/live-mmio-m-mode.jsonl"
        samples = {}
        for line in path.read_text().splitlines():
            row = json.loads(line)
            if row["page_pa"] == "0xfc0f0000":
                self.assertEqual((row["mode"], row["length"], row["sigbus"]), ("M-mode-liveview", 256, False))
                samples.update({int(x["off"], 16): int(x["val"], 16) for x in row["nonzero_words"]})
        self.assertEqual([samples[x] for x in (0x50, 0x150, 0x80, 0x180, 0xC4, 0x1C4)],
                         [0x10001, 0x10001, 0xF000F, 0xF000F, 0x30003, 0x20002])

    def test_third_formatter_bank_in_each_default_program(self):
        machine = banks.DriverBanks()
        machine.setUp()
        vm = machine.vm
        masks = [word(vm, word(vm, RESOURCE_TABLE + 4*i) + 0x28) for i in range(26)]
        self.assertTrue(all(masks))
        self.assertEqual(sum(bool(m & (1 << 10)) for m in masks), 0)
        self.assertEqual(sum(bool(m & (1 << 8)) for m in masks), 17)
        self.assertEqual([word(vm, h + 0x2C) for h in HEADERS], [0] * 13)
        with GOLDEN.open() as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), 20)
        for row in rows:
            public, drive, resource = (int(row[k], 0) for k in ("public", "drive", "resource"))
            with self.subTest(drive=drive, resource=resource):
                stages, _ = replay(public, drive, resource)
                writes = [(a, v) for stage in stages for _, a, v in stage]
                self.assertFalse(any(0xFC0AF000 <= a < 0xFC0B0000 for a, _ in writes))
                if resource != 0x2F:
                    self.assertEqual(sum(0xFC0AD000 <= a < 0xFC0AE000 for a, _ in writes), 27)
