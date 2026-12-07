"""E8129. Original resource acquire, mode-dependent setup, and channel Start."""

import csv
import hashlib
from pathlib import Path
import re
import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_MEM_WRITE
from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import link_allocation
from tests.test_dfeout_o2e_resources_replay import DEFAULT_RESOURCE


ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "docs/evidence/manifests/8129-dfeout-driver-sequences.csv"


def replay(public, drive, resource):
    """Return three lists of original (store PC, MMIO address, word value) tuples."""
    machine = banks.DriverBanks()
    machine.setUp()
    vm = machine.vm
    vm.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xF00000)
    vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    allocations = link_allocation(machine)
    player, lookups = [], []

    def observe(pc, register, sink):
        vm.hook_add(UC_HOOK_CODE, lambda uc, *_: sink.append(uc.reg_read(register)),
                    begin=pc, end=pc)

    observe(0x63789740, arm.UC_ARM_REG_R0, player)
    observe(0x637899BC, arm.UC_ARM_REG_R1, lookups)
    vm.ctl_flush_tb()
    stages = []

    def stage(pc, *args):
        machine.assertEqual(machine.call(pc, *args), 0)
        writes = []
        for site, op, address, width, value in machine.io:
            if op == UC_MEM_WRITE:
                machine.assertEqual(width, 4)
                writes.append((site, address, value))
        stages.append(writes)

    slot = machine.scratch + 0x1000
    sync, param, flags = slot + 0x200, slot + 0x400, slot + 0x600
    stage(0x63CD64B6, resource, slot)
    channel, = struct.unpack("<I", vm.mem_read(slot, 4))
    machine.assertEqual(channel, 1)
    vm.mem_write(sync, struct.pack("<I2B", public, 1, 1))
    vm.mem_write(flags, struct.pack("<I", 1))
    stage(0x63D1FC34, channel, param, sync)
    stage(0x63D1FC4E, channel, flags, 0)
    machine.assertEqual(lookups, [drive, drive])
    machine.assertEqual(allocations, [24])
    return stages, player


def trace_digest(stages):
    digest = hashlib.sha256()
    for stage in stages:
        digest.update(struct.pack("<I", len(stage)))
        for event in stage:
            digest.update(struct.pack("<3I", *event))
    return digest.hexdigest()


class PreviewDriverSequence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()
        with GOLDEN.open() as source:
            cls.rows = list(csv.DictReader(source))

    def test_public_conversion_and_default_resources(self):
        machine = banks.DriverBanks()
        machine.setUp()
        modes = {}
        for public in range(1, 0xD0):
            drive = machine.call(0x638A7C94, 0, public)
            resource = machine.call(0x637898AC, drive)
            self.assertEqual(resource, DEFAULT_RESOURCE.get(drive, 0))
            if resource:
                modes.setdefault(drive, []).append(public)
        self.assertEqual(set(modes), set(DEFAULT_RESOURCE))
        expected = {(publics[0], drive, DEFAULT_RESOURCE[drive]) for drive, publics in modes.items()}
        expected.add((0x13, 0, 0x2F))
        rows = [tuple(int(row[k], 0) for k in ("public", "drive", "resource")) for row in self.rows]
        self.assertCountEqual(expected, rows)

    def test_all_ordered_driver_writes(self):
        for row in self.rows:
            public, drive, resource = (int(row[k], 0) for k in ("public", "drive", "resource"))
            with self.subTest(drive=drive, resource=resource):
                stages, player = replay(public, drive, resource)
                self.assertEqual(list(map(len, stages)), [int(row[k]) for k in (
                    "acquire_writes", "param_writes", "start_writes")])
                self.assertEqual(len(player), int(row["player_calls"]))
                self.assertEqual(trace_digest(stages), row["sequence_sha256"])
                acquire, param, start = [[(a, v) for _, a, v in items] for items in stages]
                self.assertIn((0xFC0A13DC, 0), acquire)
                self.assertEqual((0xFC0A7000, 1) in acquire, resource != 0x2F)
                self.assertGreater(len(param), 100)
                self.assertEqual((0xFC0A9200, 1) in start, resource == 0x2F)
                self.assertLess(start.index((0xFC0A1310, 1)), start.index((0xFC0A1210, 1)))

    def test_ranked_standalone_comparison(self):
        src = ROOT / "research/zve10/research/device/zve10_ram_boot"
        runner = (src / "senser_bayer_runner.c").read_bytes()
        header = (src / "bayer_sensor_tables.h").read_bytes()
        self.assertEqual(hashlib.sha256(runner).hexdigest(),
                         "75b761b7f7dbde97dfe23dc0c08a8f16c0f350ba2905d68312192abc66cc9e6c")
        self.assertEqual(hashlib.sha256(header).hexdigest(),
                         "15b268bd6461ab53b60b2490d90cf2b674dada8b252cd83e56bcdb7ee0c3aaa9")
        body = runner.decode().split("static int run_rdcw0(void) {")[1].split("for (uint32_t s = 0U;")[0]
        table = header.decode().split(" dfe_mode5_setup_writes[] = {")[1].split("};")[0]
        pairs = [(int(a,16), int(v,16)) for a,v in re.findall(r"\{ (0x[\da-f]+)U, (0x[\da-f]+)U \}", table)]
        self.assertEqual(len(pairs),145)
        self.assertIn("a >= 0xfc0a1200U && a <= 0xfc0a13ecU", body)
        middle = [(a, v) for a,v in pairs if 0xFC0A1200 <= a <= 0xFC0A13EC]
        self.assertEqual(len(middle),86)

        def scalar(token):
            if token == "BAYER_DST_PA":
                return 0x25200000
            if token == "RDCW0_BASE":
                return 0xFC0A9200
            if token.startswith("RDCW0_BASE + "):
                return 0xFC0A9200 + int(token.split(" + ")[1].rstrip("U"),0)
            return int(token.rstrip("U"),0)

        stand = []
        for address, value in re.findall(r"w32\((.+?), (.+?)\);", body):
            if (address, value) == ("a", "dfe_mode5_setup_writes[i].value"):
                stand.extend(middle)
            else:
                stand.append((scalar(address),scalar(value)))
        stages, _ = replay(0x13, 0, 0x2F)
        stock = [(a,v) for stage in stages for _,a,v in stage]
        self.assertEqual((len(stock),len(stand)),(284,118))
        def positions(items, pair):
            return [i for i, item in enumerate(items,1) if item == pair]
        for pair, before, counterpart in (
            ((0xFC0A0154, 0x40000000), [2], [4]),
            ((0xFC0A0180, 0x10000), [12], [5]),
            ((0xFC0A13DC, 0), [18], []),
            ((0xFC0A1210, 0), [19], []),
            ((0xFC0A9000, 4), [23], [107]),
            ((0xFC0A8700, 0x100), [25], [100]),
            ((0xFC0A9200, 1), [282], []),
            ((0xFC0A1310, 1), [283], [117]),
            ((0xFC0A1210, 1), [284], [118]),
        ):
            self.assertEqual(positions(stock, pair),before)
            self.assertEqual(positions(stand, pair),counterpart)
        self.assertEqual(stand[115],(0xFC0A9200,3))
