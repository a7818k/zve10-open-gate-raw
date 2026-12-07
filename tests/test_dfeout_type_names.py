"""E8120, original ORIL type-name comparison for the DFE string inventory."""

import csv
import hashlib
import struct
import unittest

import unicorn as u
from unicorn import arm_const as arm

from project_paths import PROJECT_ROOT
from tools.research.dfeout_dashboard import load_shards
from tests.test_avcam_s2c_mif_and_isp_contracts import BASE, IMAGE_SHA256, _find_avcam_image

TABLE = PROJECT_ROOT / "docs/dfeout-map/type-name-operands.csv"
COMPARE = 0x63AB30D4
STRCMP = 0x63ABA128
STACK = 0x200000
SAMPLE = 0x300000
STOP = 0x410000


class TypeNames(unittest.TestCase):
    def receipts(self):
        with TABLE.open(encoding="ascii", newline="") as stream:
            return list(csv.DictReader(stream))

    def test_recorded_names_match_the_shards(self):
        rows = self.receipts()
        mapped = {(shard["domain"], item["va"]) for shard in load_shards(TABLE.parent)
                  for item in shard["strings"] if "E8120" in item["evidence"]}
        self.assertTrue(rows)
        self.assertEqual(len({row["name"] for row in rows}), len(rows))
        self.assertEqual({(row["domain"], row["name"]) for row in rows}, mapped)

    def test_native_type_name_equality(self):
        path = _find_avcam_image()
        if path is None:
            self.skipTest("local ILCE-6400 2.00 image required")
        image = path.read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), IMAGE_SHA256)
        vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        vm.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A9)
        vm.mem_map(BASE, (len(image) + 4095) & ~4095, u.UC_PROT_READ)
        vm.mem_write(BASE, image)
        for page in {COMPARE & ~4095, STRCMP & ~4095}:
            vm.mem_protect(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        for page in (SAMPLE, STACK):
            vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        visits = []
        vm.hook_add(u.UC_HOOK_CODE, lambda uc, va, *_: visits.append(
            (uc.reg_read(arm.UC_ARM_REG_R0), uc.reg_read(arm.UC_ARM_REG_R1))),
            begin=STRCMP, end=STRCMP)
        for row in self.receipts():
            name, descriptor, vptr = (int(row[k], 16) for k in ("name", "descriptor", "vptr"))
            self.assertEqual(struct.unpack_from("<II", image, descriptor - BASE), (vptr, name))
            self.assertIn(vptr, (0x64501568, 0x64501598, 0x645016D0))
            start = name - BASE
            raw = image[start:image.index(b"\0", start)]
            # The original comparator skips one leading '*' in the public name.
            public = raw.removeprefix(b"*")
            self.assertTrue(public and not public.startswith(b"*"))
            vm.mem_write(SAMPLE, struct.pack("<II", vptr, SAMPLE + 0x100))
            for match in (True, False):
                with self.subTest(name=hex(name), match=match):
                    text = public if match else public[:-1] + bytes([public[-1] ^ 1])
                    vm.mem_write(SAMPLE + 0x100, text + b"\0")
                    visits.clear()
                    vm.reg_write(arm.UC_ARM_REG_R0, descriptor)
                    vm.reg_write(arm.UC_ARM_REG_R1, SAMPLE)
                    vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
                    vm.reg_write(arm.UC_ARM_REG_SP, STACK + 0x800)
                    vm.emu_start(COMPARE | 1, STOP, count=5000)
                    self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), STOP)
                    first = name + len(raw) - len(public)
                    self.assertEqual(visits, [(first + i, SAMPLE + 0x100 + i)
                                              for i in range(len(public) + int(match))])
                    self.assertEqual(vm.reg_read(arm.UC_ARM_REG_R0), int(match))
                    self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), STACK + 0x800)
