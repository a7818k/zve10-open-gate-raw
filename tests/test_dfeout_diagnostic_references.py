"""Reproduce the numeric, two-input diagnostic receipts in E8119 on stock code."""

import csv
import hashlib
import struct
import unittest

import unicorn as u
from unicorn import arm_const as arm

from project_paths import PROJECT_ROOT
from tools.research.dfeout_dashboard import load_shards
from tests.test_avcam_s2c_mif_and_isp_contracts import BASE, IMAGE_SHA256, _find_avcam_image

RECEIPTS = PROJECT_ROOT / "docs/dfeout-map/diagnostic-operands.csv"
STACK = 0x200000
SCRATCH = 0x300000
RETURN = 0x410000
FORMATTER = 0x63ABEA24
# Original wrapper -> (format argument, first instruction after vsnprintf, capacity).
WRAPPERS = {
    0x6393FF0C: (0, 0x6393FF30, 129),
    0x637645E0: (0, 0x637645FA, 129),
    0x63B1D2EC: (2, 0x63B1D312, 256),
}
DISCARD = 0x63C154F4
GPRS = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))


def read_receipts():
    with RECEIPTS.open(encoding="ascii", newline="") as stream:
        return list(csv.DictReader(stream))


def prepare_guest(image, variant):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A9)
    size = (len(image) + 4095) & ~4095
    vm.mem_map(BASE, size, u.UC_PROT_READ)
    vm.mem_write(BASE, image)
    vm.mem_protect(BASE, 0x63DD6000 - BASE, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_protect(0x635DC000, 0x4000, u.UC_PROT_READ)
    rw = u.UC_PROT_READ | u.UC_PROT_WRITE
    for page in (0x643AA000, 0x6455E000):
        vm.mem_protect(page, 4096, rw)
    ptr = SCRATCH + 0x8000 + 0x1000 * variant
    for address, length in ((STACK, 0x10000), (SCRATCH, 0x20000)):
        vm.mem_map(address, length, rw)
        vm.mem_write(address, struct.pack("<I", ptr) * (length // 4))
    vm.mem_write(ptr, (b"probe-A\0", b"probe-B\0")[variant])
    for reg in GPRS:
        vm.reg_write(reg, ptr)
    vm.reg_write(arm.UC_ARM_REG_SP, STACK + 0x9000)
    vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
    vm.reg_write(arm.UC_ARM_REG_CPSR, vm.reg_read(arm.UC_ARM_REG_CPSR) & ~0xF600FC00)
    return vm


class DiagnosticReferences(unittest.TestCase):
    def test_receipt_identity(self):
        rows = read_receipts()
        self.assertTrue(rows)
        self.assertEqual(len({row["string"] for row in rows}), len(rows))
        mapped = {(shard["domain"], item["va"]) for shard in load_shards(RECEIPTS.parent)
                  for item in shard["strings"] if "E8119" in item["evidence"]}
        self.assertEqual({(row["domain"], row["string"]) for row in rows}, mapped)
        for row in rows:
            self.assertIn(int(row["sink"], 16), {*WRAPPERS, DISCARD})
            self.assertIn(int(row["arg"]), range(4))

    def verify(self, image, row, variant):
        va, load, add, literal, call, sink, stop = (
            int(row[key], 16) for key in ("string", "load", "add", "literal", "call", "sink", "stop")
        )
        rd, arg = int(row["rd"]), int(row["arg"])
        word = struct.unpack_from("<I", image, literal - BASE)[0]
        self.assertEqual((word + add + 4) & 0xFFFFFFFF, va)
        vm = prepare_guest(image, variant)

        def run(start, until, budget):
            vm.emu_start(start | 1, until, count=budget)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), until, f"from {start:#x}")

        # Observe both the real pool read and the value actually consumed by ADD PC.
        reads = []
        vm.hook_add(u.UC_HOOK_MEM_READ, lambda uc, access, a, n, *_: reads.append(
            (uc.reg_read(arm.UC_ARM_REG_PC), a, n)), begin=literal, end=literal + 3)
        run(load, add, 256)
        self.assertIn((load, literal, 4), reads)
        self.assertEqual(vm.reg_read(GPRS[rd]), word)
        self.assertEqual(struct.unpack_from("<H", image, add - BASE)[0], 0x4478 | (rd & 7) | ((rd & 8) << 4))
        run(add, call, 64)
        self.assertEqual(vm.reg_read(GPRS[arg]), va)
        run(call, sink, 1)
        if sink == DISCARD:
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_LR) & ~1, stop)
            sp = vm.reg_read(arm.UC_ARM_REG_SP)
            run(sink, stop, 5)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_SP), sp)
            self.assertEqual(vm.reg_read(GPRS[0]), 0)
            return

        fmt_arg, expected_stop, capacity = WRAPPERS[sink]
        self.assertEqual((arg, stop), (fmt_arg, expected_stop))
        run(sink, FORMATTER, 2000)
        self.assertEqual((vm.reg_read(GPRS[1]), vm.reg_read(GPRS[2])), (capacity, va))
        dest = vm.reg_read(GPRS[0])
        self.assertTrue(STACK <= dest <= STACK + 0x10000 - capacity)
        run(FORMATTER, stop, 200000)
        returned = vm.reg_read(GPRS[0])
        buf = bytes(vm.mem_read(dest, capacity))
        self.assertIn(0, buf)
        output = buf[:buf.index(0)]
        self.assertEqual(returned, int(row[f"length_{variant}"]))
        self.assertEqual(len(output), min(capacity - 1, returned))
        self.assertEqual(hashlib.sha256(output).hexdigest(), row[f"sha256_{variant}"])
        offset = va - BASE
        source = image[offset:image.index(b"\0", offset)]
        if b"%" not in source:
            self.assertEqual(output, source[:capacity - 1])

    def test_two_original_runs_per_reference(self):
        path = _find_avcam_image()
        if path is None:
            self.skipTest("local ILCE-6400 2.00 image required")
        image = path.read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), IMAGE_SHA256)
        for row in read_receipts():
            for variant in (0, 1):
                with self.subTest(string=row["string"], variant=variant):
                    self.verify(image, row, variant)
