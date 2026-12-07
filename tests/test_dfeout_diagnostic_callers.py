"""E8137. Stock caller operands reaching native format, discard, and lookup endpoints."""

import csv
import hashlib
import struct
import unittest

import unicorn as u
from unicorn import arm_const as arm

from project_paths import PROJECT_ROOT
from tests.test_dfeout_diagnostic_references import (
    BASE, DISCARD, FORMATTER, GPRS, IMAGE_SHA256, SCRATCH, STACK, WRAPPERS,
    _find_avcam_image, prepare_guest,
)

RECEIPTS = PROJECT_ROOT / "docs/dfeout-map/diagnostic-callers.csv"
STACK_LOG = 0x63D5AD58
RETURNS = {DISCARD, 0x63DAC864, 0x63D83684}


class DiagnosticCallers(unittest.TestCase):
    def verify(self, image, row, variant):
        va, start, load, add, pool, call, sink, stop = [
            int(row[key], 16) for key in ("string", "start", "load", "add", "pool", "call", "sink", "stop")
        ]
        vm = prepare_guest(image, variant)

        def reg(index):
            return vm.reg_read(GPRS[index])

        def word(address):
            return int.from_bytes(vm.mem_read(address, 4), "little")

        def run(pc, until, budget):
            if pc != until:
                vm.emu_start(pc | 1, until, count=budget)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), until, f"from {pc:#x}")

        flags = int(row["flags"])
        vm.reg_write(arm.UC_ARM_REG_CPSR, (vm.reg_read(arm.UC_ARM_REG_CPSR) & 0x0FFFFFFF) | flags << 28)
        if int(row["fixture"]):
            ptr = SCRATCH + 0x2000 + variant * 0x1000
            for addr, length in ((SCRATCH, 0x20000), (STACK, 0x10000)):
                vm.mem_write(addr, struct.pack("<I", ptr) * (length // 4))
            for register in (*GPRS, arm.UC_ARM_REG_LR):
                vm.reg_write(register, ptr)
            if sink == STACK_LOG:
                for register in (GPRS[2], GPRS[7]):
                    vm.reg_write(register, 1 + variant)
            if va in (0x63F18411, 0x63F17E9B):
                for address in (0x6434CA58, 0x6434CA78):
                    vm.mem_write(address, struct.pack("<I", ptr))
        # Two caller families read a status word from RAM-backed device pages.
        for page in (0xFC0F0000, 0xF3402000):
            vm.mem_map(page, 4096, u.UC_PROT_READ)
        reads = []
        vm.hook_add(u.UC_HOOK_MEM_READ, lambda uc, kind, a, n, *_: reads.append(
            (uc.reg_read(arm.UC_ARM_REG_PC), a, n)), begin=pool, end=pool + 3)
        run(start, add, 300)
        rd = int(row["rd"])
        self.assertIn((load, pool, 4), reads)
        self.assertEqual(reg(rd), word(pool))
        self.assertEqual(word(pool) + add + 4, va)
        self.assertEqual(int.from_bytes(vm.mem_read(add, 2), "little"), 0x4478 | (rd & 7) | ((rd & 8) << 4))
        run(add, call, 100)
        run(call, sink, 1)
        if sink in RETURNS:
            self.assertIn(va, [reg(i) for i in range(4)])
            old_r0 = reg(0)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_LR) & ~1, stop)
            run(sink, stop, 5)
            self.assertEqual(reg(0), 0 if sink == DISCARD else old_r0)
            self.assertEqual(row["result"], "discard")
            return

        if sink == STACK_LOG:
            self.assertEqual(word(vm.reg_read(arm.UC_ARM_REG_SP) + 16), va)
            run(sink, 0x639D3E04, 40)
            obj, category = reg(0), reg(2)
            self.assertTrue(SCRATCH <= obj < SCRATCH + 0x14000 and category < 16)
            for offset, value in ((0x1908, 0), (0x1804 + 8 * category, 1), (0x186C + 8 * category, 1)):
                vm.mem_write(obj + offset, bytes([value]))
            run(0x639D3E04, FORMATTER, 18000)
        else:
            self.assertIn(sink, {*WRAPPERS, 0x63763EB4})
            run(sink, FORMATTER, 2000)
        dest, cap, fmt, args = (reg(i) for i in range(4))
        self.assertTrue(STACK <= dest <= STACK + 0x10000 - cap and 8 <= cap <= 1024)
        self.assertTrue(BASE <= fmt < BASE + len(image))
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_LR) & ~1, stop)
        expected = int(row[f"value{variant}"])
        if row["result"] == "index":
            self.assertEqual((sink, reg(6)), (0x63B1D2EC, va))
            run(FORMATTER, 0x63B1D32E, 30000)
            self.assertEqual(reg(7), expected)
            self.assertLess(expected, 100)
            self.assertEqual(word(0x64561CF8 + 4 * expected), va)
            return
        if row["result"] == "operand":
            self.assertNotEqual(fmt, va)
            self.assertIn(va, [word(args + j) for j in range(0, 40, 4)])
        else:
            self.assertEqual((row["result"], fmt), ("format", va))
        run(FORMATTER, stop, 100000)
        self.assertEqual(reg(0), expected)
        buf = bytes(vm.mem_read(dest, cap))
        output = buf[:buf.index(0)]
        self.assertEqual(len(output), min(expected, cap - 1))
        self.assertEqual(hashlib.sha256(output).hexdigest(), row[f"sha{variant}"])
        if row["result"] == "operand":
            idx = va - BASE
            self.assertIn(image[idx:image.index(b"\0", idx)], output)

    def test_numeric_receipts(self):
        path = _find_avcam_image()
        if path is None:
            self.skipTest("local ILCE-6400 2.00 image required")
        image = path.read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), IMAGE_SHA256)
        with RECEIPTS.open(encoding="ascii", newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len({r["string"] for r in rows}), len(rows))
        for row in rows:
            for variant in (0, 1):
                with self.subTest(string=row["string"], variant=variant):
                    self.verify(image, row, variant)
