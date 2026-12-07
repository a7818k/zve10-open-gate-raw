"""Original diagnostic read sites and their ARM variadic operand positions."""

import hashlib
import re
import struct
import unittest

from tests import test_avcam_s2_s2b_liro_linked_mmio_and_tags as linked

if linked.HAS_DEPS:
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
    from unicorn.arm_const import (
        UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
        UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
    )

# Rows in execution order: register, load PC, width, call PC, format VA, argument.
REPORTS = {
    0x63951740: (120, 34, "7d7ddb65b687992b672e54a1f268cc0c78c301d5c71b132299e91c5e5beef31a"),
    0x63951BF4: (162, 48, "f69275786dc9f0bbca3ec590b80ae8e0f811a2e84d6b58d3e5734d2ba5fd1bd8"),
    0x6377DDF8: (41, 3, "0cdabf4a5ea5b5e9ef57b70206da49db843511166fd1641108d225a9e24669eb"),
}


@unittest.skipUnless(linked.HAS_DEPS, "requires Unicorn and Capstone")
class DiagnosticOperands(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        linked.OriginalFirmwareS2bLiroLinkedTests.setUpClass()

    def trace(self, entry, seed):
        harness = linked.OriginalFirmwareS2bLiroLinkedTests
        mu, service_hits, _ = harness._build_vm()
        external_hits = []
        mu.hook_add(UC_HOOK_CODE, lambda uc, va, *_: external_hits.append(va),
                    begin=0x001F0000, end=0x001F1FFF)

        # The first diagnostic initializes logging with a modeled kernel call.
        # Keep this control separate from the measured warm invocation.
        harness._call_raw(mu, entry | 1)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x001FF000)
        self.assertEqual(external_hits, [0x001F0020])
        self.assertEqual(service_hits, [])
        external_hits.clear()

        markers = {}
        for page in (0xFC0A3000, 0xFC0A4000, 0xFC0A5000, 0xFC0A6000, 0xFC0F0000):
            words = []
            for address in range(page, page + 4096, 4):
                value = seed ^ (address & 0xFFFFF)
                markers[address] = value
                words.append(value)
            mu.mem_write(page, struct.pack("<1024I", *words))

        reads = []
        rows = []
        report_sites = []

        def observe_io(uc, access, address, width, _value, _data):
            self.assertEqual(access, UC_MEM_READ)
            self.assertEqual(width, 4)
            self.assertIn(address, markers)
            reads.append((address, uc.reg_read(UC_ARM_REG_PC), width))

        def observe_report(uc, _pc, _size, _data):
            fmt = uc.reg_read(UC_ARM_REG_R0)
            raw = bytes(uc.mem_read(fmt, 512))
            self.assertIn(0, raw)
            fmt_bytes = raw.split(b"\0", 1)[0]
            nargs = len(re.findall(rb"%(?:08)?x", fmt_bytes))
            self.assertEqual(nargs, fmt_bytes.count(b"%"))
            self.assertEqual(nargs, len(reads))
            args = [uc.reg_read(reg) for reg in (UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
            if nargs > 3:
                size = 4 * (nargs - 3)
                args.extend(struct.unpack(f"<{nargs-3}I", uc.mem_read(uc.reg_read(UC_ARM_REG_SP), size)))
            args = args[:nargs]
            self.assertCountEqual(args, [markers[address] for address, _, _ in reads])
            self.assertEqual(len(set(args)), nargs)
            call_pc = (uc.reg_read(UC_ARM_REG_LR) & ~1) - 4
            report_sites.append(call_pc)
            for address, pc, width in reads:
                rows.append((address, pc, width, call_pc, fmt, 1 + args.index(markers[address])))
            reads.clear()

        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, observe_io,
                    begin=0xF0000000, end=0xFFFFFFFF)
        mu.hook_add(UC_HOOK_CODE, observe_report, begin=0x6393FF0C, end=0x6393FF0C)
        mu.ctl_flush_tb()
        harness._call_raw(mu, entry | 1)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x001FF000)
        self.assertEqual((service_hits, external_hits, reads), ([], [], []))
        count, calls, digest = REPORTS[entry]
        self.assertEqual((len(rows), len(report_sites)), (count, calls))
        receipt = b"".join(struct.pack("<6I", *row) for row in rows)
        self.assertEqual(hashlib.sha256(receipt).hexdigest(), digest)
        return rows

    def test_read_to_argument_order(self):
        for entry in REPORTS:
            with self.subTest(entry=hex(entry)):
                self.assertEqual(self.trace(entry, 0x81230000), self.trace(entry, 0x56540000))
