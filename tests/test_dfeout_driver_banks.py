"""E8122–E8124, original bank selection, diagnostic reads and descriptor writes."""

import hashlib
import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_MEM_WRITE
from unicorn import arm_const as arm

from tests import test_avcam_s2_s2b_liro_linked_mmio_and_tags as linked


class DriverBanks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        linked.OriginalFirmwareS2bLiroLinkedTests.setUpClass()

    def setUp(self):
        self.harness = linked.OriginalFirmwareS2bLiroLinkedTests
        self.vm, self.service, self.scratch = self.harness._build_vm()
        self.external = []
        self.io = []
        self.vm.hook_add(UC_HOOK_CODE, lambda uc, va, *_: self.external.append(va),
                         begin=0x1F0000, end=0x1F1FFF)

        def trace(uc, kind, address, width, value, _data):
            if kind == UC_MEM_READ:
                value = int.from_bytes(uc.mem_read(address, width), "little")
            self.io.append((uc.reg_read(arm.UC_ARM_REG_PC), kind, address, width, value))

        self.vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, trace, begin=0xF0000000, end=0xFFFFFFFF)
        self.harness._call_raw(self.vm, 0x63951629)
        self.assertEqual(self.vm.reg_read(arm.UC_ARM_REG_PC), 0x1FF000)
        self.assertEqual((self.external, self.service), ([0x1F0020], []))
        self.external.clear()

    def call(self, pc, *args):
        self.io.clear()
        result = self.harness._call_raw(self.vm, pc | 1, *args)
        self.assertEqual(self.vm.reg_read(arm.UC_ARM_REG_PC), 0x1FF000, hex(pc))
        self.assertEqual((self.external, self.service), ([], []), hex(pc))
        return result

    def shape_digest(self):
        return hashlib.sha256(b"".join(struct.pack("<4I", *event[:4]) for event in self.io)).hexdigest()

    def test_two_diagnostic_entries(self):
        for pc, reads, writes, digest in (
            (0x63951628, 22, 0, "593c5a32f4fcbc0c91adef7e00c0fe4c46e16a34056a0f1fddec14c9f391e3dd"),
            (0x63756CB4, 86, 14, "d16d85bed849b4974c23b85f373795a1531471e79c001154feff726c5697e54b"),
        ):
            self.call(pc)
            addresses = {event[2] for event in self.io}
            for seed in (0xA5120000, 0x5AED0000):
                markers = {a: seed ^ (a >> 2) for a in addresses}
                for address, value in markers.items():
                    self.vm.mem_write(address, struct.pack("<I", value))
                self.call(pc)
                self.assertEqual(self.shape_digest(), digest)
                self.assertEqual(sum(event[1] == UC_MEM_READ for event in self.io), reads)
                self.assertEqual(sum(event[1] == UC_MEM_WRITE for event in self.io), writes)
                for _, kind, address, width, value in self.io:
                    self.assertEqual(width, 4)
                    if kind == UC_MEM_WRITE:
                        self.assertEqual(value, 1)
                        markers[address] = value
                    else:
                        self.assertEqual(value, markers[address])
            if pc == 0x63756CB4:
                self.assertEqual([e[2] for e in self.io[:6]],
                                 [0xF3120214, 0xF3120314, 0xF3120414, 0xF3121214, 0xF3121314, 0xF3121414])

    def test_receiver_timing_pairs(self):
        for unit in (0, 1, 2, 3, 4, 5, 0xFFFFFFFF):
            a = 0xFC016FD0 + 8*unit
            for v, w in ((0x96, 0x3C), (0xFEDCBA98, 0x01234567)):
                self.call(0x63784764, unit, v, w)
                self.assertEqual(self.io, [
                    (0x63784778, UC_MEM_WRITE, a, 4, v),
                    (0x63784780, UC_MEM_WRITE, a + 4, 4, w)
                ] if unit <= 4 else [])

    def test_sync_generator_and_descriptors(self):
        obj = self.scratch + 0x1000
        for bias, digest in ((0xFC000000, "89056384bd2f3ec016bc5543263d13cde5afb0d8b9a2fa1323e5cf145128a607"),
                             (0xFC001000, "29cada4d500bb71d60a5aad168604f80189f2d5400451b3c909f8438153ca011")):
            self.vm.mem_write(obj + 4, struct.pack("<I", bias))
            self.call(0x63788F0C, obj)
            self.assertEqual(len(self.io), 18)
            self.assertEqual(self.shape_digest(), digest)
        for word in (0x01234567, 0xFEDCBA98):
            self.call(0x63789520, word)
            self.assertEqual(self.io, [(0x63789522, UC_MEM_WRITE, 0xFC099A14, 4, word)])
        self.vm.mem_write(obj, b"\xA5" * 24)
        self.assertEqual(self.call(0x639AD6A8, obj), obj)
        self.assertEqual(self.io, [])
        self.assertEqual(struct.unpack("<6I", self.vm.mem_read(obj, 24)),
                         (0, 0xA5A5A500, 0, 0xFC099B00, 0, 0xFC099B00))

    def test_campig_descriptor_selectors(self):
        obj = self.scratch + 0x1000
        for index in (0, 1, 2, 0xFFFFFFFF):
            self.vm.mem_write(obj, b"\xA5" * 32)
            self.call(0x6375B03C, obj, index)
            fields = struct.unpack("<8I", self.vm.mem_read(obj, 32))
            self.assertEqual(fields[0:1] + fields[3:4] + fields[5:6], (0xA5A5A5A5,) * 3)
            observed = fields[1:3] + fields[4:5] + fields[6:8]
            self.assertEqual(observed, (0x9200, 0x9300, 0xF3100000, 0x40000000, 1) if index == 1
                             else (0x1200, 0x1300, 0xF3000000, 0x20000000, 0))
            self.assertEqual(self.io, [])

    def test_iif_report_and_control_words(self):
        for marker in (0x13572468, 0xECA8DB97):
            for i, off in enumerate((0x28, 0x18, 0x1C)):
                self.vm.mem_write(0xF3120000 + off, struct.pack("<I", marker + i))
            args = []
            hook = self.vm.hook_add(UC_HOOK_CODE, lambda uc, pc, *_: args.append(tuple(
                uc.reg_read(reg) for reg in (arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3))),
                begin=0x6393FF0C, end=0x6393FF0C)
            self.vm.ctl_flush_tb()
            self.call(0x63756C98)
            self.vm.hook_del(hook)
            self.assertEqual(args, [(marker, marker+1, marker+2)])
            self.assertEqual([e[2] for e in self.io], [0xF3120028, 0xF3120018, 0xF312001C])
            for pc, off in ((0x6375A9D0, 0x48), (0x6375A9DC, 0x4C)):
                self.call(pc, marker)
                self.assertEqual(self.io, [(pc+2, UC_MEM_WRITE, 0xF3120000 + off, 4, marker)])
            self.vm.mem_write(0xF3120038, struct.pack("<I", marker))
            self.call(0x6375BA18)
            self.assertEqual([e[4] for e in self.io], [marker, marker & ~1])
            self.call(0x6375BA28, marker, marker >> 16)
            self.assertEqual(self.io, [(0x6375BA32, UC_MEM_WRITE, 0xF3120038, 4,
                                        (marker + 0x100 + (marker & 0xFFFF0000)) & 0xFFFFFFFF)])
            self.vm.mem_write(0xF312003C, struct.pack("<I", marker))
            self.assertEqual(self.call(0x6375BA3C), marker & 3)
            self.assertEqual(self.io, [(0x6375BA3E, UC_MEM_READ, 0xF312003C, 4, marker)])

    def test_formatter_bank_rejection_and_ready_poll(self):
        obj = self.scratch + 0x1000
        for selector in (2, 0xFFFFFFFF):
            self.vm.mem_write(obj, struct.pack("<IBB2xI", selector, 17, 33, 65))
            formats = []
            hook = self.vm.hook_add(UC_HOOK_CODE, lambda uc, va, *_: formats.append(uc.reg_read(arm.UC_ARM_REG_R0)),
                                    begin=0x6393FF0C, end=0x6393FF0C)
            self.vm.ctl_flush_tb()
            self.call(0x6378A460, 0, obj)
            self.vm.hook_del(hook)
            self.assertEqual(formats, [0x6378A49C + 4 + 0x76B052])
            self.assertEqual(self.io, [])
        for ready in (1, 2, 4, 0xFFFFFFFF):
            self.vm.mem_write(0xFC038000, struct.pack("<I", ready))
            self.assertEqual(self.call(0x6378A3E0), 0)
            self.assertEqual(self.io, [(0x63CDD71A, UC_MEM_READ, 0xFC038000, 4, ready)])
        self.vm.mem_write(0xFC038000, bytes(4))
        self.io.clear()
        self.assertEqual(self.harness._call_raw(self.vm, 0x6378A3E1), 1)
        self.assertEqual(self.vm.reg_read(arm.UC_ARM_REG_PC), 0x1FF000)
        self.assertEqual(self.external, [0x1F02AC] * 1000)
        self.assertEqual(self.service, [])
        self.assertEqual(self.io, [(0x63CDD71A, UC_MEM_READ, 0xFC038000, 4, 0)] * 1000)

    def test_missing_iif_inputs(self):
        obj = self.scratch + 0x1000
        for second, third in ((0, obj), (obj, 0), (0, 0)):
            self.assertEqual(self.call(0x6375BCC8, obj, 2, second, third), 4)
            self.assertEqual(self.io, [])
