"""E8128. Original IIF controller graph, MIF route descriptors and receiver counters."""

import hashlib
import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_MEM_READ, UC_MEM_WRITE
from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks


class IifLinkedHandoff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def setUp(self):
        self.run_guest = banks.DriverBanks()
        self.run_guest.setUp()
        self.vm = self.run_guest.vm
        self.call = self.run_guest.call
        self.buf = self.run_guest.scratch + 0x3000
        self.other = self.buf + 0x1000

    def words(self, address, count=1):
        return struct.unpack(f"<{count}I", self.vm.mem_read(address, 4 * count))

    def put(self, address, *values):
        self.vm.mem_write(address, struct.pack(f"<{len(values)}I", *values))

    def writes(self):
        return [(a, v) for _, op, a, width, v in self.run_guest.io if op == UC_MEM_WRITE and width == 4]

    def acknowledge(self):
        """Controlled MMIO response to a single register; all CPU paths stay native."""
        address = 0xF2A01030
        def ack(uc, _kind, addr, _size, _value, _data):
            if self.words(addr) == (1,):
                self.put(addr, 0)
        self.vm.hook_add(UC_HOOK_MEM_READ, ack, begin=address, end=address)

    def test_controller_configures_two_instances_and_geometry(self):
        self.acknowledge()
        parent, = self.words(0x645A8D0C)
        self.assertEqual(parent, 0x640BCAB8)
        child = parent + 0x10C0
        self.assertEqual([self.words(parent + off)[0] for off in (0, 0x10C0, 0x1174, 0x1188)],
                         [0x644F9A90, 0x644F9C08, 0x644F9B98, 0x644F9B08])
        self.put(self.buf + 0x34, 0x36)
        visits = []
        def nested(uc, pc, *_):
            visits.append(tuple(uc.reg_read(reg) for reg in (
                arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)))
        self.vm.hook_add(UC_HOOK_CODE, nested, begin=0x6375C0A8, end=0x6375C0A8)
        self.vm.ctl_flush_tb()
        self.call(0x6375B6D8, parent, self.buf, self.other)
        self.assertEqual(visits, [(child, 0xF3120000, parent + 0x1174, self.buf)])
        self.assertEqual(self.words(child + 4), (0xF3120000,))
        self.assertEqual(self.words(child + 0xC), (parent + 0x1174,))
        events = self.run_guest.io
        self.assertEqual(len(events), 56)
        self.assertEqual(hashlib.sha256(b"".join(struct.pack("<5I", *e) for e in events)).hexdigest(),
                         "077408fa395345e78c06fc5794ef09151911870387386bb2e96e0060fd6990ef")
        self.assertIn((0xF3120110, 15), self.writes())
        self.assertIn((0xF3121110, 15), self.writes())
        first = (1, 2, 3, 4, 5)
        second = (16, 17, 18, 19, 20)
        self.put(self.buf, *first)
        self.put(self.other, *second)
        self.put(0x201F00, *([0] * 8), self.other, self.buf)
        for mode, width, height in ((0, 640, 480), (1, 1280, 720), (2, 1920, 1080),
                                    (3, 640, 480), (4, 960, 540), (5, 720, 480)):
            with self.subTest(mode=mode):
                self.assertEqual(self.call(0x6375BCC8, child, mode, width, height), 0x108 if mode in (4, 5) else 0)
                self.assertEqual(self.words(child + 0x20), (mode,))
                self.assertEqual(self.words(child + 0x34, 2), (width-1, height-1))
                if mode == 2:
                    self.assertEqual(self.words(child + 0x50, 5), (0x63CB9081, 0, 0, 0, 0))
                    self.assertEqual(self.words(child + 0x64, 5), self.words(child + 0x50, 5))
                else:
                    self.assertEqual(self.words(child + 0x50, 5), first)
                    self.assertEqual(self.words(child + 0x64, 5), second)
                self.assertIn((0xF3120220, ((width-1) << 16) | (height-1)), self.writes())
                if mode <= 3:
                    self.assertEqual(self.call(0x6375BCC8, child, mode, width, height), 0)
                    self.assertNotIn(0xF3120220, {a for a, _ in self.writes()})

    def test_iif_selector_and_acknowledgement_boundary(self):
        self.acknowledge()
        child = 0x640BCAB8 + 0x10C0
        for selector, requested in ((0x36, 11), (0x48, 8), (0x18, 26), (0x12, None)):
            self.put(self.buf + 0x34, selector)
            self.put(0x201F00, self.other)
            self.call(0x6375C0A8, child, 0xF3120000, 0x640BCAB8+0x1174, self.buf)
            request_values = [v for a,v in self.writes() if a == 0xF2A01140]
            self.assertEqual(request_values, [] if requested is None else [requested])
            self.assertEqual(self.words(child + 0x20), (5,))
            self.assertEqual(self.words(child + 4), (0xF3120000,))

    def test_busy_request_samples_without_returning(self):
        busy = 0xF2A01030
        samples = []
        def limit(uc, _kind, address, _width, _value, _data):
            samples.append(self.words(address)[0])
            if len(samples) == 8:
                uc.emu_stop()
        self.vm.hook_add(UC_HOOK_MEM_READ, limit, begin=busy, end=busy)
        self.put(self.buf + 0x34, 0x36)
        self.run_guest.harness._call_raw(self.vm, 0x6375C0A9, 0x640BCAB8+0x10C0,
                                         0xF3120000, 0x640BCAB8+0x1174, self.buf)
        self.assertEqual(samples, [1]*8)
        self.assertEqual(self.vm.reg_read(arm.UC_ARM_REG_PC), 0x63D66A38)
        self.assertEqual((self.run_guest.external, self.run_guest.service), ([], []))
        self.assertEqual(self.writes(), [(0xF2A01140, 11), (busy, 1)])

    def test_native_rtti_and_output_fields(self):
        obj = self.buf
        output = self.other
        source = self.other + 0x400
        writer = self.other + 0x800
        self.put(obj + 0x20, source)
        self.put(obj + 0x3C, writer)
        self.put(obj + 0x0C, source)
        self.put(source + 4, 0xF3000000)
        self.put(0xF3015020, 0x0B090000)
        self.put(source + 0x98, *range(1,11))
        self.put(source + 0x70, 31, 32, 33, 34)
        for vptr, branch in ((0x644EAE20, 0x63756BFA), (0x644FAE38, 0x63756C00)):
            self.put(output, vptr)
            self.put(output + 0x2C, 2)
            reached = []
            hook = self.vm.hook_add(UC_HOOK_CODE, lambda uc, va, *_: reached.append(va),
                                    begin=branch, end=branch)
            self.vm.ctl_flush_tb()
            self.assertEqual(self.call(0x63756BC8, obj, output), 6)
            self.vm.hook_del(hook)
            self.assertEqual(reached, [branch])
            self.assertEqual(self.words(output+4,10), tuple(range(1,11)))
            self.assertEqual(self.words(output+0x60,6), (10,12,31,32,33,34))
            self.assertEqual([a for _,op,a,_,_ in self.run_guest.io if op == UC_MEM_READ].count(0xF3015020), 2)

    def test_receiver_count_accumulator(self):
        obj, enabled = self.buf, self.other
        self.vm.mem_write(enabled + 8, b"\x01")
        self.vm.mem_write(enabled + 0x12, b"\x01")
        for selector, base in ((0, 0xF3E00000), (1, 0xFC0F0000)):
            for delta, initial, expect_return in ((3, 1, 0), (12, 0xFFFF, 1)):
                self.put(obj, 1, 2, 3, 4, initial)
                for slot in (base, base+0x100):
                    self.put(slot+0x7C, 0)
                    self.put(slot+0xB0, 1)
                    self.put(slot+0xB8, delta)
                self.assertEqual(self.call(0x6378ADB4, obj, 10, enabled, selector), expect_return)
                expected = [1,2,3,4,initial]
                expected[2*selector] += delta
                if expect_return == 0:
                    expected[2*selector + 1] += delta
                    expected[4] += 1
                self.assertEqual(self.words(obj,5), tuple(expected))
            self.put(obj,1,2,3,4,0xFFFF)
            self.put(base+0xB0,0)
            self.put(base+0x1B0,0)
            self.assertEqual(self.call(0x6378ADB4,obj,0,enabled,selector),0)
            self.assertEqual(self.words(obj,5),(0,)*5)
        self.put(obj,1,2,3,4,12)
        self.assertEqual(self.call(0x6378ADB4,obj,0,enabled,2),0)
        self.assertEqual(self.words(obj,5),(1,2,3,4,13))
        self.assertEqual(self.run_guest.io,[])

    def test_mif_stock_table_and_caller_filter(self):
        for index in range(38):
            selector, = self.words(0x63E1379C + 20*index)
            self.vm.mem_write(self.buf, bytes(0x100))
            self.call(0x63791030, self.buf, index, 0)
            self.assertEqual(self.vm.mem_read(self.buf+0x5C,1)[0],1)
            if selector == 2:
                self.assertEqual(self.run_guest.io, [])
                continue
            self.assertIn(selector,(0,1))
            page = 0xF3122000 + selector*0x1000
            self.assertEqual(self.writes(),[
                (page,1), (page+0x130,0), (page+0x138,0), (page+0x148,0),
                (page+0x160,0), (page+0x160,0), (page+0x144,0)])
        for drive, result in ((0xB0,1), (0xB1,0), (0xCF,0), (0xD0,1)):
            self.assertEqual(self.call(0x6378E9F4,self.buf,drive),result)
            self.assertEqual(self.run_guest.io,[])
