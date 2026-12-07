"""E8130. Drive clocks, crossbar, native diagnostics and DFE graph construction."""

import hashlib
import struct
import unittest
from collections import Counter

from unicorn import UC_HOOK_CODE, UC_MEM_READ, UC_MEM_WRITE, UC_PROT_EXEC, UC_PROT_READ
from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_diagnostic_references import _find_avcam_image


def word(vm, address):
    return struct.unpack("<I", vm.mem_read(address, 4))[0]


def put(vm, address, value):
    vm.mem_write(address, struct.pack("<I", value))


def link_allocation(machine):
    """Resolve the liro allocation call to the original kernel and prime CPU 0's 32-byte slab."""
    from tools.research.decode_kernel_kallsyms import decode

    vm = machine.vm
    vmlinux_path = _find_avcam_image().with_name("vmlinux.bin")
    if not vmlinux_path.is_file():
        raise unittest.SkipTest("vmlinux.bin not available")
    kernel = vmlinux_path.read_bytes()
    machine.assertEqual(hashlib.sha256(kernel).hexdigest(),
                        "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707")
    matches = [s["address"] for s in decode(kernel)["symbols"] if s["name"] == "__kmalloc"]
    machine.assertEqual(matches, [0x601B0A54])
    # ARM R_ARM_CALL has a signed 24-bit displacement. Map the unmodified text a
    # second time within range of the relocated module. Absolute data references
    # continue to address the original kernel globals.
    base, alias = 0x60108000, 0x01008000
    allocation = alias + matches[0] - base
    vm.mem_map(0x60100000, 0x600000)
    vm.mem_write(base, kernel)
    vm.mem_map(0x01000000, 0x600000, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(alias, kernel)
    site = 0x001211F4
    old = word(vm, site)
    machine.assertEqual(old, 0xEB033C2B)
    machine.assertEqual(site + 8 + ((old & 0xFFFFFF) << 2), 0x001F02A8)
    put(vm, site, (old & 0xFF000000) | (((allocation - site - 8) // 4) & 0xFFFFFF))

    table, cache, array = 0x604DFA1C, 0x901000, 0x900000
    machine.assertEqual((word(vm, table), word(vm, table + 4)), (32, 0))
    put(vm, table + 4, cache)
    put(vm, cache, array)
    put(vm, cache + 0x1C, 32)
    put(vm, array, 100)
    for index in range(100):
        put(vm, array + 0x2C + 4 * index, 0x920000 + 32 * index)
    # Enter the uncontended per-CPU allocation path with the current task
    # already holding its local lock. Record that nesting is restored on return.
    put(vm, 0x604B99BC + 0x1C, word(vm, 0x20000C))
    put(vm, 0x604B99BC + 0x20, 1)
    sizes = []
    vm.hook_add(UC_HOOK_CODE, lambda uc, *_: sizes.append(uc.reg_read(arm.UC_ARM_REG_R0)),
                begin=allocation, end=allocation)
    vm.ctl_flush_tb()
    return sizes


class DfeTopLinked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def setUp(self):
        self.machine = banks.DriverBanks()
        self.machine.setUp()
        self.vm = self.machine.vm

    def test_graph_initializer(self):
        sizes = link_allocation(self.machine)
        self.machine.call(0x63780ED4)
        self.assertEqual(self.machine.io, [])
        self.assertEqual(sizes, [24] * 70)
        self.assertEqual(word(self.vm, 0x900000), 30)
        self.assertEqual(word(self.vm, 0x604B99BC + 0x20), 1)
        for obj, bias in ((0x641E3DE4, 0xFC001000), (0x641E3E08, 0xFC000000)):
            self.assertEqual((word(self.vm, obj), word(self.vm, obj + 4)), (0x644FAC60, bias))

    def test_drvsgc_diagnostic(self):
        for obj, base in ((0x641E3DE4, 0xFC0A2100), (0x641E3E08, 0xFC0A1100)):
            self.assertEqual(word(self.vm, obj), 0x644FAC60)
            self.assertEqual(word(self.vm, word(self.vm, obj) + 28), 0x63780911)
            for seed in (0xA5A50000, 0x5A5A0000):
                for off in (0x10, 0x18, 0x1C, 0x20, 0x28, 0x2C):
                    put(self.vm, base + off, seed + off)
                self.machine.call(0x63780910, obj)
                self.assertEqual([(k, a - base, n, v) for _, k, a, n, v in self.machine.io], [
                    (UC_MEM_READ, 0x20, 4, seed + 0x20), (UC_MEM_WRITE, 0x14, 4, 1),
                    (UC_MEM_READ, 0x18, 4, seed + 0x18), (UC_MEM_WRITE, 0x14, 4, 1),
                    (UC_MEM_READ, 0x18, 4, seed + 0x18), (UC_MEM_READ, 0x1C, 4, seed + 0x1C),
                    (UC_MEM_WRITE, 0x1C, 4, seed + 0x1D), (UC_MEM_READ, 0x1C, 4, seed + 0x1D),
                    (UC_MEM_WRITE, 0x1C, 4, seed + 0x1C), (UC_MEM_READ, 0x28, 4, seed + 0x28),
                    (UC_MEM_READ, 0x10, 4, seed + 0x10), (UC_MEM_READ, 0x10, 4, seed + 0x10),
                    (UC_MEM_READ, 0x2C, 4, seed + 0x2C)])

    def test_status_words_and_gates(self):
        for get, store, addr in ((0x6378224C, 0x63782258, 0xFC0A0018),
                                 (0x63782270, 0x6378227C, 0xFC0A0024),
                                 (0x63782294, 0x637822A0, 0xFC0A0030)):
            for marker in (0x76543210, 0x89ABCDEF):
                self.machine.call(store, marker)
                self.assertEqual(self.machine.io, [(store + 2, UC_MEM_WRITE, addr, 4, marker)])
                self.assertEqual(self.machine.call(get), marker)
                self.assertEqual(self.machine.io, [(get + 2, UC_MEM_READ, addr, 4, marker)])
        for pc, addr in ((0x637822AC, 0xFC0A0000), (0x637822BC, 0xFC0A0004)):
            for bit in (0, 10, 11, 23, 31, 32):
                self.machine.call(pc, bit)
                self.assertEqual(self.machine.io, [(pc + 6, UC_MEM_WRITE, addr, 4, (1 << bit) & 0xFFFFFFFF)])
        for pc, site, addr, shift in ((0x63CD99C8, 0x63CD99D2, 0xFC0A0200, 4),
                                      (0x63CD99D6, 0x63CD99E0, 0xFC0A0200, 5),
                                      (0x63785D80, 0x63785D84, 0xFC0A0204, 4),
                                      (0x63785D8C, 0x63785D90, 0xFC0A0204, 5)):
            for marker in (0, 1, 0x1234):
                self.machine.call(pc, 0xFC000000, marker)
                self.assertEqual(self.machine.io, [(site, UC_MEM_WRITE, addr, 4, marker << shift)])

    def test_clock_modes_and_timeout(self):
        for mode, pattern in ((0x48, 0x111), (0x6C, 0x222), (0x90, 0), (0x36, 0x333), (0xFF, 0x333)):
            for value, expected_reads in ((1, 1), (0, 1002)):
                self.vm.mem_write(0xFC021000, bytes(0x100))
                for off in (0x50, 0x54, 0x58):
                    put(self.vm, 0xFC021000 + off, value)
                self.machine.call(0x63782130, mode)
                reads = Counter(a for _, k, a, _, _ in self.machine.io if k == UC_MEM_READ)
                self.assertEqual([reads[0xFC021000 + off] for off in (0x50, 0x54, 0x58)], [expected_reads] * 3)
                self.assertEqual(word(self.vm, 0xFC021014), pattern)

    def test_resource_routes(self):
        regs = [a for a in range(0xFC0A0150, 0xFC0A0190, 4) if a != 0xFC0A016C]
        for (resource, initial), expected in ROUTE_DIGESTS.items():
            for addr in [*regs, 0xFC0A3008, 0xFC0A301C]:
                put(self.vm, addr, initial)
            self.machine.call(0x63781AF0, 0x641E40E8, resource, 1)
            events = self.machine.io
            for kind in (UC_MEM_READ, UC_MEM_WRITE):
                self.assertEqual([a for _, k, a, _, _ in events if k == kind and a in regs], regs)
            packed = b"".join(struct.pack("<5I", *event) for event in events)
            self.assertEqual(hashlib.sha256(packed).hexdigest(), expected)
            fmt = [(a, v) for _, k, a, _, v in events if k == UC_MEM_WRITE and a not in regs]
            self.assertEqual(fmt, [(0xFC0A3008, initial & ~0x10000), (0xFC0A301C, 1)]
                             if resource in (0x37, 0x39, 0x48) else [])


ROUTE_DIGESTS = {
    (0x2f, 0x0): "0ae2a6f18d592579828b9c2190ffb21a7590a853a898049d5e0abaf46072c8cc",
    (0x2f, 0xa5a5a5a5): "e0894715d566586c9bc69061e2bfb215ce489405456d1b8761c33936f8dc1388",
    (0x36, 0x0): "40b14300eafae2475037533282210296d1b5f73208c7e1c546c82323b94eda1b",
    (0x36, 0xa5a5a5a5): "b604a7e2299949aa1460967b37138b391f5db201a23dc7cc990a7935b081089c",
    (0x37, 0x0): "12298731f2927069580a60c84e4be38b8eef780ef0827ac1cc7d4ea58785c2df",
    (0x37, 0xa5a5a5a5): "88529d73e19396b79901e958298bf9cafc4b5fe91e9b680aaf73085504227b2b",
    (0x38, 0x0): "79948046e03651328035374454785f06a77185d67cbffdc5e190303170baf816",
    (0x38, 0xa5a5a5a5): "fd3e8d685195af0ff2a54364e67f100ee1f4186661a5cbc9147eb4a4fa75347d",
    (0x39, 0x0): "33a4a1659af1d8b4d523f67bf2a5cc196799ea4f27d47522054c623a697d0656",
    (0x39, 0xa5a5a5a5): "837a9dc0f59a562eb603025768303218a864e9da94d96a33f6ab0036afd4110f",
    (0x48, 0x0): "d4a621e441afd55e14b23ad315106bc4d2bee4be5cae917cb26859238abf2401",
    (0x48, 0xa5a5a5a5): "950eb38267124254f9e698a1622e8b324afcbf45691b8e04b130c67248d2ec65",
}
