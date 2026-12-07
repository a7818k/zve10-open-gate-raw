"""E8139. Original lookup, description formatting and cross-image string transfers."""

import hashlib
import io
import struct
import unittest

import unicorn as u
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as arm

from tests import test_avcam_s2e_5binary_spec_ready_closure as linked
from tests.test_dfeout_diagnostic_references import (
    BASE, GPRS, IMAGE_SHA256, RETURN, SCRATCH, STACK, _find_avcam_image, prepare_guest,
)
from tools.research.decode_kernel_kallsyms import decode


def source(image, va):
    offset = va - BASE
    return image[offset:image.index(b"\0", offset)]


def word(vm, address):
    return int.from_bytes(vm.mem_read(address, 4), "little")


class StringTables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = _find_avcam_image()
        if path is None:
            raise unittest.SkipTest("local ILCE-6400 2.00 image required")
        cls.image = path.read_bytes()
        if hashlib.sha256(cls.image).hexdigest() != IMAGE_SHA256:
            raise AssertionError("unexpected ORIL image")

    def setUp(self):
        self.vm = prepare_guest(self.image, 0)

    def call(self, pc, *args, until=RETURN):
        for register, value in zip(GPRS, args):
            self.vm.reg_write(register, value)
        self.vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        self.vm.emu_start(pc | 1, until, count=550000)
        self.assertEqual(self.vm.reg_read(arm.UC_ARM_REG_PC), until)
        return self.vm.reg_read(GPRS[0])

    def test_numeric_names_and_distinct_event_tables(self):
        for key, name in ((4, 0x63F135A5), (5, 0x63F135B5), (7, 0x63F135CB)):
            self.assertEqual(self.call(0x638F2CF0, key), name)
            self.assertEqual(word(self.vm, 0x64542668 + 8 * key + 4), name)
        self.assertNotIn(self.call(0x638F2CF0, 0xFFFFFFFF), (0x63F135A5, 0x63F135B5, 0x63F135CB))
        for fn, row in ((0x63688208, 23), (0x6368FE44, 26)):
            self.assertEqual(self.call(fn, 0, row), 0x63EB3D76)
            self.assertNotEqual(self.call(fn, 0, row - 1), 0x63EB3D76)

    def test_monitoring_descriptor_names(self):
        vm = self.vm
        out, count = SCRATCH + 0x1000, SCRATCH + 0x10
        vm.mem_write(count, bytes(4))
        for gate in (0x644D1405, 0x644D1409):
            vm.mem_write(gate, b"\x00")
        self.call(0x63BEA8B0, 1, out, count)
        self.assertEqual(word(vm, count), 0)
        for gate in (0x644D1405, 0x644D1409):
            vm.mem_write(gate, b"\x01")
        names = {0x63F87C8E, 0x63F87D0A, 0x63F87D19, 0x63F87D70, 0x63F87E05}
        reads = []
        vm.hook_add(u.UC_HOOK_MEM_READ, lambda uc, k, a, n, *_: reads.append(
            (uc.reg_read(arm.UC_ARM_REG_PC), a)), begin=0x6457D16C, end=0x6457D2FB)
        self.call(0x63BEA8B0, 1, out, count)
        self.assertEqual(word(vm, count), 525)
        rendered = bytes(vm.mem_read(out, 525))
        for index in range(24):
            row = 0x6457D16C + 16 * index
            va = word(vm, row)
            self.assertIn((0x63BEA862, row), reads)
            self.assertIn(source(self.image, va), rendered)
            names.discard(va)
        self.assertFalse(names)

    def test_mailbox_help_registration(self):
        vm = self.vm
        for page in (0x64195000, 0x6445D000, 0x64495000):
            vm.mem_protect(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self.call(0x639ECFCC)
        table = word(vm, 0x641954CC)
        self.assertEqual(table, 0x645558A0)
        row = table + 24 * 12
        self.assertEqual(word(vm, row + 4), 0x63F56A4D)
        vm.reg_write(GPRS[4], row)
        self.call(0x636339B4, until=0x636339AE)
        output = bytes(vm.mem_read(vm.reg_read(arm.UC_ARM_REG_SP) + 12, 128)).split(b"\0", 1)[0]
        self.assertTrue(output.endswith(source(self.image, 0x63F56A4D)))


class LinkedStringTransfers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The ARM modules use PC-relative BL relocations. Place two jump veneers
        # within range and resolve their destinations to original kernel bodies.
        class KernelGuest(linked.LinkedS2E5BinaryClosureReplayTests):
            @staticmethod
            def _load_ko(mu, raw, mod_base, ext_base, ext_dict, ext_rev, known_syms=None):
                if mod_base == 0x100000:
                    known_syms = dict(known_syms or {})
                    for i, (name, target) in enumerate((
                        ("__memzero", 0x602592E0), ("_find_first_zero_bit_le", 0x6025803C),
                    )):
                        veneer = 0x1E2000 + 8 * i
                        mu.mem_write(veneer, struct.pack("<II", 0xE51FF004, target))
                        known_syms[name] = veneer
                return linked.LinkedS2E5BinaryClosureReplayTests._load_ko(
                    mu, raw, mod_base, ext_base, ext_dict, ext_rev, known_syms)

        KernelGuest.setUpClass()
        cls.fixture = KernelGuest()

    def setUp(self):
        f = self.fixture
        f._reset_vm()
        self.vm = f.mu
        self.external = []
        self.hook = self.vm.hook_add(u.UC_HOOK_CODE, lambda uc, pc, *_: self.external.append(pc),
                                     begin=f.ext_base, end=f.ext_base + 0x1FFF)
        self.addCleanup(self.vm.hook_del, self.hook)
        self.sp = STACK + 0x1F00
        self.vm.reg_write(arm.UC_ARM_REG_SP, self.sp)

    def run_to(self, pc, stop, thumb=True):
        self.vm.ctl_flush_tb()
        self.vm.emu_start(pc | int(thumb), stop, count=20000)
        self.assertEqual(self.vm.reg_read(arm.UC_ARM_REG_PC), stop)
        self.assertEqual((self.external, self.fixture.stub_hits), ([], []))

    def test_two_trace_records(self):
        f, vm = self.fixture, self.vm
        symbols = {row["name"]: row["address"] for row in decode(f.ker)["symbols"]}
        self.assertEqual({name: symbols[name] for name in ("tmonitor_write", "__memzero", "_find_first_zero_bit_le")},
                         {"tmonitor_write": 0x60123644, "__memzero": 0x602592E0, "_find_first_zero_bit_le": 0x6025803C})
        elf = ELFFile(io.BytesIO(f.liro_raw))
        symtab = elf.get_section_by_name(".symtab")
        rel = next(r for r in elf.get_section_by_name(".rel.init.data").iter_relocations() if r["r_offset"] == 0x2C4)
        self.assertEqual(symtab.get_symbol(rel["r_info_sym"]).name, "tmonitor_write")
        vm.mem_write(0x635C60D8 + 0x2C4, struct.pack("<I", symbols["tmonitor_write"]))
        state, ring = 0x604F8D8C, 0x880900
        vm.mem_write(state + 8, struct.pack("<5I", 0, 0, 0, ring, 2))
        vm.mem_write(ring, b"\xA5" * 64)
        self.run_to(0x63923C98, 0x63923CA2)
        self.assertEqual(bytes(vm.mem_read(ring, 64)), b"\xA5" * 64)
        vm.mem_write(state + 8, struct.pack("<I", 1))
        for idx, (pc, stop, va) in enumerate((
            (0x63923C98, 0x63923CA2, 0x63F17CC1), (0x63924102, 0x6392410A, 0x63F17DCE),
        )):
            self.run_to(pc, 0x60123644)
            self.assertEqual(vm.reg_read(GPRS[0]), va)
            self.run_to(0x60123644, stop, thumb=False)
            self.assertEqual(bytes(vm.mem_read(ring + 32 * idx + 16, 16)).split(b"\0", 1)[0], source(f.img, va))
            self.assertEqual(word(vm, state + 12), idx + 1)

    def test_path_copied_into_request(self):
        vm = self.vm
        vm.mem_write(self.sp + 0x10, struct.pack("<II", 0, 0x880000))
        self.assertEqual(word(vm, 0x6454FD0C), 35)
        self.run_to(0x639A8B52, 0x639AE344)
        dest = vm.reg_read(GPRS[0])
        self.assertEqual((vm.reg_read(GPRS[1]), vm.reg_read(GPRS[2])), (0x63F3D5FB, 64))
        self.run_to(0x639AE344, 0x639AE34A)
        self.assertEqual(bytes(vm.mem_read(dest, 64)).split(b"\0", 1)[0], source(self.fixture.img, 0x63F3D5FB))
