"""E8155. Original gain initialization writes the record's stack pointer to both banks."""

import hashlib
import struct
import unittest

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP,
    UC_CPU_ARM_CORTEX_A9,
)

from tests.test_avcam_s2c_mif_and_isp_contracts import BASE, IMAGE_SHA256, _find_avcam_image


class BootGainPointer(unittest.TestCase):
    def test_record_field_tracks_stack_and_bank(self):
        image_path = _find_avcam_image()
        if image_path is None:
            self.skipTest("The stock ILCE-6400 v2.00 ORIL image is unavailable")
        image = image_path.read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), IMAGE_SHA256)
        code_page = 0x63788000
        code = image[code_page - BASE:code_page - BASE + 4096]

        # The first SP and return address were recorded during gain initialization.
        # Relocate the record, then change only its pointer field at the same SP.
        for sp, pointer in ((0x60B4DDA8, 0x60B4DDF8),
                            (0x60C81C48, 0x60C81C98),
                            (0x60C81C48, 0x60C81CF0)):
            for bank in (0xFC000000, 0xFC001000):
                with self.subTest(sp=hex(sp), pointer=hex(pointer), bank=hex(bank)):
                    vm = Uc(UC_ARCH_ARM, UC_MODE_ARM)
                    vm.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
                    vm.mem_map(code_page, 4096)
                    vm.mem_write(code_page, code)
                    vm.mem_map(sp & ~0xFFF, 4096)
                    vm.mem_map(0xFC0A5000, 8192)
                    vm.mem_map(0x63DC4000, 4096)
                    record = sp + 4
                    fields = [0xA0000000 + i for i in range(32)]
                    fields[0x40 // 4] = pointer
                    vm.mem_write(record, struct.pack("<32I", *fields))
                    vm.reg_write(UC_ARM_REG_R0, bank)
                    vm.reg_write(UC_ARM_REG_R1, record)
                    vm.reg_write(UC_ARM_REG_SP, sp)
                    vm.reg_write(UC_ARM_REG_LR, 0x63DC4B15)
                    instructions = []
                    stores = []

                    def observe_code(uc, pc, width, unused):
                        instructions.append((pc, width))

                    def observe_store(uc, access, addr, width, value, unused):
                        stores.append((uc.reg_read(UC_ARM_REG_PC), addr, width, value))

                    vm.hook_add(UC_HOOK_CODE, observe_code)
                    vm.hook_add(UC_HOOK_MEM_WRITE, observe_store)
                    vm.emu_start(0x63788BF5, 0x63DC4B14, count=100)
                    self.assertEqual(vm.reg_read(UC_ARM_REG_PC), 0x63DC4B14)
                    self.assertEqual(vm.reg_read(UC_ARM_REG_SP), sp)
                    self.assertEqual((len(instructions), instructions[-1][0]), (92, 0x63788CBA))
                    for (prev, width), (current, _) in zip(instructions, instructions[1:]):
                        self.assertEqual(current, prev + width)
                    self.assertEqual(len(stores), 29)
                    at_writer = [row for row in stores if row[0] == 0x63788C64]
                    self.assertEqual(at_writer, [(0x63788C64, bank + 0xA5158, 4, pointer)])
                    self.assertEqual(vm.mem_read(bank + 0xA5158, 4), struct.pack("<I", pointer))
