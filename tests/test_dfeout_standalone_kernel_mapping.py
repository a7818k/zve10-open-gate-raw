"""E8144. Kernel board mapping and bounded A32 search of stock kernel/module inputs."""

import hashlib
import io
import struct
import unittest
from collections import Counter

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from capstone.arm import ARM_CC_AL, ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_ARM, Uc
from unicorn import arm_const as arm

from tests.test_avcam_s2c_mif_and_isp_contracts import _find_avcam_image
from tools.research.decode_kernel_kallsyms import decode


def device_seed(data, pos, insn):
    """Unconditional A32 PC-relative literal load or rotated-immediate MOV."""
    if insn >> 28 != 14:
        return None
    if insn & 0x0F7F0000 == 0x051F0000:
        slot = pos + 8 + (insn & 4095) * (1 if insn & 0x00800000 else -1)
        if 0 <= slot <= len(data) - 4:
            return struct.unpack_from("<I", data, slot)[0]
    if insn & 0x0FF00000 == 0x03A00000:
        n, rotate = insn & 255, 2 * ((insn >> 8) & 15)
        return ((n >> rotate) | (n << (32 - rotate))) & 0xFFFFFFFF
    return None


def derived_value(op, registers):
    operands = op.operands
    if op.mnemonic == "mov" and len(operands) == 2 and operands[1].type == ARM_OP_REG:
        return registers.get(operands[1].reg)
    if len(operands) != 3 or operands[1].type != ARM_OP_REG or operands[2].type != ARM_OP_IMM:
        return None
    src = registers.get(operands[1].reg)
    if src is None:
        return None
    n = operands[2].imm
    return {"add": src + n, "sub": src - n, "orr": src | n, "and": src & n, "bic": src & ~n}.get(op.mnemonic)


def inspect_block(md, data, pos, seed, pages):
    instructions = iter(md.disasm(data[pos:pos + 68], pos))
    first = next(instructions, None)
    if first is None:
        return
    registers = {first.operands[0].reg: seed}
    for op in instructions:
        if op.cc != ARM_CC_AL or op.mnemonic in ("b", "bl", "blx", "bx", "svc"):
            break
        for operand in op.operands:
            if operand.type == ARM_OP_MEM and not operand.mem.index and operand.mem.base in registers:
                physical = (registers[operand.mem.base] + operand.mem.disp) & 0xFFFFFFFF
                if 0xF0000000 <= physical < 0xFD000000:
                    pages[physical & ~4095] += 1
        value = derived_value(op, registers)
        writes = op.regs_access()[1]
        if ARM_REG_PC in writes:
            break
        for reg in writes:
            registers.pop(reg, None)
        if value is not None:
            registers[op.operands[0].reg] = value & 0xFFFFFFFF
        if not registers:
            break


class StandaloneKernelMapping(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        image = _find_avcam_image()
        if image is None:
            raise unittest.SkipTest("local ILCE-6400 updater required")
        cls.dev = image.parents[1]
        cls.kernel = image.with_name("vmlinux.bin").read_bytes()
        if hashlib.sha256(cls.kernel).hexdigest() != "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707":
            raise ValueError("unexpected kernel")

    def test_original_board_mapping(self):
        symbols = {i["name"]: i["address"] for i in decode(self.kernel)["symbols"]}
        vm = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        vm.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A9)
        vm.mem_map(0x60000000, 0x1000000)
        vm.mem_write(0x60108000, self.kernel)
        vm.mem_map(0x200000, 0x10000)
        vm.reg_write(arm.UC_ARM_REG_SP, 0x208000)
        vm.reg_write(arm.UC_ARM_REG_LR, 0x210000)
        seen = []
        writes = []

        def observe(uc, _pc, _width, _data):
            seen.append(uc.reg_read(arm.UC_ARM_REG_R0))

        def write(uc, _kind, address, width, value, _data):
            writes.append((uc.reg_read(arm.UC_ARM_REG_PC), address, width, value))

        entry = symbols["create_mapping"]
        vm.hook_add(UC_HOOK_CODE, observe, begin=entry, end=entry)
        vm.hook_add(UC_HOOK_MEM_WRITE, write, begin=0x60107F00, end=0x60107F03)
        # Stop on return from iotable_init, before an independent board peripheral access.
        vm.emu_start(symbols["cxd900x0_map_io"], 0x6049567C, count=500000)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x6049567C)
        self.assertEqual(seen, list(range(0x604B4AF0, 0x604B4B70, 16)))
        vaddr, pfn, size, _kind = struct.unpack("<4I", vm.mem_read(seen[5], 16))
        self.assertEqual((vaddr, pfn << 12, size), (0xFA000000, 0xFA000000, 0x4000000))
        self.assertEqual(writes, [(0x6011868C, 0x60107F00, 4, 0xFC010402)])
        page, = struct.unpack("<I", vm.mem_read(0x60107F00, 4))
        self.assertEqual(page & 3, 2)
        address = 0xFC0E1100
        self.assertEqual((page & 0xFFF00000) | (address & 0xFFFFF), address)

    def test_all_module_images_and_a32_address_forms(self):
        md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
        md.detail = True
        modules = {hashlib.sha256(p.read_bytes()).hexdigest(): p for p in self.dev.rglob("*.ko")}
        self.assertEqual(len(modules), 107)
        digest = hashlib.sha256(("\n".join(sorted(modules)) + "\n").encode()).hexdigest()
        self.assertEqual(digest, "e75878d80fe08d38882db305c21ebbc8f6bb81f6d5892dae1686e3de17520317")

        blocks = [self.kernel]
        for path in modules.values():
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            funcs = (s for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int))
            self.assertTrue(all(s["st_value"] & 1 == 0 for s in funcs))
            blocks.extend(s.data() for s in elf.iter_sections() if s["sh_flags"] & 4)
        pages = Counter()
        for data in blocks:
            for pos in range(0, len(data) - 3, 4):
                insn, = struct.unpack_from("<I", data, pos)
                if insn & 0x0FF00000 == 0x03400000:
                    self.assertNotEqual((insn & 4095) | ((insn >> 4) & 0xF000), 0xFC0E)
                seed = device_seed(data, pos, insn)
                if seed is not None and 0xF0000000 <= seed < 0xFD000000:
                    inspect_block(md, data, pos, seed, pages)
        self.assertGreater(pages[0xF2403000], 0)  # Known timer-register users.
        self.assertGreater(pages[0xF8002000], 0)  # Board probe immediately after iotable_init.
        self.assertFalse(any(0xFC000000 <= address < 0xFC100000 for address in pages))
