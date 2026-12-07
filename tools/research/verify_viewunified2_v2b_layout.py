"""Verify V2B layout IDs against the camera layout factory."""
import argparse
import hashlib
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_REG_PC, ARM_REG_R0, ARM_REG_R1


def verify(image, resource):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoder.detail = True

    def decode(address):
        return next(decoder.disasm(image[address:address + 4], address, count=1))

    def word(file_offset):
        return struct.unpack_from("<I", image, file_offset)[0]

    def mapped_word(virtual_address):
        return word(virtual_address - 0x8000)

    def pool_word(insn, operand):
        memory = insn.operands[operand].mem
        assert memory.base == ARM_REG_PC
        offset = ((insn.address + 4) & ~3) + memory.disp
        return word(offset)

    group_vtable = 0x8EDB40
    group_typeinfo = mapped_word(group_vtable + 4)
    group_name_address = mapped_word(group_typeinfo + 4)
    group_name = image[group_name_address:image.index(0, group_name_address)]
    assert group_name == b"N16LG_master_camera22MyLayoutGroupConverterE"
    assert mapped_word(0x8EDB54) == 0x3ACF79
    dispatch = decode(0x3ACF82)
    assert dispatch.mnemonic == "b.w" and dispatch.operands[0].imm == 0x3AA6DC

    def select_case(layout_id):
        # Only follow the factory comparisons up to the allocation case.
        registers = {ARM_REG_R0: word(0x3ACF88), ARM_REG_R1: layout_id}
        pc = 0x3AA6DC
        for _ in range(100):
            insn = decode(pc)
            op = insn.mnemonic.split(".")[0]
            operands = insn.operands
            next_pc = pc + insn.size
            if op == "ldr":
                registers[operands[0].reg] = pool_word(insn, 1)
            elif op == "cmp":
                left, right = (registers[operand.reg] for operand in operands)
            elif op in ("b", "beq", "bne", "bhi", "bls"):
                taken = {"b": True, "beq": left == right, "bne": left != right,
                         "bhi": left > right, "bls": left <= right}
                if taken[op]:
                    next_pc = operands[0].imm
            elif op == "movs":
                assert insn.op_str == "r0, #0x18"
                return pc
            else:
                assert op in ("push", "add"), (hex(pc), insn.mnemonic, insn.op_str)
            pc = next_pc
        raise ValueError(f"No allocation case for layout ID {layout_id:#x}")

    def matching_words(virtual_start, virtual_end, value):
        data = image[virtual_start - 0x8000:virtual_end - 0x8000]
        return [virtual_start + index * 4 for index, (word,) in
                enumerate(struct.iter_unpack("<I", data)) if word == value]

    data_rel_ro = (0x8B5660, 0x9445A8)
    for name_address in (0x79234E, 0x792630, 0x793072, 0x793A03,
                         0x795B9A, 0x795BD3, 0x7971DC, 0x79FA7B):
        name = image[name_address:image.index(0, name_address)].decode("ascii")
        assert "CMN_M_REC_" in name and name.endswith("_169E")
        name_slots = matching_words(*data_rel_ro, name_address)
        typeinfo, = (slot - 4 for slot in name_slots)
        vtable, = (slot - 4 for slot in matching_words(*data_rel_ro, typeinfo)
                   if mapped_word(slot - 4) == 0)
        get_id = mapped_word(vtable + 0x14) & ~1
        layout_id = pool_word(decode(get_id + 4), 1)
        factory_case = select_case(layout_id)
        call = decode(factory_case + 0xE)
        assert call.mnemonic == "bl"
        constructor = call.operands[0].imm
        assert decode(constructor + 8).operands[0].imm == 0x3A7D24
        pc_add = constructor + 0xE
        assert decode(pc_add).mnemonic == "add"
        assert decode(constructor + 0x16).mnemonic == "str"
        got_slot = (pc_add + 4 + pool_word(decode(constructor + 4), 1)
                    + pool_word(decode(constructor + 0xC), 1))
        assert mapped_word(got_slot) == vtable, (name, hex(constructor))
        print(f"{layout_id:#010x}  {factory_case:#010x}  {constructor:#010x}  {name}")

    layout_group_id = word(0x3ACF88).to_bytes(4, "little")
    for layout_id, expected_offset in ((0x25F8A9B9, 0x2095), (0xD4062EFE, 0x20D1)):
        key = layout_group_id + b"\x02" + layout_id.to_bytes(4, "little")
        offset = resource.index(key) + len(layout_group_id) + 1
        assert offset == expected_offset
        print(f"resource layout ID {layout_id:#010x} at offset {offset:#x}")


def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="ILCE-6400 2.00 updater viewUnified2.so")
    parser.add_argument("resource", type=Path, help="Matching viewmovierecpatch.uxc")
    args = parser.parse_args()

    image = args.image.read_bytes()
    image_sha = "1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2"
    if hashlib.sha256(image).hexdigest() != image_sha:
        parser.error("viewUnified2.so SHA-256 does not match E9377")
    resource = args.resource.read_bytes()
    resource_sha = "49e3f8c94ae13efc2c0787a5a029149de3f188fd103fe61d4e2749009ac516b3"
    if hashlib.sha256(resource).hexdigest() != resource_sha:
        parser.error("viewmovierecpatch.uxc SHA-256 does not match E9377")
    verify(image, resource)


if __name__ == "__main__":
    main()
