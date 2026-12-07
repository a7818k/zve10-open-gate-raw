#!/usr/bin/env python3
"""Enumerate the init/fini tables and the PLT/GOT lazy-binding tables of an ELF32 ARM shared object.

For one ELF32 little-endian ARM ``ET_DYN`` object (for example ``libmpr.so`` or
``libObj.so``) this tool reads the section headers, ``.dynamic``, ``.dynsym``,
``.rel.dyn``, ``.rel.plt`` and ``.ARM.exidx`` with ``struct`` and writes one
deterministic JSON ledger (addresses, names and counts only, no firmware bytes):

1. **Initialisers and finalisers.** ``DT_INIT`` and ``DT_FINI`` (target, section,
   decoded body and its direct ``BL`` targets), and every ``DT_INIT_ARRAY`` /
   ``DT_FINI_ARRAY`` word: its relocation (``R_ARM_RELATIVE`` or other), the
   resolved link-time target, the target's ``.ARM.exidx`` row and unwind entry
   kind, any ``.dynsym`` symbol at the target and (with ``--db``) the map
   index's function row and shard.
2. **PLT and GOT.** ``DT_PLTGOT`` and the reserved words ``GOT[0..2]``, the
   decoded ``PLT0``, and every ``.rel.plt`` entry: ``GOT`` slot, symbol, the
   decoded 12-byte ARM PLT entry that loads the slot (and the optional 4-byte
   Thumb ``bx pc`` stub before it), the initial ``GOT`` word, and (with
   ``--providers``) the providing library from E2741's ``import-providers.json``.
3. **Imports.** Every undefined GLOBAL/WEAK ``.dynsym`` symbol split into
   ``.rel.plt`` users, ``.rel.dyn``-only users (by relocation type) and symbols
   with no relocation.
4. **Cross-checks** (every one recorded with pass/fail): dynamic tags agree with
   the section headers; one relocation per array word; every array target is a
   Thumb function start in ``.text`` (an exact ``.ARM.exidx`` row start or, inside
   an inline compact row that the linker merged, a target past the decoded end
   of the row's first body whose own body decodes inside the row); every
   ``.rel.plt`` entry is ``R_ARM_JUMP_SLOT`` at ``DT_PLTGOT + 12 + 4n`` (the
   relation ``_dl_runtime_resolve`` uses to turn the slot address into the
   relocation offset); ``.plt`` is exactly ``PLT0`` plus one entry per
   relocation in order, each decoded twice (bit-pattern decoder and Capstone)
   to the same slot; every slot initially holds ``PLT0``; no ``.rel.dyn``
   relocation touches ``GOT[0..2]`` or a slot; stubs = slots =
   ``DT_PLTRELSZ / 8``.

With ``--ld`` the tool also checks the updater 2.00 dynamic loader
(``ld-2.11.2.so``, hash-pinned, ``DT_SONAME`` ``ld-linux.so.3``): a fixed set of
decoded instructions in
``call_init``, ``_dl_fini``, ``_dl_relocate_object``, ``_dl_fixup`` and
``_dl_runtime_resolve`` (role labels by analogy with glibc 2.11; the binary is
stripped) must match, and the original ``call_init`` code is
replayed under Unicorn over a constructed, labelled ``link_map`` whose
``DT_INIT`` / ``DT_INIT_ARRAY`` are this library's. Each indirect call the
loader makes into the library is recorded and returned from at once (the
constructors are not executed); the recorded order must equal ``DT_INIT``
followed by every ``DT_INIT_ARRAY`` word in index order.
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import sys
from typing import Any

SCHEMA = "elf-abi-tables-v1"

SHT_DYNSYM, SHT_DYNAMIC, SHT_REL = 11, 6, 9
SHN_UNDEF = 0
PT_LOAD = 1

R_ARM_ABS32 = 2
R_ARM_GLOB_DAT = 21
R_ARM_JUMP_SLOT = 22
R_ARM_RELATIVE = 23
RELOC_NAMES = {2: "R_ARM_ABS32", 17: "R_ARM_TLS_DTPMOD32", 18: "R_ARM_TLS_DTPOFF32",
               19: "R_ARM_TLS_TPOFF32", 20: "R_ARM_COPY", 21: "R_ARM_GLOB_DAT",
               22: "R_ARM_JUMP_SLOT", 23: "R_ARM_RELATIVE"}

DT = {"DT_NULL": 0, "DT_PLTRELSZ": 2, "DT_PLTGOT": 3, "DT_STRTAB": 5, "DT_SYMTAB": 6,
      "DT_INIT": 12, "DT_FINI": 13, "DT_SONAME": 14, "DT_SYMBOLIC": 16, "DT_REL": 17,
      "DT_RELSZ": 18, "DT_RELENT": 19, "DT_PLTREL": 20, "DT_TEXTREL": 22, "DT_JMPREL": 23,
      "DT_BIND_NOW": 24, "DT_INIT_ARRAY": 25, "DT_FINI_ARRAY": 26, "DT_INIT_ARRAYSZ": 27,
      "DT_FINI_ARRAYSZ": 28, "DT_FLAGS": 30, "DT_PREINIT_ARRAY": 32, "DT_PREINIT_ARRAYSZ": 33,
      "DT_RELCOUNT": 0x6FFFFFFA, "DT_FLAGS_1": 0x6FFFFFFB}
DT_NAME = {v: k for k, v in DT.items()}

# binutils ARM PLT0 (elf32_arm_plt0_entry) and the short ARM PLT entry.
PLT0_WORDS = (0xE52DE004, 0xE59FE004, 0xE08FE00E, 0xE5BEF008)
PLT0_TEXT = ("str lr, [sp, #-4]!", "ldr lr, [pc, #4]", "add lr, pc, lr", "ldr pc, [lr, #8]!")
THUMB_STUB = (0x4778, 0x46C0)  # bx pc ; nop (mov r8, r8)
COND_BRANCHES = {"b" + c for c in ("eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
                                   "hi", "ls", "ge", "lt", "gt", "le")}

# ---------------------------------------------------------------------------
# Updater 2.00 loader (nflasha7 lib/ld-2.11.2.so of the ILCE-6400 2.00 updater; DT_SONAME ld-linux.so.3,
# the name in every executable's PT_INTERP //lib/ld-linux.so.3). Function names are role labels.
LD_SHA256 = "7c215cee6c4175079d69cb1433c6be90189e793f6e44f068ed6ac97621dd7a2c"
LD_CALL_INIT = 0xAF6C
LD_FINGERPRINT: tuple[tuple[str, int, str], ...] = (
    # call_init (glibc 2.11 elf/dl-init.c), Thumb
    ("call_init", 0xAF72, "ldrb.w r3, [r0, #0x194]"),
    ("call_init", 0xAF88, "orr r3, r3, #8"),
    ("call_init", 0xAF96, "ldr r3, [r6, #0x50]"),
    ("call_init", 0xAFB6, "add.w ip, lr, r3"),
    ("call_init", 0xAFBA, "blx ip"),
    ("call_init", 0xAFBC, "ldr.w r3, [r6, #0x84]"),
    ("call_init", 0xAFC4, "ldr.w r0, [r6, #0x8c]"),
    ("call_init", 0xAFCE, "add.w r8, r1, r2"),
    ("call_init", 0xAFD2, "lsrs.w sb, r0, #2"),
    ("call_init", 0xAFD8, "ldr.w r6, [r8]"),
    ("call_init", 0xB00A, "ldr.w r3, [r8, r6, lsl #2]"),
    ("call_init", 0xB00E, "adds r6, #1"),
    ("call_init", 0xB016, "blx r3"),
    # _dl_fini (elf/dl-fini.c), Thumb: DT_FINI_ARRAY backwards, then DT_FINI
    ("_dl_fini", 0xB4B4, "ldr.w r3, [r5, #0x88]"),
    ("_dl_fini", 0xB4D6, "ldr.w r0, [r5, #0x90]"),
    ("_dl_fini", 0xB4E2, "lsrs r2, r2, #2"),
    ("_dl_fini", 0xB4E6, "add.w r3, r3, r2, lsl #2"),
    ("_dl_fini", 0xB4F0, "ldr r1, [r3, #-0x4]!"),
    ("_dl_fini", 0xB4F8, "blx r1"),
    ("_dl_fini", 0xB53C, "ldr r3, [r5, #0x54]"),
    ("_dl_fini", 0xB548, "blx ip"),
    # _dl_relocate_object, lazy PLT relocations (elf_machine_lazy_rel)
    ("_dl_relocate_object", 0x871E, "ldrb r1, [r0, #4]"),
    ("_dl_relocate_object", 0x8722, "cmp r1, #0x16"),
    ("_dl_relocate_object", 0x8724, "bne.w #0x8848"),
    ("_dl_relocate_object", 0x872A, "adds r2, r2, r5"),
    ("_dl_relocate_object", 0x8736, "ldr.w r1, [r4, #0x210]"),
    ("_dl_relocate_object", 0x8740, "ldr r6, [r2]"),
    ("_dl_relocate_object", 0x8742, "adds r0, r6, r5"),
    ("_dl_relocate_object", 0x8744, "str r0, [r2]"),
    ("_dl_relocate_object", 0x884C, "bl #0x85dc"),
    # _dl_relocate_object, elf_machine_runtime_setup: GOT[1] = link_map, GOT[2] = resolver
    ("_dl_relocate_object", 0x87CE, "ldr r6, [r4, #0x2c]"),
    ("_dl_relocate_object", 0x87D0, "ldr r3, [r6, #4]"),
    ("_dl_relocate_object", 0x87E0, "str r4, [r3, #4]"),
    ("_dl_relocate_object", 0x87FA, "str r5, [r3, #8]"),
    ("_dl_relocate_object", 0x8EC4, "ldr.w fp, [pc, #0x2c8]"),
    ("_dl_relocate_object", 0x8EC8, "ldr.w r6, [r5, fp]"),
    ("_dl_relocate_object", 0x8ECC, "str r6, [r3, #8]"),
    # _dl_fixup (elf/dl-runtime.c), Thumb
    ("_dl_fixup", 0xA6FA, "ldr r5, [r0, #0x7c]"),
    ("_dl_fixup", 0xA706, "add.w sb, r1, r5"),
    ("_dl_fixup", 0xA71E, "cmp r1, #0x16"),
    ("_dl_fixup", 0xA780, "bl #0x7534"),
    ("_dl_fixup", 0xA7AE, "str.w r0, [sb, r8]"),
    # _dl_runtime_resolve (sysdeps/arm/dl-trampoline.S), ARM
    ("_dl_runtime_resolve", 0xF5C0, "push {r0, r1, r2, r3, r4}"),
    ("_dl_runtime_resolve", 0xF5C4, "ldr r0, [lr, #-4]"),
    ("_dl_runtime_resolve", 0xF5C8, "sub r1, ip, lr"),
    ("_dl_runtime_resolve", 0xF5CC, "sub r1, r1, #4"),
    ("_dl_runtime_resolve", 0xF5D0, "add r1, r1, r1"),
    ("_dl_runtime_resolve", 0xF5D4, "blx #0xa6f4"),
    ("_dl_runtime_resolve", 0xF5D8, "mov ip, r0"),
    ("_dl_runtime_resolve", 0xF5DC, "pop {r0, r1, r2, r3, r4, lr}"),
    ("_dl_runtime_resolve", 0xF5E0, "bx ip"),
)
LD_RESOLVER = 0xF5C0
LD_SONAME = "ld-linux.so.3"  # PT_INTERP of the updater's executables is //lib/ld-linux.so.3
LD_RESOLVER_GOT = 0x2002C  # GOT word that 0x8EC8 loads (fp = 0x2c from GOT origin)


class ElfError(ValueError):
    pass


def _cstr(blob: bytes, off: int) -> str:
    end = blob.index(b"\0", off)
    return blob[off:end].decode("latin-1")


class ElfImage:
    """Minimal ELF32 LE reader (section headers, program headers, dynamic, dynsym, REL)."""

    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
            raise ElfError("not an ELF32 little-endian file")
        self.data = data
        (self.e_type, self.e_machine) = struct.unpack_from("<HH", data, 0x10)
        (self.e_flags,) = struct.unpack_from("<I", data, 0x24)
        phoff, shoff = struct.unpack_from("<II", data, 0x1C)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<HHHHH", data, 0x2A)
        if self.e_machine != 40:
            raise ElfError("not an ARM ELF file")
        self.segments = [struct.unpack_from("<8I", data, phoff + i * phentsize) for i in range(phnum)]
        raw = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
        shstr = data[raw[shstrndx][4]:raw[shstrndx][4] + raw[shstrndx][5]] if shnum else b""
        self.sections: dict[str, dict[str, int]] = {}
        self.section_list: list[dict[str, Any]] = []
        for i, s in enumerate(raw):
            rec = {"index": i, "name": _cstr(shstr, s[0]) if shstr else "", "type": s[1],
                   "flags": s[2], "addr": s[3], "offset": s[4], "size": s[5], "link": s[6],
                   "entsize": s[9]}
            self.section_list.append(rec)
            if rec["name"] and rec["name"] not in self.sections:
                self.sections[rec["name"]] = rec
        dyn = next((s for s in self.section_list if s["type"] == SHT_DYNAMIC), None)
        if dyn is None:
            raise ElfError("no .dynamic section")
        self.dynamic_addr = dyn["addr"]
        self.dyn: list[tuple[int, int]] = []
        blob = self.section_bytes(dyn)
        for i in range(len(blob) // 8):
            tag, val = struct.unpack_from("<iI", blob, i * 8)
            if tag == 0:
                break
            self.dyn.append((tag & 0xFFFFFFFF, val))
        dynsym = next((s for s in self.section_list if s["type"] == SHT_DYNSYM), None)
        if dynsym is None:
            raise ElfError("no .dynsym section")
        strtab = self.section_bytes(self.section_list[dynsym["link"]])
        sblob = self.section_bytes(dynsym)
        self.symbols: list[dict[str, Any]] = []
        for i in range(len(sblob) // 16):
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", sblob, i * 16)
            self.symbols.append({"index": i, "name": _cstr(strtab, st_name), "value": st_value,
                                 "size": st_size, "bind": st_info >> 4, "type": st_info & 15,
                                 "other": st_other, "shndx": st_shndx})

    # -- access -------------------------------------------------------------
    def section_bytes(self, sec: dict[str, Any]) -> bytes:
        return self.data[sec["offset"]:sec["offset"] + sec["size"]]

    def dyn_values(self, name: str) -> list[int]:
        return [v for t, v in self.dyn if t == DT[name]]

    def dyn_value(self, name: str) -> int | None:
        vals = self.dyn_values(name)
        if len(vals) > 1:
            raise ElfError(f"{name} occurs {len(vals)} times")
        return vals[0] if vals else None

    def file_offset(self, vaddr: int, size: int = 4) -> int:
        for p_type, p_offset, p_vaddr, _pa, p_filesz, _ms, _fl, _al in self.segments:
            if p_type == PT_LOAD and p_vaddr <= vaddr and vaddr + size <= p_vaddr + p_filesz:
                return p_offset + vaddr - p_vaddr
        raise ElfError(f"0x{vaddr:08x} is not file-backed in a PT_LOAD segment")

    def word(self, vaddr: int) -> int:
        return struct.unpack_from("<I", self.data, self.file_offset(vaddr))[0]

    def read(self, vaddr: int, size: int) -> bytes:
        off = self.file_offset(vaddr, size)
        return self.data[off:off + size]

    def rels(self, sec: dict[str, Any] | None) -> list[tuple[int, int, int]]:
        if sec is None:
            return []
        blob = self.section_bytes(sec)
        out = []
        for i in range(len(blob) // 8):
            off, info = struct.unpack_from("<II", blob, i * 8)
            out.append((off, info & 0xFF, info >> 8))
        return out

    def section_of(self, vaddr: int) -> str | None:
        for s in self.section_list:
            if s["addr"] and s["flags"] & 2 and s["addr"] <= vaddr < s["addr"] + s["size"]:
                return s["name"]
        return None

    def exidx_rows(self) -> list[tuple[int, int, int]]:
        """``.ARM.exidx`` rows as (function start, row address, second word), sorted by start."""
        sec = self.sections.get(".ARM.exidx")
        if sec is None:
            return []
        blob = self.section_bytes(sec)
        rows = []
        for i in range(len(blob) // 8):
            w0, w1 = struct.unpack_from("<II", blob, i * 8)
            rel = w0 & 0x7FFFFFFF
            if rel & 0x40000000:
                rel -= 0x80000000
            row = sec["addr"] + i * 8
            rows.append(((row + rel) & 0xFFFFFFFF, row, w1))
        rows.sort()
        return rows


def h32(v: int | None) -> str | None:
    return None if v is None else f"0x{v:08x}"


def exidx_kind(row_addr: int, w1: int) -> str:
    if w1 == 1:
        return "cantunwind"
    if w1 & 0x80000000:
        return "inline"
    rel = w1 & 0x7FFFFFFF
    if rel & 0x40000000:
        rel -= 0x80000000
    return f"extab:0x{(row_addr + 4 + rel) & 0xFFFFFFFF:08x}"


# ---------------------------------------------------------------------------
# PLT decoding


def decode_plt_entry(words: tuple[int, int, int], addr: int) -> int | None:
    """Return the GOT slot loaded by a short binutils ARM PLT entry at ``addr``, or None."""
    w1, w2, w3 = words
    if (w1 & 0xFFFFFF00) != 0xE28FC600 or (w2 & 0xFFFFFF00) != 0xE28CCA00 or (w3 & 0xFFFFF000) != 0xE5BCF000:
        return None
    return (addr + 8 + ((w1 & 0xFF) << 20) + ((w2 & 0xFF) << 12) + (w3 & 0xFFF)) & 0xFFFFFFFF


def capstone_plt_entry(code: bytes, addr: int) -> int | None:
    """Independent decode of the same entry with Capstone (ARM mode)."""
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
    md.detail = True
    ins = list(md.disasm(code, addr))
    if len(ins) != 3:
        return None
    a, b, c = ins
    from capstone import arm as carm

    def regs(i):
        return [i.reg_name(o.reg) if o.type == carm.ARM_OP_REG else None for o in i.operands]

    if (a.mnemonic, b.mnemonic, c.mnemonic) != ("add", "add", "ldr"):
        return None
    if regs(a)[:2] != ["ip", "pc"] or regs(b)[:2] != ["ip", "ip"] or not c.writeback:
        return None
    if c.operands[0].type != carm.ARM_OP_REG or c.reg_name(c.operands[0].reg) != "pc":
        return None
    mem = c.operands[1]
    if mem.type != carm.ARM_OP_MEM or c.reg_name(mem.mem.base) != "ip" or mem.mem.index:
        return None
    disp = mem.mem.disp if not mem.subtracted else -mem.mem.disp

    def imm(i):
        # Capstone prints a non-canonical rotated immediate as "#imm8, #rot" (two operands).
        ops = i.operands
        if len(ops) == 4 and ops[3].type == carm.ARM_OP_IMM:
            v, r = ops[2].imm & 0xFF, ops[3].imm & 31
            return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v
        if len(ops) != 3 or ops[2].type != carm.ARM_OP_IMM:
            raise ValueError("unexpected operands")
        return ops[2].imm

    try:
        return (addr + 8 + imm(a) + imm(b) + disp) & 0xFFFFFFFF
    except ValueError:
        return None


def capstone_text(code: bytes, addr: int, thumb: bool) -> list[str]:
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM)
    return [f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(code, addr)]


def thumb_body(img: ElfImage, start: int, size: int) -> tuple[list[dict[str, Any]], list[int]]:
    """Decode a small Thumb body; return instruction list and direct BL targets."""
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    out, bls = [], []
    for i in md.disasm(img.read(start, size), start):
        out.append({"va": h32(i.address), "text": f"{i.mnemonic} {i.op_str}".strip()})
        if i.mnemonic == "bl":
            bls.append(int(i.op_str.lstrip("#"), 16))
    return out, bls


def descend(img: ElfImage, start: int, limit: int, max_insns: int = 4000) -> tuple[bool, int, str]:
    """Recursive-descent Thumb decode from ``start`` inside ``[start, limit)``.

    Follows fall-through, conditional branches, ``CBZ``/``CBNZ`` and in-range
    unconditional branches; ``BL``/``BLX`` fall through; returns (``POP``/``LDM``
    with PC, ``BX``, ``LDR PC``, ``MOV PC``) and out-of-range branches end a path.
    Fails closed on undecodable bytes, ``UDF``, table branches or a budget overrun.
    Returns (ok, highest instruction end reached, reason).
    """
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    seen: set[int] = set()
    work = [start]
    hi = start
    count = 0
    while work:
        pc = work.pop()
        it_left = 0
        path: list[Any] = []
        while True:
            if pc in seen:
                break
            if not (start <= pc < limit):
                return False, hi, f"fall-through leaves the row at 0x{pc:08x}"
            seen.add(pc)
            count += 1
            if count > max_insns:
                return False, hi, "instruction budget"
            ins = next(md.disasm(img.read(pc, 4) if pc + 4 <= limit else img.read(pc, 2), pc), None)
            if ins is None or ins.mnemonic.startswith("udf"):
                return False, hi, f"undecodable at 0x{pc:08x}"
            m, ops = ins.mnemonic, ins.op_str
            end = pc + ins.size
            hi = max(hi, end)
            cond = it_left > 0
            if m.startswith("it"):
                it_left = len(m) - 1
                pc = end
                continue
            if it_left:
                it_left -= 1
            base = m.split(".")[0]
            if base in ("tbb", "tbh"):
                # Bounded only by "cmp Rm, #N ; bhi/bcs" immediately before "tbb [pc, Rm]" / "tbh [pc, Rm, lsl #1]".
                reg = ops.strip("[]").split(",")[1].strip() if ops.startswith("[pc,") else None
                n_entries = None
                if reg and len(path) >= 2:
                    c, j = path[-2], path[-1]
                    if (c.mnemonic.split(".")[0] == "cmp" and c.op_str.startswith(reg + ", #")
                            and j.mnemonic.split(".")[0] in ("bhi", "bhs", "bcs")):
                        lim = int(c.op_str.split("#")[1], 0)
                        n_entries = lim + 1 if j.mnemonic.startswith("bhi") else lim
                if n_entries is None or cond:
                    return False, hi, f"unbounded table branch at 0x{pc:08x}"
                width = 1 if base == "tbb" else 2
                table = pc + 4
                raw = img.read(table, n_entries * width)
                for e in range(n_entries):
                    off = raw[e] if width == 1 else struct.unpack_from("<H", raw, 2 * e)[0]
                    tgt = table + 2 * off
                    if not (start <= tgt < limit):
                        return False, hi, f"table target 0x{tgt:08x} outside the row"
                    work.append(tgt)
                hi = max(hi, table + n_entries * width)
                seen.update(range(table, table + n_entries * width, 2))
                break
            path.append(ins)
            if base in ("cbz", "cbnz") or base in COND_BRANCHES:
                tgt = int(ops.split("#")[-1], 16)
                if start <= tgt < limit:
                    work.append(tgt)
                pc = end
                continue
            if base == "b":
                tgt = int(ops.lstrip("#"), 16)
                if start <= tgt < limit:
                    work.append(tgt)
                if cond:
                    pc = end
                    continue
                break
            if base in ("bl", "blx"):  # calls (immediate or register) return here
                pc = end
                continue
            pops_pc = base in ("pop", "ldm", "ldmia", "ldmfd") and "{" in ops and "pc" in ops.split("{", 1)[1]
            terminal = pops_pc or base == "bx" or (base in ("ldr", "mov") and ops.startswith("pc,"))
            if terminal and not cond:
                break
            pc = end
    return True, hi, "ok"


def function_start_witness(img: ElfImage, rows, starts, fn: int, text) -> tuple[str | None, str]:
    """How ``fn`` (even address) is known to be a function start, or (None, reason)."""
    k = bisect.bisect_left(starts, fn)
    if k < len(starts) and starts[k] == fn:
        return "exidx-row-start", "exact .ARM.exidx row start"
    j = bisect.bisect_right(starts, fn) - 1
    if j < 0:
        return None, "before the first .ARM.exidx row"
    row_start, row_addr, w1 = rows[j]
    limit = starts[j + 1] if j + 1 < len(starts) else text["addr"] + text["size"]
    if not (w1 & 0x80000000) or w1 == 1:
        return None, f"covering row 0x{row_start:08x} is not an inline compact entry"
    ok1, hi1, why1 = descend(img, row_start, limit)
    if not ok1:
        return None, f"covering row 0x{row_start:08x} body: {why1}"
    if hi1 > fn:
        return None, f"covering row 0x{row_start:08x} body reaches 0x{hi1:08x} past the target"
    ok2, hi2, why2 = descend(img, fn, limit)
    if not ok2:
        return None, f"target body: {why2}"
    return "elided-inline-row", (f"inside inline row 0x{row_start:08x}; its body ends at 0x{hi1:08x}, "
                                 f"target body 0x{fn:08x}..0x{hi2:08x} decodes within the row")


# ---------------------------------------------------------------------------
# ledger construction


class Checks:
    def __init__(self):
        self.items: list[dict[str, Any]] = []

    def add(self, cid: str, ok: bool, detail: str):
        self.items.append({"id": cid, "pass": bool(ok), "detail": detail})

    @property
    def all_pass(self) -> bool:
        return all(c["pass"] for c in self.items)


def _symbol_at(img: ElfImage) -> dict[int, list[str]]:
    by = {}
    for s in img.symbols:
        if s["shndx"] != SHN_UNDEF and s["name"] and s["type"] == 2:
            by.setdefault(s["value"], []).append(s["name"])
    return {k: sorted(v) for k, v in by.items()}


def _array(img, checks, label, addr_tag, size_tag, rel_at, rows, starts, syms, db_rows, text):
    addr, size = img.dyn_value(addr_tag), img.dyn_value(size_tag)
    secname = ".init_array" if addr_tag == "DT_INIT_ARRAY" else ".fini_array"
    sec = img.sections.get(secname)
    if addr is None:
        checks.add(f"{label}.present", sec is None, f"{addr_tag} absent; section {secname} {'absent' if sec is None else 'present'}")
        return None
    checks.add(f"{label}.tags-match-section", sec is not None and sec["addr"] == addr and sec["size"] == size,
               f"{addr_tag}=0x{addr:08x} {size_tag}=0x{size:x} vs {secname} {h32(sec['addr']) if sec else None}/{hex(sec['size']) if sec else None}")
    checks.add(f"{label}.size-multiple-of-4", size % 4 == 0, f"{size} bytes")
    entries = []
    bad_reloc, bad_target, bad_row = [], [], []
    for i in range(size // 4):
        slot = addr + 4 * i
        word = img.word(slot)
        rels = rel_at.get(slot, [])
        rtype = rels[0][0] if len(rels) == 1 else None
        target = None
        if len(rels) == 1 and rtype == R_ARM_RELATIVE:
            target = word
        elif len(rels) == 1 and rtype == R_ARM_ABS32:
            sym = img.symbols[rels[0][1]]
            if sym["shndx"] != SHN_UNDEF:
                target = (sym["value"] + word) & 0xFFFFFFFF
        if target is None:
            bad_reloc.append(slot)
        ent = {"index": i, "slot": h32(slot),
               "reloc": [RELOC_NAMES.get(t, str(t)) for t, _ in rels] if len(rels) != 1 else RELOC_NAMES.get(rtype, str(rtype)),
               "word": h32(word), "target": h32(target)}
        if target is not None:
            fn = target & ~1
            thumb = bool(target & 1)
            in_text = text is not None and text["addr"] <= fn < text["addr"] + text["size"]
            ent["thumb"] = thumb
            ent["section"] = img.section_of(fn)
            j = bisect.bisect_right(starts, fn) - 1
            if j >= 0:
                row_start, row_addr, w1 = rows[j]
                ent["exidx_row"] = h32(row_addr)
                ent["exidx_row_start"] = h32(row_start)
                ent["exidx_entry"] = exidx_kind(row_addr, w1)
            else:
                ent["exidx_row"] = None
            witness, why = function_start_witness(img, rows, starts, fn, text) if in_text else (None, "not in .text")
            ent["function_start"] = witness
            if witness != "exidx-row-start":
                ent["function_start_detail"] = why
            ent["symbols"] = syms.get(target, [])
            if db_rows is not None:
                ent["index_domain"] = db_rows.get(fn)
            if not (thumb and in_text):
                bad_target.append(slot)
            if witness is None:
                bad_row.append(slot)
        entries.append(ent)
    n = size // 4
    checks.add(f"{label}.one-resolvable-relocation-per-word", not bad_reloc,
               f"{n - len(bad_reloc)}/{n} words have exactly one R_ARM_RELATIVE or defined-symbol R_ARM_ABS32 relocation"
               + (f"; failing {[h32(x) for x in bad_reloc[:8]]}" if bad_reloc else ""))
    checks.add(f"{label}.targets-thumb-in-text", not bad_target,
               f"{n - len(bad_target)}/{n} targets have bit 0 set and lie in .text"
               + (f"; failing {[h32(x) for x in bad_target[:8]]}" if bad_target else ""))
    wit: dict[str, int] = {}
    for e in entries:
        wit[str(e.get("function_start"))] = wit.get(str(e.get("function_start")), 0) + 1
    checks.add(f"{label}.targets-are-function-starts", not bad_row,
               f"{n - len(bad_row)}/{n} targets have a function-start witness {dict(sorted(wit.items()))}"
               + (f"; failing {[h32(x) for x in bad_row[:8]]}" if bad_row else ""))
    types = {}
    for e in entries:
        key = e["reloc"] if isinstance(e["reloc"], str) else "+".join(e["reloc"]) or "none"
        types[key] = types.get(key, 0) + 1
    out = {"addr": h32(addr), "size": size, "count": n,
           "distinct_targets": len({e["target"] for e in entries if e["target"]}),
           "relocation_types": dict(sorted(types.items())),
           "function_start_witness": dict(sorted(wit.items()))}
    if db_rows is not None:
        out["targets_not_index_rows"] = [e["target"] for e in entries if e.get("target") and e.get("index_domain") is None]
    out["entries"] = entries
    return out


def _single_func(img, checks, label, tag, secname, starts, rows):
    val = img.dyn_value(tag)
    sec = img.sections.get(secname)
    if val is None:
        checks.add(f"{label}.present", sec is None, f"{tag} absent")
        return None
    ok = sec is not None and val == (sec["addr"] | 1)
    checks.add(f"{label}.is-thumb-section-start", ok,
               f"{tag}=0x{val:08x}; {secname} at {h32(sec['addr']) if sec else None} size {sec['size'] if sec else None}")
    out = {"target": h32(val), "thumb": bool(val & 1), "section": img.section_of(val & ~1)}
    if sec is not None:
        body, bls = thumb_body(img, sec["addr"], sec["size"])
        out["body"] = body
        calls = []
        text = img.sections.get(".text")
        for t in bls:
            k = bisect.bisect_left(starts, t)
            exact = k < len(starts) and starts[k] == t
            in_text = text is not None and text["addr"] <= t < text["addr"] + text["size"]
            # A Thumb BL (not BLX) from this Thumb body enters t in Thumb state: a direct-call entry witness.
            ok, hi, why = descend(img, t, starts[k] if k < len(starts) else text["addr"] + text["size"]) if in_text else (False, t, "not in .text")
            calls.append({"bl_target": h32(t), "section": img.section_of(t),
                          "exidx_row": h32(rows[k][1]) if exact else None,
                          "before_first_exidx_row": bool(starts) and t < starts[0],
                          "function_start": "exidx-row-start" if exact else ("direct-bl" if ok else None),
                          "body_end": h32(hi)})
            checks.add(f"{label}.bl-target-function-start", in_text and (exact or ok),
                       f"BL 0x{t:08x}: exact .ARM.exidx row start {exact}; direct Thumb BL witness, body decodes to 0x{hi:08x} "
                       f"below the next row: {ok} ({why})")
        out["direct_calls"] = calls
    return out


def build(data: bytes, library: str, providers: dict[str, Any] | None = None,
          db_rows: dict[int, str] | None = None, denominators: dict[str, Any] | None = None) -> dict[str, Any]:
    img = ElfImage(data)
    checks = Checks()
    checks.add("elf.et-dyn-arm", img.e_type == 3 and img.e_machine == 40, f"e_type={img.e_type} e_machine={img.e_machine}")
    rows = img.exidx_rows()
    starts = [r[0] for r in rows]
    syms = _symbol_at(img)
    text = img.sections.get(".text")

    reldyn_sec = img.sections.get(".rel.dyn")
    relplt_sec = img.sections.get(".rel.plt")
    reldyn = img.rels(reldyn_sec)
    relplt = img.rels(relplt_sec)
    rel_at: dict[int, list[tuple[int, int]]] = {}
    for off, t, s in reldyn:
        rel_at.setdefault(off, []).append((t, s))
    if reldyn_sec is not None:
        checks.add("rel.dyn.tags-match-section",
                   img.dyn_value("DT_REL") == reldyn_sec["addr"] and img.dyn_value("DT_RELSZ") == reldyn_sec["size"]
                   and img.dyn_value("DT_RELENT") == 8,
                   f"DT_REL={h32(img.dyn_value('DT_REL'))} DT_RELSZ={img.dyn_value('DT_RELSZ')} DT_RELENT={img.dyn_value('DT_RELENT')}")
    relcount = img.dyn_value("DT_RELCOUNT")
    if relcount is not None:
        lead = 0
        while lead < len(reldyn) and reldyn[lead][1] == R_ARM_RELATIVE:
            lead += 1
        checks.add("rel.dyn.relcount", lead == relcount, f"DT_RELCOUNT={relcount}; leading R_ARM_RELATIVE run {lead}")

    dynamic = {}
    for name in ("DT_INIT", "DT_FINI", "DT_INIT_ARRAY", "DT_INIT_ARRAYSZ", "DT_FINI_ARRAY", "DT_FINI_ARRAYSZ",
                 "DT_PREINIT_ARRAY", "DT_PLTGOT", "DT_JMPREL", "DT_PLTRELSZ", "DT_PLTREL", "DT_REL", "DT_RELSZ",
                 "DT_RELCOUNT", "DT_TEXTREL", "DT_SYMBOLIC", "DT_BIND_NOW", "DT_FLAGS", "DT_FLAGS_1"):
        v = img.dyn_value(name)
        dynamic[name] = None if v is None else (v if name.endswith(("SZ", "COUNT", "PLTREL", "FLAGS", "FLAGS_1")) else h32(v))
    checks.add("dynamic.no-preinit-array", img.dyn_value("DT_PREINIT_ARRAY") is None,
               "DT_PREINIT_ARRAY absent")
    checks.add("dynamic.no-bind-now", img.dyn_value("DT_BIND_NOW") is None and not ((img.dyn_value("DT_FLAGS") or 0) & 8)
               and not ((img.dyn_value("DT_FLAGS_1") or 0) & 1),
               "no DT_BIND_NOW, DF_BIND_NOW or DF_1_NOW in the object; the binding mode used at run time is not established")

    init = {
        "dt_init": _single_func(img, checks, "init.dt_init", "DT_INIT", ".init", starts, rows),
        "dt_fini": _single_func(img, checks, "fini.dt_fini", "DT_FINI", ".fini", starts, rows),
        "init_array": _array(img, checks, "init_array", "DT_INIT_ARRAY", "DT_INIT_ARRAYSZ", rel_at, rows, starts, syms, db_rows, text),
        "fini_array": _array(img, checks, "fini_array", "DT_FINI_ARRAY", "DT_FINI_ARRAYSZ", rel_at, rows, starts, syms, db_rows, text),
    }
    if denominators is not None and init["init_array"] is not None and "init_array_count" in denominators:
        checks.add("init_array.count-matches-index", denominators["init_array_count"] == init["init_array"]["count"],
                   f"index init_array_count={denominators['init_array_count']} ledger={init['init_array']['count']}")

    # ---------------- PLT / GOT ----------------
    pltgot = img.dyn_value("DT_PLTGOT")
    jmprel = img.dyn_value("DT_JMPREL")
    pltrelsz = img.dyn_value("DT_PLTRELSZ")
    pltrel = img.dyn_value("DT_PLTREL")
    got_sec = img.sections.get(".got")
    plt_sec = img.sections.get(".plt")
    checks.add("plt.rel.plt-tags-match-section", relplt_sec is not None and jmprel == relplt_sec["addr"]
               and pltrelsz == relplt_sec["size"] and pltrel == DT["DT_REL"],
               f"DT_JMPREL={h32(jmprel)} DT_PLTRELSZ={pltrelsz} DT_PLTREL={pltrel}")
    n = (pltrelsz or 0) // 8
    checks.add("plt.pltrelsz-multiple-of-8", (pltrelsz or 0) % 8 == 0, f"DT_PLTRELSZ={pltrelsz}")
    checks.add("plt.pltgot-is-got", got_sec is not None and pltgot == got_sec["addr"],
               f"DT_PLTGOT={h32(pltgot)} .got={h32(got_sec['addr']) if got_sec else None}")
    got = None
    if pltgot is not None:
        g0, g1, g2 = img.word(pltgot), img.word(pltgot + 4), img.word(pltgot + 8)
        got = {"addr": h32(pltgot), "size": got_sec["size"] if got_sec else None,
               "GOT0": h32(g0), "GOT1": h32(g1), "GOT2": h32(g2),
               "GOT0_is_dynamic": g0 == img.dynamic_addr,
               "words_after_plt_slots": ((got_sec["size"] if got_sec else 0) - 12 - 4 * n) // 4}
        checks.add("got.reserved-words", g0 == img.dynamic_addr and g1 == 0 and g2 == 0,
                   f"GOT[0]=0x{g0:08x} (.dynamic 0x{img.dynamic_addr:08x}), GOT[1]=0x{g1:08x}, GOT[2]=0x{g2:08x}")
        touched = [h32(a) for a in (pltgot, pltgot + 4, pltgot + 8) if a in rel_at]
        checks.add("got.reserved-words-unrelocated", not touched, f".rel.dyn relocations on GOT[0..2]: {touched}")
        checks.add("got.slots-fit", got_sec is not None and 12 + 4 * n <= got_sec["size"],
                   f"12 + 4*{n} = {12 + 4 * n} bytes <= .got size {got_sec['size'] if got_sec else None}")

    plt0 = None
    entries: list[dict[str, Any]] = []
    decoded: list[tuple[int, int | None, int | None]] = []  # (entry, thumb_stub, slot)
    plt_ok = plt_sec is not None
    if plt_sec is not None:
        pa, psz = plt_sec["addr"], plt_sec["size"]
        w = struct.unpack_from("<5I", img.read(pa, 20))
        plt0_got = (pa + 16 + w[4]) & 0xFFFFFFFF
        text0 = capstone_text(img.read(pa, 16), pa, thumb=False)
        plt0 = {"addr": h32(pa), "size": 20, "insns": text0, "literal_target": h32(plt0_got),
                "semantics": "push lr; lr = &GOT[0]; lr = &GOT[2]; pc = GOT[2]"}
        checks.add("plt.plt0-code", tuple(w[:4]) == PLT0_WORDS and tuple(text0) == PLT0_TEXT,
                   "PLT0 words and Capstone text match the binutils ARM PLT0")
        checks.add("plt.plt0-literal-is-pltgot", plt0_got == pltgot, f"PLT0+16 + literal = {h32(plt0_got)}")
        cur, end = pa + 20, pa + psz
        while cur < end:
            stub = None
            if cur + 4 <= end and struct.unpack_from("<HH", img.read(cur, 4)) == THUMB_STUB:
                stub = cur
                cur += 4
            if cur + 12 > end:
                plt_ok = False
                break
            code = img.read(cur, 12)
            slot = decode_plt_entry(struct.unpack("<3I", code), cur)
            slot_cs = capstone_plt_entry(code, cur)
            if slot is None or slot != slot_cs:
                plt_ok = False
                decoded.append((cur, stub, None))
                break
            if stub is not None and capstone_text(img.read(stub, 4), stub, thumb=True)[:1] != ["bx pc"]:
                plt_ok = False
            decoded.append((cur, stub, slot))
            cur += 12
        checks.add("plt.decomposes-exactly", plt_ok and cur == end,
                   f".plt {psz} bytes = 20 (PLT0) + {len(decoded)} x 12 + {sum(1 for d in decoded if d[1] is not None)} x 4 (Thumb stubs); end 0x{cur:08x} vs 0x{end:08x}")
    checks.add("plt.counts", len(decoded) == n == len(relplt),
               f"PLT entries {len(decoded)}, .rel.plt entries {len(relplt)}, DT_PLTRELSZ/8 = {n}")

    providers_map = (providers or {}).get("providers", {}) if providers else None
    jump_slot_syms = set()
    bad_type, bad_slot_pos, bad_init, bad_match, reloc_on_slot = [], [], [], [], []
    plt0_addr = plt_sec["addr"] if plt_sec else None
    for i, (off, t, si) in enumerate(relplt):
        sym = img.symbols[si] if si < len(img.symbols) else None
        expect = (pltgot or 0) + 12 + 4 * i
        initial = img.word(off)
        if t != R_ARM_JUMP_SLOT:
            bad_type.append(i)
        if off != expect:
            bad_slot_pos.append(i)
        if initial != plt0_addr:
            bad_init.append(i)
        if off in rel_at:
            reloc_on_slot.append(i)
        ent_addr, stub, slot = decoded[i] if i < len(decoded) else (None, None, None)
        if slot != off:
            bad_match.append(i)
        undefined = sym is not None and sym["shndx"] == SHN_UNDEF
        if sym is not None:
            jump_slot_syms.add(si)
        e = {"index": i, "rel": h32((jmprel or 0) + 8 * i), "got_slot": h32(off), "type": RELOC_NAMES.get(t, str(t)),
             "sym_index": si, "symbol": sym["name"] if sym else None,
             "defined": (not undefined) if sym else None,
             "bind": {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}.get(sym["bind"], str(sym["bind"])) if sym else None,
             "sym_type": {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 6: "TLS", 10: "IFUNC"}.get(sym["type"], str(sym["type"])) if sym else None,
             "plt_entry": h32(ent_addr), "thumb_stub": h32(stub), "initial_got": h32(initial)}
        if sym and not undefined:
            e["definition"] = h32(sym["value"])
        if providers_map is not None and sym is not None and undefined:
            e["provider"] = providers_map.get(sym["name"])
        entries.append(e)
    checks.add("plt.all-jump-slot", not bad_type, f"{len(relplt) - len(bad_type)}/{len(relplt)} .rel.plt entries are R_ARM_JUMP_SLOT")
    checks.add("plt.slot-n-at-pltgot+12+4n", not bad_slot_pos,
               f"{len(relplt) - len(bad_slot_pos)}/{len(relplt)} entries have r_offset = DT_PLTGOT + 12 + 4n")
    checks.add("plt.entry-n-loads-slot-n", not bad_match,
               f"{len(relplt) - len(bad_match)}/{len(relplt)} PLT entries (bit-pattern and Capstone decode) load the slot of relocation n")
    checks.add("plt.initial-got-is-plt0", not bad_init,
               f"{len(relplt) - len(bad_init)}/{len(relplt)} slots initially hold PLT0 {h32(plt0_addr)}")
    checks.add("plt.slots-not-in-rel.dyn", not reloc_on_slot, f"{len(reloc_on_slot)} slots also relocated by .rel.dyn")

    # ---------------- imports ----------------
    undef = [s for s in img.symbols if s["shndx"] == SHN_UNDEF and s["name"] and s["bind"] in (1, 2)]
    dyn_refs: dict[int, set[str]] = {}
    for _off, t, si in reldyn:
        if si:
            dyn_refs.setdefault(si, set()).add(RELOC_NAMES.get(t, str(t)))
    only_dyn: dict[str, int] = {}
    none_list, both = [], 0
    for s in undef:
        in_plt = s["index"] in jump_slot_syms
        refs = dyn_refs.get(s["index"])
        if in_plt and refs:
            both += 1
        if not in_plt:
            if refs:
                key = "+".join(sorted(refs))
                only_dyn[key] = only_dyn.get(key, 0) + 1
            else:
                none_list.append(s["name"])
    undef_names = sorted({s["name"] for s in undef})
    imports: dict[str, Any] = {
        "undefined_global_weak": len(undef_names),
        "with_jump_slot": sum(1 for s in undef if s["index"] in jump_slot_syms),
        "with_jump_slot_and_rel_dyn": both,
        "rel_dyn_only_by_type": dict(sorted(only_dyn.items())),
        "no_relocation": sorted(none_list),
        "jump_slots_on_defined_symbols": sum(1 for e in entries if e["defined"]),
    }
    if providers_map is not None:
        checks.add("imports.match-e2741", sorted(providers_map) == undef_names,
                   f"E2741 providers keys {len(providers_map)} vs undefined GLOBAL/WEAK names {len(undef_names)}")
        no_prov = sorted(n for n in undef_names if providers_map.get(n) is None)
        imports["without_provider"] = len(no_prov)
        imports["without_provider_with_jump_slot"] = sorted(e["symbol"] for e in entries
                                                            if e["defined"] is False and e.get("provider") is None)
        counts: dict[str, int] = {}
        for e in entries:
            key = "(defined in this object)" if e["defined"] else (e.get("provider") or "(none in DT_NEEDED closure)")
            counts[key] = counts.get(key, 0) + 1
        imports["jump_slot_providers"] = dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
    checks.add("imports.accounted",
               imports["with_jump_slot"] + sum(only_dyn.values()) + len(none_list) == len(undef),
               f"{len(undef)} undefined symbols = {imports['with_jump_slot']} with JUMP_SLOT + {sum(only_dyn.values())} .rel.dyn only + {len(none_list)} unreferenced")

    sections = {}
    for name in (".init", ".plt", ".text", ".fini", ".ARM.exidx", ".init_array", ".fini_array", ".dynamic", ".got",
                 ".rel.dyn", ".rel.plt"):
        s = img.sections.get(name)
        if s:
            sections[name] = {"addr": h32(s["addr"]), "size": s["size"]}

    return {
        "schema": SCHEMA,
        "library": library,
        "image_sha256": hashlib.sha256(data).hexdigest(),
        "image_bytes": len(data),
        "sections": sections,
        "dynamic": dynamic,
        "exidx_rows": len(rows),
        "init": init,
        "plt": {"plt0": plt0, "got": got, "count": len(relplt),
                "thumb_stubs": sum(1 for d in decoded if d[1] is not None), "entries": entries},
        "imports": imports,
        "checks": checks.items,
        "all_checks_pass": checks.all_pass,
    }


# ---------------------------------------------------------------------------
# loader checks


def loader_fingerprint(ld: bytes) -> dict[str, Any]:
    img = ElfImage(ld)
    out = []
    for func, addr, expect in LD_FINGERPRINT:
        thumb = func != "_dl_runtime_resolve"
        txt = capstone_text(img.read(addr, 4), addr, thumb)
        got = txt[0] if txt else None
        out.append({"function": func, "va": h32(addr), "expect": expect, "ok": got == expect, "got": got})
    resolver_rel = [t for off, t, _s in img.rels(img.sections.get(".rel.dyn")) if off == LD_RESOLVER_GOT]
    got_ok = img.word(LD_RESOLVER_GOT) == LD_RESOLVER and resolver_rel == [R_ARM_RELATIVE]
    got_origin = img.sections[".got"]["addr"]
    lit_ok = img.word(((0x8EC4 + 4) & ~3) + 0x2C8) == LD_RESOLVER_GOT - got_origin
    dynsym = next(s for s in img.section_list if s["type"] == SHT_DYNSYM)
    so = img.dyn_value("DT_SONAME")
    soname = _cstr(img.section_bytes(img.section_list[dynsym["link"]]), so) if so is not None else None
    return {"sha256": hashlib.sha256(ld).hexdigest(), "bytes": len(ld), "soname": soname, "instructions": out,
            "resolver_got_word": {"va": h32(LD_RESOLVER_GOT), "value": h32(img.word(LD_RESOLVER_GOT)),
                                  "relocation": [RELOC_NAMES.get(t, str(t)) for t in resolver_rel],
                                  "literal_at_0x8ec4_is_offset_from_got": lit_ok, "ok": got_ok and lit_ok},
            "ok": all(i["ok"] for i in out) and got_ok and lit_ok and soname == LD_SONAME}


def replay_call_init(ld: bytes, lib: bytes) -> dict[str, Any]:
    """Run the loader's original call_init over a constructed link_map (see module docstring)."""
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, \
        UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_CPSR

    ldimg, img = ElfImage(ld), ElfImage(lib)
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for p_type, p_offset, p_vaddr, _pa, p_filesz, p_memsz, _fl, _al in ldimg.segments:
        if p_type != PT_LOAD:
            continue
        lo, hi = p_vaddr & ~0xFFF, (p_vaddr + p_memsz + 0xFFF) & ~0xFFF
        try:
            uc.mem_map(lo, hi - lo)
        except Exception:  # overlapping page with the previous segment
            uc.mem_map(lo + 0x1000, hi - lo - 0x1000)
        uc.mem_write(p_vaddr, ld[p_offset:p_offset + p_filesz])
    # constructed state (labelled): load base, link_map, dynamic entries, relocated array, stack
    LBASE, LM, STACK, SENTINEL = 0x40000000, 0x30000000, 0x31000000, 0x32000000
    ARGC, ARGV, ENVP = 3, 0x33000010, 0x33000020
    init_val, ia, iasz = img.dyn_value("DT_INIT"), img.dyn_value("DT_INIT_ARRAY"), img.dyn_value("DT_INIT_ARRAYSZ")
    lo = min(s["addr"] for s in img.section_list if s["addr"]) & ~0xFFF
    top = max(s["addr"] + s["size"] for s in img.section_list if s["addr"])
    uc.mem_map(LBASE + lo, ((top - lo) + 0xFFF) & ~0xFFF)
    rel_at = {off: t for off, t, _s in img.rels(img.sections.get(".rel.dyn"))}
    words = []
    for i in range((iasz or 0) // 4):
        w = img.word(ia + 4 * i)
        words.append((w + LBASE) & 0xFFFFFFFF if rel_at.get(ia + 4 * i) == R_ARM_RELATIVE else w)
    uc.mem_write(LBASE + ia, struct.pack(f"<{len(words)}I", *words))
    uc.mem_map(LM, 0x2000)
    uc.mem_map(STACK - 0x10000, 0x10000)
    uc.mem_map(SENTINEL, 0x1000)
    uc.mem_map(0x33000000, 0x1000)
    lm = bytearray(0x400)
    struct.pack_into("<II", lm, 0, LBASE, LM + 0x300)       # l_addr, l_name
    dynbase = LM + 0x320
    dyn = [(DT["DT_INIT"], init_val), (DT["DT_INIT_ARRAY"], ia), (DT["DT_INIT_ARRAYSZ"], iasz)]
    for k, (tag, val) in enumerate(dyn):
        struct.pack_into("<iI", lm, 0x320 + 8 * k, tag, val)
    struct.pack_into("<I", lm, 0x20 + 4 * DT["DT_INIT"], dynbase + 0)
    struct.pack_into("<I", lm, 0x20 + 4 * DT["DT_INIT_ARRAY"], dynbase + 8)
    struct.pack_into("<I", lm, 0x20 + 4 * DT["DT_INIT_ARRAYSZ"], dynbase + 16)
    lm[0x194] = 0                                            # l_init_called clear
    lm[0x300:0x302] = b"x\0"                                 # non-empty l_name
    uc.mem_write(LM, bytes(lm))
    calls: list[dict[str, Any]] = []
    state = {"stop": None}

    def hook(u, address, size, _ud):
        if LBASE <= address < LBASE + top:
            thumb = bool(u.reg_read(UC_ARM_REG_CPSR) & 0x20)
            calls.append({"va": address - LBASE, "thumb": thumb,
                          "args": (u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2))})
            state["stop"] = u.reg_read(UC_ARM_REG_LR)
            u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook)
    uc.reg_write(UC_ARM_REG_R0, LM)
    uc.reg_write(UC_ARM_REG_R1, ARGC)
    uc.reg_write(UC_ARM_REG_R2, ARGV)
    uc.reg_write(UC_ARM_REG_R3, ENVP)
    uc.reg_write(UC_ARM_REG_SP, STACK)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    pc = LD_CALL_INIT | 1
    steps = 0
    while True:
        state["stop"] = None
        uc.emu_start(pc, SENTINEL, count=200000)
        steps += 1
        if state["stop"] is None:
            break
        pc = state["stop"]
        if steps > len(words) + 4:
            break
    end_pc = uc.reg_read(UC_ARM_REG_PC)
    expected = ([init_val] if init_val is not None else []) + [img.word(ia + 4 * i) for i in range(len(words))]
    observed = [c["va"] | (1 if c["thumb"] else 0) for c in calls]
    args_ok = all(c["args"] == (ARGC, ARGV, ENVP) for c in calls)
    called = int(struct.unpack_from("<B", uc.mem_read(LM + 0x194, 1))[0] & 8 != 0)
    seq = hashlib.sha256(",".join(f"0x{v:08x}" for v in observed).encode()).hexdigest()
    return {"function": h32(LD_CALL_INIT), "calls": len(calls), "first": h32(observed[0]) if observed else None,
            "last": h32(observed[-1]) if observed else None, "order_sha256": seq,
            "returned_to_sentinel": end_pc == SENTINEL, "args_argc_argv_env": args_ok,
            "l_init_called_set": bool(called),
            "order_equals_dt_init_then_init_array": observed == expected,
            "constructed_state": "ld.so mapped at its link address without its own relocations (the debug-mask word "
                                 "_rtld_global_ro+0 is 0 in the file); link_map at 0x30000000 (l_addr 0x40000000, l_name 'x', "
                                 "l_init_called clear, l_info[DT_INIT/INIT_ARRAY/INIT_ARRAYSZ] only, pointing at three constructed "
                                 "Elf32_Dyn entries with this library's values); init_array words relocated by this tool as "
                                 "R_ARM_RELATIVE at l_addr, the rest of the library range zero-filled; argc 3, argv 0x33000010, env 0x33000020; "
                                 "stack 0x31000000, return sentinel 0x32000000; every call into the library is recorded and "
                                 "returned from at entry with registers unchanged (call_init uses no return value)"}


LD_FIXUP = 0xA6F4


def replay_plt(ld: bytes, lib: bytes) -> dict[str, Any]:
    """Replay every PLT entry of ``lib`` with the loader's original trampoline.

    Constructed, labelled state: the library's ``.plt`` and ``.got`` words are
    mapped at load base ``LBASE`` as the lazy loader leaves them (each slot =
    initial word + ``LBASE``, decoded at ld.so 0x8740..0x8744; ``GOT[1]`` = a
    link_map label; ``GOT[2]`` = ld.so ``_dl_runtime_resolve``, decoded at
    0x87E0 / 0x8ECC). Run 1 (lazy) enters the PLT entry (and, separately, its
    Thumb stub) and stops at ld.so ``_dl_fixup`` entry, which is not executed;
    it requires ``r0 = GOT[1]``, ``r1 = 8n`` and the caller's ``lr`` stacked
    above the five words the trampoline pushes. Run 2 (bound) writes a label
    into the slot and requires the entry to jump to it with ``lr`` untouched.
    """
    from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_LR, UC_ARM_REG_SP, \
        UC_ARM_REG_IP, UC_ARM_REG_CPSR

    ldimg, img = ElfImage(ld), ElfImage(lib)
    LBASE, LDBASE, LM, STACK, RET, BOUND = 0x40000000, 0x20000000, 0x30000000, 0x31000000, 0x32000000, 0x34000000
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    for p_type, p_offset, p_vaddr, _pa, p_filesz, p_memsz, _fl, _al in ldimg.segments:
        if p_type != PT_LOAD:
            continue
        lo, hi = (LDBASE + p_vaddr) & ~0xFFF, (LDBASE + p_vaddr + p_memsz + 0xFFF) & ~0xFFF
        try:
            uc.mem_map(lo, hi - lo)
        except Exception:
            uc.mem_map(lo + 0x1000, hi - lo - 0x1000)
        uc.mem_write(LDBASE + p_vaddr, ld[p_offset:p_offset + p_filesz])
    plt, got = img.sections[".plt"], img.sections[".got"]
    pltgot = img.dyn_value("DT_PLTGOT")
    relplt = img.rels(img.sections.get(".rel.plt"))
    for sec in (plt, got):
        lo = (LBASE + sec["addr"]) & ~0xFFF
        uc.mem_map(lo, ((LBASE + sec["addr"] + sec["size"] - lo) + 0xFFF) & ~0xFFF)
        uc.mem_write(LBASE + sec["addr"], img.read(sec["addr"], sec["size"]))
    for off, _t, _s in relplt:
        uc.mem_write(LBASE + off, struct.pack("<I", (img.word(off) + LBASE) & 0xFFFFFFFF))
    uc.mem_write(LBASE + pltgot + 4, struct.pack("<II", LM, LDBASE + LD_RESOLVER))
    uc.mem_map(STACK - 0x10000, 0x10000)
    for a in (RET, BOUND, LM):
        uc.mem_map(a, 0x1000)
    hit: dict[str, Any] = {}

    def hook(u, address, size, _ud):
        if address in (LDBASE + LD_FIXUP, BOUND):
            sp = u.reg_read(UC_ARM_REG_SP)
            hit.update(pc=address, r0=u.reg_read(UC_ARM_REG_R0), r1=u.reg_read(UC_ARM_REG_R1),
                       lr=u.reg_read(UC_ARM_REG_LR), ip=u.reg_read(UC_ARM_REG_IP), sp=sp,
                       thumb=bool(u.reg_read(UC_ARM_REG_CPSR) & 0x20),
                       stacked=struct.unpack("<6I", bytes(u.mem_read(sp, 24))) if address != BOUND else None)
            u.emu_stop()

    uc.hook_add(UC_HOOK_CODE, hook)

    # PLT entry addresses, decoded exactly as build() does
    entries: list[tuple[int, int | None]] = []
    cur, end = plt["addr"] + 20, plt["addr"] + plt["size"]
    while cur < end:
        stub = None
        if struct.unpack_from("<HH", img.read(cur, 4)) == THUMB_STUB:
            stub, cur = cur, cur + 4
        entries.append((cur, stub))
        cur += 12

    def run(start: int, thumb: bool):
        hit.clear()
        uc.reg_write(UC_ARM_REG_SP, STACK)
        uc.reg_write(UC_ARM_REG_LR, RET | 1)
        try:
            uc.emu_start((LBASE + start) | (1 if thumb else 0), RET, count=64)
        except UcError:  # a fault is a failed entry, never a pass
            return {}
        return dict(hit)

    lazy_ok = bound_ok = stub_ok = 0
    failures: list[int] = []
    digest = hashlib.sha256()
    for n, (ent, stub) in enumerate(entries):
        off = relplt[n][0]
        ok = True
        starts = [(ent, False)] + ([(stub, True)] if stub is not None else [])
        for s, th in starts:
            h = run(s, th)
            good = (h.get("pc") == LDBASE + LD_FIXUP and h["thumb"] and h["r0"] == LM and h["r1"] == 8 * n
                    and h["stacked"][5] == RET | 1 and h["sp"] == STACK - 24)
            ok &= good
            if good:
                if th:
                    stub_ok += 1
                else:
                    lazy_ok += 1
            digest.update(f"{n}:{s:08x}:{h.get('r1', -1)}\n".encode())
        saved = uc.mem_read(LBASE + off, 4)
        uc.mem_write(LBASE + off, struct.pack("<I", BOUND))
        h = run(ent, False)
        good = h.get("pc") == BOUND and h["lr"] == RET | 1 and h["ip"] == LBASE + off
        uc.mem_write(LBASE + off, bytes(saved))
        ok &= good
        bound_ok += good
        if not ok:
            failures.append(n)
    return {"entries": len(entries), "lazy_ok": lazy_ok, "thumb_stub_lazy_ok": stub_ok,
            "thumb_stubs": sum(1 for _e, s in entries if s is not None), "bound_ok": bound_ok,
            "failures": failures[:16], "receipt_sha256": digest.hexdigest(),
            "all_ok": not failures and len(entries) == len(relplt),
            "constructed_state": "library .plt/.got at l_addr 0x40000000 with lazy-adjusted slots; ld.so at 0x20000000; "
                                 "GOT[1] = link_map label 0x30000000; GOT[2] = ld.so _dl_runtime_resolve; "
                                 "stop at ld.so _dl_fixup entry (not executed); bound run uses slot label 0x34000000"}


# ---------------------------------------------------------------------------
# output


def dump(ledger: dict[str, Any]) -> str:
    """Deterministic JSON: one array element per line for the long entry lists."""
    long_keys = {"entries"}

    def enc(obj, indent, key=None):
        pad = " " * indent
        if isinstance(obj, dict):
            if not obj:
                return "{}"
            parts = [f'{pad} {json.dumps(k)}: {enc(v, indent + 1, k)}' for k, v in obj.items()]
            return "{\n" + ",\n".join(parts) + "\n" + pad + "}"
        if isinstance(obj, list) and key in long_keys:
            if not obj:
                return "[]"
            return "[\n" + ",\n".join(pad + "  " + json.dumps(e, sort_keys=False) for e in obj) + "\n" + pad + "]"
        return json.dumps(obj)

    return enc(ledger, 0) + "\n"


def _load_db_rows(path: Path, sha: str) -> tuple[dict[int, str], dict[str, Any]]:
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    meta = dict(con.execute("select key, value from meta"))
    if meta.get("image_sha256") != sha:
        raise SystemExit(f"index {path} is for image {meta.get('image_sha256')}, not {sha}")
    rows = {v: d for v, d in con.execute("select vaddr, domain from functions")}
    den = {"init_array_count": int(meta["init_array_count"])} if "init_array_count" in meta else {}
    return rows, den


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Enumerate init/fini and PLT/GOT tables of an ELF32 ARM shared object.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="write the ledger")
    b.add_argument("library", help="library name recorded in the ledger (e.g. libmpr.so)")
    b.add_argument("image", type=Path)
    b.add_argument("--providers", type=Path, help="E2741 import-providers.json")
    b.add_argument("--db", type=Path, help="map index sqlite (function rows and init_array_count)")
    b.add_argument("--ld", type=Path, help="updater 2.00 ld-2.11.2.so for the loader fingerprint and replays")
    b.add_argument("--out", type=Path, required=True)
    v = sub.add_parser("verify", help="rebuild and compare with a tracked ledger")
    for a in ("library", "image"):
        v.add_argument(a, type=Path if a == "image" else str)
    v.add_argument("--providers", type=Path)
    v.add_argument("--db", type=Path)
    v.add_argument("--ld", type=Path)
    v.add_argument("--ledger", type=Path, required=True)
    args = ap.parse_args(argv)

    data = args.image.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    providers = json.loads(args.providers.read_text()) if args.providers else None
    db_rows, den = _load_db_rows(args.db, sha) if args.db else (None, None)
    ledger = build(data, args.library, providers, db_rows, den)
    if args.ld:
        ld = args.ld.read_bytes()
        fp = loader_fingerprint(ld)
        if fp["sha256"] != LD_SHA256:
            raise SystemExit(f"ld.so SHA-256 {fp['sha256']} is not the pinned {LD_SHA256}")
        rp = replay_call_init(ld, data)
        pp = replay_plt(ld, data)
        ok = fp["ok"] and rp["order_equals_dt_init_then_init_array"] and rp["returned_to_sentinel"] and rp["args_argc_argv_env"]
        ledger["loader"] = {"file": "nflasha7_unpacked/lib/ld-2.11.2.so", "sha256": fp["sha256"], "bytes": fp["bytes"],
                            "soname": fp["soname"],
                            "fingerprint_ok": fp["ok"], "fingerprint_instructions": len(fp["instructions"]),
                            "fingerprint_failures": [i for i in fp["instructions"] if not i["ok"]],
                            "resolver_got_word": fp["resolver_got_word"], "call_init_replay": rp, "plt_replay": pp}
        ledger["checks"].append({"id": "loader.fingerprint-and-call-init-replay", "pass": ok,
                                 "detail": f"{sum(i['ok'] for i in fp['instructions'])}/{len(fp['instructions'])} loader instructions match, "
                                           f"DT_SONAME {fp['soname']}; "
                                           f"call_init replay made {rp['calls']} calls in DT_INIT then DT_INIT_ARRAY order: {rp['order_equals_dt_init_then_init_array']}"})
        ledger["checks"].append({"id": "loader.plt-replay", "pass": pp["all_ok"],
                                 "detail": f"{pp['lazy_ok']}/{pp['entries']} entries and {pp['thumb_stub_lazy_ok']}/{pp['thumb_stubs']} Thumb stubs reach "
                                           f"_dl_fixup with r0=GOT[1], r1=8n; {pp['bound_ok']}/{pp['entries']} jump to a bound slot"})
        ledger["all_checks_pass"] = all(c["pass"] for c in ledger["checks"])
    text = dump(ledger)
    if args.cmd == "build":
        args.out.write_text(text)
        failed = [c["id"] for c in ledger["checks"] if not c["pass"]]
        print(f"{args.library}: {len(ledger['checks'])} checks, failed {failed}; "
              f"init_array {ledger['init']['init_array']['count'] if ledger['init']['init_array'] else 0}, "
              f"plt {ledger['plt']['count']} (thumb stubs {ledger['plt']['thumb_stubs']}); sha256 {hashlib.sha256(text.encode()).hexdigest()}")
        return 0 if not failed else 1
    tracked = args.ledger.read_text()
    if tracked != text:
        print("MISMATCH: rebuilt ledger differs from", args.ledger)
        return 1
    print(f"verified {args.ledger}: {len(ledger['checks'])} checks, all pass: {ledger['all_checks_pass']}")
    return 0 if ledger["all_checks_pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
