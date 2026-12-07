#!/usr/bin/env python3
"""Prove and record 4-binary linked Unicorn contracts of ``av-cam.bin`` functions.

Links the official ``ILCE-6400`` Ver. 2.00 ``av-cam.bin`` image with its paired
kernel modules ``osal_uipc.ko``, ``liro.ko``, and ``backup.ko`` (initialized
against ``CX62600_UC2.bin``), restores the ORIL ``.data`` LMA image, executes
``k_uipc_init``, ``Data_init``, ``0x635dcb22`` (``kernel_cfg`` object creation),
and the 630 ``.init_array`` constructors, and replays uncited functions with:

* non-executable ``UC_PROT_READ | UC_PROT_WRITE`` mappings on all data, stack,
  scratch, ``.rodata``, ``.bss`` and MMIO regions so any indirect jump into
  non-code traps immediately with ``UC_ERR_FETCH_PROT``;
* ``stub_hits == []`` across all 209 ORIL service-table slots and an explicit
  allowlist of Linux kernel primitives on ``.ko`` external imports
  (``unhandled_ext_hits == []``);
* 100% local instruction coverage (``executed_local_pcs == local_pcs``) and
  both taken and fallthrough outcomes on every local conditional branch across
  clean AAPCS-preserving runs (``PC == ret_base``, ``SP`` and ``r4..r11``
  restored).
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone import arm as cs_arm
import elftools.elf.elffile as elffile
from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_ARM,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_FPSCR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
    UC_ARM_REG_SP,
)

try:
    from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256
    from tools.research import avcam_dag_specs as dag_specs
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import thumb_leaf_contract as leaf
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256
    from tools.research import avcam_dag_specs as dag_specs
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import thumb_leaf_contract as leaf

BASE = 0x635C6000
CODE_END = 0x63DD6000
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OSAL_UIPC_SHA256 = "3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567"
LIRO_KO_SHA256 = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"
BACKUP_KO_SHA256 = "63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6"

EVIDENCE = "E7017"
STATE = "SPEC_READY"
LEDGER = Path("docs/avcam-map/linked-functions-1.jsonl")
CALLEE_SAVED_REGS = (
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_R11,
)
ALLOWED_KERNEL_EXTS = frozenset({
    "__memzero",
    "memset",
    "memcpy",
    "memmove",
    "__copy_to_user",
    "__copy_from_user",
    "__aeabi_uidiv",
    "__aeabi_idiv",
    "__get_free_pages",
    "__kmalloc",
    "vmalloc",
    "kzalloc",
    "kmem_cache_alloc",
    "kfree",
    "vfree",
    "kmem_cache_free",
    "_find_first_zero_bit_le",
    "wake_up_process",
    "_raw_spin_lock",
    "_raw_spin_unlock",
    "_raw_spin_lock_irqsave",
    "_raw_spin_unlock_irqrestore",
    "_raw_spin_lock_bh",
    "_raw_spin_unlock_bh",
    "mutex_lock",
    "mutex_unlock",
    "__mutex_init",
    "down_interruptible",
    "down",
    "up",
    "printk",
    "strlen",
    "strcmp",
    "strncmp",
})


def tracked_texts_excluding_ledgers(root: Path, revision: str) -> list[str]:
    git = ["git", "-C", str(root)]
    listing = subprocess.run(
        [*git, "ls-tree", "-r", "-z", "--name-only", revision],
        capture_output=True,
        check=True,
    ).stdout.split(b"\0")
    names = []
    for raw in listing:
        if not raw:
            continue
        name = raw.decode("utf-8")
        p = Path(name)
        if p.name.startswith(("dag-functions", "linked-functions")) and p.suffix == ".jsonl":
            continue
        if p.suffix.lower() in leaf_specs._TEXT_SUFFIXES:
            names.append(name)
    request = "".join(f"{revision}:{name}\n" for name in names).encode("utf-8")
    stream = subprocess.run([*git, "cat-file", "--batch"], input=request, capture_output=True, check=True).stdout
    texts, pos = [], 0
    for name in names:
        end = stream.index(b"\n", pos)
        header = stream[pos:end].split()
        size = int(header[2])
        texts.append(stream[end + 1:end + 1 + size].decode("utf-8", errors="replace"))
        pos = end + 1 + size + 1
    return texts


def decode_local_cfg(
    raw_img: bytes,
    md: Cs,
    entry_va: int,
    end_va: int,
    base: int = BASE,
    max_insns: int = 240,
) -> tuple[set[int], list[tuple[int, int, int]], list[int], list[int]] | None:
    """Return ``(local_pcs, cond_edges, direct_callees, cmp_imms)`` or ``None``."""
    seen: dict[int, object] = {}
    cond_edges: list[tuple[int, int, int]] = []
    callees: set[int] = set()
    cmp_imms: set[int] = set()
    has_return = False
    queue = [entry_va]
    while queue:
        pc = queue.pop()
        if pc in seen or (pc & 1) or not (entry_va <= pc < end_va):
            continue
        if len(seen) >= max_insns:
            return None
        off = pc - base
        if off < 0 or off >= len(raw_img) - 1:
            return None
        dec = list(md.disasm(raw_img[off:min(len(raw_img), off + 4)], pc, count=1))
        if not dec:
            return None
        ins = dec[0]
        for half in range(ins.address, ins.address + ins.size, 2):
            if half != ins.address and half in seen:
                return None
        seen[ins.address] = ins
        nm = ins.insn_name()
        if nm in ("svc", "udf", "bkpt", "mrc", "mcr", "mrs", "msr"):
            return None
        cond = (ins.cc or leaf.AL) != leaf.AL and nm != "it"
        imm = next((op.imm & 0xFFFFFFFF for op in ins.operands if op.type == cs_arm.ARM_OP_IMM), None)
        if nm in ("cmp", "cmn", "tst") and imm is not None and imm <= 0x10000:
            cmp_imms.add(imm)
        ft = True
        nxt_pc = ins.address + ins.size
        if nm in ("bl", "blx") and imm is not None:
            callees.add(imm)
        elif nm in ("b", "cbz", "cbnz") and imm is not None:
            if cond or nm in ("cbz", "cbnz"):
                if not (entry_va <= imm < end_va and entry_va <= nxt_pc < end_va):
                    return None
                cond_edges.append((ins.address, imm, nxt_pc))
                queue.append(imm)
                queue.append(nxt_pc)
                ft = False
            else:
                if entry_va <= imm < end_va:
                    queue.append(imm)
                else:
                    callees.add(imm)
                    has_return = True
                ft = False
        elif nm in ("tbb", "tbh"):
            if not ins.op_str.startswith("[pc,") or cond:
                return None
            w = 2 if nm == "tbh" else 1
            tva, lim, cur = ins.address + 4, end_va, ins.address + 4
            arms = []
            while cur + w <= lim and (cur - tva) // w < 32:
                val = int.from_bytes(raw_img[cur - base:cur - base + w], "little")
                if val == 0:
                    break
                apc = (ins.address + 4 + 2 * val) & 0xFFFFFFFF
                if not (entry_va <= apc < end_va):
                    return None
                if apc > tva:
                    lim = min(lim, apc)
                if cur < lim:
                    arms.append(apc)
                cur += w
            if not arms:
                return None
            for apc in arms:
                queue.append(apc)
            ft = False
        elif nm == "bx" and ins.op_str == "lr":
            has_return = True
            ft = cond
        elif nm == "pop" and "pc" in ins.op_str:
            has_return = True
            ft = cond
        elif (nm in ("bx", "ldm", "ldr", "mov", "add") and ("pc" in ins.op_str.split(",")[0] or nm == "bx")):
            return None
        if ft:
            if not (entry_va <= nxt_pc < end_va):
                return None
            queue.append(nxt_pc)
    if not seen or not has_return:
        return None
    # Verify no overlapping halfwords across decoded instructions
    occupied: set[int] = set()
    for addr, ins in seen.items():
        for half in range(addr, addr + ins.size, 2):
            if half in occupied:
                return None
            occupied.add(half)
    return set(seen), cond_edges, sorted(callees), sorted(cmp_imms)[:4]


class LinkedHarness:
    """Reusable 4-binary linked Unicorn VM with fast snapshot reset."""

    def __init__(self, tar_root: Path) -> None:
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        self.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        uipc_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        liro_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        bk_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        preset_raw = (tar_root / preset_sub).read_bytes()

        if hashlib.sha256(self.img).hexdigest() != AVCAM_SHA256:
            raise ValueError("av-cam.bin SHA-256 mismatch")
        if hashlib.sha256(uipc_raw).hexdigest() != OSAL_UIPC_SHA256:
            raise ValueError("osal_uipc.ko SHA-256 mismatch")
        if hashlib.sha256(liro_raw).hexdigest() != LIRO_KO_SHA256:
            raise ValueError("liro.ko SHA-256 mismatch")
        if hashlib.sha256(bk_raw).hexdigest() != BACKUP_KO_SHA256:
            raise ValueError("backup.ko SHA-256 mismatch")
        if hashlib.sha256(preset_raw).hexdigest() != DEFAULT_PRESET_SHA256:
            raise ValueError("CX62600_UC2.bin SHA-256 mismatch")

        self.ext_base = 0x001F0000
        self.ret_base = 0x001FF000
        self.threads = 0x00200000
        self.tasks = 0x00220000
        self.uipc_reg = 0x00300000
        self.preset_va = 0x00680000
        self.svc_stub = 0x00890000
        self.priv = 0x20000000
        self.sp_init = self.threads + 0x1F00
        self.kmalloc_cur = [0x00480000]

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.mem_map(0x00100000, 0x00100000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        mu.mem_map(0x00200000, 0x00690000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(self.svc_stub, 0x00010000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        mu.mem_map(self.priv, 0x00080000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(BASE, CODE_END - BASE, UC_PROT_READ | UC_PROT_EXEC)
        mu.mem_map(CODE_END, 0x64A00000 - CODE_END, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(0xF0000000, 0x09000000, UC_PROT_READ | UC_PROT_WRITE)

        mu.mem_write(BASE, self.img[:CODE_END - BASE])
        mu.mem_write(CODE_END, self.img[CODE_END - BASE:])
        mu.mem_write(0x644D3380, self.img[0x645ACF00 - BASE:0x645ACF00 - BASE + 0xCEE64])
        mu.mem_write(self.preset_va, preset_raw)
        mu.mem_write(self.ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(self.ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = self._load_ko(mu, uipc_raw, 0x00100000, self.ext_base, ext_dict, ext_rev)
        liro_fns, liro_secs, liro_elf = self._load_ko(mu, liro_raw, 0x00120000, self.ext_base, ext_dict, ext_rev)
        bk_fns, _, _ = self._load_ko(mu, bk_raw, 0x00160000, self.ext_base, ext_dict, ext_rev)

        lsym = liro_elf.get_section_by_name(".symtab")
        all_fns = {**uipc_fns, **liro_fns, **bk_fns}
        for i in range(209):
            slot = 4 * i
            mu.mem_write(self.svc_stub + slot, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + slot, struct.pack("<I", (self.svc_stub + slot) | 1))
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot < 209 * 4:
                sym = lsym.get_symbol(rel["r_info_sym"])
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in liro_secs:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", liro_secs[shn] + sym["st_value"]))
                elif sym.name in all_fns:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", all_fns[sym.name]))

        mu.mem_write(self.threads + 0x0C, struct.pack("<I", self.tasks))
        mu.mem_write(self.tasks + 8, struct.pack("<I", self.threads))
        mu.mem_write(self.tasks + 0x104, struct.pack("<I", 0x101))
        arg_regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        self.stub_hits: list[int] = []
        self.unhandled_ext_hits: list[str] = []

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            if nm not in ALLOWED_KERNEL_EXTS:
                self.unhandled_ext_hits.append(nm)
                u.emu_stop()
                return
            args = [u.reg_read(r) for r in arg_regs]
            rv = 0
            if nm == "__memzero":
                u.mem_write(args[0], bytes(min(args[1], 0x10000)))
            elif nm == "memset":
                u.mem_write(args[0], bytes([args[1] & 0xFF]) * min(args[2], 0x10000))
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                ln = min(args[2], 0x10000)
                u.mem_write(args[0], bytes(u.mem_read(args[1], ln)))
                rv = 0 if nm in ("__copy_to_user", "__copy_from_user") else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_idiv":
                a, b = struct.unpack("<ii", struct.pack("<II", args[0], args[1]))
                rv = int(a / b) & 0xFFFFFFFF if b else 0
            elif nm == "__get_free_pages":
                rv = self.uipc_reg
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "kmem_cache_alloc"):
                sz = min(max(args[0], 16), 0x20000)
                ptr = (self.kmalloc_cur[0] + 15) & ~15
                if ptr + sz >= 0x00680000:
                    ptr = 0x00480000
                self.kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                w = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((i for i in range(min(args[1], 32)) if not ((w >> i) & 1)), args[1])
            elif nm == "wake_up_process":
                rv = 1
            elif nm == "strlen":
                buf = bytes(u.mem_read(args[0], 256))
                rv = buf.index(0) if 0 in buf else 256
            elif nm in ("strcmp", "strncmp"):
                cap = min(args[2], 256) if nm == "strncmp" else 256
                b1 = bytes(u.mem_read(args[0], cap)).split(b"\x00", 1)[0]
                b2 = bytes(u.mem_read(args[1], cap)).split(b"\x00", 1)[0]
                rv = 0 if b1 == b2 else (1 if b1 > b2 else 0xFFFFFFFF)
            u.reg_write(UC_ARM_REG_R0, rv)

        mu.hook_add(UC_HOOK_CODE, on_ext, begin=self.ext_base, end=self.ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: self.stub_hits.append(a - self.svc_stub) if (a - self.svc_stub) % 4 == 0 else None,
            begin=self.svc_stub,
            end=self.svc_stub + 0x400,
        )
        self.mu = mu

        self._boot_call(uipc_fns["k_uipc_init"])
        self._boot_call(bk_fns["Data_init"], self.preset_va)
        mu.mem_write(self.sp_init - 16, struct.pack("<4I", 0, 0, 0, self.ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, self.sp_init - 16)
        mu.emu_start(0x635DCB22 | 1, self.ret_base, count=3_000_000)
        for i in range(632):
            if i not in (457, 537):
                self._boot_call(struct.unpack_from("<I", self.img, 0x63DCA700 - BASE + 4 * i)[0])

        self.km_boot = self.kmalloc_cur[0]
        self.mod_snap = bytes(mu.mem_read(0x00100000, 0x100000))
        self.low_ram_snap = bytes(mu.mem_read(0x00200000, 0x690000))
        self.rw_snap = bytes(mu.mem_read(CODE_END, 0x64A00000 - CODE_END))
        self.zero_priv = b"\x00" * 0x80000
        self.zero_page = b"\x00" * 0x1000
        self.mmio_boot_pages: dict[int, bytes] = {}
        for pg in range(0xF0000000, 0xF9000000, 0x1000):
            raw_pg = bytes(mu.mem_read(pg, 0x1000))
            if raw_pg != self.zero_page:
                self.mmio_boot_pages[pg] = raw_pg
        self.dirty_mmio_pages: set[int] = set()
        mu.hook_add(
            UC_HOOK_MEM_WRITE,
            lambda _u, _acc, addr, sz, _val, _d: self.dirty_mmio_pages.update(
                range(addr & ~0xFFF, ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000, 0x1000)
            ),
            begin=0xF0000000,
            end=0xF8FFFFFF,
        )

        # Pre-build reusable non-executable pointer-rich and zeroed scratch templates
        ptr_page = bytearray(0x4000)
        for off in range(0, 0x4000, 4):
            struct.pack_into("<I", ptr_page, off, self.priv + 0x10000)
        self.ptr_template = bytes(ptr_page)
        one_page = bytearray(0x4000)
        for off in range(0, 0x4000, 4):
            struct.pack_into("<I", one_page, off, 1)
        self.one_template = bytes(one_page)

    @staticmethod
    def _load_ko(mu: Uc, raw: bytes, mod_base: int, ext_base: int, ext_dict: dict[str, int], ext_rev: dict[int, str]):
        elf = elffile.ELFFile(io.BytesIO(raw))
        sec_bases: dict[int, int] = {}
        cur = mod_base
        for i, sec in enumerate(elf.iter_sections()):
            if sec["sh_flags"] & 2:
                align = max(sec["sh_addralign"], 4)
                cur = (cur + align - 1) & ~(align - 1)
                sec_bases[i] = cur
                if sec["sh_type"] != "SHT_NOBITS" and sec["sh_size"] > 0:
                    mu.mem_write(cur, sec.data())
                cur += max(sec["sh_size"], 4)
        symtab = elf.get_section_by_name(".symtab")
        syms = list(symtab.iter_symbols())
        fn_map = {
            s.name: sec_bases[s["st_shndx"]] + s["st_value"]
            for s in syms
            if isinstance(s["st_shndx"], int) and s["st_shndx"] in sec_bases and s.name
        }
        for sec in elf.iter_sections():
            if not sec.name.startswith(".rel") or sec.name.startswith(".rel.debug"):
                continue
            tidx = sec["sh_info"]
            if tidx not in sec_bases or elf.get_section(tidx)["sh_size"] == 0:
                continue
            tbase, tsize = sec_bases[tidx], elf.get_section(tidx)["sh_size"]
            blob = bytearray(mu.mem_read(tbase, tsize))
            for rel in sec.iter_relocations():
                off, rtyp, sym = rel["r_offset"], rel["r_info_type"], syms[rel["r_info_sym"]]
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in sec_bases:
                    s_val = sec_bases[shn] + sym["st_value"]
                else:
                    if sym.name not in ext_dict:
                        addr = ext_base + 4 * len(ext_dict)
                        ext_dict[sym.name], ext_rev[addr] = addr, sym.name
                    s_val = ext_dict[sym.name]
                p_val = tbase + off
                w = struct.unpack_from("<I", blob, off)[0]
                if rtyp == 2:
                    struct.pack_into("<I", blob, off, (s_val + w) & 0xFFFFFFFF)
                elif rtyp in (28, 29, 1):
                    addend = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                    struct.pack_into("<I", blob, off, (w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF))
                elif rtyp == 43:
                    imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
                    v16 = (s_val + imm) & 0xFFFF
                    struct.pack_into("<I", blob, off, (w & 0xFFF0F000) | ((v16 & 0xF000) << 4) | (v16 & 0xFFF))
                elif rtyp == 44:
                    imm = ((w >> 4) & 0xF000) | (w & 0xFFF)
                    v16 = ((s_val + imm) >> 16) & 0xFFFF
                    struct.pack_into("<I", blob, off, (w & 0xFFF0F000) | ((v16 & 0xF000) << 4) | (v16 & 0xFFF))
            mu.mem_write(tbase, bytes(blob))
        return fn_map, sec_bases, elf

    def _boot_call(self, fn_va: int, r0: int = 0) -> None:
        self.mu.reg_write(UC_ARM_REG_R0, r0)
        self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
        self.mu.reg_write(UC_ARM_REG_LR, (self.ret_base | 1) if (fn_va & 1) else self.ret_base)
        self.mu.emu_start(fn_va, self.ret_base, count=3_000_000)

    def reset_for_fn(self) -> None:
        self.kmalloc_cur[0] = self.km_boot
        self.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
        self.mu.reg_write(UC_ARM_REG_FPSCR, 0)
        self.mu.mem_write(0x00100000, self.mod_snap)
        self.mu.mem_write(0x00200000, self.low_ram_snap)
        self.mu.mem_write(CODE_END, self.rw_snap)
        self.mu.mem_write(self.priv, self.zero_priv)
        for pg in self.dirty_mmio_pages:
            self.mu.mem_write(pg, self.mmio_boot_pages.get(pg, self.zero_page))
        self.dirty_mmio_pages.clear()
        # Enable diagnostic log gates so gated logger calls execute cleanly through UIPC
        self.mu.mem_write(0x64386FA4, b"\xff\xff\xff\xff")
        self.mu.mem_write(0x64386FAC, b"\x01\x00\x00\x00")
        self.mu.mem_write(0x64040240, b"\xff" * 32)

    def replay_function(
        self,
        entry_va: int,
        end_va: int,
        local_pcs: set[int],
        cond_edges: list[tuple[int, int, int]],
        cmp_imms: list[int],
    ) -> tuple[bool, list[str], list[int], str] | None:
        """Run deterministic multi-profile suite; return ``(spec_ready, profiles, returns, receipt_sha)``."""
        p0, p1, p2, p3 = self.priv, self.priv + 0x4000, self.priv + 0x8000, self.priv + 0xC000
        profiles: list[tuple[str, tuple[int, int, int, int], str]] = [
            ("ptrs", (p0, p1, p2, p3), "ptr"),
            ("ptr_zero", (p0, 0, 0, 0), "zero"),
            ("ptr_ones", (p0, 1, 1, 1), "one"),
            ("null_args", (0, 0, 0, 0), "zero"),
            ("ptr_neg", (p0, 0xFFFFFFFF, 2, 3), "one"),
        ]
        for imm in cmp_imms:
            profiles.append((f"imm_{imm:#x}", (p0, imm, imm, 0), "zero"))
            profiles.append((f"imm0_{imm:#x}", (imm, p1, 0, 0), "ptr"))

        self.reset_for_fn()
        clean_visited: set[int] = set()
        clean_edges: set[tuple[int, int]] = set()
        clean_names: list[str] = []
        clean_returns: list[int] = []
        receipt_items: list[list] = []

        trace_pcs: list[int] = []
        h = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: trace_pcs.append(a) if a in local_pcs else None,
            begin=entry_va,
            end=end_va,
        )
        try:
            for pname, (r0, r1, r2, r3), mode in profiles:
                self.stub_hits.clear()
                self.unhandled_ext_hits.clear()
                trace_pcs.clear()
                tmpl = self.ptr_template if mode == "ptr" else (self.one_template if mode == "one" else bytes(0x4000))
                self.mu.mem_write(p0, tmpl)
                self.mu.mem_write(p1, tmpl)
                self.mu.mem_write(p2, tmpl)
                self.mu.mem_write(p3, tmpl)
                self.mu.mem_write(self.priv + 0x10000, b"\x00" * 0x4000)
                self.mu.mem_write(self.sp_init, struct.pack("<8I", p2, p3, 0, 1, p0, p1, 0, 0))
                for cs_r in CALLEE_SAVED_REGS:
                    self.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                self.mu.reg_write(UC_ARM_REG_R0, r0)
                self.mu.reg_write(UC_ARM_REG_R1, r1)
                self.mu.reg_write(UC_ARM_REG_R2, r2)
                self.mu.reg_write(UC_ARM_REG_R3, r3)
                self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
                self.mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)
                try:
                    self.mu.emu_start(entry_va | 1, self.ret_base, count=150_000)
                except UcError:
                    continue
                if self.mu.reg_read(UC_ARM_REG_PC) != self.ret_base:
                    continue
                if self.mu.reg_read(UC_ARM_REG_SP) != self.sp_init:
                    continue
                if self.stub_hits or self.unhandled_ext_hits:
                    continue
                if not all(self.mu.reg_read(cs_r) == (0x55AA0000 | cs_r) for cs_r in CALLEE_SAVED_REGS):
                    continue
                ret_r0 = self.mu.reg_read(UC_ARM_REG_R0)
                clean_names.append(pname)
                clean_returns.append(ret_r0)
                clean_visited.update(trace_pcs)
                for a, b in zip(trace_pcs, trace_pcs[1:]):
                    clean_edges.add((a, b))
                receipt_items.append([pname, [r0, r1, r2, r3], ret_r0, len(trace_pcs)])
                if clean_visited == local_pcs and len(clean_names) >= 2 and all(
                    (src, t1) in clean_edges and (src, t2) in clean_edges for src, t1, t2 in cond_edges
                ):
                    break
        finally:
            self.mu.hook_del(h)

        if len(clean_names) < 2 or clean_visited != local_pcs:
            return None
        for src, t1, t2 in cond_edges:
            if (src, t1) not in clean_edges or (src, t2) not in clean_edges:
                return None
        digest = hashlib.sha256(
            json.dumps(
                {
                    "entry": f"{entry_va:#010x}",
                    "local_pcs": sorted(local_pcs),
                    "runs": receipt_items,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        return True, clean_names, clean_returns, digest


def examine_row(
    harness: LinkedHarness,
    index: leaf_specs.Index,
    book: dag_specs.WitnessBook,
    cited: list[int],
    va: int,
) -> dict:
    size, region, origins = index.rows[va]
    row = {"va": f"{va:#010x}", "shard": index.shard(va), "index_size": size}
    if region != "code":
        row.update(status="rejected", reason="not-in-code")
        return row
    resolved = book.resolve(va)
    if resolved is None:
        row.update(status="rejected", reason="no-entry-witness")
        return row
    entry_va, witness, _callers = resolved
    if leaf_specs._range_cited(cited, entry_va, va + size):
        row.update(status="rejected", reason="already-cited")
        return row
    cfg = decode_local_cfg(harness.img, book.md_strict, entry_va, va + size)
    if cfg is None:
        row.update(status="rejected", reason="cfg-rejected")
        return row
    local_pcs, cond_edges, callees, cmp_imms = cfg
    rep = harness.replay_function(entry_va, va + size, local_pcs, cond_edges, cmp_imms)
    if rep is None:
        row.update(status="rejected", reason="incomplete-coverage-or-stub")
        return row
    _ok, clean_names, clean_returns, receipt_sha = rep
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE:pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    if entry_va != va:
        row["entry_va"] = f"{entry_va:#010x}"
    row.update(
        status="proven",
        origins=origins.split(","),
        body_insns=len(local_pcs),
        cond_branches=len(cond_edges),
        body_sha256=hashlib.sha256(body_bytes).hexdigest(),
        entry_witness=witness,
        direct_callees=[f"{c:#010x}" for c in callees],
        clean_profiles=clean_names,
        sample_returns=[f"{r:#010x}" for r in clean_returns[:4]],
        receipt_sha256=receipt_sha,
    )
    return row


def ledger_record(row: dict) -> dict:
    rec: dict = {
        "va": row["va"],
        "roles": {"linked": [EVIDENCE]},
        "shard": row["shard"],
        "index_size": row["index_size"],
    }
    if row.get("entry_va") and row["entry_va"] != row["va"]:
        rec["entry_va"] = row["entry_va"]
    rec.update({
        "body_insns": row["body_insns"],
        "cond_branches": row["cond_branches"],
        "body_sha256": row["body_sha256"],
        "entry_witness": row["entry_witness"],
        "direct_callees": row["direct_callees"],
        "clean_profiles": row["clean_profiles"],
        "sample_returns": row["sample_returns"],
        "receipt_sha256": row["receipt_sha256"],
        "state": STATE,
    })
    return rec


def check_ledger(records: list[dict], prior_records: list[dict] | None = None) -> Counter:
    by_shard: Counter = Counter()
    last = -1
    prior_vas: set[int] = set()
    for item in prior_records or []:
        prior_vas.add(int(item["va"], 16))
        if item.get("entry_va"):
            prior_vas.add(int(item["entry_va"], 16))
    seen: set[int] = set()
    for rec in records:
        va = int(rec["va"], 16)
        if (va & 1) or va <= last:
            raise ValueError(f"{rec['va']}: addresses must be even, unique and ascending")
        last = va
        eff = int(rec.get("entry_va", rec["va"]), 16)
        if (eff & 1) or eff > va or (va - eff) > dag_specs.MAX_PROLOGUE_OFFSET:
            raise ValueError(f"{rec['va']}: invalid entry_va")
        if va in prior_vas or eff in prior_vas:
            raise ValueError(f"{rec['va']}: overlaps prior function ledger")
        if va in seen or eff in seen:
            raise ValueError(f"{rec['va']}: duplicate effective entry")
        seen.add(va)
        seen.add(eff)
        if rec["state"] != STATE or rec["roles"] != {"linked": [EVIDENCE]}:
            raise ValueError(f"{rec['va']}: invalid state or role")
        if len(rec.get("clean_profiles", ())) < 2 or rec.get("body_insns", 0) <= 0:
            raise ValueError(f"{rec['va']}: insufficient clean profiles or body_insns")
        if len(rec.get("receipt_sha256", "")) != 64:
            raise ValueError(f"{rec['va']}: malformed receipt_sha256")
        by_shard[rec["shard"]] += 1
    return by_shard


_W: dict = {}


def _init_worker(tar_root_str: str, db_str: str, cited: list[int]) -> None:
    tar_root = Path(tar_root_str)
    harness = LinkedHarness(tar_root)
    index = leaf_specs.Index(Path(db_str))
    low, high = index.code[0]
    book = dag_specs.WitnessBook(leaf.CodeImage(harness.img, BASE), index, low, high)
    _W["harness"] = harness
    _W["index"] = index
    _W["book"] = book
    _W["cited"] = cited


def _scan_one(va: int) -> dict:
    return examine_row(_W["harness"], _W["index"], _W["book"], _W["cited"], va)


def _verify_one(rec: dict) -> tuple[str, dict]:
    va = int(rec["va"], 16)
    return rec["va"], examine_row(_W["harness"], _W["index"], _W["book"], [], va)


def scan(
    tar_root: Path,
    database: Path,
    out_dir: Path,
    root: Path,
    cited_rev: str,
    prior_ledgers: list[Path],
    jobs: int = 8,
    shard_filter: str | None = "9R",
) -> dict:
    index = leaf_specs.Index(database)
    low, high = index.code[0]
    rev = subprocess.run(["git", "-C", str(root), "rev-parse", cited_rev], capture_output=True, check=True, text=True).stdout.strip()
    texts = tracked_texts_excluding_ledgers(root, rev)
    cited_set = set(leaf_specs.cited_addresses(texts, low, high))
    for lp in prior_ledgers:
        if Path(lp).is_file():
            for rec in leaf_specs.read_ledger(Path(lp)):
                cited_set.add(int(rec["va"], 16))
                if rec.get("entry_va"):
                    cited_set.add(int(rec["entry_va"], 16))
    cited = sorted(cited_set)
    targets = [
        va for va in sorted(index.rows)
        if va not in cited_set and (shard_filter is None or index.shard(va) == shard_filter)
    ]
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), cited),
    ) as pool:
        rows = list(pool.map(_scan_one, targets, chunksize=64))
    reasons = Counter(r.get("reason", r["status"]) for r in rows)
    payload = {
        "schema_version": 1,
        "avcam_sha256": AVCAM_SHA256,
        "osal_uipc_sha256": OSAL_UIPC_SHA256,
        "liro_ko_sha256": LIRO_KO_SHA256,
        "backup_ko_sha256": BACKUP_KO_SHA256,
        "cited_revision": rev,
        "examined": len(rows),
        "summary": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "linked_scan.json"
    out_path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    return payload


def select(
    scan_path: Path,
    count: int,
    shard_filter: str | None = "9R",
    exclude: frozenset[int] = frozenset(),
) -> list[dict]:
    payload = json.loads(Path(scan_path).read_text(encoding="utf-8"))
    proven = [
        r for r in payload["rows"]
        if r["status"] == "proven"
        and (shard_filter is None or r["shard"] == shard_filter)
        and int(r["va"], 16) not in exclude
        and int(r.get("entry_va", r["va"]), 16) not in exclude
    ]
    proven.sort(key=lambda r: hashlib.sha256(r["va"].encode()).hexdigest())
    chosen: list[dict] = []
    used = set(exclude)
    for r in proven:
        if len(chosen) >= count:
            break
        va_i = int(r["va"], 16)
        ent_i = int(r.get("entry_va", r["va"]), 16)
        if va_i in used or ent_i in used:
            continue
        used.add(va_i)
        used.add(ent_i)
        chosen.append(r)
    chosen.sort(key=lambda r: int(r["va"], 16))
    return [ledger_record(r) for r in chosen]


def verify(
    tar_root: Path,
    database: Path,
    ledger_paths: list[Path],
    prior_paths: list[Path],
    jobs: int = 8,
) -> Counter:
    records: list[dict] = []
    for p in ledger_paths:
        records.extend(leaf_specs.read_ledger(p))
    records.sort(key=lambda r: int(r["va"], 16))
    prior: list[dict] = []
    for p in prior_paths:
        if p.is_file():
            prior.extend(leaf_specs.read_ledger(p))
    by_shard = check_ledger(records, prior)
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), []),
    ) as pool:
        results = dict(pool.map(_verify_one, records, chunksize=32))
    for rec in records:
        row = results[rec["va"]]
        if row["status"] != "proven":
            raise SystemExit(f"{rec['va']}: {row.get('reason')}")
        fresh = ledger_record(row)
        if fresh != rec:
            diff = sorted(k for k in fresh if fresh[k] != rec.get(k))
            raise SystemExit(f"{rec['va']}: ledger differs in {', '.join(diff)}")
    return by_shard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan")
    sc.add_argument("tar_root", type=Path)
    sc.add_argument("database", type=Path)
    sc.add_argument("--out", type=Path, required=True)
    sc.add_argument("--root", type=Path, default=Path("."))
    sc.add_argument("--cited-rev", default="HEAD")
    sc.add_argument("--prior", type=Path, nargs="*", default=[])
    sc.add_argument("--jobs", type=int, default=8)
    sc.add_argument("--shard", default="9R")

    sl = sub.add_parser("select")
    sl.add_argument("scan", type=Path)
    sl.add_argument("--count", type=int, default=1500)
    sl.add_argument("--shard", default="9R")
    sl.add_argument("--ledger", type=Path, default=LEDGER)

    vr = sub.add_parser("verify")
    vr.add_argument("tar_root", type=Path)
    vr.add_argument("database", type=Path)
    vr.add_argument("ledgers", type=Path, nargs="+")
    vr.add_argument("--prior", type=Path, nargs="*", default=[])
    vr.add_argument("--jobs", type=int, default=8)

    args = parser.parse_args(argv)
    if args.cmd == "scan":
        payload = scan(args.tar_root, args.database, args.out, args.root, args.cited_rev, args.prior, args.jobs, args.shard)
        print(f"examined {payload['examined']} rows -> {args.out / 'linked_scan.json'}")
        for k, v in payload["summary"].items():
            print(f"  {v:6d}  {k}")
        return 0
    if args.cmd == "select":
        recs = select(args.scan, args.count, args.shard)
        leaf_specs.write_ledger(args.ledger, recs)
        print(f"wrote {len(recs)} rows -> {args.ledger}")
        return 0
    if args.cmd == "verify":
        by_shard = verify(args.tar_root, args.database, args.ledgers, args.prior, args.jobs)
        print(f"verified {sum(by_shard.values())} linked ledger rows: {dict(by_shard)}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
