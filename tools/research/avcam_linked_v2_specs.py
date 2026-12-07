#!/usr/bin/env python3
"""Linked Unicorn Function Scale Engine v2 (``E7020``).

Extends the stateless 4-binary linked Unicorn harness (``avcam_linked_specs``,
``E7017``) into a 6-binary cross-linked ``CXD90045`` harness:

* Links ``av-cam.bin`` + ``osal_uipc.ko`` + ``osal_utm.ko`` + ``liro.ko`` +
  ``backup.ko`` (initialized against ``CX62600_UC2.bin``) + ``dmm.ko`` with
  cross-module ``.ko`` import binding and ``CXD90045`` cache/address-translation
  ORIL service slots (``memcpy``, ``arch_va_to_phys``, ``arch_phys_to_va``,
  ``arch_va_to_noncache``, ``arch_va_to_cache``, ``arch_phys_to_noncache``,
  ``arch_phys_to_cache``, ``outer_cache_fc_open``, ``outer_cache_fc_close``).
* Maps negative-offset-safe 3-level non-executable scratch pointer chains
  (``0x20000000..0x20100000``), the non-cacheable ``av-cam.bin`` ``.data``/``.bss``
  alias (``0xe3dd6000..0xe4a00000``), the full ``0xf0000000..0xfe000000`` MMIO
  aperture, and ARMv7 Linux ``__kuser_*`` helpers at ``0xffff0000``.
* Resolves real ``.rodata``/``.data`` C++ ``vptr`` addresses for ``pointer-table``
  entry witnesses, decodes ``TBB``/``TBH`` switch tables (up to ``480`` local
  instructions), and extracts 1-hop callee and GOT-indirect scalar field/global
  hints to exercise all reachable branch outcomes without any synthesized callee
  returns (``stub_hits == []``, ``unhandled_ext_hits == []``).
* Grades ``SPEC_READY`` only when 100% of ``local_pcs`` and every conditional
  and ``TBB``/``TBH`` switch target edge execute across ``>= 2`` clean
  AAPCS-preserving runs; grades ``DECOMPILED`` when local CFG + field/callee
  decode succeeds and ``>= 2`` clean AAPCS-preserving runs execute with
  ``stub_hits == []`` and ``unhandled_ext_hits == []`` across a strict subset
  of local instructions or branch edges.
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
    UC_ARM_REG_SP,
)

try:
    from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256
    from tools.research import avcam_dag_specs as dag_specs
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_specs as linked_v1
    from tools.research import thumb_leaf_contract as leaf
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256
    from tools.research import avcam_dag_specs as dag_specs
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_specs as linked_v1
    from tools.research import thumb_leaf_contract as leaf

BASE = linked_v1.BASE
CODE_END = linked_v1.CODE_END
AVCAM_SHA256 = linked_v1.AVCAM_SHA256
OSAL_UIPC_SHA256 = linked_v1.OSAL_UIPC_SHA256
OSAL_UTM_SHA256 = "83b557f3b0da2510a1711446778befa1cf9ad8e73581813ad0b6e4e632c031e8"
LIRO_KO_SHA256 = linked_v1.LIRO_KO_SHA256
BACKUP_KO_SHA256 = linked_v1.BACKUP_KO_SHA256
DMM_KO_SHA256 = "c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f"

EVIDENCE = "E7020"
ROLE_SPEC_READY = "linked_v2"
ROLE_DECOMPILED = "linked_decompiled"
CALLEE_SAVED_REGS = linked_v1.CALLEE_SAVED_REGS

ALLOWED_KERNEL_EXTS_V2 = linked_v1.ALLOWED_KERNEL_EXTS | frozenset({
    "__aeabi_uidivmod",
    "__aeabi_idivmod",
    "__udif_kmalloc",
    "__udif_kfree",
    "kmalloc_add_trace",
    "rt_down_read",
    "rt_up_read",
    "rt_down_write",
    "rt_up_write",
    "rt_down_read_trylock",
    "rt_down_write_trylock",
    "__init_waitqueue_head",
    "complete",
    "snprintf",
    "scnprintf",
    "arch_phys_to_noncache",
    "arch_phys_to_cache",
    "arch_va_to_phys",
    "arch_va_to_noncache",
    "arch_va_to_cache",
    "outer_cache_fc_open",
    "outer_cache_fc_close",
    "arch_phys_to_va",
    "arch_phys_to_memtype",
    "arch_va_to_memtype",
    "arch_phys_to_cachetype",
    "arch_va_to_cachetype",
})


def tracked_texts_excluding_ledgers(root: Path, revision: str) -> list[str]:
    import subprocess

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
        if p.name.startswith(("dag-functions", "linked-functions", "linked-v2-functions", "linked-decompiled-functions")) and p.suffix == ".jsonl":
            continue
        if p.suffix.lower() in leaf_specs._TEXT_SUFFIXES:
            names.append(name)
    request = "".join(f"{revision}:{name}\n" for name in names).encode("utf-8")
    stream = subprocess.run([*git, "cat-file", "--batch"], input=request, capture_output=True, check=True).stdout
    texts, pos = [], 0
    for _name in names:
        end = stream.index(b"\n", pos)
        header = stream[pos:end].split()
        size = int(header[2])
        texts.append(stream[end + 1:end + 1 + size].decode("utf-8", errors="replace"))
        pos = end + 1 + size + 1
    return texts


def decode_local_cfg_v2(
    raw_img: bytes,
    md: Cs,
    entry_va: int,
    end_va: int,
    base: int = BASE,
    max_insns: int = 480,
) -> tuple[set[int], list[tuple[int, int]], list[int], list[int], int] | None:
    """Return ``(local_pcs, required_edges, direct_callees, cmp_imms, branch_sites)`` or ``None``."""
    seen: dict[int, object] = {}
    req_edges: list[tuple[int, int]] = []
    branch_sites = 0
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
        if nm in ("cmp", "cmn", "tst", "adds", "subs", "ands") and imm is not None and imm <= 0x10000:
            cmp_imms.add(imm)
            cmp_imms.add((imm + 1) & 0xFFFFFFFF)
        ft = True
        nxt_pc = ins.address + ins.size
        if nm in ("bl", "blx") and imm is not None:
            callees.add(imm)
        elif nm in ("b", "cbz", "cbnz") and imm is not None:
            if cond or nm in ("cbz", "cbnz"):
                if not (entry_va <= imm < end_va and entry_va <= nxt_pc < end_va):
                    return None
                branch_sites += 1
                req_edges.append((ins.address, imm))
                req_edges.append((ins.address, nxt_pc))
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
            branch_sites += 1
            for idx_arm, apc in enumerate(arms):
                cmp_imms.add(idx_arm)
                if (ins.address, apc) not in req_edges:
                    req_edges.append((ins.address, apc))
                queue.append(apc)
            cmp_imms.add(len(arms))
            ft = False
        elif nm == "bx":
            has_return = True
            ft = cond
        elif nm in ("pop", "ldm") and "pc" in ins.op_str:
            has_return = True
            ft = cond
        elif nm in ("ldm", "ldr", "mov", "add") and "pc" in ins.op_str.split(",")[0]:
            return None
        if ft:
            if not (entry_va <= nxt_pc < end_va):
                return None
            queue.append(nxt_pc)
    if not seen or not has_return:
        return None
    occupied: set[int] = set()
    for addr, ins in seen.items():
        for half in range(addr, addr + ins.size, 2):
            if half in occupied:
                return None
            occupied.add(half)
    return set(seen), req_edges, sorted(callees), sorted(cmp_imms)[:8], branch_sites


def find_vtable_base(img: bytes, slot_va: int) -> int:
    cur = slot_va
    while cur >= CODE_END + 4 and cur - 4 - BASE + 4 <= len(img):
        w = struct.unpack_from("<I", img, cur - 4 - BASE)[0]
        if (w & 1) and BASE <= (w & ~1) < CODE_END:
            cur -= 4
        else:
            break
    return cur


def scan_pcs_for_hints(
    img: bytes,
    md: Cs,
    mu: Uc,
    pcs_iter: list[int],
) -> tuple[list[tuple[int, int, int]], list[tuple[int, int]], list[int], list[int]]:
    reg_map = {cs_arm.ARM_REG_R0: 0, cs_arm.ARM_REG_R1: 1, cs_arm.ARM_REG_R2: 2, cs_arm.ARM_REG_R3: 3}
    f_offs: list[tuple[int, int, int]] = []
    sub_offs: list[tuple[int, int]] = []
    g_addrs: list[int] = []
    imms: list[int] = []
    lit_vals: dict[int, int] = {}
    pic_bases: dict[int, int] = {}
    ptr_bases: dict[int, int] = {}
    for pc in pcs_iter:
        if not (BASE <= pc <= CODE_END - 4):
            continue
        ins_list = list(md.disasm(img[pc - BASE:pc - BASE + 4], pc, count=1))
        if not ins_list:
            continue
        ins = ins_list[0]
        mn = ins.mnemonic
        if mn in ("cmp", "cmp.w", "adds", "subs", "ands", "tst", "tst.w") and len(ins.operands) >= 2 and ins.operands[1].type == cs_arm.ARM_OP_IMM:
            v = ins.operands[1].imm & 0xFFFFFFFF
            if v <= 0x10000 and v not in imms:
                imms.append(v)
            if v < 0x10000 and (v + 1) not in imms:
                imms.append(v + 1)
        if mn.startswith("ldr") and len(ins.operands) >= 2 and ins.operands[1].type == cs_arm.ARM_OP_MEM:
            rd = ins.operands[0].reg
            mem = ins.operands[1].mem
            if mem.base == cs_arm.ARM_REG_PC and mem.index == 0:
                lit_va = ((pc + 4) & ~3) + mem.disp
                if BASE <= lit_va <= CODE_END - 4:
                    w = struct.unpack_from("<I", img, lit_va - BASE)[0]
                    lit_vals[rd] = w
                    if CODE_END <= w <= 0x649FFFC0 and w not in g_addrs:
                        g_addrs.append(w)
            elif mem.base in pic_bases and mem.index in lit_vals:
                got_slot = (pic_bases[mem.base] + lit_vals[mem.index]) & 0xFFFFFFFF
                if CODE_END <= got_slot <= 0x649FFFC0:
                    target = struct.unpack("<I", mu.mem_read(got_slot, 4))[0]
                    if CODE_END <= target <= 0x649FFFC0:
                        ptr_bases[rd] = target
                        if target not in g_addrs:
                            g_addrs.append(target)
            elif mem.base in ptr_bases and mem.index == 0 and 0 <= mem.disp <= 0x200:
                gva = ptr_bases[mem.base] + mem.disp
                if CODE_END <= gva <= 0x649FFFC0 and gva not in g_addrs:
                    g_addrs.append(gva)
            elif mem.base in reg_map and mem.index == 0 and -64 <= mem.disp <= 0x400:
                w = 1 if "b" in mn[3:] else (2 if "h" in mn[3:] else 4)
                key = (reg_map[mem.base], mem.disp, w)
                if key not in f_offs:
                    f_offs.append(key)
            elif mem.index == 0 and 0 <= mem.disp <= 0x200:
                w = 1 if "b" in mn[3:] else (2 if "h" in mn[3:] else 4)
                skey = (mem.disp, w)
                if skey not in sub_offs:
                    sub_offs.append(skey)
        elif mn == "add" and len(ins.operands) == 2 and ins.operands[1].reg == cs_arm.ARM_REG_PC:
            rd = ins.operands[0].reg
            if rd in lit_vals:
                gva = (lit_vals[rd] + pc + 4) & 0xFFFFFFFF
                pic_bases[rd] = gva
                if CODE_END <= gva <= 0x649FFFC0:
                    ptr_bases[rd] = gva
                    if gva not in g_addrs:
                        g_addrs.append(gva)
    return f_offs[:10], sub_offs[:8], g_addrs[:8], imms[:8]


def _pack_ptr_page(target: int, sz: int = 0x8000) -> bytes:
    b = bytearray(sz)
    for off in range(0, sz, 4):
        struct.pack_into("<I", b, off, target)
    return bytes(b)


class LinkedHarnessV2:
    """Stateless 6-binary cross-linked Unicorn VM for Scale Engine v2."""

    def __init__(self, tar_root: Path) -> None:
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        self.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        kmod = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
        uipc_raw = (kmod / "osal_uipc.ko").read_bytes()
        utm_raw = (kmod / "osal_utm.ko").read_bytes()
        liro_raw = (kmod / "liro.ko").read_bytes()
        bk_raw = (kmod / "backup.ko").read_bytes()
        dmm_raw = (kmod / "dmm.ko").read_bytes()
        preset_raw = (tar_root / preset_sub).read_bytes()

        for raw, exp, label in (
            (self.img, AVCAM_SHA256, "av-cam.bin"),
            (uipc_raw, OSAL_UIPC_SHA256, "osal_uipc.ko"),
            (utm_raw, OSAL_UTM_SHA256, "osal_utm.ko"),
            (liro_raw, LIRO_KO_SHA256, "liro.ko"),
            (bk_raw, BACKUP_KO_SHA256, "backup.ko"),
            (dmm_raw, DMM_KO_SHA256, "dmm.ko"),
            (preset_raw, DEFAULT_PRESET_SHA256, "CX62600_UC2.bin"),
        ):
            if hashlib.sha256(raw).hexdigest() != exp:
                raise ValueError(f"{label} SHA-256 mismatch")

        self.ext_base = 0x001F0000
        self.ret_base = 0x001FF000
        self.threads = 0x00200000
        self.tasks = 0x00220000
        self.uipc_reg = 0x00300000
        self.preset_va = 0x00680000
        self.svc_stub = 0x00890000
        self.dmm_base = 0x00900000
        self.priv = 0x20000000
        self.sp_init = self.threads + 0x1F00
        self.kmalloc_cur = [0x00480000]

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.mem_map(0x00100000, 0x00100000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        mu.mem_map(0x00200000, 0x00690000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(self.svc_stub, 0x00010000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        mu.mem_map(self.dmm_base, 0x00400000, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
        mu.mem_map(self.priv, 0x00100000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(BASE, CODE_END - BASE, UC_PROT_READ | UC_PROT_EXEC)
        mu.mem_map(CODE_END, 0x64A00000 - CODE_END, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(CODE_END | 0x80000000, 0x64A00000 - CODE_END, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(0xF0000000, 0x0E000000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(0xFFFF0000, 0x00010000, UC_PROT_READ | UC_PROT_EXEC)

        mu.mem_write(BASE, self.img[:CODE_END - BASE])
        mu.mem_write(CODE_END, self.img[CODE_END - BASE:])
        mu.mem_write(0x644D3380, self.img[0x645ACF00 - BASE:0x645ACF00 - BASE + 0xCEE64])
        mu.mem_write(self.preset_va, preset_raw)
        mu.mem_write(self.ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(self.ret_base, struct.pack("<I", 0xE12FFF1E) * 4)
        mu.mem_write(0xFFFF0FA0, struct.pack("<I", 0xE12FFF1E))
        mu.mem_write(0xFFFF0FC0, struct.pack("<5I", 0xE5923000, 0xE0533000, 0x05821000, 0xE1A00003, 0xE12FFF1E))
        mu.mem_write(0xFFFF0FE0, struct.pack("<2I", 0xEE1D0F70, 0xE12FFF1E))

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        for knm in sorted(ALLOWED_KERNEL_EXTS_V2):
            addr = self.ext_base + 4 * len(ext_dict)
            ext_dict[knm], ext_rev[addr] = addr, knm

        known_fns: dict[str, int] = {}
        uipc_fns, _, _ = self._load_ko(mu, uipc_raw, 0x00100000, self.ext_base, ext_dict, ext_rev, known_fns)
        known_fns.update(uipc_fns)
        utm_fns, _, _ = self._load_ko(mu, utm_raw, 0x00118000, self.ext_base, ext_dict, ext_rev, known_fns)
        known_fns.update(utm_fns)
        bk_fns, _, _ = self._load_ko(mu, bk_raw, 0x00160000, self.ext_base, ext_dict, ext_rev, known_fns)
        known_fns.update(bk_fns)
        dmm_fns, _, _ = self._load_ko(mu, dmm_raw, self.dmm_base, self.ext_base, ext_dict, ext_rev, known_fns)
        known_fns.update(dmm_fns)
        liro_fns, liro_secs, liro_elf = self._load_ko(mu, liro_raw, 0x00120000, self.ext_base, ext_dict, ext_rev, known_fns)
        known_fns.update(liro_fns)

        lsym = liro_elf.get_section_by_name(".symtab")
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
                elif sym.name in known_fns:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", known_fns[sym.name]))
                elif sym.name in ext_dict and sym.name in ALLOWED_KERNEL_EXTS_V2:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", ext_dict[sym.name]))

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
            if nm not in ALLOWED_KERNEL_EXTS_V2:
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
            elif nm == "__aeabi_uidivmod":
                q = args[0] // args[1] if args[1] else 0
                rem = args[0] % args[1] if args[1] else 0
                u.reg_write(UC_ARM_REG_R1, rem)
                rv = q
            elif nm == "__aeabi_idiv":
                a, b = struct.unpack("<ii", struct.pack("<II", args[0], args[1]))
                rv = int(a / b) & 0xFFFFFFFF if b else 0
            elif nm == "__aeabi_idivmod":
                a, b = struct.unpack("<ii", struct.pack("<II", args[0], args[1]))
                q = int(a / b) if b else 0
                rem = (a - q * b) if b else 0
                u.reg_write(UC_ARM_REG_R1, rem & 0xFFFFFFFF)
                rv = q & 0xFFFFFFFF
            elif nm == "__get_free_pages":
                rv = self.uipc_reg
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "kmem_cache_alloc", "__udif_kmalloc"):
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
            elif nm in ("wake_up_process", "rt_down_read_trylock", "rt_down_write_trylock"):
                rv = 1
            elif nm == "strlen":
                buf = bytes(u.mem_read(args[0], 256))
                rv = buf.index(0) if 0 in buf else 256
            elif nm in ("strcmp", "strncmp"):
                cap = min(args[2], 256) if nm == "strncmp" else 256
                b1 = bytes(u.mem_read(args[0], cap)).split(b"\x00", 1)[0]
                b2 = bytes(u.mem_read(args[1], cap)).split(b"\x00", 1)[0]
                rv = 0 if b1 == b2 else (1 if b1 > b2 else 0xFFFFFFFF)
            elif nm in ("snprintf", "scnprintf"):
                if args[0] and args[1]:
                    u.mem_write(args[0], b"\x00")
                rv = 0
            elif nm in ("arch_va_to_phys", "arch_va_to_cache", "arch_phys_to_va", "arch_phys_to_cache"):
                rv = args[0] & 0x7FFFFFFF
            elif nm in ("arch_va_to_noncache", "arch_phys_to_noncache"):
                v = args[0] & 0x7FFFFFFF
                rv = (v | 0x80000000) if (CODE_END <= v < 0x64A00000) else v
            elif nm in ("arch_phys_to_memtype", "arch_va_to_memtype", "arch_phys_to_cachetype", "arch_va_to_cachetype"):
                rv = 1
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
        if "k_utm_init" in utm_fns:
            self._boot_call(utm_fns["k_utm_init"])
        self._boot_call(bk_fns["Data_init"], self.preset_va)
        mu.mem_write(self.sp_init - 16, struct.pack("<4I", 0, 0, 0, self.ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, self.sp_init - 16)
        mu.emu_start(0x635DCB22 | 1, self.ret_base, count=3_000_000)
        for i in range(632):
            if i not in (457, 537):
                self._boot_call(struct.unpack_from("<I", self.img, 0x63DCA700 - BASE + 4 * i)[0])

        self.rw_snap = bytes(mu.mem_read(CODE_END, 0x64A00000 - CODE_END))
        mu.mem_write(CODE_END | 0x80000000, self.rw_snap)

        self.km_boot = self.kmalloc_cur[0]
        self.mod_snap = bytes(mu.mem_read(0x00100000, 0x100000))
        self.low_ram_snap = bytes(mu.mem_read(0x00200000, 0x690000))
        self.zero_priv = b"\x00" * 0x100000
        self.zero_page = b"\x00" * 0x1000

        self.tracked_boot_pages: dict[int, bytes] = {}
        for pg in range(self.dmm_base, self.dmm_base + 0x400000, 0x1000):
            raw_pg = bytes(mu.mem_read(pg, 0x1000))
            if raw_pg != self.zero_page:
                self.tracked_boot_pages[pg] = raw_pg
        for pg in range(0xF0000000, 0xFE000000, 0x1000):
            raw_pg = bytes(mu.mem_read(pg, 0x1000))
            if raw_pg != self.zero_page:
                self.tracked_boot_pages[pg] = raw_pg
        self.dirty_pages: set[int] = set()

        def mark_dirty(_u: Uc, _acc: int, addr: int, sz: int, _val: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_pages.add(pg)

        mu.hook_add(UC_HOOK_MEM_WRITE, mark_dirty, begin=self.dmm_base, end=self.dmm_base + 0x3FFFFF)
        mu.hook_add(UC_HOOK_MEM_WRITE, mark_dirty, begin=CODE_END | 0x80000000, end=0xE49FFFFF)
        mu.hook_add(UC_HOOK_MEM_WRITE, mark_dirty, begin=0xF0000000, end=0xFDFFFFFF)

        self.p0, self.p1, self.p2, self.p3 = 0x20010000, 0x20020000, 0x20030000, 0x20040000
        self.lvl1, self.lvl2, self.leaf = 0x20050000, 0x20060000, 0x20070000
        self.tmpl_to_lvl1 = _pack_ptr_page(self.lvl1, 0x8000)
        self.tmpl_to_lvl2 = _pack_ptr_page(self.lvl2, 0x8000)
        self.tmpl_to_leaf = _pack_ptr_page(self.leaf, 0x8000)
        self.leaf_zero = b"\x00" * 0x8000
        self.leaf_one = _pack_ptr_page(1, 0x8000)
        self.leaf_neg = _pack_ptr_page(0xFFFFFFFF, 0x8000)

    @staticmethod
    def _load_ko(
        mu: Uc,
        raw: bytes,
        mod_base: int,
        ext_base: int,
        ext_dict: dict[str, int],
        ext_rev: dict[int, str],
        known_fns: dict[str, int],
    ):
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
        fn_map: dict[str, int] = {}
        for s in syms:
            shn = s["st_shndx"]
            if s.name and isinstance(shn, int) and shn in sec_bases:
                fn_map[s.name] = sec_bases[shn] + s["st_value"]
        for rsec in elf.iter_sections():
            if not rsec.name.startswith(".rel") or rsec.name.startswith(".rel.debug"):
                continue
            tidx = rsec["sh_info"]
            if tidx not in sec_bases or elf.get_section(tidx)["sh_type"] == "SHT_NOBITS":
                continue
            tbase = sec_bases[tidx]
            blob = bytearray(mu.mem_read(tbase, elf.get_section(tidx)["sh_size"]))
            for rel in rsec.iter_relocations():
                off = rel["r_offset"]
                rtyp = rel["r_info_type"]
                sym = syms[rel["r_info_sym"]]
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in sec_bases:
                    s_val = sec_bases[shn] + sym["st_value"]
                elif sym.name in known_fns:
                    s_val = known_fns[sym.name]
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
        for pg in self.dirty_pages:
            if (CODE_END | 0x80000000) <= pg < 0xE4A00000:
                off = (pg & 0x7FFFFFFF) - CODE_END
                self.mu.mem_write(pg, self.rw_snap[off:off + 0x1000])
            else:
                self.mu.mem_write(pg, self.tracked_boot_pages.get(pg, self.zero_page))
        self.dirty_pages.clear()
        self.mu.mem_write(0x64386FA4, b"\xff\xff\xff\xff")
        self.mu.mem_write(0x64386FAC, b"\x01\x00\x00\x00")
        self.mu.mem_write(0x64040240, b"\xff" * 32)

    def replay_function(
        self,
        md: Cs,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges: list[tuple[int, int]],
        callees: list[int],
        cmp_imms: list[int],
    ) -> tuple[str, list[str], list[int], int, str] | None:
        """Return ``(grade, clean_names, clean_returns, visited_count, receipt_sha)`` or ``None``."""
        self.reset_for_fn()
        callee_pcs: list[int] = []
        for cva in callees[:4]:
            if BASE <= cva <= CODE_END - 64:
                cur = cva
                for _ in range(24):
                    ins_l = list(md.disasm(self.img[cur - BASE:cur - BASE + 4], cur, count=1))
                    if not ins_l:
                        break
                    callee_pcs.append(cur)
                    if ins_l[0].mnemonic.startswith("pop") or ins_l[0].mnemonic == "bx":
                        break
                    cur += ins_l[0].size
        f_offs, sub_offs, g_addrs, extra_imms = scan_pcs_for_hints(
            self.img, md, self.mu, sorted(local_pcs) + callee_pcs
        )
        vptr = find_vtable_base(self.img, int(witness["slot"], 16)) if witness.get("kind") == "pointer-table" else None

        vals = [0, 1, 2, 0xFFFFFFFF]
        for x in list(cmp_imms) + extra_imms:
            if x not in vals:
                vals.append(x)

        p0, p1, p2, p3 = self.p0, self.p1, self.p2, self.p3
        profiles: list[tuple[str, tuple[int, int, int, int], bytes, list, list, list]] = [
            ("chain_zero", (p0, p1, p2, p3), self.leaf_zero, [], [], []),
            ("chain_one", (p0, p1, p2, p3), self.leaf_one, [], [], []),
            ("chain_r1_0", (p0, 0, 0, 0), self.leaf_zero, [], [], []),
            ("chain_r1_1", (p0, 1, 1, 1), self.leaf_one, [], [], []),
            ("chain_r1_neg", (p0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF), self.leaf_neg, [], [], []),
            ("null_r0", (0, 0, 0, 0), self.leaf_zero, [], [], []),
            ("one_r0", (1, p1, p2, p3), self.leaf_one, [], [], []),
        ]
        for v in vals[:6]:
            profiles.append((f"arg_{v:#x}", (p0, v, v, v), self.leaf_zero, [(ri, off, w, v) for ri, off, w in f_offs], [(off, w, v) for off, w in sub_offs], []))
            profiles.append((f"arg0_{v:#x}", (v, p1, v, 0), self.leaf_one, [], [], []))
        for ri, off, w in f_offs[:8]:
            for v in vals[:4]:
                profiles.append((f"fld_r{ri}_{off}_{v:#x}", (p0, p1, p2, p3), self.leaf_zero, [(ri, off, w, v)], [], []))
        for off, w in sub_offs[:6]:
            for v in vals[:4]:
                profiles.append((f"sub_{off}_{v:#x}", (p0, p1, p2, p3), self.leaf_zero, [], [(off, w, v)], []))
        for gva in g_addrs[:8]:
            for v in vals[:4]:
                profiles.append((f"glb_{gva:#x}_{v:#x}", (p0, p1, p2, p3), self.leaf_zero, [], [], [(gva, v)]))

        self.mu.mem_write(self.lvl2 - 0x4000, self.tmpl_to_leaf)
        clean_visited: set[int] = set()
        clean_edges: set[tuple[int, int]] = set()
        clean_names: list[str] = []
        clean_returns: list[int] = []
        receipt_items: list[list] = []
        trace_pcs: list[int] = []

        hk = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: trace_pcs.append(a) if a in local_pcs else None,
            begin=entry_va,
            end=end_va,
        )
        bases = (p0, p1, p2, p3)
        try:
            for pname, (r0, r1, r2, r3), lf, patches, spatches, gpatches in profiles:
                self.stub_hits.clear()
                self.unhandled_ext_hits.clear()
                trace_pcs.clear()
                for b in bases:
                    self.mu.mem_write(b - 0x4000, self.tmpl_to_lvl1)
                self.mu.mem_write(self.lvl1 - 0x4000, self.tmpl_to_lvl2)
                if vptr is not None:
                    self.mu.mem_write(p0, struct.pack("<I", vptr))
                    self.mu.mem_write(self.lvl1, struct.pack("<I", vptr))
                self.mu.mem_write(self.leaf - 0x4000, lf)
                for ri, off, w, v in patches:
                    fmt = "<B" if w == 1 else ("<H" if w == 2 else "<I")
                    self.mu.mem_write(bases[ri] + off, struct.pack(fmt, v & ((1 << (8 * w)) - 1)))
                for off, w, v in spatches:
                    fmt = "<B" if w == 1 else ("<H" if w == 2 else "<I")
                    self.mu.mem_write(self.lvl1 + off, struct.pack(fmt, v & ((1 << (8 * w)) - 1)))
                saved_g: list[tuple[int, int]] = []
                for gva, v in gpatches:
                    ga = gva & ~3
                    orig = struct.unpack("<I", self.mu.mem_read(ga, 4))[0]
                    if orig < 0x100000 or orig == 0xFFFFFFFF:
                        saved_g.append((ga, orig))
                        rep_val = (v * 0x01010101) if v in (0, 1, 0xFF) else (v & 0xFFFFFFFF)
                        self.mu.mem_write(ga, struct.pack("<I", rep_val))
                self.mu.mem_write(self.sp_init, struct.pack("<8I", p2, p3, 0, 1, p0, p1, 0, 0))
                for cs_r in CALLEE_SAVED_REGS:
                    self.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                self.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                self.mu.reg_write(UC_ARM_REG_FPSCR, 0)
                self.mu.reg_write(UC_ARM_REG_R0, r0)
                self.mu.reg_write(UC_ARM_REG_R1, r1)
                self.mu.reg_write(UC_ARM_REG_R2, r2)
                self.mu.reg_write(UC_ARM_REG_R3, r3)
                self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
                self.mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)
                try:
                    self.mu.emu_start(entry_va | 1, self.ret_base, count=180_000)
                except UcError:
                    for ga, orig in saved_g:
                        self.mu.mem_write(ga, struct.pack("<I", orig))
                    continue
                for ga, orig in saved_g:
                    self.mu.mem_write(ga, struct.pack("<I", orig))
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
                if len(clean_names) >= 2 and clean_visited == local_pcs and all(e in clean_edges for e in req_edges):
                    break
        finally:
            self.mu.hook_del(hk)

        if len(clean_names) < 2 or not clean_visited:
            return None
        full = clean_visited == local_pcs and all(e in clean_edges for e in req_edges)
        grade = "SPEC_READY" if full else "DECOMPILED"
        digest = hashlib.sha256(
            json.dumps(
                {
                    "entry": f"{entry_va:#010x}",
                    "grade": grade,
                    "visited_pcs": sorted(clean_visited),
                    "runs": receipt_items[:12],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        return grade, clean_names[:12], clean_returns[:4], len(clean_visited), digest


def examine_row(
    harness: LinkedHarnessV2,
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
    cfg = decode_local_cfg_v2(harness.img, book.md_strict, entry_va, va + size)
    if cfg is None:
        row.update(status="rejected", reason="cfg-rejected")
        return row
    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    rep = harness.replay_function(book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, callees, cmp_imms)
    if rep is None:
        row.update(status="rejected", reason="no-clean-runs-or-stub")
        return row
    grade, clean_names, clean_returns, visited_cnt, receipt_sha = rep
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE:pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    if entry_va != va:
        row["entry_va"] = f"{entry_va:#010x}"
    row.update(
        status="proven" if grade == "SPEC_READY" else "decompiled",
        state=grade,
        origins=origins.split(","),
        body_insns=len(local_pcs),
        visited_insns=visited_cnt,
        cond_branches=branch_sites,
        body_sha256=hashlib.sha256(body_bytes).hexdigest(),
        entry_witness=witness,
        direct_callees=[f"{c:#010x}" for c in callees],
        clean_profiles=clean_names,
        sample_returns=[f"{r:#010x}" for r in clean_returns],
        receipt_sha256=receipt_sha,
    )
    return row


def ledger_record(row: dict) -> dict:
    grade = row["state"]
    role = ROLE_SPEC_READY if grade == "SPEC_READY" else ROLE_DECOMPILED
    rec: dict = {
        "va": row["va"],
        "roles": {role: [EVIDENCE]},
        "shard": row["shard"],
        "index_size": row["index_size"],
    }
    if row.get("entry_va") and row["entry_va"] != row["va"]:
        rec["entry_va"] = row["entry_va"]
    rec.update({
        "body_insns": row["body_insns"],
        "visited_insns": row["visited_insns"],
        "cond_branches": row["cond_branches"],
        "body_sha256": row["body_sha256"],
        "entry_witness": row["entry_witness"],
        "direct_callees": row["direct_callees"],
        "clean_profiles": row["clean_profiles"],
        "sample_returns": row["sample_returns"],
        "receipt_sha256": row["receipt_sha256"],
        "state": grade,
    })
    return rec


def check_ledger(records: list[dict], prior_records: list[dict] | None = None) -> tuple[Counter, Counter]:
    by_shard_sr: Counter = Counter()
    by_shard_dec: Counter = Counter()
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
        st = rec["state"]
        if st == "SPEC_READY":
            if rec["roles"] != {ROLE_SPEC_READY: [EVIDENCE]}:
                raise ValueError(f"{rec['va']}: invalid SPEC_READY role")
            if rec.get("visited_insns") != rec.get("body_insns"):
                raise ValueError(f"{rec['va']}: SPEC_READY requires 100% visited_insns == body_insns")
            by_shard_sr[rec["shard"]] += 1
        elif st == "DECOMPILED":
            if rec["roles"] != {ROLE_DECOMPILED: [EVIDENCE]}:
                raise ValueError(f"{rec['va']}: invalid DECOMPILED role")
            if not (1 <= rec.get("visited_insns", 0) <= rec.get("body_insns", 0)):
                raise ValueError(f"{rec['va']}: invalid DECOMPILED visited_insns")
            by_shard_dec[rec["shard"]] += 1
        else:
            raise ValueError(f"{rec['va']}: unsupported state {st}")
        if len(rec.get("clean_profiles", ())) < 2 or rec.get("body_insns", 0) <= 0:
            raise ValueError(f"{rec['va']}: insufficient clean_profiles or body_insns")
        if len(rec.get("receipt_sha256", "")) != 64:
            raise ValueError(f"{rec['va']}: malformed receipt_sha256")
    return by_shard_sr, by_shard_dec


_W: dict = {}


def _init_worker(tar_root_str: str, db_str: str, cited: list[int]) -> None:
    tar_root = Path(tar_root_str)
    harness = LinkedHarnessV2(tar_root)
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
    repo_root: Path,
    cited_rev: str,
    prior_paths: list[Path],
    jobs: int = 8,
    shard_filter: str | None = "9R",
) -> dict:
    index = leaf_specs.Index(database)
    low, high = index.code[0]
    import subprocess
    rev = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", cited_rev],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    texts = tracked_texts_excluding_ledgers(repo_root, rev)
    cited_set = set(leaf_specs.cited_addresses(texts, low, high))
    prior_vas: set[int] = set()
    for p in prior_paths:
        if Path(p).is_file():
            for rec in leaf_specs.read_ledger(Path(p)):
                v = int(rec["va"], 16)
                prior_vas.add(v)
                cited_set.add(v)
                if rec.get("entry_va"):
                    ev = int(rec["entry_va"], 16)
                    prior_vas.add(ev)
                    cited_set.add(ev)
    cited = sorted(cited_set)
    targets = [
        va for va in sorted(index.rows)
        if va not in prior_vas and (shard_filter is None or index.shard(va) == shard_filter)
    ]
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), cited),
    ) as pool:
        rows = list(pool.map(_scan_one, targets, chunksize=64))
    reasons = Counter(r.get("reason", r["status"]) for r in rows)
    payload = {
        "schema_version": 2,
        "avcam_sha256": AVCAM_SHA256,
        "osal_uipc_sha256": OSAL_UIPC_SHA256,
        "osal_utm_sha256": OSAL_UTM_SHA256,
        "liro_ko_sha256": LIRO_KO_SHA256,
        "backup_ko_sha256": BACKUP_KO_SHA256,
        "dmm_ko_sha256": DMM_KO_SHA256,
        "cited_revision": cited_rev,
        "examined": len(rows),
        "summary": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "linked_v2_scan.json"
    out_path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(f"examined {len(rows)} rows -> {out_path}")
    for k, cnt in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {cnt:6d}  {k}")
    return payload


def select(
    scan_path: Path,
    count: int,
    grade: str = "SPEC_READY",
    shard_filter: str | None = "9R",
    exclude: frozenset[int] = frozenset(),
) -> list[dict]:
    want_status = "proven" if grade == "SPEC_READY" else "decompiled"
    payload = json.loads(Path(scan_path).read_text(encoding="utf-8"))
    pool_rows = [
        r for r in payload["rows"]
        if r["status"] == want_status
        and (shard_filter is None or r["shard"] == shard_filter)
        and int(r["va"], 16) not in exclude
        and int(r.get("entry_va", r["va"]), 16) not in exclude
    ]
    pool_rows.sort(key=lambda r: hashlib.sha256(r["va"].encode()).hexdigest())
    chosen: list[dict] = []
    used = set(exclude)
    for r in pool_rows:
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
) -> tuple[Counter, Counter]:
    records: list[dict] = []
    for p in ledger_paths:
        records.extend(leaf_specs.read_ledger(p))
    records.sort(key=lambda r: int(r["va"], 16))
    prior: list[dict] = []
    for p in prior_paths:
        prior.extend(leaf_specs.read_ledger(p))
    sr_counts, dec_counts = check_ledger(records, prior)
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), []),
    ) as pool:
        results = dict(pool.map(_verify_one, records, chunksize=32))
    bad = 0
    for rec in records:
        fresh = results[rec["va"]]
        if fresh["status"] not in ("proven", "decompiled"):
            print(f"{rec['va']}: failed fresh replay ({fresh})")
            bad += 1
            continue
        fresh_rec = ledger_record(fresh)
        diffs = [k for k in rec if rec.get(k) != fresh_rec.get(k)]
        if diffs:
            print(f"{rec['va']}: ledger differs in {', '.join(diffs)}")
            bad += 1
    if bad:
        raise SystemExit(f"verification failed on {bad}/{len(records)} rows")
    print(f"verified {len(records)} linked_v2 ledger rows: SPEC_READY={dict(sr_counts)}, DECOMPILED={dict(dec_counts)}")
    return sr_counts, dec_counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan")
    p_scan.add_argument("tar_root", type=Path)
    p_scan.add_argument("database", type=Path)
    p_scan.add_argument("--out", type=Path, required=True)
    p_scan.add_argument("--root", type=Path, default=Path("."))
    p_scan.add_argument("--cited-rev", default="HEAD")
    p_scan.add_argument("--prior", type=Path, nargs="*", default=[])
    p_scan.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))
    p_scan.add_argument("--shard", default="9R")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("tar_root", type=Path)
    p_ver.add_argument("database", type=Path)
    p_ver.add_argument("ledgers", type=Path, nargs="+")
    p_ver.add_argument("--prior", type=Path, nargs="*", default=[])
    p_ver.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))

    args = ap.parse_args(argv)
    if args.cmd == "scan":
        scan(args.tar_root, args.database, args.out, args.root, args.cited_rev, args.prior, args.jobs, args.shard)
        return 0
    if args.cmd == "verify":
        verify(args.tar_root, args.database, args.ledgers, args.prior, args.jobs)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
