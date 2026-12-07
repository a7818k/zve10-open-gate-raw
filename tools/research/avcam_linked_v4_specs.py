#!/usr/bin/env python3
"""Linked Unicorn Function Scale Engine v4 (``E7034``).

Extends ``avcam_linked_v3_specs`` (``E7027``/``E7031``) with four runtime and
static-decode capabilities:

1. **Linux/RTOS thread-context parity:** Sets ``TPIDRURO``
   (``UC_ARM_REG_C13_C0_3 = threads``) and ``thread_info->addr_limit =
   0x70000000`` alongside ``[tasks + 8] = threads`` so ``current_thread_info()``
   and ``signal_pending(current)`` in ``osal_uipc.ko`` / ``liro.ko`` / ``dmm.ko``
   execute unmodified.
2. **Relocated ``-fPIC`` ``.data`` C++ vtables:** Translates ``av-cam.bin`` LMA
   vtable slots ``0x645acf00..0x6467bd64`` to their runtime VMA
   ``0x644d3380..0x645a21e4`` (``-0xd9b80``) across all ``pointer-table`` and
   ``indirect-table`` witnesses.
3. **Dual-purpose low pointer/index scratch + dynamic ``UC_HOOK_MEM_READ``
   probing:** Maps ``0x00010000..0x000f0000`` (keeping ``0x0..0xffff`` unmapped
   for ``NULL`` traps) and ``0x20000000..0x21000000`` plus ``kemco.txt``
   ``0x80000000``/``0xa0000000`` DRAM pools and ``0xfe000000`` SRAM so sub-fields
   at ``0x00014000`` work simultaneously as non-executable pointers and bounded
   array indices, while seeding ``NULL`` ``.bss`` singletons and sweeping
   observed scalar RAM/MMIO/struct reads.
4. **Complete Thumb-2 structural decode + ``DECOMPILED -> SPEC_READY``
   upgrades:** Decodes stack-frame push/sub-sp layout, ``[r0..r3, #disp]``
   struct field accesses, conditional/switch edges, and direct callees up to
   ``960`` instructions, supporting:
   * ``UNMAPPED -> SPEC_READY`` (100% local instruction & branch coverage,
     ``stub_hits == []``);
   * ``DECOMPILED -> SPEC_READY`` upgrades of prior partial-branch ledger rows;
     and
   * ``UNMAPPED -> DECOMPILED`` (complete local CFG + frame/field/callee decode
     on witness-verified functions, with clean linked Unicorn replay receipts
     wherever ``>= 2`` profiles complete).
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from capstone import Cs, arm as cs_arm
from unicorn import (
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_FPSCR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

try:
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3

BASE = lv3.BASE
CODE_END = lv3.CODE_END
DATA_LMA_START = 0x645ACF00
DATA_LMA_SIZE = 0xCEE64
DATA_LMA_DELTA = 0xD9B80  # LMA - VMA (0x645ACF00 - 0x644D3380)

EVIDENCE = "E7034"
ROLE_SPEC_READY = "linked_v4"
ROLE_UPGRADE_SR = "linked_v4_upgrade"
ROLE_DECOMPILED = "linked_v4_decompiled"


def resolve_vptr_v4(img: bytes, witness: dict) -> int | None:
    if "slot" not in witness:
        return None
    slot = int(witness["slot"], 16)
    vb = lv3.v2.find_vtable_base(img, slot)
    if DATA_LMA_START <= vb < DATA_LMA_START + DATA_LMA_SIZE:
        vb -= DATA_LMA_DELTA
    return vb


def decode_frame_and_fields(img: bytes, md: Cs, local_pcs: set[int]) -> tuple[int, list[str]]:
    """Return ``(frame_bytes, field_access_specs)`` from decoded ``local_pcs``."""
    reg_names = {
        cs_arm.ARM_REG_R0: "r0",
        cs_arm.ARM_REG_R1: "r1",
        cs_arm.ARM_REG_R2: "r2",
        cs_arm.ARM_REG_R3: "r3",
    }
    frame_bytes = 0
    fields: list[str] = []
    seen_f: set[str] = set()
    for pc in sorted(local_pcs):
        ins = next(md.disasm(img[pc - BASE:pc - BASE + 4], pc))
        mn = ins.mnemonic
        if mn.startswith("push"):
            frame_bytes += 4 * len(ins.operands)
        elif mn.startswith("sub") and len(ins.operands) >= 2 and ins.operands[0].reg == cs_arm.ARM_REG_SP:
            if ins.operands[-1].type == cs_arm.ARM_OP_IMM:
                frame_bytes += int(ins.operands[-1].imm)
        if (mn.startswith("ldr") or mn.startswith("str")) and len(ins.operands) >= 2 and ins.operands[1].type == cs_arm.ARM_OP_MEM:
            mem = ins.operands[1].mem
            if mem.base in reg_names and mem.index == 0 and -64 <= mem.disp <= 0x1000:
                kind = "r" if mn.startswith("ldr") else "w"
                width = 1 if "b" in mn[3:] else (2 if "h" in mn[3:] else 4)
                spec = f"{kind}{width}:{reg_names[mem.base]}{mem.disp:+x}"
                if spec not in seen_f:
                    seen_f.add(spec)
                    fields.append(spec)
    return frame_bytes, fields[:16]


class LinkedHarnessV4(lv3.LinkedHarnessV3):
    """6-binary linked Unicorn VM with TPIDRURO, .data VMA vtables, and guided probing."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        self.mu.reg_write(UC_ARM_REG_C13_C0_3, self.threads)
        self.mu.mem_write(self.threads + 8, struct.pack("<I", 0x70000000))
        self.low_ram_snap = bytes(self.mu.mem_read(0x00200000, 0x690000))

        extra_spans = (
            (0x00010000, 0x000E0000),
            (0x20100000, 0x00F00000),
            (0x64A00000, 0x00600000),
            (0x80000000, 0x06000000),
            (0xA0000000, 0x02000000),
            (0xFE000000, 0x01000000),
        )
        for start, sz in extra_spans:
            self.mu.mem_map(start, sz, UC_PROT_READ | UC_PROT_WRITE)

        def mark_dirty_v4(_u, _acc, addr: int, sz: int, _val: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_pages.add(pg)

        for start, sz in extra_spans:
            self.mu.hook_add(UC_HOOK_MEM_WRITE, mark_dirty_v4, begin=start, end=start + sz - 1)

        self.dirty_exec_pages: set[int] = set()

        def mark_exec_dirty(_u: object, _acc: int, addr: int, sz: int, _val: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_exec_pages.add(pg)

        for ex_s, ex_l in ((0x00100000, 0x00100000), (self.svc_stub, 0x00010000), (self.dmm_base, 0x00400000)):
            self.mu.hook_add(UC_HOOK_MEM_WRITE, mark_exec_dirty, begin=ex_s, end=ex_s + ex_l - 1)

        def mark_ext_dirty(u: object, _addr: int, _sz: int, _d: object) -> None:
            dst = u.reg_read(UC_ARM_REG_R0)  # type: ignore[attr-defined]
            r1v = u.reg_read(UC_ARM_REG_R1)  # type: ignore[attr-defined]
            r2v = u.reg_read(UC_ARM_REG_R2)  # type: ignore[attr-defined]
            span = min(max(r1v, r2v, 4), 0x10000)
            if 0x00100000 <= dst < 0x00200000 or self.svc_stub <= dst < self.svc_stub + 0x10000 or self.dmm_base <= dst < self.dmm_base + 0x400000:
                lo = dst & ~0xFFF
                hi = ((dst + span - 1) & ~0xFFF) + 0x1000
                for pg in range(lo, hi, 0x1000):
                    self.dirty_exec_pages.add(pg)
            if (
                0x00940000 <= dst < 0x00D00000
                or 0x20100000 <= dst < 0x21000000
                or 0x64A00000 <= dst < 0x65000000
                or 0x80000000 <= dst < 0x86000000
                or 0xA0000000 <= dst < 0xA2000000
                or (CODE_END | 0x80000000) <= dst < 0xE4A00000
                or 0xF0000000 <= dst < 0xFF000000
            ):
                lo = dst & ~0xFFF
                hi = ((dst + span - 1) & ~0xFFF) + 0x1000
                for pg in range(lo, hi, 0x1000):
                    self.dirty_pages.add(pg)

        self.mu.hook_add(UC_HOOK_CODE, mark_ext_dirty, begin=self.ext_base, end=self.ext_base + 0x1FFF)

        self.cpacr_boot = self.mu.reg_read(UC_ARM_REG_C1_C0_2)
        self.svc_snap = bytes(self.mu.mem_read(self.svc_stub, 0x10000))
        self.dmm_snap = bytes(self.mu.mem_read(self.dmm_base, 0x40000))
        self.zero_low_scratch = b"\x00" * 0x000E0000
        self.low_lvl1 = 0x00014000
        self.low_lvl2 = 0x00024000
        self.low_leaf = 0x00034000
        self.tmpl_low1 = lv3.v2._pack_ptr_page(self.low_lvl1, 0x8000)
        self.tmpl_low2 = lv3.v2._pack_ptr_page(self.low_lvl2, 0x8000)
        self.tmpl_low3 = lv3.v2._pack_ptr_page(self.low_leaf, 0x8000)
        self.zero_low_leaf = b"\x00" * 0x8000

    def reset_for_fn(self) -> None:
        super().reset_for_fn()
        self.mu.reg_write(UC_ARM_REG_C1_C0_2, self.cpacr_boot)
        self.mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        self.mu.mem_write(self.svc_stub, self.svc_snap)
        self.mu.mem_write(self.dmm_base, self.dmm_snap)
        self.mu.mem_write(0x00010000, self.zero_low_scratch)
        for pg in self.dirty_exec_pages:
            self.mu.ctl_remove_cache(pg, pg + 0x1000)
        self.dirty_exec_pages.clear()
        self.mu.reg_write(UC_ARM_REG_C13_C0_3, self.threads)

    def replay_v4(
        self,
        md: Cs,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges: list[tuple[int, int]],
        cmp_imms: list[int],
    ) -> tuple[str, list[str], list[int], int, str]:
        """Return ``(grade, clean_names, sample_returns, visited_insns, receipt_sha)``."""
        vptr = resolve_vptr_v4(self.img, witness)
        p0, p1, p2, p3 = self.p0, self.p1, self.p2, self.p3

        # Discovery pass: capture NULL .bss singletons and scalar RAM/MMIO/struct reads
        self.reset_for_fn()
        zero_bss: list[int] = []
        scalar_reads: list[int] = []

        def on_mr(_u, _acc, addr: int, _rsz: int, _v: int, _d: object) -> None:
            a4 = addr & ~3
            if CODE_END <= addr <= 0x649FFFC0:
                w = struct.unpack("<I", _u.mem_read(a4, 4))[0]
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 16:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END) and a4 not in scalar_reads and len(scalar_reads) < 20:
                    scalar_reads.append(a4)
            elif (
                0x00010000 <= addr < 0x00040000
                or 0x20000000 <= addr < 0x20050000
                or 0xF0000000 <= addr < 0xFF000000
            ):
                if a4 not in scalar_reads and len(scalar_reads) < 24:
                    scalar_reads.append(a4)

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        try:
            for b in (p0, p1, p2, p3):
                self.mu.mem_write(b - 0x4000, self.tmpl_low1)
            self.mu.mem_write(self.low_lvl1 - 0x4000, self.tmpl_low2)
            self.mu.mem_write(self.low_lvl2 - 0x4000, self.tmpl_low3)
            self.mu.mem_write(self.low_leaf - 0x4000, self.zero_low_leaf)
            if vptr:
                self.mu.mem_write(p0, struct.pack("<I", vptr))
                self.mu.mem_write(self.low_lvl1, struct.pack("<I", vptr))
            self.mu.mem_write(self.sp_init, struct.pack("<8I", p2, p3, 0, 1, p0, p1, 0, 0))
            for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                self.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
            self.mu.reg_write(UC_ARM_REG_C13_C0_3, self.threads)
            self.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
            self.mu.reg_write(UC_ARM_REG_FPSCR, 0)
            self.mu.reg_write(UC_ARM_REG_R12, 0)
            for dr in lv3.VFP_D_REGS:
                self.mu.reg_write(dr, 0)
            self.mu.reg_write(UC_ARM_REG_R0, p0)
            self.mu.reg_write(UC_ARM_REG_R1, p1)
            self.mu.reg_write(UC_ARM_REG_R2, p2)
            self.mu.reg_write(UC_ARM_REG_R3, p3)
            self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
            self.mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)
            try:
                self.mu.emu_start(entry_va | 1, self.ret_base, count=150_000)
            except UcError:
                pass
        finally:
            self.mu.hook_del(hm)

        vals = [0, 1, 2, 3, 0xFF, 0xFFFFFFFF]
        for x in cmp_imms:
            if x not in vals:
                vals.append(x)

        runs: list[tuple[str, tuple[int, int, int, int], bytes, bool, list[tuple[int, int]]]] = [
            ("low_a", (p0, p1, p2, p3), self.zero_low_leaf, False, []),
            ("low_b", (p0 + 0x100, p1 + 0x100, p2 + 0x100, p3 + 0x100), self.zero_low_leaf, False, []),
            ("low_bss_a", (p0, p1, p2, p3), self.zero_low_leaf, True, []),
            ("low_bss_b", (p0 + 0x100, p1 + 0x100, p2 + 0x100, p3 + 0x100), self.leaf_one, True, []),
            ("null_r0", (0, p1, p2, p3), self.zero_low_leaf, False, []),
            ("null_r1", (p0, 0, p2, p3), self.zero_low_leaf, False, []),
            ("null_r2", (p0, p1, 0, p3), self.zero_low_leaf, False, []),
        ]
        for v in vals[:6]:
            runs.append((f"r0_{v:#x}", (v, p1, p2, p3), self.zero_low_leaf, True, []))
            runs.append((f"r1_{v:#x}", (p0, v, p2, p3), self.zero_low_leaf, True, []))
            runs.append((f"r2_{v:#x}", (p0, p1, v, p3), self.zero_low_leaf, True, []))
            runs.append((f"r3_{v:#x}", (p0, p1, p2, v), self.zero_low_leaf, True, []))
        for sa in scalar_reads[:20]:
            for v in vals[:4]:
                runs.append((f"m_{sa:#x}_{v:#x}", (p0, p1, p2, p3), self.zero_low_leaf, False, [(sa, v)]))

        self.reset_for_fn()
        tpcs: list[int] = []
        hk = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
            begin=entry_va,
            end=end_va,
        )
        clean_vis: set[int] = set()
        clean_edg: set[tuple[int, int]] = set()
        clean_names: list[str] = []
        clean_returns: list[int] = []
        receipt_items: list[list] = []
        try:
            for pname, (r0, r1, r2, r3), lf, pbss, mp in runs:
                self.stub_hits.clear()
                self.unhandled_ext_hits.clear()
                tpcs.clear()
                for b in (p0, p1, p2, p3):
                    self.mu.mem_write(b - 0x4000, self.tmpl_low1)
                self.mu.mem_write(self.low_lvl1 - 0x4000, self.tmpl_low2)
                self.mu.mem_write(self.low_lvl2 - 0x4000, self.tmpl_low3)
                self.mu.mem_write(self.low_leaf - 0x4000, lf)
                if vptr and 0x20000000 <= r0 < 0x20100000:
                    self.mu.mem_write(r0, struct.pack("<I", vptr))
                    self.mu.mem_write(self.low_lvl1, struct.pack("<I", vptr))
                saved: list[tuple[int, int]] = []
                if pbss:
                    for ba in zero_bss:
                        saved.append((ba, 0))
                        self.mu.mem_write(ba, struct.pack("<I", p3))
                for ma, mv in mp:
                    orig = struct.unpack("<I", self.mu.mem_read(ma, 4))[0]
                    if not (BASE <= (orig & ~1) < CODE_END):
                        saved.append((ma, orig))
                        self.mu.mem_write(ma, struct.pack("<I", mv & 0xFFFFFFFF))
                self.mu.mem_write(self.sp_init, struct.pack("<8I", p2, p3, 0, 1, p0, p1, 0, 0))
                for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                    self.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                self.mu.reg_write(UC_ARM_REG_C13_C0_3, self.threads)
                self.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                self.mu.reg_write(UC_ARM_REG_FPSCR, 0)
                self.mu.reg_write(UC_ARM_REG_R12, 0)
                for dr in lv3.VFP_D_REGS:
                    self.mu.reg_write(dr, 0)
                self.mu.reg_write(UC_ARM_REG_R0, r0)
                self.mu.reg_write(UC_ARM_REG_R1, r1)
                self.mu.reg_write(UC_ARM_REG_R2, r2)
                self.mu.reg_write(UC_ARM_REG_R3, r3)
                self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
                self.mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)
                try:
                    self.mu.emu_start(entry_va | 1, self.ret_base, count=180_000)
                except UcError:
                    for ma, orig in saved:
                        self.mu.mem_write(ma, struct.pack("<I", orig))
                    continue
                for ma, orig in saved:
                    self.mu.mem_write(ma, struct.pack("<I", orig))
                if (
                    self.mu.reg_read(UC_ARM_REG_PC) != self.ret_base
                    or self.mu.reg_read(UC_ARM_REG_SP) != self.sp_init
                    or self.stub_hits
                    or self.unhandled_ext_hits
                    or not all(self.mu.reg_read(cs_r) == (0x55AA0000 | cs_r) for cs_r in lv3.v2.CALLEE_SAVED_REGS)
                ):
                    continue
                ret_r0 = self.mu.reg_read(UC_ARM_REG_R0)
                clean_names.append(pname)
                clean_returns.append(ret_r0)
                clean_vis.update(tpcs)
                for a, b in zip(tpcs, tpcs[1:]):
                    clean_edg.add((a, b))
                receipt_items.append([pname, [r0, r1, r2, r3], ret_r0, len(tpcs)])
                if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
                    break
        finally:
            self.mu.hook_del(hk)

        if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
            grade = "SPEC_READY"
        elif len(clean_names) >= 2 and clean_vis:
            grade = "DECOMPILED_REPLAYED"
        else:
            grade = "DECOMPILED_CFG"
        digest = hashlib.sha256(
            json.dumps(
                {
                    "entry": f"{entry_va:#010x}",
                    "grade": grade,
                    "local_pcs": sorted(local_pcs),
                    "visited_pcs": sorted(clean_vis),
                    "runs": receipt_items[:8],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        return grade, clean_names[:8], clean_returns[:4], len(clean_vis), digest


def resolve_and_decode_v4(
    book: lv3.WitnessBookV3,
    va: int,
    size: int,
) -> tuple[int, dict, tuple[set[int], list[tuple[int, int]], list[int], list[int], int]] | None:
    res = book.resolve_and_decode(va, size)
    if res is not None:
        return res
    if va < lv3.HEADER_CODE_MIN or va in book.lit_halfwords:
        return None
    # Widen CFG instruction cap to 960 for larger witnessed functions
    res_base = book.base_book.resolve(va)
    if res_base is not None:
        entry_va, wit, _ = res_base
        cfg = lv3.v2.decode_local_cfg_v2(book.img, book.md_strict, entry_va, va + size, max_insns=960)
        if cfg is not None and va in cfg[0]:
            return entry_va, wit, cfg
    for d in range(0, lv3.MAX_SHRINKWRAP_OFFSET + 1, 2):
        cand = va - d
        if cand < lv3.HEADER_CODE_MIN or cand in book.lit_halfwords:
            continue
        if d > 0 and cand in book.index.rows:
            break
        wit = book.extra_witness.get(cand)
        bw_list = book.bw_sites.get(cand)
        if wit is None and not bw_list:
            continue
        cfg = lv3.v2.decode_local_cfg_v2(book.img, book.md_strict, cand, va + size, max_insns=960)
        if cfg is None or va not in cfg[0]:
            continue
        local_pcs = cfg[0]
        if wit is not None:
            out_w = dict(wit)
            if d > 0:
                out_w["prologue_offset"] = d
            return cand, out_w, cfg
        max_local_pc = max(local_pcs)
        ext_sites = [s for s in (bw_list or ()) if s not in local_pcs and (s < cand or s > max_local_pc)]
        if ext_sites:
            out_w = {"kind": "bw-branch", "site": f"{ext_sites[0]:#010x}", "external_bw_sites": len(ext_sites)}
            if d > 0:
                out_w["prologue_offset"] = d
            return cand, out_w, cfg
    return None


def examine_row(
    harness: LinkedHarnessV4,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    cited: list[int],
    va: int,
    upgrade_mode: bool = False,
) -> dict:
    size, region, origins = index.rows[va]
    row = {"va": f"{va:#010x}", "shard": index.shard(va), "index_size": size}
    if region != "code":
        row.update(status="rejected", reason="not-in-code")
        return row
    resolved = resolve_and_decode_v4(book, va, size)
    if resolved is None:
        reason = "literal-pool-or-header" if (va < lv3.HEADER_CODE_MIN or va in book.lit_halfwords) else "no-entry-witness-or-cfg"
        row.update(status="rejected", reason=reason)
        return row
    entry_va, witness, cfg = resolved
    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    last_pc = max(local_pcs)
    last_sz = next(book.md_strict.disasm(harness.img[last_pc - BASE:last_pc - BASE + 4], last_pc)).size
    if not upgrade_mode and leaf_specs._range_cited(cited, entry_va, last_pc + last_sz):
        row.update(status="rejected", reason="already-cited")
        return row

    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v4(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, cmp_imms
    )
    if upgrade_mode and grade != "SPEC_READY":
        row.update(status="rejected", reason="not-upgraded")
        return row

    frame_bytes, field_specs = decode_frame_and_fields(harness.img, book.md_strict, local_pcs)
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE:pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    if entry_va != va:
        row["entry_va"] = f"{entry_va:#010x}"
    final_state = "SPEC_READY" if grade == "SPEC_READY" else "DECOMPILED"
    row.update(
        status="upgraded" if upgrade_mode else ("proven" if final_state == "SPEC_READY" else "decompiled"),
        from_state="DECOMPILED" if upgrade_mode else "UNMAPPED",
        state=final_state,
        decode_mode=grade,
        origins=origins.split(","),
        body_insns=len(local_pcs),
        visited_insns=visited_cnt,
        cond_branches=branch_sites,
        frame_bytes=frame_bytes,
        field_accesses=field_specs,
        body_sha256=hashlib.sha256(body_bytes).hexdigest(),
        entry_witness=witness,
        direct_callees=[f"{c:#010x}" for c in callees],
        clean_profiles=clean_names,
        sample_returns=[f"{r:#010x}" for r in clean_returns],
        receipt_sha256=receipt_sha,
    )
    return row


def ledger_record(row: dict) -> dict:
    from_st = row.get("from_state", "UNMAPPED")
    grade = row["state"]
    role = ROLE_UPGRADE_SR if from_st == "DECOMPILED" else (ROLE_SPEC_READY if grade == "SPEC_READY" else ROLE_DECOMPILED)
    rec: dict = {
        "va": row["va"],
        "roles": {role: [EVIDENCE]},
        "shard": row["shard"],
        "from_state": from_st,
        "index_size": row["index_size"],
    }
    if row.get("entry_va") and row["entry_va"] != row["va"]:
        rec["entry_va"] = row["entry_va"]
    rec.update({
        "decode_mode": row["decode_mode"],
        "body_insns": row["body_insns"],
        "visited_insns": row["visited_insns"],
        "cond_branches": row["cond_branches"],
        "frame_bytes": row["frame_bytes"],
        "field_accesses": row["field_accesses"],
        "body_sha256": row["body_sha256"],
        "entry_witness": row["entry_witness"],
        "direct_callees": row["direct_callees"],
        "clean_profiles": row["clean_profiles"],
        "sample_returns": row["sample_returns"],
        "receipt_sha256": row["receipt_sha256"],
        "state": grade,
    })
    return rec


def check_ledger(
    records: list[dict],
    prior_unmapped_records: list[dict] | None = None,
    prior_decompiled_vas: set[int] | None = None,
) -> Counter:
    transitions: Counter = Counter()
    last = -1
    prior_vas: set[int] = set()
    for item in prior_unmapped_records or []:
        prior_vas.add(int(item["va"], 16))
        if item.get("entry_va"):
            prior_vas.add(int(item["entry_va"], 16))
    seen: set[int] = set()
    dec_set = prior_decompiled_vas or set()
    for rec in records:
        va = int(rec["va"], 16)
        if (va & 1) or va <= last:
            raise ValueError(f"{rec['va']}: addresses must be even, unique and ascending")
        last = va
        eff = int(rec.get("entry_va", rec["va"]), 16)
        if (eff & 1) or eff > va or (va - eff) > lv3.MAX_SHRINKWRAP_OFFSET:
            raise ValueError(f"{rec['va']}: invalid entry_va")
        if va in seen or eff in seen:
            raise ValueError(f"{rec['va']}: duplicate effective entry")
        seen.add(va)
        seen.add(eff)
        from_st = rec.get("from_state", "UNMAPPED")
        st = rec["state"]
        if from_st == "DECOMPILED":
            if st != "SPEC_READY" or rec["roles"] != {ROLE_UPGRADE_SR: [EVIDENCE]}:
                raise ValueError(f"{rec['va']}: invalid upgrade record")
            if dec_set and va not in dec_set:
                raise ValueError(f"{rec['va']}: upgrade VA not in prior DECOMPILED ledgers")
            if rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: upgrade requires 100% visited_insns and >=2 clean runs")
        else:
            if va in prior_vas or eff in prior_vas:
                raise ValueError(f"{rec['va']}: overlaps prior function ledger")
            if st == "SPEC_READY":
                if rec["roles"] != {ROLE_SPEC_READY: [EVIDENCE]}:
                    raise ValueError(f"{rec['va']}: invalid SPEC_READY role")
                if rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                    raise ValueError(f"{rec['va']}: SPEC_READY requires 100% visited_insns and >=2 clean runs")
            elif st == "DECOMPILED":
                if rec["roles"] != {ROLE_DECOMPILED: [EVIDENCE]}:
                    raise ValueError(f"{rec['va']}: invalid DECOMPILED role")
                if rec["body_insns"] <= 0:
                    raise ValueError(f"{rec['va']}: invalid body_insns")
            else:
                raise ValueError(f"{rec['va']}: invalid state {st}")
        if len(rec.get("receipt_sha256", "")) != 64:
            raise ValueError(f"{rec['va']}: malformed receipt_sha256")
        transitions[(rec["shard"], from_st, st)] += 1
    return transitions


_W: dict = {}


def _init_worker(tar_root_str: str, db_str: str, root_str: str, cited: list[int]) -> None:
    tar_root = Path(tar_root_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV4(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W["harness"] = harness
    _W["index"] = index
    _W["book"] = book
    _W["cited"] = cited


def _scan_task(item: tuple[int, bool]) -> dict:
    va, upg = item
    return examine_row(_W["harness"], _W["index"], _W["book"], _W["cited"], va, upgrade_mode=upg)


def _verify_task(rec: dict) -> tuple[str, dict]:
    va = int(rec["va"], 16)
    upg = rec.get("from_state") == "DECOMPILED"
    return rec["va"], examine_row(_W["harness"], _W["index"], _W["book"], [], va, upgrade_mode=upg)


def scan(
    tar_root: Path,
    database: Path,
    out_dir: Path,
    repo_root: Path,
    cited_rev: str,
    prior_paths: list[Path],
    upgrade_paths: list[Path],
    jobs: int = 8,
    shard_filter: str | None = "9R",
) -> dict:
    index = leaf_specs.Index(database)
    low, high = index.code[0]
    rev = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", cited_rev],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    texts = lv3.tracked_texts_excluding_ledgers(repo_root, rev)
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

    tasks: list[tuple[int, bool]] = [
        (va, False)
        for va in sorted(index.rows)
        if va not in prior_vas and (shard_filter is None or index.shard(va) == shard_filter)
    ]
    upgrade_vas: set[int] = set()
    for p in upgrade_paths:
        if Path(p).is_file():
            for rec in leaf_specs.read_ledger(Path(p)):
                if rec.get("state") == "DECOMPILED":
                    v = int(rec["va"], 16)
                    if shard_filter is None or rec.get("shard") == shard_filter:
                        upgrade_vas.add(v)
    for v in sorted(upgrade_vas):
        tasks.append((v, True))

    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), str(repo_root), cited),
    ) as pool:
        rows = list(pool.map(_scan_task, tasks, chunksize=48))
    reasons = Counter(r.get("reason", r["status"]) for r in rows)
    payload = {
        "schema_version": 4,
        "avcam_sha256": lv3.v2.AVCAM_SHA256,
        "cited_revision": rev,
        "examined": len(rows),
        "summary": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "linked_v4_scan.json"
    out_path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(f"examined {len(rows)} rows -> {out_path}")
    for k, cnt in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {cnt:6d}  {k}")
    return payload


def select(
    scan_path: Path,
    count: int,
    status_filter: str = "proven",
    shard_filter: str | None = "9R",
    exclude: frozenset[int] = frozenset(),
) -> list[dict]:
    payload = json.loads(Path(scan_path).read_text(encoding="utf-8"))
    pool_rows = [
        r for r in payload["rows"]
        if r["status"] == status_filter
        and (shard_filter is None or r["shard"] == shard_filter)
        and int(r["va"], 16) not in exclude
        and (status_filter == "upgraded" or int(r.get("entry_va", r["va"]), 16) not in exclude)
    ]
    pool_rows.sort(key=lambda r: hashlib.sha256(r["va"].encode()).hexdigest())
    chosen: list[dict] = []
    used = set(exclude)
    for r in pool_rows:
        if len(chosen) >= count:
            break
        va_i = int(r["va"], 16)
        ent_i = int(r.get("entry_va", r["va"]), 16)
        if va_i in used or (status_filter != "upgraded" and ent_i in used):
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
    repo_root: Path = Path("."),
    jobs: int = 8,
) -> Counter:
    all_records: list[dict] = []
    per_file: list[list[dict]] = []
    for p in ledger_paths:
        recs = leaf_specs.read_ledger(p)
        per_file.append(recs)
        all_records.extend(recs)
    all_records.sort(key=lambda r: int(r["va"], 16))

    prior_unmapped: list[dict] = []
    prior_dec_vas: set[int] = set()
    for p in prior_paths:
        for rec in leaf_specs.read_ledger(p):
            if rec.get("state") == "DECOMPILED":
                prior_dec_vas.add(int(rec["va"], 16))
            prior_unmapped.append(rec)
    transitions = check_ledger(all_records, prior_unmapped, prior_dec_vas)

    bad = 0
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), str(repo_root), []),
    ) as pool:
        for recs in per_file:
            results = dict(pool.map(_verify_task, recs, chunksize=32))
            for rec in recs:
                fresh = results[rec["va"]]
                if fresh["status"] not in ("proven", "decompiled", "upgraded"):
                    print(f"{rec['va']}: failed fresh replay ({fresh})")
                    bad += 1
                    continue
                fresh_rec = ledger_record(fresh)
                diffs = [k for k in rec if rec.get(k) != fresh_rec.get(k)]
                if diffs:
                    print(f"{rec['va']}: ledger differs in {', '.join(diffs)}")
                    bad += 1
    if bad:
        raise SystemExit(f"verification failed on {bad}/{len(all_records)} rows")
    print(f"verified {len(all_records)} linked_v4 ledger rows: {dict(transitions)}")
    return transitions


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
    p_scan.add_argument("--upgrade-from", type=Path, nargs="*", default=[])
    p_scan.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))
    p_scan.add_argument("--shard", default="9R")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("tar_root", type=Path)
    p_ver.add_argument("database", type=Path)
    p_ver.add_argument("ledgers", type=Path, nargs="+")
    p_ver.add_argument("--root", type=Path, default=Path("."))
    p_ver.add_argument("--prior", type=Path, nargs="*", default=[])
    p_ver.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))

    args = ap.parse_args(argv)
    if args.cmd == "scan":
        scan(
            args.tar_root,
            args.database,
            args.out,
            args.root,
            args.cited_rev,
            args.prior,
            args.upgrade_from,
            args.jobs,
            args.shard,
        )
        return 0
    if args.cmd == "verify":
        verify(args.tar_root, args.database, args.ledgers, args.prior, args.root, args.jobs)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
