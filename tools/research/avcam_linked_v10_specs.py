"""Linked Unicorn Function Scale Engine v10 — Uncached 0x7xxxxxxx MMIO, Dual-Pool (0x644071a8 + 0x644089e8), 48-KiB Wide Objects, Iterator/Container Modes, 6-Deep Greedy Concolic & Non-Pool UNMAPPED Closure (E7047).

Extends ``LinkedHarnessV9`` (``E7043``) across all Shard ``9R`` functions outside
Slot 4's active VA band ``[0x63aa0000, 0x63c40000)`` with eight concrete
firmware runtime contracts (``stub_hits == []``, ``unhandled_ext_hits == []``):

1. **Uncached MMIO aperture ``0x70000000..0x80000000``** (``arch_phys_to_noncache``
   ``0xFxxxxxxx -> 0x7xxxxxxx``) mapped, dirty-page tracked, and ``on_mr`` probed.
2. **Both Sony C++ ref-counted ``Pool`` singletons** initialized via genuine
   ``0x63bcacec(0x644071a8, 0x20800000, 0x80000)`` and
   ``0x63bcacec(0x644089e8, 0x20880000, 0x80000)``, with OOM toggle.
3. **``64-KiB`` (``[-16 KiB .. +48 KiB)``) wide object partitions** (``p0..p3 +
   0x4000..0xc000`` populated for wide ``CamCore``/``SDF`` offsets ``+0x4288``,
   ``+0x6600..+0x6800``) + **two-hop ``.bss`` discovery**.
4. **Small-count ``(low_lvl1, 1)`` / ``(1, low_lvl1)`` linear container modes**
   and **two-hop ``low_lvl1`` byte-``1`` mode** (``0x01010101``).
5. **Valid async UIPC registration ``osal_reg_msg_queue_cb(q, cb, 16, 0)``** +
   enqueued message delivery for ``osal_rcv_msg_tmo`` consumers.
6. **C++ ``[first, last)`` iterator-range & pointer-equality profiles**
   (``r0 == r1``, ``r1 == r2``, ``r2 == r1 + 4/8/16``, plus ``r3`` scalar sweeps
   and bitwise ``OR`` / bit-index constants).
7. **6-deep greedy concolic branch-flipping hill-climber** across ``own_reads``
   and ``r0..r3`` starting from the highest-coverage frontier seeds.
8. **Literal-pool-exact ``UNMAPPED`` ``push``-prologue closure** (excluding real
   ``[PC, #imm]`` literal-pool words while bypassing coincidental 16-bit
   ``lit_halfwords`` hash collisions up to ``2,048`` instructions) and
   collection of all non-Slot-4 ``DECOMPILED`` ledgers.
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
import sys

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0

try:
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v2_specs as lv2
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_linked_v6_specs as lv6
    from tools.research import avcam_linked_v8_specs as lv8
    from tools.research import avcam_linked_v9_specs as lv9
    from tools.research import avcam_s9r_tag_v3_specs as tv3
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v2_specs as lv2
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_linked_v6_specs as lv6
    from tools.research import avcam_linked_v8_specs as lv8
    from tools.research import avcam_linked_v9_specs as lv9
    from tools.research import avcam_s9r_tag_v3_specs as tv3

BASE = lv9.BASE
CODE_END = lv9.CODE_END
EVIDENCE = "E7047"
ROLE_SPEC_READY = "linked_v10"
ROLE_UPGRADE_SR = "linked_v10_upgrade"
ROLE_DECOMPILED = "linked_v10_decompiled"

POOL2_SINGLETON_VA = 0x644089E8
POOL2_ARENA_VA = 0x20880000
POOL2_ARENA_SZ = 0x80000
VT_ITA_DEREF4 = 0x20325100
VT_ITA_NEG1 = 0x20325900
AVCAM_LDR_R0_R0_4_BX = 0x63C15E4A | 1
AVCAM_RET_NEG1_BX = 0x6367439E | 1
TRUE_TEXT_END = 0x63DC7280


def compute_literal_pool_vas(img: bytes) -> set[int]:
    """Return every exact halfword VA inside ``LDR [PC]`` / ``LDR.W [PC]`` / ``VLDR [PC]`` literal pools."""
    lit_vas: set[int] = set()
    off = 0
    limit = (CODE_END - BASE) - 4
    while off < limit:
        va = BASE + off
        hw0 = struct.unpack_from("<H", img, off)[0]
        if (hw0 & 0xF800) == 0x4800:
            pva = ((va + 4) & ~3) + (hw0 & 0xFF) * 4
            if BASE <= pva < CODE_END:
                lit_vas.add(pva)
                lit_vas.add(pva + 2)
            off += 2
            continue
        if hw0 in (0xF8DF, 0xF85F):
            hw1 = struct.unpack_from("<H", img, off + 2)[0]
            imm = (hw1 & 0xFFF) if (hw0 & 0x0080) else -(hw1 & 0xFFF)
            pva = ((va + 4) & ~3) + imm
            if BASE <= pva < CODE_END:
                lit_vas.add(pva)
                lit_vas.add(pva + 2)
            off += 4
            continue
        if hw0 in (0xED9F, 0xEDDF, 0xED1F, 0xED5F):
            hw1 = struct.unpack_from("<H", img, off + 2)[0]
            if (hw1 & 0x0E00) in (0x0A00, 0x0B00):
                imm = (hw1 & 0xFF) * 4
                if not (hw0 & 0x0080):
                    imm = -imm
                pva = ((va + 4) & ~3) + imm
                if BASE <= pva < CODE_END:
                    lit_vas.update((pva, pva + 2))
                    if (hw1 & 0x0F00) == 0x0B00:
                        lit_vas.update((pva + 4, pva + 6))
            off += 4
            continue
        off += 4 if ((hw0 & 0xE000) == 0xE000 and (hw0 & 0x1800) != 0) else 2
    return lit_vas


def extract_rich_constants_v10(img: bytes, md, local_pcs: set[int]) -> list[int]:
    """Combine ``v9`` pairwise sums/diffs with PC-relative scalar literals, bitwise ORs, and bit indices."""
    vals = list(lv9.extract_rich_constants_v9(img, md, local_pcs))
    small = [v for v in vals if 0 < v < 0x10000]
    for pc in sorted(local_pcs):
        dl = list(md.disasm(img[pc - BASE : pc - BASE + 4], pc, count=1))
        if not dl:
            continue
        ins = dl[0]
        if ins.mnemonic in ("ldr", "ldr.w") and "[pc," in ins.op_str and len(ins.operands) >= 2:
            disp = ins.operands[1].mem.disp
            lva = ((ins.address + 4) & ~3) + disp
            if BASE <= lva <= BASE + len(img) - 4:
                w = struct.unpack_from("<I", img, lva - BASE)[0]
                if not (BASE <= (w & ~1) < 0x65000000) and w not in vals and len(vals) < 36:
                    vals.append(w)
                    if 0 < w < 0x10000:
                        small.append(w)
    for i, a in enumerate(small[:8]):
        for b in small[i + 1 : 8]:
            comb = (a | b) & 0xFFFFFFFF
            if comb not in vals and len(vals) < 42:
                vals.append(comb)
        if (a & (a - 1)) == 0 and a > 0:
            bidx = a.bit_length() - 1
            if bidx not in vals and len(vals) < 44:
                vals.append(bidx)
    return vals


class LinkedHarnessV10(lv9.LinkedHarnessV9):
    """Uncached 0x7xxxxxxx MMIO + Dual-Pool x2 + 48-KiB wide objects + 6-deep greedy concolic VM."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        mapped = {b for b, _e, _p in self.mu.mem_regions()}
        if 0x70000000 not in mapped:
            self.mu.mem_map(0x70000000, 0x10000000)

        def _on_mmio7_write(_u, _acc, addr: int, size: int, _val: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(size, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_pages.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_mmio7_write, begin=0x70000000, end=0x7FFFFFFF)

        # Also run std::locale::_S_initialize_once (0x63aa2cec) into rw_snap:
        tp_boot: list[int] = []
        self._run_v8(0x63AA2CEC, None, (0, 0, 0, 0), self.zero_low4, False, False, [], [], tp_boot, step_cap=200_000)
        self.rw_snap = bytes(self.mu.mem_read(CODE_END, len(self.rw_snap)))
        self.mu.mem_write(CODE_END | 0x80000000, self.rw_snap)

        # Initialize second Sony C++ ref-counted Pool singleton 0x644089e8 @ 0x20880000:
        self.pool2_desc_s0 = bytes(self.mu.mem_read(POOL2_SINGLETON_VA, 0x100))
        self._run_v8(
            0x63BCACEC, None, (POOL2_SINGLETON_VA, POOL2_ARENA_VA, POOL2_ARENA_SZ, 0),
            self.zero_low4, False, False, [], [], tp_boot, step_cap=200_000,
        )
        self.pool2_desc_s1 = bytes(self.mu.mem_read(POOL2_SINGLETON_VA, 0x100))
        self.pool2_arena_s1 = bytes(self.mu.mem_read(POOL2_ARENA_VA, 0x38000))
        self.mu.mem_write(POOL2_SINGLETON_VA, self.pool2_desc_s0)
        self.dirty_pages.clear()
        self.dirty_exec_pages.clear()

        # Precompute 32-KiB wide sub-object extension (+0x4000..+0xc000), VT_ITA_DEREF4, VT_ITA_NEG1, and p3_nz:
        self.p3_nz = self.p3 + 0x1104  # 0x20041104: 4-byte-aligned with all 4 bytes nonzero!
        self.wide48_ext = struct.pack("<I", self.lvl1) * 0x2000
        self.ita_deref4_page = (
            b"\x00" * 0xF4
            + struct.pack("<3I", 0, 0, lv9.TINFO_OBJ)
            + struct.pack("<I", AVCAM_LDR_R0_R0_4_BX) * 384
        )
        self.ita_neg1_page = (
            b"\x00" * 0xF4
            + struct.pack("<3I", 0, 0, lv9.TINFO_OBJ)
            + struct.pack("<I", AVCAM_RET_NEG1_BX) * 384
        )
        self.cb_ret0_struct = struct.pack("<I", lv8.AVCAM_RET0_BX) * 64
        self.cb_ret1_struct = struct.pack("<I", self.avcam_ret1_cb) * 64
        self.lit_pool_vas = compute_literal_pool_vas(self.img)

    def _write_itanium_vtables(self) -> None:
        super()._write_itanium_vtables()
        self.mu.mem_write(VT_ITA_DEREF4 - 0x100, self.ita_deref4_page)
        self.mu.mem_write(VT_ITA_NEG1 - 0x100, self.ita_neg1_page)

    def _set_pool_enabled(self, enabled: bool) -> None:
        super()._set_pool_enabled(enabled)
        if enabled:
            self.mu.mem_write(POOL2_SINGLETON_VA, self.pool2_desc_s1)
            self.mu.mem_write(POOL2_ARENA_VA, self.pool2_arena_s1)
        else:
            self.mu.mem_write(POOL2_SINGLETON_VA, self.pool2_desc_s0)

    def _reg_both_queues_v10(self, qlist: list[int], cb_fn: int, enqueue_msg: bool = False) -> None:
        self._reg_both_queues(qlist, cb_fn)
        if "osal_reg_msg_queue_cb" in self.uipc_fns:
            for q in qlist[:10]:
                try:
                    self._call_arm(self.uipc_fns["osal_reg_msg_queue_cb"], q, cb_fn, 16, 0)
                except UcError:
                    pass
                if enqueue_msg and "osal_valloc_msg_wait" in self.uipc_fns and "osal_snd_msg" in self.uipc_fns:
                    slot = self.priv + 0x72000
                    try:
                        self.mu.mem_write(slot, b"\x00" * 16)
                        self._call_arm(self.uipc_fns["osal_valloc_msg_wait"], q, slot, 0x40, 0)
                        mp = struct.unpack_from("<I", bytes(self.mu.mem_read(slot, 4)), 0)[0]
                        if mp:
                            self.mu.mem_write(mp, struct.pack("<4I", 1, 0, 0, 0))
                            self._call_arm(self.uipc_fns["osal_snd_msg"], q, mp, 0, 0)
                    except UcError:
                        pass

    def _run_v10(
        self,
        entry_va: int,
        poly_vt: int | None,
        regs: tuple[int, int, int, int],
        leaf_buf: bytes,
        pbss: bool,
        trace_on: bool,
        zero_bss: list[int],
        bpatches: list[tuple[int, int, int]],
        tpcs: list[int],
        zero_structs: bool = False,
        ops_mode: int = 0,
        ios_mode: bool = False,
        pool_on: bool = False,
        wide48: bool = True,
        cont_mode: int = 0,
        step_cap: int = 35_000,
    ) -> int | None:
        self._write_itanium_vtables()
        self._set_pool_enabled(pool_on)
        extra_bp = list(bpatches)
        if ios_mode:
            for b in (self.p0, self.p1, self.p2, self.p3):
                extra_bp.extend([(b + 4, 4, 6), (b + 8, 4, 0), (b + 12, 4, 2), (b + 16, 4, 0)])
        if ops_mode == 1:
            for off in range(0, 0x100, 4):
                extra_bp.append((self.low_lvl1 + off, 4, lv8.AVCAM_RET0_BX))
                extra_bp.append((self.lvl1 + off, 4, lv8.AVCAM_RET0_BX))
        elif ops_mode == 2:
            for off in range(0, 0x100, 4):
                extra_bp.append((self.low_lvl1 + off, 4, self.avcam_ret1_cb))
                extra_bp.append((self.lvl1 + off, 4, self.avcam_ret1_cb))
        if cont_mode == 1:
            for b in (self.p0, self.p1, self.p2, self.p3):
                for off in range(8, 0x88, 8):
                    extra_bp.extend([(b + off, 4, self.low_lvl1), (b + off + 4, 4, 1)])
        elif cont_mode == 2:
            for b in (self.p0, self.p1, self.p2, self.p3):
                for off in range(8, 0x88, 8):
                    extra_bp.extend([(b + off, 4, 1), (b + off + 4, 4, self.low_lvl1)])
        elif cont_mode == 3:
            for off in range(4, 0x84, 4):
                extra_bp.append((self.low_lvl1 + off, 4, 0x01010101))
                extra_bp.append((self.lvl1 + off, 4, 0x01010101))
        elif cont_mode == 4:
            for b in (self.p0, self.p1, self.p2, self.p3):
                for off in range(0, 0x80, 4):
                    extra_bp.append((b + off, 4, lv8.AVCAM_RET0_BX))
        elif cont_mode == 5:
            for b in (self.p0, self.p1, self.p2, self.p3):
                for off in range(0, 0x80, 4):
                    extra_bp.append((b + off, 4, self.avcam_ret1_cb))
        if poly_vt == VT_ITA_DEREF4:
            for b in (self.p0, self.p1, self.p2, self.p3, self.p3_nz, self.lvl1):
                extra_bp.append((b + 4, 4, self.low_lvl1))
        if poly_vt is not None and not zero_structs:
            extra_bp.append((self.p3_nz, 4, poly_vt))
        if pbss and zero_bss:
            # Override zero_bss with all-byte-nonzero aligned struct pointer p3_nz (0x20041104):
            for ba in zero_bss:
                extra_bp.append((ba, 4, self.p3_nz))
        try:
            if wide48 and not zero_structs:
                for b in (self.p0, self.p1, self.p2, self.p3):
                    self.mu.mem_write(b + 0x4000, self.wide48_ext)
            return self._run_v8(
                entry_va, poly_vt, regs, leaf_buf, pbss, trace_on, zero_bss, extra_bp, tpcs,
                zero_structs=zero_structs, step_cap=step_cap,
            )
        finally:
            if wide48 and not zero_structs:
                z32 = b"\x00" * 0x8000
                for b in (self.p0, self.p1, self.p2, self.p3):
                    self.mu.mem_write(b + 0x4000, z32)
            if pool_on:
                self._set_pool_enabled(False)

    def replay_v10(
        self,
        md,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges_raw: list[tuple[int, int]],
        cmp_imms_base: list[int],
    ) -> tuple[str, list[str], list[int], int, str]:
        dead_edges = tv3.find_unsatisfiable_partition_edges(self.img, md, local_pcs, req_edges_raw)
        req_edges = [e for e in req_edges_raw if e not in dead_edges]
        end_bound = max(end_va, max(local_pcs) + 4)

        own_vptr = lv4.resolve_vptr_v4(self.img, witness)
        p0, p1, p2, p3 = self.p0, self.p1, self.p2, self.p3

        seen_ids: list[int] = []
        seen_flgs: list[int] = []
        seen_sems: list[int] = []
        uses_pool = [False]
        zero_bss: list[int] = []
        own_reads: list[tuple[int, int]] = []
        callee_reads: list[tuple[int, int]] = []
        live_mr_on = [True]

        def mem_reads_merged() -> list[tuple[int, int]]:
            out = list(own_reads)
            for item in callee_reads:
                if item not in out:
                    out.append(item)
            return out

        def on_mr(u, _acc, addr: int, rsz: int, _v: int, _d: object) -> None:
            if not live_mr_on[0] or rsz not in (1, 2, 4):
                return
            pc_mr = u.reg_read(UC_ARM_REG_PC)
            is_own = entry_va <= pc_mr < end_bound
            if not is_own and lv5._in_logger(pc_mr):
                return
            a4 = addr & ~3
            if CODE_END <= addr <= 0x64FFFFC0:
                w = struct.unpack("<I", u.mem_read(a4, 4))[0]
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 32:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END):
                    if is_own and (addr, rsz) not in own_reads and len(own_reads) < 40:
                        own_reads.append((addr, rsz))
                    elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 24:
                        callee_reads.append((addr, rsz))
            elif (
                0x00010000 <= addr < 0x00060000
                or 0x20000000 <= addr < 0x20090000
                or 0x70000000 <= addr < 0x80000000
                or 0xF0000000 <= addr < 0xFF000000
                or self._in_kmod_or_preset(addr)
            ):
                if is_own and (addr, rsz) not in own_reads and len(own_reads) < 40:
                    own_reads.append((addr, rsz))
                elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 24:
                    callee_reads.append((addr, rsz))

        def on_q(u, a: int, _s: int, _d: object) -> None:
            if a in self.watch_uipc_all and len(seen_ids) < 16:
                qv = u.reg_read(UC_ARM_REG_R0)
                if 0 < (qv & 0xFFFF) < 0x8000 and qv not in seen_ids:
                    seen_ids.append(qv)

        def on_rtos(u, a: int, _s: int, _d: object) -> None:
            if a in lv8.UITRON_FLG_WRAPPERS and len(seen_flgs) < 6:
                fid = u.reg_read(UC_ARM_REG_R0)
                if 0 < fid <= 255 and fid not in seen_flgs:
                    seen_flgs.append(fid)
            elif a in lv8.UITRON_SEM_WRAPPERS and len(seen_sems) < 6:
                sid = u.reg_read(UC_ARM_REG_R0)
                if 0 < sid <= 255 and sid not in seen_sems:
                    seen_sems.append(sid)

        def on_pool(_u, _a: int, _s: int, _d: object) -> None:
            uses_pool[0] = True

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        hq = self.mu.hook_add(UC_HOOK_CODE, on_q, begin=0x00100000, end=0x00108000)
        hr = self.mu.hook_add(UC_HOOK_CODE, on_rtos, begin=0x635DCE00, end=0x635DD000)
        hp = self.mu.hook_add(UC_HOOK_CODE, on_pool, begin=0x63BCACE0, end=0x63BCAE40)
        dummy: list[int] = []
        try:
            self.set_uipc_mode(False)
            self._run_v10(entry_va, own_vptr, (p0, p1, p2, p3), self.zero_low4, False, False, [], [], dummy, pool_on=True, step_cap=20_000)
            self._run_v10(entry_va, None, (p0, p1, p2, p3), self.zero_low4, False, False, [], [], dummy, pool_on=False, step_cap=20_000)
            # Two-hop .bss discovery pass:
            self.set_uipc_mode(True)
            hop1_bss = list(zero_bss)
            self._run_v10(entry_va, lv9.VT_ITA_BX, (p0, p1, p2, p3), self.zero_low4, True, True, hop1_bss, [], dummy, pool_on=True, step_cap=20_000)
            if len(zero_bss) > len(hop1_bss):
                self._run_v10(entry_va, lv9.VT_ITA_BX, (p0, p1, p2, p3), self.one_low4, True, True, list(zero_bss), [], dummy, pool_on=True, step_cap=20_000)
        finally:
            self.mu.hook_del(hr)

        rich_imms = extract_rich_constants_v10(self.img, md, local_pcs)
        vals: list[int] = []
        for x in [*cmp_imms_base, *rich_imms, 0, 1, 2, 3, 4, 0xFF, 0xFFFF, 0xFFFFFFFF]:
            if x not in vals:
                vals.append(x)
        vals_mem = [*vals[:18]]
        for cb_fn in (self.avcam_ret0_cb, self.avcam_ret1_cb):
            if cb_fn not in vals_mem:
                vals_mem.append(cb_fn)

        tpcs: list[int] = []
        hk = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
            begin=entry_va,
            end=end_bound,
        )
        clean_vis: set[int] = set()
        clean_edg: set[tuple[int, int]] = set()
        clean_names: list[str] = []
        clean_returns: list[int] = []
        receipt_items: list[list] = []
        frontier_seeds: list[tuple[int, int | None, bool, bool, tuple[int, int, int, int], bytes, bool, bool, bool, bool, int, list[tuple[int, int, int]]]] = []
        timeouts = [0]

        def run_bounded(
            vt: int | None,
            regs: tuple[int, int, int, int],
            lf: bytes,
            pbss: bool,
            trc: bool,
            bp: list[tuple[int, int, int]],
            zs: bool = False,
            ops_m: int = 0,
            ios_m: bool = False,
            pl_on: bool = False,
            cont_m: int = 0,
            zb_override: list[int] | None = None,
            cap: int = 16_000,
        ) -> int | None:
            if timeouts[0] >= 4:
                return None
            zb_use = zero_bss if zb_override is None else zb_override
            rv = self._run_v10(
                entry_va, vt, regs, lf, pbss, trc, zb_use, bp, tpcs,
                zero_structs=zs, ops_mode=ops_m, ios_mode=ios_m, pool_on=pl_on, cont_mode=cont_m, step_cap=cap,
            )
            if rv is None and self.mu.reg_read(UC_ARM_REG_PC) != self.ret_base and not self.stub_hits and not self.unhandled_ext_hits:
                pc_now = self.mu.reg_read(UC_ARM_REG_PC)
                if BASE <= pc_now < CODE_END or 0x00100000 <= pc_now < 0x00950000:
                    timeouts[0] += 1
            return rv

        def rec_run(
            pname: str,
            vt: int | None,
            init_m: bool,
            reg_q: bool,
            regs: tuple[int, int, int, int],
            lf: bytes,
            pbss: bool,
            trc: bool,
            zs: bool,
            pl_on: bool,
            cont_m: int,
            bp: list[tuple[int, int, int]],
            ret_r0: int | None,
        ) -> bool:
            if ret_r0 is None:
                return False
            prev_v, prev_e = len(clean_vis), len(clean_edg)
            clean_names.append(pname)
            clean_returns.append(ret_r0)
            clean_vis.update(tpcs)
            for a, b in zip(tpcs, tpcs[1:]):
                clean_edg.add((a, b))
            receipt_items.append([pname, list(regs), ret_r0, len(tpcs)])
            if (len(clean_vis) > prev_v or len(clean_edg) > prev_e) and len(frontier_seeds) < 8:
                frontier_seeds.append((len(set(tpcs)), vt, init_m, reg_q, regs, lf, pbss, trc, zs, pl_on, cont_m, bp))
            return len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)

        vts: list[int | None] = []
        for cand_vt in (own_vptr, None, lv9.VT_ITA_BX, lv9.VT_ITA_RET0, lv9.VT_ITA_RET1, VT_ITA_NEG1, VT_ITA_DEREF4):
            if cand_vt not in vts:
                vts.append(cand_vt)
        cli_argv_one = [(p1 + 4, 4, p1 + 0x40), (p1 + 8, 4, p1 + 0x40), (p1 + 12, 4, p1 + 0x40), (p1 + 0x40, 4, 0x00000031)]

        try:
            done = False
            # Breadth-first fast pass across ALL vts (including RET0, RET1, DEREF4, and callback-structs) before deep sweeps!
            self.set_uipc_mode(False)
            for b_i, b_vt in enumerate(vts):
                if done:
                    break
                timeouts[0] = 0
                fast_runs = [
                    (f"bf{b_i}_s0", (p0, p1, p2, p3), self.zero_low4, False, False, False, 0, []),
                    (f"bf{b_i}_pb", (p0, p1, p2, p3), self.zero_low4, True, True, False, 0, []),
                    (f"bf{b_i}_1s", (p0, p1, p2, p3), self.one_low4, True, True, True, 0, []),
                ]
                for c_imm in cmp_imms_base[:3]:
                    fast_runs.append((f"bf{b_i}_r1_{c_imm:#x}", (p0, c_imm, p2, p3), self.zero_low4, True, False, False, 0, []))
                    fast_runs.append((f"bf{b_i}_r2_{c_imm:#x}", (p0, p1, c_imm, p3), self.zero_low4, True, False, False, 0, []))
                if b_vt is None:
                    fast_runs.extend([
                        (f"bf{b_i}_cb0", (p0, p1, p2, p3), self.zero_low4, True, False, False, 4, []),
                        (f"bf{b_i}_cb1", (p0, p1, p2, p3), self.one_low4, True, True, False, 5, []),
                    ])
                for pname, regs, lf, pbss, trc, pl_on, cm, bp in fast_runs:
                    if timeouts[0] >= 2:
                        break
                    rv = run_bounded(b_vt, regs, lf, pbss, trc, bp, pl_on=pl_on, cont_m=cm, cap=18_000)
                    if rec_run(pname, b_vt, False, False, regs, lf, pbss, trc, False, pl_on, cm, bp, rv):
                        done = True
                        break

            for vt_i, vt in enumerate(vts[:5]):
                if done:
                    break
                timeouts[0] = 0

                # Phase A1: State 0 + wide48 + container modes + two-hop lvl1 byte-1 + Dual-Pool
                self.set_uipc_mode(False)
                a1_profiles = [
                    (f"v{vt_i}_s0a", (p0, p1, p2, p3), self.zero_low4, False, False, False, 0, False, False, 0, []),
                    (f"v{vt_i}_s0b", (p0, p1, p2, p3), self.zero_low4, True, False, False, 0, False, False, 0, []),
                    (f"v{vt_i}_s0t", (p0, p1, p2, p3), self.one_low4, True, True, False, 0, False, True, 0, []),
                    (f"v{vt_i}_u16", (p0, p1, p2, p3), self.u16_ones_low4, True, True, False, 0, False, False, 0, []),
                    (f"v{vt_i}_b1", (p0, p1, p2, p3), self.bytes1_low4, True, True, False, 0, False, False, 0, []),
                    (f"v{vt_i}_s0z", (p0, p1, p2, p3), self.zero_low4, False, False, True, 0, False, False, 0, []),
                    (f"v{vt_i}_c1", (p0, p1, p2, p3), self.zero_low4, True, False, False, 0, False, False, 1, []),
                    (f"v{vt_i}_c2", (p0, p1, p2, p3), self.zero_low4, True, False, False, 0, False, False, 2, []),
                    (f"v{vt_i}_l1b", (p0, p1, p2, p3), self.zero_low4, True, True, False, 0, False, False, 3, []),
                ]
                if vt is None:
                    a1_profiles.extend([
                        (f"v{vt_i}_ops0", (p0, p1, p2, p3), self.zero_low4, True, False, False, 1, False, False, 0, []),
                        (f"v{vt_i}_ops1", (p0, p1, p2, p3), self.bytes1_low4, True, True, False, 2, False, False, 0, []),
                        (f"v{vt_i}_ios", (p0, p1, p2, p3), self.zero_low4, True, False, False, 0, True, True, 0, []),
                    ])
                for pname, regs, lf, pbss, trc, zs, ops_m, ios_m, pl_on, cont_m, bp in a1_profiles:
                    rv = run_bounded(vt, regs, lf, pbss, trc, bp, zs=zs, ops_m=ops_m, ios_m=ios_m, pl_on=pl_on, cont_m=cont_m)
                    if rec_run(pname, vt, False, False, regs, lf, pbss, trc, zs, pl_on, cont_m, bp, rv):
                        done = True
                        break
                if done or timeouts[0] >= 8:
                    break

                if uses_pool[0]:
                    for pl_val in (False, True):
                        for pb_val in (False, True):
                            rv_pl = run_bounded(vt, (p0, p1, p2, p3), self.zero_low4, pb_val, True, [], pl_on=pl_val)
                            if rec_run(f"v{vt_i}_pl{int(pl_val)}_b{int(pb_val)}", vt, False, False, (p0, p1, p2, p3), self.zero_low4, pb_val, True, False, pl_val, 0, [], rv_pl):
                                done = True
                                break
                        if done:
                            break
                    if done:
                        break

                if len(zero_bss) >= 2:
                    for sk_i in range(min(len(zero_bss), 6)):
                        zb_sub = [z for idx_z, z in enumerate(zero_bss) if idx_z != sk_i]
                        rv_sk = run_bounded(vt, (p0, p1, p2, p3), self.zero_low4, True, True, [], pl_on=uses_pool[0], zb_override=zb_sub)
                        if rec_run(f"v{vt_i}_bsk{sk_i}", vt, False, False, (p0, p1, p2, p3), self.zero_low4, True, True, False, uses_pool[0], 0, [], rv_sk):
                            done = True
                            break
                    if done:
                        break

                # Phase A2: Null / C++ iterator [first, last) / pointer-equality / 2D grids
                if vt_i <= 1:
                    grid_runs = [
                        (f"v{vt_i}_n0", (0, p1, p2, p3), self.zero_low4, False, False, []),
                        (f"v{vt_i}_n1", (p0, 0, p2, p3), self.zero_low4, False, False, []),
                        (f"v{vt_i}_n2", (p0, p1, 0, p3), self.zero_low4, False, False, []),
                        (f"v{vt_i}_n3", (p0, p1, p2, 0), self.zero_low4, False, False, []),
                        (f"v{vt_i}_eq01", (p0, p0, p2, p3), self.zero_low4, True, False, []),
                        (f"v{vt_i}_it01_4", (p0, p0 + 4, p2, p3), self.zero_low4, True, False, []),
                        (f"v{vt_i}_it01_8", (p0, p0 + 8, p2, p3), self.zero_low4, True, False, []),
                        (f"v{vt_i}_eq12", (p0, p1, p1, p3), self.zero_low4, True, False, []),
                        (f"v{vt_i}_it12_4", (p0, p1, p1 + 4, p3), self.zero_low4, True, False, []),
                        (f"v{vt_i}_it12_8", (p0, p1, p1 + 8, p3), self.zero_low4, True, False, []),
                        (f"v{vt_i}_it12_16", (p0, p1, p1 + 16, p3), self.zero_low4, True, False, []),
                        (f"v{vt_i}_eq23", (p0, p1, p2, p2), self.zero_low4, True, False, []),
                        (f"v{vt_i}_cli1", (3, p1, p2, p3), self.zero_low4, False, True, cli_argv_one),
                    ]
                    for gi in (0, 1, 2):
                        for gj in (0, 1, 2):
                            grid_runs.append((f"v{vt_i}_g_{gi}_{gj}", (gi, gj, 0, 0), self.zero_low4, False, False, []))
                            grid_runs.append((f"v{vt_i}_gp_{gi}_{gj}", (p0, gi, gj, 0), self.zero_low4, True, False, []))
                    for pname, regs, lf, pbss, trc, bp in grid_runs:
                        if timeouts[0] >= 5:
                            break
                        rv = run_bounded(vt, regs, lf, pbss, trc, bp, pl_on=uses_pool[0], cap=14_000)
                        if rec_run(pname, vt, False, False, regs, lf, pbss, trc, False, uses_pool[0], 0, bp, rv):
                            done = True
                            break
                    if done:
                        break

                best_seed = max(frontier_seeds, key=lambda x: x[0]) if frontier_seeds else None
                base_regs = best_seed[4] if best_seed else (p0, p1, p2, p3)
                base_pbss = best_seed[6] if best_seed else False
                base_zs = best_seed[8] if best_seed else False
                base_pl = best_seed[9] if best_seed else uses_pool[0]
                base_cm = best_seed[10] if best_seed else 0
                if best_seed is not None and timeouts[0] < 8:
                    timeouts[0] = min(timeouts[0], 3)

                # Phase A3: uITRON deleted-flag / deleted-semaphore E_NOEXS state
                if seen_flgs or seen_sems:
                    self.set_uipc_mode(False)
                    d_tmp: list[int] = []
                    for fid in seen_flgs:
                        self._run_v8(0x635DCF14, None, (fid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)
                    for sid in seen_sems:
                        self._run_v8(0x635DCE08, None, (sid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)
                    rv_u = run_bounded(vt, base_regs, self.zero_low4, base_pbss, True, [], zs=base_zs, pl_on=base_pl, cont_m=base_cm)
                    self.set_uipc_mode(False)
                    if rec_run(f"v{vt_i}_rtos_noexs", vt, False, False, base_regs, self.zero_low4, base_pbss, True, base_zs, base_pl, base_cm, [], rv_u):
                        done = True
                        break

                # Phase B: State 1 (initialized UIPC pools, unregistered target queues)
                self.set_uipc_mode(True)
                for pname, regs, lf, pbss, trc, pl_on in (
                    (f"v{vt_i}_s1a0", base_regs, self.zero_low4, False, False, False),
                    (f"v{vt_i}_s1a1", base_regs, self.zero_low4, True, True, True),
                    (f"v{vt_i}_s1b", base_regs, self.one_low4, base_pbss, True, base_pl),
                ):
                    rv = run_bounded(vt, regs, lf, pbss, trc, [], zs=base_zs, pl_on=pl_on, cont_m=base_cm)
                    if rec_run(pname, vt, True, False, regs, lf, pbss, trc, base_zs, pl_on, base_cm, [], rv):
                        done = True
                        break
                if done or timeouts[0] >= 8:
                    break

                # Phase C: State 2A (valid async+sync UIPC registration + enqueued message + r0..r3 & mem sweeps)
                if seen_ids:
                    self._reg_both_queues_v10(list(seen_ids), self.avcam_ret0_cb, enqueue_msg=True)
                cur_mrs = mem_reads_merged()
                bp_ones = [(a, rsz, 1) for a, rsz in cur_mrs[:28]]
                bp_grad = [(a, rsz, 0xFF if rsz == 1 else (0xFFFF - i if rsz == 2 else 0x100 + i)) for i, (a, rsz) in enumerate(cur_mrs[:28])]
                c_runs: list[tuple[str, tuple[int, int, int, int], bytes, bool, bool, list[tuple[int, int, int]]]] = [
                    (f"v{vt_i}_s2a", base_regs, self.zero_low4, base_pbss, False, []),
                    (f"v{vt_i}_s2b", base_regs, self.one_low4, base_pbss, True, []),
                    (f"v{vt_i}_ones", base_regs, self.zero_low4, base_pbss, True, bp_ones),
                    (f"v{vt_i}_grad", base_regs, self.zero_low4, base_pbss, True, bp_grad),
                ]
                if vt_i <= 2:
                    for v in vals[:16]:
                        c_runs.append((f"v{vt_i}_r0_{v:#x}", (v, base_regs[1], base_regs[2], base_regs[3]), self.zero_low4, base_pbss, True, []))
                        c_runs.append((f"v{vt_i}_r1_{v:#x}", (base_regs[0], v, base_regs[2], base_regs[3]), self.zero_low4, base_pbss, True, []))
                        c_runs.append((f"v{vt_i}_r2_{v:#x}", (base_regs[0], base_regs[1], v, base_regs[3]), self.zero_low4, base_pbss, True, []))
                        c_runs.append((f"v{vt_i}_r3_{v:#x}", (base_regs[0], base_regs[1], base_regs[2], v), self.zero_low4, base_pbss, True, []))
                    for a, rsz in cur_mrs[:28]:
                        for v in vals_mem[:10]:
                            c_runs.append((f"v{vt_i}_m_{a:#x}_{v:#x}", base_regs, self.zero_low4, base_pbss, True, [(a, rsz, v)]))
                for pname, regs, lf, pb_c, trc, bp in c_runs:
                    if timeouts[0] >= 8:
                        break
                    for q in seen_ids[:4]:
                        try:
                            self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                        except UcError:
                            pass
                    rv = run_bounded(vt, regs, lf, pb_c, trc, bp, zs=base_zs, pl_on=base_pl, cont_m=base_cm)
                    if rec_run(pname, vt, True, True, regs, lf, pb_c, trc, base_zs, base_pl, base_cm, bp, rv):
                        done = True
                        break
                if done or timeouts[0] >= 8:
                    break

                # Phase D: State 2B (queues registered with ret1 peer callback)
                if seen_ids:
                    self.set_uipc_mode(True)
                    self._reg_both_queues_v10(list(seen_ids), self.avcam_ret1_cb, enqueue_msg=False)
                    for pname, regs, lf, trc, bp in (
                        (f"v{vt_i}_s2ea", base_regs, self.zero_low4, False, []),
                        (f"v{vt_i}_s2eb", base_regs, self.one_low4, True, bp_grad),
                    ):
                        rv = run_bounded(vt, regs, lf, base_pbss, trc, bp, zs=base_zs, pl_on=base_pl, cont_m=base_cm)
                        if rec_run(pname, vt, True, True, regs, lf, base_pbss, trc, base_zs, base_pl, base_cm, bp, rv):
                            done = True
                            break

            # Phase E: 6-Deep Greedy Concolic Hill-Climber across memory lanes & registers!
            timeouts[0] = 0
            if not done and frontier_seeds and req_edges:
                top_seeds = sorted(frontier_seeds, key=lambda x: x[0], reverse=True)[:4]
                last_state = None
                for s_idx, (_scnt, s_vt, s_init, s_regq, s_regs, s_lf, s_pbss, s_trc, s_zs, s_pl, s_cm, s_bp) in enumerate(top_seeds):
                    if done or timeouts[0] >= 6:
                        break
                    cur_state = (s_init, s_regq)
                    if cur_state != last_state:
                        self.set_uipc_mode(s_init)
                        if s_init and s_regq and seen_ids:
                            self._reg_both_queues_v10(list(seen_ids), self.avcam_ret0_cb, enqueue_msg=True)
                        last_state = cur_state
                    cur_bp = list(s_bp)
                    cur_regs = s_regs
                    for depth in range(6):
                        if done or timeouts[0] >= 6:
                            break
                        progressed = False
                        used_a = {a for a, _, _ in cur_bp}
                        for a, rsz in mem_reads_merged()[:22]:
                            if a in used_a or done or timeouts[0] >= 6:
                                continue
                            for v in vals_mem[:8]:
                                pv, pe = len(clean_vis), len(clean_edg)
                                bp_try = [*cur_bp, (a, rsz, v)]
                                rv = run_bounded(s_vt, cur_regs, s_lf, s_pbss, s_trc, bp_try, zs=s_zs, pl_on=s_pl, cont_m=s_cm, cap=18_000)
                                if rec_run(f"g{s_idx}_d{depth}_{a:#x}_{v:#x}", s_vt, s_init, s_regq, cur_regs, s_lf, s_pbss, s_trc, s_zs, s_pl, s_cm, bp_try, rv):
                                    done = True
                                    break
                                if len(clean_vis) > pv or len(clean_edg) > pe:
                                    cur_bp = bp_try
                                    progressed = True
                                    break
                            if done or progressed:
                                break
                        if not done and not progressed:
                            for r_lane in range(4):
                                if done or progressed or timeouts[0] >= 6:
                                    break
                                for v in vals[:8]:
                                    pv, pe = len(clean_vis), len(clean_edg)
                                    r_list = list(cur_regs)
                                    r_list[r_lane] = v
                                    r_try = (r_list[0], r_list[1], r_list[2], r_list[3])
                                    rv = run_bounded(s_vt, r_try, s_lf, s_pbss, s_trc, cur_bp, zs=s_zs, pl_on=s_pl, cont_m=s_cm, cap=18_000)
                                    if rec_run(f"g{s_idx}_d{depth}_r{r_lane}_{v:#x}", s_vt, s_init, s_regq, r_try, s_lf, s_pbss, s_trc, s_zs, s_pl, s_cm, cur_bp, rv):
                                        done = True
                                        break
                                    if len(clean_vis) > pv or len(clean_edg) > pe:
                                        cur_regs = r_try
                                        progressed = True
                                        break
                        if not progressed:
                            break
            live_mr_on[0] = False
        finally:
            self.mu.hook_del(hp)
            self.mu.hook_del(hm)
            self.mu.hook_del(hk)
            self.mu.hook_del(hq)
            self.set_uipc_mode(False)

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


def examine_row_v10(
    harness: LinkedHarnessV10,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    cited: list[int],
    va: int,
    upgrade_mode: bool = False,
) -> dict:
    size, region, origins = index.rows[va]
    row = {"va": f"{va:#010x}", "shard": index.shard(va), "index_size": size}
    if region != "code" or va >= TRUE_TEXT_END or (lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX):
        row.update(status="rejected", reason="out-of-scope")
        return row

    resolved = lv6.resolve_and_decode_v6(book, va, size, origins)
    # Bypass coincidental 16-bit lit_halfwords collisions when va is NOT inside any real [PC, #imm] pool:
    if resolved is None and "prologue" in origins and va >= lv3.HEADER_CODE_MIN and va not in harness.lit_pool_vas:
        res_base = book.base_book.resolve(va)
        wit_f = res_base[1] if (res_base is not None and res_base[0] == va) else book.extra_witness.get(va)
        if wit_f is None and not upgrade_mode:
            dis0 = list(book.md_strict.disasm(harness.img[va - BASE : va - BASE + 4], va, count=1))
            if dis0 and dis0[0].mnemonic.startswith("push"):
                wit_f = {"kind": "prologue-cfg", "site": f"{va:#010x}"}
        if wit_f is not None:
            cfg_f = lv2.decode_local_cfg_v2(book.img, book.md_strict, va, va + size, max_insns=2048)
            if cfg_f is not None and va in cfg_f[0]:
                resolved = (va, dict(wit_f), cfg_f)
            elif not upgrade_mode:
                resolved = (va, dict(wit_f), None)
    # Also allow witnessed >768..2048-insn bodies rejected by lv6's 768-insn cap:
    if resolved is not None and resolved[2] is None and upgrade_mode and va not in harness.lit_pool_vas:
        cfg_wide = lv2.decode_local_cfg_v2(book.img, book.md_strict, resolved[0], va + size, max_insns=2048)
        if cfg_wide is not None and resolved[0] in cfg_wide[0]:
            resolved = (resolved[0], resolved[1], cfg_wide)

    if resolved is None:
        row.update(status="rejected", reason="no-cfg")
        return row

    entry_va, witness, cfg = resolved
    if cfg is None:
        if upgrade_mode or va in harness.lit_pool_vas or leaf_specs._range_cited(cited, min(entry_va, va) - 2, va + 4):
            row.update(status="rejected", reason="no-strict-cfg")
            return row
        raw_slice = harness.img[va - BASE : va - BASE + size]
        ins_list = list(book.md_strict.disasm(raw_slice, va))
        if not ins_list or not ins_list[0].mnemonic.startswith("push"):
            row.update(status="rejected", reason="empty-switch-disasm")
            return row
        lin_pcs = {ins.address for ins in ins_list if BASE <= ins.address <= CODE_END - 4}
        frame_bytes, field_specs = lv4.decode_frame_and_fields(harness.img, book.md_strict, lin_pcs)
        callees_lin = sorted({
            ins.operands[0].imm & ~1
            for ins in ins_list
            if ins.mnemonic in ("bl", "blx") and ins.operands and ins.operands[0].type == 2
        })
        bsha = hashlib.sha256(raw_slice).hexdigest()
        if entry_va != va:
            row["entry_va"] = f"{entry_va:#010x}"
        row.update(
            status="decompiled",
            from_state="UNMAPPED",
            state="DECOMPILED",
            roles=[ROLE_DECOMPILED],
            origins=list(origins),
            decode_mode="DECOMPILED_SWITCH_CFG",
            body_insns=len(ins_list),
            visited_insns=0,
            cond_branches=sum(
                1
                for ins in ins_list
                if ins.mnemonic.startswith(("b", "cbz", "cbnz"))
                and ins.mnemonic not in ("b", "b.w", "bl", "blx", "bx", "bkpt")
            ),
            frame_bytes=frame_bytes,
            field_accesses=field_specs,
            body_sha256=bsha,
            entry_witness=witness,
            direct_callees=[f"{c:#010x}" for c in callees_lin[:16]],
            clean_profiles=[],
            sample_returns=[],
            receipt_sha256=bsha,
        )
        return row

    if upgrade_mode and witness.get("kind") == "prologue-cfg":
        row.update(status="rejected", reason="unwitnessed-prologue")
        return row
    if not upgrade_mode and leaf_specs._range_cited(cited, min(entry_va, va) - 2, va + 4):
        row.update(status="rejected", reason="already-cited")
        return row

    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    if len(local_pcs) > 2048:
        row.update(status="rejected", reason="too-large")
        return row

    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v10(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, cmp_imms
    )

    # Split pre-prologue fallback (-2..-8 bytes ahead of push) when witnessed in call/pointer book:
    if grade != "SPEC_READY" and entry_va == va:
        for pre_d in (-2, -4, -6, -8):
            pre_va = va + pre_d
            if pre_va < lv3.HEADER_CODE_MIN or pre_va in harness.lit_pool_vas:
                continue
            res_pre = book.base_book.resolve(pre_va)
            wit_pre = res_pre[1] if (res_pre is not None and res_pre[0] == pre_va) else book.extra_witness.get(pre_va)
            if wit_pre is None:
                continue
            cfg_pre = lv2.decode_local_cfg_v2(book.img, book.md_strict, pre_va, va + size, max_insns=2048)
            if cfg_pre is None or va not in cfg_pre[0]:
                continue
            g2, cn2, cr2, vc2, rs2 = harness.replay_v10(
                book.md_strict, pre_va, va + size, dict(wit_pre), cfg_pre[0], cfg_pre[1], cfg_pre[3]
            )
            if g2 == "SPEC_READY":
                entry_va, witness, local_pcs, req_edges, callees, cmp_imms, branch_sites = (
                    pre_va, dict(wit_pre), cfg_pre[0], cfg_pre[1], cfg_pre[2], cfg_pre[3], cfg_pre[4]
                )
                grade, clean_names, clean_returns, visited_cnt, receipt_sha = g2, cn2, cr2, vc2, rs2
                break

    if witness.get("kind") == "prologue-cfg" and grade == "SPEC_READY":
        grade = "DECOMPILED_REPLAYED"
    if upgrade_mode and grade != "SPEC_READY":
        row.update(status="rejected", reason="not-upgraded")
        return row

    frame_bytes, field_specs = lv4.decode_frame_and_fields(harness.img, book.md_strict, local_pcs)
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE : pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    if entry_va != va:
        row["entry_va"] = f"{entry_va:#010x}"
    final_state = "SPEC_READY" if grade == "SPEC_READY" else "DECOMPILED"
    role = ROLE_UPGRADE_SR if upgrade_mode else (ROLE_SPEC_READY if final_state == "SPEC_READY" else ROLE_DECOMPILED)
    row.update(
        status="upgraded" if upgrade_mode else ("proven" if final_state == "SPEC_READY" else "decompiled"),
        from_state="DECOMPILED" if upgrade_mode else "UNMAPPED",
        state=final_state,
        roles=[role],
        origins=list(origins),
        decode_mode=grade,
        body_insns=len(local_pcs),
        visited_insns=visited_cnt,
        cond_branches=branch_sites,
        frame_bytes=frame_bytes,
        field_accesses=field_specs,
        body_sha256=hashlib.sha256(body_bytes).hexdigest(),
        entry_witness=witness,
        direct_callees=[f"{c:#010x}" for c in callees[:16]],
        clean_profiles=clean_names,
        sample_returns=[f"{r:#010x}" for r in clean_returns],
        receipt_sha256=receipt_sha,
    )
    return row


def check_v10_ledger(records: list[dict], prior_decompiled_vas: set[int] | None = None) -> Counter:
    seen: set[int] = set()
    transitions: Counter = Counter()
    prev_va = -1
    for rec in records:
        va = int(rec["va"], 16)
        if va <= prev_va:
            raise ValueError(f"{rec['va']}: ledger is not strictly sorted by va")
        if lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX:
            raise ValueError(f"{rec['va']}: inside Slot 4 active VA band")
        prev_va = va
        if va in seen:
            raise ValueError(f"{rec['va']}: duplicate va in v10 ledger")
        f_st = rec["from_state"]
        t_st = rec["state"]
        roles = rec.get("roles", [])
        if f_st == "DECOMPILED" and t_st == "SPEC_READY":
            if roles != [ROLE_UPGRADE_SR] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v10 upgrade contract")
            if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
                raise ValueError(f"{rec['va']}: upgraded VA not present in prior DECOMPILED ledgers")
        elif f_st == "UNMAPPED" and t_st == "SPEC_READY":
            if roles != [ROLE_SPEC_READY] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v10 UNMAPPED->SPEC_READY contract")
        elif f_st == "UNMAPPED" and t_st == "DECOMPILED":
            if roles != [ROLE_DECOMPILED] or rec["body_insns"] < 1:
                raise ValueError(f"{rec['va']}: invalid v10 UNMAPPED->DECOMPILED contract")
        else:
            raise ValueError(f"{rec['va']}: unsupported transition {f_st}->{t_st}")
        seen.add(va)
        transitions[(rec["shard"], f_st, t_st)] += 1
    return transitions


def collect_prior_decompiled_non_s4(map_dir: Path) -> set[int]:
    """Collect all Shard 9R DECOMPILED VAs outside Slot 4 across all prior JSONL ledgers, minus all SPEC_READY VAs."""
    dec_vas: set[int] = set()
    sr_vas: set[int] = set()
    for fp in sorted(map_dir.glob("*.jsonl")):
        if fp.name.startswith(("linked-v10-", "linked-v11-", "camera-build", "live-mmio", "s9r-tag-contracts", "dbgcmd-")):
            continue
        for ln in fp.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            if "va" not in obj:
                continue
            raw_va = obj["va"]
            if not isinstance(raw_va, (str, int)):
                continue
            va = raw_va if isinstance(raw_va, int) else int(raw_va, 16)
            if lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX:
                continue
            if obj.get("shard", obj.get("region", "9R")) != "9R":
                continue
            st = obj.get("state") or obj.get("grade") or ""
            if not st:
                if "decompiled-functions" in fp.name:
                    st = "DECOMPILED"
                elif any(k in fp.name for k in ("upgrades", "functions", "leaf", "dag")):
                    st = "SPEC_READY"
            if st == "SPEC_READY":
                sr_vas.add(va)
            elif st.startswith("DECOMPILED"):
                dec_vas.add(va)
    return dec_vas - sr_vas


def collect_unmapped_candidates_v10(index: leaf_specs.Index, repo_root: Path, cited: list[int]) -> list[int]:
    led_vas: set[int] = set()
    for fp in sorted((repo_root / "docs/avcam-map").glob("*.jsonl")):
        if fp.name.startswith(("linked-v10-", "camera-build", "live-mmio", "s9r-tag-contracts", "dbgcmd-")):
            continue
        for ln in fp.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            if "va" in obj and isinstance(obj["va"], (str, int)):
                raw_va = obj["va"]
                led_vas.add(raw_va if isinstance(raw_va, int) else int(raw_va, 16))
    out: list[int] = []
    for va in sorted(index.rows):
        if index.shard(va) != "9R" or (lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX) or va in led_vas:
            continue
        if not leaf_specs._range_cited(cited, va - 2, va + 4):
            out.append(va)
    return out


_W10: dict[str, object] = {}


def _init_worker(tar_str: str, db_str: str, root_str: str, cited: list[int]) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV10(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W10["harness"] = harness
    _W10["index"] = index
    _W10["book"] = book
    _W10["cited"] = cited


def _worker_task(item: tuple[int, bool]) -> dict | None:
    va, upg = item
    try:
        res = examine_row_v10(_W10["harness"], _W10["index"], _W10["book"], _W10["cited"], va, upgrade_mode=upg)
    except UcError:
        return None
    return lv9.ledger_record(res) if res["status"] in ("upgraded", "proven", "decompiled") else None


def cmd_build(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    index = leaf_specs.Index(args.database)
    cited = lv9.strict_s9r_function_cited_addresses(repo_root, args.cited_rev, BASE, CODE_END)
    # Exclude v10's own output paths from cited if re-running:
    upg_cands = [
        va
        for va in sorted(collect_prior_decompiled_non_s4(repo_root / "docs/avcam-map"))
        if args.va_min <= va < args.va_max
    ]
    unm_cands = (
        []
        if args.no_unmapped
        else [
            va
            for va in collect_unmapped_candidates_v10(index, repo_root, cited)
            if args.va_min <= va < min(args.va_max, TRUE_TEXT_END)
        ]
    )
    if args.offset > 0:
        upg_cands = upg_cands[args.offset :]
    if args.limit > 0:
        upg_cands = upg_cands[: args.limit]
    tasks = [(va, True) for va in upg_cands] + [(va, False) for va in unm_cands]
    print(f"Scanning {len(upg_cands)} DECOMPILED upgrades + {len(unm_cands)} UNMAPPED candidates across {args.jobs} workers...")
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited),
    ) as pool:
        all_recs = [r for r in pool.map(_worker_task, tasks, chunksize=8) if r is not None]

    upg_recs = sorted([r for r in all_recs if r["from_state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))
    sr_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "SPEC_READY"], key=lambda x: int(x["va"], 16))
    dec_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))

    prior_dec = set(upg_cands)
    for out_path, subset, p_set in (
        (args.out_upgrades, upg_recs, prior_dec),
        (args.out_functions, sr_recs, None),
        (args.out_decompiled, dec_recs, None),
    ):
        if subset:
            cnt = check_v10_ledger(subset, p_set)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in subset), encoding="utf-8")
            print(f"wrote {len(subset)} -> {out_path}: {dict(cnt)}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    cited_raw = lv9.strict_s9r_function_cited_addresses(repo_root, args.cited_rev, BASE, CODE_END)
    v10_vas: set[int] = set()
    for lp in args.ledgers:
        for ln in lp.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                obj = json.loads(ln)
                v10_vas.add(int(obj["va"], 16))
                if "entry_va" in obj:
                    v10_vas.add(int(obj["entry_va"], 16))
    cited = [v for v in cited_raw if v not in v10_vas]
    prior_dec = collect_prior_decompiled_non_s4(repo_root / "docs/avcam-map")
    all_records: list[dict] = []
    for lp in args.ledgers:
        recs = [json.loads(ln) for ln in lp.read_text(encoding="utf-8").splitlines() if ln.strip()]
        check_v10_ledger(recs, prior_dec if any(r["from_state"] == "DECOMPILED" for r in recs) else None)
        all_records.extend(recs)
    tasks_rev = [(int(r["va"], 16), r["from_state"] == "DECOMPILED") for r in reversed(all_records)]
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited),
    ) as pool:
        re_map = {(int(r["va"], 16), r["from_state"]): r for r in pool.map(_worker_task, tasks_rev, chunksize=4) if r is not None}
    diffs = [
        r["va"]
        for r in all_records
        if (int(r["va"], 16), r["from_state"]) not in re_map
        or re_map[(int(r["va"], 16), r["from_state"])]["state"] != r["state"]
        or re_map[(int(r["va"], 16), r["from_state"])]["body_sha256"] != r["body_sha256"]
    ]
    if diffs:
        raise SystemExit(f"v10 verify failed on {len(diffs)} rows: {diffs[:10]}")
    tot = Counter((r["shard"], r["from_state"], r["state"]) for r in all_records)
    print(f"verified {len(all_records)} v10 contracts (0 diffs): {dict(tot)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build")
    b.add_argument("tar_root", type=Path)
    b.add_argument("database", type=Path)
    b.add_argument("--out-upgrades", type=Path, default=Path("docs/avcam-map/linked-v10-upgrades-1.jsonl"))
    b.add_argument("--out-functions", type=Path, default=Path("docs/avcam-map/linked-v10-functions-1.jsonl"))
    b.add_argument("--out-decompiled", type=Path, default=Path("docs/avcam-map/linked-v10-decompiled-functions-1.jsonl"))
    b.add_argument("--cited-rev", default="origin/main")
    b.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 8) - 2))
    b.add_argument("--va-min", type=lambda s: int(s, 0), default=0x63C40000)
    b.add_argument("--va-max", type=lambda s: int(s, 0), default=TRUE_TEXT_END)
    b.add_argument("--offset", type=int, default=0)
    b.add_argument("--limit", type=int, default=0)
    b.add_argument("--no-unmapped", action="store_true")
    b.set_defaults(func=cmd_build)

    vr = sub.add_parser("verify")
    vr.add_argument("tar_root", type=Path)
    vr.add_argument("database", type=Path)
    vr.add_argument("ledgers", type=Path, nargs="+")
    vr.add_argument("--cited-rev", default="origin/main")
    vr.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 8) - 2))
    vr.set_defaults(func=cmd_verify)

    ns = ap.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
