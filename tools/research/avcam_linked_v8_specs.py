"""Linked Unicorn Function Scale Engine v8 — Sub-Object/Lane-Exact Patching, 256-Slot Polymorphic Vtables & Literal-CMP Replay (E7042).

Upgrades ``DECOMPILED`` Shard ``9R`` functions to ``SPEC_READY`` (``stub_hits == []``,
``unhandled_ext_hits == []``, ``100%`` local instruction & satisfiable-branch coverage) by
extending ``LinkedHarnessV7`` with:

1. **Full sub-object scratch & ``.bss`` live frontier discovery**: captures exact
   ``(addr, width)`` memory reads across ``p0..p3`` AND ``lvl1``/``lvl2``/``leaf``
   sub-objects (``0x20000000..0x2008FFFF``), low dual-purpose chains
   (``0x00010000..0x0005FFFF``), full ``av-cam.bin`` ``.data``/``.bss``
   (``0x63dd6000..0x64FFFFC0``), and MMIO windows while inner branches unlock;
2. **Post-template exact byte/halfword/word lane patching**: applies ``1``/``2``/``4``-byte
   writes after ``_prepare_scratch`` without clobbering adjacent struct pointers or
   zero-initialized ``.bss`` patches, restoring only ``dirty_pages`` between runs in the
   same OSAL phase for ~5x throughput;
3. **256-slot genuine ``av-cam.bin`` Thumb polymorphic vtables** at ``0x00060000``
   (``256 * (0x63cd3030 | 1)`` ``bx lr``) and ``0x00060400`` (``256 * (0x63cd3032 | 1)``
   ``movs r0, #0; bx lr``), keeping ``r3 = p3`` so ``r3`` serves simultaneously as a
   polymorphic object and writable 4th struct parameter;
4. **Literal-pool ``CMP`` constants + full ``TBB``/``TBH`` switch arms + 1-level CLI
   ``argv`` ``atoi("1")`` + zero-struct callback guards + genuine ``liro.ko``
   ``del_flg``/``del_sem`` ``E_NOEXS`` replay**.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import glob
import hashlib
import json
import os
from pathlib import Path
import struct
import sys

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UcError
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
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
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_linked_v6_specs as lv6
    from tools.research import avcam_linked_v7_specs as lv7
    from tools.research import avcam_s9r_tag_v3_specs as tv3
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_linked_v6_specs as lv6
    from tools.research import avcam_linked_v7_specs as lv7
    from tools.research import avcam_s9r_tag_v3_specs as tv3

BASE = lv7.BASE
CODE_END = lv7.CODE_END
EVIDENCE = "E7042"
ROLE_UPGRADE_SR = "linked_v8_upgrade"

POLY_VT_BX = 0x00060000
POLY_VT_RET0 = 0x00060400
AVCAM_BX_LR = tv3.AVCAM_BX_LR
AVCAM_RET0_BX = tv3.AVCAM_RET0_BX
UITRON_FLG_WRAPPERS = tv3.UITRON_FLG_WRAPPERS
UITRON_SEM_WRAPPERS = tv3.UITRON_SEM_WRAPPERS


def extract_rich_constants_v8(img: bytes, md, local_pcs: set[int]) -> list[int]:
    """Extract ``TBB``/``TBH`` arm indices, ``CMP``/``TST``/``SUB``/``ADD`` immediates, and PC-relative scalar literals."""
    vals = tv3.extract_all_cmp_imms(img, md, local_pcs)
    for pc in sorted(local_pcs):
        dl = list(md.disasm(img[pc - BASE : pc - BASE + 4], pc, count=1))
        if not dl:
            continue
        ins = dl[0]
        if ins.mnemonic in ("ldr", "ldr.w") and "[pc," in ins.op_str and len(ins.operands) >= 2:
            disp = ins.operands[1].mem.disp
            lva = ((ins.address + 4) & ~3) + disp
            if BASE <= lva <= len(img) + BASE - 4:
                w = struct.unpack_from("<I", img, lva - BASE)[0]
                if not (BASE <= (w & ~1) < 0x65000000) and w not in vals and len(vals) < 32:
                    vals.append(w)
    return vals


class LinkedHarnessV8(lv7.LinkedHarnessV7):
    """Sub-object & byte-lane exact patching + 256-slot genuine-Thumb polymorphic vtable VM."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        self.vt_bx_blob = struct.pack("<I", AVCAM_BX_LR) * 256
        self.vt_ret0_blob = struct.pack("<I", AVCAM_RET0_BX) * 256
        self.zero_struct_blob = b"\x00" * 0x80
        self.watch_uipc_all = set(self.uipc_watch_pcs)
        for nm in (
            "osal_reg_msg_queue_cb",
            "osal_unreg_msg_queue_cb",
            "osal_reg_sync_msg_queue_cb",
            "osal_stat_msgq",
            "osal_stat_sem",
        ):
            if nm in self.uipc_fns:
                self.watch_uipc_all.add(self.uipc_fns[nm])

    def restore_guest_dirty_fast(self) -> None:
        """Restore dirty executable pages & MMIO pages without re-writing 8 MiB snapshots."""
        for pg in self.dirty_pages:
            if (CODE_END | 0x80000000) <= pg < 0xE4A00000:
                off = (pg & 0x7FFFFFFF) - CODE_END
                self.mu.mem_write(pg, self.rw_snap[off : off + 0x1000])
            else:
                self.mu.mem_write(pg, self.tracked_boot_pages.get(pg, self.zero_page))
        self.dirty_pages.clear()
        for pg in self.dirty_exec_pages:
            self.mu.ctl_remove_cache(pg, pg + 0x1000)
        self.dirty_exec_pages.clear()
        self.kmalloc_cur[0] = self.km_boot

    def _run_v8(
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
        step_cap: int = 35_000,
    ) -> int | None:
        self.restore_guest_dirty_fast()
        r0, r1, r2, r3 = regs
        self.stub_hits.clear()
        self.unhandled_ext_hits.clear()
        tpcs.clear()
        self._prepare_scratch(poly_vt, r0, leaf_buf)
        if poly_vt in (POLY_VT_BX, POLY_VT_RET0):
            self.mu.mem_write(POLY_VT_BX, self.vt_bx_blob)
            self.mu.mem_write(POLY_VT_RET0, self.vt_ret0_blob)
        if zero_structs:
            for bp_addr in (self.p0, self.p1, self.p2, self.p3):
                self.mu.mem_write(bp_addr, self.zero_struct_blob)
        if poly_vt is not None and not zero_structs:
            vt_bytes = struct.pack("<I", poly_vt)
            for b in (self.p0, self.p1, self.p2, self.p3, self.lvl1, self.low_lvl1, self.low_lvl2):
                self.mu.mem_write(b, vt_bytes)

        saved_b: list[tuple[int, bytes]] = []
        if trace_on:
            self.mu.mem_write(lv5.LIROSEQ_TRACE_VA, self.trace_ones)
        if pbss:
            for ba in zero_bss:
                try:
                    orig_b = bytes(self.mu.mem_read(ba, 4))
                    saved_b.append((ba, orig_b))
                    self.mu.mem_write(ba, struct.pack("<I", self.p3))
                except UcError:
                    pass
        for ma, rsz, mv in bpatches:
            try:
                if CODE_END <= ma <= 0x64FFFFC0:
                    w4 = struct.unpack("<I", self.mu.mem_read(ma & ~3, 4))[0]
                    if BASE <= (w4 & ~1) < CODE_END:
                        continue
                orig_m = bytes(self.mu.mem_read(ma, rsz))
                saved_b.append((ma, orig_m))
                self.mu.mem_write(ma, tv3._pack_width(mv, rsz))
            except UcError:
                pass

        for cs_r in lv3.v2.CALLEE_SAVED_REGS:
            self.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
        self.mu.reg_write(UC_ARM_REG_C13_C0_3, self.threads)
        self.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
        self.mu.reg_write(UC_ARM_REG_FPSCR, 0)
        self.mu.reg_write(UC_ARM_REG_R12, 0)
        for dr in lv3.VFP_D_REGS:
            self.mu.reg_write(dr, 0)
        self.mu.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM_REG_R1, r1 & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM_REG_R2, r2 & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM_REG_R3, r3 & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
        self.mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)
        ok = True
        try:
            self.mu.emu_start(entry_va | 1, self.ret_base, count=step_cap)
        except UcError:
            ok = False
        for ma, orig_m in reversed(saved_b):
            self.mu.mem_write(ma, orig_m)
        if trace_on:
            self.mu.mem_write(lv5.LIROSEQ_TRACE_VA, self.trace_orig)
        if not ok:
            return None
        if (
            self.mu.reg_read(UC_ARM_REG_PC) != self.ret_base
            or self.mu.reg_read(UC_ARM_REG_SP) != self.sp_init
            or self.stub_hits
            or self.unhandled_ext_hits
            or not all(self.mu.reg_read(cs_r) == (0x55AA0000 | cs_r) for cs_r in lv3.v2.CALLEE_SAVED_REGS)
        ):
            return None
        return self.mu.reg_read(UC_ARM_REG_R0)

    def _reg_both_queues(self, qlist: list[int], cb_fn: int) -> None:
        try:
            self._register_observed_queues(qlist, cb_fn)
        except UcError:
            pass
        if "osal_reg_msg_queue_cb" in self.uipc_fns:
            for q in qlist[:10]:
                try:
                    self._call_arm(self.uipc_fns["osal_reg_msg_queue_cb"], q, cb_fn, 0, 0)
                except UcError:
                    pass

    def replay_v8(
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
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 24:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END):
                    if is_own and (addr, rsz) not in own_reads and len(own_reads) < 32:
                        own_reads.append((addr, rsz))
                    elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 24:
                        callee_reads.append((addr, rsz))
            elif (
                0x00010000 <= addr < 0x00060000
                or 0x20000000 <= addr < 0x20090000
                or 0xF0000000 <= addr < 0xFF000000
            ):
                if is_own and (addr, rsz) not in own_reads and len(own_reads) < 32:
                    own_reads.append((addr, rsz))
                elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 24:
                    callee_reads.append((addr, rsz))

        def on_q(u, a: int, _s: int, _d: object) -> None:
            if a in self.watch_uipc_all and len(seen_ids) < 16:
                qv = u.reg_read(UC_ARM_REG_R0)
                if 0 < (qv & 0xFFFF) < 0x8000 and qv not in seen_ids:
                    seen_ids.append(qv)

        def on_rtos(u, a: int, _s: int, _d: object) -> None:
            if a in UITRON_FLG_WRAPPERS and len(seen_flgs) < 6:
                fid = u.reg_read(UC_ARM_REG_R0)
                if 0 < fid <= 255 and fid not in seen_flgs:
                    seen_flgs.append(fid)
            elif a in UITRON_SEM_WRAPPERS and len(seen_sems) < 6:
                sid = u.reg_read(UC_ARM_REG_R0)
                if 0 < sid <= 255 and sid not in seen_sems:
                    seen_sems.append(sid)

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        hq = self.mu.hook_add(UC_HOOK_CODE, on_q, begin=0x00100000, end=0x00108000)
        hr = self.mu.hook_add(UC_HOOK_CODE, on_rtos, begin=0x635DCE00, end=0x635DD000)
        dummy: list[int] = []
        try:
            self.set_uipc_mode(False)
            self._run_v8(entry_va, own_vptr, (p0, p1, p2, p3), self.zero_low4, False, False, [], [], dummy, step_cap=20_000)
            self._run_v8(entry_va, own_vptr, (0, p1, p2, p3), self.zero_low4, False, False, [], [], dummy, step_cap=15_000)
            self.set_uipc_mode(True)
            self._run_v8(entry_va, POLY_VT_BX, (p0, p1, p2, p3), self.zero_low4, True, True, list(zero_bss), [], dummy, step_cap=20_000)
        finally:
            self.mu.hook_del(hr)

        rich_imms = extract_rich_constants_v8(self.img, md, local_pcs)
        vals: list[int] = []
        for x in [*cmp_imms_base, *rich_imms, 0, 1, 2, 3, 0xFF, 0xFFFF, 0xFFFFFFFF]:
            if x not in vals:
                vals.append(x)
        vals_mem = [*vals[:14]]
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
        frontier_seeds: list[tuple[int, int | None, bool, bool, tuple[int, int, int, int], bytes, bool, bool, bool, list[tuple[int, int, int]]]] = []
        timeouts = [0]

        def run_bounded(
            vt: int | None,
            regs: tuple[int, int, int, int],
            lf: bytes,
            pbss: bool,
            trc: bool,
            bp: list[tuple[int, int, int]],
            zs: bool = False,
            cap: int = 30_000,
        ) -> int | None:
            if timeouts[0] >= 8:
                return None
            rv = self._run_v8(entry_va, vt, regs, lf, pbss, trc, zero_bss, bp, tpcs, zero_structs=zs, step_cap=cap)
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
                frontier_seeds.append((len(set(tpcs)), vt, init_m, reg_q, regs, lf, pbss, trc, zs, bp))
            return len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)

        vts = [own_vptr] if own_vptr is not None else [None, POLY_VT_BX, POLY_VT_RET0]
        if own_vptr is not None and own_vptr not in (POLY_VT_BX, POLY_VT_RET0):
            vts.extend([POLY_VT_BX, POLY_VT_RET0])
        cli_argv_one = [(p1 + 4, 4, p1 + 0x40), (p1 + 8, 4, p1 + 0x40), (p1 + 12, 4, p1 + 0x40), (p1 + 0x40, 4, 0x00000031)]

        try:
            done = False
            for vt_i, vt in enumerate(vts):
                if done or timeouts[0] >= 8:
                    break

                # Phase A1: State 0 (set_uipc_mode called ONCE per phase!)
                self.set_uipc_mode(False)
                for pname, regs, lf, pbss, trc, zs, bp in (
                    (f"v{vt_i}_s0a", (p0, p1, p2, p3), self.zero_low4, False, False, False, []),
                    (f"v{vt_i}_s0b", (p0, p1, p2, p3), self.zero_low4, True, False, False, []),
                    (f"v{vt_i}_s0t", (p0, p1, p2, p3), self.one_low4, True, True, False, []),
                    (f"v{vt_i}_s0z", (p0, p1, p2, p3), self.zero_low4, False, False, True, []),
                    (f"v{vt_i}_s0zc0", (p0, p1, p2, p3), self.zero_low4, False, True, True, [(p1, 4, 3), (p1 + 4, 4, 0)]),
                    (f"v{vt_i}_s0zcb", (p0, p1, p2, p3), self.zero_low4, False, True, True, [(p1, 4, 3), (p1 + 4, 4, self.avcam_ret0_cb)]),
                ):
                    rv = run_bounded(vt, regs, lf, pbss, trc, bp, zs=zs)
                    if rec_run(pname, vt, False, False, regs, lf, pbss, trc, zs, bp, rv):
                        done = True
                        break
                if done or timeouts[0] >= 8:
                    break

                # Phase A2: Speculative null / small-integer / CLI argv profiles in State 0
                for pname, regs, lf, pbss, trc, zs, bp in (
                    (f"v{vt_i}_n0", (0, p1, p2, p3), self.zero_low4, False, False, False, []),
                    (f"v{vt_i}_n1", (p0, 0, p2, p3), self.zero_low4, False, False, False, []),
                    (f"v{vt_i}_n2", (p0, p1, 0, p3), self.zero_low4, False, False, False, []),
                    (f"v{vt_i}_n3", (p0, p1, p2, 0), self.zero_low4, False, False, False, []),
                    (f"v{vt_i}_eq0", (0, 0, 0, 0), self.zero_low4, False, False, False, []),
                    (f"v{vt_i}_eq1", (1, 1, 1, 1), self.one_low4, True, True, False, []),
                    (f"v{vt_i}_cli1", (3, p1, p2, p3), self.zero_low4, False, True, False, cli_argv_one),
                    (f"v{vt_i}_cli4", (4, p1, p2, p3), self.zero_low4, False, True, False, cli_argv_one),
                ):
                    if timeouts[0] >= 5:
                        break
                    rv = run_bounded(vt, regs, lf, pbss, trc, bp, zs=zs, cap=15_000)
                    if rec_run(pname, vt, False, False, regs, lf, pbss, trc, zs, bp, rv):
                        done = True
                        break
                if done:
                    break

                best_seed = max(frontier_seeds, key=lambda x: x[0]) if frontier_seeds else None
                base_regs = best_seed[4] if best_seed else (p0, p1, p2, p3)
                base_pbss = best_seed[6] if best_seed else False
                base_zs = best_seed[8] if best_seed else False
                if best_seed is not None and timeouts[0] < 8:
                    timeouts[0] = min(timeouts[0], 3)

                # Phase A3: uITRON deleted-flag / deleted-semaphore E_NOEXS state via genuine liro.ko del_flg/del_sem
                if seen_flgs or seen_sems:
                    self.set_uipc_mode(False)
                    d_tmp: list[int] = []
                    for fid in seen_flgs:
                        self._run_v8(0x635DCF14, None, (fid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)
                    for sid in seen_sems:
                        self._run_v8(0x635DCE08, None, (sid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)
                    rv_u = run_bounded(vt, base_regs, self.zero_low4, base_pbss, True, [], zs=base_zs)
                    self.set_uipc_mode(False)
                    if rec_run(f"v{vt_i}_rtos_noexs", vt, False, False, base_regs, self.zero_low4, base_pbss, True, base_zs, [], rv_u):
                        done = True
                        break

                # Phase B: State 1 (initialized UIPC pools, UNREGISTERED target queues!)
                self.set_uipc_mode(True)
                for pname, regs, lf, pbss, trc in (
                    (f"v{vt_i}_s1a0", base_regs, self.zero_low4, False, False),
                    (f"v{vt_i}_s1a1", base_regs, self.zero_low4, True, True),
                    (f"v{vt_i}_s1b", base_regs, self.one_low4, base_pbss, True),
                ):
                    rv = run_bounded(vt, regs, lf, pbss, trc, [], zs=base_zs)
                    if rec_run(pname, vt, True, False, regs, lf, pbss, trc, base_zs, [], rv):
                        done = True
                        break
                if done or timeouts[0] >= 8:
                    break

                # Phase C: State 2A (registered queues ret0 + signaled semaphores) + sub-object/lane-exact sweeps
                if seen_ids:
                    self._reg_both_queues(list(seen_ids), self.avcam_ret0_cb)
                cur_mrs = mem_reads_merged()
                bp_ones = [(a, rsz, 1) for a, rsz in cur_mrs[:24]]
                bp_grad = [(a, rsz, 0xFF if rsz == 1 else (0xFFFF - i if rsz == 2 else 0x100 + i)) for i, (a, rsz) in enumerate(cur_mrs[:24])]
                c_runs: list[tuple[str, tuple[int, int, int, int], bytes, bool, bool, list[tuple[int, int, int]]]] = [
                    (f"v{vt_i}_s2a", base_regs, self.zero_low4, base_pbss, False, []),
                    (f"v{vt_i}_s2b", base_regs, self.one_low4, base_pbss, True, []),
                    (f"v{vt_i}_ones", base_regs, self.zero_low4, base_pbss, True, bp_ones),
                    (f"v{vt_i}_grad", base_regs, self.zero_low4, base_pbss, True, bp_grad),
                    (f"v{vt_i}_eq12", (base_regs[0], p1, p1, base_regs[3]), self.zero_low4, base_pbss, False, []),
                    (f"v{vt_i}_eq23", (base_regs[0], base_regs[1], p2, p2), self.zero_low4, base_pbss, False, []),
                ]
                for v in vals[:16]:
                    c_runs.append((f"v{vt_i}_r0_{v:#x}", (v, base_regs[1], base_regs[2], base_regs[3]), self.zero_low4, base_pbss, True, []))
                    c_runs.append((f"v{vt_i}_r1_{v:#x}", (base_regs[0], v, base_regs[2], base_regs[3]), self.zero_low4, base_pbss, True, []))
                    c_runs.append((f"v{vt_i}_r2_{v:#x}", (base_regs[0], base_regs[1], v, base_regs[3]), self.zero_low4, base_pbss, True, []))
                    c_runs.append((f"v{vt_i}_r3_{v:#x}", (base_regs[0], base_regs[1], base_regs[2], v), self.zero_low4, base_pbss, True, []))
                for a, rsz in cur_mrs[:26]:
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
                    rv = run_bounded(vt, regs, lf, pb_c, trc, bp, zs=base_zs)
                    if rec_run(pname, vt, True, True, regs, lf, pb_c, trc, base_zs, bp, rv):
                        done = True
                        break
                if done or timeouts[0] >= 8:
                    break

                # Phase D: State 2B (queues registered with ret1 peer callback)
                if seen_ids:
                    self.set_uipc_mode(True)
                    self._reg_both_queues(list(seen_ids), self.avcam_ret1_cb)
                    for pname, regs, lf, trc, bp in (
                        (f"v{vt_i}_s2ea", base_regs, self.zero_low4, False, []),
                        (f"v{vt_i}_s2eb", base_regs, self.one_low4, True, bp_grad),
                    ):
                        rv = run_bounded(vt, regs, lf, base_pbss, trc, bp, zs=base_zs)
                        if rec_run(pname, vt, True, True, regs, lf, base_pbss, trc, base_zs, bp, rv):
                            done = True
                            break

            # Phase E: 2-variable frontier combinations (including newly discovered inner-branch mem_reads!)
            live_mr_on[0] = False
            if not done and timeouts[0] < 8 and frontier_seeds and req_edges:
                top_seeds = sorted(frontier_seeds, key=lambda x: x[0], reverse=True)[:4]
                last_state = None
                for s_idx, (_scnt, s_vt, s_init, s_regq, s_regs, s_lf, s_pbss, s_trc, s_zs, s_bp) in enumerate(top_seeds):
                    if done or timeouts[0] >= 8:
                        break
                    cur_state = (s_init, s_regq)
                    if cur_state != last_state:
                        self.set_uipc_mode(s_init)
                        if s_init and s_regq and seen_ids:
                            self._reg_both_queues(list(seen_ids), self.avcam_ret0_cb)
                        last_state = cur_state
                    used_a = {a for a, _, _ in s_bp}
                    for a, rsz in mem_reads_merged()[:16]:
                        if a in used_a or done or timeouts[0] >= 8:
                            continue
                        for v in vals_mem[:6]:
                            pname = f"f{s_idx}_{a:#x}_{v:#x}"
                            bp2 = [*s_bp, (a, rsz, v)]
                            for q in seen_ids[:4]:
                                try:
                                    self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                                except UcError:
                                    pass
                            rv = run_bounded(s_vt, s_regs, s_lf, s_pbss, s_trc, bp2, zs=s_zs)
                            if rec_run(pname, s_vt, s_init, s_regq, s_regs, s_lf, s_pbss, s_trc, s_zs, bp2, rv):
                                done = True
                                break
        finally:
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


def examine_upgrade_v8(
    harness: LinkedHarnessV8,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    va: int,
) -> dict:
    size, region, origins = index.rows[va]
    row = {"va": f"{va:#010x}", "shard": index.shard(va), "index_size": size}
    if region != "code":
        row.update(status="rejected", reason="not-in-code")
        return row
    resolved = lv6.resolve_and_decode_v6(book, va, size, origins)
    if resolved is None or resolved[2] is None:
        row.update(status="rejected", reason="no-cfg")
        return row
    entry_va, witness, cfg = resolved
    if witness.get("kind") == "prologue-cfg":
        row.update(status="rejected", reason="unwitnessed-prologue")
        return row
    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    if len(local_pcs) > 768:
        row.update(status="rejected", reason="too-large")
        return row
    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v8(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, cmp_imms
    )
    if grade != "SPEC_READY":
        row.update(status="rejected", reason="not-upgraded")
        return row

    frame_bytes, field_specs = lv4.decode_frame_and_fields(harness.img, book.md_strict, local_pcs)
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE : pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    if entry_va != va:
        row["entry_va"] = f"{entry_va:#010x}"
    row.update(
        status="upgraded",
        from_state="DECOMPILED",
        state="SPEC_READY",
        roles=[ROLE_UPGRADE_SR],
        origins=list(origins),
        decode_mode="SPEC_READY",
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


def ledger_record(row: dict) -> dict:
    rec = lv4.ledger_record(row)
    rec["roles"] = list(row["roles"])
    return rec


def check_ledger(records: list[dict], prior_decompiled_vas: set[int] | None = None) -> Counter:
    seen: set[int] = set()
    transitions: Counter = Counter()
    prev_va = -1
    for rec in records:
        va = int(rec["va"], 16)
        if va <= prev_va:
            raise ValueError(f"{rec['va']}: ledger is not strictly sorted by va")
        prev_va = va
        if va in seen:
            raise ValueError(f"{rec['va']}: duplicate va in v8 ledger")
        if (
            rec["from_state"] != "DECOMPILED"
            or rec["state"] != "SPEC_READY"
            or rec.get("roles") != [ROLE_UPGRADE_SR]
            or rec["visited_insns"] != rec["body_insns"]
            or len(rec["clean_profiles"]) < 2
        ):
            raise ValueError(f"{rec['va']}: invalid v8 upgrade contract")
        if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
            raise ValueError(f"{rec['va']}: upgraded VA not present in prior DECOMPILED ledgers")
        seen.add(va)
        transitions[(rec["shard"], "DECOMPILED", "SPEC_READY")] += 1
    return transitions


_W8: dict[str, object] = {}


def _init_worker(tar_str: str, db_str: str, root_str: str) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV8(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W8["harness"] = harness
    _W8["index"] = index
    _W8["book"] = book


def _worker_upgrade_v8(va: int) -> dict | None:
    try:
        res = examine_upgrade_v8(_W8["harness"], _W8["index"], _W8["book"], va)
    except UcError:
        return None
    return ledger_record(res) if res["status"] == "upgraded" else None


def _collect_prior_decompiled_9r(prior_globs: list[str], already_upgraded_globs: list[str]) -> set[int]:
    dec_vas: set[int] = set()
    for pat in prior_globs:
        for fp in sorted(glob.glob(pat)):
            if "decompiled-functions" not in fp:
                continue
            for line in Path(fp).read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                if rec.get("shard") == "9R" or rec.get("region") == "9R":
                    dec_vas.add(int(rec["va"], 16))
    upgraded_vas: set[int] = set()
    for pat in already_upgraded_globs:
        for fp in sorted(glob.glob(pat)):
            for line in Path(fp).read_text(encoding="utf-8").splitlines():
                if line.strip():
                    upgraded_vas.add(int(json.loads(line)["va"], 16))
    return {va for va in (dec_vas - upgraded_vas) if not (lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX)}


def cmd_upgrade(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    candidates = sorted(_collect_prior_decompiled_9r(args.prior, args.already_upgraded))
    if args.limit > 0:
        candidates = candidates[: args.limit]
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker,
        initargs=(str(args.tar_root), str(args.database), str(repo_root)),
    ) as pool:
        results = [r for r in pool.map(_worker_upgrade_v8, candidates, chunksize=8) if r is not None]
    results.sort(key=lambda r: int(r["va"], 16))
    counts = check_ledger(results)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in results), encoding="utf-8")
    print(f"wrote {len(results)} v8 SPEC_READY upgrades -> {args.out}: {dict(counts)}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    records = [json.loads(line) for line in args.ledger.read_text(encoding="utf-8").splitlines() if line.strip()]
    prior_dec = _collect_prior_decompiled_9r(args.prior, args.already_upgraded) if args.prior else None
    counts = check_ledger(records, prior_dec)
    vas_rev = [int(r["va"], 16) for r in reversed(records)]
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker,
        initargs=(str(args.tar_root), str(args.database), str(repo_root)),
    ) as pool:
        re_map = {int(r["va"], 16): r for r in pool.map(_worker_upgrade_v8, vas_rev, chunksize=4) if r is not None}
    diffs = [r["va"] for r in records if int(r["va"], 16) not in re_map or re_map[int(r["va"], 16)]["body_sha256"] != r["body_sha256"]]
    if diffs:
        raise SystemExit(f"v8 verify failed on {len(diffs)} rows: {diffs[:10]}")
    print(f"verified {len(records)} v8 upgrades (0 diffs): {dict(counts)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    up = sub.add_parser("upgrade")
    up.add_argument("tar_root", type=Path)
    up.add_argument("database", type=Path)
    up.add_argument("--out", type=Path, default=Path("docs/avcam-map/linked-v8-upgrades-1.jsonl"))
    up.add_argument("--prior", nargs="+", default=["docs/avcam-map/*decompiled-functions*.jsonl"])
    up.add_argument("--already-upgraded", nargs="+", default=["docs/avcam-map/linked-v4-upgrades-1.jsonl", "docs/avcam-map/linked-v5-upgrades-1.jsonl", "docs/avcam-map/linked-v6-upgrades-1.jsonl", "docs/avcam-map/linked-v7-upgrades-1.jsonl"])
    up.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 8) - 2))
    up.add_argument("--limit", type=int, default=0)
    up.set_defaults(func=cmd_upgrade)

    vr = sub.add_parser("verify")
    vr.add_argument("tar_root", type=Path)
    vr.add_argument("database", type=Path)
    vr.add_argument("ledger", type=Path)
    vr.add_argument("--prior", nargs="*", default=[])
    vr.add_argument("--already-upgraded", nargs="*", default=[])
    vr.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 8) - 2))
    vr.set_defaults(func=cmd_verify)

    ns = ap.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
