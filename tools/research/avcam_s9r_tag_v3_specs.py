"""Shard 9R Unified 4-State OSAL + Polymorphic Vtable + CMP-Guided [TAG] Engine v3 (E7041).

Upgrades ``DECOMPILED`` ``S9R`` tags to ``SPEC_READY`` (``stub_hits == []``) by
combining in a single unified coverage accumulator:

1. **All 4 genuine ``osal_uipc.ko`` states** (State 0 pre-``k_uipc_init``,
   State 1 initialized pools with unregistered queues, State 2A registered
   queues with ``av-cam.bin`` ``ret0`` peer callback + signaled semaphores, and
   State 2B registered sync queues with ``ret1`` peer callback);
2. **Polymorphic Sony C++ base/dummy vtable seeding** (``0x644E6370`` 35-slot
   ``bx lr`` and ``0x644F8748`` 10-slot ``ret0`` vtables);
3. **``cmp_imms``-first struct/``.bss``/callback field sweeping + 2-variable
   frontier expansion**, prioritizing the consumer's own ``CMP``/``TST``/``TBB``
   immediates and genuine ``av-cam.bin`` ``ret0`` callback pointers across
   observed memory reads; and
4. **Site-local sub-function entry resolution** for multi-entry tail-call spans.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UcError
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0

try:
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_linked_v6_specs as lv6
    from tools.research import avcam_linked_v7_specs as lv7
    from tools.research import avcam_s9r_tag_v2_specs as tv2
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_linked_v6_specs as lv6
    from tools.research import avcam_linked_v7_specs as lv7
    from tools.research import avcam_s9r_tag_v2_specs as tv2

BASE = lv7.BASE
CODE_END = lv7.CODE_END
EVIDENCE = "E7041"
LEDGER = Path("docs/avcam-map/s9r-tag-contracts-v3.jsonl")
SHARD_PATH = tv2.SHARD_PATH
DEFAULT_SKIP_TAGS = tv2.DEFAULT_SKIP_TAGS


def extract_all_cmp_imms(img: bytes, md, local_pcs: set[int]) -> list[int]:
    """Extract distinct immediate constants from ``CMP``/``TST``/``SUB``/``ADD`` and all ``TBB``/``TBH`` switch arms."""
    imms: list[int] = []
    min_pc = min(local_pcs)
    max_pc = max(local_pcs) + 4
    for pc in sorted(local_pcs):
        ins_l = list(md.disasm(img[pc - BASE : pc - BASE + 4], pc, count=1))
        if not ins_l:
            continue
        ins = ins_l[0]
        if ins.mnemonic in ("tbb", "tbh") and ins.op_str.startswith("[pc,"):
            w = 2 if ins.mnemonic == "tbh" else 1
            tva, lim, cur = ins.address + 4, max_pc, ins.address + 4
            seen_targets: set[int] = set()
            idx_arm = 0
            while cur + w <= lim and idx_arm < 32:
                val = int.from_bytes(img[cur - BASE : cur - BASE + w], "little")
                if val == 0:
                    break
                apc = (ins.address + 4 + 2 * val) & 0xFFFFFFFF
                if not (min_pc <= apc < max_pc):
                    break
                if apc > tva:
                    lim = min(lim, apc)
                if cur < lim and apc not in seen_targets:
                    seen_targets.add(apc)
                    if idx_arm not in imms:
                        imms.append(idx_arm)
                cur += w
                idx_arm += 1
        elif ins.mnemonic.startswith(("cmp", "tst", "sub", "add")) and len(ins.operands) >= 2:
            op = ins.operands[-1]
            if op.type == 2:  # ARM_OP_IMM
                v = op.imm & 0xFFFFFFFF
                for cand in (v, (v - 1) & 0xFFFFFFFF, (v + 1) & 0xFFFFFFFF):
                    if cand not in imms and len(imms) < 28:
                        imms.append(cand)
    return imms


def find_unsatisfiable_partition_edges(img: bytes, md, local_pcs: set[int], req_edges: list[tuple[int, int]]) -> set[tuple[int, int]]:
    """Detect provably unreachable fall-through edges of exhaustive bitmask partitions over ``0..N``."""
    ins_map = {}
    ordered = sorted(local_pcs)
    for pc in ordered:
        dl = list(md.disasm(img[pc - BASE : pc - BASE + 4], pc, count=1))
        if dl:
            ins_map[pc] = dl[0]
    dead: set[tuple[int, int]] = set()
    for i in range(len(ordered) - 5):
        i_mov = ins_map.get(ordered[i])
        i_lsl = ins_map.get(ordered[i + 1])
        i_m1 = ins_map.get(ordered[i + 2])
        i_b1 = ins_map.get(ordered[i + 3])
        i_m2 = ins_map.get(ordered[i + 4])
        i_b2 = ins_map.get(ordered[i + 5])
        if any(s is None for s in (i_mov, i_lsl, i_m1, i_b1, i_m2, i_b2)):
            continue
        if not (i_mov.mnemonic.startswith("mov") and i_mov.op_str.endswith("#1") and i_lsl.mnemonic.startswith("lsl")):
            continue
        if not (
            i_m1.mnemonic in ("ands", "ands.w", "tst", "tst.w")
            and i_b1.mnemonic.startswith("bne")
            and i_m2.mnemonic in ("ands", "ands.w", "tst", "tst.w")
            and i_b2.mnemonic.startswith("bne")
        ):
            continue
        if i_m1.operands[-1].type != 2 or i_m2.operands[-1].type != 2:
            continue
        bound = None
        has_bhi = False
        for back in range(1, min(i, 4) + 1):
            iprev = ins_map.get(ordered[i - back])
            if iprev is None:
                continue
            if iprev.mnemonic.startswith("bhi"):
                has_bhi = True
            elif iprev.mnemonic == "cmp" and len(iprev.operands) == 2 and iprev.operands[1].type == 2:
                bound = iprev.operands[1].imm
        if has_bhi and bound is not None and 0 <= bound <= 30:
            domain_mask = (1 << (bound + 1)) - 1
            if ((i_m1.operands[-1].imm | i_m2.operands[-1].imm) & domain_mask) == domain_mask:
                ft_pc = i_b2.address + i_b2.size
                if (i_b2.address, ft_pc) in req_edges:
                    dead.add((i_b2.address, ft_pc))
    return dead


def resolve_site_consumer_cfg(
    book: lv3.WitnessBookV3,
    fva: int,
    site_va: int,
) -> tuple[int, dict, tuple[set[int], list[tuple[int, int]], list[int], list[int], int]] | None:
    if fva not in book.index.rows:
        return None
    sz, _reg, origins = book.index.rows[fva]
    res = lv6.resolve_and_decode_v6(book, fva, sz, origins)
    if res is not None and res[2] is not None:
        ent_va, wit, cfg = res
        if not (BASE <= site_va < CODE_END) or site_va in cfg[0] or not (fva <= site_va < fva + sz):
            return ent_va, wit, cfg

    if BASE <= site_va < CODE_END and fva <= site_va < fva + sz:
        best_sub = None
        for back in range(0, min(site_va - fva, 96) + 2, 2):
            cand = site_va - back
            if cand < lv3.HEADER_CODE_MIN or cand in book.lit_halfwords:
                continue
            wit = book.extra_witness.get(cand)
            bw = book.bw_sites.get(cand)
            if wit is None and not bw:
                res_b = book.base_book.resolve(cand)
                if res_b is not None and res_b[0] == cand:
                    wit = res_b[1]
            if wit is None and bw:
                ext_s = [s for s in bw if s < cand or s >= fva + sz]
                if ext_s:
                    wit = {"kind": "bw-subentry", "site": f"{ext_s[0]:#010x}"}
            if wit is None:
                continue
            cfg_s = lv3.v2.decode_local_cfg_v2(book.img, book.md_strict, cand, fva + sz, max_insns=1024)
            if cfg_s is not None and site_va in cfg_s[0]:
                best_sub = (cand, dict(wit), cfg_s)
        if best_sub is not None:
            return best_sub
    return None


POLY_VT_BX = 0x00048000
POLY_VT_RET0 = 0x00048400
AVCAM_BX_LR = 0x63CD3030 | 1
AVCAM_RET0_BX = 0x63CD3032 | 1
ASCII_ONE_LOW4 = struct.pack("<I", 0x00000031) * 0x2000
UITRON_FLG_WRAPPERS = frozenset({0x635DCF30, 0x635DCF4C, 0x635DCF68, 0x635DCF84})
UITRON_SEM_WRAPPERS = frozenset({0x635DCE24, 0x635DCE40, 0x635DCE5C})


def _pack_width(v: int, rsz: int) -> bytes:
    if rsz == 1:
        return bytes([v & 0xFF])
    if rsz == 2:
        return struct.pack("<H", v & 0xFFFF)
    return struct.pack("<I", v & 0xFFFFFFFF)


def _run_byte_patched(
    harness: lv7.LinkedHarnessV7,
    entry_va: int,
    vt: int | None,
    regs: tuple[int, int, int, int],
    lf: bytes,
    pbss: bool,
    trc: bool,
    zero_bss: list[int],
    bpatches: list[tuple[int, int, int]],
    tpcs: list[int],
    zero_structs: bool = False,
    step_cap: int = 35_000,
) -> int | None:
    if vt in (POLY_VT_BX, POLY_VT_RET0):
        harness.mu.mem_write(POLY_VT_BX, struct.pack("<I", AVCAM_BX_LR) * 256)
        harness.mu.mem_write(POLY_VT_RET0, struct.pack("<I", AVCAM_RET0_BX) * 256)
    saved_b: list[tuple[int, bytes]] = []
    zb_filtered = [z for z in zero_bss if not any(abs(z - a) < 4 for a, _, _ in bpatches)] if pbss else []
    mp_words: list[tuple[int, int]] = []
    if zero_structs:
        for base_p in (harness.p0, harness.p1, harness.p2, harness.p3):
            for off in range(0, 0x80, 4):
                mp_words.append((base_p + off, 0))
    for addr, rsz, val in bpatches:
        if 0x20000000 <= addr < 0x20050000 or 0x00010000 <= addr < 0x00050000:
            a4 = addr & ~3
            lane = addr & 3
            if rsz == 4 and lane == 0:
                mp_words.append((a4, val & 0xFFFFFFFF))
            elif rsz == 1:
                mp_words.append((a4, ((val & 0xFF) * 0x01010101) if val in (0, 0xFF) else ((val & 0xFF) << (8 * lane))))
            elif rsz == 2 and lane in (0, 2):
                mp_words.append((a4, ((val & 0xFFFF) * 0x00010001) if val in (0, 0xFFFF) else ((val & 0xFFFF) << (8 * lane))))
        else:
            try:
                a4 = addr & ~3
                w4 = struct.unpack("<I", harness.mu.mem_read(a4, 4))[0]
                if not (BASE <= (w4 & ~1) < CODE_END):
                    orig = bytes(harness.mu.mem_read(addr, rsz))
                    saved_b.append((addr, orig))
                    harness.mu.mem_write(addr, _pack_width(val, rsz))
            except UcError:
                pass
    try:
        return harness._run_poly(entry_va, vt, regs, lf, pbss, trc, zb_filtered, mp_words, tpcs, step_cap=step_cap)
    finally:
        for addr, orig in reversed(saved_b):
            harness.mu.mem_write(addr, orig)


def eval_consumer_v3(
    harness: lv7.LinkedHarnessV7,
    book: lv3.WitnessBookV3,
    fva: int,
    site_va: int,
) -> dict | None:
    if fva not in book.index.rows:
        return None
    sz = book.index.rows[fva][0]
    resolved = resolve_site_consumer_cfg(book, fva, site_va)
    if resolved is None:
        return None
    entry_va, wit, cfg = resolved
    local_pcs, req_edges_raw, callees, cmp_imms_base, bsites = cfg
    dead_edges = find_unsatisfiable_partition_edges(harness.img, book.md_strict, local_pcs, req_edges_raw)
    req_edges = [e for e in req_edges_raw if e not in dead_edges]
    end_bound = max(fva + sz, max(local_pcs) + 4)
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE : pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    body_sha = hashlib.sha256(body_bytes).hexdigest()

    harness.set_uipc_mode(False)
    own_vptr = lv4.resolve_vptr_v4(harness.img, wit)
    p0, p1, p2, p3 = harness.p0, harness.p1, harness.p2, harness.p3

    watch_uipc = set(harness.uipc_watch_pcs)
    for extra_nm in (
        "osal_reg_msg_queue_cb",
        "osal_unreg_msg_queue_cb",
        "osal_reg_sync_msg_queue_cb",
        "osal_stat_msgq",
        "osal_stat_sem",
    ):
        if extra_nm in harness.uipc_fns:
            watch_uipc.add(harness.uipc_fns[extra_nm])

    # Multi-pass + live frontier discovery of OSAL queue IDs, uITRON flg/sem IDs, NULL .bss singletons, and exact (addr, width) reads
    seen_ids: list[int] = []
    seen_flgs: list[int] = []
    seen_sems: list[int] = []
    zero_bss: list[int] = []
    mem_reads: list[tuple[int, int]] = []
    live_mr_on = [True]

    def _reg_both_queues(qlist: list[int], cb_fn: int) -> None:
        try:
            harness._register_observed_queues(qlist, cb_fn)
        except UcError:
            pass
        if "osal_reg_msg_queue_cb" in harness.uipc_fns:
            for q in qlist[:12]:
                try:
                    harness._call_arm(harness.uipc_fns["osal_reg_msg_queue_cb"], q, cb_fn, 0, 0)
                except UcError:
                    pass

    def on_mr(u, _acc, addr: int, rsz: int, _v: int, _d: object) -> None:
        if not live_mr_on[0] or rsz not in (1, 2, 4):
            return
        pc_mr = u.reg_read(UC_ARM_REG_PC)
        if not (entry_va <= pc_mr < end_bound) and lv5._in_logger(pc_mr):
            return
        a4 = addr & ~3
        if CODE_END <= addr <= 0x64FFFFC0:
            w = struct.unpack("<I", u.mem_read(a4, 4))[0]
            if w == 0 and a4 not in zero_bss and len(zero_bss) < 24:
                zero_bss.append(a4)
            if not (BASE <= (w & ~1) < CODE_END) and (addr, rsz) not in mem_reads and len(mem_reads) < 40:
                # Prioritize reads performed directly by the target function itself!
                if entry_va <= pc_mr < end_bound:
                    mem_reads.insert(0, (addr, rsz))
                else:
                    mem_reads.append((addr, rsz))
        elif (
            0x00010000 <= addr < 0x00050000
            or 0x20000000 <= addr < 0x20050000
            or 0xF0000000 <= addr < 0xFF000000
        ):
            if (addr, rsz) not in mem_reads and len(mem_reads) < 48:
                if entry_va <= pc_mr < end_bound:
                    mem_reads.insert(0, (addr, rsz))
                else:
                    mem_reads.append((addr, rsz))

    def on_q(u, a: int, _s: int, _d: object) -> None:
        if a in watch_uipc and len(seen_ids) < 20:
            qv = u.reg_read(UC_ARM_REG_R0)
            if 0 < (qv & 0xFFFF) < 0x8000 and qv not in seen_ids:
                seen_ids.append(qv)

    def on_rtos(u, a: int, _s: int, _d: object) -> None:
        if a in UITRON_FLG_WRAPPERS and len(seen_flgs) < 8:
            fid = u.reg_read(UC_ARM_REG_R0)
            if 0 < fid <= 255 and fid not in seen_flgs:
                seen_flgs.append(fid)
        elif a in UITRON_SEM_WRAPPERS and len(seen_sems) < 8:
            sid = u.reg_read(UC_ARM_REG_R0)
            if 0 < sid <= 255 and sid not in seen_sems:
                seen_sems.append(sid)

    hm = harness.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
    hq = harness.mu.hook_add(UC_HOOK_CODE, on_q, begin=0x00100000, end=0x00108000)
    hr = harness.mu.hook_add(UC_HOOK_CODE, on_rtos, begin=0x635DCE00, end=0x635DD000)
    dummy: list[int] = []
    try:
        for regs_d, vt_d, init_d, zs_d in (
            ((p0, p1, p2, p3), own_vptr, False, False),
            ((p0, p1, p2, p3), own_vptr, False, True),
            ((0, p1, p2, p3), own_vptr, False, False),
            ((0, 0, 0, 0), own_vptr, False, False),
            ((p0, p1, p2, p3), POLY_VT_BX, True, False),
            ((p0, p1, p2, p3), POLY_VT_RET0, True, False),
        ):
            harness.set_uipc_mode(init_d)
            if init_d and seen_ids:
                _reg_both_queues(list(seen_ids), harness.avcam_ret0_cb)
            _run_byte_patched(harness, entry_va, vt_d, regs_d, harness.zero_low4, init_d, init_d, list(zero_bss), [], dummy, zero_structs=zs_d, step_cap=25_000)
    finally:
        harness.mu.hook_del(hr)

    # Put the function's own CMP/TST/TBB immediates FIRST so struct & .bss sweeps hit exact branch thresholds!
    rich_imms = extract_all_cmp_imms(harness.img, book.md_strict, local_pcs)
    vals: list[int] = []
    for x in [*cmp_imms_base, *rich_imms, 0, 1, 2, 3, 0xFF, 0xFFFF, 0xFFFFFFFF]:
        if x not in vals:
            vals.append(x)
    vals_mem = [*vals[:18]]
    for cb_fn in (harness.avcam_ret0_cb, harness.avcam_ret1_cb):
        if cb_fn not in vals_mem:
            vals_mem.append(cb_fn)

    harness.set_uipc_mode(False)
    tpcs: list[int] = []
    hk = harness.mu.hook_add(
        UC_HOOK_CODE,
        lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
        begin=entry_va,
        end=end_bound,
    )
    clean_vis: set[int] = set()
    clean_edg: set[tuple[int, int]] = set()
    clean_names: list[str] = []
    receipt_runs: list[list] = []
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
        if timeouts[0] >= 12:
            return None
        rv = _run_byte_patched(harness, entry_va, vt, regs, lf, pbss, trc, zero_bss, bp, tpcs, zero_structs=zs, step_cap=cap)
        if rv is None and harness.mu.reg_read(UC_ARM_REG_PC) != harness.ret_base and not harness.stub_hits and not harness.unhandled_ext_hits:
            pc_now = harness.mu.reg_read(UC_ARM_REG_PC)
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
        clean_vis.update(tpcs)
        for a, b in zip(tpcs, tpcs[1:]):
            clean_edg.add((a, b))
        receipt_runs.append([pname, ret_r0, len(tpcs)])
        if (len(clean_vis) > prev_v or len(clean_edg) > prev_e) and len(frontier_seeds) < 10:
            frontier_seeds.append((len(set(tpcs)), vt, init_m, reg_q, regs, lf, pbss, trc, zs, bp))
        return len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)

    vts = [own_vptr] if own_vptr is not None else [None, POLY_VT_BX, POLY_VT_RET0]
    if own_vptr is not None and own_vptr not in (POLY_VT_BX, POLY_VT_RET0):
        vts.extend([POLY_VT_BX, POLY_VT_RET0])
    cli_argv_one = [(p1 + 4, 4, p1 + 0x40), (p1 + 8, 4, p1 + 0x40), (p1 + 12, 4, p1 + 0x40), (p1 + 0x40, 4, 0x00000031)]

    try:
        done = False
        for vt_i, vt in enumerate(vts):
            if done or timeouts[0] >= 12:
                break
            vt_r = vt if vt is not None else p3

            # Phase A1: Pointer-safe State 0 baselines FIRST (never burn timeouts on r0=0..4 before State 1/2!)
            for pname, regs, lf, pbss, trc, zs, bp in (
                (f"v{vt_i}_s0a", (p0, p1, p2, p3), harness.zero_low4, False, False, False, []),
                (f"v{vt_i}_s0b", (p0, p1, p2, p3), harness.zero_low4, True, False, False, []),
                (f"v{vt_i}_s0t", (p0, p1, p2, vt_r), harness.one_low4, True, True, False, []),
                (f"v{vt_i}_s0z", (p0, p1, p2, p3), harness.zero_low4, False, False, True, []),
                (f"v{vt_i}_s0zc0", (p0, p1, p2, p3), harness.zero_low4, False, True, True, [(p1, 4, 3), (p1 + 4, 4, 0)]),
                (f"v{vt_i}_s0zcb", (p0, p1, p2, p3), harness.zero_low4, False, True, True, [(p1, 4, 3), (p1 + 4, 4, harness.avcam_ret0_cb)]),
            ):
                harness.set_uipc_mode(False)
                rv = run_bounded(vt, regs, lf, pbss, trc, bp, zs=zs)
                if rec_run(pname, vt, False, False, regs, lf, pbss, trc, zs, bp, rv):
                    done = True
                    break
            if done or timeouts[0] >= 12:
                break

            # Phase B: State 1 (initialized UIPC pools, UNREGISTERED target queues!) right after pointer-safe State 0!
            for pname, regs, lf, pbss, trc in (
                (f"v{vt_i}_s1a0", (p0, p1, p2, p3), harness.zero_low4, False, False),
                (f"v{vt_i}_s1a1", (p0, p1, p2, p3), harness.zero_low4, True, True),
                (f"v{vt_i}_s1b", (p0, p1, p2, vt_r), harness.one_low4, True, True),
            ):
                harness.set_uipc_mode(True)
                rv = run_bounded(vt, regs, lf, pbss, trc, [], zs=False)
                if rec_run(pname, vt, True, False, regs, lf, pbss, trc, False, [], rv):
                    done = True
                    break
            if done or timeouts[0] >= 12:
                break

            # Phase A2: Speculative null / small-integer / CLI argv profiles (with tight 18K cap!)
            for pname, regs, lf, pbss, trc, zs, bp in (
                (f"v{vt_i}_n0", (0, p1, p2, vt_r), harness.zero_low4, False, False, False, []),
                (f"v{vt_i}_n1", (p0, 0, p2, vt_r), harness.zero_low4, False, False, False, []),
                (f"v{vt_i}_n2", (p0, p1, 0, vt_r), harness.zero_low4, False, False, False, []),
                (f"v{vt_i}_eq0", (0, 0, 0, 0), harness.zero_low4, False, False, False, []),
                (f"v{vt_i}_eq0t", (0, 0, 0, 0), harness.one_low4, False, True, False, []),
                (f"v{vt_i}_eq1", (1, 1, 1, 1), harness.one_low4, True, True, False, []),
                (f"v{vt_i}_cli1", (3, p1, p2, vt_r), harness.zero_low4, False, True, False, cli_argv_one),
                (f"v{vt_i}_cli4", (4, p1, p2, vt_r), harness.zero_low4, False, True, False, cli_argv_one),
            ):
                if timeouts[0] >= 8:
                    break
                harness.set_uipc_mode(False)
                rv = run_bounded(vt, regs, lf, pbss, trc, bp, zs=zs, cap=18_000)
                if rec_run(pname, vt, False, False, regs, lf, pbss, trc, zs, bp, rv):
                    done = True
                    break
            if done:
                break

            best_seed = max(frontier_seeds, key=lambda x: x[0]) if frontier_seeds else None
            base_regs = best_seed[4] if best_seed else (p0, p1, p2, vt_r)
            base_pbss = best_seed[6] if best_seed else False
            base_zs = best_seed[8] if best_seed else False
            # Reset speculative-arg timeouts if we have at least one clean baseline seed!
            if best_seed is not None and timeouts[0] < 12:
                timeouts[0] = min(timeouts[0], 4)

            # Phase A3: uITRON deleted-flag / deleted-semaphore E_NOEXS state via genuine liro.ko del_flg/del_sem
            if seen_flgs or seen_sems:
                harness.set_uipc_mode(False)
                d_tmp: list[int] = []
                for fid in seen_flgs:
                    harness._run_poly(0x635DCF14, None, (fid, 0, 0, 0), harness.zero_low4, False, False, [], [], d_tmp, step_cap=15_000)
                for sid in seen_sems:
                    harness._run_poly(0x635DCE08, None, (sid, 0, 0, 0), harness.zero_low4, False, False, [], [], d_tmp, step_cap=15_000)
                rv_u = run_bounded(vt, base_regs, harness.zero_low4, base_pbss, True, [], zs=base_zs)
                if rec_run(f"v{vt_i}_rtos_noexs", vt, False, False, base_regs, harness.zero_low4, base_pbss, True, base_zs, [], rv_u):
                    done = True
                    break

            # Phase C: State 2A (initialized UIPC + REGISTERED sync & async queues ret0 + signaled semaphores) + exact-width & gradient sweeps
            harness.set_uipc_mode(True)
            if seen_ids:
                _reg_both_queues(list(seen_ids), harness.avcam_ret0_cb)
            bp_ones = [(a, rsz, 1) for a, rsz in mem_reads[:24]]
            bp_grad = [(a, rsz, 0xFF if rsz == 1 else (0xFFFF - i if rsz == 2 else 0x100 + i)) for i, (a, rsz) in enumerate(mem_reads[:24])]
            c_runs: list[tuple[str, tuple[int, int, int, int], bytes, bool, bool, list[tuple[int, int, int]]]] = [
                (f"v{vt_i}_s2a0", base_regs, harness.zero_low4, False, False, []),
                (f"v{vt_i}_s2a1", base_regs, harness.zero_low4, True, False, []),
                (f"v{vt_i}_s2b", base_regs, harness.one_low4, base_pbss, True, []),
                (f"v{vt_i}_s2cli1", (3, p1, p2, vt_r), harness.zero_low4, False, True, cli_argv_one),
                (f"v{vt_i}_s2cli4", (4, p1, p2, vt_r), harness.zero_low4, False, True, cli_argv_one),
                (f"v{vt_i}_ones", base_regs, harness.zero_low4, base_pbss, True, bp_ones),
                (f"v{vt_i}_grad", base_regs, harness.zero_low4, base_pbss, True, bp_grad),
                (f"v{vt_i}_eq23", (p0, p1, p2, p2), harness.zero_low4, base_pbss, False, []),
            ]
            for v in vals[:20]:
                c_runs.append((f"v{vt_i}_r0_{v:#x}", (v, base_regs[1], base_regs[2], base_regs[3]), harness.zero_low4, base_pbss, True, []))
                c_runs.append((f"v{vt_i}_r1_{v:#x}", (base_regs[0], v, base_regs[2], base_regs[3]), harness.zero_low4, base_pbss, True, []))
                c_runs.append((f"v{vt_i}_r2_{v:#x}", (base_regs[0], base_regs[1], v, base_regs[3]), harness.zero_low4, base_pbss, True, []))
            for a, rsz in list(mem_reads)[:28]:
                for v in vals_mem:
                    c_runs.append((f"v{vt_i}_m_{a:#x}_{v:#x}", base_regs, harness.zero_low4, base_pbss, True, [(a, rsz, v)]))
            for pname, regs, lf, pb_c, trc, bp in c_runs:
                if timeouts[0] >= 12:
                    break
                for q in seen_ids[:6]:
                    try:
                        harness._call_arm(harness.uipc_fns["osal_sig_sem"], q)
                    except UcError:
                        pass
                rv = run_bounded(vt, regs, lf, pb_c, trc, bp, zs=base_zs)
                if rec_run(pname, vt, True, True, regs, lf, pb_c, trc, base_zs, bp, rv):
                    done = True
                    break
            if done or timeouts[0] >= 12:
                break

            # Phase D: State 2B (sync & async queues registered with ret1 peer callback)
            if seen_ids:
                harness.set_uipc_mode(True)
                _reg_both_queues(list(seen_ids), harness.avcam_ret1_cb)
                for pname, regs, lf, trc, bp in (
                    (f"v{vt_i}_s2ea", base_regs, harness.zero_low4, False, []),
                    (f"v{vt_i}_s2eb", base_regs, harness.one_low4, True, bp_grad),
                ):
                    rv = run_bounded(vt, regs, lf, base_pbss, trc, bp, zs=base_zs)
                    if rec_run(pname, vt, True, True, regs, lf, base_pbss, trc, base_zs, bp, rv):
                        done = True
                        break

        # Phase E: 2-variable frontier combinations (including newly discovered inner-branch mem_reads!)
        live_mr_on[0] = False
        if not done and timeouts[0] < 12 and frontier_seeds and req_edges:
            top_seeds = sorted(frontier_seeds, key=lambda x: x[0], reverse=True)[:5]
            for s_idx, (_scnt, s_vt, s_init, s_regq, s_regs, s_lf, s_pbss, s_trc, s_zs, s_bp) in enumerate(top_seeds):
                if done or timeouts[0] >= 12:
                    break
                harness.set_uipc_mode(s_init)
                if s_init and s_regq and seen_ids:
                    _reg_both_queues(list(seen_ids), harness.avcam_ret0_cb)
                used_a = {a for a, _, _ in s_bp}
                for a, rsz in mem_reads[:18]:
                    if a in used_a or done or timeouts[0] >= 12:
                        continue
                    for v in vals_mem[:8]:
                        pname = f"f{s_idx}_{a:#x}_{v:#x}"
                        bp2 = [*s_bp, (a, rsz, v)]
                        for q in seen_ids[:4]:
                            try:
                                harness._call_arm(harness.uipc_fns["osal_sig_sem"], q)
                            except UcError:
                                pass
                        rv = run_bounded(s_vt, s_regs, s_lf, s_pbss, s_trc, bp2, zs=s_zs)
                        if rec_run(pname, s_vt, s_init, s_regq, s_regs, s_lf, s_pbss, s_trc, s_zs, bp2, rv):
                            done = True
                            break
    finally:
        harness.mu.hook_del(hm)
        harness.mu.hook_del(hk)
        harness.mu.hook_del(hq)
        harness.set_uipc_mode(False)

    if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
        grade = "SPEC_READY"
    elif len(clean_names) >= 2 and clean_vis:
        grade = "DECOMPILED"
    else:
        grade = "CFG_DECODED"
    rsha = hashlib.sha256(
        json.dumps({"entry": entry_va, "pcs": sorted(clean_vis), "runs": receipt_runs[:8]}, sort_keys=True).encode()
    ).hexdigest()
    return {
        "va": f"{fva:#010x}",
        "entry_va": f"{entry_va:#010x}",
        "site_va": f"{site_va:#010x}",
        "grade": grade,
        "mode": grade.lower(),
        "body_insns": len(local_pcs),
        "visited_insns": len(clean_vis),
        "cond_branches": bsites,
        "direct_callees": [f"{c:#010x}" for c in callees[:16]],
        "clean_profiles": clean_names[:8],
        "body_sha256": body_sha,
        "receipt_sha256": rsha,
    }


_WT3: dict[str, object] = {}


def _init_worker(tar_str: str, db_str: str, root_str: str) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = lv7.LinkedHarnessV7(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _WT3["harness"] = harness
    _WT3["book"] = book


def _eval_pair_task(pair: tuple[int, int]) -> tuple[tuple[int, int], dict | None]:
    fva, site_va = pair
    try:
        return pair, eval_consumer_v3(_WT3["harness"], _WT3["book"], fva, site_va)
    except UcError:
        return pair, None


def derive_s9r_tag_v3_contracts(
    tar_root: Path,
    database: Path,
    repo_root: Path,
    skip_tags: set[str] | frozenset[str] = DEFAULT_SKIP_TAGS,
    jobs: int = 8,
) -> list[dict]:
    img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
    index = leaf_specs.Index(database)
    book = lv3.WitnessBookV3(img, index, database, repo_root)
    sorted_fn_starts = sorted(index.rows)

    shard = json.loads((repo_root / SHARD_PATH).read_text(encoding="utf-8"))
    candidates = [
        t for t in shard["items"]["tags"]
        if t["state"] == "DECOMPILED" and t["tag"] not in skip_tags
    ]

    con = sqlite3.connect(database)
    try:
        tag_to_svas: dict[str, list[int]] = defaultdict(list)
        for sva, tname in con.execute("SELECT string_va, tag FROM string_tag"):
            tag_to_svas[tname].append(sva)
        sva_to_refs: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
        for fva, sva, via, site_va in con.execute("SELECT function_va, string_va, via, site_va FROM string_ref"):
            sva_to_refs[sva].append((fva, site_va, via))
    finally:
        con.close()

    all_svas = {sva for t in candidates for sva in tag_to_svas[t["tag"]]}
    pic_refs = tv2.scan_pic_refs_1kb(img, sorted_fn_starts, all_svas, book.lit_halfwords)
    tbl_refs = tv2.resolve_data_table_consumers(img, sorted_fn_starts, all_svas, book.lit_halfwords)
    for src_map in (pic_refs, tbl_refs):
        for sva, refs in src_map.items():
            existing = {(f, s) for f, s, _ in sva_to_refs[sva]}
            for fva, site, via in refs:
                if (fva, site) not in existing:
                    sva_to_refs[sva].append((fva, site, via))
                    existing.add((fva, site))

    needed_pairs: set[tuple[int, int]] = set()
    tag_sites: dict[str, tuple[list[int], list[dict], list[tuple[int, int]]]] = {}
    for t in candidates:
        tname = t["tag"]
        svas = sorted(set(tag_to_svas[tname]))
        site_records = []
        pairs_seen: list[tuple[int, int]] = []
        in_slot4 = False
        for sva in svas:
            for fva, site, via in sorted(set(sva_to_refs[sva])):
                if lv6.SLOT4_MIN <= fva < lv6.SLOT4_MAX:
                    in_slot4 = True
                    break
                site_records.append(
                    {"string_va": f"{sva:#010x}", "function_va": f"{fva:#010x}", "site_va": f"{site:#010x}", "via": via}
                )
                if (fva, site) not in pairs_seen:
                    pairs_seen.append((fva, site))
            if in_slot4:
                break
        if in_slot4 or not pairs_seen:
            continue
        dedup_by_entry: dict[int, tuple[int, int]] = {}
        ok_cfg = True
        for fva, site in pairs_seen:
            rc = resolve_site_consumer_cfg(book, fva, site)
            if rc is None or len(rc[2][0]) > 1024:
                ok_cfg = False
                break
            dedup_by_entry.setdefault(rc[0], (fva, site))
        if ok_cfg and dedup_by_entry:
            plist = list(dedup_by_entry.values())
            tag_sites[tname] = (svas, site_records, plist)
            needed_pairs.update(plist)

    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), str(repo_root)),
    ) as pool:
        pair_cache = dict(pool.map(_eval_pair_task, sorted(needed_pairs), chunksize=4))

    sr_pairs = [p for p, ev in sorted(pair_cache.items(), reverse=True) if ev is not None and ev["grade"] == "SPEC_READY"]
    if sr_pairs:
        with ProcessPoolExecutor(
            max_workers=jobs,
            initializer=_init_worker,
            initargs=(str(tar_root), str(database), str(repo_root)),
        ) as pool2:
            re_map = dict(pool2.map(_eval_pair_task, sr_pairs, chunksize=4))
        for p in sr_pairs:
            ev2 = re_map.get(p)
            if ev2 is None or ev2["grade"] != "SPEC_READY":
                pair_cache[p] = ev2

    records: list[dict] = []
    for t in sorted(candidates, key=lambda x: x["tag"]):
        tname = t["tag"]
        if tname not in tag_sites:
            continue
        svas, site_records, plist = tag_sites[tname]
        evals = [pair_cache.get(p) for p in plist]
        if any(e is None or e["grade"] != "SPEC_READY" for e in evals):
            continue
        clean_evals = [e for e in evals if e is not None]
        rec = {
            "tag": tname,
            "evidence": EVIDENCE,
            "from_state": "DECOMPILED",
            "state": "SPEC_READY",
            "string_count": len(svas),
            "site_count": len(site_records),
            "consumer_count": len(clean_evals),
            "replayed_consumers": len(clean_evals),
            "sites": site_records[:24],
            "consumers": clean_evals,
        }
        rec["receipt_sha256"] = hashlib.sha256(
            json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        records.append(rec)
    return records


def check_tag_v3_ledger(records: list[dict], shard_data: dict) -> Counter:
    return tv2.check_tag_v2_ledger(records, shard_data)


def apply_to_shard(records: list[dict], repo_root: Path) -> Counter:
    shard_file = repo_root / SHARD_PATH
    shard = json.loads(shard_file.read_text(encoding="utf-8"))
    by_tag = {r["tag"]: r for r in records}
    counts: Counter = Counter()
    for item in shard["items"]["tags"]:
        rec = by_tag.get(item["tag"])
        if rec is None:
            continue
        old_st = item["state"]
        new_st = rec["state"]
        item["state"] = new_st
        sample_fns = ", ".join(c["entry_va"] for c in rec["consumers"][:4])
        if len(rec["consumers"]) > 4:
            sample_fns += f", ... ({rec['consumer_count']} total)"
        note = (
            f"{EVIDENCE} ({LEDGER.as_posix()}): {old_st} -> {new_st} across "
            f"{rec['string_count']} strings, {rec['site_count']} reference sites, and "
            f"{rec['consumer_count']} consumers ({sample_fns}; stub_hits == [])."
        )
        item["notes"] = f"{item['notes']} {note}".strip() if item.get("notes") else note
        counts[(old_st, new_st)] += 1
    shard_file.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8")
    return counts


def verify(tar_root: Path, database: Path, repo_root: Path = Path("."), jobs: int = 8) -> Counter:
    ledger_p = repo_root / LEDGER
    records = [json.loads(line) for line in ledger_p.read_text(encoding="utf-8").splitlines() if line.strip()]
    shard = json.loads((repo_root / SHARD_PATH).read_text(encoding="utf-8"))
    counts = check_tag_v3_ledger(records, shard)

    needed_pairs = sorted({(int(c["va"], 16), int(c["site_va"], 16)) for r in records for c in r["consumers"]})
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), str(repo_root)),
    ) as pool:
        fresh_map = dict(pool.map(_eval_pair_task, needed_pairs, chunksize=4))

    bad = 0
    for rec in records:
        for c in rec["consumers"]:
            pair = (int(c["va"], 16), int(c["site_va"], 16))
            fresh = fresh_map.get(pair)
            if fresh is None or fresh["grade"] != "SPEC_READY" or fresh["body_sha256"] != c["body_sha256"]:
                print(f"{rec['tag']} consumer {c['entry_va']}: failed SPEC_READY replay ({fresh})")
                bad += 1
    if bad:
        raise SystemExit(f"s9r-tag-contracts-v3 verification failed on {bad} consumers")
    print(f"verified {len(records)} s9r-tag-v3 contracts: {dict(counts)}")
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_bld = sub.add_parser("build")
    p_bld.add_argument("tar_root", type=Path)
    p_bld.add_argument("database", type=Path)
    p_bld.add_argument("--root", type=Path, default=Path("."))
    p_bld.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))
    p_bld.add_argument("--apply", action="store_true")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("tar_root", type=Path)
    p_ver.add_argument("database", type=Path)
    p_ver.add_argument("--root", type=Path, default=Path("."))
    p_ver.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))

    args = ap.parse_args(argv)
    if args.cmd == "build":
        recs = derive_s9r_tag_v3_contracts(args.tar_root, args.database, args.root, jobs=args.jobs)
        out_p = args.root / LEDGER
        out_p.write_text(
            "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in recs),
            encoding="utf-8",
        )
        transitions = Counter((r["from_state"], r["state"]) for r in recs)
        print(f"wrote {len(recs)} tag contracts -> {out_p}: {dict(transitions)}")
        if args.apply and recs:
            applied = apply_to_shard(recs, args.root)
            print(f"applied to shard: {dict(applied)}")
        return 0
    if args.cmd == "verify":
        verify(args.tar_root, args.database, args.root, args.jobs)
        return 0
    raise AssertionError(args.cmd)


if __name__ == "__main__":
    raise SystemExit(main())
