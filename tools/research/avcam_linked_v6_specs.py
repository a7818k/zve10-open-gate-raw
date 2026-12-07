"""Linked Unicorn Function Scale Engine v6 — 3-State OSAL UIPC Replay (E7038).

Extends ``TagHarnessV2`` (``E7037``) across Shard ``9R`` functions outside
Slot 4's active VA band ``[0x63aa0000, 0x63c40000)``, combining four genuine
``osal_uipc.ko`` runtime states with zero synthesized callee returns
(``stub_hits == []``, ``unhandled_ext_hits == []``):

1. **State 0 (pre-``k_uipc_init``):** ``osal_uipc.ko`` genuinely returns
   ``OSAL_ERR_UNINIT`` / ``OSAL_ERR_NOEXS`` on initial pool/queue/sem calls.
2. **State 1 (initialized ``k_uipc_init`` + ``k_osal_init``, unregistered queues):**
   ``osal_valloc_msg_wait`` allocates real UIPC pool buffers while unregistered
   ``osal_snd_msg`` / ``osal_snd_sync_msg`` genuinely return ``!= 0``.
3. **State 2A (registered observed queues with ``av-cam.bin`` ``ret0`` peer callback
   + signaled semaphores):** ``osal_snd_*``, ``osal_snd_sync_*``, and
   ``osal_wai_sem_tmo`` genuinely return ``0`` (``E_OK``).
4. **State 2B (registered observed sync queues with ``av-cam.bin`` ``ret1`` peer
   callback):** exercises nonzero peer-reply status arms after synchronous UIPC
   delivery, together with register/``cmp_imms``/``scalar_reads`` perturbations.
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

from capstone import Cs
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ

try:
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_s9r_tag_v2_specs as tv2
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_s9r_tag_v2_specs as tv2

from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0

BASE = lv5.BASE
CODE_END = lv5.CODE_END
EVIDENCE = "E7038"
ROLE_SPEC_READY = "linked_v6"
ROLE_UPGRADE_SR = "linked_v6_upgrade"
ROLE_DECOMPILED = "linked_v6_decompiled"

# Avoid Slot 4's active S9R VA band (#840, #846) to guarantee zero PR conflicts
SLOT4_MIN = 0x63AA0000
SLOT4_MAX = 0x63C40000


class LinkedHarnessV6(tv2.TagHarnessV2):
    """3-State OSAL UIPC 6-binary linked Unicorn VM for Scale Engine v6."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        off_ret1 = self.img.find(b"\x01\x20\x70\x47")
        while off_ret1 >= 0 and off_ret1 % 2 != 0:
            off_ret1 = self.img.find(b"\x01\x20\x70\x47", off_ret1 + 1)
        self.avcam_ret1_cb = (BASE + off_ret1) | 1 if off_ret1 >= 0 else self.avcam_ret0_cb

    def _register_observed_queues(self, qids: list[int], peer_cb: int) -> None:
        for idx_q, q in enumerate(qids[:12]):
            self._call_arm(self.uipc_fns["osal_reg_msg_queue_cb"], q, self.priv + 0x70000 + 8 * idx_q, peer_cb, 0)
            self._call_arm(self.uipc_fns["osal_reg_sync_msg_queue_cb"], q, self.priv + 0x71000 + 8 * idx_q, peer_cb, 1 if peer_cb == self.avcam_ret1_cb else 0)
            self._call_arm(self.uipc_fns["osal_sig_sem"], q)

    def replay_v6(
        self,
        md: Cs,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges: list[tuple[int, int]],
        cmp_imms: list[int],
    ) -> tuple[str, list[str], list[int], int, str]:
        vptr = lv4.resolve_vptr_v4(self.img, witness)
        p0, p1, p2, p3 = self.p0, self.p1, self.p2, self.p3

        seen_ids: list[int] = []
        zero_bss: list[int] = []
        scalar_reads: list[int] = []

        def on_mr(u, _acc, addr: int, _rsz: int, _v: int, _d: object) -> None:
            if lv5._in_logger(u.reg_read(UC_ARM_REG_PC)):
                return
            a4 = addr & ~3
            if CODE_END <= addr <= 0x649FFFC0:
                w = struct.unpack("<I", u.mem_read(a4, 4))[0]
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 20:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END) and a4 not in scalar_reads and len(scalar_reads) < 16:
                    scalar_reads.append(a4)
            elif (
                0x00010000 <= addr < 0x00050000
                or 0x20000000 <= addr < 0x20050000
                or 0xF0000000 <= addr < 0xFF000000
            ):
                if a4 not in scalar_reads and len(scalar_reads) < 20:
                    scalar_reads.append(a4)

        def on_q(u, a: int, _s: int, _d: object) -> None:
            if a in self.uipc_watch_pcs and len(seen_ids) < 20:
                qv = u.reg_read(UC_ARM_REG_R0)
                if 0 < (qv & 0xFFFF) < 0x8000 and qv not in seen_ids:
                    seen_ids.append(qv)

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        hq = self.mu.hook_add(UC_HOOK_CODE, on_q, begin=0x00100000, end=0x00108000)
        dummy_tpcs: list[int] = []
        try:
            self.set_uipc_mode(False)
            self._run_once(entry_va, vptr, (p0, p1, p2, p3), self.zero_low4, False, False, [], [], dummy_tpcs, step_cap=100_000)
            self.set_uipc_mode(True)
            self._run_once(entry_va, vptr, (p0, p1, p2, p3), self.zero_low4, True, False, list(zero_bss), [], dummy_tpcs, step_cap=100_000)
            if seen_ids:
                self._register_observed_queues(list(seen_ids), self.avcam_ret0_cb)
                self._run_once(entry_va, vptr, (p0, p1, p2, p3), self.one_low4, True, True, list(zero_bss), [], dummy_tpcs, step_cap=100_000)
        finally:
            self.mu.hook_del(hm)

        vals = [0, 1, 2, 3, 0xFF, 0xFFFFFFFF]
        for x in cmp_imms[:4]:
            if x not in vals:
                vals.append(x)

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

        def record_if_clean(pname: str, regs: tuple[int, int, int, int], ret_r0: int | None) -> bool:
            if ret_r0 is None:
                return False
            clean_names.append(pname)
            clean_returns.append(ret_r0)
            clean_vis.update(tpcs)
            for a, b in zip(tpcs, tpcs[1:]):
                clean_edg.add((a, b))
            receipt_items.append([pname, list(regs), ret_r0, len(tpcs)])
            return len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)

        try:
            # Phase 0: Pre-k_uipc_init (State 0)
            self.set_uipc_mode(False)
            for pname, regs, lf, pbss, trc in (
                ("s0_a", (p0, p1, p2, p3), self.zero_low4, False, False),
                ("s0_bss", (p0, p1, p2, p3), self.zero_low4, True, False),
                ("s0_trc", (p0 + 0x100, p1 + 0x100, p2 + 0x100, p3 + 0x100), self.one_low4, True, True),
                ("s0_n0", (0, p1, p2, p3), self.zero_low4, False, False),
                ("s0_n1", (p0, 0, p2, p3), self.zero_low4, False, False),
                ("s0_eq0", (0, 0, 0, 0), self.zero_low4, True, False),
            ):
                if record_if_clean(pname, regs, self._run_once(entry_va, vptr, regs, lf, pbss, trc, zero_bss, [], tpcs)):
                    break

            # Phase 1: Initialized UIPC pools, unregistered target queues (State 1)
            if not (len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)):
                self.set_uipc_mode(True)
                for pname, regs, lf, pbss, trc in (
                    ("s1_a", (p0, p1, p2, p3), self.zero_low4, True, False),
                    ("s1_b", (p0 + 0x100, p1 + 0x100, p2 + 0x100, p3 + 0x100), self.one_low4, True, True),
                    ("s1_r0_0", (0, p1, p2, p3), self.zero_low4, True, False),
                    ("s1_r0_1", (1, p1, p2, p3), self.one_low4, True, False),
                    ("s1_r1_0", (p0, 0, p2, p3), self.zero_low4, True, False),
                    ("s1_eq23", (p0, p1, p2, p2), self.zero_low4, True, False),
                ):
                    if record_if_clean(pname, regs, self._run_once(entry_va, vptr, regs, lf, pbss, trc, zero_bss, [], tpcs)):
                        break

            # Phase 2A: Registered observed queues (ret0 callback) + signaled semaphores
            if seen_ids and not (len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)):
                self.set_uipc_mode(True)
                self._register_observed_queues(list(seen_ids), self.avcam_ret0_cb)
                s2_runs: list[tuple[str, tuple[int, int, int, int], bytes, bool, list[tuple[int, int]]]] = [
                    ("s2_a", (p0, p1, p2, p3), self.zero_low4, False, []),
                    ("s2_b", (p0 + 0x100, p1 + 0x100, p2 + 0x100, p3 + 0x100), self.one_low4, True, []),
                    ("s2_n0", (0, p1, p2, p3), self.zero_low4, False, []),
                    ("s2_n1", (p0, 0, p2, p3), self.zero_low4, False, []),
                    ("s2_eq1", (1, 1, 1, 1), self.one_low4, True, []),
                ]
                for v in vals[:5]:
                    s2_runs.append((f"s2_r0_{v:#x}", (v, p1, p2, p3), self.zero_low4, False, []))
                    s2_runs.append((f"s2_r1_{v:#x}", (p0, v, p2, p3), self.zero_low4, False, []))
                    s2_runs.append((f"s2_r2_{v:#x}", (p0, p1, v, p3), self.zero_low4, False, []))
                for sa in scalar_reads[:12]:
                    for v in vals[:4]:
                        s2_runs.append((f"s2_m_{sa:#x}_{v:#x}", (p0, p1, p2, p3), self.zero_low4, False, [(sa, v)]))
                for pname, regs, lf, trc, mp in s2_runs:
                    for idx_q, q in enumerate(seen_ids[:8]):
                        self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                    if record_if_clean(pname, regs, self._run_once(entry_va, vptr, regs, lf, True, trc, zero_bss, mp, tpcs)):
                        break

            # Phase 2B: Registered observed sync queues with nonzero peer reply (ret1 callback)
            if seen_ids and not (len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)):
                self.set_uipc_mode(True)
                self._register_observed_queues(list(seen_ids), self.avcam_ret1_cb)
                for pname, regs, lf, trc in (
                    ("s2e_a", (p0, p1, p2, p3), self.zero_low4, False),
                    ("s2e_b", (p0, p1, p2, p3), self.one_low4, True),
                    ("s2e_r0_1", (1, p1, p2, p3), self.one_low4, False),
                ):
                    if record_if_clean(pname, regs, self._run_once(entry_va, vptr, regs, lf, True, trc, zero_bss, [], tpcs)):
                        break
        finally:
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


def resolve_and_decode_v6(
    book: lv3.WitnessBookV3,
    va: int,
    size: int,
    origins: tuple[str, ...],
) -> tuple[int, dict, tuple[set[int], list[tuple[int, int]], list[int], list[int], int] | None] | None:
    res = lv4.resolve_and_decode_v4(book, va, size)
    if res is not None:
        return res
    if va < lv3.HEADER_CODE_MIN or va in book.lit_halfwords:
        return None

    # Check caller-witnessed functions with >960 instructions or indirect switch tables
    wit_cand: tuple[int, dict] | None = None
    res_base = book.base_book.resolve(va)
    if res_base is not None:
        wit_cand = (res_base[0], res_base[1])
    else:
        for d in range(0, lv3.MAX_SHRINKWRAP_OFFSET + 1, 2):
            cand = va - d
            if cand < lv3.HEADER_CODE_MIN or cand in book.lit_halfwords:
                continue
            if d > 0 and cand in book.index.rows:
                break
            w = book.extra_witness.get(cand)
            bw = book.bw_sites.get(cand)
            if w is not None:
                ow = dict(w)
                if d > 0:
                    ow["prologue_offset"] = d
                wit_cand = (cand, ow)
                break
            if bw:
                ext_s = [s for s in bw if s < cand or s >= va + size]
                if ext_s:
                    ow = {"kind": "bw-branch", "site": f"{ext_s[0]:#010x}", "external_bw_sites": len(ext_s)}
                    if d > 0:
                        ow["prologue_offset"] = d
                    wit_cand = (cand, ow)
                    break

    if wit_cand is not None:
        ent_va, wit = wit_cand
        cfg_wide = lv3.v2.decode_local_cfg_v2(book.img, book.md_strict, ent_va, va + size, max_insns=4096)
        if cfg_wide is not None and va in cfg_wide[0]:
            return ent_va, wit, cfg_wide
        # Witnessed indirect-switch function -> linear Capstone decode (DECOMPILED only)
        return ent_va, wit, None

    # Uncalled Thumb-2 prologue function with clean strict CFG (per E2850)
    if "prologue" in origins:
        cfg_prol = lv3.v2.decode_local_cfg_v2(book.img, book.md_strict, va, va + size, max_insns=4096)
        if cfg_prol is not None and va in cfg_prol[0] and len(cfg_prol[0]) >= 2:
            return va, {"kind": "prologue-cfg"}, cfg_prol
    return None


def examine_row_v6(
    harness: LinkedHarnessV6,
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
    resolved = resolve_and_decode_v6(book, va, size, origins)
    if resolved is None:
        reason = "literal-pool-or-header" if (va < lv3.HEADER_CODE_MIN or va in book.lit_halfwords) else "no-entry-witness-or-cfg"
        row.update(status="rejected", reason=reason)
        return row
    entry_va, witness, cfg = resolved
    if cfg is None:
        if upgrade_mode:
            row.update(status="rejected", reason="not-upgraded")
            return row
        raw_slice = harness.img[va - BASE : va - BASE + size]
        ins_list = list(book.md_strict.disasm(raw_slice, va))
        if not ins_list:
            row.update(status="rejected", reason="empty-switch-disasm")
            return row
        if leaf_specs._range_cited(cited, min(entry_va, va) - 2, va + 4):
            row.update(status="rejected", reason="already-cited")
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

    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    if not upgrade_mode and leaf_specs._range_cited(cited, min(entry_va, va) - 2, va + 4):
        row.update(status="rejected", reason="already-cited")
        return row

    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v6(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, cmp_imms
    )
    # Require a concrete caller witness for SPEC_READY; uncalled prologue-cfg rows cap at DECOMPILED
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


def ledger_record(row: dict) -> dict:
    rec = lv4.ledger_record(row)
    rec["roles"] = list(row["roles"])
    return rec


def check_ledger(
    records: list[dict],
    prior_unmapped_records: list[dict] = (),
    prior_decompiled_vas: set[int] | None = None,
) -> Counter:
    prior_vas: set[int] = set()
    for p in prior_unmapped_records:
        prior_vas.add(int(p["va"], 16))
        if p.get("entry_va"):
            prior_vas.add(int(p["entry_va"], 16))
    seen: set[int] = set()
    seen_entries: set[int] = set()
    transitions: Counter = Counter()
    prev_va = -1
    for rec in records:
        va = int(rec["va"], 16)
        ent = int(rec.get("entry_va", rec["va"]), 16)
        if va <= prev_va:
            raise ValueError(f"{rec['va']}: ledger is not strictly sorted by va")
        prev_va = va
        if va in seen:
            raise ValueError(f"{rec['va']}: duplicate va in v6 ledger")
        from_st = rec["from_state"]
        to_st = rec["state"]
        roles = rec.get("roles", [])
        if from_st == "UNMAPPED":
            if va in prior_vas or ent in prior_vas or ent in seen_entries:
                raise ValueError(f"{rec['va']}: overlaps prior or sibling ledger entry")
            if to_st == "SPEC_READY":
                if roles != [ROLE_SPEC_READY] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                    raise ValueError(f"{rec['va']}: invalid SPEC_READY contract")
            elif to_st == "DECOMPILED":
                if roles != [ROLE_DECOMPILED] or rec["body_insns"] < 1:
                    raise ValueError(f"{rec['va']}: invalid DECOMPILED contract")
            else:
                raise ValueError(f"{rec['va']}: unexpected state {to_st}")
            seen_entries.add(ent)
        elif from_st == "DECOMPILED":
            if to_st != "SPEC_READY" or roles != [ROLE_UPGRADE_SR] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid upgrade contract")
            if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
                raise ValueError(f"{rec['va']}: upgraded VA not present in prior DECOMPILED ledgers")
        else:
            raise ValueError(f"{rec['va']}: unknown from_state {from_st}")
        seen.add(va)
        transitions[(rec["shard"], from_st, to_st)] += 1
    return transitions


_W6: dict[str, object] = {}


def _init_worker(tar_str: str, db_str: str, root_str: str, cited: list[int]) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV6(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W6["harness"] = harness
    _W6["index"] = index
    _W6["book"] = book
    _W6["cited"] = cited


def _scan_task(item: tuple[int, bool]) -> dict:
    va, upg = item
    return examine_row_v6(_W6["harness"], _W6["index"], _W6["book"], _W6["cited"], va, upgrade_mode=upg)


def _verify_task(rec: dict) -> tuple[str, dict]:
    va = int(rec["va"], 16)
    upg = rec.get("from_state") == "DECOMPILED"
    return rec["va"], examine_row_v6(_W6["harness"], _W6["index"], _W6["book"], [], va, upgrade_mode=upg)


def scan(
    tar_root: Path,
    database: Path,
    out_dir: Path,
    repo_root: Path,
    cited_rev: str,
    prior_paths: list[Path],
    upgrade_paths: list[Path],
    already_upgraded_paths: list[Path],
    jobs: int = 8,
) -> dict:
    index = leaf_specs.Index(database)
    low, high = index.code[0]
    rev = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", cited_rev],
        capture_output=True,
        check=True,
        text=True,
    ).stdout.strip()
    cited_set = set(lv5.s9r_credited_addresses(repo_root, rev, low, high))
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

    already_upgraded: set[int] = set()
    for p in already_upgraded_paths:
        if Path(p).is_file():
            for rec in leaf_specs.read_ledger(Path(p)):
                already_upgraded.add(int(rec["va"], 16))

    tasks: list[tuple[int, bool]] = [
        (va, False)
        for va in sorted(index.rows)
        if va not in prior_vas
        and index.shard(va) == "9R"
        and not (SLOT4_MIN <= va < SLOT4_MAX)
    ]
    upgrade_vas: set[int] = set()
    for p in upgrade_paths:
        if Path(p).is_file():
            for rec in leaf_specs.read_ledger(Path(p)):
                if rec.get("state") == "DECOMPILED":
                    v = int(rec["va"], 16)
                    sh = rec.get("shard", rec.get("domain"))
                    if v not in already_upgraded and sh == "9R" and not (SLOT4_MIN <= v < SLOT4_MAX):
                        upgrade_vas.add(v)
    for v in sorted(upgrade_vas):
        tasks.append((v, True))

    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), str(repo_root), cited),
    ) as pool:
        rows = list(pool.map(_scan_task, tasks, chunksize=32))
    reasons = Counter(r.get("reason", r["status"]) for r in rows)
    payload = {
        "schema_version": 6,
        "avcam_sha256": lv3.v2.AVCAM_SHA256,
        "cited_revision": rev,
        "examined": len(rows),
        "summary": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "linked_v6_scan.json"
    out_path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    print(f"examined {len(rows)} rows -> {out_path}")
    for k, cnt in sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {cnt:6d}  {k}")
    return payload


def verify(
    tar_root: Path,
    database: Path,
    ledger_paths: list[Path],
    prior_paths: list[Path],
    already_upgraded_paths: list[Path] = (),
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
    for p in already_upgraded_paths:
        for rec in leaf_specs.read_ledger(p):
            prior_dec_vas.discard(int(rec["va"], 16))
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
    print(f"verified {len(all_records)} linked_v6 ledger rows: {dict(transitions)}")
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
    p_scan.add_argument("--already-upgraded", type=Path, nargs="*", default=[])
    p_scan.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("tar_root", type=Path)
    p_ver.add_argument("database", type=Path)
    p_ver.add_argument("ledgers", type=Path, nargs="+")
    p_ver.add_argument("--root", type=Path, default=Path("."))
    p_ver.add_argument("--prior", type=Path, nargs="*", default=[])
    p_ver.add_argument("--already-upgraded", type=Path, nargs="*", default=[])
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
            args.already_upgraded,
            args.jobs,
        )
        return 0
    if args.cmd == "verify":
        verify(
            args.tar_root,
            args.database,
            args.ledgers,
            args.prior,
            args.already_upgraded,
            args.root,
            args.jobs,
        )
        return 0
    raise AssertionError(args.cmd)


if __name__ == "__main__":
    raise SystemExit(main())
