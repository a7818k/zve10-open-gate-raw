"""Linked Unicorn Function & Tag Scale Engine v7 — Polymorphic Sony C++ Base-Vtable + 4-Phase OSAL Replay (E7040).

Advances ``avcam_linked_v6_specs`` (``E7038``–``E7039``) by pairing 4-phase
``osal_uipc.ko`` execution with **genuine ``av-cam.bin`` C++ base/dummy
vtables** on polymorphic object parameters and ``.bss`` singletons:

* ``VT_BX_35 = 0x644E6370``: a 35-slot (140-byte) ``av-cam.bin`` C++ vtable
  whose entries all point to genuine ``bx lr`` Thumb methods in ``.text``
  (``0x63c169c8..``), returning ``this != 0`` on virtual pointer/handle getters;
* ``VT_RET0_10 = 0x644F8748``: a 10-slot ``av-cam.bin`` C++ vtable whose entries
  point to genuine ``movs r0, #0; bx lr`` Thumb methods in ``.text``, returning
  ``0`` (``E_OK`` / ``NULL``) on virtual status/query methods;
* Both vtables are applied across ``(p0, p1, p2, p3, low_lvl1, low_lvl2)`` and
  pre-prologue ``r3`` (for ``ldr r3, [r1]`` shrink-wrapped virtual callers such
  as ``0x63a8c058`` ``[SCALAR_INFRA-NOF]``) while preserving plain pointer-chain
  data runs for non-polymorphic C structs (``stub_hits == []``,
  ``unhandled_ext_hits == []``).
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys

from capstone import Cs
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
    from tools.research import avcam_s9r_tag_v2_specs as tv2
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_linked_v6_specs as lv6
    from tools.research import avcam_s9r_tag_v2_specs as tv2

BASE = lv6.BASE
CODE_END = lv6.CODE_END
EVIDENCE = "E7040"
ROLE_UPGRADE_SR = "linked_v7_upgrade"
TAG_LEDGER_V3 = Path("docs/avcam-map/s9r-tag-contracts-v3.jsonl")

VT_BX_35 = 0x644E6370
VT_RET0_10 = 0x644F8748


class LinkedHarnessV7(lv6.LinkedHarnessV6):
    """Polymorphic Sony C++ base-vtable + 4-phase OSAL UIPC linked Unicorn VM."""

    def _run_poly(
        self,
        entry_va: int,
        poly_vt: int | None,
        regs: tuple[int, int, int, int],
        leaf_buf: bytes,
        pbss: bool,
        trace_on: bool,
        zero_bss: list[int],
        mp: list[tuple[int, int]],
        tpcs: list[int],
        step_cap: int = 150_000,
    ) -> int | None:
        r0, r1, r2, r3 = regs
        self.stub_hits.clear()
        self.unhandled_ext_hits.clear()
        tpcs.clear()
        self._prepare_scratch(poly_vt, r0, leaf_buf)
        if poly_vt is not None:
            vt_bytes = struct.pack("<I", poly_vt)
            for b in (self.p0, self.p1, self.p2, self.p3, self.low_lvl1, self.low_lvl2):
                self.mu.mem_write(b, vt_bytes)
        saved: list[tuple[int, int]] = []
        if trace_on:
            self.mu.mem_write(lv5.LIROSEQ_TRACE_VA, self.trace_ones)
        if pbss:
            for ba in zero_bss:
                try:
                    orig_b = struct.unpack("<I", self.mu.mem_read(ba, 4))[0]
                    saved.append((ba, orig_b))
                    self.mu.mem_write(ba, struct.pack("<I", self.p3))
                except UcError:
                    pass
        for ma, mv in mp:
            try:
                orig = struct.unpack("<I", self.mu.mem_read(ma, 4))[0]
                if not (BASE <= (orig & ~1) < CODE_END):
                    saved.append((ma, orig))
                    self.mu.mem_write(ma, struct.pack("<I", mv & 0xFFFFFFFF))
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
        for ma, orig in reversed(saved):
            self.mu.mem_write(ma, struct.pack("<I", orig))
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

    def replay_v7(
        self,
        md: Cs,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges: list[tuple[int, int]],
        cmp_imms: list[int],
    ) -> tuple[str, list[str], list[int], int, str]:
        own_vptr = lv4.resolve_vptr_v4(self.img, witness)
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
            if a in self.uipc_watch_pcs and len(seen_ids) < 16:
                qv = u.reg_read(UC_ARM_REG_R0)
                if 0 < (qv & 0xFFFF) < 0x8000 and qv not in seen_ids:
                    seen_ids.append(qv)

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        hq = self.mu.hook_add(UC_HOOK_CODE, on_q, begin=0x00100000, end=0x00108000)
        dummy: list[int] = []
        try:
            for dpass, vt_d in enumerate((own_vptr, VT_BX_35, VT_RET0_10)):
                self.set_uipc_mode(dpass > 0)
                self._run_poly(entry_va, vt_d, (p0, p1, p2, p3), self.zero_low4, dpass > 0, dpass == 2, list(zero_bss), [], dummy, step_cap=90_000)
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

        def rec_clean(pname: str, regs: tuple[int, int, int, int], ret_r0: int | None) -> bool:
            if ret_r0 is None:
                return False
            clean_names.append(pname)
            clean_returns.append(ret_r0)
            clean_vis.update(tpcs)
            for a, b in zip(tpcs, tpcs[1:]):
                clean_edg.add((a, b))
            receipt_items.append([pname, list(regs), ret_r0, len(tpcs)])
            return len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)

        vts_to_try = [own_vptr] if own_vptr is not None else [None, VT_BX_35, VT_RET0_10]
        if own_vptr is not None and own_vptr not in (VT_BX_35, VT_RET0_10):
            vts_to_try.extend([VT_BX_35, VT_RET0_10])

        try:
            done = False
            for vt_i, vt in enumerate(vts_to_try):
                if done:
                    break
                vt_reg = vt if vt is not None else p3
                # State 0 (pre-init UIPC) + polymorphic vtable
                self.set_uipc_mode(False)
                for pname, regs, lf, pbss, trc in (
                    (f"v{vt_i}_s0a", (p0, p1, p2, p3), self.zero_low4, False, False),
                    (f"v{vt_i}_s0b", (p0, p1, p2, p3), self.zero_low4, True, False),
                    (f"v{vt_i}_s0t", (p0, p1, p2, vt_reg), self.one_low4, True, True),
                    (f"v{vt_i}_n0", (0, p1, p2, vt_reg), self.zero_low4, False, False),
                    (f"v{vt_i}_n1", (p0, 0, p2, vt_reg), self.zero_low4, False, False),
                ):
                    if rec_clean(pname, regs, self._run_poly(entry_va, vt, regs, lf, pbss, trc, zero_bss, [], tpcs)):
                        done = True
                        break
                if done:
                    break

                # State 1/2 (initialized UIPC + registered queues) + polymorphic vtable
                self.set_uipc_mode(True)
                if seen_ids:
                    try:
                        self._register_observed_queues(list(seen_ids), self.avcam_ret0_cb if vt != VT_BX_35 else self.avcam_ret1_cb)
                    except UcError:
                        pass
                s_runs: list[tuple[str, tuple[int, int, int, int], bytes, bool, list[tuple[int, int]]]] = [
                    (f"v{vt_i}_s2a", (p0, p1, p2, p3), self.zero_low4, False, []),
                    (f"v{vt_i}_s2b", (p0, p1, p2, vt_reg), self.one_low4, True, []),
                    (f"v{vt_i}_r0_0", (0, p1, p2, vt_reg), self.zero_low4, False, []),
                    (f"v{vt_i}_r0_1", (1, p1, p2, vt_reg), self.one_low4, False, []),
                    (f"v{vt_i}_r1_0", (p0, 0, p2, vt_reg), self.zero_low4, False, []),
                    (f"v{vt_i}_r1_1", (p0, 1, p2, vt_reg), self.one_low4, False, []),
                    (f"v{vt_i}_eq", (p0, p1, p2, p2), self.zero_low4, False, []),
                ]
                if vt is not None:
                    for sa in scalar_reads[:10]:
                        for v in vals[:3]:
                            s_runs.append((f"v{vt_i}_m_{sa:#x}_{v:#x}", (p0, p1, p2, p3), self.zero_low4, False, [(sa, v)]))
                for pname, regs, lf, trc, mp in s_runs:
                    for q in seen_ids[:6]:
                        try:
                            self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                        except UcError:
                            pass
                    if rec_clean(pname, regs, self._run_poly(entry_va, vt, regs, lf, True, trc, zero_bss, mp, tpcs)):
                        done = True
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


def examine_upgrade_v7(
    harness: LinkedHarnessV7,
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
    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v7(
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
            raise ValueError(f"{rec['va']}: duplicate va in v7 ledger")
        if (
            rec["from_state"] != "DECOMPILED"
            or rec["state"] != "SPEC_READY"
            or rec.get("roles") != [ROLE_UPGRADE_SR]
            or rec["visited_insns"] != rec["body_insns"]
            or len(rec["clean_profiles"]) < 2
        ):
            raise ValueError(f"{rec['va']}: invalid v7 upgrade contract")
        if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
            raise ValueError(f"{rec['va']}: upgraded VA not present in prior DECOMPILED ledgers")
        seen.add(va)
        transitions[(rec["shard"], "DECOMPILED", "SPEC_READY")] += 1
    return transitions


_W7: dict[str, object] = {}


def _init_worker(tar_str: str, db_str: str, root_str: str) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV7(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W7["harness"] = harness
    _W7["index"] = index
    _W7["book"] = book


def _scan_task(va: int) -> dict:
    try:
        return examine_upgrade_v7(_W7["harness"], _W7["index"], _W7["book"], va)
    except UcError as exc:
        return {"va": f"{va:#010x}", "shard": "9R", "status": "rejected", "reason": f"ucerror:{exc.errno}"}


def _verify_task(rec: dict) -> tuple[str, dict]:
    return rec["va"], examine_upgrade_v7(_W7["harness"], _W7["index"], _W7["book"], int(rec["va"], 16))


def scan(
    tar_root: Path,
    database: Path,
    out_dir: Path,
    repo_root: Path,
    upgrade_paths: list[Path],
    already_upgraded_paths: list[Path],
    jobs: int = 8,
) -> dict:
    already_upgraded: set[int] = set()
    for p in already_upgraded_paths:
        if Path(p).is_file():
            for rec in leaf_specs.read_ledger(Path(p)):
                already_upgraded.add(int(rec["va"], 16))

    upgrade_vas: set[int] = set()
    for p in upgrade_paths:
        if Path(p).is_file():
            for rec in leaf_specs.read_ledger(Path(p)):
                if rec.get("state") == "DECOMPILED":
                    v = int(rec["va"], 16)
                    sh = rec.get("shard", rec.get("domain"))
                    if v not in already_upgraded and sh == "9R" and not (lv6.SLOT4_MIN <= v < lv6.SLOT4_MAX):
                        upgrade_vas.add(v)

    tasks = sorted(upgrade_vas)
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), str(repo_root)),
    ) as pool:
        rows = list(pool.map(_scan_task, tasks, chunksize=32))
    reasons = Counter(r.get("reason", r["status"]) for r in rows)
    payload = {
        "schema_version": 7,
        "avcam_sha256": lv3.v2.AVCAM_SHA256,
        "examined": len(rows),
        "summary": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "linked_v7_scan.json"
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

    prior_dec_vas: set[int] = set()
    for p in prior_paths:
        for rec in leaf_specs.read_ledger(p):
            if rec.get("state") == "DECOMPILED":
                prior_dec_vas.add(int(rec["va"], 16))
    for p in already_upgraded_paths:
        for rec in leaf_specs.read_ledger(p):
            prior_dec_vas.discard(int(rec["va"], 16))
    transitions = check_ledger(all_records, prior_dec_vas)

    bad = 0
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_worker,
        initargs=(str(tar_root), str(database), str(repo_root)),
    ) as pool:
        for recs in per_file:
            results = dict(pool.map(_verify_task, recs, chunksize=32))
            for rec in recs:
                fresh = results[rec["va"]]
                if fresh["status"] != "upgraded":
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
    print(f"verified {len(all_records)} linked_v7 ledger rows: {dict(transitions)}")
    return transitions


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan")
    p_scan.add_argument("tar_root", type=Path)
    p_scan.add_argument("database", type=Path)
    p_scan.add_argument("--out", type=Path, required=True)
    p_scan.add_argument("--root", type=Path, default=Path("."))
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
        scan(args.tar_root, args.database, args.out, args.root, args.upgrade_from, args.already_upgraded, args.jobs)
        return 0
    if args.cmd == "verify":
        verify(args.tar_root, args.database, args.ledgers, args.prior, args.already_upgraded, args.root, args.jobs)
        return 0
    raise AssertionError(args.cmd)


if __name__ == "__main__":
    raise SystemExit(main())
