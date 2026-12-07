"""Linked Unicorn Function Scale Engine v5 (E7036).

Advances ``avcam_linked_v4_specs`` across five orthogonal axes while preserving
zero synthesized callee returns (``stub_hits == []``, ``unhandled_ext_hits == []``):

1. **Shard-9R-scoped manual-citation filter (``s9r_credited_addresses``):**
   Inspects every non-merge commit that modified ``S9R_residue.json['functions']``
   together with ``S9R_residue.json['notes']`` and the historical S9R accounting
   records (``E2155``, ``E2362``, ``E6011``, ``E2860``, ``E2865``), avoiding
   false-positive ``already-cited`` rejections from other shards (``1A..2F``),
   tag-only ledgers (``s9r-tag-contracts.jsonl``), or other camera models
   (``A7C_BRINGUP.md``).
2. **128 KiB multi-frame ``thread_info`` stack (``0x00200000..0x00220000``):**
   Populates ``addr_limit = 0x70000000`` and ``task = self.tasks`` at every 8 KiB
   ``sp & ~0x1FFF`` boundary up to ``sp_init = 0x0021FE00`` so deep-frame functions
   calling ``liro.ko`` / ``osal_uipc.ko`` never dereference a NULL ``thread_info->task``.
3. **4-level scratch + 3-pass iterative ``.bss`` singleton & branch-read discovery:**
   Iteratively seeds NULL ``.bss`` singletons across 3 discovery passes so chains of
   2–3 lazy singletons reach downstream ``scalar_reads`` without premature ``0x0``
   aborts, and excludes shared logger internals from drowning the ``scalar_reads`` budget.
4. **Register-equality, ``LiroSeq`` trace-flag (``0x643334e8``), and frontier seed
   combinations:** Exercises ``cmp rA, rB`` equality gates, ``LiroSeq`` trace-bit
   logging branches, and 2-variable frontier mutations on top of partial-coverage
   winning seeds.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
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
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4

BASE = lv4.BASE
CODE_END = lv4.CODE_END
EVIDENCE = "E7036"
ROLE_SPEC_READY = "linked_v5"
ROLE_UPGRADE_SR = "linked_v5_upgrade"
ROLE_DECOMPILED = "linked_v5_decompiled"

# Shared logger bodies whose internal .bss reads should not crowd out caller scalar_reads
LOGGER_RANGES = (
    (0x636C8EC0, 0x636C9100),
    (0x6393FF0C, 0x63940100),
    (0x63C154F4, 0x63C15600),
    (0x63AB27B0, 0x63AB2840),
)
LIROSEQ_TRACE_VA = 0x643334E8
LIROSEQ_TRACE_LEN = 64


def _in_logger(pc: int) -> bool:
    return any(lo <= pc < hi for lo, hi in LOGGER_RANGES)


def s9r_credited_addresses(repo_root: Path, revision: str, low: int, high: int) -> list[int]:
    """Return sorted ``av-cam`` code addresses cited in S9R function-crediting commits/docs."""
    git = ["git", "-C", str(repo_root)]
    log_out = subprocess.check_output(
        [*git, "log", "--no-merges", revision, "--format=COMMIT %H", "-p", "--", "docs/avcam-map/shards/S9R_residue.json"],
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    fn_commits: list[str] = []
    cur_c: str | None = None
    changed_fn = False
    for line in log_out.splitlines():
        if line.startswith("COMMIT "):
            if cur_c and changed_fn:
                fn_commits.append(cur_c)
            cur_c = line.split()[1]
            changed_fn = False
        elif line.startswith(('+"', '-"', "+ ", "- ")) and any(
            k in line for k in ('"unmapped":', '"located":', '"decompiled":', '"spec_ready":')
        ):
            changed_fn = True
    if cur_c and changed_fn:
        fn_commits.append(cur_c)

    s9r_files: set[str] = set()
    if fn_commits:
        dt_out = subprocess.run(
            [*git, "log", "--no-walk", "--format=COMMIT %H", "--name-only", *fn_commits],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        cur_files: list[str] = []

        def flush_c(flist: list[str]) -> None:
            if not flist:
                return
            if any(
                ("functions" in Path(f).name or Path(f).name.startswith(("linked-v4-", "linked-v5-", "linked-v6-", "linked-v7-")))
                and f.endswith(".jsonl")
                for f in flist
            ):
                return
            if sum(1 for f in flist if f.startswith("docs/avcam-map/shards/")) >= 5:
                return
            for f in flist:
                if (
                    Path(f).suffix.lower() in leaf_specs._TEXT_SUFFIXES
                    and not f.startswith(("docs/map/", "docs/avcam-map/shards/"))
                    and f not in ("docs/evidence/README.md", "README.md")
                ):
                    s9r_files.add(f)

        for line in dt_out.splitlines():
            if line.startswith("COMMIT "):
                flush_c(cur_files)
                cur_files = []
            elif line.strip():
                cur_files.append(line.strip())
        flush_c(cur_files)

    extra_eids: set[str] = {"2155", "2362", "6011", "2860", "2865"}
    shard_path = repo_root / "docs/avcam-map/shards/S9R_residue.json"
    so = json.loads(shard_path.read_text(encoding="utf-8"))
    for m in re.finditer(r"\bE(\d{4})\b", json.dumps(so.get("notes", []))):
        extra_eids.add(m.group(1))
    for rec_rel in ("docs/evidence/2155-avcam-s9r-accounting-reconciliation.md", "docs/evidence/2362-avcam-batch13-function-accounting.md"):
        rp = repo_root / rec_rel
        if rp.is_file():
            for m in re.finditer(r"\bE(\d{4})\b", rp.read_text(encoding="utf-8", errors="replace")):
                extra_eids.add(m.group(1))
    for num in extra_eids:
        for ep in (repo_root / "docs/evidence").glob(f"{num}-*.md"):
            s9r_files.add(ep.relative_to(repo_root).as_posix())

    texts: list[str] = []
    for f in sorted(s9r_files):
        fp = repo_root / f
        if fp.is_file():
            texts.append(fp.read_text(encoding="utf-8", errors="replace"))
    texts.append(json.dumps({"functions": so.get("functions"), "notes": so.get("notes")}))
    return sorted(leaf_specs.cited_addresses(texts, low, high))


class LinkedHarnessV5(lv4.LinkedHarnessV4):
    """6-binary linked Unicorn VM with 128 KiB thread_info stack, 4-level scratch, and frontier replay."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        # Populate thread_info across all 16 8-KiB stack frames 0x00200000..0x0021E000
        for ti_base in range(0x00200000, 0x00220000, 0x2000):
            self.mu.mem_write(ti_base + 0x08, struct.pack("<I", 0x70000000))
            self.mu.mem_write(ti_base + 0x0C, struct.pack("<I", self.tasks))
        self.sp_init = 0x0021FE00
        self.low_ram_snap = bytes(self.mu.mem_read(0x00200000, 0x690000))

        self.low_lvl3 = 0x00034000
        self.low_lvl4 = 0x00044000
        self.tmpl_low3_ptr = lv3.v2._pack_ptr_page(self.low_lvl4, 0x8000)
        self.zero_low4 = b"\x00" * 0x8000
        self.one_low4 = lv3.v2._pack_ptr_page(1, 0x8000)
        self.trace_orig = bytes(self.mu.mem_read(LIROSEQ_TRACE_VA, LIROSEQ_TRACE_LEN))
        self.trace_ones = b"\xff" * LIROSEQ_TRACE_LEN

    def _prepare_scratch(self, vptr: int | None, r0: int, leaf_buf: bytes) -> None:
        for b in (self.p0, self.p1, self.p2, self.p3):
            self.mu.mem_write(b - 0x4000, self.tmpl_low1)
        self.mu.mem_write(self.low_lvl1 - 0x4000, self.tmpl_low2)
        self.mu.mem_write(self.low_lvl2 - 0x4000, self.tmpl_low3_ptr)
        self.mu.mem_write(self.low_lvl4 - 0x4000, leaf_buf)
        if vptr and 0x20000000 <= r0 < 0x20100000:
            self.mu.mem_write(r0, struct.pack("<I", vptr))
            self.mu.mem_write(self.low_lvl1, struct.pack("<I", vptr))
            self.mu.mem_write(self.low_lvl2, struct.pack("<I", vptr))
        self.mu.mem_write(
            self.sp_init,
            struct.pack("<12I", self.p2, self.p3, self.p0, self.p1, 1, 0, self.p2, self.p3, 0, 1, self.p0, self.p1),
        )

    def _run_once(
        self,
        entry_va: int,
        vptr: int | None,
        regs: tuple[int, int, int, int],
        leaf_buf: bytes,
        pbss: bool,
        trace_on: bool,
        zero_bss: list[int],
        mp: list[tuple[int, int]],
        tpcs: list[int],
        step_cap: int = 180_000,
    ) -> int | None:
        r0, r1, r2, r3 = regs
        self.stub_hits.clear()
        self.unhandled_ext_hits.clear()
        tpcs.clear()
        self._prepare_scratch(vptr, r0, leaf_buf)
        saved: list[tuple[int, int]] = []
        if trace_on:
            self.mu.mem_write(LIROSEQ_TRACE_VA, self.trace_ones)
        if pbss:
            for ba in zero_bss:
                orig_b = struct.unpack("<I", self.mu.mem_read(ba, 4))[0]
                saved.append((ba, orig_b))
                self.mu.mem_write(ba, struct.pack("<I", self.p3))
        for ma, mv in mp:
            orig = struct.unpack("<I", self.mu.mem_read(ma, 4))[0]
            if not (BASE <= (orig & ~1) < CODE_END):
                saved.append((ma, orig))
                self.mu.mem_write(ma, struct.pack("<I", mv & 0xFFFFFFFF))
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
            self.mu.mem_write(LIROSEQ_TRACE_VA, self.trace_orig)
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

    def replay_v5(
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

        # 3-pass iterative discovery of NULL .bss singletons and non-logger scalar reads
        zero_bss: list[int] = []
        scalar_reads: list[int] = []

        def on_mr(u, _acc, addr: int, _rsz: int, _v: int, _d: object) -> None:
            pc_now = u.reg_read(UC_ARM_REG_PC)
            if _in_logger(pc_now):
                return
            a4 = addr & ~3
            if CODE_END <= addr <= 0x649FFFC0:
                w = struct.unpack("<I", u.mem_read(a4, 4))[0]
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 24:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END) and a4 not in scalar_reads and len(scalar_reads) < 28:
                    scalar_reads.append(a4)
            elif (
                0x00010000 <= addr < 0x00050000
                or 0x20000000 <= addr < 0x20050000
                or 0xF0000000 <= addr < 0xFF000000
            ):
                if a4 not in scalar_reads and len(scalar_reads) < 32:
                    scalar_reads.append(a4)

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        try:
            dummy_tpcs: list[int] = []
            for dpass in range(3):
                prev_z = len(zero_bss)
                self.reset_for_fn()
                self._run_once(
                    entry_va,
                    vptr,
                    (p0, p1, p2, p3),
                    self.zero_low4 if dpass < 2 else self.one_low4,
                    dpass > 0,
                    dpass == 2,
                    list(zero_bss),
                    [],
                    dummy_tpcs,
                    step_cap=120_000,
                )
                if dpass > 0 and len(zero_bss) == prev_z:
                    break
        finally:
            self.mu.hook_del(hm)

        vals = [0, 1, 2, 3, 0xFF, 0xFFFF, 0xFFFFFFFF]
        for x in cmp_imms:
            for cand_v in (x, (x - 1) & 0xFFFFFFFF, (x + 1) & 0xFFFFFFFF):
                if cand_v not in vals:
                    vals.append(cand_v)

        runs: list[tuple[str, tuple[int, int, int, int], bytes, bool, bool, list[tuple[int, int]]]] = [
            ("low_a", (p0, p1, p2, p3), self.zero_low4, False, False, []),
            ("low_b", (p0 + 0x100, p1 + 0x100, p2 + 0x100, p3 + 0x100), self.one_low4, False, False, []),
            ("bss_a", (p0, p1, p2, p3), self.zero_low4, True, False, []),
            ("bss_b", (p0 + 0x100, p1 + 0x100, p2 + 0x100, p3 + 0x100), self.one_low4, True, True, []),
            ("trc_a", (p0, p1, p2, p3), self.zero_low4, False, True, []),
            ("eq_0", (0, 0, 0, 0), self.zero_low4, True, False, []),
            ("eq_1", (1, 1, 1, 1), self.one_low4, True, True, []),
            ("eq_p", (p0, p0, p0, p0), self.zero_low4, True, False, []),
            ("eq_r23", (p0, p1, p2, p2), self.zero_low4, True, False, []),
            ("eq_r12", (p0, p1, p1, p3), self.zero_low4, True, False, []),
            ("null_r0", (0, p1, p2, p3), self.zero_low4, False, False, []),
            ("null_r1", (p0, 0, p2, p3), self.zero_low4, False, False, []),
            ("null_r2", (p0, p1, 0, p3), self.zero_low4, False, False, []),
            ("null_r3", (p0, p1, p2, 0), self.zero_low4, False, False, []),
        ]
        for v in vals[:8]:
            runs.append((f"r0_{v:#x}", (v, p1, p2, p3), self.zero_low4, True, False, []))
            runs.append((f"r1_{v:#x}", (p0, v, p2, p3), self.zero_low4, True, False, []))
            runs.append((f"r2_{v:#x}", (p0, p1, v, p3), self.zero_low4, True, False, []))
            runs.append((f"r3_{v:#x}", (p0, p1, p2, v), self.zero_low4, True, False, []))
            runs.append((f"tr1_{v:#x}", (p0, v, p2, p3), self.one_low4, True, True, []))
        for sa in scalar_reads[:24]:
            for v in vals[:5]:
                runs.append((f"m_{sa:#x}_{v:#x}", (p0, p1, p2, p3), self.zero_low4, True, False, [(sa, v)]))
                runs.append((f"mt_{sa:#x}_{v:#x}", (p0, p1, p2, p3), self.one_low4, True, True, [(sa, v)]))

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
        frontier_seeds: list[tuple[tuple[int, int, int, int], bytes, bool, bool, list[tuple[int, int]]]] = []
        try:
            for pname, regs, lf, pbss, trc, mp in runs:
                ret_r0 = self._run_once(entry_va, vptr, regs, lf, pbss, trc, zero_bss, mp, tpcs)
                if ret_r0 is None:
                    continue
                prev_vis_n = len(clean_vis)
                prev_edg_n = len(clean_edg)
                clean_names.append(pname)
                clean_returns.append(ret_r0)
                clean_vis.update(tpcs)
                for a, b in zip(tpcs, tpcs[1:]):
                    clean_edg.add((a, b))
                receipt_items.append([pname, list(regs), ret_r0, len(tpcs)])
                if (len(clean_vis) > prev_vis_n or len(clean_edg) > prev_edg_n) and len(frontier_seeds) < 5:
                    frontier_seeds.append((regs, lf, pbss, trc, mp))
                if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
                    break

            # 2-variable frontier expansion when close to full branch coverage
            if (
                frontier_seeds
                and req_edges
                and not (len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges))
            ):
                done = False
                for s_idx, (s_regs, s_lf, s_pbss, s_trc, s_mp) in enumerate(frontier_seeds[:3]):
                    if done:
                        break
                    used_addrs = {a for a, _ in s_mp}
                    for sa in scalar_reads[:10]:
                        if sa in used_addrs or done:
                            continue
                        for v in vals[:4]:
                            pname = f"f{s_idx}_{sa:#x}_{v:#x}"
                            mp2 = [*s_mp, (sa, v)]
                            ret_r0 = self._run_once(entry_va, vptr, s_regs, s_lf, s_pbss, not s_trc if v == 1 else s_trc, zero_bss, mp2, tpcs)
                            if ret_r0 is None:
                                continue
                            clean_names.append(pname)
                            clean_returns.append(ret_r0)
                            clean_vis.update(tpcs)
                            for a, b in zip(tpcs, tpcs[1:]):
                                clean_edg.add((a, b))
                            receipt_items.append([pname, list(s_regs), ret_r0, len(tpcs)])
                            if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
                                done = True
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


def examine_row_v5(
    harness: LinkedHarnessV5,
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
    resolved = lv4.resolve_and_decode_v4(book, va, size)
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

    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v5(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, cmp_imms
    )
    if upgrade_mode and grade != "SPEC_READY":
        row.update(status="rejected", reason="not-upgraded")
        return row

    frame_bytes, field_specs = lv4.decode_frame_and_fields(harness.img, book.md_strict, local_pcs)
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE:pc - BASE + 4], pc)).bytes)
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
            raise ValueError(f"{rec['va']}: duplicate va in v5 ledger")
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
            if to_st != "SPEC_READY" or roles != [ROLE_UPGRADE_SR]:
                raise ValueError(f"{rec['va']}: invalid upgrade record")
            if rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: upgrade lacks 100% instruction coverage")
            if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
                raise ValueError(f"{rec['va']}: upgraded VA not present in prior DECOMPILED ledgers")
        else:
            raise ValueError(f"{rec['va']}: unknown from_state {from_st}")
        seen.add(va)
        transitions[(rec["shard"], from_st, to_st)] += 1
    return transitions


_W5: dict[str, object] = {}


def _init_worker(tar_str: str, db_str: str, root_str: str, cited: list[int]) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV5(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W5["harness"] = harness
    _W5["index"] = index
    _W5["book"] = book
    _W5["cited"] = cited


def _scan_task(item: tuple[int, bool]) -> dict:
    va, upg = item
    return examine_row_v5(_W5["harness"], _W5["index"], _W5["book"], _W5["cited"], va, upgrade_mode=upg)


def _verify_task(rec: dict) -> tuple[str, dict]:
    va = int(rec["va"], 16)
    upg = rec.get("from_state") == "DECOMPILED"
    return rec["va"], examine_row_v5(_W5["harness"], _W5["index"], _W5["book"], [], va, upgrade_mode=upg)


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
    cited_set = set(s9r_credited_addresses(repo_root, rev, low, high))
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
    # Exclude Slot-4 band setting-functions.jsonl rows promoted by E6011
    setting_p = repo_root / "docs/avcam-map/setting-functions.jsonl"
    if setting_p.is_file():
        for rec in leaf_specs.read_ledger(setting_p):
            v = int(rec["va"], 16)
            if 0x63AA0000 <= v < 0x63C40000:
                already_upgraded.add(v)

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
                    sh = rec.get("shard", rec.get("domain"))
                    if v not in already_upgraded and (shard_filter is None or sh == shard_filter):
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
        "schema_version": 5,
        "avcam_sha256": lv3.v2.AVCAM_SHA256,
        "cited_revision": rev,
        "examined": len(rows),
        "summary": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "linked_v5_scan.json"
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
        r
        for r in payload["rows"]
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
    print(f"verified {len(all_records)} linked_v5 ledger rows: {dict(transitions)}")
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
    p_scan.add_argument("--shard", default="9R")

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
            args.shard,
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
