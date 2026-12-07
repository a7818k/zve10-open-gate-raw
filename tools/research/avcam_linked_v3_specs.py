#!/usr/bin/env python3
"""Linked Unicorn Function Scale Engine v3 (``E7027``).

Extends the 6-binary cross-linked Unicorn harness (``avcam_linked_v2_specs``,
``E7020``) with:

* **Expanded static entry-witness recovery (``WitnessBookV3``):**
  1. ``docs/avcam-map/service-roots.tsv`` RTOS tasks, interrupt handlers,
     alarms, and registered callbacks (``E1895``);
  2. ``avcam_indirect`` indirect call-graph edges and strided pointer tables
     (``indirect_edge`` / ``pointer_table``, ``E1882``);
  3. External Thumb-1 ``B`` and Thumb-2 ``B.W`` tail-call / C++ constructor and
     destructor alias thunks (e.g. ``D1`` -> ``D2`` ``b.w #target`` following
     the preceding function's ``pop {..., pc}``, verified outside ``local_pcs``
     and outside all ``[PC, #imm]`` literal-pool words); and
  4. Shrink-wrapped pre-prologues up to ``160`` bytes before the indexed
     ``push {..., lr}`` row where ``decode_local_cfg_v2`` proves ``va`` is
     reachable from ``entry_va`` without crossing another indexed start.
* **Complete VFP / caller-saved register hygiene:** zeroes ``r12`` and VFP
  ``d0..d15`` before every profile run in addition to ``CPSR``/``FPSCR`` and
  full RAM/preset/dirty-page restoration, making both ``SPEC_READY`` and
  ``DECOMPILED`` receipts 100% invariant to worker chunking.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import csv
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_D0,
    UC_ARM_REG_D1,
    UC_ARM_REG_D2,
    UC_ARM_REG_D3,
    UC_ARM_REG_D4,
    UC_ARM_REG_D5,
    UC_ARM_REG_D6,
    UC_ARM_REG_D7,
    UC_ARM_REG_D8,
    UC_ARM_REG_D9,
    UC_ARM_REG_D10,
    UC_ARM_REG_D11,
    UC_ARM_REG_D12,
    UC_ARM_REG_D13,
    UC_ARM_REG_D14,
    UC_ARM_REG_D15,
    UC_ARM_REG_FPSCR,
    UC_ARM_REG_R12,
)

try:
    from tools.research import avcam_dag_specs as dag_specs
    from tools.research import avcam_indirect
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v2_specs as v2
    from tools.research import thumb_leaf_contract as leaf
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_dag_specs as dag_specs
    from tools.research import avcam_indirect
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v2_specs as v2
    from tools.research import thumb_leaf_contract as leaf

BASE = v2.BASE
CODE_END = v2.CODE_END
HEADER_CODE_MIN = 0x635C6200
MAX_SHRINKWRAP_OFFSET = 160

EVIDENCE = "E7027"
ROLE_SPEC_READY = "linked_v3"
ROLE_DECOMPILED = "linked_v3_decompiled"

VFP_D_REGS = (
    UC_ARM_REG_D0,
    UC_ARM_REG_D1,
    UC_ARM_REG_D2,
    UC_ARM_REG_D3,
    UC_ARM_REG_D4,
    UC_ARM_REG_D5,
    UC_ARM_REG_D6,
    UC_ARM_REG_D7,
    UC_ARM_REG_D8,
    UC_ARM_REG_D9,
    UC_ARM_REG_D10,
    UC_ARM_REG_D11,
    UC_ARM_REG_D12,
    UC_ARM_REG_D13,
    UC_ARM_REG_D14,
    UC_ARM_REG_D15,
)


def collect_literal_pool_halfwords(img: bytes, base: int = BASE, code_end: int = CODE_END) -> set[int]:
    """Return every halfword VA in ``.text`` targeted by ``LDR Rt, [PC, #+-imm]``."""
    lit: set[int] = set()
    limit = min(len(img), code_end - base) - 4
    for off in range(0, max(0, limit), 2):
        hw = img[off] | (img[off + 1] << 8)
        if (hw & 0xF800) == 0x4800:
            t = ((base + off + 4) & ~3) + ((hw & 0xFF) << 2)
            lit.add(t)
            lit.add(t + 2)
        elif (hw & 0xFF7F) == 0xF85F:
            hw2 = img[off + 2] | (img[off + 3] << 8)
            sign = 1 if (hw & 0x80) else -1
            t = ((base + off + 4) & ~3) + sign * (hw2 & 0xFFF)
            lit.add(t)
            lit.add(t + 2)
    return lit


def collect_unconditional_branch_sites(
    img: bytes,
    lit_halfwords: set[int],
    base: int = BASE,
    code_end: int = CODE_END,
) -> dict[int, list[int]]:
    """Map target VA -> sorted non-literal-pool Thumb ``B`` / ``B.W`` source VAs."""
    targets: dict[int, list[int]] = defaultdict(list)
    start_off = max(0, HEADER_CODE_MIN - base)
    end_off = min(len(img), code_end - base) - 4
    for off in range(start_off, max(start_off, end_off), 2):
        pc = base + off
        if pc in lit_halfwords:
            continue
        hw1 = img[off] | (img[off + 1] << 8)
        if (hw1 & 0xF800) == 0xE000:
            imm11 = hw1 & 0x7FF
            if imm11 & 0x400:
                imm11 -= 0x800
            t = (pc + 4 + (imm11 << 1)) & 0xFFFFFFFF
            if HEADER_CODE_MIN <= t < code_end and t not in lit_halfwords:
                targets[t].append(pc)
        elif (hw1 & 0xF800) == 0xF000 and (pc + 2) not in lit_halfwords:
            hw2 = img[off + 2] | (img[off + 3] << 8)
            if (hw2 & 0xD000) == 0x9000:
                s = (hw1 >> 10) & 1
                imm10 = hw1 & 0x3FF
                j1 = (hw2 >> 13) & 1
                j2 = (hw2 >> 11) & 1
                i1 = 1 - (j1 ^ s)
                i2 = 1 - (j2 ^ s)
                disp = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | ((hw2 & 0x7FF) << 1)
                if s:
                    disp -= 1 << 25
                t = (pc + 4 + disp) & 0xFFFFFFFF
                if HEADER_CODE_MIN <= t < code_end and t not in lit_halfwords:
                    targets[t].append(pc)
    return dict(targets)


class WitnessBookV3:
    """Combines v2 ``WitnessBook`` with ``service-roots``, ``indirect_edge``, ``B/B.W`` thunks, and shrink-wrapping."""

    def __init__(self, img: bytes, index: leaf_specs.Index, db_path: Path, repo_root: Path) -> None:
        low, high = index.code[0]
        self.img = img
        self.index = index
        self.base_book = dag_specs.WitnessBook(leaf.CodeImage(img, BASE), index, low, high)
        self.md_strict: Cs = self.base_book.md_strict
        self.lit_halfwords = collect_literal_pool_halfwords(img, low, high)
        self.bw_sites = collect_unconditional_branch_sites(img, self.lit_halfwords, low, high)

        self.extra_witness: dict[int, dict] = {}
        tsv = repo_root / "docs" / "avcam-map" / "service-roots.tsv"
        if tsv.is_file():
            for row in csv.DictReader(tsv.read_text(encoding="utf-8").splitlines(), delimiter="\t"):
                for col, val in row.items():
                    if val and val.startswith("0x63"):
                        try:
                            t = int(val, 16) & ~1
                        except ValueError:
                            continue
                        if HEADER_CODE_MIN <= t < high and t not in self.lit_halfwords:
                            self.extra_witness.setdefault(t, {"kind": "service-root", "field": col})

        con = sqlite3.connect(db_path)
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "indirect_edge" in tables:
                for caller_va, callee_va, kind, site_va, via, table_va in con.execute(
                    "SELECT caller_va, callee_va, kind, site_va, via, table_va FROM indirect_edge"
                ):
                    t = callee_va & ~1
                    if HEADER_CODE_MIN <= t < high and t not in self.lit_halfwords and t not in self.extra_witness:
                        w = {
                            "kind": f"indirect-{kind}",
                            "site": f"{site_va:#010x}",
                            "caller": f"{caller_va:#010x}",
                            "via": via,
                        }
                        if table_va:
                            w["slot"] = f"{table_va:#010x}"
                        self.extra_witness[t] = w
            else:  # pragma: no cover - fallback when indirect_edge table was not pre-applied
                pts = avcam_indirect.find_tables(img, set(index.rows), base=BASE, code=index.code)
                for pt in pts:
                    for idx_e, ent in enumerate(pt.entries):
                        if HEADER_CODE_MIN <= ent < high and ent not in self.lit_halfwords:
                            self.extra_witness.setdefault(
                                ent,
                                {"kind": "pointer-table", "slot": f"{pt.start + idx_e * pt.stride:#010x}"},
                            )
            for site_va, caller_va, callee_va in con.execute("SELECT site_va, caller_va, callee_va FROM call_edge"):
                t = callee_va & ~1
                if HEADER_CODE_MIN <= t < high and t not in self.lit_halfwords:
                    self.extra_witness.setdefault(
                        t,
                        {"kind": "shrinkwrap-bl", "site": f"{site_va:#010x}", "caller": f"{caller_va:#010x}"},
                    )
        finally:
            con.close()

    def resolve_and_decode(
        self,
        va: int,
        size: int,
    ) -> tuple[int, dict, tuple[set[int], list[tuple[int, int]], list[int], list[int], int]] | None:
        if va < HEADER_CODE_MIN or va in self.lit_halfwords:
            return None
        res = self.base_book.resolve(va)
        if res is not None:
            entry_va, witness, _ = res
            cfg = v2.decode_local_cfg_v2(self.img, self.md_strict, entry_va, va + size, max_insns=480)
            if cfg is not None and va in cfg[0]:
                return entry_va, witness, cfg

        for d in range(0, MAX_SHRINKWRAP_OFFSET + 1, 2):
            cand = va - d
            if cand < HEADER_CODE_MIN or cand in self.lit_halfwords:
                continue
            if d > 0 and cand in self.index.rows:
                break
            wit = self.extra_witness.get(cand)
            bw_list = self.bw_sites.get(cand)
            if wit is None and not bw_list:
                continue
            cfg = v2.decode_local_cfg_v2(self.img, self.md_strict, cand, va + size, max_insns=480)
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


class LinkedHarnessV3(v2.LinkedHarnessV2):
    """``LinkedHarnessV2`` with full ``r12`` and VFP ``d0..d15`` reset per profile."""

    def reset_for_fn(self) -> None:
        super().reset_for_fn()
        self.mu.reg_write(UC_ARM_REG_R12, 0)
        for dreg in VFP_D_REGS:
            self.mu.reg_write(dreg, 0)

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
        self.mu.reg_write(UC_ARM_REG_R12, 0)
        for dreg in VFP_D_REGS:
            self.mu.reg_write(dreg, 0)
        # Wrap mu.emu_start so every profile run starts with clean R12 and D0..D15
        orig_emu_start = self.mu.emu_start

        def clean_emu_start(begin: int, until: int, timeout: int = 0, count: int = 0) -> None:
            self.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
            self.mu.reg_write(UC_ARM_REG_FPSCR, 0)
            self.mu.reg_write(UC_ARM_REG_R12, 0)
            for dreg in VFP_D_REGS:
                self.mu.reg_write(dreg, 0)
            return orig_emu_start(begin, until, timeout=timeout, count=count)

        self.mu.emu_start = clean_emu_start  # type: ignore[method-assign]
        try:
            return super().replay_function(md, entry_va, end_va, witness, local_pcs, req_edges, callees, cmp_imms)
        finally:
            self.mu.emu_start = orig_emu_start  # type: ignore[method-assign]


NON_MATURITY_ANNOTATIONS = frozenset({
    "docs/avcam-map/camera-build-xrefs.jsonl",
    "docs/avcam-map/service-roots.tsv",
    "docs/avcam-map/mode-activity.tsv",
    "docs/avcam-map/zve10-function-names.tsv",
    "docs/avcam-map/zve10-function-workings.md",
    "docs/avcam-map/live-bss-pointers.tsv",
    "docs/avcam-map/live-mmio-msc.jsonl",
    "docs/avcam-map/live-mmio-msc-vs-liveview.jsonl",
    "docs/avcam-map/live-runtime-answers.md",
    "docs/avcam-map/s9r-tag-contracts.jsonl",
    "docs/avcam-map/s9r-tag-contracts-v2.jsonl",
    "docs/avcam-map/s9r-tag-contracts-v3.jsonl",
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
        if name in NON_MATURITY_ANNOTATIONS:
            continue
        p = Path(name)
        if ("functions" in p.name or p.name.startswith(("linked-v4-", "linked-v5-", "linked-v6-", "linked-v7-"))) and p.suffix == ".jsonl":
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
        body = stream[end + 1:end + 1 + size].decode("utf-8", errors="replace")
        if name == "docs/avcam-map/shards/S9R_residue.json":
            shard_obj = json.loads(body)
            texts.append(json.dumps({
                "functions": shard_obj.get("functions"),
                "notes": shard_obj.get("notes"),
            }))
        else:
            texts.append(body)
        pos = end + 1 + size + 1
    return texts


def examine_row(
    harness: LinkedHarnessV3,
    index: leaf_specs.Index,
    book: WitnessBookV3,
    cited: list[int],
    va: int,
) -> dict:
    size, region, origins = index.rows[va]
    row = {"va": f"{va:#010x}", "shard": index.shard(va), "index_size": size}
    if region != "code":
        row.update(status="rejected", reason="not-in-code")
        return row
    resolved = book.resolve_and_decode(va, size)
    if resolved is None:
        reason = "literal-pool-or-header" if (va < HEADER_CODE_MIN or va in book.lit_halfwords) else "no-entry-witness-or-cfg"
        row.update(status="rejected", reason=reason)
        return row
    entry_va, witness, cfg = resolved
    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    last_pc = max(local_pcs)
    last_sz = next(book.md_strict.disasm(harness.img[last_pc - BASE:last_pc - BASE + 4], last_pc)).size
    if leaf_specs._range_cited(cited, entry_va, last_pc + last_sz):
        row.update(status="rejected", reason="already-cited")
        return row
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
        if (eff & 1) or eff > va or (va - eff) > MAX_SHRINKWRAP_OFFSET:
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
                raise ValueError(f"{rec['va']}: SPEC_READY requires visited_insns == body_insns")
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


def _init_worker(tar_root_str: str, db_str: str, root_str: str, cited: list[int]) -> None:
    tar_root = Path(tar_root_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV3(tar_root)
    index = leaf_specs.Index(db_path)
    book = WitnessBookV3(harness.img, index, db_path, repo_root)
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
        initargs=(str(tar_root), str(database), str(repo_root), cited),
    ) as pool:
        rows = list(pool.map(_scan_one, targets, chunksize=64))
    reasons = Counter(r.get("reason", r["status"]) for r in rows)
    payload = {
        "schema_version": 3,
        "avcam_sha256": v2.AVCAM_SHA256,
        "cited_revision": rev,
        "examined": len(rows),
        "summary": dict(sorted(reasons.items(), key=lambda kv: (-kv[1], kv[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "linked_v3_scan.json"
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
    repo_root: Path = Path("."),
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
        initargs=(str(tar_root), str(database), str(repo_root), []),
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
    print(f"verified {len(records)} linked_v3 ledger rows: SPEC_READY={dict(sr_counts)}, DECOMPILED={dict(dec_counts)}")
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
    p_ver.add_argument("--root", type=Path, default=Path("."))
    p_ver.add_argument("--prior", type=Path, nargs="*", default=[])
    p_ver.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))

    args = ap.parse_args(argv)
    if args.cmd == "scan":
        scan(args.tar_root, args.database, args.out, args.root, args.cited_rev, args.prior, args.jobs, args.shard)
        return 0
    if args.cmd == "verify":
        verify(args.tar_root, args.database, args.ledgers, args.prior, args.root, args.jobs)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
