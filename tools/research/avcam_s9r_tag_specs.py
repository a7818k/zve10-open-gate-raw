#!/usr/bin/env python3
"""Prove and verify Shard ``9R`` ``[TAG]`` contracts via 6-binary linked Unicorn replay (``E7033``).

For each non-``SPEC_READY`` tag in ``docs/avcam-map/shards/S9R_residue.json``:

1. Resolves every tagged string VA from ``string_tag`` and every code reference
   from ``string_ref`` plus a full ``.text`` scan of Thumb-1 ``LDR Rd,[PC,#imm]``
   and Thumb-2 ``LDR.W Rt,[PC,#+-imm12]`` literal and PIC ``ADD Rd,PC`` loads.
2. Decodes every consumer function's local Thumb-2 CFG (``decode_local_cfg_v2``,
   up to ``960`` instructions) and executes guided 6-binary cross-linked Unicorn
   replays (``LinkedHarnessV3`` + dynamic ``UC_HOOK_MEM_READ`` scalar RAM/MMIO/
   struct probing, ``stub_hits == []``, ``unhandled_ext_hits == []``).
3. Promotes a tag to ``SPEC_READY`` only when ``>= 1`` consumer function is
   resolved and **every** consumer function achieves 100% local instruction and
   conditional/switch branch edge coverage across ``>= 2`` clean AAPCS-preserving
   runs. Promotes a ``LOCATED`` tag to ``DECOMPILED`` when ``>= 1`` consumer
   function is resolved and **every** consumer function achieves complete local
   CFG/callee/string-site decode (plus clean 6-binary linked Unicorn replay
   wherever ``>= 2`` clean profiles succeed).
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import sys

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UcError
from unicorn.arm_const import (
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
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v3_specs as lv3

BASE = lv3.BASE
CODE_END = lv3.CODE_END
EVIDENCE = "E7033"
LEDGER = Path("docs/avcam-map/s9r-tag-contracts.jsonl")
SHARD_PATH = Path("docs/avcam-map/shards/S9R_residue.json")


def scan_pic_string_refs(
    img: bytes,
    sorted_fn_starts: list[int],
    target_svas: set[int],
    lit_halfwords: set[int],
) -> dict[int, list[tuple[int, int, str]]]:
    """Scan ``.text`` for Thumb-1/Thumb-2 ``LDR [PC,#imm]`` (+ ``ADD PC``) loads of ``target_svas``."""
    out: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
    if not target_svas:
        return out

    def owner_fn(pc: int) -> int:
        pos = bisect.bisect_right(sorted_fn_starts, pc) - 1
        return sorted_fn_starts[max(0, pos)]

    limit = CODE_END - BASE - 24
    for off in range(0, limit, 2):
        pc = BASE + off
        if pc < lv3.HEADER_CODE_MIN or pc in lit_halfwords:
            continue
        hw = img[off] | (img[off + 1] << 8)
        rd: int | None = None
        lit_va: int | None = None
        ins_sz = 2
        if (hw & 0xF800) == 0x4800:
            rd = (hw >> 8) & 7
            lit_va = ((pc + 4) & ~3) + ((hw & 0xFF) << 2)
        elif (hw & 0xFF7F) == 0xF85F and (pc + 2) not in lit_halfwords:
            hw2 = img[off + 2] | (img[off + 3] << 8)
            rd = (hw2 >> 12) & 0xF
            sign = 1 if (hw & 0x80) else -1
            lit_va = ((pc + 4) & ~3) + sign * (hw2 & 0xFFF)
            ins_sz = 4
        if rd is None or lit_va is None or not (BASE <= lit_va <= CODE_END - 4):
            continue
        lval = struct.unpack_from("<I", img, lit_va - BASE)[0]
        if lval in target_svas:
            out[lval].append((owner_fn(pc), pc, "literal"))
        # Look ahead up to 18 bytes for Thumb-1 `ADD Rd, PC` (01000100 D 1111 Rd3)
        add_hw = 0x4478 | ((rd & 8) << 4) | (rd & 7)
        for d in range(ins_sz, ins_sz + 18, 2):
            hw_a = img[off + d] | (img[off + d + 1] << 8)
            if hw_a == add_hw:
                cand = (lval + pc + d + 4) & 0xFFFFFFFF
                if cand in target_svas:
                    out[cand].append((owner_fn(pc), pc, "pic"))
                break
    return out


def guided_evaluate_consumer(
    harness: lv3.LinkedHarnessV3,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    fva: int,
) -> dict | None:
    """Decode and guided-replay one tag consumer function ``fva``."""
    if fva not in index.rows:
        return None
    sz = index.rows[fva][0]
    res = book.resolve_and_decode(fva, sz)
    if res is not None:
        entry_va, wit, cfg = res
    else:
        cfg = lv3.v2.decode_local_cfg_v2(harness.img, book.md_strict, fva, fva + sz, max_insns=960)
        if cfg is None:
            return None
        entry_va, wit = fva, {"kind": "indexed-prologue"}
    local_pcs, req_edges, callees, cmp_imms, bsites = cfg
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE:pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    body_sha = hashlib.sha256(body_bytes).hexdigest()

    base_rep = harness.replay_function(
        book.md_strict, entry_va, fva + sz, wit, local_pcs, req_edges, callees, cmp_imms
    )
    if base_rep is not None and base_rep[0] == "SPEC_READY":
        _, cnames, _creturns, vcnt, rsha = base_rep
        return {
            "va": f"{fva:#010x}",
            "entry_va": f"{entry_va:#010x}",
            "grade": "SPEC_READY",
            "mode": "linked-v3",
            "body_insns": len(local_pcs),
            "visited_insns": vcnt,
            "cond_branches": bsites,
            "direct_callees": [f"{c:#010x}" for c in callees],
            "clean_profiles": cnames[:8],
            "body_sha256": body_sha,
            "receipt_sha256": rsha,
        }

    # Guided dynamic memory-read discovery pass
    harness.reset_for_fn()
    read_addrs: list[int] = []

    def on_mread(_u, _acc, addr, _rsz, _val, _d) -> None:
        if len(read_addrs) < 96 and (
            (CODE_END <= addr < 0x64A00000)
            or (0x20000000 <= addr < 0x20090000)
            or (0xF0000000 <= addr < 0xFE000000)
        ):
            if addr not in read_addrs:
                read_addrs.append(addr)

    hm = harness.mu.hook_add(UC_HOOK_MEM_READ, on_mread)
    p0, p1, p2, p3 = harness.p0, harness.p1, harness.p2, harness.p3
    for b in (p0, p1, p2, p3):
        harness.mu.mem_write(b - 0x4000, harness.tmpl_to_lvl1)
    harness.mu.mem_write(harness.lvl1 - 0x4000, harness.tmpl_to_lvl2)
    harness.mu.mem_write(harness.lvl2 - 0x4000, harness.tmpl_to_leaf)
    harness.mu.mem_write(harness.leaf - 0x4000, harness.leaf_zero)
    vptr = lv3.v2.find_vtable_base(harness.img, int(wit["slot"], 16)) if wit.get("kind") == "pointer-table" else None
    if vptr:
        harness.mu.mem_write(p0, struct.pack("<I", vptr))
        harness.mu.mem_write(harness.lvl1, struct.pack("<I", vptr))
    harness.mu.mem_write(harness.sp_init, struct.pack("<8I", p2, p3, 0, 1, p0, p1, 0, 0))
    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
        harness.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
    harness.mu.reg_write(UC_ARM_REG_R0, p0)
    harness.mu.reg_write(UC_ARM_REG_R1, p1)
    harness.mu.reg_write(UC_ARM_REG_R2, p2)
    harness.mu.reg_write(UC_ARM_REG_R3, p3)
    harness.mu.reg_write(UC_ARM_REG_SP, harness.sp_init)
    harness.mu.reg_write(UC_ARM_REG_LR, harness.ret_base | 1)
    try:
        harness.mu.emu_start(entry_va | 1, harness.ret_base, count=180_000)
    except UcError:
        pass
    harness.mu.hook_del(hm)

    vals = [0, 1, 2, 3, 0x10, 0xFF, 0xFFFFFFFF]
    for x in cmp_imms:
        if x not in vals:
            vals.append(x)

    extra_runs: list[tuple[str, tuple[int, int, int, int], bytes, list[tuple[int, int]], tuple[int, int, int, int]]] = [
        ("g_base0", (p0, p1, p2, p3), harness.leaf_zero, [], (0, 0, 0, 0)),
        ("g_base1", (p0, p1, p2, p3), harness.leaf_one, [], (1, 1, 1, 1)),
        ("g_null0", (0, p1, p2, p3), harness.leaf_zero, [], (0, 0, 0, 0)),
        ("g_null1", (p0, 0, p2, p3), harness.leaf_zero, [], (0, 0, 0, 0)),
        ("g_null2", (p0, p1, 0, p3), harness.leaf_zero, [], (0, 0, 0, 0)),
        ("g_null3", (p0, p1, p2, 0), harness.leaf_zero, [], (0, 0, 0, 0)),
    ]
    for v in vals[:8]:
        extra_runs.append((f"g_r0_{v:#x}", (v, p1, p2, p3), harness.leaf_zero, [], (v, v, v, v)))
        extra_runs.append((f"g_r1_{v:#x}", (p0, v, p2, p3), harness.leaf_zero, [], (v, v, v, v)))
        extra_runs.append((f"g_r2_{v:#x}", (p0, p1, v, p3), harness.leaf_zero, [], (v, v, v, v)))
        extra_runs.append((f"g_r3_{v:#x}", (p0, p1, p2, v), harness.leaf_zero, [], (v, v, v, v)))
    for raddr in read_addrs[:28]:
        for v in vals[:5]:
            extra_runs.append((f"g_mem_{raddr:#x}_{v:#x}", (p0, p1, p2, p3), harness.leaf_zero, [(raddr & ~3, v)], (0, 0, 0, 0)))

    harness.reset_for_fn()
    tpcs: list[int] = []
    hk = harness.mu.hook_add(
        UC_HOOK_CODE,
        lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
        begin=entry_va,
        end=fva + sz,
    )
    clean_vis: set[int] = set()
    clean_edg: set[tuple[int, int]] = set()
    clean_names: list[str] = []
    receipt_runs: list[list] = []
    try:
        for pname, (r0, r1, r2, r3), lf, mpatches, stk4 in extra_runs:
            harness.stub_hits.clear()
            harness.unhandled_ext_hits.clear()
            tpcs.clear()
            for b in (p0, p1, p2, p3):
                harness.mu.mem_write(b - 0x4000, harness.tmpl_to_lvl1)
            harness.mu.mem_write(harness.lvl1 - 0x4000, harness.tmpl_to_lvl2)
            harness.mu.mem_write(harness.lvl2 - 0x4000, harness.tmpl_to_leaf)
            harness.mu.mem_write(harness.leaf - 0x4000, lf)
            if vptr:
                harness.mu.mem_write(p0, struct.pack("<I", vptr))
                harness.mu.mem_write(harness.lvl1, struct.pack("<I", vptr))
            saved: list[tuple[int, int]] = []
            for ma, mv in mpatches:
                orig = struct.unpack("<I", harness.mu.mem_read(ma, 4))[0]
                if not (BASE <= (orig & ~1) < CODE_END):
                    saved.append((ma, orig))
                    harness.mu.mem_write(ma, struct.pack("<I", mv & 0xFFFFFFFF))
            harness.mu.mem_write(harness.sp_init, struct.pack("<8I", stk4[0], stk4[1], stk4[2], stk4[3], p0, p1, 0, 0))
            for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                harness.mu.reg_write(cs_r, 0x55AA0000 | cs_r)
            harness.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
            harness.mu.reg_write(UC_ARM_REG_FPSCR, 0)
            harness.mu.reg_write(UC_ARM_REG_R12, 0)
            for dr in lv3.VFP_D_REGS:
                harness.mu.reg_write(dr, 0)
            harness.mu.reg_write(UC_ARM_REG_R0, r0)
            harness.mu.reg_write(UC_ARM_REG_R1, r1)
            harness.mu.reg_write(UC_ARM_REG_R2, r2)
            harness.mu.reg_write(UC_ARM_REG_R3, r3)
            harness.mu.reg_write(UC_ARM_REG_SP, harness.sp_init)
            harness.mu.reg_write(UC_ARM_REG_LR, harness.ret_base | 1)
            try:
                harness.mu.emu_start(entry_va | 1, harness.ret_base, count=180_000)
            except UcError:
                for ma, orig in saved:
                    harness.mu.mem_write(ma, struct.pack("<I", orig))
                continue
            for ma, orig in saved:
                harness.mu.mem_write(ma, struct.pack("<I", orig))
            if (
                harness.mu.reg_read(UC_ARM_REG_PC) == harness.ret_base
                and harness.mu.reg_read(UC_ARM_REG_SP) == harness.sp_init
                and not harness.stub_hits
                and not harness.unhandled_ext_hits
                and all(harness.mu.reg_read(cs_r) == (0x55AA0000 | cs_r) for cs_r in lv3.v2.CALLEE_SAVED_REGS)
            ):
                ret_r0 = harness.mu.reg_read(UC_ARM_REG_R0)
                clean_names.append(pname)
                clean_vis.update(tpcs)
                for a, b in zip(tpcs, tpcs[1:]):
                    clean_edg.add((a, b))
                receipt_runs.append([pname, ret_r0, len(tpcs)])
                if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
                    break
    finally:
        harness.mu.hook_del(hk)

    if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
        rsha = hashlib.sha256(
            json.dumps({"entry": entry_va, "pcs": sorted(local_pcs), "runs": receipt_runs[:8]}, sort_keys=True).encode()
        ).hexdigest()
        return {
            "va": f"{fva:#010x}",
            "entry_va": f"{entry_va:#010x}",
            "grade": "SPEC_READY",
            "mode": "guided-linked-v3",
            "body_insns": len(local_pcs),
            "visited_insns": len(clean_vis),
            "cond_branches": bsites,
            "direct_callees": [f"{c:#010x}" for c in callees],
            "clean_profiles": clean_names[:8],
            "body_sha256": body_sha,
            "receipt_sha256": rsha,
        }
    if base_rep is not None:
        _, cnames, _creturns, vcnt, rsha = base_rep
        return {
            "va": f"{fva:#010x}",
            "entry_va": f"{entry_va:#010x}",
            "grade": "DECOMPILED",
            "mode": "linked-v3",
            "body_insns": len(local_pcs),
            "visited_insns": vcnt,
            "cond_branches": bsites,
            "direct_callees": [f"{c:#010x}" for c in callees],
            "clean_profiles": cnames[:8],
            "body_sha256": body_sha,
            "receipt_sha256": rsha,
        }
    if len(clean_names) >= 2 and clean_vis:
        rsha = hashlib.sha256(
            json.dumps({"entry": entry_va, "pcs": sorted(clean_vis), "runs": receipt_runs[:8]}, sort_keys=True).encode()
        ).hexdigest()
        return {
            "va": f"{fva:#010x}",
            "entry_va": f"{entry_va:#010x}",
            "grade": "DECOMPILED",
            "mode": "guided-linked-v3",
            "body_insns": len(local_pcs),
            "visited_insns": len(clean_vis),
            "cond_branches": bsites,
            "direct_callees": [f"{c:#010x}" for c in callees],
            "clean_profiles": clean_names[:8],
            "body_sha256": body_sha,
            "receipt_sha256": rsha,
        }
    return {
        "va": f"{fva:#010x}",
        "entry_va": f"{entry_va:#010x}",
        "grade": "CFG_DECODED",
        "mode": "cfg-decoded",
        "body_insns": len(local_pcs),
        "visited_insns": 0,
        "cond_branches": bsites,
        "direct_callees": [f"{c:#010x}" for c in callees],
        "clean_profiles": [],
        "body_sha256": body_sha,
        "receipt_sha256": body_sha,
    }


def derive_s9r_tag_contracts(
    tar_root: Path,
    database: Path,
    repo_root: Path,
    target_tags: set[str] | None = None,
) -> list[dict]:
    harness = lv3.LinkedHarnessV3(tar_root)
    index = leaf_specs.Index(database)
    book = lv3.WitnessBookV3(harness.img, index, database, repo_root)

    shard = json.loads((repo_root / SHARD_PATH).read_text(encoding="utf-8"))
    candidates = [
        t for t in shard["items"]["tags"]
        if (target_tags is not None and t["tag"] in target_tags)
        or (target_tags is None and t["state"] != "SPEC_READY")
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
    pic_refs = scan_pic_string_refs(harness.img, sorted(index.rows), all_svas, book.lit_halfwords)
    for sva, refs in pic_refs.items():
        existing = {(f, s) for f, s, _ in sva_to_refs[sva]}
        for fva, site, via in refs:
            if (fva, site) not in existing:
                sva_to_refs[sva].append((fva, site, via))

    fn_cache: dict[int, dict | None] = {}
    records: list[dict] = []
    for t in sorted(candidates, key=lambda x: x["tag"]):
        tname = t["tag"]
        prev_state = t["state"]
        svas = sorted(set(tag_to_svas[tname]))
        site_records = []
        consumer_fvas: set[int] = set()
        for sva in svas:
            for fva, site, via in sorted(set(sva_to_refs[sva])):
                consumer_fvas.add(fva)
                site_records.append({"string_va": f"{sva:#010x}", "function_va": f"{fva:#010x}", "site_va": f"{site:#010x}", "via": via})
        if not consumer_fvas:
            continue
        evals: list[dict] = []
        ok_all = True
        for fva in sorted(consumer_fvas):
            if fva not in fn_cache:
                fn_cache[fva] = guided_evaluate_consumer(harness, index, book, fva)
            ev = fn_cache[fva]
            if ev is None:
                ok_all = False
                break
            evals.append(ev)
        if not ok_all:
            continue

        grades = [e["grade"] for e in evals]
        new_state: str | None = None
        if all(g == "SPEC_READY" for g in grades):
            new_state = "SPEC_READY"
        elif prev_state in ("UNMAPPED", "LOCATED") and all(g in ("SPEC_READY", "DECOMPILED", "CFG_DECODED") for g in grades):
            new_state = "DECOMPILED"
        if new_state is None or new_state == prev_state:
            continue

        replayed_consumers = sum(1 for g in grades if g in ("SPEC_READY", "DECOMPILED"))
        rec = {
            "tag": tname,
            "evidence": EVIDENCE,
            "from_state": prev_state,
            "state": new_state,
            "string_count": len(svas),
            "site_count": len(site_records),
            "consumer_count": len(evals),
            "replayed_consumers": replayed_consumers,
            "sites": site_records[:24],
            "consumers": evals,
        }
        rec["receipt_sha256"] = hashlib.sha256(
            json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        records.append(rec)
    return records


def check_tag_ledger(records: list[dict], shard_data: dict) -> Counter:
    shard_tags = {t["tag"]: t["state"] for t in shard_data["items"]["tags"]}
    counts: Counter = Counter()
    seen: set[str] = set()
    for rec in records:
        tname = rec["tag"]
        if tname in seen:
            raise ValueError(f"{tname}: duplicate tag in s9r-tag-contracts.jsonl")
        seen.add(tname)
        st = rec["state"]
        if st not in ("SPEC_READY", "DECOMPILED"):
            raise ValueError(f"{tname}: invalid state {st}")
        if rec["consumer_count"] <= 0 or len(rec["consumers"]) != rec["consumer_count"]:
            raise ValueError(f"{tname}: consumer_count mismatch")
        if st == "SPEC_READY":
            if not all(c["grade"] == "SPEC_READY" and c["visited_insns"] == c["body_insns"] for c in rec["consumers"]):
                raise ValueError(f"{tname}: SPEC_READY requires 100% consumer instruction & branch coverage")
        if shard_tags.get(tname) not in (st, "SPEC_READY"):
            raise ValueError(f"{tname}: shard state {shard_tags.get(tname)} lags ledger {st}")
        check_copy = dict(rec)
        got_sha = check_copy.pop("receipt_sha256")
        exp_sha = hashlib.sha256(
            json.dumps(check_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if got_sha != exp_sha:
            raise ValueError(f"{tname}: receipt_sha256 mismatch")
        counts[(rec["from_state"], st)] += 1
    return counts


def build_and_apply(tar_root: Path, database: Path, repo_root: Path) -> Counter:
    records = derive_s9r_tag_contracts(tar_root, database, repo_root)
    ledger_path = repo_root / LEDGER
    ledger_path.write_text(
        "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records),
        encoding="utf-8",
    )
    shard_file = repo_root / SHARD_PATH
    shard = json.loads(shard_file.read_text(encoding="utf-8"))
    by_tag = {r["tag"]: r for r in records}
    transitions: Counter = Counter()
    for item in shard["items"]["tags"]:
        rec = by_tag.get(item["tag"])
        if rec is None:
            continue
        item["state"] = rec["state"]
        f_list = ", ".join(c["va"] for c in rec["consumers"][:6])
        if len(rec["consumers"]) > 6:
            f_list += f", ... ({len(rec['consumers'])} consumers)"
        ins_sum = sum(c["visited_insns"] for c in rec["consumers"])
        body_sum = sum(c["body_insns"] for c in rec["consumers"])
        if rec["state"] == "SPEC_READY":
            note_add = (
                f"{EVIDENCE}: promoted {rec['from_state']} -> SPEC_READY via 6-binary linked Unicorn replay "
                f"(docs/avcam-map/s9r-tag-contracts.jsonl; {rec['site_count']} string refs across "
                f"{rec['consumer_count']} consumers [{f_list}], {ins_sum}/{body_sum} local instructions & all branches covered, stub_hits == [])."
            )
        else:
            note_add = (
                f"{EVIDENCE}: promoted {rec['from_state']} -> DECOMPILED via local Thumb-2 CFG/callee/PIC-site decode "
                f"and 6-binary linked Unicorn consumer replay (docs/avcam-map/s9r-tag-contracts.jsonl; "
                f"{rec['site_count']} string refs across {rec['consumer_count']} consumers [{f_list}], "
                f"{rec['replayed_consumers']}/{rec['consumer_count']} replayed cleanly, {ins_sum}/{body_sum} local instructions)."
            )
        item["notes"] = (item["notes"].rstrip() + " " + note_add).strip() if item.get("notes") else note_add
        transitions[(rec["from_state"], rec["state"])] += 1

    shard_file.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(records)} tag contracts -> {ledger_path}: {dict(transitions)}")
    return transitions


def verify(tar_root: Path, database: Path, repo_root: Path) -> Counter:
    ledger_path = repo_root / LEDGER
    records = [json.loads(line) for line in ledger_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    shard = json.loads((repo_root / SHARD_PATH).read_text(encoding="utf-8"))
    counts = check_tag_ledger(records, shard)

    # Re-run fresh evaluation on all recorded tags against raw firmware
    harness = lv3.LinkedHarnessV3(tar_root)
    index = leaf_specs.Index(database)
    book = lv3.WitnessBookV3(harness.img, index, database, repo_root)
    fn_cache: dict[int, dict | None] = {}
    bad = 0
    for rec in records:
        for c in rec["consumers"]:
            fva = int(c["va"], 16)
            if fva not in fn_cache:
                fn_cache[fva] = guided_evaluate_consumer(harness, index, book, fva)
            fresh = fn_cache[fva]
            if fresh is None or fresh["body_sha256"] != c["body_sha256"]:
                print(f"{rec['tag']} ({c['va']}): body_sha256 mismatch")
                bad += 1
                continue
            if rec["state"] == "SPEC_READY" and fresh["grade"] != "SPEC_READY":
                print(f"{rec['tag']} ({c['va']}): fresh replay did not reach SPEC_READY ({fresh['grade']})")
                bad += 1
    if bad:
        raise SystemExit(f"verification failed on {bad} tag consumer checks")
    print(f"verified {len(records)} S9R tag contracts: {dict(counts)}")
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("build")
    p_b.add_argument("tar_root", type=Path)
    p_b.add_argument("database", type=Path)
    p_b.add_argument("--root", type=Path, default=Path("."))

    p_v = sub.add_parser("verify")
    p_v.add_argument("tar_root", type=Path)
    p_v.add_argument("database", type=Path)
    p_v.add_argument("--root", type=Path, default=Path("."))

    args = ap.parse_args(argv)
    if args.cmd == "build":
        build_and_apply(args.tar_root, args.database, args.root)
        return 0
    if args.cmd == "verify":
        verify(args.tar_root, args.database, args.root)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
