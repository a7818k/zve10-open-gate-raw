#!/usr/bin/env python3
"""viewUnified2.so inside the im.elf process: load site, lookup scope, import providers (E2755).

``docs/viewunified2-map`` lists 1,639 undefined dynamic symbols of the updater 2.00
viewUnified2.so (``imports``, 20 % of the score), all UNMAPPED. E2741 gave libmpr.so and
libObj.so each import's provider from the library's own ``DT_NEEDED`` closure. E2752 then
established the host process of libObj.so and its lookup scope. This tool does the same for
viewUnified2.so (load base 0, no camera):

1. **Host (static, fail-closed).** E2752's checks are re-run unchanged (``host_facts``):
   im.elf loads ``/usr/lib/libObj.so`` with ``dlopen(..., 0x101)`` (``RTLD_LAZY |
   RTLD_GLOBAL``). Then libObj.so's own load of viewUnified2.so is checked instruction by
   instruction: the only reference to the string ``viewUnified2.so`` is a PC-relative
   ``ldr``/``add pc`` pair passing it in ``r0`` to the helper ``0x3fd6a0``, which calls the
   ``dlopen`` PLT entry with ``r1 = 0x101`` set by ``movw``.
2. **Scope.** An object loaded with ``RTLD_GLOBAL`` appends its breadth-first list to the
   global scope, so viewUnified2.so's relocations are looked up in im.elf and its list,
   then libObj.so and its list, then viewUnified2.so's own list. E2752's ``lookup`` (glibc
   2.11 ``do_lookup_x`` / ``check_match``, symbol versions included) is used unchanged.
3. **Ledger.** ``docs/viewunified2-map/process-scope-providers.jsonl``: a header and one line
   per import with the closure-only (E2741 rule) provider, the process-scope provider, its
   scope and position, and every ``ET_DYN`` file of the two trees that defines the name.
4. **Apply.** Every import with a process-scope provider that is still UNMAPPED becomes
   LOCATED with evidence ``E2755``. The shards are edited in place, one exact text
   substitution per import, so hand-kept formatting survives. Any other prior state is left.

Ledgers hold names, addresses, counts and hashes only.

Commands::

    viewunified2_process_scope build  [--tree DEV] [--out JSONL]
    viewunified2_process_scope verify [--tree DEV] [--ledger JSONL]
    viewunified2_process_scope apply  [--ledger JSONL] [--map-dir DIR]
    viewunified2_process_scope check  [--ledger JSONL] [--map-dir DIR]
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import re
import struct
import sys
from pathlib import Path

from tools.research import elf_plt_providers as epp
from tools.research import libmpr_process_scope as lps
from tools.research import viewunified2_domains as domains

ROOT = Path(__file__).resolve().parents[2]
DEV = epp.DEV
MAP = ROOT / "docs/viewunified2-map"
LEDGER = MAP / "process-scope-providers.jsonl"
SCHEMA = "viewunified2-process-scope-v1"
EVIDENCE = "E2755"
LEDGER_SHA256 = "2ce70f5df54eb3b109e180eda5ae7c2ffb6c3ee3d05357dcdbba2f966080c7e5"

VU2 = ("nflasha15_unpacked/lib/viewUnified2.so",
       "1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2")
NAME = "viewUnified2.so"

# libObj.so facts that are checked, not assumed (Thumb addresses, load base 0).
OBJ = {
    "string": 0xF24D04,            # "viewUnified2.so\0"
    "path_ldr": 0x3FD7D4,          # ldr r0, [pc, #0xa0]
    "path_add": 0x3FD7DA,          # add r0, pc
    "call": 0x3FD7E4,              # bl helper
    "helper": 0x3FD6A0,
    "helper_mode": 0x3FD6A8,       # movw r1, #0x101
    "helper_dlopen": 0x3FD6B0,     # blx dlopen PLT
}
# Exact instructions from the path load to the call, and from the helper entry to dlopen.
CALLER_SEQ = [
    (0x3FD7D4, "ldr", "r0, [pc, #0xa0]"), (0x3FD7D6, "ldr", "r1, [pc, #0xa4]"),
    (0x3FD7D8, "ldr", "r2, [pc, #0xa4]"), (0x3FD7DA, "add", "r0, pc"),
    (0x3FD7DC, "ldr", "r3, [pc, #0xa4]"), (0x3FD7DE, "add", "r1, pc"),
    (0x3FD7E0, "add", "r2, pc"), (0x3FD7E2, "add", "r3, pc"),
]
HELPER_SEQ = [
    (0x3FD6A0, "push.w", "{r4, r5, r6, r7, r8, lr}"), (0x3FD6A4, "mov", "r4, r1"),
    (0x3FD6A6, "add", "r7, sp, #0"), (0x3FD6A8, "movw", "r1, #0x101"),
    (0x3FD6AC, "mov", "r8, r3"), (0x3FD6AE, "mov", "r6, r2"),
]


def _thumb_add_pc_sites(elf: epp.Elf) -> list[tuple[int, int]]:
    """Every Thumb ``ADD Rd, PC`` (T2, ``0x4478 | DN<<7 | Rdn``) halfword in ``.text``."""
    text = elf.sections[".text"]
    base, data = text["sh_addr"], text.data()
    out = []
    for i in range(0, len(data) - 1, 2):
        h, = struct.unpack_from("<H", data, i)
        if (h & 0xFF78) == 0x4478:
            out.append((base + i, ((h >> 4) & 8) | (h & 7)))
    return out


def _pc_literal_loads(data: bytes, base: int) -> dict[int, list[tuple[int, int]]]:
    """Literal address -> ``(site, Rt)`` of every Thumb ``LDR Rt, [PC, #imm]`` (T1, T2)."""
    out: dict[int, list[tuple[int, int]]] = {}
    for i in range(0, len(data) - 1, 2):
        h, = struct.unpack_from("<H", data, i)
        site = base + i
        if (h & 0xF800) == 0x4800:
            rt, lit = (h >> 8) & 7, ((site + 4) & ~3) + (h & 0xFF) * 4
        elif h in (0xF8DF, 0xF85F) and i + 3 < len(data):
            h2, = struct.unpack_from("<H", data, i + 2)
            rt, imm = h2 >> 12, h2 & 0xFFF
            lit = ((site + 4) & ~3) + (imm if h == 0xF8DF else -imm)
        else:
            continue
        out.setdefault(lit, []).append((site, rt))
    return out


STRAIGHT_LINE_LIMIT = 4096


def _straight_line(elf: epp.Elf, start: int, end: int, reg: int) -> bool:
    """A linear Thumb decode from ``start`` lands on ``end`` without a branch, return, table
    branch or IT block, and without writing ``reg`` on the way (``start`` itself excluded)."""
    if not 0 < end - start <= STRAIGHT_LINE_LIMIT:
        return False
    md = lps._thumb()
    name = f"r{reg}" if reg < 13 else {13: "sp", 14: "lr", 15: "pc"}[reg]
    first = True
    for ins in md.disasm(lps.read(elf, start, end - start + 4), start):
        if ins.address == end:
            return True
        if first:
            first = False
            continue
        head = ins.mnemonic.split(".")[0]
        control = head in ("cbz", "cbnz", "tbb", "tbh", "pop") or head.startswith("it") or (
            head.startswith("b") and head not in ("bic", "bics", "bfi", "bfc", "bl", "blx"))
        if control:
            return False
        if head in ("bl", "blx") and reg in (0, 1, 2, 3, 12):
            return False
        if name in {ins.reg_name(r) for r in ins.regs_access()[1]}:
            return False
    return False


def _movw_movt(data: bytes, base: int, site: int, rd: int, window: int = 32) -> int | None:
    """``MOVW rd`` + ``MOVT rd`` (T3) in the ``window`` bytes before ``site``: the value, if both."""
    lo = hi = None
    start = max(0, site - base - window)
    for i in range(start, site - base - 3, 2):
        h1, h2 = struct.unpack_from("<HH", data, i)
        if (h1 & 0xFBF0) not in (0xF240, 0xF2C0) or (h2 & 0x8000) or ((h2 >> 8) & 0xF) != rd:
            continue
        imm = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
        if (h1 & 0xFBF0) == 0xF240:
            lo = imm
        else:
            hi = imm
    return None if lo is None or hi is None else (hi << 16) | lo


def string_references(elf: epp.Elf, target: int) -> dict:
    """Every way code or data can form ``target`` (raw scans: false hits only, E2744's argument).

    * an absolute word: any aligned word of a ``PT_LOAD`` segment equal to the address
      (covers relocated pointers and absolute literals);
    * a PC-relative pair: an ``add rX, pc`` at ``p`` where ``rX`` is loaded by a PC-relative
      ``ldr`` from a literal holding ``target - (p + 4)``, or set to that value by a
      ``movw``/``movt`` pair in the 32 bytes before ``p``.
    """
    absolute = []
    for seg in elf.e.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        blob = elf.raw[seg["p_offset"]:seg["p_offset"] + seg["p_filesz"]]
        for i in range(0, len(blob) - 3, 4):
            if struct.unpack_from("<I", blob, i)[0] == target:
                absolute.append(seg["p_vaddr"] + i)
    text = elf.sections[".text"]
    tbase, tdata = text["sh_addr"], text.data()
    loads = _pc_literal_loads(tdata, tbase)
    by_value: dict[int, list[int]] = {}
    for lit in loads:
        if tbase <= lit <= tbase + len(tdata) - 4:
            by_value.setdefault(struct.unpack_from("<I", tdata, lit - tbase)[0], []).append(lit)
    candidates, pairs = 0, []
    for site, rd in _thumb_add_pc_sites(elf):
        need = (target - (site + 4)) & 0xFFFFFFFF
        for lit in by_value.get(need, []):
            for load, rt in loads[lit]:
                if rt != rd:
                    continue
                candidates += 1
                if _straight_line(elf, load, site, rd):
                    pairs.append((site, rd, lit))
        if _movw_movt(tdata, tbase, site, rd) == need:
            candidates += 1
            pairs.append((site, rd, None))
    return {"absolute": sorted(absolute), "candidates": candidates,
            "pc_pairs": sorted(pairs, key=lambda t: (t[0], t[1], t[2] or 0)),
            "string_count": elf.raw.count(b"viewUnified2")}


TREES = ("nflasha15_unpacked", "nflasha7_unpacked", "nflasha3_unpacked")


def files_naming(tree: Path, needle: bytes = b"viewUnified2.so") -> list[str]:
    """Regular files of the three trees whose bytes contain ``needle``."""
    out = []
    for sub in TREES:
        root = Path(tree) / sub
        if not root.is_dir():
            raise SystemExit(f"missing {root}")
        for path in sorted(root.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            if needle in path.read_bytes():
                out.append(str(path.relative_to(tree)).replace("\\", "/"))
    return out


def obj_facts(obj: epp.Elf) -> tuple[dict, list]:
    checks: list[tuple[str, bool, str]] = []
    facts: dict = {}
    s = lps.cstring(obj, OBJ["string"])
    checks.append(("obj.string", s == NAME, f"{lps.hexva(OBJ['string'])} = {s!r}"))
    refs = string_references(obj, OBJ["string"])
    facts["string_refs"] = {"absolute": [lps.hexva(a) for a in refs["absolute"]],
                            "pc_pairs": [[lps.hexva(a), f"r{r}", lps.hexva(l) if l is not None else "movw/movt"]
                                         for a, r, l in refs["pc_pairs"]],
                            "pc_candidates": refs["candidates"],
                            "files_occurrences": refs["string_count"]}
    checks.append(("obj.string-once", refs["string_count"] == 1,
                   f"libObj.so holds 'viewUnified2' {refs['string_count']} time(s)"))
    checks.append(("obj.string-no-absolute-word", not refs["absolute"],
                   "no aligned word of a PT_LOAD segment holds the string address "
                   "(no relocated pointer, no absolute literal)"))
    ldr = lps.insn(obj, OBJ["path_ldr"])
    literal = ((OBJ["path_ldr"] + 4) & ~3) + ldr.operands[1].mem.disp
    checks.append(("obj.string-one-pc-pair",
                   refs["pc_pairs"] == [(OBJ["path_add"], 0, literal)],
                   f"{refs['candidates']} raw (add rX, pc ; ldr rX, [pc]) candidates, of which only "
                   f"{facts['string_refs']['pc_pairs']} reach the add in a straight line"))
    got = [(a,) + lps.insn_text(obj, a) for a, _m, _o in CALLER_SEQ]
    checks.append(("obj.caller-sequence", got == CALLER_SEQ,
                   "0x3fd7d4..0x3fd7e2: r0 = literal + pc at 0x3fd7da, r1-r3 set, r0 not rewritten"))
    stubs = lps.plt_stubs(obj)
    dl = stubs["dlopen"]
    facts["dlopen_plt"] = lps.hexva(dl)
    call = lps.insn(obj, OBJ["call"])
    checks.append(("obj.call-helper", (call.mnemonic, call.op_str) == ("bl", f"#{OBJ['helper']:#x}"),
                   f"{lps.hexva(OBJ['call'])} {call.mnemonic} {call.op_str}"))
    got = [(a,) + lps.insn_text(obj, a) for a, _m, _o in HELPER_SEQ]
    checks.append(("obj.helper-sequence", got == HELPER_SEQ,
                   "helper entry: r0 untouched, r1 = 0x101 by movw, then mov r8,r3 / mov r6,r2"))
    blx = lps.insn(obj, OBJ["helper_dlopen"])
    blx_target = int(blx.op_str.lstrip("#"), 16) if blx.op_str.startswith("#") else None
    checks.append(("obj.helper-dlopen", blx.mnemonic == "blx" and blx_target == dl,
                   f"{lps.hexva(OBJ['helper_dlopen'])} {blx.mnemonic} {blx.op_str} = dlopen PLT {lps.hexva(dl)}"))
    targets = lps.branch_targets(obj)
    sites = sorted(targets.get(dl, []) + targets.get(dl - 4, []))
    facts["dlopen_sites"] = [lps.hexva(a) for a in sites]
    checks.append(("obj.helper-is-a-dlopen-site", OBJ["helper_dlopen"] in sites,
                   f"raw BL/BLX/B scan: {len(sites)} dlopen call sites in libObj.so"))
    facts["mode"] = {"value": 0x101, "flags": "RTLD_LAZY | RTLD_GLOBAL"}
    return facts, checks


def load_vu2(tree: Path) -> epp.Elf:
    path = Path(tree) / VU2[0]
    got = epp.sha256(path)
    if got != VU2[1]:
        raise SystemExit(f"{VU2[0]}: SHA-256 {got} is not the pinned {VU2[1]}")
    return epp.Elf(path)


def build(tree: Path) -> dict:
    tree = Path(tree)
    inputs = lps.load_inputs(tree)
    vu2 = load_vu2(tree)
    host, checks = lps.host_facts(inputs, tree)
    obj, obj_checks = obj_facts(inputs["libobj"])
    naming = files_naming(tree)
    obj["files_naming_viewunified2"] = naming
    obj_checks.append(("tree.only-libobj-names-it", naming == [
        "nflasha15_unpacked/lib/libObj.so", "nflasha15_unpacked/lib/viewUnified2.so"],
        f"files of nflasha15/nflasha7/nflasha3 containing 'viewUnified2.so': {naming}"))
    checks = list(checks) + obj_checks
    index, _files = epp.library_index(tree)
    global_scope, obj_scope = lps.scopes(inputs, index)
    own_names = epp.closure(index, vu2)
    missing = [n for n in own_names if n not in index]
    if missing:
        raise SystemExit(f"scope objects not found in the search set: {missing}")
    scope, seen = [], set()
    for label, elf in global_scope + obj_scope + [(NAME, vu2)] + [(n, index[n]) for n in own_names]:
        if label not in seen:
            seen.add(label)
            scope.append((label, elf))
    n_global = len(global_scope)
    n_obj = n_global + len([1 for label, _e in obj_scope if label not in {g for g, _ in global_scope}])
    tables = {label: (lps.definitions_by_name(e), lps.defined_versions(e)) for label, e in scope}
    requests = lps.requested_versions(vu2)

    closure_only = epp.attribute(index, vu2)
    slot_of = {sym: off for off, sym, _t in vu2.rel_plt}
    rel_dyn: dict[int, set] = {}
    for off, sym, typ in vu2.rel_dyn:
        if sym:
            rel_dyn.setdefault(sym, set()).add(typ)
    imports = [s for s in vu2.dynsym if s["shndx"] == "SHN_UNDEF" and s["bind"] in (1, 2)]
    definers, scanned = lps.tree_definers(tree, {s["name"] for s in imports})

    def where(pos):
        return None if pos is None else "global" if pos < n_global else \
            "libobj" if pos < n_obj else "local"

    rows = []
    for s in imports:
        vs = vu2.versym[s["index"]] if vu2.versym else 0
        request = requests.get(vs & 0x7FFF) if (vs & 0x7FFF) >= 2 else None
        has_slot = s["index"] in slot_of
        hit = lps.lookup(s["name"], request, scope, tables, True) if has_slot else None
        data_hit = (lps.lookup(s["name"], request, scope, tables, False)
                    if rel_dyn.get(s["index"]) or not has_slot else None)
        if not has_slot:
            hit = data_hit
        row = {
            "sym": s["name"], "dynsym": s["index"],
            "bind": epp.BIND_NAME.get(s["bind"], s["bind"]),
            "type": epp.TYPE_NAME.get(s["type"], s["type"]),
            "ver": f"{request['file']}:{request['name']}" if request else None,
            "slot": lps.hexva(slot_of[s["index"]]) if has_slot else None,
            "rel_dyn": sorted(rel_dyn.get(s["index"], ())),
            "closure": closure_only.get(s["name"]),
            "prov": hit[1] if hit else None,
            "scope": where(hit[0] if hit else None),
            "pos": hit[0] if hit else None,
            "defs": definers[s["name"]],
        }
        if data_hit is not None and hit is not None and data_hit[1] != hit[1]:
            row["data_prov"] = data_hit[1]
        rows.append(row)

    with_prov = [r for r in rows if r["prov"]]
    closure_same = [r for r in rows if r["closure"] is not None and r["prov"] == r["closure"]]
    closure_diff = [r for r in rows if r["closure"] is not None and r["prov"] != r["closure"]]
    gained = [r for r in rows if r["closure"] is None and r["prov"] is not None]
    absent = [r for r in rows if r["prov"] is None]
    multi = [r for r in rows if len(r["defs"]) > 1]
    checks += [
        ("imports.count", len(rows) == 1639, f"{len(rows)} undefined GLOBAL/WEAK .dynsym names"),
        ("imports.closure-unchanged",
         [(r["sym"], r["closure"], r["prov"]) for r in closure_diff]
         == [("raise", "libc.so.6", "libpthread.so.0")],
         f"{len(closure_same)} closure-rule providers equal the process-scope provider; the one "
         "that differs is raise@GLIBC_2.4, defined by libc.so.6 and libpthread.so.0, where "
         "im.elf's list puts libpthread.so.0 first"),
        ("imports.gained-unique", all(len(r["defs"]) == 1 for r in gained),
         f"{len(gained)} imports without a closure provider resolve in the process scope, each "
         "to the only ET_DYN file of nflasha15/nflasha7 that defines it"),
        ("imports.absent-undefined", all(not r["defs"] for r in absent),
         f"{len(absent)} imports have no definition in the scope and none in any ET_DYN file"),
        ("imports.not-from-executable", not any(r["prov"] == "im.elf" for r in rows),
         "no import binds to im.elf itself"),
        ("imports.no-data-split", not any("data_prov" in r for r in rows),
         "class-0 (data) and PLT-class lookups agree for every import"),
    ]
    header = {
        "record": "header", "schema": SCHEMA, "evidence": EVIDENCE, "library": NAME,
        "inputs": dict({k: {"path": v[0], "sha256": v[1]} for k, v in lps.FILES.items()},
                       viewunified2={"path": VU2[0], "sha256": VU2[1]}),
        "host": host, "libobj_load": obj,
        "lookup_order": [label for label, _e in scope],
        "scope_bounds": {"global": n_global, "libobj": n_obj, "total": len(scope)},
        "rules": ("global scope (im.elf and its breadth-first list), then libObj.so's list "
                  "(RTLD_GLOBAL), then viewUnified2.so's list; first object with a matching "
                  "definition; E2752's lookup (glibc 2.11 check_match, .gnu.version)"),
        "et_dyn_files_scanned": scanned,
        "counts": {"imports": len(rows), "with_provider": len(with_prov),
                   "closure_unchanged": len(closure_same), "gained": len(gained),
                   "absent": len(absent), "with_slot": sum(1 for r in rows if r["slot"]),
                   "more_than_one_definer": len(multi),
                   "by_scope": dict(Counter(r["scope"] for r in with_prov)),
                   "by_provider": dict(Counter(r["prov"] for r in with_prov).most_common())},
        "more_than_one_definer": {r["sym"]: r["defs"] for r in multi},
    }
    return {"rows": rows, "header": header, "checks": checks}


def ledger_text(result: dict) -> str:
    return "".join(json.dumps(r, separators=(",", ":"), ensure_ascii=True) + "\n"
                   for r in [result["header"]] + result["rows"])


def read_ledger(path: Path, pin: str | None = LEDGER_SHA256) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8")
    if pin is not None and lps.sha256_text(text) != pin:
        raise SystemExit(f"{path}: SHA-256 {lps.sha256_text(text)} is not the E2755 pin")
    lines = [json.loads(x) for x in text.splitlines() if x.strip()]
    if lines[0].get("schema") != SCHEMA:
        raise SystemExit(f"{path}: not a {SCHEMA} ledger")
    return lines


# ---------------------------------------------------------------------------
# Shards

def _shard_paths(map_dir: Path):
    for d in domains.DOMAINS:
        yield d.id, Path(map_dir) / "shards" / d.filename


def shard_imports(map_dir: Path) -> dict[str, tuple[str, dict]]:
    out: dict[str, tuple[str, dict]] = {}
    for dom, path in _shard_paths(map_dir):
        for item in json.loads(path.read_text(encoding="utf-8"))["imports"]:
            if item["symbol"] in out:
                raise SystemExit(f"import {item['symbol']} listed twice")
            out[item["symbol"]] = (dom, item)
    return out


STATE_RANK = {"UNMAPPED": 0, "LOCATED": 1, "DECOMPILED": 2, "SPEC_READY": 3}
_ENTRY = '"symbol": {sym},(\\s+)"state": "UNMAPPED",(\\s+)"evidence": \\[\\]'
# The ABI item this record locates: every .rel.plt slot's provider and the lazy-binding mode.
ABI_ITEM = ("V1A", "plt-rel-plt-abi")
_ABI_ENTRY = ('("id": "plt-rel-plt-abi",\\s+)"state": "UNMAPPED",(\\s+"description": "[^"]*",)'
              '(\\s+)"evidence": \\[\\]')


def _apply_abi(text: str, data: dict, path: Path) -> tuple[str, bool]:
    item = next(i for i in data["abi_items"] if i["id"] == ABI_ITEM[1])
    if EVIDENCE in item.get("evidence", []) and STATE_RANK.get(item["state"], -1) >= STATE_RANK["LOCATED"]:
        return text, False
    if (item["state"], item["evidence"]) != ("UNMAPPED", []):
        raise SystemExit(f"{path.name}: {ABI_ITEM[1]} is {item['state']} {item['evidence']}")
    pattern = re.compile(_ABI_ENTRY)
    hits = pattern.findall(text)
    if len(hits) != 1:
        raise SystemExit(f"{path.name}: {len(hits)} text matches for {ABI_ITEM[1]}")
    gap = hits[0][2]
    text = pattern.sub(lambda m: (f'{m.group(1)}"state": "LOCATED",{m.group(2)}{gap}'
                                  f'"evidence": [{gap}  "{EVIDENCE}"{gap}]'), text, count=1)
    item["state"], item["evidence"] = "LOCATED", [EVIDENCE]
    return text, True


def apply(rows: list[dict], map_dir: Path) -> Counter:
    prov = {r["sym"]: r["prov"] for r in rows}
    imports = shard_imports(map_dir)
    if sorted(imports) != sorted(prov):
        raise SystemExit(f"shards list {len(imports)} imports, the ledger {len(prov)}")
    moved: Counter = Counter()
    for dom, path in _shard_paths(map_dir):
        raw = path.read_bytes()
        crlf = b"\r\n" in raw
        text = raw.decode("utf-8").replace("\r\n", "\n")
        data = json.loads(text)
        if dom == ABI_ITEM[0]:
            text, changed = _apply_abi(text, data, path)
            if changed:
                moved["abi"] += 1
        for item in data["imports"]:
            if item["state"] != "UNMAPPED" or prov[item["symbol"]] is None:
                continue
            pattern = re.compile(_ENTRY.format(sym=re.escape(json.dumps(item["symbol"]))))
            hits = pattern.findall(text)
            if len(hits) != 1:
                raise SystemExit(f"{path.name}: {len(hits)} text matches for {item['symbol']}")
            gap = hits[0][1]
            text = pattern.sub(lambda m: (
                f'"symbol": {json.dumps(item["symbol"])},{m.group(1)}"state": "LOCATED",'
                f'{m.group(2)}"evidence": [{gap}  "{EVIDENCE}"{gap}]'), text, count=1)
            item["state"], item["evidence"] = "LOCATED", [EVIDENCE]
            moved[dom] += 1
        if not moved[dom] and not (dom == ABI_ITEM[0] and moved["abi"]):
            continue
        if json.loads(text) != data:
            raise SystemExit(f"{path.name}: text edit does not match the expected data")
        path.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("utf-8"))
    return moved


def check(rows: list[dict], map_dir: Path) -> dict:
    prov = {r["sym"]: r["prov"] for r in rows}
    imports = shard_imports(map_dir)
    if sorted(imports) != sorted(prov):
        raise SystemExit(f"shards list {len(imports)} imports, the ledger {len(prov)}")
    tagged = Counter()
    for name, (dom, item) in imports.items():
        cites = EVIDENCE in item.get("evidence", [])
        if prov[name] is None:
            if cites:
                raise SystemExit(f"{dom} {name}: cites {EVIDENCE} without a provider")
            continue
        if item["state"] == "UNMAPPED":
            raise SystemExit(f"{dom} {name}: provider {prov[name]} but still UNMAPPED")
        if cites:
            if STATE_RANK.get(item["state"], -1) < STATE_RANK["LOCATED"]:
                raise SystemExit(f"{dom} {name}: {EVIDENCE} entry is {item}")
            tagged[dom] += 1
    abi_path = dict(_shard_paths(map_dir))[ABI_ITEM[0]]
    abi = next(i for i in json.loads(abi_path.read_text(encoding="utf-8"))["abi_items"]
               if i["id"] == ABI_ITEM[1])
    if EVIDENCE not in abi.get("evidence", []) or STATE_RANK.get(abi["state"], -1) < STATE_RANK["LOCATED"]:
        raise SystemExit(f"{ABI_ITEM[1]} is {abi['state']} {abi['evidence']}")
    return {"located_by_e2755": sum(tagged.values()), "by_shard": dict(sorted(tagged.items())),
            "abi": {ABI_ITEM[1]: abi["state"]}}


# ---------------------------------------------------------------------------

def _report(result: dict) -> int:
    failed = [cid for cid, ok, _d in result["checks"] if not ok]
    for cid, ok, detail in result["checks"]:
        print(f"{'ok  ' if ok else 'FAIL'} {cid}: {detail}")
    print(json.dumps(result["header"]["counts"], sort_keys=True))
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--tree", type=Path, default=DEV)
    b.add_argument("--out", type=Path, default=LEDGER)
    v = sub.add_parser("verify")
    v.add_argument("--tree", type=Path, default=DEV)
    v.add_argument("--ledger", type=Path, default=LEDGER)
    for name in ("apply", "check"):
        p = sub.add_parser(name)
        p.add_argument("--ledger", type=Path, default=LEDGER)
        p.add_argument("--map-dir", type=Path, default=MAP)
    a = ap.parse_args(argv)
    if a.cmd == "build":
        result = build(a.tree)
        code = _report(result)
        if code:
            return code
        a.out.write_text(ledger_text(result), encoding="utf-8", newline="\n")
        print(f"wrote {a.out} sha256 {lps.sha256_text(ledger_text(result))}")
        return 0
    if a.cmd == "verify":
        result = build(a.tree)
        code = _report(result)
        same = ledger_text(result) == a.ledger.read_text(encoding="utf-8").replace("\r\n", "\n")
        print("verify: ledger reproduced" if same else "verify: ledger DIFFERS")
        return code or (0 if same else 1)
    rows = read_ledger(a.ledger)[1:]
    if a.cmd == "apply":
        print(json.dumps(dict(sorted(apply(rows, a.map_dir).items()))))
    else:
        print(json.dumps(check(rows, a.map_dir), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
