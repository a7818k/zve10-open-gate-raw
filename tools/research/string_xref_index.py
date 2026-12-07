#!/usr/bin/env python3
"""Per-module string -> function cross-reference index for AArch64 ELF modules.

Schema ideas follow ``avcam_xrefs.py`` / ``libobj_indexer.py`` (SQLite ``meta``, ``strings``,
``functions``, ``refs``).  Observations only: refs are static code references; indirect use
(vtables, GOT, data tables, computed addresses) is not followed and is not guessed.

VA modes (recorded in ``meta.va_mode``):
  elf_va                  ET_DYN/ET_EXEC: ELF virtual addresses.
  shndx<<32|section_off   ET_REL (.ko): (section index << 32) + offset in that section.
"""
from __future__ import annotations

import argparse
import bisect
import concurrent.futures as cf
import hashlib
import json
import os
import re
import sqlite3
import sys
from functools import lru_cache
from pathlib import Path

TOOL_VERSION = "string_xref_index/1"
DEFAULT_ROOT = Path("artifacts/a6700-boot/analysis/usr_full")
DEFAULT_OUT = Path("artifacts/a6700-boot/analysis/strmap")
INSN_CAP = 50000  # per-function linear-scan cap; truncations are counted in meta
REG_WINDOW = 32  # an adrp result is trusted for this many following instructions
MAX_TEXT = 4096
EM_AARCH64 = 183
ET_REL, ET_EXEC, ET_DYN = 1, 2, 3
SHF_EXECINSTR = 4

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE strings (va INTEGER PRIMARY KEY, section TEXT NOT NULL, text TEXT NOT NULL);
CREATE TABLE functions (start INTEGER PRIMARY KEY, end INTEGER NOT NULL, name TEXT, source TEXT NOT NULL);
CREATE TABLE refs (func_start INTEGER NOT NULL, site_va INTEGER NOT NULL, string_va INTEGER NOT NULL,
                   kind TEXT NOT NULL, PRIMARY KEY (site_va, string_va, kind));
CREATE INDEX refs_func ON refs(func_start);
CREATE INDEX refs_string ON refs(string_va);
"""

_STR_RE = re.compile(rb"(?<![^\x00])[\t\n\r\x20-\x7e]{4,}(?=\x00)")

# ET_REL relocation types that carry a code reference to a symbol+addend.
RELOC_KIND = {
    257: "reloc:ABS64", 273: "reloc:LD_PREL_LO19", 274: "reloc:ADR_PREL_LO21",
    275: "reloc:ADR_PREL_PG_HI21", 276: "reloc:ADR_PREL_PG_HI21_NC",
    277: "reloc:ADD_ABS_LO12_NC", 278: "reloc:LDST8_ABS_LO12_NC",
    284: "reloc:LDST16_ABS_LO12_NC", 285: "reloc:LDST32_ABS_LO12_NC",
    286: "reloc:LDST64_ABS_LO12_NC", 299: "reloc:LDST128_ABS_LO12_NC",
}
_PRIMARY_RELOCS = {257, 273, 274, 275, 276}  # LO12 relocs are recorded only if no primary one hit


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def classify(path: Path) -> str | None:
    """Return None if the file is an AArch64 ELF to index, else a one-line skip reason."""
    if path.is_symlink():
        return "symlink"
    try:
        with path.open("rb") as f:
            head = f.read(20)
    except OSError as exc:
        return f"unreadable ({exc.__class__.__name__})"
    if head[:4] != b"\x7fELF":
        return "not an ELF"
    if len(head) < 20 or head[4] != 2 or head[5] != 1:
        return "ELF not 64-bit little-endian"
    machine = int.from_bytes(head[18:20], "little")
    if machine != EM_AARCH64:
        return f"ELF not AArch64 (e_machine={machine})"
    return None


def _sign(v: int, bits: int) -> int:
    return v - (1 << bits) if v >> (bits - 1) else v


def heuristic_starts(words, lo: int, hi: int) -> list[int]:
    """Word indexes in [lo, hi) that look like AArch64 prologues (stp x29,x30,[sp,#-N]! / sub sp,sp,#N)."""
    out = []
    i = lo
    while i < hi:
        w = words[i]
        if (w & 0xFFC07FFF) == 0xA9807BFD:
            out.append(i)
        elif (w & 0xFF0003FF) == 0xD10003FF:
            nxt = words[i + 1:min(i + 4, hi)]
            if not any((x & 0xFFC07FFF) == 0xA9807BFD for x in nxt):
                out.append(i)
        i += 1
    return out


class _Strings:
    def __init__(self, items):
        items = sorted(items)  # (va, section, text)
        self.items = items
        self.starts = [s[0] for s in items]
        self.ends = [s[0] + len(s[2]) for s in items]

    def find(self, addr: int) -> int | None:
        k = bisect.bisect_right(self.starts, addr) - 1
        if k >= 0 and addr < self.ends[k]:
            return self.starts[k]
        return None


def extract_strings(data: bytes, base: int, section: str):
    return [(base + m.start(), section, m.group().decode("ascii")[:MAX_TEXT]) for m in _STR_RE.finditer(data)]


def scan_function(words, text_base: int, a: int, b: int, strs: _Strings, rodata, found, stats, cap=INSN_CAP):
    """Linear scan of word indexes [a, b); append (site_va, string_va, kind) to ``found``."""
    regs: dict[int, tuple[int, int, bool]] = {}  # reg -> (address, index, derived-by-add)
    if b - a > cap:
        stats["truncated"] += 1
        b = a + cap

    def hit(addr, i, kind):
        s = strs.find(addr)
        if s is not None:
            found.append((text_base + i * 4, s, kind))
            return True
        if any(lo <= addr < hi for lo, hi in rodata):
            stats["unresolved"] += 1
        return False

    for i in range(a, b):
        w = words[i]
        top = w & 0x9F000000
        if top == 0x90000000:  # adrp
            imm = _sign((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21) << 12
            regs[w & 31] = (((text_base + i * 4) & ~0xFFF) + imm, i, False)
        elif top == 0x10000000:  # adr
            imm = _sign((((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3), 21)
            hit(text_base + i * 4 + imm, i, "adr")
        elif (w & 0xFF000000) == 0x58000000:  # ldr xN, literal
            addr = text_base + i * 4 + _sign((w >> 5) & 0x7FFFF, 19) * 4
            if not hit(addr, i, "ldr-literal"):
                j = (addr - text_base) // 4
                if addr % 4 == 0 and 0 <= j < len(words) - 1:  # literal-pool pointer to a string
                    hit(words[j] | (words[j + 1] << 32), i, "ldr-literal-ptr")
        elif (w & 0xFF800000) == 0x91000000:  # add xd, xn, #imm
            rn = (w >> 5) & 31
            ent = regs.get(rn)
            if ent and rn != 31 and i - ent[1] <= REG_WINDOW and not ent[2]:
                imm = ((w >> 10) & 0xFFF) << (12 if (w >> 22) & 1 else 0)
                addr = ent[0] + imm
                hit(addr, i, "adrp+add")
                regs[w & 31] = (addr, i, True)
        elif (w & 0x3B000000) == 0x39000000 and not (w >> 26) & 1:  # ldr/str unsigned imm (non-SIMD)
            ent = regs.get((w >> 5) & 31)
            if ent and i - ent[1] <= REG_WINDOW and not ent[2]:
                hit(ent[0] + (((w >> 10) & 0xFFF) << ((w >> 30) & 3)), i, "adrp+ldst")


def _funcs_for_section(sym_funcs, base: int, size: int, words, nwords):
    """Merge symbol functions with heuristic ones in symbol gaps. Returns [(start,end,name,source)]."""
    funcs = sorted(f for f in sym_funcs if base <= f[0] < base + size)
    out = []
    for k, (s, sz, name) in enumerate(funcs):
        nxt = funcs[k + 1][0] if k + 1 < len(funcs) else base + size
        e = min(s + sz, nxt) if sz else nxt
        out.append((s, e, name, "symtab"))
    # gaps -> heuristic
    gaps, cur = [], base
    for s, e, _, _ in out:
        if s > cur:
            gaps.append((cur, s))
        cur = max(cur, e)
    if cur < base + size:
        gaps.append((cur, base + size))
    heur = []
    for g0, g1 in gaps:
        idx = heuristic_starts(words, (g0 - base + 3) // 4, min((g1 - base) // 4, nwords))
        starts = [base + i * 4 for i in idx]
        for k, s in enumerate(starts):
            heur.append((s, starts[k + 1] if k + 1 < len(starts) else g1, f"sub_{s:x}", "heuristic"))
    return sorted(out + heur)


def build_module(elf_path: Path, rel: str, db_path: Path) -> dict:
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    from elftools.elf.sections import SymbolTableSection

    sha = sha256_file(elf_path)
    stats = {"truncated": 0, "unresolved": 0, "unattributed": 0}
    with elf_path.open("rb") as fh:
        elf = ELFFile(fh)
        etype = elf["e_type"]
        is_rel = etype == "ET_REL"
        secs = list(elf.iter_sections())

        def base_of(idx, sec):
            return (idx << 32) if is_rel else sec["sh_addr"]

        strings, rodata, exec_secs = [], [], []
        for idx, sec in enumerate(secs):
            h = sec.header
            if h.sh_type != "SHT_PROGBITS" or sec.name.startswith(".plt"):
                continue
            if sec.name.startswith(".rodata"):
                data = sec.data()
                base = base_of(idx, sec)
                strings += extract_strings(data, base, sec.name)
                rodata.append((idx, base, base + len(data)))
            elif h.sh_flags & SHF_EXECINSTR:
                exec_secs.append(idx)
        strs = _Strings(strings)
        rodata_ranges = [(lo, hi) for _, lo, hi in rodata]
        rodata_idx = {i for i, _, _ in rodata}

        # symbol functions (+ ET_REL symbol table kept for relocation resolution)
        sym_funcs, symtabs = {}, {}
        for idx, sec in enumerate(secs):
            if not isinstance(sec, SymbolTableSection):
                continue
            syms = []
            for sym in sec.iter_symbols():
                shndx = sym["st_shndx"]
                syms.append((sym.name, sym["st_value"], shndx if isinstance(shndx, int) else -1, sym["st_info"]["type"]))
                if syms[-1][3] == "STT_FUNC" and syms[-1][2] > 0:
                    va = (syms[-1][2] << 32) + sym["st_value"] if is_rel else sym["st_value"]
                    sym_funcs.setdefault(va, (va, sym["st_size"], sym.name))
            symtabs[idx] = syms

        all_funcs, scanned = [], []
        for idx in exec_secs:
            sec = secs[idx]
            data = sec.data()
            base = base_of(idx, sec)
            nwords = len(data) // 4
            words = memoryview(data[:nwords * 4]).cast("I")
            funcs = _funcs_for_section(sym_funcs.values(), base, len(data), words, nwords)
            all_funcs += funcs
            if not is_rel:
                found = []
                for s, e, _, _ in funcs:
                    if s % 4 == 0:
                        scan_function(words, base, (s - base) // 4, min((e - base) // 4, nwords), strs,
                                      rodata_ranges, found, stats)
                scanned.append(found)
            del words, data
        all_funcs.sort()
        fstarts = [f[0] for f in all_funcs]

        def enclosing(va):
            k = bisect.bisect_right(fstarts, va) - 1
            return all_funcs[k][0] if k >= 0 and va < all_funcs[k][1] else None

        refs = {}
        for found in scanned:
            for site, sva, kind in found:
                f = enclosing(site)
                if f is None:
                    stats["unattributed"] += 1
                else:
                    refs[(site, sva, kind)] = f
        if is_rel:
            exec_set, primary_hit = set(exec_secs), set()
            lo12 = []
            for sec in secs:
                if not isinstance(sec, RelocationSection) or sec["sh_info"] not in exec_set:
                    continue
                syms = symtabs.get(sec["sh_link"], [])
                tgt = sec["sh_info"]
                for r in sec.iter_relocations():
                    rtype = r["r_info_type"]
                    if rtype not in RELOC_KIND:
                        continue
                    si = r["r_info_sym"]
                    if si >= len(syms) or syms[si][2] <= 0 or syms[si][2] not in rodata_idx:
                        continue  # undefined/external or non-rodata target: not a string candidate
                    tva = (syms[si][2] << 32) + syms[si][1] + r["r_addend"]
                    site = (tgt << 32) + r["r_offset"]
                    s = strs.find(tva)
                    if s is None:
                        stats["unresolved"] += 1
                        continue
                    f, kind = enclosing(site), RELOC_KIND[rtype]
                    if f is None:  # pool/table bytes between functions: label the nearest preceding function
                        k = bisect.bisect_right(fstarts, site) - 1
                        if k < 0 or all_funcs[k][0] >> 32 != site >> 32:
                            stats["unattributed"] += 1
                            continue
                        f, kind = all_funcs[k][0], kind + "+gap-prev-func"
                    if rtype in _PRIMARY_RELOCS:
                        refs[(site, s, kind)] = f
                        primary_hit.add((f, s))
                    else:
                        lo12.append((site, s, kind, f))
            for site, s, kind, f in lo12:
                if (f, s) not in primary_hit:
                    refs[(site, s, kind)] = f

    if db_path.exists():
        db_path.unlink()
    db = sqlite3.connect(db_path)
    db.executescript(SCHEMA)
    nsym = sum(1 for f in all_funcs if f[3] == "symtab")
    meta = {
        "input_path": rel, "sha256": sha, "tool_version": TOOL_VERSION, "elf_type": etype,
        "va_mode": "shndx<<32|section_off" if is_rel else "elf_va",
        "functions_symtab": nsym, "functions_heuristic": len(all_funcs) - nsym,
        "insn_cap_per_function": INSN_CAP, "truncated_functions": stats["truncated"],
        "unresolved": stats["unresolved"], "unattributed": stats["unattributed"],
        "ref_method": "reloc" if is_rel else "linear-scan adrp/adr/ldr-literal",
    }
    db.executemany("INSERT INTO meta VALUES (?,?)", [(k, str(v)) for k, v in meta.items()])
    db.executemany("INSERT INTO strings VALUES (?,?,?)", strs.items)
    db.executemany("INSERT INTO functions VALUES (?,?,?,?)", all_funcs)
    db.executemany("INSERT INTO refs VALUES (?,?,?,?)", [(f, s, v, k) for (s, v, k), f in refs.items()])
    db.commit()
    db.close()
    return {"module": rel, "strings": len(strs.items), "functions": len(all_funcs), "refs": len(refs), **stats}


def db_name(rel: str) -> str:
    return rel.replace("/", "__") + ".sqlite"


def _worker(args):
    root, rel, out = args
    try:
        return build_module(Path(root) / rel, rel, Path(out) / db_name(rel))
    except Exception as exc:  # parse failures are reported as skips, not hidden
        return {"module": rel, "skip": f"ELF parse/build error: {exc.__class__.__name__}: {exc}"}


def cmd_build(root: Path, out: Path, jobs: int) -> int:
    out.mkdir(parents=True, exist_ok=True)
    todo, skipped = [], {}
    for dirpath, _, files in os.walk(root):
        for name in files:
            p = Path(dirpath) / name
            reason = classify(p)
            rel = p.relative_to(root).as_posix()
            if reason:
                skipped.setdefault(reason, []).append(rel)
            else:
                todo.append(rel)
    todo.sort(key=lambda r: -(root / r).stat().st_size)  # big first for load balance
    done = []
    with cf.ProcessPoolExecutor(max_workers=jobs) as ex:
        for res in ex.map(_worker, [(str(root), r, str(out)) for r in todo]):
            if "skip" in res:
                skipped.setdefault(res["skip"].split(":")[0], []).append(res["module"])
            else:
                done.append(res)
    (out / "skipped.json").write_text(json.dumps(
        {k: {"count": len(v), "examples": v[:20]} for k, v in sorted(skipped.items())}, indent=1))
    print(f"built {len(done)} modules; skipped {sum(map(len, skipped.values()))}")
    for k, v in sorted(skipped.items()):
        print(f"  skipped {len(v):5d}  {k}")
    return 0


def _open(db_path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    db.create_function("REGEXP", 2, lambda p, s: _rx(p).search(s) is not None)
    return db


@lru_cache(maxsize=64)
def _rx(p):
    return re.compile(p)


def module_dbs(out: Path):
    return sorted(out.glob("*.sqlite"))


def _module_name(db: sqlite3.Connection) -> str:
    return db.execute("SELECT value FROM meta WHERE key='input_path'").fetchone()[0]


def cmd_summary(out: Path) -> int:
    rows = []
    for p in module_dbs(out):
        db = _open(p)
        meta = dict(db.execute("SELECT key,value FROM meta"))
        nf = db.execute("SELECT COUNT(*) FROM functions").fetchone()[0]
        cov = db.execute("SELECT COUNT(DISTINCT func_start) FROM refs").fetchone()[0]
        rows.append({
            "module": meta["input_path"], "elf_type": meta["elf_type"], "sha256": meta["sha256"],
            "strings": db.execute("SELECT COUNT(*) FROM strings").fetchone()[0], "functions": nf,
            "functions_heuristic": int(meta["functions_heuristic"]),
            "refs": db.execute("SELECT COUNT(*) FROM refs").fetchone()[0],
            "unresolved": int(meta["unresolved"]) + int(meta["unattributed"]),
            "truncated_functions": int(meta["truncated_functions"]),
            "functions_with_ref": cov, "coverage_pct": round(100.0 * cov / nf, 2) if nf else 0.0})
        db.close()
    tot = {k: sum(r[k] for r in rows) for k in
           ("strings", "functions", "functions_heuristic", "refs", "unresolved", "functions_with_ref", "truncated_functions")}
    tot["coverage_pct"] = round(100.0 * tot["functions_with_ref"] / tot["functions"], 2) if tot["functions"] else 0.0
    skipped_path = out / "skipped.json"
    skipped = json.loads(skipped_path.read_text()) if skipped_path.exists() else {}
    print(f"{'module':44} {'strings':>8} {'funcs':>7} {'refs':>7} {'unres':>6} {'cov%':>6}")
    for r in rows:
        print(f"{r['module'][:44]:44} {r['strings']:8d} {r['functions']:7d} {r['refs']:7d} {r['unresolved']:6d} {r['coverage_pct']:6.2f}")
    print(f"{'TOTAL (' + str(len(rows)) + ' modules)':44} {tot['strings']:8d} {tot['functions']:7d} {tot['refs']:7d} "
          f"{tot['unresolved']:6d} {tot['coverage_pct']:6.2f}")
    for k, v in skipped.items():
        print(f"skipped {v['count']:5d}  {k}")
    (out / "summary.json").write_text(json.dumps(
        {"tool_version": TOOL_VERSION, "modules": rows, "total": tot,
         "skipped": {k: v["count"] for k, v in skipped.items()}}, indent=1))
    return 0


def _resolve_dbs(out: Path, module: str | None):
    dbs = module_dbs(out)
    if module is None:
        return dbs
    want = db_name(module)
    exact = [p for p in dbs if p.name == want or p.stem == module]
    hits = exact or [p for p in dbs if p.name.endswith("__" + module + ".sqlite") or p.name == module + ".sqlite"]
    if len(hits) != 1:
        raise SystemExit(f"module {module!r} matches {len(hits)} indexes (use the relative path)")
    return hits


def cmd_query(out: Path, args: list[str], use_all: bool, limit: int) -> int:
    module = None if use_all else (args.pop(0) if args else None)
    if len(args) != 2 or args[0] not in ("strings", "xref") or (module is None and not use_all):
        raise SystemExit("usage: query <module> strings|xref <pattern>  |  query --all strings|xref <pattern>")
    cmd, pat = args
    shown = 0
    for p in _resolve_dbs(out, module):
        db = _open(p)
        name = _module_name(db)
        if cmd == "strings":
            rows = db.execute("SELECT va,section,text FROM strings WHERE text REGEXP ? ORDER BY va", (pat,))
            for va, sec, text in rows:
                print(f"{name}\t0x{va:x}\t{sec}\t{text!r}")
                shown += 1
                if shown >= limit:
                    return 0
        else:
            try:
                where, params = "s.va=?", (int(pat, 0),)
            except ValueError:
                where, params = "s.text REGEXP ?", (pat,)
            q = ("SELECT s.va,s.text,f.name,f.start,f.source,r.site_va,r.kind FROM strings s "
                 "JOIN refs r ON r.string_va=s.va JOIN functions f ON f.start=r.func_start "
                 f"WHERE {where} ORDER BY s.va,r.site_va")
            for va, text, fname, fstart, src, site, kind in db.execute(q, params):
                print(f"{name}\t0x{va:x}\t{text!r}\t<- {fname}@0x{fstart:x} ({src}) site=0x{site:x} [{kind}]")
                shown += 1
                if shown >= limit:
                    return 0
        db.close()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="tools.research.string_xref_index", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    b.add_argument("--out", type=Path, default=DEFAULT_OUT)
    b.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 1))
    q = sub.add_parser("query")
    q.add_argument("--all", action="store_true")
    q.add_argument("--out", type=Path, default=DEFAULT_OUT)
    q.add_argument("--limit", type=int, default=50)
    q.add_argument("rest", nargs="+")
    s = sub.add_parser("summary")
    s.add_argument("--out", type=Path, default=DEFAULT_OUT)
    a = ap.parse_args(argv)
    if a.cmd == "build":
        return cmd_build(a.root, a.out, a.jobs)
    if a.cmd == "query":
        return cmd_query(a.out, list(a.rest), a.all, a.limit)
    return cmd_summary(a.out)


if __name__ == "__main__":
    sys.exit(main())
