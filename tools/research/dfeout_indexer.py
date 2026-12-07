#!/usr/bin/env python3
"""Build the DFE output-path Phase 0 index, shards and dashboard from ``av-cam.bin``.

Inputs are the ILCE-6400 ``av-cam.bin`` and the matching ``avcam_indexer``
SQLite map (its function extents, call edges, strings and string references).
The image SHA-256 must equal the map's ``image_sha256``; otherwise the build
stops.

Outputs (``--out``, git-ignored artifacts):

* ``dfeout_map.sqlite`` -- pages, access sites, registers, accessor functions,
  strings, call-chain ancestors;
* ``dfeout_index_report.json`` -- counts and scan statistics;
* ``access-sites.jsonl`` and ``call-chains.jsonl`` -- per-site and per-accessor
  ledgers for decompilation and replay work.

Shards, ``denominators.json`` and the progress files go to ``--map-out``
(default ``docs/dfeout-map``); they carry addresses, counts and metadata only.

Usage::

    python -m tools.research.dfeout_indexer build <av-cam.bin> \
        --avcam-db artifacts/analysis/avcam-map/avcam_map.sqlite \
        --out artifacts/analysis/dfeout-map --map-out docs/dfeout-map
"""
from __future__ import annotations

import argparse
from collections import defaultdict, deque
import hashlib
import json
from pathlib import Path
import sqlite3

try:
    from tools.research import dfeout_dashboard as dashboard
    from tools.research import dfeout_domains as domains
    from tools.research import dfeout_objbase as objbase
    from tools.research import dfeout_scan as scan
    from tools.research import dfeout_shards as shards
except ImportError:  # pragma: no cover
    import dfeout_dashboard as dashboard  # type: ignore
    import dfeout_domains as domains  # type: ignore
    import dfeout_objbase as objbase  # type: ignore
    import dfeout_scan as scan  # type: ignore
    import dfeout_shards as shards  # type: ignore

MAX_CHAIN_DEPTH = 8
MAX_CHAIN_NODES = 4000

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE pages (page INTEGER PRIMARY KEY, domain TEXT NOT NULL, block TEXT NOT NULL,
                    prior_evidence TEXT NOT NULL);
CREATE TABLE access_sites (function_va INTEGER NOT NULL, site_va INTEGER NOT NULL,
                           address INTEGER NOT NULL, kind TEXT NOT NULL, width INTEGER NOT NULL,
                           value INTEGER, conditional INTEGER NOT NULL);
CREATE TABLE registers (address INTEGER PRIMARY KEY, page INTEGER NOT NULL, domain TEXT NOT NULL,
                        reads INTEGER NOT NULL, writes INTEGER NOT NULL, functions INTEGER NOT NULL,
                        constant_values TEXT NOT NULL);
CREATE TABLE functions (va INTEGER PRIMARY KEY, size INTEGER NOT NULL, domain TEXT NOT NULL,
                        origins TEXT NOT NULL, pages TEXT NOT NULL, reads INTEGER NOT NULL,
                        writes INTEGER NOT NULL, bases INTEGER NOT NULL, callers TEXT NOT NULL);
CREATE TABLE strings (va INTEGER PRIMARY KEY, text TEXT NOT NULL, domain TEXT NOT NULL,
                      keyword TEXT NOT NULL, referencing_functions TEXT NOT NULL);
CREATE TABLE chain_roots (accessor_va INTEGER NOT NULL, ancestor_va INTEGER NOT NULL,
                          depth INTEGER NOT NULL, string_va INTEGER NOT NULL);
CREATE TABLE contracts (id TEXT PRIMARY KEY, domain TEXT NOT NULL, description TEXT NOT NULL);
CREATE INDEX access_fn ON access_sites(function_va);
CREATE INDEX access_addr ON access_sites(address);
"""


class IndexError_(RuntimeError):
    """Inputs do not match."""


def _hx(v: int) -> str:
    return f"0x{v:08x}"


def build_index(image_path: Path, avcam_db: Path, out_dir: Path) -> Path:
    data = image_path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    src = sqlite3.connect(f"file:{avcam_db}?mode=ro", uri=True)
    try:
        meta = dict(src.execute("SELECT key, value FROM meta").fetchall())
        if meta.get("image_sha256") != sha:
            raise IndexError_(
                f"av-cam.bin sha256 {sha} does not match {avcam_db} image_sha256 {meta.get('image_sha256')}"
            )
        base = int(meta.get("oril_base", hex(scan.ORIL_BASE)), 16)
        func_rows = src.execute(
            "SELECT va, size FROM function WHERE region = 'code' ORDER BY va"
        ).fetchall()
        func_size = dict(func_rows)
        call_rows = src.execute("SELECT caller_va, callee_va FROM call_edge").fetchall()
        string_rows = src.execute("SELECT va, text FROM string").fetchall()
        string_ref_rows = src.execute("SELECT function_va, string_va FROM string_ref").fetchall()
        mmio_rows = src.execute("SELECT function_va, address FROM mmio_ref").fetchall()
    finally:
        src.close()

    sites, stats = scan.scan_functions(data, func_rows, base)

    # Phase 1 object-base origins (dfeout_objbase): vtable-method replays of declared
    # object-held classes and the register scripts those classes play. Kept apart
    # from the literal scan so every accessor's origin stays visible.
    replay_sites, script_sites, ob_stats = objbase.object_base_sites(data, base)
    replay_fns = {s.function_va for s in replay_sites}
    script_fns = {s.function_va for s in script_sites}
    sites = sites + replay_sites + script_sites
    ob_site_set = set(replay_sites) | set(script_sites)

    # avcam_indexer's E4000-gated MMIO references on the target pages are kept as
    # a second origin for accessor functions (object-held bases the scan misses).
    avcam_refs: dict[int, set[int]] = defaultdict(set)
    for fva, addr in mmio_rows:
        if domains.is_target(addr):
            avcam_refs[fva].add(addr)

    callers_of: dict[int, set[int]] = defaultdict(set)
    for caller, callee in call_rows:
        callers_of[callee].add(caller)

    by_fn: dict[int, list[scan.AccessSite]] = defaultdict(list)
    for s in sites:
        by_fn[s.function_va].append(s)

    accessor_vas = sorted(set(by_fn) | set(avcam_refs))
    function_rows = []
    for fva in accessor_vas:
        fs = by_fn.get(fva, [])
        addrs = [s.address for s in fs] + sorted(avcam_refs.get(fva, ()))
        origins = []
        scanned = [s for s in fs if s not in ob_site_set]
        if any(s.kind != "base" for s in scanned):
            origins.append("scan-deref")
        if any(s.kind == "base" for s in scanned):
            origins.append("scan-base")
        if fva in replay_fns:
            origins.append("objbase-replay")
        if fva in script_fns:
            origins.append("objbase-script")
        if fva in avcam_refs:
            origins.append("avcam-mmio-ref")
        pages = sorted({domains.page_of(a) for a in addrs})
        # Vote by distinct register, so several values written at one site (one row
        # per object-base instance) count once.
        function_rows.append((
            fva, func_size.get(fva, 0), domains.majority_domain(sorted(set(addrs))), ",".join(origins),
            ",".join(_hx(p) for p in pages),
            sum(1 for s in fs if s.kind == "read"), sum(1 for s in fs if s.kind == "write"),
            sum(1 for s in fs if s.kind == "base"),
            ",".join(_hx(c) for c in sorted(callers_of.get(fva, ()))[:32]),
        ))

    reg_acc: dict[int, dict] = {}
    for s in sites:
        if s.kind == "base":
            continue
        r = reg_acc.setdefault(s.address, {"reads": 0, "writes": 0, "fns": set(), "values": set()})
        r["reads" if s.kind == "read" else "writes"] += 1
        r["fns"].add(s.function_va)
        if s.value is not None:
            r["values"].add(s.value)
    register_rows = [
        (addr, domains.page_of(addr), domains.domain_for_address(addr) or domains.RESIDUE_DOMAIN,
         r["reads"], r["writes"], len(r["fns"]),
         ",".join(_hx(v) for v in sorted(r["values"])[:16]))
        for addr, r in sorted(reg_acc.items())
    ]

    refs_by_string: dict[int, set[int]] = defaultdict(set)
    for fva, sva in string_ref_rows:
        refs_by_string[sva].add(fva)
    string_out = []
    for sva, text in string_rows:
        hit = domains.match_string(text)
        if hit is None:
            continue
        string_out.append((sva, text, hit[0], hit[1],
                           ",".join(_hx(f) for f in sorted(refs_by_string.get(sva, ()))[:32])))

    # Call-chain ancestors: reverse BFS from each accessor, recording ancestors that
    # reference an O2E (live-view / mode) string. Bounded by depth and node count.
    o2e_strings_by_fn: dict[int, int] = {}
    for sva, _text, dom, _kw, _refs in string_out:
        if dom == "O2E":
            for fva in refs_by_string.get(sva, ()):
                o2e_strings_by_fn.setdefault(fva, sva)
    chain_rows = []
    chain_ledger = []
    for fva in accessor_vas:
        seen = {fva: 0}
        q = deque([fva])
        roots = []
        while q and len(seen) < MAX_CHAIN_NODES:
            cur = q.popleft()
            depth = seen[cur]
            if cur in o2e_strings_by_fn and cur != fva:
                roots.append((cur, depth, o2e_strings_by_fn[cur]))
            if depth >= MAX_CHAIN_DEPTH:
                continue
            for caller in callers_of.get(cur, ()):
                if caller not in seen:
                    seen[caller] = depth + 1
                    q.append(caller)
        for anc, depth, sva in roots:
            chain_rows.append((fva, anc, depth, sva))
        chain_ledger.append({
            "accessor": _hx(fva),
            "ancestors": len(seen) - 1,
            "truncated": len(seen) >= MAX_CHAIN_NODES,
            "roots": [{"va": _hx(a), "depth": d, "string": _hx(s)} for a, d, s in sorted(roots, key=lambda x: x[1])[:16]],
        })

    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / "dfeout_map.sqlite"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.executemany("INSERT INTO meta VALUES (?, ?)", [
            ("schema", "dfeout-map-v1"),
            ("image_path", str(image_path)),
            ("image_sha256", sha),
            ("image_bytes", str(len(data))),
            ("avcam_db", str(avcam_db)),
            ("oril_base", _hx(base)),
        ])
        conn.executemany("INSERT INTO pages VALUES (?, ?, ?, ?)", [
            (p.page, p.domain, p.block, ",".join(p.prior_evidence)) for p in domains.PAGES
        ])
        conn.executemany("INSERT INTO access_sites VALUES (?, ?, ?, ?, ?, ?, ?)", [
            (s.function_va, s.site_va, s.address, s.kind, s.width, s.value, int(s.conditional)) for s in sites
        ])
        conn.executemany("INSERT INTO registers VALUES (?, ?, ?, ?, ?, ?, ?)", register_rows)
        conn.executemany("INSERT INTO functions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", function_rows)
        conn.executemany("INSERT INTO strings VALUES (?, ?, ?, ?, ?)", string_out)
        conn.executemany("INSERT INTO chain_roots VALUES (?, ?, ?, ?)", chain_rows)
        conn.executemany("INSERT INTO contracts VALUES (?, ?, ?)", domains.CONTRACTS)
        conn.commit()
    finally:
        conn.close()

    with (out_dir / "access-sites.jsonl").open("w", encoding="utf-8") as fh:
        for s in sorted(sites, key=lambda x: (x.address, x.site_va)):
            fh.write(json.dumps({
                "address": _hx(s.address), "kind": s.kind, "width": s.width,
                "value": _hx(s.value) if s.value is not None else None,
                "conditional": s.conditional, "function": _hx(s.function_va), "site": _hx(s.site_va),
            }) + "\n")
    with (out_dir / "call-chains.jsonl").open("w", encoding="utf-8") as fh:
        for row in chain_ledger:
            fh.write(json.dumps(row) + "\n")

    report = {
        "image_sha256": sha,
        "image_bytes": len(data),
        "functions_scanned": stats.functions_scanned,
        "functions_truncated": stats.functions_truncated,
        "instructions": stats.instructions,
        "pool_words_skipped": stats.pool_words_skipped,
        "access_sites": len(sites),
        "sites_by_kind": {k: sum(1 for s in sites if s.kind == k) for k in ("read", "write", "base")},
        "objbase": {
            "classes": ob_stats.classes,
            "replayed_calls": ob_stats.replayed_calls,
            "incomplete_calls": ob_stats.incomplete_calls,
            "stub_hits": dict(sorted(ob_stats.stub_hits.items())),
            "replay_sites": len(replay_sites),
            "header_lookup": hex(objbase.HEADER_LOOKUP),
            "headers": ob_stats.headers,
            "lookup_failed_ids": ob_stats.lookup_failed_ids,
            "scripts": ob_stats.scripts,
            "script_slots": ob_stats.script_slots,
            "script_sites": len(script_sites),
            "script_leads": dict(sorted(ob_stats.script_leads.items())),
        },
        "pages": len(domains.PAGES),
        "pages_without_sites": [_hx(p.page) for p in domains.PAGES
                                if not any(domains.page_of(s.address) == p.page for s in sites)],
        "registers": len(register_rows),
        "accessor_functions": len(function_rows),
        "strings": len(string_out),
        "chain_root_links": len(chain_rows),
        "contracts": len(domains.CONTRACTS),
    }
    (out_dir / "dfeout_index_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return db_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build the DFE output-path Phase 0 index, shards and dashboard.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("image", help="ILCE-6400 av-cam.bin (must match the avcam map)")
    b.add_argument("--avcam-db", required=True, help="avcam_indexer avcam_map.sqlite for the same image")
    b.add_argument("--out", required=True, help="artifact directory (sqlite, ledgers, report)")
    b.add_argument("--map-out", default="docs/dfeout-map", help="tracked shard directory")
    args = ap.parse_args(argv)

    out_dir = Path(args.out)
    db_path = build_index(Path(args.image), Path(args.avcam_db), out_dir)
    counts = shards.build_shards(db_path, Path(args.map_out))
    summary = dashboard.write(Path(args.map_out))
    print(f"dfeout index built: {counts}, overall maturity {summary['overall_pct']:.2f} %")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
