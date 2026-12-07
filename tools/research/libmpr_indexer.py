#!/usr/bin/env python3
"""Build the Phase 0 SQLite index, report, shards, and dashboard for ``libmpr.so``."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sqlite3

try:
    from tools.research import libmpr_dashboard as dashboard
    from tools.research import libmpr_domains as domains
    from tools.research import libmpr_image as img
    from tools.research import libmpr_shards as shards
except ImportError:
    import libmpr_dashboard as dashboard  # type: ignore
    import libmpr_domains as domains  # type: ignore
    import libmpr_image as img  # type: ignore
    import libmpr_shards as shards  # type: ignore


SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE sections (
    name TEXT PRIMARY KEY,
    sh_type INTEGER NOT NULL,
    vaddr INTEGER NOT NULL,
    offset INTEGER NOT NULL,
    size INTEGER NOT NULL
);
CREATE TABLE abi_items (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    description TEXT NOT NULL
);
CREATE TABLE exports (
    symbol TEXT PRIMARY KEY,
    vaddr INTEGER NOT NULL,
    size INTEGER NOT NULL,
    cpp_class TEXT NOT NULL,
    domain TEXT NOT NULL
);
CREATE TABLE imports (
    symbol TEXT PRIMARY KEY,
    domain TEXT NOT NULL
);
CREATE TABLE functions (
    vaddr INTEGER PRIMARY KEY,
    name TEXT,
    domain TEXT NOT NULL
);
CREATE TABLE strings (
    vaddr INTEGER PRIMARY KEY,
    text TEXT NOT NULL
);
CREATE TABLE tags (
    tag TEXT PRIMARY KEY,
    occurrences INTEGER NOT NULL,
    sample_vaddr INTEGER,
    domain TEXT NOT NULL
);
CREATE TABLE fourcc_hits (
    tag TEXT NOT NULL,
    vaddr INTEGER NOT NULL,
    PRIMARY KEY (tag, vaddr)
);
"""


def build_index(image_path: Path, out_dir: Path) -> Path:
    data = image_path.read_bytes()
    sha = img.sha256_hex(data)
    sections = img.parse_sections(data)
    exports, imports = img.parse_dynsym(data, sections)
    exidx_funcs = img.decode_exidx_functions(data, sections)
    ro_strings = img.scan_rodata_strings(data, sections)
    tag_counts = img.extract_tags(ro_strings)
    fourcc_hits = img.scan_fourcc_hits(data, sections)
    init_ctors = img.scan_init_array(data, sections)

    tag_sample: dict[str, int] = {}
    for s in ro_strings:
        for m in img._TAG_RE.finditer(s.text):
            tag_sample.setdefault(m.group(1), s.vaddr)

    export_by_addr: dict[int, tuple[str, str]] = {}
    export_rows = []
    seen_exports: set[str] = set()
    for sym in exports:
        if sym.name in seen_exports:
            continue
        seen_exports.add(sym.name)
        cls = img.parse_cpp_class(sym.name)
        dom = domains.classify_export(sym.name, cls)
        export_rows.append((sym.name, sym.value & ~1, sym.size, cls, dom))
        export_by_addr.setdefault(sym.value & ~1, (sym.name, dom))

    import_rows = []
    seen_imports: set[str] = set()
    for sym in imports:
        if sym.name in seen_imports:
            continue
        seen_imports.add(sym.name)
        import_rows.append((sym.name, domains.classify_import(sym.name)))

    func_addrs = sorted(set(exidx_funcs) | set(export_by_addr))
    func_rows = []
    for va in func_addrs:
        name, dom = export_by_addr.get(va, (None, domains.RESIDUE_DOMAIN))
        func_rows.append((va, name, dom))

    tag_rows = [
        (t, occ, tag_sample.get(t), domains.classify_tag(t))
        for t, occ in sorted(tag_counts.items())
    ]

    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / "libmpr_map.sqlite"
    if db_path.exists():
        db_path.unlink()

    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.executemany(
            "INSERT INTO meta (key, value) VALUES (?, ?)",
            [
                ("image_path", str(image_path)),
                ("image_sha256", sha),
                ("image_bytes", str(len(data))),
                ("init_array_count", str(len(init_ctors))),
            ],
        )
        conn.executemany(
            "INSERT INTO sections (name, sh_type, vaddr, offset, size) VALUES (?, ?, ?, ?, ?)",
            [(s.name, s.sh_type, s.addr, s.offset, s.size) for s in sections.values()],
        )
        conn.executemany(
            "INSERT INTO abi_items (id, domain, description) VALUES (?, ?, ?)",
            domains.ABI_CONTRACTS,
        )
        conn.executemany(
            "INSERT INTO exports (symbol, vaddr, size, cpp_class, domain) VALUES (?, ?, ?, ?, ?)",
            export_rows,
        )
        conn.executemany(
            "INSERT INTO imports (symbol, domain) VALUES (?, ?)",
            import_rows,
        )
        conn.executemany(
            "INSERT INTO functions (vaddr, name, domain) VALUES (?, ?, ?)",
            func_rows,
        )
        conn.executemany(
            "INSERT INTO strings (vaddr, text) VALUES (?, ?)",
            [(s.vaddr, s.text) for s in ro_strings],
        )
        conn.executemany(
            "INSERT INTO tags (tag, occurrences, sample_vaddr, domain) VALUES (?, ?, ?, ?)",
            tag_rows,
        )
        conn.executemany(
            "INSERT INTO fourcc_hits (tag, vaddr) VALUES (?, ?)",
            [(h.tag, h.vaddr) for h in fourcc_hits],
        )
        conn.commit()
    finally:
        conn.close()

    report = {
        "image_sha256": sha,
        "image_bytes": len(data),
        "sections": len(sections),
        "init_array_ctors": len(init_ctors),
        "abi_items": len(domains.ABI_CONTRACTS),
        "exports": len(export_rows),
        "imports": len(import_rows),
        "exidx_functions": len(exidx_funcs),
        "functions_total": len(func_rows),
        "rodata_strings": len(ro_strings),
        "unique_tags": len(tag_rows),
        "fourcc_hits": dict(Counter(h.tag for h in fourcc_hits)),
    }
    (out_dir / "libmpr_index_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    return db_path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build libmpr.so Phase 0 SQLite index, shards, and dashboard.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("image")
    b.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    out_dir = Path(args.out)
    db_path = build_index(Path(args.image), out_dir)
    counts = shards.build_shards(db_path, out_dir)
    summary = dashboard.write(out_dir)
    print(f"libmpr index built: {counts}, overall maturity {summary['overall_pct']:.2f} %")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
