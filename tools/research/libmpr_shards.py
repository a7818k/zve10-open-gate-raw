#!/usr/bin/env python3
"""Emit Phase 0 domain shards and ``denominators.json`` for ``libmpr.so``."""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import sqlite3

try:
    from tools.research import libmpr_domains as domains
except ImportError:
    import libmpr_domains as domains  # type: ignore


def _connect(db: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"file:{db}?mode=ro", uri=True)


def build_shards(db: Path, out_dir: Path) -> dict[str, int]:
    conn = _connect(db)
    try:
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        exports = conn.execute(
            "SELECT symbol, vaddr, size, cpp_class, domain FROM exports ORDER BY vaddr, symbol"
        ).fetchall()
        imports = conn.execute(
            "SELECT symbol, domain FROM imports ORDER BY symbol"
        ).fetchall()
        tags = conn.execute(
            "SELECT tag, occurrences, sample_vaddr, domain FROM tags ORDER BY tag"
        ).fetchall()
        functions = conn.execute(
            "SELECT vaddr, name, domain FROM functions ORDER BY vaddr"
        ).fetchall()
        abi_rows = conn.execute(
            "SELECT id, domain, description FROM abi_items ORDER BY id"
        ).fetchall()
        fourcc_rows = conn.execute(
            "SELECT tag, vaddr FROM fourcc_hits ORDER BY vaddr, tag"
        ).fetchall()
    finally:
        conn.close()

    by_domain: dict[str, dict] = {
        d.id: {
            "schema": "libmpr-shard-v1",
            "domain": d.id,
            "phase": d.phase,
            "milestone": d.milestone,
            "title": d.title,
            "description": d.description,
            "image_sha256": meta["image_sha256"],
            "abi_items": [],
            "exports": [],
            "imports": [],
            "tags": [],
            "functions": {
                "total": 0,
                "unmapped": 0,
                "located": 0,
                "decompiled": 0,
                "spec_ready": 0,
                "sample_entries": [],
                "states": {},
            },
        }
        for d in domains.DOMAINS
    }

    for item_id, dom, desc in abi_rows:
        by_domain[dom]["abi_items"].append({
            "id": item_id,
            "state": "UNMAPPED",
            "description": desc,
            "evidence": [],
        })

    for sym, vaddr, size, cpp_class, dom in exports:
        by_domain[dom]["exports"].append({
            "symbol": sym,
            "vaddr": f"0x{vaddr:08x}",
            "size": size,
            "cpp_class": cpp_class,
            "state": "UNMAPPED",
            "evidence": [],
        })

    for sym, dom in imports:
        by_domain[dom]["imports"].append({
            "symbol": sym,
            "state": "UNMAPPED",
            "evidence": [],
        })

    for tag, occ, sample_vaddr, dom in tags:
        by_domain[dom]["tags"].append({
            "tag": tag,
            "occurrences": occ,
            "sample_vaddr": f"0x{sample_vaddr:08x}" if sample_vaddr else None,
            "state": "UNMAPPED",
            "evidence": [],
        })

    func_samples: dict[str, list[dict]] = defaultdict(list)
    for vaddr, name, dom in functions:
        fblock = by_domain[dom]["functions"]
        fblock["total"] += 1
        fblock["unmapped"] += 1
        if len(func_samples[dom]) < 25:
            func_samples[dom].append({"vaddr": f"0x{vaddr:08x}", "name": name or None})
    for dom, samples in func_samples.items():
        by_domain[dom]["functions"]["sample_entries"] = samples

    shard_dir = out_dir / "shards"
    shard_dir.mkdir(parents=True, exist_ok=True)
    for d in domains.DOMAINS:
        (shard_dir / d.filename).write_text(
            json.dumps(by_domain[d.id], indent=2) + "\n", encoding="utf-8"
        )

    denominators = {
        "schema": "libmpr-denominators-v1",
        "image_sha256": meta["image_sha256"],
        "image_bytes": int(meta["image_bytes"]),
        "abi_count": len(abi_rows),
        "export_count": len(exports),
        "import_count": len(imports),
        "tag_count": len(tags),
        "function_count": len(functions),
        "fourcc_hit_count": len(fourcc_rows),
        "fourcc_hits_sample": [
            {"tag": t, "vaddr": f"0x{v:08x}"} for t, v in fourcc_rows[:40]
        ],
        "domains": {
            d.id: {
                "filename": d.filename,
                "abi_items": len(by_domain[d.id]["abi_items"]),
                "exports": len(by_domain[d.id]["exports"]),
                "imports": len(by_domain[d.id]["imports"]),
                "tags": len(by_domain[d.id]["tags"]),
                "functions": by_domain[d.id]["functions"]["total"],
            }
            for d in domains.DOMAINS
        },
    }
    (out_dir / "denominators.json").write_text(
        json.dumps(denominators, indent=2) + "\n", encoding="utf-8"
    )
    return {
        "abi": len(abi_rows),
        "exports": len(exports),
        "imports": len(imports),
        "tags": len(tags),
        "functions": len(functions),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build libmpr.so domain shards from SQLite index.")
    ap.add_argument("--db", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    counts = build_shards(Path(args.db), Path(args.out))
    print(f"wrote shards: {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
