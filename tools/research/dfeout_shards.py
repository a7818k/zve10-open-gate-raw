#!/usr/bin/env python3
"""Emit DFE output-path domain shards and ``denominators.json`` from the Phase 0 index.

Shards hold addresses, counts, matched keywords and evidence lists only; no
firmware bytes or string text. Every item starts ``UNMAPPED``. When a shard
already exists for the same image, the ``state`` and ``evidence`` of items
whose key is unchanged are carried over, so re-running the build does not
erase research progress.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3

try:
    from tools.research import dfeout_domains as domains
except ImportError:  # pragma: no cover
    import dfeout_domains as domains  # type: ignore

SCHEMA = "dfeout-shard-v1"
DENOM_SCHEMA = "dfeout-denominators-v1"

# metric -> (shard list field, item key field)
METRIC_FIELDS: tuple[tuple[str, str, str], ...] = (
    ("contracts", "contracts", "id"),
    ("pages", "pages", "page"),
    ("registers", "registers", "address"),
    ("functions", "functions", "va"),
    ("strings", "strings", "va"),
)


def _hx(v: int) -> str:
    return f"0x{v:08x}"


def _split(text: str) -> list[str]:
    return [t for t in text.split(",") if t] if text else []


def _carry(existing: dict | None, field: str, key: str) -> dict[str, dict]:
    if not existing:
        return {}
    return {it[key]: it for it in existing.get(field, []) if key in it}


def build_shards(db: Path, out_dir: Path) -> dict[str, int]:
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        pages = conn.execute("SELECT page, domain, block, prior_evidence FROM pages ORDER BY page").fetchall()
        regs = conn.execute(
            "SELECT address, domain, reads, writes, functions, constant_values FROM registers ORDER BY address"
        ).fetchall()
        funcs = conn.execute(
            "SELECT va, size, domain, origins, pages, reads, writes, bases, callers FROM functions ORDER BY va"
        ).fetchall()
        strings = conn.execute(
            "SELECT va, domain, keyword, referencing_functions FROM strings ORDER BY va"
        ).fetchall()
        contracts = conn.execute("SELECT id, domain, description FROM contracts ORDER BY id").fetchall()
        roots = conn.execute(
            "SELECT accessor_va, COUNT(*) FROM chain_roots GROUP BY accessor_va"
        ).fetchall()
    finally:
        conn.close()
    root_count = dict(roots)
    sha = meta["image_sha256"]

    shard_dir = out_dir / "shards"
    shard_dir.mkdir(parents=True, exist_ok=True)
    existing: dict[str, dict | None] = {}
    for d in domains.DOMAINS:
        p = shard_dir / d.filename
        prev = json.loads(p.read_text(encoding="utf-8")) if p.exists() else None
        existing[d.id] = prev if prev and prev.get("image_sha256") == sha else None

    by_domain: dict[str, dict] = {
        d.id: {
            "schema": SCHEMA,
            "domain": d.id,
            "phase": d.phase,
            "milestone": d.milestone,
            "title": d.title,
            "description": d.description,
            "image_sha256": sha,
            "contracts": [], "pages": [], "registers": [], "functions": [], "strings": [],
        }
        for d in domains.DOMAINS
    }

    def add(dom: str, field: str, key: str, item: dict) -> None:
        prev = _carry(existing[dom], field, key).get(item[key])
        item["state"] = prev.get("state", "UNMAPPED") if prev else "UNMAPPED"
        item["evidence"] = list(prev.get("evidence", [])) if prev else []
        by_domain[dom][field].append(item)

    for cid, dom, desc in contracts:
        add(dom, "contracts", "id", {"id": cid, "description": desc})
    for page, dom, block, prior in pages:
        add(dom, "pages", "page", {"page": _hx(page), "block": block, "prior_evidence": _split(prior)})
    for addr, dom, reads, writes, nfn, values in regs:
        add(dom, "registers", "address", {
            "address": _hx(addr), "offset": f"0x{addr & 0xFFF:03x}", "reads": reads, "writes": writes,
            "functions": nfn, "constant_values": _split(values),
        })
    for va, size, dom, origins, fpages, reads, writes, bases, callers in funcs:
        add(dom, "functions", "va", {
            "va": _hx(va), "size": size, "origins": _split(origins), "pages": _split(fpages),
            "reads": reads, "writes": writes, "bases": bases,
            "direct_callers": len(_split(callers)), "chain_roots": int(root_count.get(va, 0)),
        })
    for va, dom, kw, refs in strings:
        add(dom, "strings", "va", {"va": _hx(va), "keyword": kw, "referencing_functions": _split(refs)})

    for d in domains.DOMAINS:
        (shard_dir / d.filename).write_text(json.dumps(by_domain[d.id], indent=2) + "\n", encoding="utf-8")

    counts = {metric: sum(len(by_domain[d.id][field]) for d in domains.DOMAINS)
              for metric, field, _ in METRIC_FIELDS}
    denominators = {
        "schema": DENOM_SCHEMA,
        "image_sha256": sha,
        "image_bytes": int(meta["image_bytes"]),
        "oril_base": meta.get("oril_base"),
        **{f"{metric}_count": n for metric, n in counts.items()},
        "domains": {
            d.id: {"filename": d.filename,
                   **{metric: len(by_domain[d.id][field]) for metric, field, _ in METRIC_FIELDS}}
            for d in domains.DOMAINS
        },
    }
    (out_dir / "denominators.json").write_text(json.dumps(denominators, indent=2) + "\n", encoding="utf-8")
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build DFE output-path domain shards from the Phase 0 index.")
    ap.add_argument("--db", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    print(f"wrote shards: {build_shards(Path(args.db), Path(args.out))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
