#!/usr/bin/env python3
"""Merge DFE output-path domain shards into a fail-closed progress dashboard."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path

try:
    from tools.research import dfeout_domains as domains
    from tools.research.dfeout_shards import METRIC_FIELDS
except ImportError:  # pragma: no cover
    import dfeout_domains as domains  # type: ignore
    from dfeout_shards import METRIC_FIELDS  # type: ignore

MATURITY = {"UNMAPPED": 0.0, "LOCATED": 0.25, "DECOMPILED": 0.6, "SPEC_READY": 1.0}
WEIGHTS = (("contracts", 0.20), ("pages", 0.10), ("registers", 0.30),
           ("functions", 0.25), ("strings", 0.15))
LABELS = {
    "contracts": "Research contracts",
    "pages": "Target MMIO pages",
    "registers": "Register sites",
    "functions": "Accessor functions",
    "strings": "DFE-path strings",
}


class DashboardError(RuntimeError):
    """The shard set does not match ``denominators.json``."""


def load_denominators(out_dir: Path) -> dict:
    p = out_dir / "denominators.json"
    if not p.exists():
        raise DashboardError(f"missing {p}")
    return json.loads(p.read_text(encoding="utf-8"))


def load_shards(out_dir: Path) -> list[dict]:
    shard_dir = out_dir / "shards"
    if not shard_dir.is_dir():
        raise DashboardError(f"missing shard directory at {shard_dir}")
    loaded = []
    for d in domains.DOMAINS:
        p = shard_dir / d.filename
        if not p.exists():
            raise DashboardError(f"missing shard {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        if data.get("domain") != d.id:
            raise DashboardError(f"{p}: domain mismatch ({data.get('domain')} != {d.id})")
        loaded.append(data)
    return loaded


def compute_summary(out_dir: Path) -> dict:
    denom = load_denominators(out_dir)
    shards = load_shards(out_dir)
    seen = {m: set() for m, _, _ in METRIC_FIELDS}
    scores = Counter({m: 0.0 for m, _, _ in METRIC_FIELDS})
    states = {m: Counter() for m, _, _ in METRIC_FIELDS}
    domain_rows = []

    for s in shards:
        dom = s["domain"]
        if s.get("image_sha256") != denom["image_sha256"]:
            raise DashboardError(f"{dom}: image_sha256 differs from denominators.json")
        exp = denom["domains"].get(dom)
        if exp is None:
            raise DashboardError(f"unexpected domain {dom}")
        dom_items = 0
        dom_score = 0.0
        row = {"id": dom, "phase": s["phase"], "milestone": s["milestone"], "title": s["title"]}
        for metric, field, key in METRIC_FIELDS:
            items = s.get(field, [])
            if len(items) != int(exp[metric]):
                raise DashboardError(f"{dom}: {metric} count mismatch ({len(items)} != {exp[metric]})")
            for it in items:
                k = it.get(key)
                if k is None or k in seen[metric]:
                    raise DashboardError(f"duplicate or missing {metric} key: {k!r}")
                seen[metric].add(k)
                st = it.get("state")
                if st not in MATURITY:
                    raise DashboardError(f"invalid state {st!r} on {metric} {k!r}")
                if st != "UNMAPPED" and not it.get("evidence"):
                    raise DashboardError(f"{metric} {k!r} is {st} without evidence")
                scores[metric] += MATURITY[st]
                dom_score += MATURITY[st]
                states[metric][st] += 1
            dom_items += len(items)
            row[metric] = len(items)
        row["maturity_pct"] = (100.0 * dom_score / dom_items) if dom_items else 0.0
        domain_rows.append(row)

    metrics = {}
    overall = 0.0
    for metric, w in WEIGHTS:
        n = int(denom[f"{metric}_count"])
        if len(seen[metric]) != n:
            raise DashboardError(f"{metric} count mismatch ({len(seen[metric])} != {n})")
        pct = (100.0 * scores[metric] / n) if n else 0.0
        overall += w * pct
        metrics[metric] = {"weight": w, "denominator": n, "maturity_pct": pct, "states": dict(states[metric])}

    return {
        "image_sha256": denom["image_sha256"],
        "image_bytes": denom["image_bytes"],
        "overall_pct": overall,
        "metrics": metrics,
        "domains": domain_rows,
    }


def write(out_dir: Path) -> dict:
    summary = compute_summary(out_dir)
    (out_dir / "dfeout_progress.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# DFE output-path research progress",
        "",
        f"- image `av-cam.bin` (`{summary['image_bytes']:,}` B)",
        f"- sha256 `{summary['image_sha256']}`",
        "",
        f"**Overall maturity: {summary['overall_pct']:.2f} %**",
        "",
        "| Metric | Weight | Maturity | Denominator |",
        "| --- | ---: | ---: | ---: |",
    ]
    for metric, _ in WEIGHTS:
        m = summary["metrics"][metric]
        lines.append(f"| {LABELS[metric]} | {int(m['weight'] * 100)}% | {m['maturity_pct']:.2f} % | {m['denominator']:,} |")
    lines += [
        "",
        "## Domains",
        "",
        "| Domain | Phase | Contracts | Pages | Registers | Functions | Strings | Maturity |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for d in summary["domains"]:
        lines.append(
            f"| {d['id']} {d['title']} | {d['phase']} | {d['contracts']} | {d['pages']} | {d['registers']:,} | "
            f"{d['functions']:,} | {d['strings']:,} | {d['maturity_pct']:.2f} % |"
        )
    (out_dir / "dfeout_progress.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate and summarize DFE output-path domain shards.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    out_dir = Path(args.out)
    if args.check:
        s = compute_summary(out_dir)
        d = {k: s["metrics"][k]["denominator"] for k, _ in WEIGHTS}
        print(f"dfeout shards ok: {d}, overall {s['overall_pct']:.2f} %")
        return 0
    s = write(out_dir)
    print(f"overall maturity {s['overall_pct']:.2f} % -> {out_dir / 'dfeout_progress.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
