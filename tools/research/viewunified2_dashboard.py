#!/usr/bin/env python3
"""Merge ``viewUnified2.so`` domain shards into a fail-closed progress dashboard."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path

try:
    from tools.research import viewunified2_domains as domains
except ImportError:
    import viewunified2_domains as domains  # type: ignore

MATURITY = {"UNMAPPED": 0.0, "LOCATED": 0.25, "DECOMPILED": 0.6, "SPEC_READY": 1.0}
WEIGHTS = (("abi", 0.15), ("exports", 0.20), ("tags", 0.15),
           ("functions", 0.30), ("imports", 0.20))
FUNCTION_FIELDS = ("unmapped", "located", "decompiled", "spec_ready")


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
    loaded: list[dict] = []
    for d in domains.DOMAINS:
        p = shard_dir / d.filename
        if not p.exists():
            raise DashboardError(f"missing shard {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        if data.get("domain") != d.id:
            raise DashboardError(f"{p}: domain mismatch ({data.get('domain')} != {d.id})")
        loaded.append(data)
    return loaded


def _score_list(items: list[dict], key_field: str, seen: set[str], kind: str) -> tuple[float, Counter[str]]:
    score = 0.0
    states: Counter[str] = Counter()
    for it in items:
        key = it.get(key_field)
        if not key or key in seen:
            raise DashboardError(f"duplicate or missing {kind} key: {key!r}")
        seen.add(key)
        st = it.get("state")
        if st not in MATURITY:
            raise DashboardError(f"invalid state {st!r} on {kind} {key!r}")
        score += MATURITY[st]
        states[st] += 1
    return score, states


def compute_summary(out_dir: Path) -> dict:
    denom = load_denominators(out_dir)
    shards = load_shards(out_dir)

    seen_abi: set[str] = set()
    seen_exp: set[str] = set()
    seen_imp: set[str] = set()
    seen_tag: set[str] = set()

    tot_scores = Counter({k: 0.0 for k, _ in WEIGHTS})
    tot_states = {k: Counter() for k, _ in WEIGHTS}
    func_total = 0
    domain_rows = []

    for s in shards:
        dom_id = s["domain"]
        exp_dom = denom["domains"].get(dom_id)
        if exp_dom is None:
            raise DashboardError(f"unexpected domain {dom_id}")

        a_sc, a_st = _score_list(s.get("abi_items", []), "id", seen_abi, "abi")
        e_sc, e_st = _score_list(s.get("exports", []), "symbol", seen_exp, "export")
        t_sc, t_st = _score_list(s.get("tags", []), "tag", seen_tag, "tag")
        i_sc, i_st = _score_list(s.get("imports", []), "symbol", seen_imp, "import")

        fblock = s.get("functions", {})
        f_counts = {k: int(fblock.get(k, 0)) for k in FUNCTION_FIELDS}
        f_sum = sum(f_counts.values())
        if f_sum != int(fblock.get("total", -1)) or f_sum != int(exp_dom["functions"]):
            raise DashboardError(f"{dom_id}: function count mismatch ({f_sum} != {exp_dom['functions']})")
        f_sc = (
            f_counts["located"] * MATURITY["LOCATED"]
            + f_counts["decompiled"] * MATURITY["DECOMPILED"]
            + f_counts["spec_ready"] * MATURITY["SPEC_READY"]
        )
        func_total += f_sum

        tot_scores["abi"] += a_sc
        tot_scores["exports"] += e_sc
        tot_scores["tags"] += t_sc
        tot_scores["functions"] += f_sc
        tot_scores["imports"] += i_sc

        tot_states["abi"].update(a_st)
        tot_states["exports"].update(e_st)
        tot_states["tags"].update(t_st)
        tot_states["imports"].update(i_st)
        for st_name, fld in (("UNMAPPED", "unmapped"), ("LOCATED", "located"),
                             ("DECOMPILED", "decompiled"), ("SPEC_READY", "spec_ready")):
            tot_states["functions"][st_name] += f_counts[fld]

        dom_items = len(s["abi_items"]) + len(s["exports"]) + len(s["tags"]) + len(s["imports"]) + f_sum
        dom_score = a_sc + e_sc + t_sc + i_sc + f_sc
        domain_rows.append({
            "id": dom_id,
            "phase": s["phase"],
            "milestone": s["milestone"],
            "title": s["title"],
            "abi": len(s["abi_items"]),
            "exports": len(s["exports"]),
            "imports": len(s["imports"]),
            "tags": len(s["tags"]),
            "functions": f_sum,
            "maturity_pct": (100.0 * dom_score / dom_items) if dom_items else 0.0,
        })

    denoms = {
        "abi": int(denom["abi_count"]),
        "exports": int(denom["export_count"]),
        "tags": int(denom["tag_count"]),
        "functions": int(denom["function_count"]),
        "imports": int(denom["import_count"]),
    }
    if len(seen_abi) != denoms["abi"]:
        raise DashboardError(f"abi count mismatch ({len(seen_abi)} != {denoms['abi']})")
    if len(seen_exp) != denoms["exports"]:
        raise DashboardError(f"export count mismatch ({len(seen_exp)} != {denoms['exports']})")
    if len(seen_tag) != denoms["tags"]:
        raise DashboardError(f"tag count mismatch ({len(seen_tag)} != {denoms['tags']})")
    if len(seen_imp) != denoms["imports"]:
        raise DashboardError(f"import count mismatch ({len(seen_imp)} != {denoms['imports']})")
    if func_total != denoms["functions"]:
        raise DashboardError(f"function count mismatch ({func_total} != {denoms['functions']})")

    metrics = {}
    overall = 0.0
    for key, w in WEIGHTS:
        n = denoms[key]
        pct = (100.0 * tot_scores[key] / n) if n else 0.0
        overall += w * pct
        metrics[key] = {
            "weight": w,
            "denominator": n,
            "maturity_pct": pct,
            "states": dict(tot_states[key]),
        }

    return {
        "image_sha256": denom["image_sha256"],
        "image_bytes": denom["image_bytes"],
        "overall_pct": overall,
        "metrics": metrics,
        "domains": domain_rows,
    }


def write(out_dir: Path) -> dict:
    summary = compute_summary(out_dir)
    (out_dir / "viewunified2_progress.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# viewUnified2.so research progress",
        "",
        f"- image `viewUnified2.so` (`{summary['image_bytes']:,}` B)",
        f"- sha256 `{summary['image_sha256']}`",
        "",
        f"**Overall maturity: {summary['overall_pct']:.2f} %**",
        "",
        "| Metric | Weight | Maturity | Denominator |",
        "| --- | ---: | ---: | ---: |",
    ]
    labels = {
        "abi": "ELF ABI & Init",
        "exports": "Exported C++ API",
        "tags": "`[TAG]` Subsystems",
        "functions": "`.ARM.exidx` Functions",
        "imports": "External `UND` Imports",
    }
    for k, _ in WEIGHTS:
        m = summary["metrics"][k]
        lines.append(f"| {labels[k]} | {int(m['weight']*100)}% | {m['maturity_pct']:.2f} % | {m['denominator']:,} |")
    lines.extend([
        "",
        "## Domains",
        "",
        "| Domain | Phase | Functions | Exports | Imports | Tags | ABI | Maturity |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for d in summary["domains"]:
        lines.append(
            f"| {d['id']} {d['title']} | {d['phase']} | {d['functions']:,} | {d['exports']:,} | "
            f"{d['imports']:,} | {d['tags']:,} | {d['abi']} | {d['maturity_pct']:.2f} % |"
        )
    (out_dir / "viewunified2_progress.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate and summarize viewUnified2.so domain shards.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    out_dir = Path(args.out)
    if args.check:
        s = compute_summary(out_dir)
        d = {k: s["metrics"][k]["denominator"] for k, _ in WEIGHTS}
        print(f"viewunified2 shards ok: {d}, overall {s['overall_pct']:.2f} %")
        return 0
    s = write(out_dir)
    print(f"overall maturity {s['overall_pct']:.2f} % -> {out_dir / 'viewunified2_progress.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
