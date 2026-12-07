#!/usr/bin/env python3
"""Carry camera-build av-cam findings back into the map build.

The Open Gate work (E0720-E0728, E0741, E0752-E0754, ``tools/research/a6400_open_gate.py``)
studied the image that the physical camera runs (``dd8f8d0c...``). The av-cam map indexes
``90d515cf...``. This module collects every ORIL virtual address that those sources name, translates
it with :mod:`tools.research.avcam_xbuild` in reverse, and writes one JSON line per address. The
line holds the camera address, the map address (or none), the translation method, and the sources
that cite the address, with their line text. Shard workers can then look up "what did the camera
research say about this map function" without re-deriving it.

Only sources that declare the camera build as their reference are read. A line that mentions another
build (``90d515cf``, the packaged ``nflasha3`` image, ILCE-6400A or ZV-E10) is skipped, so an address
from the other image can never be translated as if it were a camera address.

Usage::

    python -m tools.research.avcam_camera_xrefs --out docs/avcam-map/camera-build-xrefs.jsonl
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import sys

from tools.research import avcam_xbuild as xb

ROOT = Path(__file__).resolve().parents[2]
SOURCES = (
    "docs/evidence/0720-a6400-squeezed-open-gate-a7iii-port-mapping-and-unicorn-verification.md",
    "docs/evidence/0721-a6400-squeezed-open-gate-live-ram-preflight-and-test4.md",
    "docs/evidence/0722-a6400-open-gate-upper-ceiling-static-analysis.md",
    "docs/evidence/0723-a6400-open-gate-camout-v-plus24-root-cause.md",
    "docs/evidence/0724-a6400-open-gate-plus8-and-rcv-isolation-live.md",
    "docs/evidence/0725-a6400-open-gate-fe-input-cap-and-002-mmio-trace.md",
    "docs/evidence/0726-a6400-open-gate-r4-refutation-live.md",
    "docs/evidence/0727-a6400-open-gate-r5-r6-and-still-vs-4k-diff.md",
    "docs/evidence/0728-a6400-open-gate-f3851-mmio-live.md",
    "docs/evidence/0741-open-gate-32-mode10-smod-v2.md",
    "docs/evidence/0752-a6400-open-gate-a12-to-a19-dual-pipe-live.md",
    "docs/evidence/0753-a6400-open-gate-rec-format-id-contract-and-a12.md",
    "docs/evidence/0754-a6400-open-gate-round6-avlog-and-3200-3264-candidates.md",
    "tools/research/a6400_open_gate.py",
)
#: A line naming another image is not a camera-build statement.
OTHER_BUILD = re.compile(r"90d515cf|nflasha3|other build|other `av-cam\.bin`|different build|3029a174|"
                         r"6400A|ZV-E10|bc6cba98|E0578", re.IGNORECASE)
ADDRESS = re.compile(r"\b0x(6[34][0-9A-Fa-f]{6})\b")
LOW, HIGH = xb.ORIL_BASE, xb.IMAGE_LIMIT


def harvest(root: Path = ROOT, sources=SOURCES) -> tuple[dict[int, list[dict]], int]:
    """camera VA -> citations; also the number of lines skipped for naming another build."""
    cites: dict[int, list[dict]] = defaultdict(list)
    skipped = 0
    for rel in sources:
        text = (root / rel).read_text(encoding="utf-8")
        for number, line in enumerate(text.splitlines(), 1):
            found = [int(m, 16) for m in ADDRESS.findall(line)]
            found = [a for a in found if LOW <= a < HIGH]
            if not found:
                continue
            if OTHER_BUILD.search(line):
                skipped += 1
                continue
            excerpt = " ".join(line.split())[:200]
            for address in dict.fromkeys(found):
                cites[address].append({"source": f"{rel}:{number}", "text": excerpt})
    return cites, skipped


def run(out: Path | None) -> dict:
    cites, skipped = harvest()
    reverse = xb.load_translator(reverse=True)
    rows = []
    for camera_va in sorted(cites):
        t = reverse.translate(camera_va)
        rows.append({
            "camera_va": f"0x{camera_va:08x}",
            "map_va": f"0x{t.new:08x}" if t.new is not None else None,
            "method": t.method,
            "detail": t.detail,
            "usable": usable(t),
            "citations": cites[camera_va],
        })
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w", encoding="utf-8", newline="\n") as f:
            for row in rows:
                f.write(json.dumps(row, ensure_ascii=True, sort_keys=True) + "\n")
    return {
        "addresses": len(rows),
        "lines_skipped_other_build": skipped,
        "by_method": dict(Counter(r["method"] for r in rows)),
        "usable": sum(r["usable"] for r in rows),
    }


def usable(t: xb.Translation) -> bool:
    """The methods that E1881/E1883 validated; bracketed data needs equal bytes."""
    if t.new is None:
        return False
    if t.method == "data-bracketed":
        return t.detail.endswith("bytes-equal")
    return t.method in ("function-exact", "function-aligned", "code-window", "data-anchor", "data-window")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path, default=ROOT / "docs" / "avcam-map" / "camera-build-xrefs.jsonl")
    args = parser.parse_args(argv)
    print(json.dumps(run(args.out), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
