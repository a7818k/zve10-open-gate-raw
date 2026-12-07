"""Keep ``artifacts/`` tidy without ever touching original inputs.

  python -m tools.research.artifacts_gc            # dry run: report only
  python -m tools.research.artifacts_gc --apply    # delete what the report lists
  python -m tools.research.artifacts_gc --days 7 --apply

Three tiers (everything else under artifacts/ is NEVER touched: firmware,
dumps, images, emmc-full*.img, av-cam.bin, Ghidra data, tools):

  1. Derived bulk (always safe, any run): ``*.qcow2`` overlays (a fresh one is
     built per boot), ``unimp.log`` and ``run.out`` above --big-mb.
  2. Pinned runs: a ``run-*`` directory is kept in full if it is cited by name
     in docs/evidence/*.md or docs/map/sources/*.toml, or contains a ``.keep``
     file.  Cite a receipt in evidence (or ``touch <run>/.keep``) to pin it.
  3. Stale unpinned runs: older than --days (default 14) -> whole directory.

``artifacts/tests/`` fixtures are test-owned and regenerated on demand; they are
cleared only with --tests.
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ART = ROOT / "artifacts"
RUN_RE = re.compile(r"\brun-[A-Za-z0-9][A-Za-z0-9._-]*")
BULK_NAMES = ("unimp.log", "run.out")


def pinned_runs(root: Path = ROOT) -> set[str]:
    names: set[str] = set()
    for pattern in ("docs/evidence/**/*.md", "docs/map/sources/*.toml"):
        for f in root.glob(pattern):
            names.update(RUN_RE.findall(f.read_text(encoding="utf-8", errors="replace")))
    return names


def run_dirs(art: Path = ART) -> list[Path]:
    return sorted(p for p in art.glob("*/analysis/run-*") if p.is_dir())


def plan(art: Path, pins: set[str], days: float, big_mb: float, now: float | None = None):
    """Return a list of (path, bytes, reason); directories count their contents."""
    now = time.time() if now is None else now
    out = []
    for run in run_dirs(art):
        pinned = run.name in pins or (run / ".keep").exists()
        age_days = (now - run.stat().st_mtime) / 86400
        if not pinned and age_days > days:
            out.append((run, _size(run), f"stale unpinned run ({age_days:.0f} d)"))
            continue
        for f in run.iterdir():
            if f.suffix == ".qcow2":
                out.append((f, f.stat().st_size, "disposable qcow2 overlay"))
            elif f.name in BULK_NAMES and f.stat().st_size > big_mb * 1048576:
                out.append((f, f.stat().st_size, f"big {f.name}"))
    return out


def _size(p: Path) -> int:
    return sum(f.stat().st_size for f in p.rglob("*") if f.is_file()) if p.is_dir() else p.stat().st_size


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--apply", action="store_true", help="delete (default: dry run)")
    ap.add_argument("--days", type=float, default=14, help="stale age for unpinned runs")
    ap.add_argument("--big-mb", type=float, default=20, help="bulk log threshold")
    ap.add_argument("--tests", action="store_true", help="also clear artifacts/tests/")
    args = ap.parse_args(argv)

    items = plan(ART, pinned_runs(), args.days, args.big_mb)
    if args.tests and (ART / "tests").is_dir():
        for p in (ART / "tests").iterdir():
            items.append((p, _size(p), "test fixture"))
    total = sum(b for _, b, _ in items)
    for p, b, why in items:
        print(f"{b / 1048576:9.1f} MB  {p.relative_to(ART)}  [{why}]")
    print(f"{'DELETING' if args.apply else 'would delete'} {len(items)} items, {total / 1073741824:.2f} GiB")
    if args.apply:
        for p, _, _ in items:
            shutil.rmtree(p) if p.is_dir() else p.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
