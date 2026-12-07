#!/usr/bin/env python3
"""Batch-map a directory of Sony BIONZ X ``av-cam.bin`` images (Phases 0-4).

Discovers ``<camera>/av-cam.bin`` subdirectories and ``<camera>.bin`` files
under ``--input-dir`` and runs the clean-room MIT mapping pipeline on each
camera one by one:

1. ``avcam_indexer index`` -> SQLite map under ``--work-dir/<camera>/``
2. ``avcam_shards`` + ``avcam_dashboard --export-denominators`` -> ``--out-dir/<camera>/``
3. Optional ``avcam_xbuild build`` against ``--ref-image`` -> ``--out-dir/<camera>/xbuild/``
4. ``avcam_a7m3_phase3 --apply`` (ABI, MMIO, ``av_command_table``)
5. ``avcam_a7m3_phase4 --apply`` (parallel leaf/DAG/Unicorn replay + ``[TAG]``s)
6. ``avcam_dashboard`` + fail-closed ``avcam_dashboard --check``

Only lightweight, Git-safe JSON/JSONL/TSV/Markdown maps are written to
``--out-dir`` (zero Sony binary bytes; SQLite work databases stay in
``--work-dir``). Already-completed cameras that pass ``--check`` are skipped
unless ``--force`` is given.

Usage::

    python -m tools.research.avcam_batch_map --input-dir ./cameras --out-dir ./results --workers 16
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


@dataclass(frozen=True)
class CameraInput:
    name: str
    image_path: Path


def discover_cameras(input_dir: Path) -> list[CameraInput]:
    """Find ``<dir>/<name>/av-cam.bin`` and ``<dir>/<name>.bin`` inputs."""
    if not input_dir.is_dir():
        raise SystemExit(f"input directory does not exist: {input_dir}")
    found: dict[str, Path] = {}
    for entry in sorted(input_dir.iterdir(), key=lambda p: p.name.lower()):
        if entry.name.startswith("."):
            continue
        if entry.is_dir():
            candidate = entry / "av-cam.bin"
            if candidate.is_file():
                found[entry.name] = candidate
        elif entry.is_file() and entry.suffix.lower() == ".bin":
            found.setdefault(entry.stem, entry)
    return [CameraInput(name=k, image_path=found[k]) for k in sorted(found)]


def _preflight() -> None:
    missing = []
    for mod in ("capstone", "unicorn"):
        try:
            __import__(mod)
        except Exception as exc:
            missing.append(f"{mod} ({exc})")
    if missing:
        raise SystemExit(
            "Missing required runtime dependencies: "
            + ", ".join(missing)
            + "\nInstall them with: pip install capstone unicorn"
        )


def _run(cmd: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        check=True,
        text=True,
        capture_output=capture,
    )


def _is_complete(cam_out: Path, skip_phase4: bool) -> bool:
    receipt = cam_out / ("phase3_receipt.json" if skip_phase4 else "phase4_receipt.json")
    progress = cam_out / "avcam_progress.md"
    if not (receipt.is_file() and progress.is_file()):
        return False
    res = subprocess.run(
        [sys.executable, "-m", "tools.research.avcam_dashboard", "--check", "--out", str(cam_out)],
        text=True,
        capture_output=True,
    )
    return res.returncode == 0


def _parse_maturity(progress_md: Path) -> str:
    if not progress_md.is_file():
        return "?"
    m = re.search(r"\*\*Overall maturity:\s*([0-9.]+ %)\*\*", progress_md.read_text(encoding="utf-8"))
    return m.group(1) if m else "?"


def _ensure_reference(
    ref_image: Path | None,
    ref_db: Path | None,
    work_dir: Path,
) -> tuple[Path | None, Path | None]:
    if ref_image is None:
        return None, None
    if not ref_image.is_file():
        raise SystemExit(f"reference image does not exist: {ref_image}")
    if ref_db is not None and ref_db.is_file():
        return ref_image, ref_db
    ref_work = work_dir / "_ref"
    db_path = ref_work / "avcam_map.sqlite"
    if not db_path.is_file():
        print(f"[ref] indexing reference image {ref_image} -> {ref_work}")
        _run([sys.executable, "-m", "tools.research.avcam_indexer", "index", str(ref_image), "--out", str(ref_work)])
    return ref_image, db_path


def process_camera(
    cam: CameraInput,
    out_dir: Path,
    work_dir: Path,
    workers: int,
    *,
    ref_image: Path | None = None,
    ref_db: Path | None = None,
    force: bool = False,
    skip_phase4: bool = False,
) -> dict:
    cam_out = out_dir / cam.name
    cam_work = work_dir / cam.name
    sha256 = hashlib.sha256(cam.image_path.read_bytes()).hexdigest()

    if not force and _is_complete(cam_out, skip_phase4):
        maturity = _parse_maturity(cam_out / "avcam_progress.md")
        print(f"[{cam.name}] already complete ({maturity}), skipping (use --force to re-run)")
        return {
            "camera": cam.name,
            "sha256": sha256,
            "status": "SKIPPED_COMPLETE",
            "maturity": maturity,
            "elapsed_s": 0.0,
        }

    t0 = time.monotonic()
    py = sys.executable

    # Phase 0: Index
    db_path = cam_work / "avcam_map.sqlite"
    if force or not db_path.is_file():
        print(f"[{cam.name}] Phase 0: indexing {cam.image_path}...")
        _run([py, "-m", "tools.research.avcam_indexer", "index", str(cam.image_path), "--out", str(cam_work)])

    # Phase 1: Shards + denominators
    print(f"[{cam.name}] Phase 1: generating shards and denominators...")
    _run([py, "-m", "tools.research.avcam_shards", "--db", str(db_path), "--out", str(cam_out)])
    _run([
        py, "-m", "tools.research.avcam_dashboard",
        "--db", str(db_path), "--out", str(cam_out),
        "--export-denominators", str(cam_out / "denominators.json"),
    ])

    # Phase 2: Optional cross-body matching against reference
    xbuild_pairs = cam_out / "xbuild" / "function_pairs.tsv"
    if ref_image is not None and ref_db is not None:
        print(f"[{cam.name}] Phase 2: cross-body matching against reference...")
        _run([
            py, "-m", "tools.research.avcam_xbuild", "build",
            "--old-image", str(ref_image),
            "--old-db", str(ref_db),
            "--old-sha256", "",
            "--new-image", str(cam.image_path),
            "--new-db", str(db_path),
            "--new-sha256", "",
            "--out", str(cam_out / "xbuild"),
        ])

    # Phase 3: ABI, MMIO, av_command_table
    print(f"[{cam.name}] Phase 3: verifying ABI, MMIO, and commands...")
    p3_cmd = [
        py, "-m", "tools.research.avcam_a7m3_phase3",
        "--image", str(cam.image_path),
        "--db", str(db_path),
        "--shards", str(cam_out / "shards"),
        "--receipt", str(cam_out / "phase3_receipt.json"),
        "--apply",
    ]
    if xbuild_pairs.is_file():
        p3_cmd.extend(["--xbuild", str(xbuild_pairs)])
    _run(p3_cmd)

    # Phase 4: Parallel leaf/DAG/Unicorn replay + [TAG] subsystems
    if not skip_phase4:
        print(f"[{cam.name}] Phase 4: running leaf/DAG/Unicorn proofs ({workers} workers)...")
        p4_cmd = [
            py, "-m", "tools.research.avcam_a7m3_phase4",
            "--image", str(cam.image_path),
            "--db", str(db_path),
            "--shards", str(cam_out / "shards"),
            "--out-dir", str(cam_out),
            "--receipt", str(cam_out / "phase4_receipt.json"),
            "--workers", str(workers),
            "--apply",
        ]
        if xbuild_pairs.is_file():
            p4_cmd.extend(["--xbuild", str(xbuild_pairs)])
        _run(p4_cmd)

    # Dashboard + fail-closed check
    _run([py, "-m", "tools.research.avcam_dashboard", "--db", str(db_path), "--out", str(cam_out)])
    _run([py, "-m", "tools.research.avcam_dashboard", "--check", "--out", str(cam_out)])

    elapsed = round(time.monotonic() - t0, 1)
    maturity = _parse_maturity(cam_out / "avcam_progress.md")
    print(f"[{cam.name}] DONE in {elapsed}s -> maturity {maturity}")
    return {
        "camera": cam.name,
        "sha256": sha256,
        "status": "OK",
        "maturity": maturity,
        "elapsed_s": elapsed,
    }


def _write_summary(out_dir: Path, rows: list[dict]) -> None:
    (out_dir / "batch_summary.json").write_text(
        json.dumps(rows, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# Batch `av-cam.bin` Mapping Summary",
        "",
        "| Camera | Status | Maturity | Time (s) | `av-cam.bin` SHA-256 |",
        "| --- | --- | ---: | ---: | --- |",
    ]
    for r in rows:
        lines.append(
            f"| `{r['camera']}` | {r['status']} | {r['maturity']} | {r['elapsed_s']} | `{r['sha256'][:16]}...` |"
        )
    (out_dir / "batch_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--input-dir", type=Path, required=True,
                        help="directory containing <camera>/av-cam.bin or <camera>.bin")
    parser.add_argument("--out-dir", type=Path, required=True,
                        help="output directory for Git-safe maps")
    parser.add_argument("--work-dir", type=Path, default=None,
                        help="scratch directory for SQLite databases (default: <out-dir>/.work)")
    parser.add_argument("--ref-image", type=Path, default=None,
                        help="optional reference av-cam.bin (e.g. ILCE-6400) for cross-body matching")
    parser.add_argument("--ref-db", type=Path, default=None,
                        help="optional pre-built SQLite DB for --ref-image")
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 4,
                        help="worker processes for Phase 4 (default: CPU count)")
    parser.add_argument("--force", action="store_true",
                        help="re-run cameras even if already complete")
    parser.add_argument("--skip-phase4", action="store_true",
                        help="stop after Phase 3 (skip parallel leaf/DAG/replay proofs)")
    parser.add_argument("--dry-run", action="store_true",
                        help="list discovered cameras and exit")
    args = parser.parse_args(argv)

    cameras = discover_cameras(args.input_dir)
    if not cameras:
        raise SystemExit(f"no <camera>/av-cam.bin or <camera>.bin files found in {args.input_dir}")

    if args.dry_run:
        for cam in cameras:
            print(f"{cam.name}\t{cam.image_path}")
        return 0

    _preflight()
    out_dir = args.out_dir
    work_dir = args.work_dir or (out_dir / ".work")
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    ref_image, ref_db = _ensure_reference(args.ref_image, args.ref_db, work_dir)
    rows: list[dict] = []
    failures = 0

    for cam in cameras:
        try:
            row = process_camera(
                cam,
                out_dir,
                work_dir,
                args.workers,
                ref_image=ref_image,
                ref_db=ref_db,
                force=args.force,
                skip_phase4=args.skip_phase4,
            )
        except Exception as exc:
            failures += 1
            sha = hashlib.sha256(cam.image_path.read_bytes()).hexdigest()
            print(f"[{cam.name}] FAILED: {exc}", file=sys.stderr)
            row = {
                "camera": cam.name,
                "sha256": sha,
                "status": f"ERROR: {exc}",
                "maturity": "?",
                "elapsed_s": 0.0,
            }
        rows.append(row)
        _write_summary(out_dir, rows)

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
