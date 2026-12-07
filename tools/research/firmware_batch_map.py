#!/usr/bin/env python3
"""Unified multi-generation Sony firmware batch mapper (MIT).

Recursively discovers Sony firmware binaries under ``--input-dir``, detects
each file's format and CPU architecture from its bytes (ORIL header, ELF
machine/class, CP flat ARM32, DFE image), runs the appropriate clean-room MIT
analysis pipeline across all CPU cores, and writes Git-safe JSON/JSONL/TSV/
Markdown maps into ``--out-dir`` (zero Sony binary bytes).

Supported formats:
* ``av-cam.bin`` (``CXD90045`` ARM/Thumb-2 at ``0x635c6000``)
* ``av-cam.bin`` (``CXD90014`` ARM/Thumb-2 at ``0x43541000``)
* ``av-cam.bin`` (BIONZ XR AArch64 at ``0xffffffc001000000``, ``ORIL`` at ``+0x8``)
* ``cpapp-b.bin`` (flat ARM32 at ``0x108000``)
* ``libObj.so``, ``libmpr.so``, ``viewUnified2.so``
* ``dfe_dat.bin`` / DFE images
* Generic ELF32 / ELF64 binaries (``im.elf``, ``appFw.so``, ``*.so``, ``*.ko``, ``vmlinux``)

Usage::

    python -m tools.research.firmware_batch_map --input-dir ./cameras --out-dir ./results --workers 16
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

try:
    from tools.research import avcam_arm64_image as arm64_img
    from tools.research import avcam_image as arm32_img
except ImportError:
    import avcam_arm64_image as arm64_img  # type: ignore
    import avcam_image as arm32_img  # type: ignore

ELF_MAGIC = b"\x7fELF"
EM_ARM = 40
EM_AARCH64 = 183


@dataclass(frozen=True)
class DetectedBinary:
    rel_name: str
    path: Path
    fmt: str
    arch: str
    base_va: str
    size: int


def detect_firmware_format(path: Path, rel_name: str | None = None) -> DetectedBinary:
    """Detect Sony firmware binary format and architecture from header bytes."""
    name = rel_name or path.name
    size = path.stat().st_size
    with path.open("rb") as f:
        hdr = f.read(0x200)

    if len(hdr) >= 0xB0 and hdr[8:12] == b"ORIL":
        return DetectedBinary(name, path, "avcam_bionz_xr_arm64", "aarch64", "0xffffffc001000000", size)

    if len(hdr) >= 0x40 and hdr[4:8] == b"ORIL":
        base = arm32_img.detect_oril_base(hdr)
        fmt = "avcam_cxd90014" if base == arm32_img.CXD90014_BASE else "avcam_cxd90045"
        return DetectedBinary(name, path, fmt, "arm32", f"{base:#x}", size)

    if len(hdr) >= 20 and hdr[:4] == ELF_MAGIC:
        ei_class = hdr[4]  # 1 = ELF32, 2 = ELF64
        ei_data = hdr[5]   # 1 = little-endian
        endian = "<" if ei_data == 1 else ">"
        e_machine = struct.unpack_from(f"{endian}H", hdr, 18)[0]
        arch = "aarch64" if e_machine == EM_AARCH64 else ("arm32" if e_machine == EM_ARM else f"elf{ei_class*32}")
        low_name = path.name.lower()
        if low_name == "libobj.so":
            fmt = "elf_libobj"
        elif low_name == "libmpr.so":
            fmt = "elf_libmpr"
        elif low_name == "viewunified2.so":
            fmt = "elf_viewunified2"
        elif e_machine == EM_AARCH64:
            fmt = "elf_generic_arm64"
        elif e_machine == EM_ARM:
            fmt = "elf_generic_arm32"
        else:
            fmt = "elf_other"
        return DetectedBinary(name, path, fmt, arch, "elf", size)

    low_name = path.name.lower()
    if low_name == "cpapp-b.bin" or (
        low_name.startswith("cpapp") and len(hdr) >= 4 and (struct.unpack_from("<I", hdr, 0)[0] & 0xFF000000) == 0xEA000000
    ):
        return DetectedBinary(name, path, "cpapp_arm32", "arm32", "0x108000", size)

    if low_name == "dfe_dat.bin" or (low_name.startswith("dfe") and size == 65536):
        return DetectedBinary(name, path, "dfe_bin", "arm32", "0x0", size)

    return DetectedBinary(name, path, "unknown", "unknown", "-", size)


def discover_binaries(input_dir: Path, out_dir: Path | None = None) -> list[DetectedBinary]:
    """Recursively discover firmware binaries under ``input_dir``."""
    if not input_dir.is_dir():
        raise SystemExit(f"input directory does not exist: {input_dir}")
    out_resolved = out_dir.resolve() if out_dir else None
    found: list[DetectedBinary] = []
    for p in sorted(input_dir.rglob("*")):
        if not p.is_file():
            continue
        if out_resolved and out_resolved in p.resolve().parents:
            continue
        rel = p.relative_to(input_dir)
        if any(part.startswith(".") or part == "__pycache__" for part in rel.parts):
            continue
        det = detect_firmware_format(p, rel.as_posix())
        if det.fmt != "unknown":
            found.append(det)
    return found


def _preflight() -> None:
    missing = []
    for mod in ("capstone", "unicorn", "elftools"):
        try:
            __import__(mod)
        except Exception as exc:
            missing.append(f"{mod} ({exc})")
    if missing:
        raise SystemExit(
            "Missing required runtime dependencies: "
            + ", ".join(missing)
            + "\nInstall them with: pip install capstone unicorn pyelftools"
        )


def _run(cmd: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=True, text=True, capture_output=capture)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def _parse_maturity(progress_md: Path) -> str:
    if not progress_md.is_file():
        return "-"
    m = re.search(r"\*\*Overall maturity:\s*([0-9.]+ %)\*\*", progress_md.read_text(encoding="utf-8"))
    return m.group(1) if m else "-"


def _safe_slug(rel_name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", rel_name).strip("_")


def _process_avcam_arm32(
    item: DetectedBinary,
    item_out: Path,
    item_work: Path,
    workers: int,
    *,
    ref_image: Path | None,
    ref_db: Path | None,
    skip_phase4: bool,
) -> tuple[str, str]:
    py = sys.executable
    db_path = item_work / "avcam_map.sqlite"
    if not db_path.is_file():
        _run([py, "-m", "tools.research.avcam_indexer", "index", str(item.path), "--out", str(item_work), "--base", item.base_va])
    _run([py, "-m", "tools.research.avcam_shards", "--db", str(db_path), "--out", str(item_out)])
    _run([py, "-m", "tools.research.avcam_dashboard", "--db", str(db_path), "--out", str(item_out),
          "--export-denominators", str(item_out / "denominators.json")])

    xbuild_pairs = item_out / "xbuild" / "function_pairs.tsv"
    if item.fmt == "avcam_cxd90045" and ref_image is not None and ref_db is not None:
        _run([
            py, "-m", "tools.research.avcam_xbuild", "build",
            "--old-image", str(ref_image), "--old-db", str(ref_db), "--old-sha256", "",
            "--new-image", str(item.path), "--new-db", str(db_path), "--new-sha256", "",
            "--out", str(item_out / "xbuild"),
        ])

    p3 = [
        py, "-m", "tools.research.avcam_a7m3_phase3",
        "--image", str(item.path), "--db", str(db_path),
        "--shards", str(item_out / "shards"),
        "--receipt", str(item_out / "phase3_receipt.json"), "--apply",
    ]
    if xbuild_pairs.is_file():
        p3.extend(["--xbuild", str(xbuild_pairs)])
    _run(p3)

    if not skip_phase4:
        p4 = [
            py, "-m", "tools.research.avcam_a7m3_phase4",
            "--image", str(item.path), "--db", str(db_path),
            "--shards", str(item_out / "shards"),
            "--out-dir", str(item_out),
            "--receipt", str(item_out / "phase4_receipt.json"),
            "--workers", str(workers), "--apply",
        ]
        if xbuild_pairs.is_file():
            p4.extend(["--xbuild", str(xbuild_pairs)])
        _run(p4)

    _run([py, "-m", "tools.research.avcam_dashboard", "--db", str(db_path), "--out", str(item_out)])
    _run([py, "-m", "tools.research.avcam_dashboard", "--check", "--out", str(item_out)])
    return "OK", _parse_maturity(item_out / "avcam_progress.md")


def _process_avcam_arm64(
    item: DetectedBinary,
    item_out: Path,
    item_work: Path,
    workers: int,
    *,
    skip_phase4: bool,
) -> tuple[str, str]:
    py = sys.executable
    db_path = item_work / "avcam_map.sqlite"
    if not db_path.is_file():
        _run([py, "-m", "tools.research.avcam_arm64_indexer", "index", str(item.path), "--out", str(item_work), "--base", item.base_va])
    _run([py, "-m", "tools.research.avcam_shards", "--db", str(db_path), "--out", str(item_out)])
    _run([py, "-m", "tools.research.avcam_dashboard", "--db", str(db_path), "--out", str(item_out),
          "--export-denominators", str(item_out / "denominators.json")])

    if not skip_phase4:
        _run([
            py, "-m", "tools.research.arm64_leaf_dag_contract",
            "--image", str(item.path), "--db", str(db_path),
            "--shards", str(item_out / "shards"),
            "--out-dir", str(item_out),
            "--receipt", str(item_out / "arm64_receipt.json"),
            "--workers", str(workers), "--apply",
        ])

    _run([py, "-m", "tools.research.avcam_dashboard", "--db", str(db_path), "--out", str(item_out)])
    _run([py, "-m", "tools.research.avcam_dashboard", "--check", "--out", str(item_out)])
    return "OK", _parse_maturity(item_out / "avcam_progress.md")


def _process_cpapp(item: DetectedBinary, item_out: Path) -> tuple[str, str]:
    py = sys.executable
    item_out.mkdir(parents=True, exist_ok=True)
    res = _run(
        [py, "-m", "tools.research.cp_image_index", str(item.path), "--base", "0x108000", "query", "mmio", "--pages"],
        capture=True,
    )
    (item_out / "cp_mmio_pages.txt").write_text(res.stdout, encoding="utf-8")
    return "OK", "indexed"


def _process_named_so(item: DetectedBinary, item_out: Path) -> tuple[str, str]:
    py = sys.executable
    mod = {
        "elf_libobj": "tools.research.libobj_indexer",
        "elf_libmpr": "tools.research.libmpr_indexer",
        "elf_viewunified2": "tools.research.viewunified2_indexer",
    }[item.fmt]
    _run([py, "-m", mod, "build", str(item.path), "--out", str(item_out)])
    return "OK", "indexed"


def _process_generic_elf(item: DetectedBinary, item_out: Path) -> tuple[str, str]:
    py = sys.executable
    item_out.mkdir(parents=True, exist_ok=True)
    res = _run([py, "-m", "tools.research.elf_symbols", "--functions", str(item.path)], capture=True)
    lines = res.stdout.splitlines()
    (item_out / "elf_functions.tsv").write_text(res.stdout, encoding="utf-8")
    return "OK", f"{len(lines)} syms"


def _process_dfe(item: DetectedBinary, item_out: Path) -> tuple[str, str]:
    item_out.mkdir(parents=True, exist_ok=True)
    info = {
        "format": item.fmt,
        "size": item.size,
        "sha256": _sha256(item.path),
    }
    (item_out / "dfe_info.json").write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")
    return "OK", "metadata"


def process_item(
    item: DetectedBinary,
    out_dir: Path,
    work_dir: Path,
    workers: int,
    *,
    ref_image: Path | None,
    ref_db: Path | None,
    force: bool,
    skip_phase4: bool,
) -> dict:
    slug = _safe_slug(item.rel_name)
    item_out = out_dir / slug
    item_work = work_dir / slug
    receipt_path = item_out / "batch_item_receipt.json"
    sha = _sha256(item.path)

    if not force and receipt_path.is_file():
        prev = json.loads(receipt_path.read_text(encoding="utf-8"))
        if prev.get("sha256") == sha and prev.get("status") == "OK":
            print(f"[{item.rel_name}] already complete ({prev.get('coverage')}), skipping")
            return {**prev, "status": "SKIPPED_COMPLETE", "elapsed_s": 0.0}

    t0 = time.monotonic()
    print(f"[{item.rel_name}] detected {item.fmt} ({item.arch}, base={item.base_va})")
    if item.fmt in ("avcam_cxd90045", "avcam_cxd90014"):
        status, cov = _process_avcam_arm32(
            item, item_out, item_work, workers,
            ref_image=ref_image, ref_db=ref_db, skip_phase4=skip_phase4,
        )
    elif item.fmt == "avcam_bionz_xr_arm64":
        status, cov = _process_avcam_arm64(item, item_out, item_work, workers, skip_phase4=skip_phase4)
    elif item.fmt == "cpapp_arm32":
        status, cov = _process_cpapp(item, item_out)
    elif item.fmt in ("elf_libobj", "elf_libmpr", "elf_viewunified2"):
        status, cov = _process_named_so(item, item_out)
    elif item.fmt in ("elf_generic_arm32", "elf_generic_arm64", "elf_other"):
        status, cov = _process_generic_elf(item, item_out)
    elif item.fmt == "dfe_bin":
        status, cov = _process_dfe(item, item_out)
    else:
        status, cov = "SKIPPED_UNKNOWN", "-"

    elapsed = round(time.monotonic() - t0, 1)
    rec = {
        "file": item.rel_name,
        "slug": slug,
        "format": item.fmt,
        "arch": item.arch,
        "base": item.base_va,
        "sha256": sha,
        "status": status,
        "coverage": cov,
        "elapsed_s": elapsed,
    }
    item_out.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    print(f"[{item.rel_name}] {status} ({cov}) in {elapsed}s")
    return rec


def _write_manifest(out_dir: Path, rows: list[dict]) -> None:
    (out_dir / "batch_manifest.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Sony Firmware Batch Mapping Summary",
        "",
        "| File | Format | Arch | Coverage | Status | Time (s) | SHA-256 |",
        "| --- | --- | --- | ---: | --- | ---: | --- |",
    ]
    for r in rows:
        lines.append(
            f"| `{r['file']}` | `{r['format']}` | {r['arch']} | {r['coverage']} | "
            f"{r['status']} | {r['elapsed_s']} | `{r['sha256'][:16]}...` |"
        )
    (out_dir / "BATCH_SUMMARY.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, default=None)
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 4)
    parser.add_argument("--ref-a6400-image", type=Path, default=None)
    parser.add_argument("--ref-a6400-db", type=Path, default=None)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--skip-phase4", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    items = discover_binaries(args.input_dir, args.out_dir)
    if args.dry_run:
        for it in items:
            print(f"{it.rel_name}\t{it.fmt}\t{it.arch}\t{it.base_va}")
        return 0

    if not items:
        raise SystemExit(f"no supported firmware binaries found under {args.input_dir}")

    _preflight()
    out_dir = args.out_dir
    work_dir = args.work_dir or (out_dir / ".work")
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    ref_image = args.ref_a6400_image
    ref_db = args.ref_a6400_db
    if ref_image is not None and (ref_db is None or not ref_db.is_file()):
        ref_work = work_dir / "_ref_a6400"
        ref_db = ref_work / "avcam_map.sqlite"
        if not ref_db.is_file():
            _run([sys.executable, "-m", "tools.research.avcam_indexer", "index", str(ref_image), "--out", str(ref_work)])

    rows: list[dict] = []
    failures = 0
    for it in items:
        try:
            row = process_item(
                it, out_dir, work_dir, args.workers,
                ref_image=ref_image, ref_db=ref_db,
                force=args.force, skip_phase4=args.skip_phase4,
            )
        except Exception as exc:
            failures += 1
            row = {
                "file": it.rel_name,
                "slug": _safe_slug(it.rel_name),
                "format": it.fmt,
                "arch": it.arch,
                "base": it.base_va,
                "sha256": _sha256(it.path),
                "status": f"ERROR: {exc}",
                "coverage": "-",
                "elapsed_s": 0.0,
            }
            print(f"[{it.rel_name}] FAILED: {exc}", file=sys.stderr)
        rows.append(row)
        _write_manifest(out_dir, rows)

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
