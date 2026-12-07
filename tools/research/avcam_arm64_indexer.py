#!/usr/bin/env python3
"""Build the Phase 0 SQLite map for an AArch64 BIONZ XR ``av-cam.bin`` image.

Writes the exact :data:`tools.research.avcam_indexer.SCHEMA` SQLite database
so ``avcam_shards`` and ``avcam_dashboard --check`` work uniformly across
32-bit BIONZ X and 64-bit BIONZ XR images.

Usage::

    python -m tools.research.avcam_arm64_indexer index <av-cam.bin> --out <dir>
"""
from __future__ import annotations

import argparse
from pathlib import Path
import sqlite3
import sys
import time

try:
    from tools.research import avcam_arm64_image as image64
    from tools.research import avcam_indexer as indexer32
except ImportError:
    import avcam_arm64_image as image64  # type: ignore
    import avcam_indexer as indexer32  # type: ignore


def _i64(val: int) -> int:
    """Convert unsigned 64-bit VA to signed 64-bit for SQLite INTEGER."""
    return val - (1 << 64) if val >= (1 << 63) else val


def build_database(idx: image64.Arm64ImageIndex, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    conn = sqlite3.connect(path)
    try:
        conn.executescript(indexer32.SCHEMA)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=OFF")
        conn.executemany(
            "INSERT INTO meta VALUES (?,?)",
            [
                ("schema_version", "1"),
                ("arch", "aarch64"),
                ("image_path", str(idx.path)),
                ("image_sha256", idx.sha256),
                ("image_size", str(idx.size)),
                ("oril_base", f"{idx.header.base:#x}"),
                ("oril_version", str(idx.header.version)),
                ("entry_va", f"{idx.header.entry_va:#x}"),
                ("header_end", f"{idx.header.header_end:#x}"),
                ("stub_end", f"{idx.header.stub_end:#x}"),
                ("vectors", ",".join(f"{v:#x}" for v in idx.header.vectors)),
                ("command_table_offset", "0x0"),
                ("command_table_size", "0"),
            ],
        )
        conn.executemany(
            "INSERT INTO region VALUES (?,?,?,?,?)",
            [(r.kind, _i64(r.start_va), _i64(r.end_va), r.start, r.size) for r in idx.regions],
        )
        conn.executemany(
            "INSERT INTO function VALUES (?,?,?,?)",
            [(_i64(f.va), f.size, f.region_kind, ",".join(f.origins)) for f in idx.functions],
        )
        conn.executemany(
            "INSERT INTO call_edge VALUES (?,?,?,?)",
            [(_i64(c.site_va), _i64(c.caller_va), _i64(c.callee_va), c.kind) for c in idx.calls],
        )
        conn.executemany(
            "INSERT INTO string VALUES (?,?)",
            [(_i64(s.va), s.text) for s in idx.strings],
        )
        conn.executemany(
            "INSERT INTO string_tag VALUES (?,?,?)",
            [(_i64(s.va), tag, pos) for s in idx.strings for pos, tag in enumerate(s.tags)],
        )
        conn.executemany(
            "INSERT INTO string_ref VALUES (?,?,?,?)",
            [(_i64(r.function_va), _i64(r.string_va), r.via, _i64(r.site_va)) for r in idx.xrefs],
        )
        conn.executemany(
            "INSERT INTO string_pointer VALUES (?,?)",
            [(_i64(sva), _i64(loc)) for sva, loc in idx.string_pointers],
        )
        conn.executemany(
            "INSERT INTO mmio_ref VALUES (?,?,?)",
            [(_i64(m.function_va), _i64(m.address), _i64(m.page)) for m in idx.mmio],
        )
        conn.commit()
    finally:
        conn.close()


def write_report(idx: image64.Arm64ImageIndex, out_dir: Path) -> Path:
    lines = [
        f"# AArch64 `av-cam.bin` static index - {idx.path.name}",
        "",
        f"- sha256 `{idx.sha256}`",
        f"- size {idx.size:,} B, ORIL v{idx.header.version} at `{idx.header.base:#x}`, entry `{idx.header.entry_va:#x}`",
        f"- functions: {len(idx.functions):,}, calls: {len(idx.calls):,}, strings: {len(idx.strings):,}, "
        f"tags: {idx.stats['tags']}, mmio_pages: {idx.stats['mmio_pages']}",
        "",
        "## Regions",
        "",
        "| Kind | VA range | Size |",
        "| --- | --- | ---: |",
    ]
    for r in idx.regions:
        lines.append(f"| {r.kind} | `{r.start_va:#x}..{r.end_va:#x}` | {r.size:,} B |")
    report_path = out_dir / "avcam_index_report.md"
    report_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    idx_p = sub.add_parser("index", help="scan an AArch64 ORIL image and write avcam_map.sqlite")
    idx_p.add_argument("image", type=Path)
    idx_p.add_argument("--out", type=Path, required=True)
    idx_p.add_argument("--base", type=lambda s: int(s, 0), default=image64.ARM64_ORIL_BASE)
    args = parser.parse_args(argv)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    data = Path(args.image).read_bytes()
    started = time.monotonic()
    idx = image64.scan_arm64_image(data, Path(args.image), base=args.base)
    build_database(idx, out_dir / "avcam_map.sqlite")
    report_path = write_report(idx, out_dir)
    elapsed = time.monotonic() - started
    print(
        f"indexed AArch64 {len(idx.functions)} functions, {idx.stats['tags']} tags, "
        f"{idx.stats['mmio_pages']} MMIO pages in {elapsed:.1f} s"
    )
    print(f"report: {report_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
