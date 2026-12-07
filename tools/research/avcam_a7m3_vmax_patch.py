#!/usr/bin/env python3
"""Write a copy of ILCE-7M3 4.04 ``av-cam.bin`` with per-mode sensor VMAX changed.

For the QEMU ``sony-a7m3`` data bench only (``run.sh AVCAM_MODE_VMAX``): the
VMAX word of mode ``n`` lives at ``0x63e20f58 + n * 0x18 + 4``
(``tools.research.avcam_a7m3_sensor_timing``).  The source image is never
modified; only the pinned 4.04 build is accepted, and every target word must
hold a plausible VMAX (> 1) before it is changed.  Not a camera payload.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from tools.research import avcam_a7m3_sensor_timing as st


def parse_spec(spec: str) -> dict[int, int]:
    """``"19=4064,22=4064"`` -> ``{19: 4064, 22: 4064}``."""
    out: dict[int, int] = {}
    for part in spec.split(","):
        n, _, v = part.strip().partition("=")
        if not v:
            raise ValueError(f"bad item {part!r}; expected MODE=VMAX")
        mode, vmax = int(n, 0), int(v, 0)
        if not 0 <= mode < st.MODE_COUNT or not 1 < vmax < 0x10000:
            raise ValueError(f"out of range: {part!r}")
        out[mode] = vmax
    return out


def vmax_offset(mode: int, *, base: int = st.ORIL_BASE) -> int:
    return st.TIMING_VA + mode * st.TIMING_STRIDE + 4 - base


def apply(data: bytes, changes: dict[int, int], *, base: int = st.ORIL_BASE) -> tuple[bytes, list[dict]]:
    buf = bytearray(data)
    log = []
    for mode, vmax in sorted(changes.items()):
        off = vmax_offset(mode, base=base)
        old = struct.unpack_from("<I", buf, off)[0]
        if old <= 1:
            raise ValueError(f"mode {mode}: VMAX word holds {old}, not a timing record")
        struct.pack_into("<I", buf, off, vmax)
        log.append({"mode": mode, "va": f"0x{off + base:08x}", "old": old, "new": vmax})
    return bytes(buf), log


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image", type=Path, help="source av-cam.bin (read only)")
    ap.add_argument("output", type=Path, help="new file to write (must not exist)")
    ap.add_argument("--set", required=True, dest="spec", help="MODE=VMAX[,MODE=VMAX...]")
    args = ap.parse_args(argv)
    data = args.image.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != st.IMAGE_SHA256_404:
        print(f"refusing: {args.image} sha256 {digest} is not ILCE-7M3 4.04", file=sys.stderr)
        return 2
    if args.output.exists() or args.output.resolve() == args.image.resolve():
        print(f"refusing to write {args.output}", file=sys.stderr)
        return 2
    patched, log = apply(data, parse_spec(args.spec))
    args.output.write_bytes(patched)
    print(json.dumps({"source_sha256": digest, "output": str(args.output),
                      "output_sha256": hashlib.sha256(patched).hexdigest(), "changes": log}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
