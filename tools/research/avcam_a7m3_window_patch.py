#!/usr/bin/env python3
"""Write a copy of ILCE-7M3 4.04 ``av-cam.bin`` with a taller readout window
on one movie mode.

For the QEMU ``sony-a7m3`` bench only (``run.sh AVCAM_WINDOW_PATCH``).  The
emulated sensor does not check its registers, so a run with this copy only
shows whether av-cam's own software accepts the geometry.  It says nothing
about the real sensor.  The source image is never modified, only the pinned
4.04 build is accepted, and every target is checked before it is changed.
Not a camera payload.

Three edits, all described in
``docs/avcam-map-a7m3/SENSOR_WINDOWS_AND_EE_RATE_404.md``:

* per-mode sensor table ``0x646f0320`` (rows ``{u32 &entry, u8 value[20]}``,
  the register number is the ``u16`` just before ``entry.value``): copy the
  bytes of column ``src_col`` into column ``dst_col`` for the given
  registers (the vertical window ``0x0728``-``0x072b`` and ``0x002c``/``0x002e``);
* front-end window records ``0x63e0a318 + n * 0x540``: copy the four leading
  window descriptors (``0x50`` bytes) of record ``src_rec`` over each record
  in ``dst_recs``;
* the VMAX word of ``rt_t18`` mode ``mode`` (``avcam_a7m3_vmax_patch``).

Preset ``tall32``: the 4K 24p movie mode (``rt_t18`` 28, table column 14, FE
records 10 and 26) gets the stills window (column 0, FE record 4:
6048x4064 read, 6000x4000 out) and VMAX 3400.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys

from tools.research import avcam_a7m3_sensor_timing as st
from tools.research import avcam_a7m3_vmax_patch as vp

TABLE_VA = 0x646F0320
TABLE_STRIDE = 0x18
TABLE_COLUMNS = 20
FE_VA = 0x63E0A318
FE_STRIDE = 0x540
FE_COUNT = 30
FE_DESC_BYTES = 0x50


@dataclass(frozen=True)
class Plan:
    src_col: int
    dst_col: int
    regs: tuple[int, ...]
    src_rec: int
    dst_recs: tuple[int, ...]
    mode: int
    vmax: int


PRESETS = {
    "tall32": Plan(src_col=0, dst_col=14,
                   regs=(0x0728, 0x0729, 0x072A, 0x072B, 0x002C, 0x002E),
                   src_rec=4, dst_recs=(10, 26), mode=28, vmax=3400),
}


def table_rows(data: bytes, *, base: int = st.ORIL_BASE, va: int = TABLE_VA) -> dict[int, int]:
    """Register number -> file offset of its ``value[20]`` bytes."""
    rows: dict[int, int] = {}
    off = va - base
    while True:
        ptr = struct.unpack_from("<I", data, off)[0]
        if ptr == 0:
            return rows
        reg_off = ptr - 2 - base
        if not 0 <= reg_off < len(data) - 2:
            raise ValueError(f"table row at 0x{off + base:08x}: entry 0x{ptr:08x} outside the image")
        rows[struct.unpack_from("<H", data, reg_off)[0]] = off + 4
        off += TABLE_STRIDE


def apply(data: bytes, plan: Plan, *, base: int = st.ORIL_BASE,
          table_va: int = TABLE_VA, fe_va: int = FE_VA) -> tuple[bytes, list[dict]]:
    buf = bytearray(data)
    log: list[dict] = []
    rows = table_rows(data, base=base, va=table_va)
    for reg in plan.regs:
        if reg not in rows:
            raise ValueError(f"register 0x{reg:04x} has no row in the per-mode table")
        off = rows[reg]
        old, new = buf[off + plan.dst_col], buf[off + plan.src_col]
        buf[off + plan.dst_col] = new
        log.append({"kind": "table", "reg": f"0x{reg:04x}", "col": plan.dst_col, "old": old, "new": new})
    src = fe_va - base + plan.src_rec * FE_STRIDE
    desc = bytes(buf[src:src + FE_DESC_BYTES])
    for rec in plan.dst_recs:
        if not 0 <= rec < FE_COUNT:
            raise ValueError(f"FE record {rec} out of range")
        dst = fe_va - base + rec * FE_STRIDE
        read_w, read_h = struct.unpack_from("<2H", buf, dst)
        if not (0 < read_w < 0x2000 and 0 < read_h < 0x2000):
            raise ValueError(f"FE record {rec}: {read_w}x{read_h} is not a window descriptor")
        new_w, new_h = struct.unpack_from("<2H", desc, 0)
        buf[dst:dst + FE_DESC_BYTES] = desc
        log.append({"kind": "fe", "record": rec, "old": f"{read_w}x{read_h}", "new": f"{new_w}x{new_h}"})
    out, vlog = vp.apply(bytes(buf), {plan.mode: plan.vmax}, base=base)
    log += [{"kind": "vmax", **v} for v in vlog]
    return out, log


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image", type=Path, help="source av-cam.bin (read only)")
    ap.add_argument("output", type=Path, help="new file to write (must not exist)")
    ap.add_argument("--preset", required=True, choices=sorted(PRESETS))
    ap.add_argument("--vmax", type=lambda s: int(s, 0), help="override the preset VMAX")
    args = ap.parse_args(argv)
    data = args.image.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != st.IMAGE_SHA256_404:
        print(f"refusing: {args.image} sha256 {digest} is not ILCE-7M3 4.04", file=sys.stderr)
        return 2
    if args.output.exists() or args.output.resolve() == args.image.resolve():
        print(f"refusing to write {args.output}", file=sys.stderr)
        return 2
    plan = PRESETS[args.preset]
    if args.vmax is not None:
        if not 1 < args.vmax < 0x10000:
            print(f"refusing: VMAX {args.vmax} out of range", file=sys.stderr)
            return 2
        plan = Plan(**{**plan.__dict__, "vmax": args.vmax})
    patched, log = apply(data, plan)
    args.output.write_bytes(patched)
    print(json.dumps({"source_sha256": digest, "output": str(args.output), "preset": args.preset,
                      "output_sha256": hashlib.sha256(patched).hexdigest(), "changes": log}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
