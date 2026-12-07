#!/usr/bin/env python3
"""Static reader for the ILCE-7M3 4.04 ``av-cam.bin`` sensor window records
and the live-view (EE) frame-rate command handlers.

Everything here reads a local ``av-cam.bin`` the user already has; nothing
from the image is written to the repository.  Output is offsets, dimensions
and addresses only.

Facts this tool checks (image SHA-256 ``e1b0f84e...``, ORIL base
``0x635c6000``, ``VA = 0x635c6000 + file offset``):

* 30 front-end mode records of ``0x540`` bytes start at VA ``0x63e0a318``.
  Each record begins with sensor window descriptors of ten little-endian
  ``u16``: ``read_w, read_h, org_x, org_y, valid_w, valid_h, off_x, off_y,
  out_w, out_h`` (``off + out <= read``).
* The four ``SET_*_EE_FRAME_RATE_MODE`` command handlers store the request
  byte (``msg + 8``) into words of the LiroSeq parameter block at
  ``0x645ff774 + {0xb4, 0xb8, 0xbc, 0xc0}``.

Usage (from the repository root)::

    python -m tools.research.avcam_a7m3_fe_windows <av-cam.bin>
    python -m tools.research.avcam_a7m3_fe_windows <av-cam.bin> --json
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys

ORIL_BASE = 0x635C6000
IMAGE_SHA256_404 = "e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7"

FE_TABLE_VA = 0x63E0A318
FE_RECORD_STRIDE = 0x540
FE_RECORD_COUNT = 30
WINDOWS_PER_RECORD = 4  # first descriptors read here; records hold more

LIROSEQ_PARAM_VA = 0x645FF774

# (command id, handler VA, checker VA, field name) from av_command_table.
EE_RATE_COMMANDS = (
    (0x40E1, 0x63BE1590, 0x63BE97A0, "ee_frate_mode_req"),
    (0x410D, 0x63BE1558, 0x63BE97D4, "ee_frate_mode_req_hi_speed"),
    (0x40EB, 0x63BE1520, 0x63BE9808, "ee_frate_mode_by_hdmi"),
    (0x40EC, 0x63BE14E8, 0x63BE983C, "ee_frate_mode_by_evf"),
)


@dataclass(frozen=True)
class Window:
    read_w: int
    read_h: int
    org_x: int
    org_y: int
    valid_w: int
    valid_h: int
    off_x: int
    off_y: int
    out_w: int
    out_h: int

    @property
    def aspect(self) -> float:
        return self.out_w / self.out_h


@dataclass(frozen=True)
class FeRecord:
    index: int
    va: int
    windows: tuple[Window, ...]


@dataclass(frozen=True)
class EeRateHandler:
    command_id: int
    handler_va: int
    checker_va: int
    field: str
    store_va: int | None
    store_offset: int | None


def va_to_off(va: int, base: int = ORIL_BASE) -> int:
    return va - base


def parse_window(data: bytes, off: int) -> Window | None:
    """Return the descriptor at ``off`` when its fields are self-consistent."""
    if off < 0 or off + 20 > len(data):
        return None
    w = Window(*struct.unpack_from("<10H", data, off))
    if not (0 < w.read_w <= 8192 and 0 < w.read_h <= 8192):
        return None
    if w.valid_w > w.read_w or w.valid_h > w.read_h:
        return None
    if not (0 < w.out_w <= w.valid_w and 0 < w.out_h <= w.valid_h):
        return None
    if w.off_x + w.out_w > w.read_w or w.off_y + w.out_h > w.read_h:
        return None
    return w


def fe_records(
    data: bytes,
    table_va: int = FE_TABLE_VA,
    stride: int = FE_RECORD_STRIDE,
    count: int = FE_RECORD_COUNT,
    base: int = ORIL_BASE,
) -> list[FeRecord]:
    out: list[FeRecord] = []
    for i in range(count):
        va = table_va + i * stride
        wins: list[Window] = []
        for k in range(WINDOWS_PER_RECORD):
            w = parse_window(data, va_to_off(va, base) + k * 20)
            if w is None:
                break
            wins.append(w)
        out.append(FeRecord(i, va, tuple(wins)))
    return out


def _thumb_store_target(data: bytes, va: int, base: int = ORIL_BASE, span: int = 0x20) -> tuple[int, int] | None:
    """Resolve ``ldr rN,[pc,#i]; add rN,pc; ... str.w rT,[rN,#imm12]``.

    Returns ``(store address, imm12)`` for the first such store, or ``None``.
    """
    regs: dict[int, int] = {}
    off = va_to_off(va, base)
    pos = 0
    while pos < span and off + pos + 4 <= len(data):
        a = va + pos
        hw = struct.unpack_from("<H", data, off + pos)[0]
        if (hw & 0xF800) == 0x4800:  # LDR Rt, [PC, #imm8*4]
            rt = (hw >> 8) & 7
            lit = ((a + 4) & ~3) + (hw & 0xFF) * 4
            regs[rt] = struct.unpack_from("<I", data, va_to_off(lit, base))[0]
            pos += 2
            continue
        if (hw & 0xFF78) == 0x4478:  # ADD Rdn, PC
            rd = (hw & 7) | ((hw >> 4) & 8)
            if rd in regs:
                regs[rd] = (regs[rd] + a + 4) & 0xFFFFFFFF
            pos += 2
            continue
        if (hw & 0xFFF0) == 0xF8C0:  # STR.W Rt, [Rn, #imm12]
            hw2 = struct.unpack_from("<H", data, off + pos + 2)[0]
            rn = hw & 0xF
            imm = hw2 & 0xFFF
            if rn in regs:
                return regs[rn] + imm, imm
            pos += 4
            continue
        pos += 4 if (hw >> 11) in (0x1D, 0x1E, 0x1F) else 2
    return None


def ee_rate_handlers(data: bytes, base: int = ORIL_BASE) -> list[EeRateHandler]:
    out: list[EeRateHandler] = []
    for cmd, handler, checker, field in EE_RATE_COMMANDS:
        res = _thumb_store_target(data, handler, base)
        out.append(EeRateHandler(cmd, handler, checker, field,
                                 res[0] if res else None, res[1] if res else None))
    return out


def report(data: bytes) -> dict:
    sha = hashlib.sha256(data).hexdigest()
    recs = fe_records(data)
    return {
        "image_sha256": sha,
        "image_is_ilce7m3_404": sha == IMAGE_SHA256_404,
        "fe_table_va": hex(FE_TABLE_VA),
        "fe_record_stride": hex(FE_RECORD_STRIDE),
        "fe_records": [
            {"index": r.index, "va": hex(r.va), "file_offset": hex(va_to_off(r.va)),
             "windows": [asdict(w) for w in r.windows]}
            for r in recs
        ],
        "ee_rate_handlers": [
            {"command_id": hex(h.command_id), "handler_va": hex(h.handler_va),
             "checker_va": hex(h.checker_va), "field": h.field,
             "store_va": hex(h.store_va) if h.store_va is not None else None,
             "liroseq_offset": hex(h.store_va - LIROSEQ_PARAM_VA) if h.store_va is not None else None}
            for h in ee_rate_handlers(data)
        ],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image", type=Path, help="local ILCE-7M3 av-cam.bin")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--allow-other-image", action="store_true",
                    help="do not stop when the SHA-256 is not the 4.04 image")
    args = ap.parse_args(argv)
    data = args.image.read_bytes()
    rep = report(data)
    if not rep["image_is_ilce7m3_404"] and not args.allow_other_image:
        print(f"refusing: SHA-256 {rep['image_sha256']} is not ILCE-7M3 4.04 av-cam.bin", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(rep, indent=1))
        return 0
    print(f"av-cam.bin {rep['image_sha256'][:12]}... FE table {rep['fe_table_va']} stride {rep['fe_record_stride']}")
    for r in fe_records(data):
        if not r.windows:
            print(f"rec {r.index:2d} {r.va:#x}  (no descriptor)")
            continue
        w = r.windows[0]
        print(f"rec {r.index:2d} {r.va:#x}  read {w.read_w}x{w.read_h} org({w.org_x},{w.org_y}) "
              f"valid {w.valid_w}x{w.valid_h} off({w.off_x},{w.off_y}) out {w.out_w}x{w.out_h} "
              f"ar {w.aspect:.3f}")
    for h in ee_rate_handlers(data):
        tgt = f"{h.store_va:#x} (+{h.store_va - LIROSEQ_PARAM_VA:#x})" if h.store_va is not None else "unresolved"
        print(f"cmd {h.command_id:#06x} {h.field:28s} handler {h.handler_va:#x} checker {h.checker_va:#x} -> {tgt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
