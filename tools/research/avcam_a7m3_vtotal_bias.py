#!/usr/bin/env python3
"""Write a patched copy of ILCE-7M3 4.04 ``av-cam.bin`` for an emulator V-total test.

The receiver V-total baseline of the 4.04 movie path is assembled in
``FUN_63b652d0`` by four Thumb-2 ``add.w rX, rX, #0x1000`` instructions
(see ``docs/avcam-map-a7m3/SENSOR_WINDOWS_AND_EE_RATE_404.md`` section 4).
This tool re-encodes their immediate as ``0x1000 + bias`` in a *new file*,
for use as the QEMU ``sony-a7m3`` ``AVCAM`` input only.  The source image is
never modified, and the tool refuses any image other than the pinned 4.04
build unless ``--allow-other-image`` is given, in which case every site must
still decode as the expected instruction.

It does not talk to a camera and must not be used to build a camera payload.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import struct
import sys

ORIL_BASE = 0x635C6000
IMAGE_SHA256_404 = "e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7"
BASELINE = 0x1000
# (instruction VA, register) for the four add.w sites in FUN_63b652d0.
SITES = (
    (0x63B65F48, 1),
    (0x63B65F5E, 2),
    (0x63B66126, 1),
    (0x63B6613C, 2),
)
# Runtime V-timing tables read back after movie-mode init (zero in the image).
RT_T18_VA = 0x641FECE8
RT_T40_VA = 0x641FF674
VA_TO_PA = 0x60000000


def expand_modified_imm(imm12: int) -> int:
    """ThumbExpandImm for a 12-bit ``i:imm3:imm8`` field."""
    if imm12 >> 10 == 0:
        imm8 = imm12 & 0xFF
        kind = (imm12 >> 8) & 3
        return (imm8, imm8 * 0x00010001, imm8 * 0x01000100, imm8 * 0x01010101)[kind]
    unrot = 0x80 | (imm12 & 0x7F)
    rot = imm12 >> 7
    return ((unrot >> rot) | (unrot << (32 - rot))) & 0xFFFFFFFF


def encode_modified_imm(value: int) -> int | None:
    """Return a 12-bit modified-immediate field encoding ``value``, or None."""
    for imm12 in range(0x1000):
        if expand_modified_imm(imm12) == value:
            return imm12
    return None


def decode_add_imm(hw1: int, hw2: int) -> tuple[int, int, int] | None:
    """Decode ``ADD{S}.W Rd, Rn, #imm`` (T3, S=0) into ``(rd, rn, imm)``."""
    if (hw1 & 0xFBF0) != 0xF100 or hw2 & 0x8000:
        return None
    rn = hw1 & 0xF
    rd = (hw2 >> 8) & 0xF
    imm12 = ((hw1 >> 10) & 1) << 11 | ((hw2 >> 12) & 7) << 8 | (hw2 & 0xFF)
    return rd, rn, expand_modified_imm(imm12)


def encode_add_imm(rd: int, rn: int, value: int) -> tuple[int, int]:
    imm12 = encode_modified_imm(value)
    if imm12 is None:
        raise ValueError(f"0x{value:x} is not a Thumb-2 modified immediate")
    hw1 = 0xF100 | ((imm12 >> 11) & 1) << 10 | rn
    hw2 = ((imm12 >> 8) & 7) << 12 | rd << 8 | (imm12 & 0xFF)
    return hw1, hw2


@dataclass(frozen=True)
class SitePatch:
    va: int
    register: int
    before: bytes
    after: bytes


def plan(data: bytes, bias: int, *, base: int = ORIL_BASE) -> list[SitePatch]:
    value = BASELINE + bias
    out = []
    for va, reg in SITES:
        off = va - base
        before = data[off:off + 4]
        hw1, hw2 = struct.unpack("<HH", before)
        if decode_add_imm(hw1, hw2) != (reg, reg, BASELINE):
            raise ValueError(f"0x{va:08x}: not add.w r{reg}, r{reg}, #0x{BASELINE:x}")
        after = struct.pack("<HH", *encode_add_imm(reg, reg, value))
        if decode_add_imm(*struct.unpack("<HH", after)) != (reg, reg, value):
            raise AssertionError("re-encoding did not round-trip")
        out.append(SitePatch(va, reg, before, after))
    return out


def apply(data: bytes, patches: list[SitePatch], *, base: int = ORIL_BASE) -> bytes:
    buf = bytearray(data)
    for p in patches:
        off = p.va - base
        buf[off:off + 4] = p.after
    return bytes(buf)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image", type=Path, help="source av-cam.bin (read only)")
    ap.add_argument("output", type=Path, help="new file to write (must not exist)")
    ap.add_argument("--bias", type=lambda s: int(s, 0), default=0x140,
                    help="added to the 0x1000 baseline (default 0x140 = +320 lines)")
    ap.add_argument("--allow-other-image", action="store_true")
    args = ap.parse_args(argv)

    data = args.image.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != IMAGE_SHA256_404 and not args.allow_other_image:
        print(f"refusing: {args.image} sha256 {digest} is not ILCE-7M3 4.04", file=sys.stderr)
        return 2
    if args.output.exists():
        print(f"refusing to overwrite {args.output}", file=sys.stderr)
        return 2
    if args.output.resolve() == args.image.resolve():
        print("refusing to write over the source image", file=sys.stderr)
        return 2
    patches = plan(data, args.bias)
    patched = apply(data, patches)
    args.output.write_bytes(patched)
    receipt = {
        "source": str(args.image),
        "source_sha256": digest,
        "output": str(args.output),
        "output_sha256": hashlib.sha256(patched).hexdigest(),
        "bias": args.bias,
        "immediate": BASELINE + args.bias,
        "sites": [{"va": f"0x{p.va:08x}", "reg": f"r{p.register}",
                   "before": p.before.hex(), "after": p.after.hex()} for p in patches],
        "readback_pa": {"rt_t18": f"0x{RT_T18_VA - VA_TO_PA:08x}",
                        "rt_t40": f"0x{RT_T40_VA - VA_TO_PA:08x}"},
    }
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
