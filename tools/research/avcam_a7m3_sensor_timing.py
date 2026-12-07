#!/usr/bin/env python3
"""Tabulate the ILCE-7M3 4.04 sensor timing records behind ``rt_t18``.

At boot, ``0x637b5b14`` calls ``0x635ca230`` once per mode ``n`` (47 modes) and
builds a 0x34-byte timing entry at ``0x641fece8 + n * 0x34`` from constant
records in ``av-cam.bin`` (observed in QEMU ``sony-a7m3``; see
``docs/avcam-map-a7m3/SENSOR_WINDOWS_AND_EE_RATE_404.md`` section 6):

* ``A = 0x63e20f58 + n * 0x18``: ``u32 hmax`` (sensor clocks per line),
  ``u32 vmax`` (lines per frame), ``u32 _``, ``u32 hmax2``;
* ``D = 0x63e22724 + n * 0x24``: per-mode descriptor, ``u8 lines_per_unit`` at +1;
* ``C = 0x63e4e79c``: ``u16`` at +2 = 72, the sensor clock in MHz.

The entry's ``+0x04`` word is ``ceil(256 * lines_per_unit * hmax / 72)``:
the period of one line unit in 1/256 us (3734 = 2 x 525 / 72 us for mode 8).
Its ``+0x18`` half-word is ``vmax / lines_per_unit``.  The frame period is
``hmax / 72 * vmax`` us.  Pure Python; reads only the image.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
import math
from pathlib import Path
import struct
import sys

ORIL_BASE = 0x635C6000
IMAGE_SHA256_404 = "e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7"
TIMING_VA = 0x63E20F58
TIMING_STRIDE = 0x18
DESC_VA = 0x63E22724
DESC_STRIDE = 0x24
CLOCK_VA = 0x63E4E79C
MODE_COUNT = 47
RT_T18_VA = 0x641FECE8
RT_ENTRY_STRIDE = 0x34


@dataclass(frozen=True)
class Mode:
    index: int
    record_va: int
    hmax: int
    vmax: int
    hmax2: int
    lines_per_unit: int
    clock_mhz: int

    @property
    def frame_us(self) -> float | None:
        if self.hmax <= 1 or self.vmax <= 1:
            return None
        return self.hmax / self.clock_mhz * self.vmax

    @property
    def fps(self) -> float | None:
        f = self.frame_us
        return 1e6 / f if f else None

    @property
    def rt_entry_va(self) -> int:
        return RT_T18_VA + self.index * RT_ENTRY_STRIDE

    @property
    def unit_period_q8(self) -> int:
        """Expected ``rt_t18`` entry ``+0x04`` word (1/256 us); the firmware rounds up."""
        return math.ceil(256 * self.lines_per_unit * self.hmax / self.clock_mhz)


def modes(data: bytes, *, base: int = ORIL_BASE, count: int = MODE_COUNT) -> list[Mode]:
    clock = struct.unpack_from("<H", data, CLOCK_VA - base + 2)[0]
    out = []
    for n in range(count):
        va = TIMING_VA + n * TIMING_STRIDE
        hmax, vmax, _unused, hmax2 = struct.unpack_from("<4I", data, va - base)
        lpu = data[DESC_VA + n * DESC_STRIDE - base + 1]
        out.append(Mode(n, va, hmax, vmax, hmax2, lpu, clock))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image", type=Path)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--allow-other-image", action="store_true")
    args = ap.parse_args(argv)
    data = args.image.read_bytes()
    if hashlib.sha256(data).hexdigest() != IMAGE_SHA256_404 and not args.allow_other_image:
        print("refusing: not ILCE-7M3 4.04 av-cam.bin", file=sys.stderr)
        return 2
    ms = modes(data)
    if args.json:
        print(json.dumps([asdict(m) | {"fps": m.fps, "rt_entry_va": f"0x{m.rt_entry_va:08x}"} for m in ms], indent=1))
        return 0
    for m in ms:
        fps = f"{m.fps:8.3f}" if m.fps else "       -"
        print(f"{m.index:2d}  A=0x{m.record_va:08x}  HMAX={m.hmax:5d}  VMAX={m.vmax:5d}  "
              f"{fps} fps  rt=0x{m.rt_entry_va:08x}  +4~0x{m.unit_period_q8:04x}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
