# E2657 — Photographic color-coordinate strategies through selection, limiter return and publication

The stock dispatcher at `0x63d9630c` calls the [E2613](2613-avcam-packed-color-strategy-record-selection.md) selector and dispatches through slot `+4` at `0x63d96328`. Low nibble 7 selects Thumb entry `0x63d96398`, which falls through to the fixed key `0x63d9639a`. Low nibble 2 selects `0x63d9641e` and falls through to `0x63d96420`. Both entries load the source record before the indexed prologue. The ordinary local bodies end at `0x63d963c6` and `0x63d9644a` respectively, exclusive. All 20 and 19 native instruction starts executed. The three indexed incoming BLs to the dispatcher are `0x63d8ed9a`, `0x63d8edda`, and `0x63d96340`. Each replay starts at the caller's argument setup with populated, disjoint records and stops at that call's original continuation.

Selector 7 transforms the 99 halfword reference values by the Q16 gain and computes nonnegative residuals against the interleaved samples. The exercised ranking mode sorts all 99 coordinates and uses separate weights for the selected and remaining cells. The model checks the permutation, descending residuals and grid score. Cases with a tie use the same coefficient on both sides of that tie or put the selection boundary away from it. Let `r` be source byte `+0x0c`, `h` byte `+0x0d`, `c=(100-h) mod 256`, and `g` the grid score. The strategy computes `floor((r*h+g*c)/(h+c))`. Strategy 2 passes `r` directly to the shared producer. Both use the selected calibration bank's floor and percentage scale, the stock plain-coordinate callback, the [E2502](2502-avcam-color-mixing-interpolation-and-quadratic-thresholds.md) packed mix and the [E2612](2612-avcam-packed-color-coordinate-limiting-and-reason-publication.md) radius limiter. The scalar projection retains native binary32 rounding, signed word wrap and halfword narrowing. The result appears successively in the seed, color and metadata records at the three stock stores `0x63d9632c`, `0x63d96330` and `0x63d96334`.

The gain input is the signed low halfword of the input sum minus the normalized sum. At differences at or below −4096 the scale is `0xffffffff`. At and above +4096 it is zero. Inside those bounds let `(k,f)=divmod(abs(difference),256)`. [E1898](1898-avcam-stock-exponent-and-exposure-factors.md) verified the stock exponent routine in the capture path. Here the 256 table entries agree with the exact nearest-even Q16 factors `F=round(65536*2^(f/256))`. The verifier establishes rounding by raising integer candidates and midpoints to the 256th power. For a nonpositive difference the scale is `F << k`. For a positive difference the stock division and final clamp yield `max(1, floor(2^31/floor(F/2)) >> k)`. The traced execution checks the scale register when it returns to the grid routine. At +256 the reference 100 became 50, yielding grid score 13 and weight 4. On the baseline direct call, selectors 7 and 2 returned `0x0298028d` and `0x02940286` with weights 10 and 11. Both reproduced the rounded distance 2,501 for a delta of (500, 2450).

Each stock extraction ran 1,563 cases in a traced profile and the same 1,563 in fresh hook-free machines. The largest observed invocation executed 93,764 instructions. The first 912 cases also reproduced the complete previously archived case records. The corpus contains 1,063 selector-7 and 500 selector-2 returns per extraction and profile, including all 256 fractional table entries in both gain directions, both accepted limiter routes, and all five reason codes for each strategy. The observed profile verifies ordered output stores, the strategy epilogues and the continuation PC. Both profiles check the result, complete fixture output, rank data, stack bounds and saved registers against the oracle. A preliminary memory-read observer changed the weight in a gated case from 10 to zero. Instruction and write observation agreed with hook-free results. A preliminary 40,000-instruction cap stopped in the stock sort. The published cap is 160,000 per invocation.

The fixed-image table and callback binding come from the packaged image. The selector byte is zero in that image. The fixtures stage selector low nibbles 2 and 7, high nibbles 0–2, the positive-weight ranking mode, the plain-coordinate callback and the input geometry. Live calibration acquisition, other ranking and color-transform modes, and physical color-space attribution remain open. The wrapper caller stops at `0x63d96344` before its next operation. [E7038](7038-avcam-linked-scale-engine-v6-3state-osal.md) first booked the two fixed rows as DECOMPILED in `5d2b750d`. The two entries and their Thumb aliases were audited against the structured ledgers and manual grade history at `3f861ca7`, `72a561c6`, and `9086346a`. E2612 owns the limiter and E2613 owns the selector. E2657 advances exactly the two strategy rows to SPEC_READY.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_strategy; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_strategy.py` | `e70e4eec3550ff824f2523c821ce3a07da1dcc77e5befb474efc70e9d5bb678f` |

## color_strategy.py

```python
"""Replay two stock photographic coordinate strategies through original caller returns."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass, replace
from functools import lru_cache
from hashlib import sha256
from itertools import product
import json
from math import isqrt
from pathlib import Path
import sqlite3
from struct import pack, unpack

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import capstone
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635C6000
PARAM, PROFILE = 0x643349B8, 0x64338060
GOT_PARAMS, GOT_PROFILE, GOT_CALLBACK, CALLBACK_SLOT = (
    0x645A3CB4, 0x645A5C48, 0x645AB9F4, 0x645611F0,
)
STRATEGIES = {
    7: (0x63D9639A, 0x63D96398, 0x63D963C6, 44, 0x63D963C0),
    2: (0x63D96420, 0x63D9641E, 0x63D9644A, 42, 0x63D96444),
}
CALLERS = {"conditional": (0x63D8ED84, 0x63D8ED9A, 0x63D8ED9E),
           "direct": (0x63D8EDD6, 0x63D8EDDA, 0x63D8EDDE),
           "wrapper": (0x63D9633C, 0x63D96340, 0x63D96344)}
CODE_PAGES = {
    0x635D9000, 0x635DA000, 0x63940000, 0x63AB4000, 0x63AB8000,
    0x63AC3000, 0x63AC4000, 0x63AF1000, 0x63AF3000, 0x63AF4000,
    0x63AF5000, 0x63AF6000, 0x63C01000, 0x63D8D000, 0x63D8E000, 0x63D8F000,
    0x63D90000, 0x63D91000, 0x63D95000, 0x63D96000, 0x63D3C000,
}
DATA_PAGES = {x & ~4095 for x in (PARAM, PARAM + 0xA56, PROFILE, GOT_PARAMS,
                                  GOT_PROFILE, GOT_CALLBACK, CALLBACK_SLOT)}
START = 0x16000000
ROOT, FLAGS, HIST, SAMPLES, TRACE_SOURCE, DESC, CELLS, DEST, WEIGHT_CELL, WEIGHT_OUT, META, COLOR, CALLBACK_CELL, CALLBACK_OUT, GRID, SEED, COUNT = [
    START + offset for offset in (0x100, 0x500, 0x900, 0xD00, 0x1D00, 0x2100,
        0x2500, 0x2900, 0x2D00, 0x3100, 0x3900, 0x3D00, 0x4100, 0x4500,
        0x4900, 0x5100, 0x5500)
]
DATA_SIZE = 0x6000
STACK, SP = START + 0x7000, START + 0x7800
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
PC, LR, SP_REG = (arm.UC_ARM_REG_PC, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_SP)
MASK = 0xFFFFFFFF
LIMITER = 0x63AF6CE8
MAX_INSNS = 160000


def signed(word, width=32):
    return (word + (1 << (width - 1))) % (1 << width) - (1 << (width - 1))


def unpack_pair(word):
    return word & 65535, word >> 16


def pair(lanes):
    x, y = lanes
    return (x & 65535) | ((y & 65535) << 16)


def word_at(data, offset, width=4):
    return int.from_bytes(data[offset:offset+width], "little")


def image_word(image, address, width=4):
    return word_at(image, address-BASE, width)


def f32(value):
    return unpack("<f", pack("<f", value))[0]


def radius_distance(dx, dy):
    # Round the square root to nearest-even binary64 using integer midpoints.
    square = dx*dx + dy*dy
    if square == 0:
        return 0
    exponent = (square.bit_length() - 1)//2
    scaled = square << (2*(52-exponent))
    mantissa = isqrt(scaled)
    cmp = 4*scaled - (2*mantissa+1)**2
    mantissa += cmp > 0 or (cmp == 0 and mantissa % 2 == 1)
    magnitude = unpack("<d", pack("<Q", ((exponent+1022)<<52)+mantissa))[0]
    return int(f32(f32(magnitude)+0.5)) & 65535


@dataclass(frozen=True)
class Case:
    label: str = "base"
    source: str = "direct"
    low: int = 7
    high: int = 0
    seed: tuple = (120, 420)
    anchor: tuple = (810, 790)
    compare: tuple = (91, 500)
    history: tuple = (370, 380)
    raw_weight: int = 27
    history_weight: int = 43
    floor: int = 13
    scale: int = 83
    age: int = 30
    minimum: int = 12
    pivot: int = 20
    quantity: int = 31
    quantity_limit: int = 0
    max_weight: int = 230
    radius: int = 125
    gated: bool = False
    grid_reference: int = 100
    grid_sample: int = 330
    gradient: int = 1
    selected_cells: int = 5
    initial_grid_weight: int = 18
    selected_grid_weight: int = 71
    normalized_sum: int = 0x200
    input_sum: int = 0x200
    fallback: int = 32
    low_clip: tuple = (255, 0, 255)
    high_clip: tuple = (255, 0, 255)
    decoy_fill: int = 0xA6


def limit(case, current, weight):
    x, y = unpack_pair(current)
    route = reason = 0
    distance = None
    divisions = []
    writes = [(META+0x33, 1, 0)]
    if abs(signed(y-case.compare[1], 16)) > 1024:
        reason = 5
    elif case.age < case.minimum:
        reason = 4
    elif case.quantity > (case.quantity_limit or 256):
        reason = 2
    elif weight > case.max_weight:
        reason = 1
    elif case.gated:
        reason = 3
    else:
        route = 2 if case.age < case.pivot else 3
        hx, hy = case.history
        cx, cy = ((x+hx)//2, (y+hy)//2) if route == 2 else (hx, hy)
        dx, dy = cx-x, cy-y
        distance = radius_distance(dx, dy)
        if distance > case.radius:
            def project(axis, delta):
                numerator = signed(case.radius*delta)
                bias = distance//2 if numerator >= 0 else -(distance//2)
                biased = signed(numerator+bias)
                q = abs(biased)//distance
                divisions.append((numerator & MASK, distance))
                return (axis + (-q if biased < 0 else q)) & 65535
            cy = project(y, dy)
            cx = project(x, dx)
        current = pair((cx, cy))
        writes.extend(((META+0x33, 1, route), (META+0x38, 4, pair(case.history)),
                       (META+0x36, 2, case.age)))
    writes.extend(((DEST+0x2F3, 1, route+16*reason), (META+0x34, 1, reason)))
    return current, route, reason, distance, divisions, writes


def clip_coordinate(value, settings):
    upper_x, lower_y, upper_y = (n*256 for n in settings)
    x, y = unpack_pair(value)
    # The upper comparison takes precedence over the lower comparison.
    return pair((min(x, upper_x), upper_y if y > upper_y else max(y, lower_y)))


def cell_sample(case, i):
    return case.grid_sample + (i*37 % 99)*case.gradient


@lru_cache(maxsize=256)
def q16_factor(fraction):
    """Round 65536 * 2**(fraction/256) using exact integer comparisons."""
    power = 1 << (4096 + fraction)
    lower, upper = 65536, 131072
    while upper - lower > 1:
        middle = (lower + upper) // 2
        if middle**256 <= power:
            lower = middle
        else:
            upper = middle
    midpoint_power = (2*lower + 1)**256
    return lower + (midpoint_power < (power << 256) or
                    (midpoint_power == (power << 256) and lower % 2 == 1))


def grid_gain(delta):
    if delta >= 4096:
        return 0
    if delta <= -4096:
        return MASK
    shift, fraction = divmod(abs(delta), 256)
    factor = q16_factor(fraction)
    if delta <= 0:
        return factor << shift
    reciprocal = (1 << 31) // (factor // 2)
    return max(1, reciprocal >> shift)


def predict(case):
    conditional = case.source == "conditional"
    reference = case.grid_reference
    delta = signed(case.input_sum-case.normalized_sum, 16)
    scale = grid_gain(delta)
    transformed = min(65535, ((reference*scale) >> 16) & MASK)
    residuals = [max(0, cell_sample(case, i)-transformed) for i in range(99)]
    scores = [((100*n + (n+transformed)//2)//(n+transformed))
              if n+transformed else case.fallback for n in residuals]
    rank = sorted(range(99), key=residuals.__getitem__, reverse=True)
    top = set(rank[:case.selected_cells])
    if 0 < case.selected_cells < 99:
        assert residuals[rank[case.selected_cells-1]] != residuals[rank[case.selected_cells]]
    grid_weights = [case.selected_grid_weight if i in top else case.initial_grid_weight
                    for i in range(99)]
    denominator = sum(grid_weights)
    assert denominator > 0
    grid_score = 100-(sum(n*w for n,w in zip(scores,grid_weights,strict=True))
                      + denominator//2)//denominator
    mix_weight = case.raw_weight
    if case.low == 7:
        mix_weight = ((case.raw_weight*case.history_weight
                      + grid_score*((100-case.history_weight) & 255))
                      // (case.history_weight+((100-case.history_weight)&255))) & 255
    reduced = max(0, mix_weight-(case.floor if 1 <= case.floor <= 100 else 0))
    weight = (reduced*case.scale//100 if 1 <= case.scale <= 100 else reduced)
    # One admitted geometry arm uses the pre-existing color pair. The other
    # retains the two supplied coordinates through the original bypass.
    a = pair(case.seed)
    b = pair(case.anchor)
    if conditional and not case.gated:
        a = b = pair(case.seed)
    a, b = [clip_coordinate(n, case.high_clip if conditional else case.low_clip) for n in (a,b)]
    capped = min(weight, 100)
    current = pair(tuple((p*capped+q*(100-capped))//100
                         for p,q in zip(unpack_pair(a),unpack_pair(b),strict=True)))
    result, route, reason, distance, divisions, limit_writes = limit(case, current, weight)
    nibbles = (0x937511DB, 0xB2406E29)
    def append_nibble(pair_words, n):
        lo, hi = pair_words
        return ((lo<<4 | n) & MASK, (hi<<4 | lo>>28) & MASK)
    trace = append_nibble(nibbles, 6)
    writes = [(TRACE_SOURCE+0x20, 4, trace[1]), (TRACE_SOURCE+0x1C, 4, trace[0])]
    if case.low == 7:
        for i, n in enumerate(residuals):
            writes.extend(((GRID+0x254+i*2, 2, transformed), (GRID+0x18E+i*2, 2, n)))
        low_count = sum(cell_sample(case, i)-transformed < 1 for i in range(99))
        writes.extend(((COUNT+1, 1, low_count), (DEST+0x30C, 1, case.selected_cells),
                       (META+0x32, 1, case.selected_cells), (META+0x2D, 1, grid_score)))
    writes.extend(((WEIGHT_OUT+0x538, 2, case.normalized_sum), (WEIGHT_OUT+0x53A, 2, case.input_sum),
                   (WEIGHT_OUT+0x53C, 1, 74),
                   (WEIGHT_OUT+0x53D, 1, grid_score if case.low == 7 else 189),
                   (DEST+0x2F2, 1, weight), (DEST+0x30A, 2, 0x354A)))
    if conditional:
        trace = append_nibble(trace, 4)
        writes.extend(((TRACE_SOURCE+0x20, 4, trace[1]), (TRACE_SOURCE+0x1C, 4, trace[0])))
    # Both profiles use calibration-selected plain coordinates at callback return.
    writes.extend(((CALLBACK_OUT+0x2F8, 2, case.anchor[0]),
                   (CALLBACK_OUT+0x2FA, 2, case.anchor[1])))
    writes.extend((CALLBACK_OUT+off,1,n) for off,n in
                  zip(range(0x2EC,0x2F2),(0,17,19,23,29,0),strict=True))
    writes.extend(((DEST+0x2FC, 4, a), (DEST+0x300, 4, pair(case.anchor)),
                   (DEST+0x2F8, 4, b), (META+0x10, 4, a), (META+0x14, 4, b)))
    writes.extend(limit_writes)
    writes.extend(((SEED+4, 4, result), (COLOR+0x18, 4, result), (META+0xC, 4, result)))
    return dict(result=result, current=current, weight=weight, mix_weight=mix_weight, gain=scale,
                grid_score=grid_score, transformed=transformed, residuals=residuals,
                producer_pairs=(a,b), distance=distance, divisions=divisions,
                route=route, reason=reason, writes=writes)


def stage(case):
    data = bytearray([case.decoy_fill]*DATA_SIZE)
    overlay = {}
    conditional = case.source == "conditional"
    def put(address, fmt, *values):
        raw = pack("<"+fmt, *values)
        offset = address-START
        data[offset:offset+len(raw)] = raw
    for address, fmt, values in (
        (ROOT, "IIIIIIII", (FLAGS,HIST,SAMPLES,0,0,CALLBACK_CELL,0,TRACE_SOURCE)),
        (DESC, "IIIIIIIIIII", (CELLS,WEIGHT_CELL,META,COLOR,0,0,GRID,0,0,SEED,COUNT)),
        (CELLS, "I", (DEST,)), (WEIGHT_CELL, "I", (WEIGHT_OUT,)),
        (CALLBACK_CELL, "I", (CALLBACK_OUT,)),
        (TRACE_SOURCE+0x1C, "II", (0x937511DB,0xB2406E29)),
        (SEED, "I", (pair(case.compare),)),
        (SEED+8, "I", (pair(case.seed),)), (SEED+0xC, "BB", (case.raw_weight,case.history_weight)),
        (COLOR+0xC, "I", (pair(case.seed),)),
        (META+0x2C, "BB", (74,189)),
        (GRID+0x3E8, "B", (1,)),
        (HIST+0x14C, "HHH", (*case.history,case.age)),
        (HIST+0x244, "H", (case.quantity,)),
        (HIST+0x248, "H", (1 if case.gated else 0,)),
        (HIST+3, "B", (1 if conditional else 0,)),
        (FLAGS+1, "BBB", (1 if conditional else 0,0,0)),
        (FLAGS+0x17, "B", (26 if case.gated else 0,)),
        (FLAGS+0x1E, "B", (0,)), (FLAGS+0x93, "B", (0,)), (FLAGS+0xC2, "B", (1,)),
        (FLAGS+0xCC, "B", (1 if conditional else 0,)), (FLAGS+0xF6, "B", (0,)),
        (FLAGS+0x1D0, "H", (0,)), (FLAGS+0x1EE, "H", (0x354A,)),
        (FLAGS+0x1F8, "7B", (0,0,17,19,23,29,0)),
    ):
        put(address, fmt, *values)
    for i in range(4):
        put(FLAGS+0x1CC+2*i, "H", case.input_sum if i == 0 else 0)
        put(GRID+0x3E0+2*i, "H", case.normalized_sum if i == 0 else 0)
    for i in range(99):
        put(GRID+0x31A+2*i, "H", case.grid_reference)
        put(SAMPLES+0xA76+8*i, "H", cell_sample(case, i))
    for off, fmt, values in (
        (0,"B",(0 if case.gated else 1,)), (0x980,"BBB",case.high_clip),
        (0x984,"BBB",case.low_clip), (0x9C0,"BBB",(case.low+16*case.high,3,0)),
        (0x9C4,"B",(0,)), (0x9FE,"BB",(1,case.fallback)),
        (0xA18,"HH",case.anchor), (0xA30,"HHBBH",(case.minimum,case.pivot,
                                             case.max_weight,case.quantity_limit,case.radius)),
        (0xA43,"BBBB",(case.selected_cells,case.selected_grid_weight,
                         case.initial_grid_weight,case.fallback)),
        (0xA48,"BB",((7,31) if case.gated else (case.scale,case.floor))),
        (0xA54,"BB",((case.scale,case.floor) if case.gated else (7,31))),
    ):
        overlay[PARAM+off] = pack("<"+fmt, *values)
    overlay[PROFILE+2] = b"\x01"
    return data,overlay


def cases():
    # Calibrations are explicit overlays. The two selectors are rotated
    # through all three supported high nibbles.
    shapes = [
        {},
        dict(age=19, radius=65535),
        dict(age=20, radius=0),
        dict(age=11),
        dict(quantity=257),
        dict(quantity=256),
        dict(quantity=31, quantity_limit=30),
        dict(quantity=30, quantity_limit=30),
        dict(max_weight=0),
        dict(gated=True),
        dict(gated=True, max_weight=0),
        dict(gated=True, max_weight=0, quantity=257, age=11, compare=(91,2500)),
        dict(compare=(701,65500), anchor=(13,85), seed=(29,61)),
        dict(raw_weight=0, history_weight=0, floor=0, scale=0),
        dict(raw_weight=100, history_weight=100, floor=100, scale=100),
        dict(raw_weight=255, history_weight=255, floor=101, scale=101),
        dict(raw_weight=101, history_weight=101, floor=0, scale=0),
        dict(raw_weight=72, history_weight=50, scale=47, floor=0),
        dict(raw_weight=72, history_weight=50, scale=47, floor=71),
        dict(raw_weight=72, history_weight=50, scale=47, floor=72),
        dict(low_clip=(1,3,7), high_clip=(2,4,8)),
        dict(low_clip=(5,4,2), high_clip=(5,4,2), anchor=(900,1400)),
        dict(grid_reference=100, grid_sample=330, gradient=0, selected_cells=0),
        dict(grid_reference=0, grid_sample=0, gradient=0, selected_cells=0),
        dict(grid_reference=60, grid_sample=0, gradient=1, selected_cells=2),
        dict(grid_reference=125, grid_sample=390, gradient=5, selected_cells=99),
        dict(grid_reference=213, grid_sample=600, gradient=4, selected_cells=31,
             normalized_sum=0x500, input_sum=0x400),
        dict(grid_reference=810, grid_sample=320, gradient=2, selected_cells=4,
             normalized_sum=0x100, input_sum=0x1100),
    ]
    edges = [((0,0),(0,0),0), ((1000,1000),(1003,1004),4),
             ((1000,1000),(1003,1004),5), ((500,2450),(0,0),2500),
             ((65535,443),(0,0),2), ((0,0),(65535,0),65534),
             ((0,0),(65535,0),32769), ((65535,0),(0,0),32769),
             ((0,0),(65534,0),32769), ((65534,0),(0,0),32769)]
    for current, hist, radius in edges:
        shapes.append(dict(seed=current, anchor=current, compare=current, history=hist,
                           low_clip=(255,0,255), high_clip=(255,0,255), radius=radius))
    # Clipping uses byte times 256 and cannot supply X=65535. Keep the wide
    # directed wraps via the historical candidate instead.
    for i, shape in enumerate(shapes):
        for low, high, source, fill in product((7,2), (0,1,2), ("conditional","direct"), (0xA6,0x59)):
            yield replace(Case(), label=f"shape-{i:02}", source=source,
                          low=low, high=high, decoy_fill=fill, **shape)
    for i, shape in enumerate(shapes):
        for low in (7,2):
            yield replace(Case(), label=f"wrapper-{i:02}", source="wrapper",
                          low=low, high=i%3, **shape)
    # Sweep every fractional table entry in both directions. The positive
    # and negative shifts collectively cover each admitted integral part.
    for sign, fraction in product((-1,1), range(256)):
        delta = sign * (256*(fraction%16) + fraction)
        yield replace(Case(), label=f"gain-{sign}-{fraction}", source=tuple(CALLERS)[fraction%3],
                      input_sum=8192+delta, normalized_sum=8192, selected_cells=0,
                      grid_reference=3571, grid_sample=12001, high=fraction%3)
    for delta in (-32768,-4097,-4096,-4095,-257,-256,-255,-1,0,1,255,256,257,4095,4096,4097,32767):
        for source in CALLERS:
            yield replace(Case(), label=f"gain-edge-{delta}", source=source,
                          input_sum=32768+delta, normalized_sum=32768, selected_cells=0)
    for source, low in product(CALLERS, (2,7)):
        yield replace(Case(), label="minimum-age", source=source, low=low, age=12, radius=5)
        yield replace(Case(), label="weight-100", source=source, low=low, raw_weight=100,
                      history_weight=100, floor=0, scale=100)


class Replay:
    def __init__(self, image, observed, gain_pages):
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        self.observed = observed
        self.local = {low: set() for low in STRATEGIES}
        self.visited = set()
        self.instruction_count = 0
        self.calls = Counter()
        for page in sorted(CODE_PAGES | DATA_PAGES | gain_pages):
            vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in CODE_PAGES else 0))
            chunk = image[page-BASE:page-BASE+4096]
            assert chunk
            vm.mem_write(page, chunk.ljust(4096, b"\0"))
        vm.mem_map(START, DATA_SIZE, u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(STACK, 4096, u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        vm.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xF<<20)
        vm.reg_write(arm.UC_ARM_REG_FPEXC, 1<<30)
        if observed:
            vm.hook_add(u.UC_HOOK_CODE, self.observe_code)
            vm.hook_add(u.UC_HOOK_MEM_WRITE, self.observe_memory)

    def args(self):
        return tuple(self.vm.reg_read(r) for r in R[:4])

    def observe_code(self, vm, pc, width, _):
        self.visited.add(pc)
        self.instruction_count += 1
        case, exp = self.case, self.expected
        _, native, end, _, limiter_call = STRATEGIES[case.low]
        if native <= pc < end:
            self.local[case.low].add(pc)
        if pc == 0x63AF5E1E:
            assert case.low == 7 and self.args()[0] == exp["gain"]
        elif pc == LIMITER:
            assert self.args() == (exp["current"], pair(case.compare), exp["weight"], ROOT), case
            assert vm.reg_read(LR) == (limiter_call+4)|1
            assert word_at(vm.mem_read(vm.reg_read(SP_REG),4),0) == DESC
        elif pc == 0x63D9632A:
            assert self.args()[0] == exp["result"]
        elif pc == 0x63D96328:
            assert self.args()[:2] == (ROOT,DESC)
            assert self.args()[3] == native|1
        elif pc == native:
            assert self.args()[:2] == (ROOT,DESC)
            assert vm.reg_read(LR) == 0x63D9632B
        elif pc == 0x63D961BC:
            assert case.low == 7
            assert self.args() == (case.raw_weight, exp["grid_score"],
                                   (100-case.history_weight)&255, case.history_weight)
        elif pc == 0x63AF5A24:
            assert self.args()[:3] == (exp["mix_weight"], ROOT, DESC)
        elif pc == 0x63AF6852:
            assert vm.reg_read(R[3]) == CALLBACK_SLOT
        elif pc == 0x63AF6858:
            assert vm.reg_read(R[3]) == 0x63AF6BF5
        elif pc == 0x63AF6BF4:
            assert vm.reg_read(LR) == 0x63AF685B and self.args()[0] == ROOT
        elif pc == 0x63AF6714:
            assert self.args()[:3] == (*exp["producer_pairs"],exp["weight"]), (case, tuple(map(hex,self.args())), exp["producer_pairs"], exp["weight"], self.stores[-20:])
        elif pc == 0x63AF6DDE:
            assert vm.reg_read(R[11]) == exp["distance"]
        elif pc == 0x63D96516:
            self.divisions.append(self.args()[:2])
        elif pc == 0x63AD6A94:
            raise AssertionError("Unexpected branch outside the positive fixture scope")
        if pc in (0x63D9630C,0x63AF6408,0x63D96328,native,0x63AF6BF4,
                  0x63AF5DF0,0x63D961BC,0x63AF5A24,0x63AF6714,LIMITER,
                  limiter_call+4,0x63D9632A,0x63D96334,0x63D96338):
            self.events.append(pc)

    def observe_memory(self, vm, _kind, addr, size, value, _):
        if SP-0x740 <= addr < addr+size <= SP:
            return
        pc = vm.reg_read(PC)
        assert START <= addr < addr+size <= START+DATA_SIZE, (hex(pc),hex(addr),size)
        if GRID+2 <= addr < addr+size <= GRID+0x18E:
            assert self.case.low == 7
            if pc in (0x63AF5BF8,0x63AF5BFC,0x63AF5C28):
                self.rank_init.append((addr,size,value))
            else:
                assert pc & ~4095 in (0x63D96000,0x63AB8000), (hex(pc),hex(addr),size)
                self.sort_writes += 1
            return
        self.stores.append((addr,size,value % (1<<(8*size))))

    def run(self, case, prediction):
        self.case, self.expected = case, prediction
        start, _, stop = CALLERS[case.source]
        vm = self.vm
        data, overlay = stage(case)
        vm.mem_write(START, bytes(data))
        stack = bytes([case.decoy_fill ^ 0xFF])*4096
        vm.mem_write(STACK, stack)
        for address, blob in overlay.items():
            vm.mem_write(address, blob)
        saved = [0x8230A500+i for i in range(13)]
        saved[4], saved[6] = ROOT, DESC
        if case.source == "wrapper":
            saved[0], saved[1] = ROOT, DESC
        for reg, value in zip(R,saved,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(LR, 0x8AB6EB19)
        vm.reg_write(SP_REG,SP)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        self.events,self.stores,self.rank_init,self.divisions = [],[],[],[]
        self.sort_writes = 0
        try:
            vm.emu_start(start|1,stop,count=MAX_INSNS)
        except u.UcError as error:
            raise RuntimeError(f"{case.label} {case.source} selector {case.low}/{case.high}: "
                               f"PC={vm.reg_read(PC):#x}, SP={vm.reg_read(SP_REG):#x}, "
                               f"LR={vm.reg_read(LR):#x}, args={tuple(map(hex,self.args()))}; {error}") from error
        assert vm.reg_read(PC)==stop, ("instruction budget or stop",hex(vm.reg_read(PC)),case)
        assert vm.reg_read(R[0])==prediction["result"], (hex(vm.reg_read(R[0])),prediction,case)
        expected_saved = saved[4:12]
        if case.source == "wrapper":
            expected_saved[:2] = [DESC, ROOT]
        assert vm.reg_read(SP_REG)==SP and [vm.reg_read(r) for r in R[4:12]]==expected_saved
        assert vm.mem_read(STACK,0xC0)==stack[:0xC0] and vm.mem_read(SP,0x800)==stack[0x800:]
        assert all(vm.mem_read(addr,len(blob))==blob for addr,blob in overlay.items())
        observed = bytes(vm.mem_read(START,DATA_SIZE))
        order = []
        if case.low == 7:
            # Sort stability is irrelevant where a tied rank has the same
            # weight. Check the exact grid values and coordinate permutation.
            last = 65536
            for i in range(99):
                n,row,col = unpack("<HBB",observed[GRID+2-START+4*i:GRID+6-START+4*i])
                assert row < 9 and col < 11
                index = row*11+col
                assert n == prediction["residuals"][index] and n <= last
                order.append(index)
                last = n
            assert set(order)==set(range(99))
            data[GRID+2-START:GRID+0x18E-START] = observed[GRID+2-START:GRID+0x18E-START]
        for addr,size,value in prediction["writes"]:
            data[addr-START:addr-START+size] = value.to_bytes(size,"little")
        assert observed==data, [(hex(START+i),v,data[i]) for i,v in enumerate(observed) if v!=data[i]][:24]
        if self.observed:
            _, native, _, _, limiter_call = STRATEGIES[case.low]
            producer = [0x63AF5DF0,0x63D961BC] if case.low==7 else []
            expected_events = [0x63D9630C,0x63AF6408,0x63D96328,native,*producer,
                               0x63AF5A24,0x63AF6BF4,0x63AF6714,LIMITER,
                               limiter_call+4,0x63D9632A,0x63D96334,0x63D96338]
            assert self.events==expected_events, tuple(map(hex,self.events))
            assert self.stores==prediction["writes"], (case,self.stores,prediction["writes"])
            assert self.divisions==prediction["divisions"]
            if case.low==7:
                init = [(GRID+2+4*i+offset,size,value)
                        for i,n in enumerate(prediction["residuals"])
                        for offset,size,value in ((2,1,i//11),(3,1,i%11),(0,2,n))]
                assert self.rank_init==init and self.sort_writes>0
            self.calls.update(self.events)
        return dict(stop=hex(stop), result=prediction["result"], reason=prediction["reason"],
                    route=prediction["route"], weight=prediction["weight"],
                    distance=prediction["distance"], limited=bool(prediction["divisions"]),
                    current=prediction["current"], mix_weight=prediction["mix_weight"],
                    seed_coordinates=prediction["producer_pairs"],
                    grid_score=prediction["grid_score"] if case.low==7 else None,
                    output_sha256=sha256(observed).hexdigest(),
                    grid_order_sha256=sha256(bytes(order)).hexdigest() if order else None)


def identity(image,index):
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical = verify_index(index)
    binding = [(address,image_word(image,address)) for address in
               (GOT_PARAMS,GOT_PROFILE,GOT_CALLBACK,CALLBACK_SLOT)]
    assert [value for _,value in binding] == [PARAM,PROFILE,CALLBACK_SLOT,0x63AF6BF5]
    assert [image_word(image,PARAM+n,1) for n in (0x9C0,0x9C1,0x9C4)] == [0,0,0]
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instructions(start,end):
        return list(md.disasm(image[start-BASE:end-BASE],start))
    rows = {}
    local = {}
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro",uri=True) as db:
        for lo, (key,native,end,size,site) in STRATEGIES.items():
            assert db.execute("select va,size,region,origins from function where va in (?,?)",
                              (key,native)).fetchall()==[(key,size,"code","prologue")]
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(key,LIMITER,"bl")]
            assert not db.execute("select site_va from call_edge where callee_va in (?,?)",
                                  (key,native)).fetchall()
            pcs = instructions(native,end)
            assert pcs[0].mnemonic=="ldr" and pcs[0].op_str=="r3, [r1, #0x24]"
            assert pcs[-1].address+pcs[-1].size==end and pcs[-1].mnemonic=="pop"
            local[lo] = {i.address for i in pcs}
            add_site = 0x63AF648E if lo==7 else 0x63AF6452
            literal_site = add_site-2
            opcode = image_word(image,literal_site,2)
            assert opcode>>11==9
            literal = ((literal_site+4)&~3)+(opcode&255)*4
            assert (image_word(image,literal)+add_site+4)&MASK==native|1
            rows[lo] = dict(key=hex(key),native=hex(native),end=hex(end),indexed_size=size,
                            native_sha256=sha256(image[native-BASE:end-BASE]).hexdigest(),
                            indexed_sha256=sha256(image[key-BASE:end-BASE]).hexdigest(),
                            pc_count=len(pcs), limiter_call=hex(site),
                            selector_add=hex(add_site), selector_literal=hex(literal))
        for _, site, _ in CALLERS.values():
            assert db.execute("select callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(0x63D9630C,"bl")]
    assert [(i.mnemonic,i.op_str) for i in instructions(0x63D96328,0x63D9632A)]==[("blx","r3")]
    return logical,rows,local,[(hex(address),hex(value)) for address,value in binding]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("corrected_index",type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions must be enabled")
    image = args.image.read_bytes()
    logical, rows, local, binding = identity(image,args.corrected_index)
    coverage = {low: set() for low in STRATEGIES}
    calls = Counter()
    visited = set()
    reports = []
    max_observed_instructions = 0
    outcomes = {str(lo):Counter() for lo in STRATEGIES}
    # Resolve the original gain table from its packaged GOT entry.
    gain_slot = 0x6394022A+4+image_word(image,0x6394027C)+image_word(image,0x63940280)
    gain_table = image_word(image,gain_slot)
    assert BASE <= gain_table and gain_table+256*4 <= BASE+len(image)
    assert all(65536+image_word(image,gain_table+4*i,2)==q16_factor(i) for i in range(256))
    gain_pages = {gain_slot & ~4095, gain_table & ~4095}
    for case in cases():
        prediction = predict(case)
        # Start each case from a fresh translation cache. Use only instruction
        # and write hooks. A read-hook sweep perturbed Thumb IT execution in
        # the weight helper, unlike observer-free and code/write controls.
        observed = Replay(image,True,gain_pages)
        control = Replay(image,False,gain_pages)
        a = observed.run(case,prediction)
        b = control.run(case,prediction)
        assert a==b
        for low, starts in observed.local.items():
            coverage[low].update(starts)
        calls.update(observed.calls)
        visited.update(observed.visited)
        max_observed_instructions = max(max_observed_instructions, observed.instruction_count)
        outcomes[str(case.low)][f"route-{a['route']}/reason-{a['reason']}"] += 1
        reports.append(dict(case=asdict(case),checks=a))
    assert local == coverage, {k:sorted(local[k]-coverage[k]) for k in local}
    assert all(len(counts)==7 for counts in outcomes.values()), outcomes
    result = dict(image_sha256=IMAGE_SHA256,index_sha256=logical,rows=rows,
                  unicorn=u.__version__,capstone=capstone.__version__,
                  start_base=hex(BASE),stop_policy=dict(max_insns=MAX_INSNS,
                      callers={k:list(map(hex,v)) for k,v in CALLERS.items()}),
                  packaged_binding=binding,gain_table=hex(gain_table),
                  cases_per_profile=len(reports), profiles=["observed","hook-free"],
                  outcomes=outcomes, stock_entry_counts={hex(k):v for k,v in sorted(calls.items())},
                  max_observed_instructions=max_observed_instructions,
                  observed_total_instruction_starts=len(visited),
                  visited_native_starts={k:[hex(a) for a in sorted(v)] for k,v in local.items()},
                  receipt_cases=reports)
    print(json.dumps(result, indent=2,sort_keys=True))


if __name__=="__main__":
    main()
```
