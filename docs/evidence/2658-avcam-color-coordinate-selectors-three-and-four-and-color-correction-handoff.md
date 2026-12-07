# E2658 — Color-coordinate selectors 3 and 4 through publication and the color correction handoff

Selectors 3 and 4 install the same odd pointer `0x63d9640d` in the [E2613](2613-avcam-packed-color-strategy-record-selection.md) strategy record. The original `BLX r3` at `0x63d96328` enters at `0x63d9640c`. Its first move saves the incoming source pointer before the indexed push at `0x63d9640e`. The seven native instructions end immediately before `0x63d9641e`. The corrected index's 18-byte extent begins two bytes after the native entry and includes the first halfword of the next strategy. The wrapper supplies a byte at its own stack pointer plus seven to the stock child at `0x63d963c6`. The child fills it with the effective weight and returns a packed pair of coordinates. The wrapper preserves that return in `r0`.

For the staged ordinary color mode, the weight source is the score from the 99-cell reference and residual grid. [E2657](2657-avcam-photographic-color-coordinate-strategies-through-limiter-and-publication.md) gives the gain equations, reciprocal rounding and sorted-cell calculation. The active calibration bank subtracts an enabled floor, clamps at zero, and applies an enabled integer percentage scale. Each byte value in 1–100 enables its corresponding operation. The first mix operand originates at the seed record’s +8 word. The second originates at the stock callback’s return. Both pass through the selected geometry and clipping operations. After their component clamps, each result lane is the integer quotient of `a*w + b*(100-w)` divided by 100 for effective weight `w` capped at 100. With inputs (120, 420) and (810, 790), the third caller returns (465, 605) at weight 50 for all six tested selector bytes. At baseline the conditional producer returns `0x01a40078` and the direct producer returns `0x02f102e5`. Three ordered word stores at `0x63d9632c`, `0x63d96330` and `0x63d96334` publish the return to disjoint records.

Two prepared caller windows begin at `0x63d8ed84` and `0x63d8edd6`. They run continuously through strategy selection, return and publication, then through the native bridge at `0x63d972b4`. Its staged mode reads a separate source pair at color record `+0x14`. For the tested in-range coordinates, ascending input knots and positive ordinates in either order, with the biased product fitting a signed word, the bridge adds half the knot span to the signed product, then divides toward zero. It takes the reciprocal gain from the resulting positive value and caps it at 65535. With descending ordinates of 600 to 100 and 800 to 300 and coordinate (105, 205), the first gain pair is (3495, 2621). The endpoint and reciprocal-cap controls also check the ordered stores. Both baseline windows publish `0x026b020a` there and reproduce four gain vectors. The conditional caller tail-branches to the color correction dispatcher at `0x63d8edb0`. The direct caller reaches it by BL at `0x63d8edec`. The verifier checks the argument registers, stack and link register on each route. A separate control starts at the third caller's prologue at `0x63d9633a`, checks its saved frame, runs the BL at `0x63d96340` and checks the packed return and the same three stores at the continuation `0x63d96344`.

Of 630 continuous cases per extraction and observation profile, 606 reach `0x63ad2332` inside the dispatcher's second child and 24 alternate-geometry cases stop on arrival at the dispatcher. Its first child returns 1 for the conditional fixture and 255 for the direct fixture. The second child reads another staged pair of coordinates. At the baseline, the two Q8 factors are 139 and 14, the three weights are (106, 150, 0), and the eight stack halfwords are (−3, 5, −7, 11, 0, 17, 19, 23). For the selected factory row the three packaged vectors are all zero. These outputs verify the common per-lane correction under that condition. [E2660](2660-avcam-color-coefficient-vectors-q8-blends-and-sample-corrections.md) verifies the coefficient arithmetic and correction reader with distinct staged vectors. The subsequent color correction calls and the full dispatcher return remain open.

Each extraction reproduced the original 360 case records byte for byte. The expanded matrix exercises every effective grid weight from 0 to 100 for each selector and directed differences on both sides of the signed gain cutoffs. The instruction-and-write profile checks numerical arguments, the seven instruction starts, weight byte, ordered writes and native return. Fresh hook-free runs check complete fixture outputs. Twelve additional hook-free runs stop and resume at native return PCs to read the registers directly. The third caller contributes 42 more cases per profile with the original frame and a separate coordinate oracle. Together the two programs verify 672 cases per extraction in each observation profile. The longest continuous run took 96,030 instructions under the 160,000 cap. Initial setup attempts exposed an indexed-extent and body-hash mismatch, missing literal pages and an unstaged neutral halfword. The final programs pin both image and corrected index, distinguish the two extents and supply the recorded input fields.

The selectors, disjoint records, calibration and output buffers are staged. Live acquisition, physical color-space attribution and the rest of the original callers remain open. The ownership audit at `3f861ca7`, `72a561c6`, `9086346a` and `b815f002` finds the [E7038](7038-avcam-linked-scale-engine-v6-3state-osal.md) DECOMPILED row at `0x63d9640e` and the [E7036](7036-avcam-linked-scale-engine-v5-and-s9r-sync.md) DECOMPILED row at `0x63d8fec6`. Only the former advances to SPEC_READY. The stock selector, shared arithmetic, bridge and the two earlier E2657 strategies retain their existing credit.

## Reproduction

Save `color_strategy.py` from [E2657](2657-avcam-photographic-color-coordinate-strategies-through-limiter-and-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in coordinate_dispatch coordinate_wrapper; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `coordinate_dispatch.py` | `f9f189ac86dd194284fc703220a985a52fa4020126fe48f5e82b6394d6de9ccb` |
| `coordinate_wrapper.py` | `0a3161586b978d7eb87a059298a8782fc840b753a4d7dd4013a1fab10ce4b59a` |

## coordinate_dispatch.py

```python
"""Verify stock selectors 3 and 4 and the bounded CC continuation from a single stock image."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import sys
from struct import pack, unpack

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import capstone
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index
from color_strategy import grid_gain, q16_factor

BASE = 0x635C6000
PARAM, PROFILE = 0x643349B8, 0x64338060
GOT_PARAMS, GOT_PROFILE, GOT_CALLBACK, CALLBACK_SLOT = (
    0x645A3CB4, 0x645A5C48, 0x645AB9F4, 0x645611F0,
)
KEY, NATIVE, END, SIZE = 0x63D9640E, 0x63D9640C, 0x63D9641E, 18
SELECTOR_ADD = {3: 0x63AF645E, 4: 0x63AF646A}
CALLERS = {"conditional": (0x63D8ED84, 0x63D8ED9A, 0x63D8ED9E, 0x63D8EDA2, 0x63D8EDB0),
           "direct": (0x63D8EDD6, 0x63D8EDDA, 0x63D8EDDE, 0x63D8EDE2, 0x63D8EDEC)}
CC_KEY, CC_END = 0x63D8FEC6, 0x63D8FF04
CC_FIRST_RETURN = 0x63D8FED0
CC_SECOND_STOP = 0x63AD2332
CC_FACTORY_VECTOR, CC_ADJUST = 0x63E696A4, 0x6442FB48
CC_LIMITS = {0x400:8000, 0x402:22000, 0x404:22000, 0x406:10000, 0x408:20000,
             0x40A:14000, 0x40C:18000, 0x40E:1500, 0x410:2000, 0x412:100,
             0x606:16000, 0x630:0x4000, 0x632:0x4000}
CC_TUNING, CC_CONFIGURATION = 0x6442D768, 0x643B6360
BRIDGE_STATE, SENSOR_STATE = 0x16005900, 0x16005D00
CODE_PAGES = {
    0x635D9000, 0x635DA000, 0x63940000, 0x63AB4000, 0x63AB8000,
    0x63AC3000, 0x63AC4000, 0x63AF1000, 0x63AF3000, 0x63AF4000,
    0x63AF5000, 0x63AF6000, 0x63C01000, 0x63D8D000, 0x63D8E000, 0x63D8F000,
    0x63D90000, 0x63D91000, 0x63D95000, 0x63D96000, 0x63D97000, 0x63AF8000, 0x63AF9000, 0x63AFA000, 0x63AEC000, 0x63AED000, 0x63D94000,
    0x63AD1000, 0x63AD2000, 0x63AD3000, 0x63AD4000, 0x63AD5000, 0x63D3C000,
}
DATA_PAGES = {x & ~4095 for x in (PARAM, PARAM + 0xA56, PROFILE, GOT_PARAMS,
                                  GOT_PROFILE, GOT_CALLBACK, CALLBACK_SLOT,
                                  0x645A4D08,0x645A6D1C,0x645A7124,CC_TUNING,CC_CONFIGURATION,
                                  CC_FACTORY_VECTOR,CC_ADJUST)}
START = 0x16000000
ROOT, FLAGS, HIST, SAMPLES, TRACE_SOURCE, DESC, CELLS, DEST, WEIGHT_CELL, WEIGHT_OUT, META, COLOR, CALLBACK_CELL, CALLBACK_OUT, GRID, SEED, COUNT = [
    START + offset for offset in (0x100, 0x500, 0x900, 0xD00, 0x1D00, 0x2100,
        0x2500, 0x2900, 0x2D00, 0x3100, 0x3900, 0x3D00, 0x4100, 0x4500,
        0x4900, 0x5100, 0x5500)
]
PARENT = DESC-0x1A0
ROOT_AUX = START+0x200
CC_OUT, CC_STATE, CC_CELL, CC_PUBLICATION = (START+n for n in (0x6100,0x6500,0x6900,0x6A00))
DATA_SIZE = 0x7000
STACK, SP = START + 0x7000, START + 0x7800
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
PC, LR, SP_REG = (arm.UC_ARM_REG_PC, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_SP)
MASK = 0xFFFFFFFF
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


@dataclass(frozen=True)
class Case:
    label: str = "base"
    source: str = "direct"
    low: int = 3
    high: int = 0
    seed: tuple = (120, 420)
    anchor: tuple = (810, 790)
    bridge_coordinates: tuple = (522, 619)
    sensor_id: int = 17
    lut_mode: int = 2
    film_style: int = 0
    cc_coordinates: tuple = (20800, 12345)
    cc_adjustment: tuple = (-3,5,-7,11,0,17,19,23)
    gain_reference: tuple = (840, 990)
    gain_previous: tuple = (731, 925)
    x_line: tuple = (600, 5100, 100, 3100)
    y_line: tuple = (800, 6200, 200, 3200)
    compare: tuple = (91, 500)
    floor: int = 13
    scale: int = 83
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


def clip_coordinate(value, settings):
    upper_x, lower_y, upper_y = (n*256 for n in settings)
    assert lower_y <= upper_y
    x, y = unpack_pair(value)
    return pair((min(x, upper_x), upper_y if y > upper_y else max(y, lower_y)))


def cell_sample(case, i):
    return case.grid_sample + (i*37 % 99)*case.gradient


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
    assert reference > 0 and denominator > 0
    grid_score = 100-(sum(n*w for n,w in zip(scores,grid_weights,strict=True))
                      + denominator//2)//denominator
    mix_weight = grid_score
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
    nibbles = (0x937511DB, 0xB2406E29)
    def append_nibble(pair_words, n):
        lo, hi = pair_words
        return ((lo<<4 | n) & MASK, (hi<<4 | lo>>28) & MASK)
    trace = append_nibble(nibbles, 6)
    writes = [(TRACE_SOURCE+0x20, 4, trace[1]), (TRACE_SOURCE+0x1C, 4, trace[0])]
    for i, n in enumerate(residuals):
        writes.extend(((GRID+0x254+i*2, 2, transformed), (GRID+0x18E+i*2, 2, n)))
    low_count = sum(cell_sample(case, i)-transformed < 1 for i in range(99))
    writes.extend(((COUNT+1, 1, low_count), (DEST+0x30C, 1, case.selected_cells),
                   (META+0x32, 1, case.selected_cells), (META+0x2D, 1, grid_score)))
    writes.extend(((WEIGHT_OUT+0x538, 2, case.normalized_sum), (WEIGHT_OUT+0x53A, 2, case.input_sum),
                   (WEIGHT_OUT+0x53C, 1, 74),
                   (WEIGHT_OUT+0x53D, 1, grid_score),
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
    writes.extend(((SEED+4, 4, current), (COLOR+0x18, 4, current), (META+0xC, 4, current)))
    bridge = pair(case.bridge_coordinates)
    writes.extend(((COLOR+0x54,2,case.bridge_coordinates[0]),
                   (COLOR+0x56,2,case.bridge_coordinates[1])))
    if not conditional:
        writes.extend(((BRIDGE_STATE+2,1,case.sensor_id), (BRIDGE_STATE+1,1,3),
                       (BRIDGE_STATE,1,0)))
    writes.extend(((COLOR+0x58,4,bridge),(COLOR+0x4C,4,bridge),(DEST+0x1D4,4,bridge),
                   (COLOR+0x50,4,bridge),(DEST+0x1D8,4,bridge)))
    if conditional:
        writes.extend(((COLOR+0x8C,4,0),(COLOR+0x50,4,bridge),(DEST+0x1D8,4,bridge)))
    def convert(in_value, line):
        out0,out1,in0,in1 = line
        assert in0 < in1 and in0 <= in_value <= in1
        span = in1-in0
        numerator = (in_value-in0)*(out1-out0) + span//2
        correction = abs(numerator)//span
        output = out0 + (-correction if numerator < 0 else correction)
        assert 1 <= output <= 65535
        return min(65535,(1<<21)//output)

    gain_vectors = [
        tuple(convert(value, line) for value,line in zip(coordinates,
                            (case.x_line,case.y_line),strict=True))
        for coordinates in (case.bridge_coordinates,case.bridge_coordinates,
                            case.gain_reference,case.gain_previous)
    ]
    for offset,(x,y) in zip((0x5C,0x64,0x6C,0x74),gain_vectors,strict=True):
        writes.extend(((COLOR+offset,4,pair((x,256))),(COLOR+offset+4,4,pair((256,y)))))
    writes.append((COLOR+0x90,1,8))
    x,y = gain_vectors[0]
    x_second,y_second = gain_vectors[1]
    writes.extend((DEST+0x35C+2*i,2,v) for i,v in enumerate((x,256,y,x_second,256,y_second)))
    writes.extend((COLOR+0x7C+4*i,4,v) for i,v in
                  enumerate((0x01000100,0x01000100,0x40004000,0x40004000)))
    writes.extend((DEST+0x368+2*i,2,0x4000) for i in range(3))
    cc_return = cc_factors = cc_coefficients = None
    if not case.gated:
        # Scene 5 uses the same mode number and two differently arranged profiles.
        # The conditional caller has the separate history/movie selector set.
        published = (26,30,255,255,case.lut_mode,255,0,2,case.film_style,5 if conditional else 1)
        for offset,value in zip((0,1,2,3,4,5,6,8,9,10),published,strict=True):
            writes.append((CC_OUT+offset,1,value))
            if offset == 9:
                writes.append((CC_OUT+0x6C,1,0))
        writes.append((CC_OUT+7,1,int(conditional)))
        writes.extend((CC_PUBLICATION+0x374+i,1,published[i])
                      for i in range(6))
        writes.extend(((CC_PUBLICATION+0x37B,1,published[6]),
                       (CC_PUBLICATION+0x37A,1,published[7])))
        cc_return = 1 if conditional else 255
        writes.append((CC_STATE+0x26,1,0))
        x,y = case.cc_coordinates
        assert 8000 <= y <= 16000
        nominal_blend = (y-8000)*256//8000
        if y <= 10000:
            weights = (256,0,0)
        elif y <= 14000:
            mid = (y-10000)*256//4000
            weights = (256-mid,mid,0)
        else:
            weights = (0,256,0)
        expected_x = 16384 + ((16384-y)*293+128)//256
        if x > expected_x:
            difference = x-expected_x if y >= 10000 else 100
            maximum = 1500
        else:
            difference = expected_x-x
            maximum = 2000
        cross_blend = (min(max(difference,100),maximum)-100)*256//(maximum-100)
        cc_factors = (nominal_blend,*weights,cross_blend)
        # For selection 30 all three packaged 8-lane vectors start at zero.
        # The same explicitly staged correction is added to each vector.
        cc_coefficients = case.cc_adjustment
        writes.extend(((CC_OUT+0x46,2,nominal_blend),(CC_PUBLICATION+0x388,2,nominal_blend)))
        writes.extend((CC_OUT+0x48+2*i,2,w) for i,w in enumerate(weights))
        writes.extend((CC_PUBLICATION+0x382+2*i,2,w) for i,w in enumerate(weights))
        writes.extend(((CC_OUT+0x4E,2,cross_blend),(CC_PUBLICATION+0x38A,2,cross_blend),
                       (CC_PUBLICATION+0x38C,2,y)))
    return dict(result=current, bridge=bridge, gain_vectors=gain_vectors, grid_gain=scale,
                cc_first_return=cc_return, cc_factors=cc_factors, cc_coefficients=cc_coefficients, weight=weight, grid_score=grid_score, transformed=transformed,
                residuals=residuals, producer_pairs=(a,b), writes=writes)



def stage(case):
    data = bytearray([case.decoy_fill]*DATA_SIZE)
    overlay = {}
    conditional = case.source == "conditional"
    def put(address, fmt, *values):
        raw = pack("<"+fmt, *values)
        offset = address-START
        data[offset:offset+len(raw)] = raw
    for address, fmt, values in (
        (ROOT, "IIIIIIII", (FLAGS,HIST,SAMPLES,ROOT_AUX,0,CALLBACK_CELL,0,TRACE_SOURCE)),
        (DESC, "IIIIIIIIIII", (CELLS,WEIGHT_CELL,META,COLOR,0,0,GRID,0,BRIDGE_STATE,SEED,COUNT)),
        (CELLS, "I", (DEST,)), (WEIGHT_CELL, "I", (WEIGHT_OUT,)),
        (PARENT+0x58, "5I", (CC_CELL,0,0,CC_OUT,CC_STATE)),
        (CC_CELL, "I", (CC_PUBLICATION,)),
        (CC_STATE+0x24, "BBB", (30,255,0)),
        (ROOT_AUX+0x144, "B", (0,)),
        (FLAGS+0x19, "B", (0,)), (FLAGS+0x7C, "I", (0,)), (FLAGS+0xEC, "B", (0,)),
        (HIST+0x29C, "HH", case.cc_coordinates),
        (FLAGS+0x16, "B", (0,)), (FLAGS+0x28, "B", (5,)),
        (FLAGS+0x2E, "B", (0,)), (FLAGS+0x98, "B", (0,)),
        (FLAGS+0xD8, "B", (0,)), (FLAGS+0x162, "B", (0,)),
        (FLAGS+0x166, "B", (0,)), (HIST+5, "B", (0,)),
        (CALLBACK_CELL, "I", (CALLBACK_OUT,)),
        (TRACE_SOURCE+0x1C, "II", (0x937511DB,0xB2406E29)),
        (SEED, "I", (pair(case.compare),)),
        (SEED+8, "I", (pair(case.seed),)),
        (COLOR+0xC, "I", (pair(case.seed),)),
        (COLOR+0x14, "I", (pair(case.bridge_coordinates),)),
        (BRIDGE_STATE, "BBB", (0,3,case.sensor_id)),
        (SENSOR_STATE, "B", (case.sensor_id,)),
        (SENSOR_STATE+0x20, "B", (0,)),
        (HIST, "B", (0,)), (HIST+4, "B", (3,)), (HIST+0xB, "BB", (0,0)),
        (HIST+0x88, "8H", (*case.x_line,*case.y_line)),
        (FLAGS+0x16C, "B", (0,)), (FLAGS+0x43, "B", (1,)), (FLAGS+3, "B", (0,)),
        (FLAGS+0x1B8, "I", (pair(case.gain_reference),)),
        (FLAGS+0x1A8, "I", (pair(case.gain_previous),)),
        (FLAGS+0x1F, "7B", (0,0,0,0,0,0,0)),
        (FLAGS+0x41, "B", (0,)), (FLAGS+0x44, "B", (0,)),
        (FLAGS+0xDE, "B", (0,)),
        (FLAGS+0x42, "B", (0,)), (FLAGS+0x7A, "B", (0,)),
        (FLAGS+0xAC, "I", (0,)), (FLAGS+0xC8, "I", (SENSOR_STATE,)),
        (META+0x2C, "BB", (74,189)),
        (GRID+0x3E8, "B", (1,)),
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
        (0,"B",(0 if case.gated else 1,)), (3,"B",(0,)), (0xB,"B",(0,)), (0x12,"B",(0,)),
        (0x980,"BBB",case.high_clip),
        (0x984,"BBB",case.low_clip), (0x9C0,"BBB",(case.low+16*case.high,3,0)),
        (0x9C4,"B",(0,)), (0x9FE,"BB",(1,case.fallback)),
        (0xA18,"HH",case.anchor),
        (0xA43,"BBBB",(case.selected_cells,case.selected_grid_weight,
                         case.initial_grid_weight,case.fallback)),
        (0xA48,"BB",((7,31) if case.gated else (case.scale,case.floor))),
        (0xA54,"BB",((case.scale,case.floor) if case.gated else (7,31))),
    ):
        overlay[PARAM+off] = pack("<"+fmt, *values)
    overlay.update((PARAM+offset,pack("<H",value)) for offset,value in CC_LIMITS.items())
    overlay[CC_ADJUST+0x30] = pack("<4B4b",*case.cc_adjustment[4:],*case.cc_adjustment[:4])
    overlay[CC_CONFIGURATION+0x3E] = b"\x00"
    overlay[CC_TUNING+0x115] = bytes([case.film_style])
    overlay[CC_TUNING+0x11A] = bytes([case.film_style])
    overlay[CC_TUNING+0x150] = bytes([case.lut_mode])
    overlay[CC_TUNING+0x158] = bytes([case.lut_mode])
    overlay[PROFILE] = b"\x00"
    overlay[PROFILE+2] = b"\x01"
    return data,overlay


def cases():
    # All bounds are ordered and the grid reference and rank denominator are
    # positive. A zero floor or scale byte selects the documented inactive gate.
    shapes = [
        {},
        dict(gated=True, bridge_coordinates=(792, 530), sensor_id=23),
        dict(floor=0, scale=0, lut_mode=0, film_style=1, cc_coordinates=(23000,9000)),
        dict(floor=1, scale=99, lut_mode=1, film_style=2, cc_coordinates=(18500,14900),
             cc_adjustment=(-12,2,-30,17,0,13,22,44)),
        dict(floor=100, scale=100, lut_mode=255, cc_coordinates=(18000,15000)),
        dict(floor=20, scale=47),
        dict(floor=0, scale=100, grid_sample=30, gradient=0, selected_cells=0),
        dict(low_clip=(1,3,7), high_clip=(2,4,8), bridge_coordinates=(1245,1048)),
        dict(low_clip=(5,2,4), high_clip=(5,2,4), anchor=(900,1400)),
        dict(grid_reference=100, grid_sample=330, gradient=0, selected_cells=0),
        dict(grid_reference=6, grid_sample=4, gradient=0, selected_cells=0),
        dict(grid_reference=60, grid_sample=0, gradient=1, selected_cells=2),
        dict(grid_reference=125, grid_sample=390, gradient=5, selected_cells=99),
        dict(grid_reference=213, grid_sample=600, gradient=4, selected_cells=31,
             normalized_sum=0x500, input_sum=0x400),
        dict(grid_reference=810, grid_sample=320, gradient=2, selected_cells=4,
             normalized_sum=0x100, input_sum=0x1100),
    ]
    for i, shape in enumerate(shapes):
        for low, high, source, fill in product(SELECTOR_ADD, (0,1,2), CALLERS, (0xA6,0x59)):
            yield replace(Case(), label=f"shape-{i:02}", source=source,
                          low=low, high=high, decoy_fill=fill, **shape)
    # A uniform 100-unit sample makes the grid score equal its transformed
    # reference. At zero, a positive reference and the zero gain produce it.
    for score, low in product(range(101), SELECTOR_ADD):
        yield replace(Case(), label=f"percentage-{score}", low=low, high=score%3,
                      source="direct", grid_reference=max(1,score), grid_sample=100,
                      input_sum=512 if score else 4608, gradient=0, selected_cells=0,
                      floor=0, scale=100)
    for delta, low, source in product(
            (-4097,-4096,-4095,-257,-127,-1,1,127,255,256,257,4095,4096,4097),
            SELECTOR_ADD, CALLERS):
        yield replace(Case(), label=f"gain-{delta}", low=low, source=source,
                      input_sum=8192+delta, normalized_sum=8192, selected_cells=0)
    for low, source in product(SELECTOR_ADD, CALLERS):
        base = replace(Case(), low=low, source=source, gain_reference=(3100,200),
                       gain_previous=(101,201), bridge_coordinates=(100,3200))
        yield replace(base, label="line-endpoints")
        yield replace(base, label="reciprocal-cap", x_line=(1,32,100,3100),
                      y_line=(31,60,200,3200))
        yield replace(base, label="descending-lines", bridge_coordinates=(105,205),
                      x_line=(600,100,100,3100), y_line=(800,300,200,3200))


class Replay:
    def __init__(self, image, observed, gain_pages):
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        self.observed = observed
        self.local = set()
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

    def args_at_stack_coefficients(self):
        stack = self.vm.reg_read(SP_REG)
        return unpack("<8h",self.vm.mem_read(stack+0xE4,16))

    def observe_code(self, vm, pc, width, _):
        self.visited.add(pc)
        self.instruction_count += 1
        case, exp = self.case, self.expected
        if NATIVE <= pc < END:
            self.local.add(pc)
        if pc == 0x63AF5E1E:
            assert self.args()[0] == exp["grid_gain"]
        elif pc == 0x63D9632A:
            assert self.args()[0] == exp["result"]
        elif pc == 0x63D96328:
            assert self.args()[:2] == (ROOT,DESC)
            assert self.args()[3] == NATIVE|1
        elif pc == NATIVE:
            assert self.args()[:2] == (ROOT,DESC)
            assert vm.reg_read(LR) == 0x63D9632B
        elif pc == 0x63D963C6:
            assert self.args()[:3] == (vm.reg_read(SP_REG)+7,ROOT,DESC)
            assert vm.reg_read(LR) == 0x63D9641D
        elif pc == 0x63AF5A24:
            assert self.args()[:3] == (exp["grid_score"], ROOT, DESC)
        elif pc == 0x63D963E0:
            assert self.args()[0] == exp["result"]
            assert vm.reg_read(R[5]) == SP-0x20-16+7
            assert vm.reg_read(R[6]) == exp["weight"]
        elif pc == 0x63D9641C:
            assert self.args()[0] == exp["result"]
            assert vm.mem_read(vm.reg_read(SP_REG)+7,1)[0] == exp["weight"]
        elif pc == 0x63AF6852:
            assert vm.reg_read(R[3]) == CALLBACK_SLOT
        elif pc == 0x63AF6858:
            assert vm.reg_read(R[3]) == 0x63AF6BF5
        elif pc == 0x63AF6BF4:
            assert vm.reg_read(LR) == 0x63AF685B and self.args()[0] == ROOT
        elif pc == 0x63AF6714:
            assert self.args()[:3] == (*exp["producer_pairs"],exp["weight"]), (case, tuple(map(hex,self.args())), exp["producer_pairs"], exp["weight"], self.stores[-20:])
        elif pc == CALLERS[case.source][2]:
            assert self.args()[0] == exp["result"]
            assert vm.reg_read(SP_REG) == SP
            assert [vm.reg_read(r) for r in R[4:12]] == self.saved[4:12]
            assert word_at(vm.mem_read(SEED+4,4),0) == exp["result"]
        elif pc == 0x63AF8BCC:
            assert self.args() == (COLOR+0x58,COLOR+0x54,ROOT,DESC)
        elif pc == 0x63AF8B1C:
            assert self.args()[:3] == (COLOR+0x58,ROOT,DESC)
        elif pc == CC_KEY:
            assert self.args()[:2] == (ROOT,PARENT+0x58)
            assert vm.reg_read(LR) == self.cc_lr
            assert vm.reg_read(SP_REG) == self.cc_sp
            assert [vm.reg_read(r) for r in R[4:12]] == self.cc_saved
        elif pc == 0x63AD4418:
            assert self.args()[:2] == (ROOT,PARENT+0x58)
            assert vm.reg_read(LR) == CC_FIRST_RETURN|1
            assert vm.reg_read(SP_REG) == self.cc_sp-16
        elif pc == CC_FIRST_RETURN:
            assert self.args()[0] == exp["cc_first_return"], (case,self.args())
            assert vm.reg_read(SP_REG) == self.cc_sp-16
        elif pc == 0x63AD2178:
            assert self.args()[:2] == (ROOT,PARENT+0x58)
            assert vm.reg_read(LR) == 0x63D8FED9
        elif pc == 0x63AD1F10:
            stack = vm.reg_read(SP_REG)
            assert self.args() == (30,pair(case.cc_coordinates),stack+0xE4,ROOT)
            assert word_at(vm.mem_read(stack,4),0)==PARENT+0x58
            assert vm.reg_read(LR)==CC_SECOND_STOP|1
        elif pc == 0x63AD6A94:
            raise AssertionError("Unexpected diagnostic branch outside the fixture scope")
        if pc in (0x63D9630C,0x63AF6408,SELECTOR_ADD[case.low],0x63D96328,NATIVE,
                  0x63D963C6,0x63AF5DF0,0x63AF5A24,0x63AF6BF4,0x63AF6714,
                  0x63D963E0,0x63D9641C,0x63D9632A,0x63D96334,0x63D96338,
                  CALLERS[case.source][2],CALLERS[case.source][3],0x63AF8D6C,
                  0x63AF8BCC,0x63AF8B1C,0x63AF9186,0x63AF9E88,0x63AFA02C,0x63AF95C8,
                  0x63AF9278,CALLERS[case.source][4],CC_KEY,0x63AD4418,CC_FIRST_RETURN,
                  0x63AD2178,0x63AD1F10,0x63AD216A):
            self.events.append(pc)

    def observe_memory(self, vm, _kind, addr, size, value, _):
        if SP-0x740 <= addr < addr+size <= max(SP,self.cc_sp if not self.case.gated else SP):
            return
        pc = vm.reg_read(PC)
        assert START <= addr < addr+size <= START+DATA_SIZE, (hex(pc),hex(addr),size)
        if GRID+2 <= addr < addr+size <= GRID+0x18E:
            if pc in (0x63AF5BF8,0x63AF5BFC,0x63AF5C28):
                self.rank_init.append((addr,size,value))
            else:
                assert pc & ~4095 in (0x63D96000,0x63AB8000), (hex(pc),hex(addr),size)
                self.sort_writes += 1
            return
        self.stores.append((addr,size,value % (1<<(8*size))))

    def run(self, case, prediction, checkpoint_control=False):
        assert not checkpoint_control or not self.observed
        self.case, self.expected = case, prediction
        start, _, strategy_return, bridge_call, cc_site = CALLERS[case.source]
        stop = CC_KEY if case.gated else CC_SECOND_STOP
        vm = self.vm
        data, overlay = stage(case)
        vm.mem_write(START, bytes(data))
        conditional = case.source == "conditional"
        stack = bytearray([case.decoy_fill ^ 0xFF])*4096
        outer = (0x4930A586,0x4930A597,0x4930A5A8,0x14901001)
        stack[0x800:0x810] = pack("<IIII",*outer)
        vm.mem_write(STACK,bytes(stack))
        for address, blob in overlay.items():
            vm.mem_write(address, blob)
        saved = self.saved = [0x8230A500+i for i in range(13)]
        saved[4:7] = ROOT, PARENT, DESC
        self.cc_lr = outer[3] if conditional else (cc_site+4)|1
        self.cc_sp = SP+(16 if conditional else 0)
        self.cc_saved = list(outer[:3] if conditional else saved[4:7]) + saved[7:12]
        for reg, value in zip(R,saved,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(LR, 0x8AB6EB19)
        vm.reg_write(SP_REG,SP)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        self.events,self.stores,self.rank_init = [],[],[]
        self.sort_writes = 0
        try:
            if checkpoint_control:
                vm.emu_start(start|1,strategy_return,count=MAX_INSNS)
                assert vm.reg_read(PC)==strategy_return
                assert self.args()[0]==prediction["result"]
                assert vm.reg_read(SP_REG)==SP
                start = strategy_return
                if not case.gated:
                    vm.emu_start(start|1,CC_FIRST_RETURN,count=MAX_INSNS)
                    assert vm.reg_read(PC)==CC_FIRST_RETURN
                    assert self.args()[0]==prediction["cc_first_return"]
                    assert vm.reg_read(SP_REG)==self.cc_sp-16
                    start = CC_FIRST_RETURN
            vm.emu_start(start|1,stop,count=MAX_INSNS)
        except u.UcError as error:
            raise RuntimeError(f"{case.label} {case.source} selector {case.low}/{case.high}: "
                               f"PC={vm.reg_read(PC):#x}, SP={vm.reg_read(SP_REG):#x}, "
                               f"LR={vm.reg_read(LR):#x}, args={tuple(map(hex,self.args()))}; {error}") from error
        assert vm.reg_read(PC)==stop, ("instruction budget or stop",hex(vm.reg_read(PC)),case)
        if case.gated:
            assert self.args()[:2] == (ROOT,PARENT+0x58)
            assert vm.reg_read(LR) == self.cc_lr and vm.reg_read(SP_REG) == self.cc_sp
            assert [vm.reg_read(r) for r in R[4:12]] == self.cc_saved
        else:
            assert self.args()[0] == prediction["cc_factors"][-1]
            assert vm.reg_read(SP_REG) == self.cc_sp-16-0x128
            assert self.args_at_stack_coefficients() == prediction["cc_coefficients"]
        assert vm.mem_read(STACK,0xC0)==stack[:0xC0]
        if conditional and not case.gated:
            # The restored caller words are reused for the dispatcher's frame.
            assert vm.mem_read(SP+16,0x7F0)==stack[0x810:]
        else:
            assert vm.mem_read(SP,0x800)==stack[0x800:]
        assert all(vm.mem_read(addr,len(blob))==blob for addr,blob in overlay.items())
        observed = bytes(vm.mem_read(START,DATA_SIZE))
        order = []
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
            expected_events = [0x63D9630C,0x63AF6408,SELECTOR_ADD[case.low],
                               0x63D96328,NATIVE,0x63D963C6,0x63AF5DF0,0x63AF5A24,
                               0x63AF6BF4,0x63AF6714,0x63D963E0,0x63D9641C,
                               0x63D9632A,0x63D96334,0x63D96338,strategy_return,bridge_call,
                               0x63AF8D6C,0x63AF8BCC,0x63AF8B1C,0x63AF9186,0x63AF9E88]
            if case.source == "conditional":
                expected_events.append(0x63AFA02C)
            expected_events.extend((0x63AF95C8,0x63AF9278,cc_site))
            if not case.gated:
                expected_events.extend((CC_KEY,0x63AD4418,CC_FIRST_RETURN,
                                        0x63AD2178,0x63AD1F10,0x63AD216A))
            assert self.events==expected_events, tuple(map(hex,self.events))
            assert self.stores==prediction["writes"], (case,self.stores,prediction["writes"])
            init = [(GRID+2+4*i+offset,size,value)
                    for i,n in enumerate(prediction["residuals"])
                    for offset,size,value in ((2,1,i//11),(3,1,i%11),(0,2,n))]
            assert self.rank_init==init and self.sort_writes>0
            self.calls.update(self.events)
        def read(address,size):
            return word_at(observed,address-START,size)

        gain_vectors = [(read(COLOR+offset,2),read(COLOR+offset+6,2))
                        for offset in (0x5C,0x64,0x6C,0x74)]
        actual_factors = tuple(read(CC_OUT+n,2) for n in (0x46,0x48,0x4A,0x4C,0x4E))
        return dict(stop=hex(vm.reg_read(PC)), stopped_args=list(map(hex,self.args()[:2])),
                    lr=hex(vm.reg_read(LR)), sp=hex(vm.reg_read(SP_REG)),
                    caller_return=hex(strategy_return), result=read(SEED+4,4),
                    bridge=read(COLOR+0x4C,4), gain_vectors=gain_vectors,
                    cc_entry_lr=hex(self.cc_lr), cc_first_return=prediction["cc_first_return"],
                    cc_factors=None if case.gated else actual_factors,
                    cc_coefficients=None if case.gated else self.args_at_stack_coefficients(),
                    weight=read(DEST+0x2F2,1),
                    producer_pairs=(read(META+0x10,4),read(META+0x14,4)),
                    grid_score=read(META+0x2D,1),
                    output_sha256=sha256(observed).hexdigest(),
                    grid_order_sha256=sha256(bytes(order)).hexdigest())



def identity(image,index):
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical = verify_index(index)
    binding = [(address,image_word(image,address)) for address in
               (GOT_PARAMS,GOT_PROFILE,GOT_CALLBACK,CALLBACK_SLOT,0x645A4D08,0x645A6D1C,0x645A7124)]
    assert [value for _,value in binding] == [PARAM,PROFILE,CALLBACK_SLOT,0x63AF6BF5,CC_CONFIGURATION,CC_TUNING,CC_ADJUST]
    assert [image_word(image,PARAM+n,1) for n in (0x9C0,0x9C1,0x9C4)] == [0,0,0]
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instructions(start,end):
        return list(md.disasm(image[start-BASE:end-BASE],start))
    rows = {}
    primary_bytes = image[CC_KEY-BASE:CC_END-BASE]
    assert sha256(primary_bytes).hexdigest()=="884625e76a84d7d34c6b589e3cbe7d47345232d7bc0ba2bbb768c3f826f3cbd0"
    cc_code = instructions(CC_KEY,CC_END)
    assert len(cc_code)==23 and cc_code[-1].address+cc_code[-1].size==CC_END
    assert [i.op_str for i in cc_code if i.mnemonic in ("bl","b.w")] == [
        "#0x63ad4418","#0x63ad2178","#0x63ad2e3c","#0x63ad0fc8","#0x63ad136c",
        "#0x63d90122","#0x63ad380c"]
    assert 0x63AD54A8+image_word(image,0x63AD5510)==CC_FACTORY_VECTOR
    assert image[CC_FACTORY_VECTOR-BASE:CC_FACTORY_VECTOR-BASE+48]==bytes(48)
    assert image_word(image,0x64560A6C)==0x63D8EDB5
    assert image_word(image,0x64560A7C)==0x63D8ED63
    local = {i.address for i in instructions(NATIVE,END)}
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select va,size,region,origins from function where va in (?,?)",
                          (KEY,NATIVE)).fetchall()==[(KEY,SIZE,"code","prologue")]
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=0x63d96418").fetchall()==[(KEY,0x63D963C6,"bl")]
        assert not db.execute("select site_va from call_edge where callee_va in (?,?)",
                              (KEY,NATIVE)).fetchall()
        cc_row, = db.execute("select va,size,region,origins from function where va=?", (CC_KEY,))
        assert cc_row == (CC_KEY,62,"code","prologue")
        incoming_cc = db.execute("select site_va,caller_va from call_edge where callee_va=? and kind='bl' order by site_va", (CC_KEY,)).fetchall()
        assert len(incoming_cc)==14 and len({owner for _,owner in incoming_cc})==13
        for site,_ in incoming_cc:
            opcode, = instructions(site,site+4)
            assert opcode.mnemonic=="bl" and opcode.op_str=="#0x63d8fec6"
        for _, site, _, bridge_site, cc_site in CALLERS.values():
            assert db.execute("select callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(0x63D9630C,"bl")]
            assert db.execute("select callee_va,kind from call_edge where site_va=?",
                              (bridge_site,)).fetchall()==[(0x63D972B4,"bl")]
            cc, = instructions(cc_site,cc_site+4)
            assert cc.mnemonic == ("b.w" if cc_site==0x63D8EDB0 else "bl")
            assert cc.op_str=="#0x63d8fec6"
    pcs = instructions(NATIVE,END)
    assert (pcs[0].mnemonic,pcs[0].op_str)==("mov","r3, r0")
    assert pcs[-1].address+pcs[-1].size==END and pcs[-1].mnemonic=="pop"
    for low, add_site in SELECTOR_ADD.items():
        literal_site = add_site-2
        opcode = image_word(image,literal_site,2)
        assert opcode>>11==9
        literal = ((literal_site+4)&~3)+(opcode&255)*4
        assert (image_word(image,literal)+add_site+4)&MASK==NATIVE|1
        assert 0x63AF6428+2*image_word(image,0x63AF6428+low,1)==add_site-8
        rows[low]=dict(selector_add=hex(add_site),selector_literal=hex(literal))
    assert [(i.mnemonic,i.op_str) for i in instructions(0x63D96328,0x63D9632A)]==[("blx","r3")]
    row=dict(key=hex(KEY),native=hex(NATIVE),end=hex(END),indexed_size=SIZE,
             native_sha256=sha256(image[NATIVE-BASE:END-BASE]).hexdigest(),
             indexed_sha256=sha256(image[KEY-BASE:KEY+SIZE-BASE]).hexdigest(),
             ledger_body_sha256=sha256(image[KEY-BASE:END-BASE]).hexdigest(),
             selectors=rows)
    assert row["ledger_body_sha256"]=="725fe564ecd5f7f358117e5fa812f894cfb7e1e65319ecdc9dacefe8c385e474"
    cc = dict(key=hex(CC_KEY), indexed_size=62, body_sha256=sha256(primary_bytes).hexdigest(),
              outgoing=[(hex(i.address),i.mnemonic,i.op_str)
                        for i in cc_code if i.mnemonic in ("bl","b.w")],
              incoming_bl=[(hex(site),hex(owner)) for site,owner in incoming_cc],
              original_producer_registration={"0x64560a6c":"0x63d8edb5","0x64560a7c":"0x63d8ed63"})
    return logical,dict(strategy=row,cc=cc),local,[(hex(address),hex(value)) for address,value in binding]



def json_receipt(result):
    return (json.dumps(result,indent=2,sort_keys=True)+"\n").encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("corrected_index",type=Path)
    parser.add_argument("--profile-receipts",type=Path,
                        help="Write canonical observed and hook-free receipts to this new directory")
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions must be enabled")
    image = args.image.read_bytes()
    logical, rows, local, binding = identity(image,args.corrected_index)
    coverage = set()
    calls = Counter()
    visited = set()
    reports = []
    controls = []
    checkpoint_cases = []
    max_observed_instructions = 0
    outcomes = {str(lo):Counter() for lo in SELECTOR_ADD}
    # Resolve the original gain table from its packaged GOT entry.
    gain_slot = 0x6394022A+4+image_word(image,0x6394027C)+image_word(image,0x63940280)
    gain_table = image_word(image,gain_slot)
    assert BASE <= gain_table and gain_table+256*4 <= BASE+len(image)
    assert all(65536+image_word(image,gain_table+4*i,2)==q16_factor(i) for i in range(256))
    gain_pages = {gain_slot & ~4095, gain_table & ~4095}
    for case in cases():
        prediction = predict(case)
        if case.label.startswith("percentage-"):
            expected_weight = int(case.label.removeprefix("percentage-"))
            assert prediction["grid_score"] == prediction["weight"] == expected_weight
        # Start each case from a fresh translation cache. Use only instruction
        # and write hooks. A read-hook sweep perturbed Thumb IT execution in
        # the weight helper, unlike observer-free and code/write controls.
        observed = Replay(image,True,gain_pages)
        control = Replay(image,False,gain_pages)
        a = observed.run(case,prediction)
        b = control.run(case,prediction)
        assert a==b
        if case.label in ("shape-00","shape-01","shape-03") and case.high==0 and case.decoy_fill==0xA6:
            checkpoint = Replay(image,False,gain_pages)
            assert checkpoint.run(case,prediction,checkpoint_control=True)==a
            checkpoint_cases.append(dict(shape=case.label, low=case.low, source=case.source,
                                         strategy_return=a["result"],
                                         first_cc_return=a["cc_first_return"]))
        coverage.update(observed.local)
        calls.update(observed.calls)
        visited.update(observed.visited)
        max_observed_instructions = max(max_observed_instructions, observed.instruction_count)
        outcomes[str(case.low)][str(a["weight"])] += 1
        reports.append(dict(case=asdict(case),checks=a))
        controls.append(dict(case=asdict(case),checks=b))
    assert local == coverage, sorted(local-coverage)
    assert outcomes["3"] == outcomes["4"]
    result = dict(image_sha256=IMAGE_SHA256,index_sha256=logical,rows=rows,
                  unicorn=u.__version__,capstone=capstone.__version__,
                  start_base=hex(BASE),stop_policy=dict(max_insns=MAX_INSNS,
                      callers={k:list(map(hex,v)) for k,v in CALLERS.items()}),
                  packaged_binding=binding,gain_table=hex(gain_table),
                  cases_per_profile=len(reports), profiles=["observed","hook-free"],
                  outcomes=outcomes, hook_free_return_checkpoints=checkpoint_cases,
                  stock_entry_counts={hex(k):v for k,v in sorted(calls.items())},
                  max_observed_instructions=max_observed_instructions,
                  observed_total_instruction_starts=len(visited),
                  visited_native_starts=[hex(pc) for pc in sorted(local)],
                  receipt_cases=reports)
    if args.profile_receipts:
        args.profile_receipts.mkdir()
        for name,cases_ in (("observed",reports),("hook-free",controls)):
            canonical = dict(image_sha256=IMAGE_SHA256,index_sha256=logical,receipt_cases=cases_)
            (args.profile_receipts/(name+".json")).write_bytes(json_receipt(canonical))
    sys.stdout.buffer.write(json_receipt(result))


if __name__=="__main__":
    main()
```

## coordinate_wrapper.py

```python
"""Verify the third dispatcher call from its enclosing wrapper's original entry."""

import argparse
from dataclasses import replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack

import coordinate_dispatch as c


ENTRY, SITE, STOP = 0x63D9633A, 0x63D96340, 0x63D96344
DESTINATIONS = (c.SEED + 4, c.COLOR + 0x18, c.META + 0x0C)
STORE_PCS = (0x63D9632C, 0x63D96330, 0x63D96334)


def run(image, pages, case, expected, observe):
    vm = c.Replay(image, False, pages).vm
    data, calibration = c.stage(case)
    vm.mem_write(c.START, bytes(data))
    for address, content in calibration.items():
        vm.mem_write(address, content)
    saved = [0x8230A500 + i for i in range(13)]
    saved[:2] = [c.ROOT, c.DESC]
    for reg, value in zip(c.R, saved, strict=True):
        vm.reg_write(reg, value)
    link = 0x14901001
    vm.reg_write(c.LR, link)
    vm.reg_write(c.SP_REG, c.SP)
    vm.reg_write(c.arm.UC_ARM_REG_FPSCR, 0)
    stack = bytes([case.decoy_fill]) * 4096
    vm.mem_write(c.STACK, stack)
    stores = []
    events = []
    def instruction(vm, pc, width, _):
        if pc in (SITE, c.NATIVE, 0x63D9632A):
            events.append(pc)
            if pc == 0x63D9632A:
                assert vm.reg_read(c.R[0]) == expected
            else:
                assert [vm.reg_read(r) for r in c.R[:2]] == [c.ROOT, c.DESC]

    def write(vm, kind, address, width, value, _):
        if address in DESTINATIONS:
            stores.append((vm.reg_read(c.PC), address, width, value & c.MASK))

    if observe:
        vm.hook_add(c.u.UC_HOOK_CODE, instruction)
        vm.hook_add(c.u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(ENTRY | 1, STOP, count=c.MAX_INSNS)
    assert vm.reg_read(c.PC) == STOP and vm.reg_read(c.R[0]) == expected
    assert vm.reg_read(c.SP_REG) == c.SP - 16
    assert bytes(vm.mem_read(c.SP-16,16)) == pack("<4I", *saved[4:7], link)
    assert [vm.reg_read(r) for r in c.R[4:12]] == [c.DESC, c.ROOT, *saved[6:12]]
    assert vm.mem_read(c.SP, 0x800) == stack[0x800:]
    for address in DESTINATIONS:
        assert int.from_bytes(vm.mem_read(address,4), "little") == expected
    if observe:
        assert events == [SITE, c.NATIVE, 0x63D9632A]
        assert stores == [(pc, address, 4, expected)
                          for pc,address in zip(STORE_PCS,DESTINATIONS, strict=True)]
    return sha256(vm.mem_read(c.START, c.DATA_SIZE)).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("index", type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions must be enabled")
    image = args.image.read_bytes()
    logical, _, _, _ = c.identity(image, args.index)
    with sqlite3.connect(args.index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        sites = db.execute("SELECT site_va FROM call_edge WHERE callee_va=? AND kind='bl'",
                           (0x63D9630C,)).fetchall()
    assert sorted(site for site, in sites) == sorted([SITE, *[row[1] for row in c.CALLERS.values()]])
    slot = 0x6394022E + c.image_word(image, 0x6394027C) + c.image_word(image, 0x63940280)
    pages = {slot & ~4095, c.image_word(image, slot) & ~4095}
    checks = []
    for low, high, score in product((3,4), (0,1,2), (0,1,49,50,51,99,100)):
        case = replace(c.Case(), low=low, high=high, floor=0, scale=100,
                       selected_cells=0, grid_reference=max(1,score), grid_sample=100,
                       gradient=0, input_sum=512 if score else 4608)
        result = c.pair(tuple((old*score + anchor*(100-score))//100
                              for old,anchor in zip(case.seed,case.anchor,strict=True)))
        observed = run(image, pages, case, result, True)
        assert run(image, pages, case, result, False) == observed
        checks.append([low,high,score,result,observed])
    print(json.dumps(dict(image_sha256=c.IMAGE_SHA256, index_sha256=logical, stop=hex(STOP),
                          cases_per_profile=len(checks), checks=checks), indent=2))


if __name__ == "__main__":
    main()
```
