# E2664 — Coordinate weights and optical adjustment in capture modes 20 and 21

Modes 20 and 21 load different pairs of parameter bytes and call the same coordinate worker at `0x63af6e9c`. With one populated calibration record, mode 20 returned (6270, 36920) and mode 21 returned (4983, 49884). Both original photographic windows continued through the bridge's return. A third caller invoked the worker with its optical adjustment enabled and returned (4998, 42310). The independent model checks both coordinates, the intermediate contributions and all ordered record stores.

## Caller inputs and returns

| Caller | Seed supplied to the worker | Original return checked |
| --- | --- | --- |
| Mode 20 | Parameter bytes +0xc00/+0xc01, each multiplied by 256. The provider calls at `0x63af72b6` with r1 = 0. | The original bridge calls at `0x63d8eda2` and `0x63d8ede2` return to `0x63d8eda6` and `0x63d8ede6` respectively. |
| Mode 21 | Parameter bytes +0xc02/+0xc03, each multiplied by 256. The provider calls at `0x63af7282` with r1 = 0. | Both original bridge calls return to their continuations with independently predicted color and gain records. |
| Optical adjustment | The selected path uses the packed history pair at +0x144 and calls at `0x63af7248` with r1 = 1. | The original call at `0x63af2da0` returns to `0x63af2da4`. Its packed result is stored at color +0x24 and destination +0x3a4. |

The trace distinguishes the pair passed to the third caller from the pair it loads from history. For the mode-20 and mode-21 windows, the original selector and subsequent bridge stages run with populated private records, neutral downstream corrections and staged gain curves. [E2661](2661-avcam-photographic-coordinate-selection-limiting-and-gain-publication.md) supplies the published caller-frame and gain helpers. [E2663](2663-avcam-capture-mode-one-and-two-color-coordinate-providers.md) establishes the separate mode-1 and mode-2 paths of the photographic selector. The value 1 for the optical route in this verifier's receipt denotes the worker's r1 argument.

## Coordinate calculation

1. Each seed axis supplies two contributions. Its lower and upper thresholds are bytes multiplied by 256. For input z, ordered endpoints l and h, and byte maximum m, the contribution is zero for z ≤ l and m for z > h. Otherwise it is the integer quotient of `m*(z-l) + floor((h-l)/2)` by `h-l`. Upper-end equality of a positive span therefore returns m via division. Add the corresponding X and Y contributions and cap each sum at 255.
2. Clamp the two sums to the independently configured byte ranges. With r1 = 1 the worker first raises each minimum using a descending scene ramp and, when the scene input is below its upper threshold, a descending sensitivity ramp. The sensitivity endpoints are scaled by 16. Each ramp returns zero at or above its upper endpoint and its maximum below the lower endpoint. Within the interval it uses the same half-up bias on the distance from the upper endpoint. The raised minimum is capped by its lane maximum.
3. For each axis independently, the unbounded blend formula is `seed + trunc((target-seed)*weight/256)`, where truncation is toward zero. It stays between the two unsigned halfword inputs because the weight is a byte. The worker stores the two sums, applied weights and raw coordinates before final publication.
4. The verified curve child receives raw Y. Final X is `clamp(min(raw_x,max(6144,curve(raw_y))),3584,12288)`. Final Y is raw Y clamped to [12288,51200]. The worker packs final X in the low halfword of r0. It also writes the final pair to the side record at +0x48/+0x4a when flags +3 is nonzero and flags +1 is zero. For example, raw (41728, 52480) with curve value 4818 returns (6144, 51200). The tested curve configurations include the packaged piecewise rule and a staged three-knot table with descending knots and positive Q11 slopes.

The calibrated slope helper narrows its rounded quotient to an unsigned halfword. Holding the second calibration value at 16383 and changing the first from 16639 to 16640 to 16641 yields rounded slopes of 65280, 65536 and 65792, stored as 65280, 0 and 256. At raw (16000, 16191) the curve returns 63, 16384 and 16577 respectively. The worker therefore returns (6144, 16191), (12288, 16191) and (12288, 16191). All 2,120 case records per extraction from the earlier verifier reproduce exactly with the corrected slope formula.

The extended fixtures place signed target differences immediately above, at and below multiples of 256 with weights 1, 128 and 255. They also take the scene ramp across 32768 and distinguish nonzero publication bytes 2, 128 and 255 from a disabled gate. The original cases retain the exact predicted and observed coordinate, record, stack and register results from the initial 178 configurations. A halfword span is at most 65,535 and a ramp maximum is at most 255, so its biased numerator is at most 16,744,192. The largest absolute signed Q8 blend product is 16,711,425. Both fit in a signed word.

## Coverage and grade

The fixed index row runs from `0x63af6e9c` to `0x63af71cc` exclusive. Its first 808 bytes form the executable worker through the POP at `0x63af71c0`. The remaining eight bytes are literals. Both extracts cover all 279 instruction starts. Twelve of the 16 explicit conditional branches take both outcomes. The other four test for a zero divisor after the preceding comparisons have admitted an interior point or the positive-span endpoint. With ordered byte-scaled or halfword thresholds the resulting span is in [1,65535]. Equal endpoints are handled by the earlier comparisons. The instruction traces also record both executed successors for each of the six Thumb IT or ITE conditions controlling the minimum caps, signed blends and final X clamp.

Each extraction runs 215 configurations on five caller paths with two initial data fills, or 2,150 cases per profile. The profiles are continuous with instruction and write observers, continuous hook-free, and hook-free with checkpoints at original calls and returns. They agree on the private data arena, stack digest, general-purpose registers, SP, LR and PC at return. The verifier checks the original arguments and results of all 17 indexed calls from the worker over the corpus. The longest observed window takes 2,743 instructions against a 9,000-instruction cap per segment.

The single [E7036](7036-avcam-linked-scale-engine-v5-and-s9r-sync.md) DECOMPILED row at `0x63af6e9c` advances to SPEC_READY for the tested numerical contract with populated, disjoint records, ordered thresholds and bounds, and the specified curve configurations. The ownership audit at `a5a3a21a`, `e0e9f14e`, `3f861ca7` and `72a561c6` found one fixed worker row. E2663 cites the worker as a dependency at both original BLs. The three providers, selector, gain bridge, curve reader and other arithmetic children keep their existing grades. Runtime calibration production and physical image response remain open.

## Reproduction

Save `coordinate_gain_bridge.py` from [E2661](2661-avcam-photographic-coordinate-selection-limiting-and-gain-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_coordinate_worker; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_coordinate_worker.py` | `398d071277c6a3465a967c2e1ab719a1537624cdc07f951158a452e70ef3ed53` |

## color_coordinate_worker.py

```python
"""Verify the photographic coordinate worker in three original caller routes."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack

from coordinate_gain_bridge import (
    BASE, CALLERS, CODE, DATA, DEST, DIAG, COLOR, FLAGS, HIST, PARAM, PROFILE, ROOT, DESC,
    RAM, STACK, SP, STATE, REG, PC, LR, SPR, Case, args, assert_abi, capstone, u, arm,
    Cs, CS_ARCH_ARM, CS_MODE_THUMB, clip, pair, read_word, stage, trunc, word,
)
from index_identity import IMAGE_SHA256, verify_index

WORKER, END = 0x63AF6E9C, 0x63AF71C4
CHILD = 0x63AD5C10
BRIDGE, SELECTOR = 0x63D972B4, 0x63AF8D6C
ALT_CALLER = (0x63AF2D98, 0x63AF2DA0, 0x63AF2DA4)
PROVIDER = {20: (0x63AF8EDC, 0x63AF8EE0, 0x63AF7290, 0x63AF72B6),
            21: (0x63AF8EE6, 0x63AF8EEA, 0x63AF725C, 0x63AF7282),
             1: (0x63AF723E, 0x63AF2DA0, 0x63AF71CC, 0x63AF7248)}
DIVIDE, CLAMP_A, CLAMP_B = 0x635D9B28, 0x63D115F8, 0x63D90114
DIV_SITES = (0x63AF6EFE, 0x63AF6F10, 0x63AF6F5E, 0x63AF6F72,
             0x63AF6FFC, 0x63AF700E, 0x63AF7068, 0x63AF707C)
CLAMP_A_SITES = (0x63AF6F88, 0x63AF6F98, 0x63AF716C, 0x63AF717C)
CLAMP_B_SITES = (0x63AF70B4, 0x63AF70D0, 0x63AF7106, 0x63AF7116)
WORKER_EDGES = {**{pc: DIVIDE for pc in DIV_SITES},
                **{pc: CLAMP_A for pc in CLAMP_A_SITES},
                **{pc: CLAMP_B for pc in CLAMP_B_SITES}, 0x63AF714C: CHILD}
RX = CODE | {0x63AF0000, 0x63AF2000, 0x63AF6000, 0x63AF7000}
RO = DATA | {0x645A4000, 0x643B6000}
LIMIT = 9000
AUX = RAM + 0x3000
REFERENCE, PREVIOUS = (17999, 19800), (9333, 20123)
LINES = ((601, 1351, 0, 65535), (807, 1825, 0, 65535))
PASSED_PAIR = (5555, 28111)


@dataclass(frozen=True)
class Fixture:
    label: str
    seeds: tuple = ((32, 82), (34, 86))
    history_pair: tuple = (32*256+128, 82*256+128)
    xb: tuple = (30, 34, 151, 53)
    yb: tuple = (80, 84, 129, 207)
    bounds: tuple = (97, 238, 31, 237)
    target: tuple = (4701, 52119)
    scene: int = 1701
    sensitivity: int = 299
    extra_scene: tuple = (1000, 2401, 93, 161)
    extra_sensitivity: tuple = (17, 26, 113, 79)
    movie: int = 0
    publish: int = 0
    gates: tuple = (0, 0)
    slope_pair: tuple = (17167, 15180)
    knots: tuple = (30000, 20000, 12000)
    intercepts: tuple = (11223, 14998, 18460)
    slopes: tuple = (801, 719, 877)


def base_fixtures():
    for x, y in product((29, 30, 31, 32, 34, 35), (79, 80, 81, 82, 84, 85)):
        base = Fixture(f"grid-{x}-{y}")
        yield replace(base, seeds=((x, y), (64-x, 164-y)),
                      history_pair=(x*256+1, y*256-1))
    for movie, publish in product((0, 1), repeat=2):
        yield Fixture(f"publish-{movie}-{publish}", movie=movie, publish=publish)
    base = Fixture("calibration")
    for x, y in ((4, 30), (163, 205), (97, 140), (5, 248), (43, 42), (216, 112)):
        yield replace(base, label=f"final-bounds-{x}-{y}", seeds=((x, y), (y, x)),
                      history_pair=(x*256+19, y*256+77), bounds=(0, 0, 0, 0))
    for target in ((13001, 16001), (8001, 24512), (13555, 8523), (4577, 64001)):
        yield replace(base, label=f"mix-{target[0]}-{target[1]}", target=target,
                      bounds=(0, 255, 0, 255))
    for gate, profile in ((0, 1), (1, 0), (1, 1)):
        for y in (11999, 12000, 12001, 16383, 16384, 16385, 19999, 20000, 20001,
                  20519, 20520, 20521, 25639, 25640, 25641, 29999, 30000, 30001, 51201):
            yield replace(base, label=f"curve-{gate}-{profile}-{y}", gates=(gate, profile),
                          seeds=((70, 81), (52, 33)), history_pair=(19001, y),
                          target=(15587, y), bounds=(255, 255, 255, 255))
    for x, y in ((16384, 15180), (17167, 16384), (17167, 15180)):
        yield replace(base, label=f"slope-{x}-{y}", slope_pair=(x, y), seeds=((60, 53), (40, 100)))
    yield replace(base, label="table-interior", gates=(1, 1), slopes=(801, 719, 877),
                  target=(13501, 14999))
    for n, (scene, sensitivity) in enumerate(product((999, 1000, 1001, 1700, 1701, 2400, 2401, 2402),
                                                     (271, 272, 273, 299, 400, 415, 416, 417))):
        yield replace(base, label=f"optical-{scene}-{sensitivity}", scene=scene, sensitivity=sensitivity,
                      target=((4701, 52119) if n%2 else (13801, 12081)))
    yield replace(base, label="equal-ranges", xb=(32, 32, 151, 53), yb=(82, 82, 129, 207),
                  extra_scene=(1701, 1701, 93, 161), extra_sensitivity=(26, 26, 113, 79),
                  seeds=((32, 82), (33, 83)), history_pair=(8192, 20992))
    yield replace(base, label="cap-addends", scene=999, sensitivity=271,
                  bounds=(200, 202, 241, 252), extra_scene=(1000, 2401, 255, 254),
                  extra_sensitivity=(17, 26, 252, 253))
    yield replace(base, label="exact-input-zero-blend", seeds=((13, 48), (48, 200)),
                  history_pair=(3584, 51200), bounds=(0, 0, 0, 0))


    # Separate the sign of a one-unit Q8 residual from the weight endpoints.
    for delta, weight in product((-257,-256,-255,-1,0,1,255,256,257), (1,128,255)):
        yield replace(base, label=f"q8-delta-{delta}-weight-{weight}",
                      seeds=((32,82),(32,82)), history_pair=(8192,20992),
                      target=(8192+delta,20992-delta), bounds=(weight,weight,weight,weight))

    # Widen the scene ramp across the signed-halfword boundary and cover
    # noncanonical nonzero values of the side-publication byte.
    for displacement in (-2,-1,0,1,2):
        yield replace(base, label=f"scene-u16-{displacement}", scene=32768+displacement,
                      extra_scene=(32767,32769,151,53), publish=255)
    for enable in (2,128):
        yield replace(base,label=f"side-publication-{enable}",publish=enable)


    for xcap in (16639, 16640, 16641):
        yield replace(base, label=f"calibrated-slope-u16-{xcap}",
                      history_pair=(16000, 16191), seeds=((60, 63), (61, 64)),
                      bounds=(0, 0, 0, 0), slope_pair=(xcap, 16383))


def curve(f, y):
    if all(f.gates):
        count = len(f.knots)
        assert count==len(f.intercepts)==len(f.slopes)==3
        assert all(previous>following for previous,following in zip(f.knots,f.knots[1:]))
        assert all(slope>0 for slope in f.slopes)
        for i in range(count-1):
            step = ((f.knots[i]-f.knots[i+1])*f.slopes[i+1]+1024)//2048
            assert f.intercepts[i+1]-step >= f.intercepts[i]
        index = next((i for i in range(count) if y > f.knots[i]), count-1)
        delta = y-f.knots[index]
        step = (abs(delta)*f.slopes[index]+1024)//2048
        return clip(f.intercepts[index] - step if delta > 0 else f.intercepts[index] + step, 1)
    if y > 0x6428:
        return 0x2D08-(y-0x6428+2)//4
    if y > 0x5028:
        return 0x3500-(102*(y-0x5028)+128)//256
    if y > 0x4000:
        return 0x4000-(174*(y-0x4000)+128)//256
    xcap, ycap = f.slope_pair
    slope = 0x125
    if xcap > 0x4000 > ycap:
        span = 0x4000 - ycap
        rounded = (256 * (xcap - 0x4000) + span // 2) // span
        slope = rounded & 0xFFFF
    return (0x4000 + (slope*(0x4000-y)+128)//256) & 65535


def model(f, mode):
    mode_one = mode == 1
    initial = f.history_pair if mode_one else tuple(n*256 for n in f.seeds[mode-20])
    x, y = initial
    calls = {}
    stores = []

    def store(base, size, offset, *values):
        stores.extend((base+offset+i*size, size, n) for i,n in enumerate(values))

    def rounded(axis, low, high, maxima, sites, descending=False):
        assert low <= high
        if descending:
            axis, low, high = -axis, -high, -low
        if axis <= low:
            return (0, 0)
        if axis > high:
            return maxima
        den = high-low
        assert den>0
        nums = [m*(axis-low)+den//2 for m in maxima]
        values = tuple(n//den for n in nums)
        calls.update((site, ((n,den),q)) for site,n,q in zip(sites,nums,values,strict=True))
        return values

    def clamp(site, value, low, high):
        assert low <= high
        result = clip(value,low,high)
        calls[site] = ((high,low,value),result)
        return result

    # The descending optical tests are >= at the zero end and < at the
    # full end. At the full-end equality the stock code divides exactly.
    xw = rounded(x, f.xb[0]*256, f.xb[1]*256, f.xb[2:], DIV_SITES[:2])
    yw = rounded(y, f.yb[0]*256, f.yb[1]*256, f.yb[2:], DIV_SITES[2:4])
    weights = tuple(clamp(site,a+b,0,255) for site,a,b in zip(CLAMP_A_SITES,xw,yw))
    store(DEST,1,0x3A9,*xw,*yw)
    low0, high0, low1, high1 = f.bounds
    mins = (low0,low1)
    caps = (high0,high1)
    if mode_one:
        scene = rounded(f.scene,*f.extra_scene[:2],f.extra_scene[2:],DIV_SITES[4:6],descending=True)
        s_lo, s_hi, *s_max = f.extra_sensitivity
        sens = rounded(f.sensitivity,s_lo*16,s_hi*16,tuple(s_max),DIV_SITES[6:],descending=True) \
            if f.scene < f.extra_scene[1] else (0,0)
        mins = tuple(min(h,b+s+t) for h,b,s,t in zip(caps,mins,scene,sens,strict=True))
    lane_sites = CLAMP_B_SITES[:2] if mode_one else CLAMP_B_SITES[2:]
    blend = tuple(clamp(site,w,l,h) for site,w,l,h in zip(lane_sites,weights,mins,caps,strict=True))
    if mode_one:
        store(DEST,1,0x3B4,sens[1])
        store(DEST,1,0x3B1,*scene,sens[0])
        store(DEST,1,0x3B5,*mins)

    raw = tuple(a+trunc((b-a)*w,256) for a,b,w in zip(initial,f.target,blend,strict=True))
    assert all(0<=v<=65535 for v in raw)
    curve_x = curve(f,raw[1])
    calls[0x63AF714C] = ((raw[1],),curve_x)
    rule = max(0x1800,curve_x)
    output = (clamp(0x63AF716C,min(rule,raw[0]),0xE00,0x3000),
              clamp(0x63AF717C,raw[1],0x3000,0xC800))
    store(DEST,1,0x3AD,weights[0])
    store(DEST,1,0x3AF,*blend)
    store(DEST,1,0x3AE,weights[1])
    store(DEST,2,0x3A0,*raw)
    if f.publish and not f.movie:
        store(DIAG,2,0x48,*output)
    worker_stores = list(stores)
    if mode_one:
        store(COLOR,4,0x24,pair(output))
        store(DEST,1,0x3A8,0)
        store(DEST,4,0x3A4,pair(output))
    else:
        store(COLOR,2,0x54,*output)
        if not f.movie:
            store(STATE,1,2,17)
            store(STATE,1,1,mode)
            store(STATE,1,0,0)
        store(COLOR,4,0x58,pair(output))
        store(COLOR,4,0x4C,pair(output))
        store(DEST,4,0x1D4,pair(output))
        store(COLOR,4,0x50,pair(output))
        store(DEST,4,0x1D8,pair(output))
        if f.movie:
            store(COLOR,4,0x8C,0)
            store(COLOR,4,0x50,pair(output))
            store(DEST,4,0x1D8,pair(output))
        gains = []
        for offset, xy in zip((0x5C,0x64,0x6C,0x74),(output,output,REFERENCE,PREVIOUS),strict=True):
            vector = []
            for v,(lo,hi,x0,x1) in zip(xy, LINES, strict=True):
                ordinate = lo+trunc((v-x0)*(hi-lo)+(x1-x0)//2,x1-x0)
                vector.append((1<<21)//ordinate)
            a,b = vector
            values = (a,256,256,b)
            store(COLOR,4,offset,pair(values[:2]),pair(values[2:]))
            gains.append((a,256,b))
        store(COLOR,1,0x90,8)
        store(DEST,2,0x35C,*gains[0],*gains[1])
        store(COLOR,4,0x7C,0x01000100,0x01000100,0x40004000,0x40004000)
        store(DEST,2,0x368,0x4000,0x4000,0x4000)
    return dict(seed=initial, raw=raw, xw=xw, yw=yw, weights=weights, minimums=mins,
                blend=blend, curve=curve_x, output=output, stores=stores,
                worker_stores=worker_stores, calls=calls)


def stage_fixture(f, mode, fill):
    # Reuse the published E2661 caller frame, benign gain curves and neutral
    # correction setup. The worker's populated records are staged below.
    data, overlay = stage(Case(mode=mode, movie=f.movie, x_line=LINES[0], y_line=LINES[1],
                               reference=REFERENCE, previous=PREVIOUS), fill)

    def put(address, fmt, *values):
        raw = pack("<"+fmt, *values)
        if RAM <= address < STACK:
            data[address-RAM:address-RAM+len(raw)] = raw
        else:
            overlay[address] = raw

    put(ROOT+8,"I",AUX)
    put(AUX+0xE91,"B",1)
    put(FLAGS+3,"B",f.publish)
    put(FLAGS+0xCC,"B",1)
    put(FLAGS+0x124,"H",f.scene)
    put(FLAGS+0x16C,"B",0)
    put(HIST+0x144,"IH",pair(f.history_pair),18129)
    put(HIST+0x23A,"H",f.sensitivity)
    put(COLOR+0x24,"I",pair((14567,20891)))
    put(PARAM,"B",f.gates[0])
    put(PROFILE,"B",f.gates[1])
    put(PARAM+0x604,"2H",*f.target)
    put(PARAM+0x630,"2H",*f.slope_pair)
    put(PARAM+0xC00,"4B",*f.seeds[0],*f.seeds[1])
    put(PARAM+0xC04,"12B",*f.xb,*f.yb,*f.bounds)
    s_lo, s_hi, *s_max = f.extra_sensitivity
    put(PARAM+0xC10,"4B",s_hi,s_lo,*s_max)
    put(PARAM+0xC14,"2H2B",f.extra_scene[1],f.extra_scene[0],*f.extra_scene[2:])
    put(PARAM+0xC1A,"B",70)
    put(PARAM+0x310,"9H",12000,13200,14800,8011,9033,10033,3211,4541,5781)
    put(PROFILE+0x1F,"B",len(f.knots))
    put(PROFILE+0x20,"3H",*f.intercepts)
    put(PROFILE+0x48,"3H",*f.knots)
    put(PROFILE+0x98,"3H",*f.slopes)
    return data, overlay


def identity(image,index):
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical = verify_index(index)
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def code(lo,hi):
        return list(md.disasm(image[lo-BASE:hi-BASE],lo))

    def bl(site,target):
        actual = code(site,site+4)
        assert len(actual)==1 and (actual[0].mnemonic,actual[0].op_str)==("bl",f"#{target:#x}")

    spans = {WORKER:(816,END), CHILD:(212,0x63AD5CD6),
             0x63AF725C:(52,0x63AF7288),0x63AF7290:(126,0x63AF72BC),
             0x63AF71CC:(144,0x63AF7254),0x63AD5A0C:(146,0x63AD5A8E),
             0x63D90714:(26,0x63D9072C),0x63AF05CC:(142,0x63AF064E)}
    assert word(image,0x645A3CB4)==PARAM and word(image,0x645A5C48)==PROFILE
    assert word(image,0x645A4D08)==0x643B6360
    for mode in (20,21):
        branch,site,provider,worker_bl = PROVIDER[mode]
        assert 0x63AF8DA0+2*word(image,0x63AF8DA0+2*mode,2)==branch
        bl(site,provider)
        bl(worker_bl,WORKER)
    for _,site,_ in CALLERS:
        bl(site,BRIDGE)
    bl(ALT_CALLER[1],PROVIDER[1][2])
    bl(0x63D972BA,SELECTOR)
    bl(0x63AF7206,0x63AF05CC)
    rows = {}
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,(size,end) in spans.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(key,)).fetchall()==[
                (size,"code","prologue")]
            incoming = db.execute("SELECT site_va,caller_va,kind FROM call_edge "
                                  "WHERE callee_va=? ORDER BY site_va",(key,)).fetchall()
            for site, _, kind in incoming:
                if kind=="bl":
                    bl(site,key)
            rows[hex(key)] = dict(index_size=size, index_sha256=sha256(image[key-BASE:key-BASE+size]).hexdigest(),
                                  key_to_end_sha256=sha256(image[key-BASE:end-BASE]).hexdigest(),
                                  incoming=incoming)
        assert rows[hex(WORKER)]["incoming"]==[(0x63AF7248,0x63AF71CC,"bl"),
                                                (0x63AF7282,0x63AF725C,"bl"),
                                                (0x63AF72B6,0x63AF7290,"bl")]
        for helper in (DIVIDE,CLAMP_A,CLAMP_B,0x63AD5A04,0x63D906FC):
            assert db.execute("SELECT * FROM function WHERE va IN (?,?)",(helper,helper|1)).fetchall()==[]
        actual = db.execute("SELECT site_va,callee_va,kind FROM call_edge "
                            "WHERE caller_va=? ORDER BY site_va",(WORKER,)).fetchall()
        assert actual==[(s,t,"bl") for s,t in sorted(WORKER_EDGES.items())]
        for site,target in WORKER_EDGES.items():
            bl(site,target)
    body = code(WORKER,END)
    assert len(body)==279 and body[-1].address+body[-1].size==END
    assert rows[hex(WORKER)]["key_to_end_sha256"]=="8674d6140797063135e6574971efedbacdb358ec63b157958b9ae0ccff346510"
    return logical, rows, body


def replay(image, f, mode, window, fill, prediction, profile):
    start, call, end = window
    branch, provider_bl, provider, worker_bl = PROVIDER[mode]
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    data, overlay = stage_fixture(f,mode,fill)
    pages = {}
    for page in sorted(RX | RO):
        stock = bytearray(image[page-BASE:page-BASE+4096])
        assert len(stock)==4096 and not (page in RX and page in RO)
        vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in RX else 0))
        for address, raw in overlay.items():
            if address&~4095 == page:
                assert page in RO and address+len(raw) <= page+4096
                stock[address-page:address-page+len(raw)] = raw
        pages[page] = bytes(stock)
        vm.mem_write(page,pages[page])
    assert all(a&~4095 in RO for a in overlay)
    vm.mem_map(RAM,STACK-RAM,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(RAM,bytes(data))
    stack = bytes([fill^255])*4096
    vm.mem_write(STACK,stack)
    saved = [ROOT,0xA5C53507,DESC,0xAB554177,0x9CC8D965,0x87F2E620,0x37A2BAE1,0x192291C4]
    if mode==1:
        saved[0], saved[3], saved[6] = PASSED_PAIR[1],ROOT,PASSED_PAIR[0]
    saved = tuple(saved)
    for reg,value in zip(REG[4:12],saved,strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(SPR,SP)
    vm.reg_write(LR,0x14901001)
    vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
    vm.reg_write(arm.UC_ARM_REG_C1_C0_2,0xF<<20)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,1<<30)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)

    writes, pcs, local_steps, frames, called = [], Counter(), [], {}, []
    worker_returns = (worker_bl+4,provider_bl+4)
    selector_return = 0x63D972BE
    output = pair(prediction["output"])

    def current_frame():
        return vm.reg_read(SPR), tuple(vm.reg_read(reg) for reg in REG[4:12])

    def expected_bytes(stores):
        result = data[:]
        for address,size,value in stores:
            result[address-RAM:address-RAM+size] = value.to_bytes(size,"little")
        return result

    def snapshot(stores):
        actual = bytes(vm.mem_read(RAM,STACK-RAM))
        expected = expected_bytes(stores)
        if actual != expected:
            details = [(hex(RAM+i),a,b) for i,(a,b) in enumerate(zip(actual,expected,strict=True)) if a!=b]
            raise AssertionError((f.label,mode,profile,hex(vm.reg_read(PC)),details[:24]))
        return actual

    def check_checkpoint(pc):
        if pc in (worker_bl, provider_bl, 0x63D972BA):
            frames[pc] = current_frame()
            if pc == worker_bl:
                assert args(vm)==(pair(prediction["seed"]),int(mode==1),ROOT,DESC)
            elif pc == provider_bl:
                expected = (pair(PASSED_PAIR),ROOT,DESC) if mode==1 else (ROOT,DESC)
                assert args(vm)[:len(expected)]==expected
        elif pc in worker_returns or pc == selector_return:
            assert_abi(vm,*frames[pc-4])
            assert args(vm)[0]==output, (f.label, mode, hex(pc), hex(args(vm)[0]), hex(output))
            if pc == worker_bl+4:
                snapshot(prediction["worker_stores"])

    def observe(vm, pc, _width, _):
        pcs[pc] += 1
        if WORKER <= pc < END:
            if local_steps:
                local_steps[-1][1] = pc
            local_steps.append([pc,None])
        if pc in (*worker_returns,worker_bl,provider_bl,selector_return,0x63D972BA):
            check_checkpoint(pc)
        if pc in WORKER_EDGES:
            operands, _ = prediction["calls"].get(pc,((),None))
            actual = args(vm)[:len(operands)]
            assert operands and operands==actual, (f.label,mode,hex(pc), operands,actual)
            called.append(pc)
        if pc-4 in WORKER_EDGES:
            _, value = prediction["calls"][pc-4]
            assert args(vm)[0]==value, (f.label,mode,hex(pc),value,args(vm)[0])

    def store(vm, _kind, address, size, value, _):
        if STACK <= address < address+size <= SP:
            return
        assert RAM <= address < address+size <= STACK, (hex(vm.reg_read(PC)),hex(address))
        writes.append((address,size,value % (1<<(size*8))))

    if profile == "observed":
        vm.hook_add(u.UC_HOOK_CODE,observe)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    targets = (end,)
    if profile=="checkpoint":
        targets = ((provider_bl,worker_bl,worker_bl+4,end) if mode==1 else
                   (0x63D972BA,provider_bl,worker_bl,worker_bl+4,provider_bl+4,selector_return,end))
    try:
        resume = start
        for target in targets:
            vm.emu_start(resume|1,target,count=LIMIT)
            assert vm.reg_read(PC)==target, ("instruction limit",hex(target),hex(vm.reg_read(PC)),args(vm))
            if profile=="checkpoint":
                check_checkpoint(target)
            resume = target
    except u.UcError as error:
        raise RuntimeError(f"{f.label} mode {mode} {profile} "
                           f"PC={vm.reg_read(PC):#x} LR={vm.reg_read(LR):#x} "
                           f"SP={vm.reg_read(SPR):#x} args={tuple(map(hex,args(vm)))}: {error}") from error

    if mode==1:
        assert args(vm)[0]==output, (f.label, profile, hex(args(vm)[0]), hex(output))
    assert_abi(vm,SP,saved)
    actual = snapshot(prediction["stores"])
    final_stack = bytes(vm.mem_read(STACK,4096))
    assert final_stack[:0x600]==stack[:0x600] and final_stack[0x800:]==stack[0x800:]
    assert all(vm.mem_read(page,4096)==value for page,value in pages.items())
    if profile=="observed":
        assert writes==prediction["stores"], (f.label,mode,writes,prediction["stores"])
        assert all(pcs[pc]==1 for pc in {call, branch, provider, worker_bl, worker_bl+4, WORKER, END-4}), (
            f.label,mode,[(hex(p),pcs[p]) for p in (call, branch, provider, worker_bl, worker_bl+4, WORKER, END-4)])
        assert list(prediction["calls"])==called, (f.label,mode,called,prediction["calls"])
    return dict(data_sha256=sha256(actual).hexdigest(),
                stack_sha256=sha256(final_stack).hexdigest(),
                final_regs=tuple(vm.reg_read(reg) for reg in (*REG,SPR,LR,PC))), pcs, local_steps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("index",type=Path)
    options = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled")
    image = options.image.read_bytes()
    logical, rows, body = identity(image,options.index)
    cases = []
    coverage = {mode:Counter() for mode in PROVIDER}
    edges = Counter()
    counts = Counter()
    windows = [(mode,window) for mode in (20,21) for window in CALLERS] + [(1,ALT_CALLER)]
    for f in base_fixtures():
        for (mode,window), fill in product(windows,(0xA5,0x5A)):
            prediction = model(f,mode)
            observed, pcs, steps = replay(image,f,mode,window,fill,prediction,"observed")
            for profile in ("hook-free","checkpoint"):
                control, _, _ = replay(image,f,mode,window,fill,prediction,profile)
                assert control==observed, (f.label,mode,window,profile)
            counts[mode] += 1
            coverage[mode].update(pc for pc,_ in steps)
            edges.update(tuple(edge) for edge in steps)
            cases.append(dict(fixture=asdict(f), mode=mode, start=hex(window[0]),end=hex(window[2]),fill=fill,
                              **prediction, **observed, instructions=sum(pcs.values())))
    starts = {i.address for i in body}
    reached = set().union(*(set(c) for c in coverage.values()))
    assert reached==starts, (sorted(starts-reached),sorted(reached-starts))
    assert set(WORKER_EDGES)<=reached
    branch_edges = {}
    for i in body:
        if i.mnemonic.split(".")[0] in ("cbz","cbnz","bhi","bls","bhs","bne"):
            branch_edges[hex(i.address)] = dict(
                target=edges[(i.address,int(i.op_str.rsplit("#",1)[1],16))],
                fallthrough=edges[(i.address,i.address+i.size)])
    unreachable_zero_spans = {"0x63af6ee8","0x63af6f46","0x63af6fe4","0x63af7050"}
    assert len(branch_edges)==16
    assert {pc for pc, hits in branch_edges.items() if not hits["target"]}==unreachable_zero_spans
    assert all(hits["fallthrough"] for hits in branch_edges.values())
    # The instruction observer records executed Thumb instruction starts.
    # A failed predicate skips to the next instruction, or to the else arm.
    predicated_edges = {}
    local_ops = {op.address: op for op in body}
    for op in body:
        if op.mnemonic not in ("it", "ite"):
            continue
        then_start = op.address + op.size
        otherwise = then_start + local_ops[then_start].size
        true_hits = edges[(op.address, then_start)]
        false_hits = edges[(op.address, otherwise)]
        assert true_hits and false_hits, (hex(op.address), true_hits, false_hits)
        predicated_edges[hex(op.address)] = dict(condition=op.op_str, taken=true_hits, skipped=false_hits)
    assert len(predicated_edges) == 6
    print(json.dumps(dict(image_sha256=IMAGE_SHA256, index_sha256=logical, rows=rows,
                          tool_versions=dict(unicorn=u.__version__,capstone=capstone.__version__),
                          modes=counts, profiles=("observed","hook-free","checkpoint"), limit=LIMIT,
                          worker_coverage={m:len(c) for m,c in coverage.items()},
                          worker_native_starts=len(starts), worker_reached=len(reached),
                          unvisited=list(map(hex,sorted(starts-reached))), branch_edges=branch_edges,
                          predicated_edges=predicated_edges,
                          max_instructions=max(c["instructions"] for c in cases),cases=cases),
                     sort_keys=True, indent=2))


if __name__=="__main__":
    main()
```
