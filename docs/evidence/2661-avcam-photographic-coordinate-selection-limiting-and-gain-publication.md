# E2661 — Stock photographic coordinate selection, limiting and gain publication

## Verified function grades

| Fixed index key | Indexed size | Incoming stock BL | Native instruction starts reached | Grade at the pinned revisions | Grade in this record |
| --- | ---: | --- | ---: | --- | --- |
| `0x63af8d6c` | 1,084 B | `0x63d972ba` in `0x63d972b4` | 173/334 | UNMAPPED | DECOMPILED |
| `0x63af8bcc` | 346 B | `0x63af916a` in `0x63af8d6c` | 121/121 | DECOMPILED | SPEC_READY |
| `0x63af9e88` | 420 B | `0x63d972c2` in `0x63d972b4` | 152/152 | DECOMPILED | SPEC_READY |
| `0x63d972b4` | 52 B | 15 indexed BL sites in 15 owners | 20/20 | SPEC_READY | SPEC_READY, zero credit |

The counts exclude inline TBH and TBB tables and trailing data. The exclusive native bounds are `0x63af918a`, `0x63af8d14`, `0x63afa01c` and `0x63d972e8`, respectively. The 346-byte index span includes literal data and part of the separately credited routine with native entry 0x63af8d20 and key 0x63af8d26. The receipts distinguish full indexed spans from concatenated native instruction bytes and reproduce the three pre-existing ledger body digests.

## Original calls and ordinary numerical contracts

Both replay windows start at the instructions setting up the bridge call, after [E2658](2658-avcam-color-coordinate-selectors-three-and-four-and-color-correction-handoff.md)'s separate selector return. The BLs at `0x63d8eda2` and `0x63d8ede2` return to `0x63d8eda6` and `0x63d8ede6` through the bridge's original tail branch to `0x63af9278`. The bridge calls the selector at `0x63af8d6c`, whose child at `0x63af8bcc` limits the first pair, then calls the adjustment owner at `0x63af9e88` and the gain publisher at `0x63af95c8`. The selected, cached, prior, staged strategy, reference and previous pairs occupy different fields. The strategy decoy at color record +0x18 stays intact. The verifier checks the complete private data arena, ordered non-stack stores, native return PCs, SP and r4-r11. The two caller windows end at their actual bridge return PCs.

### Selection and first publication at `0x63af8d6c`

The TBH targets are independently decoded from stock bytes. The corpus takes 21 in-table modes and one above-table value. It checks selections from color +0x14, color +0x4c, color +0x1c, linked parameter records and immediate fixed pairs. Mode 28 reads the two halfwords at parameter +0x630 and +0x632. With (19411, 20213) staged there, the stock selector publishes that pair. It verifies the +0x42 and +0x7a overrides, both above-table sources, and the mode-3 submode-11 route through `0x63d9720a` with its ordinary +0x14 return selected. Mode 29 passes its two distinct signed keys to [E2358](2358-avcam-paired-color-calibration-curves-and-round-trip.md)'s `0x63ae5b50` at `0x63af90a8` and `0x63af90b8`. The oracle uses the 19 stock knots, two independent positive endpoint vectors, strict interior selection and signed division toward zero. At keys (-7541, 20213), the resulting pair is (1057, 1622). Endpoint and near-knot cases vary both lanes.

With the mode-22 byte gate set, request 32 loads the pair at tuning +0x194, request 43 loads +0x198, and other requests load +0x19c. The six request values 31, 32, 33, 42, 43 and 44 distinguish the three records. With the gate clear, the code multiplies the request byte by 100 and calls `0x63ae5c10` at `0x63af8efc`. With the [E2361](2361-avcam-calibrated-color-level-selection-and-reciprocal-limits.md) table gates clear, the stock wrapper and its native fallback return a packed pair. For request 73, the input is 7300 and the result is (10675, 29053). The containing owner proceeds through `0x63af9160/64` to store the selected pair at color +0x54/+0x56. Its child at `0x63af916a` returns to `0x63af916e`, and `0x63af9172` writes that return at +0x58. The original `0x63af8b1c` supplies the word subsequently stored at color +0x4c and diagnostic destination +0x1d4. Both stores are checked before the owner's POP returns to `0x63d972be`.

This supports DECOMPILED. Remaining selection arms include the mode-1 and mode-2 paths through `0x63acaf00` and `0x63aed118`, the mode-13-15 and mode-16 paths through `0x63d969de` or `0x63d962e4` and `0x63af3d30`, and the mode-17, 20 and 21 providers. The override bank guarded by flags +3 and the other original E2361 calibrated-table choices are outside the replay.

### Limiting and cache state at `0x63af8bcc`

Movie bypass can return either the selected pair or the prior pair depending on history +0xc and parameter +4 bit 6. The ordinary nonmovie branch updates the stored sensor and mode. It uses the new pair directly when the sensor frame count is clear, the history kind is exempt, or the cached identity/mode conditions permit it. The active branch takes either stock distance provider. The alternate provider is verified on its early absolute-distance route with the positive threshold above both differences. A changed sensor, changed mode and a latched state independently enable limiting in the fixtures.

Let `T = clip(frames,1,3) * flags_u16[0x18c] * flags_u8[0x17d]`. The positive configured numerator is the product of `profile_u16[0x1d0]` and `flags_u16[0x18e]`. The limiter passes the numerator biased by `floor(T/2)` and the denominator to the original divider. It caps the integer quotient at 65535. For each lane it scales this limit by that lane's distance divided by the greater of the two distances, using the unbiased unsigned divider. If both distances are zero the ratio division is skipped. Each prior lane then moves toward its selected endpoint by at most its scaled step. The code writes the step at offset +0x2ea in the object referenced by descriptor +8. It stores a byte at the start of the state object referenced by descriptor +0x20 to indicate whether the result differs from the selected pair. Both lane orderings, equal distances, coincident pairs and a quotient above the cap are exercised. From prior (2300, 3100) toward (4200, 1600), the division is floor(196701/234) = 840, the smaller-lane division is floor(1260000/1900) = 663 and the native result is (3140, 2437).

For the same positive frame count and matching sensor and mode, a clear latch returns (4200, 1600), and a set latch returns (3140, 2437). History kinds 8, 9, 10, 17 and 18 bypass the limit. The adjacent kinds 7, 11, 16 and 19 take it with the latch set. This row reaches its original return with the preserved caller frame in every tested case. The downstream calibrated-distance rules past `0x63af47e8/0x63af47ec` when both differences meet the alternate provider's threshold remain outside this contract.

### Adjustment and second publication at `0x63af9e88`

The owner loads its initial pair from color +0x4c. It independently reads the signed step at flags +0x1f, the mode-4 scale inputs, the two packed halfword operands and the adjustment table selected by flags +0x44 and +0x48. The receipt covers the ordinary zero adjustment, all four legacy table arms and their out-of-range default, the mode-4 pair, the three signed mode-5 table arms, and both bypass gates. All five numerical arguments are checked at the original call at `0x63af9fdc`, including the signed shift and wrapped vertical offset.

The checked `0x63af9cf8` profile takes its linear-plus-reciprocal route. With the neutral thresholds in the fixtures it projects the packed pair onto the selected line, converts the projected upper coordinate to a positive level and carries the projection difference through conversion back. It applies the signed horizontal delta in reciprocal space. For level `L` and a signed table adjustment `x`, let `R = floor((2048000000 + floor(L/2))/L) + (x << 11)`. When x is nonzero, the new level is `floor((2048000000 + floor(R/2))/R)`. The local linear term adds `100 × s16(step) + trunc(s16(flags[+0x22])/10)`. The verifier checks the actual signed projection division and both reciprocal division arguments and results. The temperature byte and the mode-4 step byte are signed. At a signed step of −1, (12000, 33000) becomes (12054, 32785). With temperature zero and a halfword of −19, the signed division contributes −1 and the result is (11997, 33011). The staged profile leaves the extra vertical correction gates clear. Controls with independently staged signed per-lane corrections check both sides of profile +8 bit 1. The stock Q14 adjustment finishes either in the first owner's helper or in `0x63af9e88`'s own selected child, with four native divisions and the correct pair placement. In the distinct-four fixture, the signed projection gives -1494 from -764928 divided by 512, and the two reciprocal divisions give 350865 and 6480. The second publication is (11953, 35894). The owner writes color +0x50 at `0x63afa008` and destination +0x1d8 at `0x63afa00e`, then restores the caller frame at `0x63d972c6`.

The complete admitted owner routes support SPEC_READY. The alternate reciprocal-domain child arm starting at `0x63af9da6`, the gated vertical correction at `0x63af9e24` and the flags +0xb0 equals-one branch at `0x63d973c4` remain outside the modeled child contracts. The full local owner coverage includes both outcomes of its test deciding whether to call that last correction helper.

### Four gain vectors and the original return

The original gain owner at `0x63af95c8` consumes the two publications and the separate reference and previous pairs. The ordinary profile uses flags +0x1b8/+0x1a8 for those last two sources. One alternate control uses color +0x1c/+4. The input knots ascend, flags +0x20 is clear, and each biased affine numerator fits a signed 32-bit word. For each coordinate the affine divider receives `(coordinate-input0) * (output1-output0) + floor(span/2)` and the positive input span. The signed quotient truncates toward zero, and its sum with output0 is clipped to 1-65535. The stock reciprocal divider receives `2^21` and the selected positive ordinate. The gain is its integer quotient capped at 65535. The corpus includes increasing and decreasing output ordinates, both input endpoints and capped gains. A descending line with a biased numerator of −30000 and a span of 60000 returns quotient zero. This yields the gain pair (3495, 2621). The observed replay checks all eight reciprocal calls and all eight selected affine divisions in each case.

| Publication | Source in the distinct-four fixture | Gain pair |
| --- | --- | --- |
| Color +0x5c | First published pair (13001, 31700) | (265, 115) |
| Color +0x64 | Second published pair (11953, 35894) | (287, 102) |
| Color +0x6c | Separate reference (17999, 19800) | (195, 180) |
| Color +0x74 | Separate previous pair (9333, 20123) | (360, 178) |

Each vector is stored as halfwords `(gain_x, 256, 256, gain_y)`. The verifier also checks the count byte at +0x90, the six halfword stores at destination +0x35c through +0x366, and the subsequent neutral outputs of the bridge's tail callee. The gain owner and all consulted dependencies keep their existing credit.

## Credit audit and provenance

Address queries for the three nested rows and bridge yielded no standalone claim at the three audited revisions. E2358 and E2361 cover numerical dependencies, and [E2166](2166-avcam-packed-color-coefficient-interpolation-and-rounding.md) and [E2206](2206-avcam-complete-packed-interpolation-and-coefficient-selection.md) cite another child call. E2658 establishes the bridge context. E2661 begins after strategy publication and ends before the color correction dispatcher. [E2660](2660-avcam-color-coefficient-vectors-q8-blends-and-sample-corrections.md) covers the later coefficient window. The related repository catalog supplied no identity-matched arithmetic contract for these three ILCE-6400 v2.00 owners.

The exact keys and Thumb-tagged, decimal and unprefixed spellings were audited at `b815f002`, `72a561c6` and `3f861ca7`. The 234, 275 and 203 respective S9R handwritten notes and their histories contain no exact booking for these addresses. The first owner is only referenced as a caller or callee. The second has the linked-v3 DECOMPILED booking introduced by `af2d85ed`. The third has the linked-v5 DECOMPILED booking introduced by `9cab417d`. The bridge's linked-v4 booking at `38ce45d1` is superseded by its linked-v11 SPEC_READY upgrade at `6097217f`. An independent audit of `fc1ee6f8` and `7af4ee35` finds the same exact owners and excludes the adjacent entry aliases. The gain owner keyed at `0x63af95ca` and the conversion child at `0x63af9cfa` have independent prior credit. The net changes are UNMAPPED -1, DECOMPILED -1 and SPEC_READY +2, which add 1.4 maturity units to the 58,144-function denominator. The weighted gain is 0.0007223445 percentage points.

## Replay checks and scope

Each stock extraction executes 380 fixtures per profile, composed of 95 cases across the two original call sites and two guard fills. The profiles are an observed continuous run, a hook-free continuous run and a hook-free run split at original calls and returns. All three profiles agree on the complete private output, preserved frame, final registers and full stack hash. Execution reaches at most 3,182 instruction starts in an observed case under a 12,000-instruction cap per segment. Executable guest pages are read/execute only and retain the original bytes. Host-provided fields are confined to designated data records. All admitted callees execute their stock code. The original producers of the live calibration tables and the physical image response remain open.

Early harness runs stopped at an unmapped read at `0x63aecfc8` in the gain path and at `0x63af9af2` in an adjustment case. Other setup attempts exposed incorrect fixture fields, a TBB decoding error and a gain product outside the admitted signed-word domain. The final replay supplies the ordinary gain fields and checks the signed-word bound before execution. The separate table adjustment with flags +0x20 set still requires its own calibrated table and remains outside this record.

The first 284 fixture results reproduce the original packet, including the numerical outputs, observed instruction counts, and stack and record hashes. The 96 additional runs per profile distinguish the mode-22 and mode-28 record sources, the history exemptions, the latch, the signed step and halfword, and truncation on descending output lines. The initial paired receipt, including its Python patch version, had SHA-256 `037a09f063f1e507c7d5c0c747ec36c0584547e1646ac5abf5a118f4f831a097`.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in coordinate_gain_bridge; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `coordinate_gain_bridge.py` | `23cfa59eb2e95c857083eb0ec8aa46c04a6f82b7b9587a3eb681246539e56657` |

## coordinate_gain_bridge.py

```python
"""Reproduce the E2661 stock photographic bridge and its three nested owners."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import capstone
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635C6000
PARAM, PROFILE, TUNING = 0x643349B8, 0x64338060, 0x6442D768
RAM, STACK, SP = 0x16000000, 0x16007000, 0x16007800
ROOT, FLAGS, HIST, DESC, CELLS, DEST, DIAG, COLOR, STATE, SENSOR = (
    RAM + n for n in (0x100, 0x400, 0x800, 0xC00, 0xD00, 0x1000, 0x1800, 0x1C00, 0x2000, 0x2100)
)
CODE = {
    0x635D9000, 0x635DA000, 0x63AB8000, 0x63AD5000, 0x63AD6000,
    0x63AE5000, 0x63AEC000, 0x63AED000, 0x63AF4000, 0x63AF8000, 0x63AF9000, 0x63AFA000,
    0x63D11000, 0x63D8D000, 0x63D8E000, 0x63D90000, 0x63D91000,
    0x63D94000, 0x63D96000, 0x63D97000,
}
DATA = {n & ~4095 for n in (PARAM, PARAM+0xC54, PROFILE, TUNING, 0x645A3CB4,
                             0x645A5C48, 0x645A6D1C, 0x63E696E6)}
OWNER_BODY_END = {0x63AF8D6C:0x63AF918A, 0x63AF8BCC:0x63AF8D14,
                  0x63AF9E88:0x63AFA01C, 0x63D972B4:0x63D972E8}
OWNER_ROWS = {0x63AF8D6C: 1084, 0x63AF8BCC: 346, 0x63AF9E88: 420, 0x63D972B4: 52}
CALLERS = ((0x63D8ED9E, 0x63D8EDA2, 0x63D8EDA6), (0x63D8EDDE, 0x63D8EDE2, 0x63D8EDE6))
EDGES = {0x63AF916A: 0x63AF8BCC, 0x63D972BA: 0x63AF8D6C, 0x63D972C2: 0x63AF9E88,
         0x63D972D8: 0x63AF95C8, 0x63AF9FDC: 0x63AF9CF8}
REG = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
PC, LR, SPR = arm.UC_ARM_REG_PC, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_SP
LIMIT = 12000
MASK = 0xFFFFFFFF
K = 2048000000
X_CURVE = tuple(420 + 71*i + 3*i*i for i in range(19))
Y_CURVE = tuple(3300 - 57*i - 4*i*i for i in range(19))
MODE_FIELD = {4:0x604, 5:0x61C, 6:0x620, 7:0x60C, 8:0x610, 9:0x614, 10:0x608,
              11:0x618, 12:0x184, 18:0x604, 19:0x600, 24:0x600, 28:0x630}
BRANCH = {3:0x63AF8DE6, 4:0x63AF8E30, 5:0x63AF8E3E, 6:0x63AF8E4C, 7:0x63AF8E5A,
          8:0x63AF8E68, 9:0x63AF8E76, 10:0x63AF8E92, 11:0x63AF8E84, 12:0x63AF8ECE,
          18:0x63AF8E30, 19:0x63AF8F2E, 22:0x63AF8EF0, 23:0x63AF9090, 24:0x63AF8F2E,
          25:0x63AF8DDC, 26:0x63AF90D8, 27:0x63AF8F64, 28:0x63AF8F6C, 29:0x63AF909A,
          30:0x63AF90C0, 0:0x63AF90C0}


def pair(xy):
    x, y = xy
    assert 0 <= x <= 65535 and 0 <= y <= 65535
    return x | (y << 16)


def word(raw, address, size=4):
    return int.from_bytes(raw[address-BASE:address-BASE+size], "little")


def clip(n, low=0, high=65535):
    return max(low, min(n, high))


def trunc(a, b):
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


@dataclass(frozen=True)
class Case:
    label: str = "plain"
    mode: int = 3
    selected: tuple = (522, 619)
    prior: tuple = (348, 1617)
    cached: tuple = (621, 1671)
    reference: tuple = (840, 990)
    previous: tuple = (731, 925)
    x_line: tuple = (601, 34501, 100, 60100)
    y_line: tuple = (807, 33807, 200, 60200)
    keys: tuple = (-7541, 20213)
    mode28_pair: tuple = (16384, 16384)
    record_request: int = 32
    forward_request: int = 0
    # The second source in the default selection above 29.
    fallback: tuple = (601, 967)
    movie: int = 0
    history_sub: int = 6
    movie_take_prior: bool = False
    movie_skip_tweak: bool = False
    gain_override: int = 1
    selected_override: int = 0
    frames: int = 0
    state_kind: int = 0
    history_kind: int = 0
    alternate_distance: bool = False
    old_sensor: int = 17
    old_mode: int = 3
    limit_scale: int = 3
    factor: int = 13
    rate: int = 9
    reduction: int = 65528
    tweak: int = 0
    subtype: int = 0
    temperature_step: int = 0
    mode4_step: int = 0
    gain_plus: int = 0
    gain_minus: int = 0
    block_tweak: bool = False
    correction: tuple = (0,0)
    correction_second: bool = False


def fixtures():
    base = Case()
    for mode in BRANCH:
        yield replace(base, label=f"mode-{mode}", mode=mode)
    yield replace(base, label="mode-3-submode-11", history_sub=11)
    yield replace(base, label="correction-first", correction=(271,-1409))
    yield replace(base, label="correction-second", correction=(-873,529), correction_second=True)
    yield replace(base, label="correction-after-tweak", selected=(12600,33000),
                  correction=(221,-1501), correction_second=True, temperature_step=9, tweak=4)
    for request in (59,73,125):
        yield replace(base, label=f"mode-22-forward-{request}", mode=22, forward_request=request)
    yield replace(base, label="override-7a", selected_override=0x7A)
    yield replace(base, label="override-42", selected_override=0x42)
    yield replace(base, label="above-table-original", mode=30, gain_override=0)
    for x, y in ((-32768,32767),(-3641,3641),(0,-1),(1,0),(14563,-14563)):
        yield replace(base, label=f"curve-{x}-{y}", mode=29, keys=(x,y))
    yield replace(base, label="movie-selected", movie=1)
    yield replace(base, label="movie-prior", movie=1, history_sub=7, movie_take_prior=True)
    yield replace(base, label="movie-tweak-bypass", movie=1, movie_skip_tweak=True,
                  temperature_step=7, tweak=4)
    for n, (prior, selected, frames, limit) in enumerate((
        ((2300,3100),(4200,1600),2,3),
        ((4200,1600),(2300,3100),1,7),
        ((1800,3900),(1717,4101),8,12),
        ((1500,2200),(1300,2600),2,100),
        ((2400,1900),(2400,2500),3,4),
        ((2600,2600),(2900,2300),3,12),
    )):
        yield replace(base, label=f"limit-{n}", prior=prior, selected=selected, frames=frames,
                      old_sensor=19, limit_scale=limit)
    yield replace(base, label="limit-alternate-distance", frames=2, old_sensor=19,
                  alternate_distance=True)
    yield replace(base, label="limit-step-cap", frames=1, old_sensor=19, limit_scale=1024)
    yield replace(base, label="limit-equal", selected=base.prior, frames=3, old_sensor=19)
    yield replace(base, label="limit-exempt-history", frames=2, old_sensor=19, history_kind=8)
    yield replace(base, label="limit-old-mode", frames=2, old_mode=4)
    yield replace(base, label="limit-latched", frames=2, state_kind=1)
    yield replace(base, label="tweak-gate", selected=(13200,31000), block_tweak=True,
                  temperature_step=11, tweak=4)
    for n, (mode, tweak, subtype, dt, step) in enumerate((
        (3,0,0,6,0), (3,1,1,18,0), (3,1,2,11,0), (3,1,3,13,0),
        (3,1,4,8,0), (3,4,0,15,0), (3,5,1,17,0), (3,5,2,20,0),
        (3,5,0,9,0), (3,1,5,7,0), (4,0,0,5,3),
    )):
        p = (12600+n*51, 33000+n*110)
        yield replace(base, label=f"tweak-{n}", mode=mode, selected=p, temperature_step=dt,
                      tweak=tweak, subtype=subtype, mode4_step=step,
                      gain_plus=33, gain_minus=62)
    for lane, field in enumerate(("selected","reference","previous")):
        yield replace(base, label=f"vary-{field}", **{field:(911+lane*63,1570+lane*59)})
    yield replace(base, label="distinct-four", movie=1, history_sub=7, movie_take_prior=True,
                  prior=(13001,31700), reference=(17999,19800), previous=(9333,20123),
                  temperature_step=12, tweak=4)
    yield replace(base, label="descending-gain-lines", x_line=(26000,600,100,60100),
                  y_line=(15000,807,200,60200))
    yield replace(base, label="gain-cap", selected=(100,200),
                  x_line=(1,34501,100,60100), y_line=(9,33807,200,60200))
    yield replace(base, label="gain-endpoints", selected=(100,60200), reference=(60100,200))


    yield replace(base, label="mode-28-parameter", mode=28, mode28_pair=(19411,20213))
    for request in (31, 32, 33, 42, 43, 44):
        yield replace(base, label=f"mode-22-record-{request}", mode=22, record_request=request)
    active = replace(base, selected=(4200,1600), prior=(2300,3100), frames=2)
    yield replace(active, label="cache-match")
    yield replace(active, label="cache-match-latched", state_kind=1)
    for kind in (7,8,9,10,11,16,17,18,19):
        yield replace(active, label=f"cache-exemption-{kind}", state_kind=1, history_kind=kind)
    for temp, gain, mode4_step in ((-1, 0, 0), (0, -19, 0), (1, -9, 0), (6, -11, -1)):
        mode = 4 if mode4_step else 3
        yield replace(base, label=f"signed-thermal-{temp}-{gain}-{mode4_step}",
                      selected=(12000,33000), mode=mode, mode4_step=mode4_step,
                      temperature_step=temp, gain_plus=gain)
    for chosen in ((105,205), (220,320)):
        yield replace(base, label=f"descending-interior-{chosen[0]}", selected=chosen,
                      x_line=(600,100,100,60100), y_line=(800,300,200,60200))


def selected_pair(c, knots, divisions):
    if c.selected_override or c.mode == 23:
        return c.cached
    if c.mode == 22 and c.forward_request:
        return high_temperature_pair(c.forward_request*100)
    if c.mode == 22:
        return {32: c.selected, 43: (111, 222)}.get(c.record_request, (333, 444))
    if c.mode == 28:
        return c.mode28_pair
    if c.mode == 29:
        values = []
        for key, levels in zip(c.keys, (X_CURVE, Y_CURVE), strict=True):
            i = next((i for i in range(1,18) if key < knots[i]), 18)
            a,b = levels[i-1:i+1]
            x,y = knots[i-1:i+1]
            numerator,denominator = (key-y)*(a-b), x-y
            quotient = trunc(numerator,denominator)
            divisions.append((0x63D90740,numerator,denominator,quotient))
            values.append(b+quotient)
        return tuple(values)
    fixed = {25:(0x2D08,0x6428), 26:(0x3500,0x5028), 27:(0x4000,0x4000)}
    if c.mode >= 30 or c.mode == 0:
        return c.fallback if not c.gain_override else c.reference
    return fixed.get(c.mode,c.selected)


def high_temperature_pair(level):
    assert 0x16A8 < level <= 65535
    offset = level-0x16A8
    return (clip(0x2D08-((0x1234*offset+4096)>>13)),
            clip(0x6428+((0x48D1*offset+4096)>>13)))


def thermal_base(x, y, divisions):
    """E2661's nonfactory-pair lane, with neutral thresholds and quadratic disabled."""
    difference = 4*x-y
    if difference <= 0x4FF7:
        y0, x0, slope = 0x7428, 0x2908, 0x40
    elif difference <= 0x83D7:
        y0, x0, slope = 0x6428, 0x2D08, 0x66
    elif difference <= 0xBFFF:
        y0, x0, slope = 0x5028, 0x3500, 0xAE
    else:
        y0, x0, slope = 0x4000, 0x4000, 0x125
    numerator = (x0-x+((slope*(y0-y)+128)>>8))*256
    denominator = (slope+64)*4
    offset = trunc(numerator,denominator)
    divisions.append((0x63AD5EE6,numerator,denominator,offset))
    new_y = clip(y+4*offset)
    # This fixture domain stays in the last positive branch of 0x63ad6374.
    assert new_y > 0x6428
    return 0x16A8 + ((0x71*(new_y-0x6428)+128)>>8), new_y-y


def wide_tweak(c, first):
    t = c.temperature_step + (c.mode4_step*7 if c.mode == 4 else 0)
    if c.tweak == 1:
        x, y = {1:(63,0),2:(-31,0),3:(0,47),4:(0,-53)}.get(c.subtype,(0,0))
    elif c.tweak == 4:
        x, y = -17,19
    elif c.tweak == 5:
        x, y = {1:(-9,11),2:(13,-7)}.get(c.subtype,(5,-3))
        y *= 19
    else:
        x = y = 0
    args = (pair(first), t & 65535, pair((c.gain_plus & 65535,c.gain_minus)),
            (x<<11)&MASK, y&65535)
    active = not (c.movie and c.movie_skip_tweak) and not c.block_tweak and any(args[1:])
    if not active:
        return first, None, []
    divisions = []
    level, delta = thermal_base(*first,divisions)
    step = t*100+trunc(c.gain_plus,10)
    if c.gain_plus:
        divisions.append((0x63AF9D58,c.gain_plus,10,trunc(c.gain_plus,10)))
    if x:
        reciprocal = (K+level//2)//level
        adjusted = reciprocal + (x<<11)
        assert adjusted > 0
        changed = (K+adjusted//2)//adjusted
        divisions.extend(((0x63AF9D74,K+level//2,level,reciprocal),
                          (0x63AF9D88,K+adjusted//2,adjusted,changed)))
        level = changed
    level = clip(level+step)
    # 0x6480 in the admitted >5800 level range only.
    normalized = high_temperature_pair(level)
    out = (clip(normalized[0]-(delta>>2)),clip(normalized[1]-delta))
    assert all(0 < n < 65535 for n in out)
    return out, args, divisions


def adjust_pair(xy, correction, divisions):
    result = []
    for lane,change in zip(xy,correction,strict=True):
        if not change:
            result.append(lane)
            continue
        fixed = ((16384-change)<<15) if change<0 else ((32768-change)<<14)
        factor = (fixed+16384)//32768
        numerator = lane*factor+8192
        adjusted = numerator//16384
        divisions.extend(((0x63D9026A,fixed+16384,32768,factor),
                          (0x63D9026A,numerator,16384,adjusted)))
        result.append(clip(adjusted,1))
    return tuple(result)


def model(c, knots):
    divisions = []
    raw = selected_pair(c,knots,divisions)
    step = None
    stores = [(COLOR+0x54,2,raw[0]),(COLOR+0x56,2,raw[1])]
    if c.movie:
        child = c.prior if c.history_sub == 7 and c.movie_take_prior else raw
    else:
        stores.extend(((STATE+2,1,17),(STATE+1,1,c.mode)))
        bypass = (not c.frames or c.history_kind in (8,9,10,17,18) or
                  (c.state_kind != 1 and c.old_sensor == 17 and c.old_mode == c.mode))
        if bypass:
            child = raw
        else:
            denominator = clip(c.frames,1,3)*c.factor*c.rate
            numerator = c.reduction*c.limit_scale + denominator//2
            step = min(65535,numerator//denominator)
            distances = [abs(a-b) for a,b in zip(raw,c.prior,strict=True)]
            span = max(distances)
            steps = [distance*step//span for distance in distances] if span else [step,step]
            child = tuple(a+(1 if b>=a else -1)*min(n,d)
                          for a,b,n,d in zip(c.prior,raw,steps,distances,strict=True))
            divisions.append((0x63D9026A,numerator,denominator,numerator//denominator))
            if span:
                small = min(distances)*step
                divisions.append((0x63D971A4 if distances[0]<distances[1] else 0x63D971B6,
                                  small,span,small//span))
            stores.append((DIAG+0x2EA,2,step))
        stores.append((STATE,1,int(child!=raw)))
    first = adjust_pair(child,c.correction,divisions) if not c.correction_second else child
    stores.extend(((COLOR+0x58,4,pair(child)),(COLOR+0x4C,4,pair(first)),(DEST+0x1D4,4,pair(first))))
    second, tweak_args, extra_divisions = wide_tweak(c,first)
    divisions.extend(extra_divisions)
    if c.correction_second and not (c.movie and c.movie_skip_tweak) and not c.block_tweak:
        second = adjust_pair(second,c.correction,divisions)
    stores.extend(((COLOR+0x50,4,pair(second)),(DEST+0x1D8,4,pair(second))))
    if c.movie:
        stores.extend(((COLOR+0x8C,4,0),(COLOR+0x50,4,pair(second)),(DEST+0x1D8,4,pair(second))))
    assert c.gain_override or not c.movie
    source_pairs = (first,second,c.reference,c.previous) if c.gain_override else (first,second,c.fallback,(677,1089))
    vectors, before_gain = [], []
    for xy in source_pairs:
        lanes = []
        for coord,(out0,out1,in0,in1) in zip(xy,(c.x_line,c.y_line),strict=True):
            n, d = (coord-in0)*(out1-out0)+(in1-in0)//2, in1-in0
            assert 0 < d and -(1<<31) <= n < (1<<31)
            q = trunc(n,d)
            divisions.append((0x63AECECC,n,d,q))
            lanes.append(clip(out0+q,1))
        before_gain.append(tuple(lanes))
        vectors.append(tuple(min(65535,(1<<21)//n) for n in lanes))
    for offset,(x,y) in zip((0x5C,0x64,0x6C,0x74),vectors,strict=True):
        stores.extend(((COLOR+offset,4,pair((x,256))),(COLOR+offset+4,4,pair((256,y)))))
    stores.append((COLOR+0x90,1,8))
    stores.extend((DEST+0x35C+2*i,2,v)
                  for i,v in enumerate((*vectors[0][:1],256,vectors[0][1],vectors[1][0],256,vectors[1][1])))
    stores.extend((COLOR+0x7C+4*i,4,v) for i,v in enumerate((0x01000100,0x01000100,0x40004000,0x40004000)))
    stores.extend((DEST+0x368+2*i,2,0x4000) for i in range(3))
    return dict(raw=raw, first=first, child=child, second=second, step=step, stores=stores,
                divisions=divisions, vectors=vectors, source_pairs=source_pairs,
                pre_gain=before_gain, tweak_args=tweak_args)


def stage(c, fill):
    data = bytearray([fill])*(STACK-RAM)
    overlay = {}

    def put(address, fmt, *values):
        value = pack("<"+fmt, *values)
        if RAM <= address < STACK:
            offset = address-RAM
            data[offset:offset+len(value)] = value
        else:
            overlay[address] = value

    put(ROOT,"2I",FLAGS,HIST)
    put(DESC,"9I",CELLS,0,DIAG,COLOR,0,0,0,0,STATE)
    put(CELLS,"I",DEST)
    put(FLAGS+1,"3B",c.movie,0,0)
    put(FLAGS+0x1C,"b",c.mode4_step)
    put(FLAGS+0x1F,"bBBhHB",c.temperature_step,0,0,c.gain_plus,c.gain_minus,0)
    put(FLAGS+0x27,"B",0)
    put(FLAGS+0x28,"B",5)
    put(FLAGS+0x41,"4B",int(c.block_tweak),int(c.selected_override==0x42),c.gain_override,c.tweak)
    put(FLAGS+0x48,"I",c.subtype)
    put(FLAGS+0x7A,"B",int(c.selected_override==0x7A))
    put(FLAGS+0x7C,"I",3)
    put(FLAGS+0xA8,"hh",*c.keys)
    put(FLAGS+0xAC,"2hB",*c.correction,0)
    put(FLAGS+0xB8,"B",int(not c.forward_request))
    put(FLAGS+0x1B,"B",c.forward_request or c.record_request)
    put(FLAGS+0xC8,"I",SENSOR)
    put(FLAGS+0xDE,"B",0)
    put(FLAGS+0x17D,"B",c.rate)
    put(FLAGS+0x18C,"2H",c.factor,c.reduction)
    put(FLAGS+0x1A8,"2H",*c.previous)
    # Override pair at +1b8 belongs to the gain source. The above-table selector
    # also reads that field when +43 is set, so use the same bytes in both checks.
    put(FLAGS+0x1B8,"2H",*c.reference)
    put(HIST,"B",c.history_kind)
    put(HIST+3,"2B",0,c.mode)
    put(HIST+0xB,"2B",2 if c.movie_skip_tweak else 0,c.history_sub)
    put(HIST+0x88,"8H",*c.x_line,*c.y_line)
    put(HIST+0x334,"B",2)
    put(COLOR+4,"2H",677,1089)
    put(COLOR+0x14,"2H",*c.selected)
    put(COLOR+0x1C,"2H",*c.fallback)
    put(COLOR+0x18,"2H",777,1233)
    put(COLOR+0x4C,"2H",*c.cached)
    put(COLOR+0x58,"2H",*c.prior)
    put(STATE,"3B",c.state_kind,c.old_mode,c.old_sensor)
    put(SENSOR,"B",17)
    put(SENSOR+0x20,"B",c.frames)
    put(PARAM,"4B",0,0,0,1)
    put(PARAM+0xE,"B",0x60)
    put(PROFILE+0x1D0,"H",c.limit_scale)
    put(PARAM+0x433,"B",7)
    put(PARAM+0x630,"2H",*c.mode28_pair)
    put(PARAM+0xC50,"B",0)
    put(PARAM+0xC54,"4H",65535,0,1024,0)
    for offset in set(MODE_FIELD.values())-{0x630,0x184}:
        xy = c.selected if offset == MODE_FIELD.get(c.mode) else (177+offset,399+offset)
        put(PARAM+offset,"2H",*xy)
    put(PROFILE,"B",0)
    put(PARAM+4,"B",64 if c.movie_take_prior else 0)
    put(PROFILE+8,"B",int(not c.alternate_distance)+2*int(c.correction_second))
    put(PARAM+0x804,"B",128)
    put(PARAM+0x1F6,"2B",0,0)
    put(PROFILE+0x180,"19H",*X_CURVE)
    put(PROFILE+0x1A6,"19H",*Y_CURVE)
    put(TUNING+0x70,"4H",63,31,47,53)
    put(TUNING+0x78,"2B",17,19)
    put(TUNING+0x80,"8b",5,-9,13,71,-3,11,-7,77)
    put(TUNING+0x184,"2H",*c.selected)
    put(TUNING+0x194,"6H",*c.selected,111,222,333,444)
    return data, overlay


def assert_abi(vm, sp, saved):
    assert vm.reg_read(SPR) == sp, hex(vm.reg_read(SPR))
    assert tuple(vm.reg_read(reg) for reg in REG[4:12]) == saved


def read_word(vm, address, size=4):
    return int.from_bytes(vm.mem_read(address,size),"little")


def args(vm):
    return tuple(vm.reg_read(reg) for reg in REG[:4])


def replay(image, c, caller, fill, expected, profile):
    start, call, end = caller
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted(CODE | DATA):
        chunk = image[page-BASE:page-BASE+4096]
        assert len(chunk)==4096
        vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in CODE else 0))
        vm.mem_write(page,chunk)
    vm.mem_map(RAM,STACK-RAM,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    data, overlay = stage(c,fill)
    vm.mem_write(RAM,bytes(data))
    for address,value in overlay.items():
        assert address&~4095 in DATA and address&~4095 not in CODE
        vm.mem_write(address,value)
    stack = bytes([fill^255])*4096
    vm.mem_write(STACK,stack)
    saved = ROOT,0xA5C53507,DESC,0xAB554177,0x9CC8D965,0x87F2E620,0x37A2BAE1,0x192291C4
    for reg,value in zip(REG[4:12],saved,strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(SPR,SP)
    vm.reg_write(LR,0x14901001)
    vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
    vm.reg_write(arm.UC_ARM_REG_C1_C0_2,0xF<<20)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,1<<30)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)

    writes, pcs, divisions, gain_pairs, gain_args, reciprocal_args = [],Counter(),[],[],[],[]
    frames = {}
    check_sites = {0x63AF916E:(0x63AF916A,expected["child"]),
                   0x63D972BE:(0x63D972BA,expected["first"]),
                   0x63D972C6:(0x63D972C2,None),
                   0x63D972DC:(0x63D972D8,None)}
    branch = BRANCH[c.mode]
    signed_divisions = {0x63D90740,0x63AD5EE6,0x63AF9D58,0x63AECECC,0x63AF9D74,0x63AF9D88}
    division_sites = signed_divisions | {0x63D9026A,0x63D971A4,0x63D971B6}

    def check_checkpoint(pc):
        site, value = check_sites[pc]
        assert_abi(vm,*frames[site])
        if value is not None:
            assert args(vm)[0] == pair(value), (c.label,hex(pc),hex(args(vm)[0]),value,divisions,[hex(n) for n in pcs if 0x63AF8C04 <= n <= 0x63AF8D06])
        if pc == 0x63D972C6:
            assert read_word(vm,COLOR+0x50)==read_word(vm,DEST+0x1D8)==pair(expected["second"])
        if pc == 0x63D972DC:
            for offset,(x,y) in zip((0x5C,0x64,0x6C,0x74),expected["vectors"],strict=True):
                assert unpack("<4H",vm.mem_read(COLOR+offset,8))==(x,256,256,y), (c.label,hex(offset),unpack("<4H",vm.mem_read(COLOR+offset,8)),(x,y),gain_args)

    def capture_frame(pc):
        frames[pc] = (vm.reg_read(SPR),tuple(vm.reg_read(reg) for reg in REG[4:12]))

    def observe(vm, pc, _width, _):
        pcs[pc] += 1
        if pc in EDGES and pc != 0x63AF9FDC:
            capture_frame(pc)
        if pc in check_sites:
            check_checkpoint(pc)
        if pc == 0x63AF8BCC:
            assert args(vm)==(COLOR+0x58,COLOR+0x54,ROOT,DESC)
            assert read_word(vm,COLOR+0x54)==pair(expected["raw"])
            assert read_word(vm,COLOR+0x58)==pair(c.prior)
        if pc in (0x63AF8D6C,0x63AF9E88,0x63AF95C8,0x63AF9278):
            assert args(vm)[:2]==(ROOT,DESC)
        if pc == 0x63AF8EFC:
            assert c.forward_request and args(vm)[0]==c.forward_request*100
        if pc == 0x63AF8F00:
            assert args(vm)[0]==pair(expected["raw"])
        if pc == 0x63AF9FDC:
            assert expected["tweak_args"]==(*args(vm),read_word(vm,vm.reg_read(SPR))), (c.label,expected["tweak_args"],args(vm),read_word(vm,vm.reg_read(SPR)))
        if pc in division_sites:
            r0,r1,*_ = args(vm)
            if pc in signed_divisions:
                r0,r1 = (n if n < (1<<31) else n-(1<<32) for n in (r0,r1))
            divisions.append([pc,r0,r1,None])
        if pc-4 in division_sites:
            value = args(vm)[0]
            divisions[-1][3] = value-(1<<32) if pc-4 in signed_divisions and value >= (1<<31) else value
        if pc == 0x63AECFC4:
            assert args(vm)[1]==ROOT
            gain_pairs.append(args(vm)[0])
        if pc == 0x63AF9520:
            assert args(vm)[2]==ROOT
            gain_args.append(args(vm)[1])
        if pc in (0x63AF956E,0x63AF9582):
            reciprocal_args.append(args(vm)[:2])
        if pc in (0x63AF9572,0x63AF9586):
            assert args(vm)[0] == reciprocal_args[-1][0]//reciprocal_args[-1][1]

    def store(vm, _kind, address, size, value, _):
        if STACK <= address < address+size <= SP:
            return
        assert RAM <= address < address+size <= STACK, (hex(vm.reg_read(PC)),hex(address))
        writes.append((address,size,value % (1<<(size*8))))

    if profile == "observed":
        vm.hook_add(u.UC_HOOK_CODE,observe)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    try:
        if profile == "checkpoint":
            for boundary in (0x63D972BA,0x63AF916A,0x63AF916E,0x63D972BE,
                             0x63D972C2,0x63D972C6,0x63D972D8,0x63D972DC):
                vm.emu_start(start|1,boundary,count=LIMIT)
                assert vm.reg_read(PC)==boundary, (hex(boundary),hex(vm.reg_read(PC)))
                if boundary in check_sites:
                    check_checkpoint(boundary)
                else:
                    capture_frame(boundary)
                    if boundary == 0x63AF916A:
                        assert read_word(vm,COLOR+0x54)==pair(expected["raw"])
                        assert read_word(vm,COLOR+0x58)==pair(c.prior)
                start = boundary
        vm.emu_start(start|1,end,count=LIMIT)
    except u.UcError as error:
        raise RuntimeError(f"{c.label}/{profile} at PC={vm.reg_read(PC):#x}, "
                           f"LR={vm.reg_read(LR):#x}, SP={vm.reg_read(SPR):#x}, "
                           f"args={tuple(map(hex,args(vm)))}: {error}") from error
    assert vm.reg_read(PC)==end, ("instruction limit",hex(vm.reg_read(PC)),args(vm))
    assert_abi(vm,SP,saved)
    assert bytes(vm.mem_read(SP,0x800)) == stack[0x800:]
    assert bytes(vm.mem_read(STACK,0x600)) == stack[:0x600]
    assert all(vm.mem_read(address,len(value))==value for address,value in overlay.items())
    actual = bytes(vm.mem_read(RAM,STACK-RAM))
    for address,size,value in expected["stores"]:
        data[address-RAM:address-RAM+size] = value.to_bytes(size,"little")
    assert actual==data, (c.label,[(hex(RAM+i),actual[i],data[i])
                                   for i in range(len(data)) if actual[i]!=data[i]][:24])
    if profile == "observed":
        assert writes == expected["stores"], (c.label,writes,expected["stores"])
        assert [tuple(d) for d in divisions]==expected["divisions"], (c.label,divisions,expected["divisions"])
        assert pcs[branch]==1 and pcs[call]==1
        assert all(pcs[n]==1 for n in check_sites)
        assert pcs[0x63AF9FDC]==int(expected["tweak_args"] is not None)
        assert gain_pairs==[pair(xy) for xy in expected["source_pairs"]]
        assert gain_args==[pair(xy) for xy in expected["pre_gain"]], (c.label,gain_args,expected["pre_gain"])
        assert reciprocal_args==[(1<<21,n) for xy in expected["pre_gain"] for n in xy]
    return (sha256(actual).hexdigest(),
            tuple(vm.reg_read(reg) for reg in (*REG,SPR,LR,PC)),
            sha256(vm.mem_read(STACK,4096)).hexdigest()), pcs


def image_identity(image,index):
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical = verify_index(index)
    slots = {0x645A3CB4:PARAM,0x645A5C48:PROFILE,0x645A6D1C:TUNING}
    assert all(word(image,slot)==target for slot,target in slots.items())
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def opcode(address):
        return next(md.disasm(image[address-BASE:address-BASE+4],address))
    binding, bodies = {}, {}
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,size in OWNER_ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(key,)).fetchall()==[
                (size,"code","prologue")]
            sites = db.execute("SELECT site_va,caller_va,kind FROM call_edge "
                               "WHERE callee_va=? ORDER BY site_va",(key,)).fetchall()
            assert len(sites)==(15 if key==0x63D972B4 else 1)
            for site,_,kind in sites:
                ins = opcode(site)
                assert (kind,ins.mnemonic,ins.op_str)==("bl","bl",f"#{key:#x}")
            binding[hex(key)] = dict(index_size=size,
                                     sha256=sha256(image[key-BASE:key-BASE+size]).hexdigest(),
                                     incoming=[[hex(s),hex(o)] for s,o,_ in sites])
            end = OWNER_BODY_END[key]
            code = list(md.disasm(image[key-BASE:end-BASE],key))
            assert code[-1].address+code[-1].size==end
            inline_data = set(range(0x63AF8DA0,0x63AF8DDC,2)) | {0x63AF9EF4,0x63AF9EF6}
            body = {i.address:bytes(i.bytes) for i in code if i.address not in inline_data}
            binding[hex(key)]["body_sha256"] = sha256(b"".join(body.values())).hexdigest()
            binding[hex(key)]["body_end_exclusive"] = hex(OWNER_BODY_END[key])
            bodies[key] = set(body)
        for site,key in EDGES.items():
            assert opcode(site).mnemonic=="bl" and opcode(site).op_str==f"#{key:#x}"
            # Some helper calls are indexed against their later PUSH or have no indexed entry.
            if key in OWNER_ROWS:
                assert db.execute("SELECT callee_va FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(key,)]
    for mode,target in BRANCH.items():
        if mode<30:
            assert 0x63AF8DA0+2*word(image,0x63AF8DA0+2*mode,2)==target
    knots = unpack_from("<19h",image,0x63E696E6-BASE)
    assert knots[0]==-32768 and knots[-1]==32767 and tuple(sorted(set(knots)))==knots
    assert [binding[hex(key)]["body_sha256"] for key in (0x63AF8BCC,0x63AF9E88,0x63D972B4)] == [
        "a1e99a36c982c49dffa078a119c3b23825da3e01860331b02e796fee071682cb",
        "7c110df88a233f9a24bf2c230ba99cc8f43603d2bf0129d4668b3a21f8226d02",
        "6c67b8a29529eac6e00fd25adac718dcf2f0290b63ce77bec2a34bda4bd0d0d5",
    ]
    return logical, binding, knots, bodies


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("index",type=Path)
    parser.add_argument("--case",help="Run just one named fixture for diagnosis")
    inputs = parser.parse_args()
    if not __debug__:
        parser.error("Run with Python assertions enabled")
    assert u.__version__=="2.1.4" and capstone.__version__=="5.0.7"
    image = inputs.image.read_bytes()
    logical,binding,knots,bodies = image_identity(image,inputs.index)
    cases = [c for c in fixtures() if inputs.case in (None,c.label)]
    assert cases
    coverage, rows = Counter(), []
    for case,caller,fill in product(cases,CALLERS,(0xA6,0x4B)):
        predicted = model(case,knots)
        observed,pcs = replay(image,case,caller,fill,predicted,"observed")
        hook_free,_ = replay(image,case,caller,fill,predicted,"hook-free")
        checkpoint,_ = replay(image,case,caller,fill,predicted,"checkpoint")
        assert observed==hook_free==checkpoint, case.label
        coverage.update(pcs)
        rows.append(dict(case=case.label,fixture=asdict(case),call=hex(caller[1]),stop=hex(caller[2]),fill=fill,
                         **predicted,output_sha256=observed[0],stack_sha256=observed[2],
                         final_registers=observed[1],instruction_count=pcs.total()))
    for key,body in bodies.items():
        covered = body & coverage.keys()
        binding[hex(key)].update(body_instruction_starts=len(body), visited_starts=len(covered),
                                 unvisited_starts=sorted(map(hex,body-covered)))
        if inputs.case is None and key != 0x63AF8D6C:
            assert covered==body, (hex(key),binding[hex(key)]["unvisited_starts"])
    print(json.dumps(dict(image_sha256=IMAGE_SHA256,index_sha256=logical,rows=binding,
                          versions=dict(unicorn=u.__version__,capstone=capstone.__version__),
                          original_knots=knots,runs=len(rows),profiles=3,checks=rows,
                          pc_hits={hex(k):v for k,v in sorted(coverage.items())}),indent=1))


if __name__ == "__main__":
    main()
```
