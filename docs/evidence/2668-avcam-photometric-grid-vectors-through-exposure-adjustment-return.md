# E2668 — Photometric grid vectors through exposure adjustment and native return

The stock ILCE-6400 v2.00 exposure owner computes two vector lengths from staged measurements and returns a signed adjustment through both photographic callers. With both lengths held fixed, a change to the twelve-sample prepass moves the return from −58 to −16. The owner retains its E6012 DECOMPILED grade.

| Stage | Stock instructions and observation |
| --- | --- |
| Caller binding | Run the stock argument preparation at `0x63b634d8` or `0x63b639aa`. Their BLs at `0x63b634ea` and `0x63b639be` enter `0x63b6236c`. The native owner returns to `0x63b634ee` or `0x63b639c2` respectively. Earlier caller operations are outside these post-preparation windows. |
| Preparation and eight-knot curve | The stock selector table and stock function pointer table dispatch to `0x63b603f0` for context modes 0 and 4 or `0x63b60110` for modes 1–3, with selector field `+0x2d0 = 0`. These callbacks install the source curve. The owner picks the two separate E2600 measurements through original BLs `0x63b625a8` and `0x63b6262e`, and the selected correction reaches record `+0x234`. |
| Local correction | The original BL at `0x63b62c64` runs the E2601 publisher in the same execution. The fixtures cover its disabled route and an enabled ascending interpolation route with staged signed coefficient cells. The owner consumes the resulting `+0x240`. |
| First pair | The owner reads both lanes from all 99 packed cells at `0x63b62cc6`, adds them into separate unsigned totals and floors each total divided by 99. It centers the halfword means at 8,192, truncates by 32, multiplies by the sign-selected per-axis byte from the selected coefficient bank, then truncates by 64. The signed pair reaches the original BL `0x63b62de2`. |
| Second pair | The owner subtracts context halfwords at `+0x776/+0x778` from `+0x772/+0x774` and interprets the narrowed differences as signed. It applies the same sign-selected lane coefficients and truncates by 2,048. The resulting signed pair reaches the original BL `0x63b62e92`. |
| Norm output | Both calls receive bit-exact binary64 input encodings and return with the same stack pointer and preserved registers. An independent integer squared-midpoint oracle checks the binary64 result before the stock conversion. The owner stores the truncated lengths in locals `+0x34/+0x38`. With selector zero, both locals hold their native absolute sums. |
| Numerical selection and publication | Limit-block byte `+0x81` selects the two means or the two narrowed differences for record `+0x270/+0x272`. The associated norm goes through the threshold-selected Q8 gain, signed correction interpolation, and update at record `+0x244`. The stock publication at `0x63b6308a–0x63b630ca` writes both input summaries, both norms, gain, weighted norm and the signed bias into the record resolved by `[0x645ac434] = 0x6416e348`. Norm two is written to `+0x646` before norm one at `+0x644`. The owner then writes the ready byte at `+0x2192`. |
| Owner return | An ordinary late history route preserves the ready byte, and a separate reset route clears it. Independent arithmetic checks the history, record halfwords and signed result. The owner stores the low halfword at `0x63b63452` to record `+0x12e`, then sign-extends it and reaches its actual caller continuation. |

For the generated positive packed inputs, the signed vectors include positive, negative and zero components. The integer norm oracle derives each squared sum from the raw records, locates adjacent binary64 significands by integer square root and compares the squared midpoint. In this small integer range, the mathematically floored root agrees with truncating the correctly rounded binary64 norm. The selection oracle separately interpolates the rising and falling gain ramps, applies their plateau and outside value, and evaluates all three correction regions. It verifies the complete writable pages and read-only input preservation and checks AAPCS preservation at both owner return sites. The observed replay checks all 99 visits per case, both call sites and both return bit patterns on Euclidean cases, the two frame stores, and the final publication order. The zero-hook run executes the whole same route on a separate machine and checks the same return and complete memory image.

For seed 18 in mode zero, the horizontal mean is 12,179 and the vertical mean is 8,258 and the raw differences are (−2,806, 7,085). The stock scaled vectors are (248, 5) and (−153, 622), publishing 248 and 640. Selecting means yields weighted length 124 and returns −13. Selecting differences yields 320 and returns −58. Both runs publish both norms and their caller-visible result. The 1,280-case baseline visits 919 distinct owner instruction starts and 2,318 across the admitted stock code. The local E2601 correction runs enabled in 400 cases and disabled in 880 per profile per extract.

The two independent stock extractions reproduced 1,488 complete returns in each execution profile, covering 1,280 original fixtures, 80 geometry checks and 128 byte-gate checks. Four additional controlled stops per extract and profile are counted separately. The extended trace reaches 939 distinct instruction starts in the indexed owner. The original 1,280 cases retain their ordered digest.

## Directed checks at the measurement and publication boundaries

Eighty additional fixtures per extract and profile separate the effects of measurement averaging, signed truncation, and the norm selector. With calibration scales set to 64 and centered input units of 32, the vector pairs (3, −4) and (−5, 12) produce Euclidean lengths 5 and 13 or absolute sums 7 and 17. The vectors (2, 2) and (5, −5) produce stored Euclidean lengths 2 and 7 or absolute sums 4 and 10. Two zero vectors produce two zero lengths. With the first coordinate in 98 cells set to 8224, increasing the last cell from 8223 to 8224 raises the integer mean from 8223 to 8224 and the first stored length from zero to one. The second raw difference of (−31, 31) still gives a zero vector after truncation. These fixtures run through both caller windows, both callback banks and both selections of the weighted length.

A further 128 matched fixtures per extract and profile exercise the byte at limit record +0xf6. Values 0, 2 and 255 process all 99 cells and agree in every modeled result. Value 1 bypasses the cell loop and both magnitude calls. It clears the averaged bias at destination +0x244, publishes zeros for the two difference lanes, two sums, two means, both norms, gain, weighted length and bias, and preserves the previous halfwords at destination +0x270 and +0x272. The ready publication and the late history decision still execute. With the mode-zero example selecting means, the ordinary path publishes lengths 248 and 640, stores averaged bias −72, and returns −13. The bypass publishes lengths zero, stores averaged bias zero, and returns +59.

The traced profile checks the order, width and value of all eleven stores in the contiguous result at +0x634 through +0x64d. It also checks the subsequent ready byte, its reset where selected, and the final low halfword followed by the signed register return. Continuous hook-free controls compare the returned word, stack guards, preserved general-purpose registers and all modeled input and destination pages. Each profile reuses its own offline machine between cases, reloading the fixture pages and registers each time.

## Preconditions and limits

Both caller windows begin at native argument preparation with the input records already populated. The corpus uses context modes 0–4, selector row zero at +0x2d0, two ordinary callback banks, the staged history and tuning records, and independently varied vector and norm selectors. The earlier twelve-item prepass has positive denominators and zero quotients for these inputs. The tested late history either resets or runs the configured adjustment. Other callback rows, alternate exposure overrides, nonzero quotients in the prepass and the optional masked-cell scan remain open. The record establishes the calculations for these staged inputs. Live production of measurements and calibration, exposure units, execution beyond the two caller continuations, and physical image response remain unverified.

Four separate controls per extract and profile stop at the first getter for the optional coefficient path when the corresponding inputs are withheld. The stop precedes the instruction at 0x63ba9bc8. The argument registers are (0x395a, 0x15000000, 0xa250, 1), LR is 0x63baafaf, and SP is 0x15005a40. The guarded publication fields remain unchanged. The successful enabled fixtures use both original getters with populated inputs. The original investigation corrected omitted allowlisted stock reads, a short final stock data page, the getter literal addresses and oracle setup errors before recording the paired results.

## Fixed-row ownership

The corrected [E2450](2450-avcam-makernote-parent-field-windows.md) index gives the exact 4,384-byte prologue at 0x63b6236c. Its indexed byte slice has SHA-256 013d954bd2838d619376c05ac20f19c49313cd4c7ce26dac60dd28c9288ad835. [E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md) originally credited this owner as DECOMPILED in the S4 function ledger. The two indexed incoming BLs and their caller continuations are checked against both the index and original instructions. E2600 covers the eight-knot child, E2601 covers its own correction publisher, and E2606 used two short vector call windows. The E2668 paths connect each measurement producer to the final store and native owner return. Existing child and caller grades are separate.

At publication base 66be4010, an exact address, Thumb alias, decimal and indexed-hash search of the 187 ledgers finds one owning entry, line 167 of s4-band-functions-1.jsonl. Eight ledgers mention the owner or its digest. The shard notes contain no exact-key match. The earlier packet also checked ffed5d4a, 72a561c6 and 3f861ca7.

## Independent controls and grade disposition

A further 148 fixtures per extraction and profile distinguish the byte predicates, curve flags, optional coefficients, prepass and history. Limit byte +0x81 equal to 1 selects the means. Values 0 and 2 select the differences. Limit byte +0x82 equal to 0 selects absolute sums. Values 1 and 2 select Euclidean norms. With scaled pairs (2, −2) and (1, −4), the lengths are (4, 5) or (2, 4), respectively. A mode-zero case independently toggles the context and record curve flags. The result is −58 with both clear, −253 with the record flag, −134 with the context flag and −329 with both set.

The basic fixtures set selector +0x2d0 to zero, use context modes 0–4 and exposure submodes 0 or 1, and stage a ten-entry history with an index in 0–9. For each of twelve positive prepass samples, count is at most floor(48 × floor(sample/4) / 256) and count × 1024 × coefficient is less than 48 × sample. These conditions give zero quotients. The baseline uses two staged four-byte gain ramps and ascending correction thresholds at stock-resolved bank addresses. In the coefficient controls, disabling the optional path preserves the two prefilled 0xcece halfwords at +0x69c and +0x69e. Enabling the path with zero coefficients and zero fallback executes both getters and writes zeros. The first caller still returns −488. The four controlled stops before the first getter describe the replay boundary when its private inputs are withheld.

One ordinary positive prepass sample of 10000 with count 400 and context byte +0x824 set to 50 gives quotient 1310 and history target 2786. The supplemental replay admits the required original helpers and reaches the native return. The logarithmic term at +0x23a increases by 42 and the first caller returns −16, up from −58, with the same two norms. Setting history byte +0x47 to 1 in the baseline also clears the averaged bias and returns +59 while preserving the magnitude publication. It is distinguishable from the +0xf6 vector bypass, which writes zero lengths. Two additional observed windows follow the owner store through the first original caller's halfword store at 0x63b634fc and the second caller's store at 0x63b639c2, preserving the low words of −58 and −95 respectively.

The ordinary prepass example establishes that the prepass changes the visible result. A general numerical contract for its nonzero quotients, the other callback rows, exposure overrides and optional masked-cell scan remains open. E2668 records zero grade changes. The single E6012 owner retains DECOMPILED.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in exposure_owner exposure_discriminators exposure_caller_stores; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `exposure_owner.py` | `b4b53860a5847b86532ddf1c898a8edeab489cf3f60e4c7c754c7345a1ae696f` |
| `exposure_discriminators.py` | `9ed6d43e1d600d3ba096128a5ae2a21e6048b8d634538451deeee7dd2f5e083e` |
| `exposure_caller_stores.py` | `cc955acbdc757bb41e6cd6d8afa01216b20a690251b29cebc48bb32d55fa9a7f` |

## exposure_owner.py

```python
"""Replay stock photometric vector production, publication, and signed return."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from math import isqrt
from pathlib import Path
import sqlite3
from struct import pack, unpack, pack_into, unpack_from
import sys

import capstone
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
OWNER, CURVE, NORM, SQRT = 0x63b6236c, 0x63b62104, 0x63c019d8, 0x63ab48e8
START = (0x63b634d8, 0x63b639aa)
SITE = (0x63b634ea, 0x63b639be)
CALLER = (0x63b6348c, 0x63b63934)
CONT = (0x63b634ee, 0x63b639c2)
PREP = (0x63b603f0, 0x63b60110)
CURVE_SITE = (0x63b625a8, 0x63b6262e)
NORM_SITE = (0x63b62de2, 0x63b62e92)
OUTPUT = 0x6416e348
CAL, LIMIT, BANK, EXP = 0x64333ef8, 0x6433c070, 0x6442fd48, 0x64331b10
DEBUG = 0x64425ca8
C, H, Y, M, D, STACK = (0x15000000 + i * 0x1000 for i in range(6))
SP = STACK + 0xb00
LOCAL = SP - 0x80
REG = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
SAVE = (*REG[4:12], arm.UC_ARM_REG_SP)
BOUNDARY = 0x63ba9bc8
CODE = (
    (0x635d9b28, 0x635da022),
    (SQRT, 0x63ab4b38),
    (0x63ab8098, 0x63ab8230), (0x63ab877c, 0x63ab88a0),
    (0x63ac30fc, 0x63ac3376), (0x63ac3464, 0x63ac36b8),
    (0x63ac3898, 0x63ac3934), (0x63ac3984, 0x63ac39c4),
    (0x63b4cfa0, 0x63b4cfe8),
    (0x63b60110, 0x63b601c8), (0x63b603f0, 0x63b604a8),
    (CURVE, 0x63b6236c), (OWNER, 0x63b6348c),
    (START[0], CONT[0]), (START[1], CONT[1]),
    (0x63baaf3c, 0x63bab158), (NORM, 0x63c01d50),
    (0x63d115f8, 0x63d11606), (0x63d1161c, 0x63d11624),
    (0x63d8e24a, 0x63d8e26c),
    (0x63db50c2, 0x63db50d6), (0x63db5302, 0x63db533a),
    (0x63db832e, 0x63db833e), (0x63dba9aa, 0x63dba9be),
)
GETTERS = ((0x63ba9bc8, 0x63ba9bd2), (0x63baa3cc, 0x63baa3d6))
GETTER_LITERALS = ((0x63ba9bd4, 0x63ba9bd8), (0x63baa3d8, 0x63baa3dc))
STOCK_READ = (
    0x63e6e000, 0x63f7a000, 0x64331000, 0x64333000, 0x64334000,
    0x6433c000, 0x6441c000, 0x64425000, 0x6442f000, 0x64440000, 0x6449a000,
    0x64563000, 0x645a2000, 0x645a4000, 0x645a5000, 0x645a6000,
    0x645a7000, 0x645aa000, 0x645ac000,
)
WRITABLE = (D, OUTPUT & ~0xfff, (OUTPUT + 0x2193) & ~0xfff,
            0x64441000, 0x64443000, 0x6449e000)
# Offsets documented by the native leaf's PC-relative instructions.
MEASURE_GLOBAL = 0x64443fba
PREVIOUS_GLOBAL = 0x6444129a
CONFIGURATION = {
    # Packaged GOT bindings used as addresses of private replay state.
    0x370: CAL, 0x678: 0x6442f728, 0x2328: BANK, 0x25b4: 0x6441ca68,
    0x30f0: 0x6449aab1, 0x4588: DEBUG, 0x5174: 0x6449aaa6,
    0x53a4: LIMIT, 0x8138: EXP, 0xa250: OUTPUT,
}


def put(pages, addr, fmt, *values):
    pack_into("<" + fmt, pages[addr & ~0xfff], addr & 0xfff, *values)


def get(data, addr, fmt):
    return unpack_from("<" + fmt, data, addr - BASE)[0]


def s16(x):
    return ((x + 32768) & 65535) - 32768


def trunc(n, d):
    assert d > 0
    return -(abs(n) // d) if n < 0 else n // d


def sqrt_encoding(n):
    if n == 0:
        return 0
    exponent = (n.bit_length() - 1) // 2
    scaled = n << (2 * (52 - exponent))
    lower = isqrt(scaled)
    cmp = 4 * scaled - (2 * lower + 1) ** 2
    rounded = lower + (cmp > 0 or (cmp == 0 and lower % 2 == 1))
    return ((exponent + 1022) << 52) + rounded


def curve(q, axes, levels, enabled):
    if not enabled:
        return 0
    axis = [16384 - x for x in axes[:4]] + [16384 + x for x in axes[4:]]
    knots = [min(a, b) for a, b in zip(axis, axis[1:])] + axis[-1:]
    a, b, c = (-x for x in levels[:3])
    p, q1, r = levels[3:]
    values = (max(p, q1, r), max(p, q1), p, 0, 0, a, min(a, b), min(a, b, c))
    if q < knots[0]:
        return values[0]
    for lo, hi, y0, y1 in zip(knots, knots[1:], values, values[1:]):
        if q < hi:
            return y0 + trunc((q - lo) * (y1 - y0), hi - lo)
    return values[-1]


def lerp(query, lo, hi, y0, y1):
    if query <= lo:
        return y0
    if query >= hi:
        return y1
    return y0 + trunc((query - lo) * (y1 - y0), hi - lo)


def build_fixture(data, mode, route, norm, select, seed, blocked=False, geometry=None, limit_gate=None):
    pages = {p: bytearray(data[p - BASE:p - BASE + 4096].ljust(4096, b"\0")) for p in (*STOCK_READ, *WRITABLE) if p >= BASE}
    pages.update({p: bytearray(4096) for p in (C, H, Y, M, D, STACK)})
    pages[D][:] = bytes([0x95]) * 4096
    pages[STACK][:] = bytes([0xb7]) * 4096
    for p in WRITABLE[1:]:
        pages[p][:] = bytes([0xce]) * 4096

    bank = mode in (1, 2, 3)
    record = (0x63e6edc8 if bank else 0x63e6e990)
    initial = data[record - BASE:record - BASE + 12]
    assert initial[:2] == bytes((0, 1 if bank else 4))
    exposure_mode = 1 if seed % 7 == 0 else 0
    query0 = (1000, 9500, 14300, 16600, 18700, 21200, 30000)[seed % 7]
    query1 = (31500, 19500, 17800, 15000, 13500, 9000, 6000)[seed % 7]
    base0, base1 = ((12100, 8100), (6500, 10900), (11950, 13300),
                    (7650, 7280), (8350, 8060), (10400, 10200))[seed % 6]
    cells = tuple((base0 + (i * 13 + seed * 5) % 161,
                   base1 + (i * i * 7 + seed * 9) % 311) for i in range(99))
    current = (4050 + seed * 123, 12167 - seed * 102)
    previous = (11050 - seed * 110, 1500 + seed * 97)
    signal = (35, 50, 70, 100, 135, 150, 178, 200, 245, 275)[seed % 10] * 256 + seed % 101
    exposure_base = 35 + seed * 3
    input_level = 12000 + seed
    counter = seed % 10
    late_reset = seed % 5 == 0
    tag = seed % 2
    mode_flag = 2 if route == 0 or seed % 2 else 0
    input_bias = 31 + seed
    avg_before = (156 if seed % 2 else -50) + seed
    last_weight = 4000 + seed * 7
    recent_signals = (signal + seed % 7, signal + 5, signal - 5)
    history = tuple(3990 + (i * 21 + seed * 17) % 230 for i in range(10))
    late_history = tuple(32 + (i * 7 + seed * 3) % 91 for i in range(10))
    x0, x1, x2 = 4 + seed, 125 + seed % 30, 500 + seed * 17
    x3 = 350 + seed * 18
    axes = (7200, 5200, 3100, 1600, 1024, 2048, 3072, 4096)
    levels = (128, 384, 256, 25 + seed, 45 + seed, 92 + seed)
    scales = ((128, 180, 112, 192), (109, 177, 147, 204))[bank]
    if geometry is not None:
        # A scale of 64 makes one vector unit equal to 32 input units on both paths.
        scales = (64, 64, 64, 64)
        grid_x, grid_y, last_x_offset, ref_x, ref_y = geometry
        cells = ((grid_x, grid_y),) * 98 + ((grid_x + last_x_offset, grid_y),)
        previous = (16000, 16000)
        current = (previous[0] + ref_x, previous[1] + ref_y)
    gain_thresholds = ((50, 100, 150, 200), (40, 90, 138, 225))[bank]
    floor_gain = (128, 149)[bank]
    bias_ends = ((-80, -400), (45, -330))[bank]
    thresholds = ((50, 750), (20, 630))[bank]
    enable_curve = seed % 9 != 0

    put(pages, C + 0x2d0, "I", 0)
    put(pages, C + 0x2d8, "I", mode)
    put(pages, C + 0x848, "I", exposure_mode)
    put(pages, C + 0x30c, "H", exposure_base)
    put(pages, C + 0x772, "HHHH", *current, *previous)
    put(pages, C + 0x77a, "BBHH", x0, x1, x3, x2)
    put(pages, C + 0x680, "H", input_bias)
    put(pages, C + 0x468, "H", 7 + seed)
    put(pages, C + 0x464, "B", enable_curve)
    put(pages, H + 0x79, "B", late_reset)
    put(pages, H + 0x201, "B", tag)
    put(pages, H + 0x206, "B", mode_flag)
    put(pages, Y, "H", input_level)
    put(pages, M + 4, "I", signal)
    put(pages, M + 0xaf7, "B", 17 + seed)
    for i, cell in enumerate(cells):
        put(pages, M + (0x1a4 + i) * 4 + 2, "HH", *cell)
    for i in range(12):
        # Positive ordinary values. A*(48) exceeds each weighted numerator.
        put(pages, M + 0x9e2 + i * 12, "II", 1000000 + i * 7703, 1 + i % 3)
    put(pages, D + 0x5c, "B", enable_curve)
    put(pages, D + 0x5e, "HH", query0, query1)
    put(pages, D + 0x12e, "H", 0x395a)
    put(pages, D + 0x244, "h", avg_before)
    put(pages, D + 0x24a, "H", 19 + seed)
    put(pages, D + 0x6a8, "B", seed % 2)
    put(pages, D + 0x6ac, "IIIIII", sum(history), *recent_signals, last_weight, last_weight + 10)
    put(pages, D + 0x6c4, "B", counter)
    put(pages, D + 0x6c8, "10I", *history)
    put(pages, D + 0x370, "10H", *late_history)
    put(pages, D + 0x384, "B", counter)
    put(pages, LIMIT + 0x81, "BB", select, norm)
    if limit_gate is not None:
        put(pages, LIMIT + 0xf6, "B", limit_gate)
    put(pages, BANK + (0xf0 if bank else 0xb0), "8B", *scales, *gain_thresholds)
    put(pages, BANK + (0xb9 if bank else 0xb8), "B", floor_gain)
    put(pages, BANK + (0xf8 if bank else 0xba), "hhHH", *bias_ends, *thresholds)
    put(pages, CAL + 0x430, "B", 3)
    off = 0xca if bank else 0x90
    put(pages, CAL + off, "HHHBB8H", axes[4], axes[7], levels[2], 1, 0,
        axes[5], axes[6], levels[0], levels[1], *axes[3::-1])
    put(pages, CAL + off + 24, "3H", *levels[3:])
    put(pages, EXP + 0x130, "BB", 1 | (2 if seed % 2 else 0), 1)
    put(pages, EXP + 0x132, "BB8H", 10, 140, 400, 900, 1100, 1500, 250, 800, 950, 1500)
    put(pages, EXP + 0x144, "H", 42 + seed)
    flags = 1 if seed % 3 == 2 else 0
    inputs = 8000, 24500, 0, 256
    coefficients = -91 + seed, -249 - 2 * seed
    put(pages, DEBUG + 0x9f, "B", 1 if blocked else flags)
    if flags and not blocked:
        put(pages, DEBUG + 0x42, "HHHH", *inputs)
        put(pages, 0x64440732, "h", coefficients[0])
        put(pages, 0x6444074c, "h", coefficients[1])
    put(pages, 0x64443fb8, "h", -104 - seed)

    regs = [0x74230000 + i for i in range(13)]
    regs[4:6] = D, C
    if route == 0:
        regs[6], regs[9], regs[11] = H + 0x200, H, Y
        put(pages, SP + 0x20, "I", M)
    else:
        regs[6], regs[8:12] = H + 0x204, [H + 0x200, Y, M, H]
    if blocked:
        return pages, regs, None

    expected = {p: bytearray(pages[p]) for p in WRITABLE}
    written = set()
    def emit(addr, fmt, *vals):
        masked = tuple(x & ((1 << (8 * len(pack("<" + char, 0)))) - 1) for char, x in zip(fmt, vals, strict=True))
        put(expected, addr, fmt, *masked)
        written.update(range(addr, addr + len(pack("<" + fmt, *masked))))

    def log_word(value):
        value = max(value, 1)
        e = value.bit_length() - 1
        lut_off = ((value << (31 - e)) >> 23) & 255
        return (e << 8) + get(data, 0x63f7ab7b + lut_off, "B")

    eq = query1 if bank else query0
    correction = curve(eq, axes, levels, enable_curve)
    initial_bias = -32 if exposure_mode else 0
    emit(D + 0x22e, "B", initial[1])
    emit(D + 0x230, "H", 0)
    emit(D + 0x24c, "H" * 14, *axes, *levels)
    emit(D + 0x232, "HHH", initial_bias, correction, exposure_base)
    if mode_flag == 0 and not bank:
        emit(D + 0x24a, "H", 0)
    trailer = 0 if mode_flag == 0 and not bank else 19 + seed

    ref_weight = 4096
    for i in range(12):
        sample, count = 1000000 + i * 7703, 1 + i % 3
        coefficient = get(data, 0x63f7adfc + 3 * i, "B") * 1536 // 100
        assert count <= ((48 * (sample >> 2)) >> 8)
        assert count * 1024 * coefficient < 48 * sample
    diff = ref_weight - last_weight
    fast = seed % 2
    if abs(log_word(signal) - log_word(sum(recent_signals) // 3)) > 11:
        fast = 0
        emit(D + 0x6a8, "B", 0)
    if fast:
        candidate = last_weight - 4 if diff > 4 else (last_weight + 4 if diff < -4 else ref_weight)
    else:
        candidate = (sum(history) + 5 - history[counter] + ref_weight) // 10 + trunc(diff + 2, 4)
    weight = min(4096, max(2560, candidate if abs(ref_weight - candidate) > 4 else ref_weight))
    emit(D + 0x6c4, "B", (counter + 1) % 10)
    emit(D + 0x6c8 + counter * 4, "I", weight)
    emit(D + 0x6ac, "IIIIII", sum(history) - history[counter] + weight, signal,
         *recent_signals[:2], weight, last_weight)
    extra_log = log_word(4096) - log_word(weight)
    emit(D + 0x23a, "HHH", extra_log, -76 if enable_curve else 0, 0)

    emit(OUTPUT + 0x604, "HH", 7 + seed, 0)
    emit(MEASURE_GLOBAL, "H", query0)
    emit(PREVIOUS_GLOBAL, "H", 0x395a)
    emit(0x64441296, "HH", exposure_base, input_level)
    emit(0x6449e75c, "BB", 0, 17 + seed)
    raw = chosen = blend = low_coeff = high_coeff = 0
    if flags:
        low_coeff, high_coeff = coefficients
        blend = lerp(query0, *inputs)
        if mode_flag == 2:
            raw = chosen = -104 - seed
        else:
            raw = trunc(low_coeff * (256 - blend) + high_coeff * blend, 256)
            chosen = min(s16(raw), low_coeff)
        emit(OUTPUT + 0x69c, "HH", raw, chosen)
    chosen_correction = 0 if bank or chosen == -1 else chosen
    emit(0x64443fb8, "H", chosen)
    emit(D + 0x240, "HH", chosen_correction, 0)
    for off, value in ((0x680, low_coeff), (0x694, high_coeff), (0x662, chosen_correction), (0x664, chosen),
                       (0x6a0, input_level), (0x698, blend), (0x690, query0), (0x660, 0x395a)):
        emit(OUTPUT + off, "H", value)
    emit(OUTPUT + 0x66a, "B", 0)

    sums = tuple(sum(pair[i] for pair in cells) for i in range(2))
    means = tuple(total // 99 for total in sums)
    delta = tuple(s16(x - y) for x, y in zip(current, previous))
    center = tuple(trunc(mean - 8192, 32) for mean in means)
    vector1 = tuple(trunc(x * scales[i if x > 0 else i + 2], 64) for i, x in enumerate(center))
    vector2 = tuple(trunc(x * scales[i if x > 0 else i + 2], 2048) for i, x in enumerate(delta))
    vectors = (vector1, vector2)
    squares = tuple(x*x + y*y for x, y in vectors)
    norms = tuple(isqrt(n) if norm else sum(map(abs, vector)) for n, vector in zip(squares, vectors))
    bypass_vectors = pages[LIMIT & ~0xfff][(LIMIT + 0xf6) & 0xfff] == 1
    if not bypass_vectors:
        emit(D + 0x270, "HH", *(means if select else delta))

    sample = min(signal, 65535) >> 8
    low, rise, fall, high = gain_thresholds
    if sample <= low or sample >= high:
        gain, gain_arm = floor_gain, "outer"
    elif sample < rise:
        gain, gain_arm = floor_gain + (sample - low) * (256 - floor_gain) // (rise - low), "rise"
    elif sample < fall:
        gain, gain_arm = 256, "plateau"
    else:
        gain, gain_arm = 256 - (sample - fall) * (256 - floor_gain) // (high - fall), "fall"
    weighted = norms[0 if select else 1] * gain // 256
    bias = lerp(weighted, *thresholds, *bias_ends)
    bias_arm = "low" if weighted <= thresholds[0] else ("high" if weighted >= thresholds[1] else "middle")
    avg = trunc(avg_before + 1 + bias, 2)
    if bypass_vectors:
        sums = means = delta = norms = squares = (0, 0)
        vectors = ((0, 0), (0, 0))
        gain = weighted = bias = avg = 0
        gain_arm = bias_arm = "bypass"
    emit(D + 0x244, "H", avg)
    emit(OUTPUT + 0x634, "HHIIHHHHHHH", delta[1], delta[0], sums[1], sums[0],
         means[1], means[0], *norms, gain, weighted, bias)
    emit(OUTPUT + 0x2192, "BB", int(not late_reset), 0)

    late_adjust = 0
    if late_reset:
        emit(D + 0x370, "H" * 10, *([0] * 10))
        emit(D + 0x36e, "H", 0)
    else:
        y0 = lerp(x1 if seed % 2 else x0, 10, 140, 0, 256)
        y1 = lerp(x2, 400, 900, 0, 256) if x2 <= 900 else lerp(x2, 1100, 1500, 256, 0)
        y2 = lerp(x3, 250, 800, 0, 256) if x3 <= 800 else lerp(x3, 950, 1500, 256, 0)
        new_late = min(y0, y1, y2, 256)
        late_avg = (sum(late_history) - late_history[counter] + new_late) // 10
        late_adjust = 0 if tag else -((late_avg * (42 + seed) + (42 + seed) // 2) // 256)
        emit(D + 0x368, "HHHH", y0, y1, y2, late_avg)
        emit(D + 0x370 + counter * 2, "H", new_late)
        emit(D + 0x384, "BBH", (counter + 1) % 10, 0, 256)
    emit(D + 0x246, "HH", late_adjust, -input_bias)
    result = s16(initial_bias + correction + exposure_base + extra_log
                 - (76 if enable_curve else 0) + avg + late_adjust - input_bias + trailer + chosen_correction)
    emit(D + 0x12e, "H", result)
    metrics = dict(norms=norms, means=means, delta=delta, gain=gain, weighted=weighted,
                   correction=correction, bias=bias, average=avg, result=result,
                   gain_arm=gain_arm, bias_arm=bias_arm, late_reset=late_reset,
                   vectors=vectors, squares=squares, query=eq,
                   local_correction_enabled=bool(flags), local_correction=chosen_correction)
    return pages, regs, (expected, written, metrics)


def words(raw):
    return unpack("<II", raw)


def machine(data, ranges):
    engine = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code = {}
    for lo, hi in ranges:
        for page in range(lo & ~0xfff, (hi + 0xfff) & ~0xfff, 4096):
            buf = code.setdefault(page, bytearray(b"\x00\xde" * 2048))
            a, b = max(lo, page), min(hi, page + 4096)
            buf[a - page:b - page] = data[a - BASE:b - BASE]
    for page, buf in code.items():
        engine.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        engine.mem_write(page, bytes(buf))
    for page in (*STOCK_READ, *WRITABLE, C, H, Y, M, STACK):
        rights = u.UC_PROT_READ
        if page in (*WRITABLE, STACK):
            rights |= u.UC_PROT_WRITE
        engine.mem_map(page, 4096, rights)
    return engine


class Run:
    def __init__(self, data, observed, allow_getters=True):
        self.code = CODE + (GETTERS if allow_getters else ())
        self.vm = machine(data, self.code + (GETTER_LITERALS if allow_getters else ()))
        self.observed = observed
        self.coverage = set()
        self.counter = Counter()
        if observed:
            self.vm.hook_add(u.UC_HOOK_CODE, self.trace)
            self.vm.hook_add(u.UC_HOOK_MEM_WRITE, self.store)

    def store(self, engine, _, addr, size, value, __):
        if STACK <= addr < STACK + 4096:
            assert SP - 0x200 <= addr < addr + size <= SP + 12
            return
        assert self.written is None or all(addr + i in self.written for i in range(size)), (
            hex(self.current_pc), hex(addr), size, value)
        if OUTPUT + 0x634 <= addr < OUTPUT + 0x64e or addr in (OUTPUT + 0x2192, D + 0x12e):
            self.publications.append((addr, size, value & ((1 << (size * 8)) - 1)))

    def trace(self, engine, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in self.code), hex(pc)
        self.current_pc = pc
        self.coverage.add(pc)
        if self.metrics is None:
            return
        read = engine.reg_read
        r = lambda i: read(REG[i])
        if pc == OWNER:
            assert tuple(r(i) for i in range(4)) == (C, H, Y, M)
            assert read(arm.UC_ARM_REG_LR) == CONT[self.route] | 1
        elif pc in PREP:
            self.stages.append(pc)
            assert r(0) == D
        elif pc == CURVE:
            self.stages.append(read(arm.UC_ARM_REG_LR) - 5)
            assert (r(0), r(1)) == (D, self.metrics["query"])
        elif pc == 0x63b62cc6:
            self.measurements += 1
        elif pc in NORM_SITE:
            i = NORM_SITE.index(pc)
            self.stages.append(pc)
            expected = self.metrics["vectors"][i]
            assert tuple(r(i) for i in range(4)) == (*words(pack("<d", expected[0])), *words(pack("<d", expected[1]))), (
                pc, expected, tuple(r(i) for i in range(4)))
            self.norm_save = tuple(read(x) for x in SAVE)
        elif pc in (NORM_SITE[0] + 4, NORM_SITE[1] + 4):
            i = (NORM_SITE[0] + 4, NORM_SITE[1] + 4).index(pc)
            assert r(0) | (r(1) << 32) == sqrt_encoding(self.metrics["squares"][i])
            assert self.norm_save == tuple(read(x) for x in SAVE)
        elif pc in (0x63b62e08, 0x63b62efa):
            i = int(pc == 0x63b62efa)
            assert unpack("<I", engine.mem_read(LOCAL + (0x34, 0x38)[i], 4))[0] == self.metrics["norms"][i]
        elif pc == 0x63b63456:
            assert r(0) == (self.metrics["result"] & 65535)
        self.counter[pc] += 1

    def execute(self, data, mode, route, norm, select, seed, blocked=False, geometry=None, limit_gate=None):
        pages, regs, model = build_fixture(data, mode, route, norm, select, seed, blocked, geometry, limit_gate)
        self.metrics = None if blocked else model[2]
        self.written = None if blocked else model[1]
        self.route = route
        self.stages, self.publications, self.measurements = [], [], 0
        vm = self.vm
        for p, page in pages.items():
            vm.mem_write(p, bytes(page))
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
        vm.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xf << 20)
        vm.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
        vm.reg_write(arm.UC_ARM_REG_FPSCR, 0)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, 0x74123001)
        for reg, value in zip(REG, regs, strict=True):
            vm.reg_write(reg, value)

        stop = BOUNDARY if blocked else CONT[route]
        fault = None
        try:
            vm.emu_start(START[route] | 1, stop, count=20000)
        except u.UcError as error:
            if not blocked or error.errno != u.UC_ERR_FETCH_UNMAPPED:
                raise
            fault = "fetch-unmapped"
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
        result = vm.reg_read(REG[0])
        if blocked:
            assert vm.reg_read(arm.UC_ARM_REG_SP) == LOCAL - 0x40
            assert vm.reg_read(arm.UC_ARM_REG_LR) == 0x63baafaf
            assert vm.mem_read(OUTPUT + 0x634, 0x1a) == b"\xce" * 0x1a
            return dict(pc=hex(stop), sp=hex(vm.reg_read(arm.UC_ARM_REG_SP)),
                        lr=hex(vm.reg_read(arm.UC_ARM_REG_LR)),
                        args=[hex(vm.reg_read(reg)) for reg in REG[:4]],
                        reason="withheld optional coefficient inputs; stop before first stock getter", fault=fault)
        assert tuple(vm.reg_read(x) for x in SAVE) == (*regs[4:12], SP)
        assert result == self.metrics["result"] & 0xffffffff, (result, self.metrics)
        assert vm.mem_read(STACK, SP - STACK - 0x200) == pages[STACK][:SP - STACK - 0x200]
        final_args = pack("<III", seed % 2, 2 if route == 0 or seed % 2 else 0, D)
        above = vm.mem_read(SP, 4096 - (SP - STACK))
        assert above == final_args + pages[STACK][SP - STACK + 12:]
        for p, expected in model[0].items():
            actual = vm.mem_read(p, 4096)
            if actual != expected:
                differences = [(hex(p + i), hex(actual[i]), hex(expected[i])) for i in range(4096) if actual[i] != expected[i]]
                raise AssertionError((mode, route, norm, select, seed, differences, self.metrics))
        for p in (C, H, Y, M, *STOCK_READ):
            assert vm.mem_read(p, 4096) == pages[p], (hex(p), len(pages[p]))
        if self.observed:
            bank = mode in (1, 2, 3)
            bypass = self.metrics["gain_arm"] == "bypass"
            assert self.stages == [PREP[bank], CURVE_SITE[bank], *(NORM_SITE if norm and not bypass else ())], self.stages
            assert self.measurements == (0 if bypass else 99)
            # The full page oracle lays the data out in field order. The stock
            # store sequence writes Y summaries between X summaries and lengths.
            publish_order = (
                (0x636, 2), (0x634, 2), (0x63c, 4), (0x64a, 2), (0x642, 2),
                (0x646, 2), (0x638, 4), (0x640, 2), (0x644, 2), (0x648, 2),
                (0x64c, 2),
            )
            publication_page = model[0][OUTPUT & ~0xfff]
            record_offset = OUTPUT & 0xfff
            expected_stores = []
            for offset, size in publish_order:
                pos = record_offset + offset
                expected_stores.append((OUTPUT + offset, size, int.from_bytes(publication_page[pos:pos + size], "little")))
            assert self.publications == [
                *expected_stores,
                (OUTPUT + 0x2192, 1, 1),
                *([(OUTPUT + 0x2192, 1, 0)] if self.metrics["late_reset"] else []),
                (D + 0x12e, 2, result & 65535),
            ]
        mem_digest = sha256(b"".join(vm.mem_read(p, 4096) for p in WRITABLE)).hexdigest()
        return dict(self.metrics, memory_sha256=mem_digest, continuation=hex(stop))


def index_rows(index_path, data):
    uri = index_path.resolve().as_uri() + "?mode=ro&immutable=1"
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    with sqlite3.connect(uri, uri=True) as db:
        def edge(site, caller, target):
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",
                              (site,)).fetchall() == [(caller, target, "bl")]
            instruction = next(decoder.disasm(data[site - BASE:site - BASE + 4], site))
            assert (instruction.mnemonic, instruction.op_str) == ("bl", f"#{hex(target)}")
        for site, caller in zip(SITE, CALLER):
            edge(site, caller, OWNER)
        for sites, target in ((CURVE_SITE, CURVE), (NORM_SITE, NORM)):
            for site in sites:
                edge(site, OWNER, target)
        assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (OWNER,)).fetchall() == list(zip(SITE, CALLER))
        rows = {}
        for address, extent in ((OWNER, 4384), (CURVE, 616), (NORM, 252), (SQRT, 600),
                                (0x63c01ad4, 646), (0x63baaf3c, 546),
                                (PREP[0], 184), (PREP[1], 184),
                                (CALLER[0], 684), (CALLER[1], 1056)):
            row = (extent, "code", "prologue")
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (address,)).fetchall() == [row]
            rows[hex(address)] = {"size": extent, "sha256": sha256(data[address - BASE:address - BASE + extent]).hexdigest()}
    return rows


def main():
    if len(sys.argv) != 3 or not __debug__:
        raise SystemExit("Usage: python exposure_owner.py IMAGE INDEX with assertions enabled")
    image, index = map(Path, sys.argv[1:])
    data = image.read_bytes()
    assert len(data) == 16674456 and sha256(data).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    rows = index_rows(index, data)
    for offset, target in CONFIGURATION.items():
        assert get(data, 0x645a21e4 + offset, "I") == target
    assert [get(data, 0x64563d10 + i * 8, "I") for i in (0, 3)] == [PREP[1] | 1, PREP[0] | 1]
    observed, clean = Run(data, True), Run(data, False)
    tally = Counter()
    transcript = sha256()
    examples = {}
    for params in product((0, 1, 2, 3, 4), (0, 1), (False, True), (False, True), range(32)):
        a = observed.execute(data, *params)
        b = clean.execute(data, *params)
        assert a == b
        mode, route, norm, select, seed = params
        tally.update(("returns_each_profile", f"mode_{mode}", f"route_{route}", f"norm_{norm}",
                      f"select_mean_{select}", "gain_" + a["gain_arm"], "bias_" + a["bias_arm"],
                      f"late_reset_{a['late_reset']}", f"local_correction_{a['local_correction_enabled']}", f"return_sign_{(a['result'] > 0) - (a['result'] < 0)}"))
        for i, vector in enumerate(a["vectors"]):
            tally[f"vector_{i}_sign_{tuple((x > 0) - (x < 0) for x in vector)}"] += 1
        transcript.update((json.dumps([params, a], sort_keys=True) + "\n").encode())
        if norm and seed == 18 and mode in (0, 1) and route == mode:
            examples[f"mode_{mode}_use_mean_{select}"] = a
    assert all(tally[key] for key in ("gain_outer", "gain_rise", "gain_fall", "gain_plateau",
                                      "bias_low", "bias_middle", "bias_high",
                                      "late_reset_True", "late_reset_False",
                                      "return_sign_-1", "return_sign_1"))
    # Keep the original receipt's denominator and counts separate from the directed checks.
    original_cell_count = observed.counter[0x63b62cc6]
    original_calls = {hex(site): observed.counter[site] for site in NORM_SITE}
    original_coverage = set(observed.coverage)
    # Each tuple contains input geometry, the two predicted vectors, and expected
    # norm pairs in the absolute-sum and Euclidean modes respectively.
    directed = {
        "both_zero": ((8192, 8192, 0, 0, 0), ((0, 0), (0, 0)), ((0, 0), (0, 0))),
        "signed_triangles": ((8288, 8064, 0, -160, 384), ((3, -4), (-5, 12)), ((7, 17), (5, 13))),
        "nonsquares": ((8256, 8256, 0, 160, -160), ((2, 2), (5, -5)), ((4, 10), (2, 7))),
        "last_cell_below": ((8224, 8192, -1, -31, 31), ((0, 0), (0, 0)), ((0, 0), (0, 0))),
        "last_cell_equal": ((8224, 8192, 0, -31, 31), ((1, 0), (0, 0)), ((1, 0), (1, 0))),
    }
    directed_digest = sha256()
    directed_count = 0
    for mode, route, norm, select in product((0, 1), (0, 1), (False, True), (False, True)):
        for label, (geometry, vectors, lengths) in directed.items():
            params = mode, route, norm, select, 18
            result = observed.execute(data, *params, geometry=geometry)
            assert result == clean.execute(data, *params, geometry=geometry)
            assert result["vectors"] == vectors and result["norms"] == lengths[int(norm)]
            directed_digest.update((json.dumps([label, params, result], sort_keys=True) + "\n").encode())
            directed_count += 1
    assert directed_count == 80
    gate_count = 0
    gate_digest = sha256()
    gate_example = {}
    for mode, route, norm, select, seed in product((0, 1), (0, 1), (False, True), (False, True), (18, 20)):
        ordinary = None
        for gate in (0, 1, 2, 255):
            params = mode, route, norm, select, seed
            result = observed.execute(data, *params, limit_gate=gate)
            assert result == clean.execute(data, *params, limit_gate=gate)
            if gate == 0:
                ordinary = result
            elif gate == 1:
                assert result["norms"] == (0, 0) and result["average"] == 0
                assert result["result"] == s16(ordinary["result"] - ordinary["average"])
            else:
                assert ordinary == result
            gate_digest.update((json.dumps([gate, params, result], sort_keys=True) + "\n").encode())
            if params == (0, 0, True, True, 18):
                gate_example[gate] = [result["norms"], result["average"], result["result"]]
            gate_count += 1
    assert gate_count == 128
    stops = []
    stopped_observed, stopped_clean = Run(data, True, False), Run(data, False, False)
    for mode, route in product((0, 1), (0, 1)):
        params = (mode, route, True, True, 18)
        a = stopped_observed.execute(data, *params, blocked=True)
        assert a == stopped_clean.execute(data, *params, blocked=True)
        stops.append({"mode": mode, "route": route, **a})
    print(json.dumps({
        "image_sha256": IMAGE_SHA256, "logical_index_sha256": logical, "index_rows": rows,
        "runtime": {"unicorn": u.__version__, "capstone": capstone.__version__},
        "case_sha256": transcript.hexdigest(), "counts": tally, "examples": examples,
        "observed_unique_instruction_starts": len(original_coverage),
        "owner_unique_instruction_starts": sum(OWNER <= pc < OWNER + 4384 for pc in original_coverage),
        "observed_stock_cells_each_profile_when_traced": original_cell_count,
        "observed_original_magnitude_calls": original_calls,
        "directed_returns_per_profile": directed_count,
        "directed_case_sha256": directed_digest.hexdigest(),
        "directed_vectors": directed,
        "gate_returns_per_profile": gate_count,
        "gate_case_sha256": gate_digest.hexdigest(),
        "gate_example": gate_example,
        "all_observed_owner_instruction_starts": sum(OWNER <= pc < OWNER + 4384 for pc in observed.coverage),
        "blocked_stop_controls_each_profile": stops,
    }, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
```

## exposure_discriminators.py

```python
"""Offline directed review of E2668 using valid staged photographic records."""
from collections import Counter
import hashlib
from itertools import product
import json
from math import isqrt, sqrt
from pathlib import Path
from struct import pack, unpack, unpack_from
import sys

import exposure_owner as p

SUM_FIELDS = (0x232, 0x234, 0x236, 0x23a, 0x23c, 0x23e, 0x240,
              0x242, 0x244, 0x246, 0x248, 0x24a)
WATCH = {p.OWNER, *p.PREP, *p.CURVE_SITE, *p.NORM_SITE,
         *(va + 4 for va in p.NORM_SITE), 0x63b62e08, 0x63b62efa,
         0x63ba9bc8, 0x63baa3cc, 0x63b62994, 0x63b629b0,
         0x63b62a40, 0x63b6304e, 0x63b63456}
R = p.REG
arm = p.arm


def raw(page, addr, fmt):
    return unpack_from("<" + fmt, page[addr & ~4095], addr & 4095)


def trunc(x, d):
    return (abs(x) // d) * (-1 if x < 0 else 1)


def stage(data, mode, route, name):
    seed = 20 if name.startswith("coeff") else 18
    pages, regs, _ = p.build_fixture(data, mode, route, 1, 0, seed)
    if name.startswith("norm"):
        kind, norm, select = name.split("-")[1:]
        means = (8256, 8160) if kind != "zero" else (8192, 8192)
        dx, dy = {"fraction": (16 * 3, -16 * 4),
                  "zero": (0, 0), "negative": (-16 * 5, -16 * 12)}[kind]
        for i in range(99):
            p.put(pages, p.M + (0x1a4+i)*4+2, "HH", *means)
        p.put(pages, p.C+0x772, "4H", 6000+dx, 7000+dy, 6000, 7000)
        bank_off = 0xf0 if mode in (1, 2, 3) else 0xb0
        p.put(pages, p.BANK+bank_off, "4B", 64, 64, 128, 128)
        p.put(pages, p.LIMIT + 0x81, "BB", int(select), int(norm))
        # Calibrate the interpolation so short directed vectors change the final sum.
        bias_off = 0xf8 if bank_off == 0xf0 else 0xba
        p.put(pages, p.BANK+bias_off, "hhHH", -30, -310, 0, 8)
    elif name.startswith("coeff"):
        variant = name.split("-")[1]
        p.put(pages, p.DEBUG + 0x9f, "B", 1 if variant != "disabled" else 0)
        if variant != "nonzero":
            p.put(pages, 0x64440732, "h", 0)
            p.put(pages, 0x6444074c, "h", 0)
            p.put(pages, 0x64443fb8, "h", 0)
    elif name.startswith("curve"):
        record_flag = name in ("curve-record", "curve-both")
        context_flag = name in ("curve-context", "curve-both")
        p.put(pages, p.D+0x5c, "B", record_flag)
        p.put(pages, p.C+0x464, "B", context_flag)
    elif name == "skip":
        p.put(pages, p.LIMIT+0xf6, "B", 1)
    elif name == "prepass":
        p.put(pages, p.M+0x9e2, "II", 10000, 400)
        p.put(pages, p.C+0x824, "B", 50)
    elif name == "clear":
        p.put(pages, p.H+0x47, "B", 1)
    return pages, regs


def run(data, mode, route, name, observed):
    pages, regs = stage(data, mode, route, name)
    prepass_helpers = ((0x63db833e, 0x63db83da),) if name == "prepass" else ()
    vm = p.machine(data, p.CODE + p.GETTERS + p.GETTER_LITERALS + prepass_helpers)
    hits = Counter()
    vectors, lengths, partial, stores = {}, {}, {}, []
    if observed:
        def trace(engine, pc, width, _):
            if pc not in WATCH:
                return
            hits[pc] += 1
            r = lambda i: engine.reg_read(R[i])
            if pc == p.OWNER:
                assert [r(i) for i in range(4)] == [p.C, p.H, p.Y, p.M]
                assert engine.reg_read(arm.UC_ARM_REG_LR) == p.CONT[route] | 1
            elif pc in p.NORM_SITE:
                vectors[pc] = unpack("<dd", pack("<4I", *(r(i) for i in range(4))))
            elif pc-4 in p.NORM_SITE:
                lengths[pc-4] = unpack("<d", pack("<2I", r(0), r(1)))[0]
            elif pc == 0x63b62994 and hits[pc] == 1:
                partial["first_quotient"] = r(0)
            elif pc in (0x63b629b0, 0x63b62a40):
                partial["subtotal" if pc == 0x63b629b0 else "history_target"] = r(7)
        def store(_, access, addr, size, value, user):
            if addr in (p.OUTPUT+0x69c, p.OUTPUT+0x69e, p.OUTPUT+0x644,
                        p.OUTPUT+0x646, p.OUTPUT+0x2192, p.D+0x12e):
                stores.append([hex(addr), value & ((1 << (size*8))-1)])
        vm.hook_add(p.u.UC_HOOK_CODE, trace)
        vm.hook_add(p.u.UC_HOOK_MEM_WRITE, store)
    for addr, page in pages.items():
        vm.mem_write(addr, bytes(page))
    for register, value in ((arm.UC_ARM_REG_CPSR, 0x33), (arm.UC_ARM_REG_C1_C0_2, 0xf << 20),
                            (arm.UC_ARM_REG_FPEXC, 1 << 30), (arm.UC_ARM_REG_FPSCR, 0),
                            (arm.UC_ARM_REG_SP, p.SP), (arm.UC_ARM_REG_LR, 0x74123001),
                            *zip(R, regs, strict=True)):
        vm.reg_write(register, value)
    try:
        vm.emu_start(p.START[route] | 1, p.CONT[route], count=20000)
    except p.u.UcError as error:
        raise AssertionError((name, mode, route, hex(vm.reg_read(arm.UC_ARM_REG_PC)), partial)) from error
    assert vm.reg_read(arm.UC_ARM_REG_PC) == p.CONT[route]
    assert tuple(vm.reg_read(reg) for reg in p.SAVE) == (*regs[4:12], p.SP)

    def read(addr, fmt):
        return unpack("<"+fmt, vm.mem_read(addr, len(pack("<"+fmt, 0))))[0]

    values = tuple(read(p.D+off, "h") for off in SUM_FIELDS)
    result = read(p.D+0x12e, "h")
    assert result == p.s16(sum(values))
    assert vm.reg_read(R[0]) == result & 0xffffffff
    pub = tuple(read(p.OUTPUT+off, "H") for off in (0x644, 0x646, 0x648, 0x64a, 0x64c))
    means_or_diffs = tuple(read(p.D+off, "H") for off in (0x270, 0x272))
    correction = tuple(read(p.OUTPUT+off, "H") for off in (0x69c, 0x69e))
    select, norm = raw(pages, p.LIMIT+0x81, "BB")
    if name.startswith("norm"):
        cells = [raw(pages, p.M+(0x1a4+i)*4+2, "HH") for i in range(99)]
        means = tuple(sum(lane)//99 for lane in zip(*cells))
        x, y, xref, yref = raw(pages, p.C+0x772, "4H")
        diffs = (x-xref, y-yref)
        scales = raw(pages, p.BANK+(0xf0 if mode in (1, 2, 3) else 0xb0), "4B")
        scaled = []
        for source, d in ((tuple(trunc(m-8192,32) for m in means),64), (diffs,2048)):
            scaled.append(tuple(trunc(v*scales[i+2*(v<=0)],d) for i,v in enumerate(source)))
        sq = tuple(x*x+y*y for x,y in scaled)
        magnitudes = tuple(isqrt(n) for n in sq) if norm else tuple(abs(x)+abs(y) for x,y in scaled)
        assert pub[:2] == magnitudes
        assert means_or_diffs == tuple(x & 65535 for x in (means if select == 1 else diffs))
        assert pub[3] == magnitudes[select != 1]*pub[2] // 256
        sample = min(raw(pages, p.M+4, "I")[0],65535)//256
        bank_b = mode in (1, 2, 3)
        low, rise, fall, high = raw(pages, p.BANK+(0xf4 if bank_b else 0xb4), "4B")
        floor, = raw(pages, p.BANK+(0xb9 if bank_b else 0xb8), "B")
        if sample <= low or sample >= high:
            expected_gain = floor
        elif sample < rise:
            expected_gain = floor + (256-floor)*(sample-low)//(rise-low)
        elif sample < fall:
            expected_gain = 256
        else:
            expected_gain = 256 - (256-floor)*(sample-fall)//(high-fall)
        assert pub[2] == expected_gain
        signed_bias = -30 - 35*min(pub[3], 8)
        prior, = raw(pages, p.D+0x244, "h")
        assert p.s16(pub[4]) == signed_bias
        assert values[SUM_FIELDS.index(0x244)] == trunc(prior + signed_bias + 1, 2)

        if observed:
            assert len(vectors) == len(lengths) == 2*bool(norm)
            if norm:
                assert tuple(vectors[pc] for pc in p.NORM_SITE) == tuple(scaled)
                assert tuple(lengths[pc] for pc in p.NORM_SITE) == tuple(map(sqrt,sq))
    if name.startswith("curve"):
        curve_term = values[SUM_FIELDS.index(0x234)]
        context_term = values[SUM_FIELDS.index(0x23c)]
        if name in ("curve-record", "curve-both"):
            assert curve_term == (-195 if mode == 0 else 37), (mode, curve_term)
        else:
            assert curve_term == 0
        assert context_term == (-76 if name in ("curve-context", "curve-both") else 0)
    if name == "skip":
        assert pub == (0, 0, 0, 0, 0)
        assert means_or_diffs == (0x9595,)*2
        if observed:
            assert hits[0x63b6304e] == 1 and not vectors
    if name == "clear":
        assert values[SUM_FIELDS.index(0x244)] == 0
    if name == "prepass" and observed:
        coeff = data[0x63f7adfc - p.BASE] * 1536 // 100
        expected = 400 * 1024 * coeff // (10000 * 48)
        assert expected > 0
        assert partial == {"first_quotient": expected, "subtotal": 4096-expected,
                           "history_target": 4096-expected}, partial
    if name.startswith("coeff"):
        if name.endswith("disabled"):
            assert correction == (0xcece,)*2
        elif name.endswith("zero") and not name.endswith("nonzero"):
            assert correction == (0,0)
        else:
            assert all(v >= 0x8000 for v in correction)
        if observed:
            assert hits[0x63ba9bc8] == hits[0x63baa3cc] == (not name.endswith("disabled"))
    mem = hashlib.sha256(b"".join(vm.mem_read(addr,4096) for addr in p.WRITABLE)).hexdigest()
    outputs = dict(result=result, pub=pub, selected=means_or_diffs, terms=values,
                   correction=correction, snapshot=mem)
    return outputs, dict(partial=partial, vectors=vectors, lengths=lengths, stores=stores)


def main():
    from index_identity import verify_index
    if not __debug__ or len(sys.argv) != 3:
        raise SystemExit("Pass IMAGE and INDEX with assertions enabled")
    verify_index(Path(sys.argv[2]))
    data = Path(sys.argv[1]).read_bytes()
    assert hashlib.sha256(data).hexdigest() == p.IMAGE_SHA256
    names = ["baseline", "skip", "prepass", "clear", "curve-record", "curve-context", "curve-both", "coeff-disabled", "coeff-zero", "coeff-nonzero"]
    names += [f"norm-{k}-{n}-{s}" for k,n,s in product(
        ("fraction","negative","zero"), (0,1,2), (0,1,2))]
    results = {}
    for mode, route in product((0,1),(0,1)):
        for name in names:
            observed, details = run(data,mode,route,name,True)
            clean, _ = run(data,mode,route,name,False)
            assert observed == clean
            results[f"{mode}/{route}/{name}"] = observed | details
    print(json.dumps(results,sort_keys=True,indent=2))


if __name__ == "__main__":
    main()
```

## exposure_caller_stores.py

```python
"""Check the first native consumers immediately after the two E2668 replay endpoints."""
import json
from pathlib import Path
import sys

import exposure_discriminators as d
import exposure_owner as p


def check(data, route):
    pages, regs = d.stage(data, 0, route, "baseline")
    site, stop = ((0x63b634fc, 0x63b63500), (0x63b639c2, 0x63b639c6))[route]
    literals = ((0x63b63728, 0x63b6372c),) if route == 0 else ()
    extra = ((p.CONT[route], stop),) + literals
    vm = p.machine(data, p.CODE + p.GETTERS + p.GETTER_LITERALS + extra)
    stores = []

    def store(engine, _, addr, size, value, user):
        if addr == p.D+0x12e:
            stores.append([hex(engine.reg_read(p.arm.UC_ARM_REG_PC)),size,value & 65535])

    vm.hook_add(p.u.UC_HOOK_MEM_WRITE, store)
    for addr, page in pages.items():
        vm.mem_write(addr, bytes(page))
    arm = p.arm
    for register, value in ((arm.UC_ARM_REG_CPSR, 0x33), (arm.UC_ARM_REG_C1_C0_2, 0xf << 20),
                            (arm.UC_ARM_REG_FPEXC, 1 << 30), (arm.UC_ARM_REG_FPSCR, 0),
                            (arm.UC_ARM_REG_SP, p.SP), (arm.UC_ARM_REG_LR, 0x74123001),
                            *zip(p.REG, regs, strict=True)):
        vm.reg_write(register, value)
    vm.emu_start(p.START[route] | 1, stop, count=20000)
    assert vm.reg_read(arm.UC_ARM_REG_PC) == stop
    assert vm.reg_read(arm.UC_ARM_REG_SP) == p.SP
    result = (-58, -95)[route]
    assert vm.reg_read(p.REG[0]) == result & 0xffffffff
    assert stores == [["0x63b63452",2,result & 65535],[hex(site),2,result & 65535]]
    return dict(boundary=hex(stop), result=result, stores=stores)


from index_identity import verify_index
if not __debug__ or len(sys.argv) != 3:
    raise SystemExit("Pass IMAGE and INDEX with assertions enabled")
verify_index(Path(sys.argv[2]))
data = Path(sys.argv[1]).read_bytes()
assert d.hashlib.sha256(data).hexdigest() == p.IMAGE_SHA256
print(json.dumps([check(data,r) for r in (0,1)],indent=2))
```
