# E2516 — Reciprocal color table reader and pair normalization

When the outer color selector is clear, two inner mode bits control the alternative to [E2512](2512-avcam-color-scalar-powered-lanes-and-selector-clear-return.md)'s fallback. This record supplies both inner bits set and valid calibration rows in two private read-only objects. Each extraction reproduces the original photographic BL at `0x63ae5ce8` and direct wrapper entry at `0x63d90366` through the continuation at `0x63ae5cec`.

The original dispatcher calls the two-lane table reader `0x63ad5fb0` at `0x63ad64b0`. The second object supplies its count byte at +0x1f, the unsigned halfword lane arrays at +0x20 and +0x48, and the halfword knots at +0x70. The reader bounds the input to 1–65,535 and selects the first strictly lower interior knot in descending raw order, falling back to the last segment. An exact tie continues the scan. With +6 bit 0 set, the routine transforms the input and both endpoints to `floor((0x7a120000 + floor(v/2))/v)`.

For four positive knots whose rounded reciprocal coordinates are distinct, the selected transformed span is positive. Each resulting lane is its left ordinate plus the signed, truncating interpolation step. The routine packs A low and B high. Strictly descending raw knots alone do not ensure distinct transformed coordinates. For example, 65,526 and 65,525 both map to 31,255. The staged rows exercise strictly positive transformed spans and in-range lane values. [E2364](2364-avcam-signed-color-interpolation-and-scalar-packing.md) separately covers the interpolator's equal-coordinate return.

## Pair normalization

The second object's table supplies Q11 slopes at +0xe8 and 32-bit intercepts at +0x110. For the tested positive slopes and representable sums, the scanner compares A to increasing thresholds `T[i] = intercept[i] + floor((B*slope[i]+1024)/2048)`. It advances on equality and limits the final bucket index to the last row. Outside the interior interval it uses the appropriate endpoint slope. Between thresholds it uses a distance-weighted slope or the upward-rounded average when byte +4 bit 7 is set.

The normalization routine sign-extends the delta halfword. It subtracts `trunc((delta*slope+1024)/2048)` from A, and the unscaled delta from B. Each result is bounded to 1–65,535 and the lanes are repacked. The original wrapper zero-extends the input halfword, so its delta is zero. Separate normalization-entry fixtures cover both delta signs. A negative delta of 30,000 in magnitude with a supplied pair of 57,000 and 58,000 and slope 1,024 puts both lanes at the upper limit, returning `0xffffffff`.

The baseline checks 76 caller or wrapper returns and 70 standalone normalization returns on each extract in each mode. Six more caller returns place the second threshold immediately below, equal to or above A under each slope policy. The observer checks the expected bucket for every case, the intermediate pair, the selected slope, the stack writes and the final packed return. All seven additional cases pass separately without hooks. The first attempts required corrections to the table object's provenance, the bounded code range for reciprocal division and the oracle's signed truncation.

## Fixed ownership

The 528-byte S9R row at `0x63ad5fb0` has a 506-byte native body ending after the POP at `0x63ad61a6`. The original call exercises **126 of 186** local instruction starts, including both lane calls and the actual parent return. The remaining 60 starts include the paired endpoint-recalculation calls at `0x63ad60be`, `0x63ad60f8`, `0x63ad6132` and `0x63ad6168`. The raw-coordinate route, those endpoint recalculations, wider table shapes and the live producer remain open.

[E2199](2199-avcam-signed-color-coefficient-clamp.md) credits the clamp at `0x63d9023a` and cites the reader as a caller. E2364 already credits the interpolator at `0x63d90270` and the packing wrapper at `0x63d90366`. Their original booking at `cfa57b08` is present in both audited histories. The exact reader row and its Thumb alias have no independent credit at `2ed05404` or `81bd2485`. This record moves that reader alone from **UNMAPPED to DECOMPILED**. The previously graded normalizer and division dependencies receive no additional credit.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_tables; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_tables.py` | `b4d167615ed1647a25fc95c0b6f8e1ace17230e6ad0e10bef4f038299bf296f5` |

## color_tables.py

```python
"""Replay stock color conversion with both nested calibration bits set."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE, CALL, WRAPPER, STOP = 0x635c6000, 0x63ae5ce8, 0x63d90366, 0x63ae5cec
STACK, OBJECT, MODE = 0x12000000, 0x12001000, 0x12002000
POINTER_A, POINTER_B = 0x645a3cb4, 0x645a5c48
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
R = lambda i: getattr(a, f"UC_ARM_REG_R{i}")
CODE = ((CALL, STOP), (WRAPPER, 0x63d90378), (0x635da098, 0x635da2c0),
        (0x63d90346, WRAPPER), (0x63ad6480, 0x63ad6618), (0x63ad5db0, 0x63ad5e04),
        (0x63d8dcce, 0x63d8dcd6), (0x63d90206, 0x63d9020c), (0x63d90a3e, 0x63d90a64),
        (0x63d906fc, 0x63d9072c), (0x63d8e614, 0x63d8e61c), (0x63d8d77a, 0x63d8d788),
        (0x635d9b28, 0x635da034), (0x63ad5fb0, 0x63ad61aa), (0x63d115f8, 0x63d11606),
        (0x63d8df78, 0x63d8df86), (0x63d90234, 0x63d902c6), (0x63d90114, 0x63d90122),
        (0x63d9018a, 0x63d901de), (0x63ad5a98, 0x63ad5b68), (0x63d906d4, 0x63d906fc),
        (0x63ac40c8, 0x63ac40fe), (0x63ac412c, 0x63ac415e), (0x63ac4194, 0x63ac4510))
DATA = ((0x635da318, 0x635da340), (0x63ad6618, 0x63ad6624),
        (0x63ad5e04, 0x63ad5e10), (POINTER_A, POINTER_A + 4), (POINTER_B, POINTER_B + 4),
        (OBJECT, OBJECT + 4096), (MODE, MODE + 4096), (STACK + 1024, STACK + 2048))

def contains(ranges, addr, length):
    return any(lo <= addr < addr + length <= hi for lo, hi in ranges)

def clamp(value, lo=1, hi=65535):
    return min(hi, max(lo, value))


def trunc(numerator, denominator):
    assert denominator > 0
    return (abs(numerator) // denominator) * (-1 if numerator < 0 else 1)


def model(low, table, delta):
    knots, lane_a, lane_b, bases, slopes, reciprocal, average = table
    x = clamp(low)
    segment = next((i for i in range(1, len(knots)-1) if knots[i] < x), len(knots)-1)
    left, right = knots[segment-1:segment+1]
    if reciprocal:
        x, left, right = [(0x7a120000 + v//2)//v for v in (x, left, right)]
    assert right > left  # The fixture has distinct ascending reciprocal coordinates.
    def interp(lane):
        span = right-left
        return lane[segment-1] + trunc((x-left)*(lane[segment]-lane[segment-1]) *
                                       (1 if span > 0 else -1), abs(span))
    raw_a, raw_b = interp(lane_a), interp(lane_b)
    assert 1 <= raw_a <= 65535 and 1 <= raw_b <= 65535
    pair = raw_a | (raw_b << 16)
    thresholds = [base + (raw_b*slope+1024)//2048 for base, slope in zip(bases, slopes)]
    assert thresholds == sorted(set(thresholds))
    bucket = sum(raw_a >= bound for bound in thresholds)
    if bucket == 0:
        slope = slopes[0]
    elif bucket == len(slopes):
        slope = slopes[-1]
    elif average:
        slope = (slopes[bucket-1]+slopes[bucket]+1)//2
    else:
        left, right = thresholds[bucket-1:bucket+1]
        slope = ((right-raw_a)*slopes[bucket-1]+(raw_a-left)*slopes[bucket])//(right-left)
    return pair, slope, clamp(raw_a-trunc(delta*slope+1024, 2048)) | (clamp(raw_b-delta)<<16), min(bucket, len(slopes)-1)


def replay(image, start, word, table, observed, delta=0):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    code_pages = {page for lo, hi in CODE for page in range(lo & ~4095, (hi+4095)&~4095, 4096)}
    for page in sorted(code_pages | {POINTER_A & ~4095, POINTER_B & ~4095}):
        vm.mem_map(page, 4096, 5 if page in code_pages else 1)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK, 4096, 3)
    vm.mem_map(OBJECT, 4096, 1)
    vm.mem_map(MODE, 4096, 1)
    vm.mem_write(POINTER_A, pack("<I", OBJECT))
    vm.mem_write(POINTER_B, pack("<I", MODE))
    knots, lane_a, lane_b, bases, slopes, reciprocal, average = table
    native_pair, slope, expected, bucket = model(word & 65535, table, delta)
    vm.mem_write(OBJECT, bytes([1, 0, 0, 0, average*128, 0, reciprocal]))
    vm.mem_write(MODE, bytes([1, 0, 0, 0, average*128, 0, reciprocal]))
    vm.mem_write(MODE+0x1f, bytes([len(knots)]))
    for offset, fmt, values in ((0x20, 'H', lane_a), (0x48, 'H', lane_b),
                                (0x70, 'H', knots), (0x110, 'I', bases), (0xe8, 'H', slopes)):
        vm.mem_write(MODE+offset, pack('<'+fmt*len(values), *values))
    vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)
    vm.reg_write(a.UC_ARM_REG_SP, STACK + 2048)
    vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
    vm.reg_write(R(0), word)
    for i in range(1, 12):
        vm.reg_write(R(i), 0xface0000+i)
    direct = start == 0x63d9018a
    if direct:
        vm.reg_write(R(0), native_pair)
        vm.reg_write(R(1), delta & 65535)
    preserved_vfp = (a.UC_ARM_REG_D8, a.UC_ARM_REG_D9, a.UC_ARM_REG_D10)
    for i, register in enumerate(preserved_vfp):
        vm.reg_write(register, 0x1234567887654321+i)

    seen = set()
    buckets = []
    if observed:
        def code(vm, pc, width, _):
            assert contains(CODE, pc, width), hex(pc)
            seen.add(pc)
            if pc == 0x63ad64b4 or pc == 0x63d9018a:
                assert vm.reg_read(R(0)) == native_pair
            if pc == 0x63d9019e:
                assert vm.reg_read(R(0)) == slope
                buckets.append(vm.mem_read(vm.reg_read(a.UC_ARM_REG_SP)+15, 1)[0])
        def read(vm, access, addr, width, value, _):
            assert contains(DATA, addr, width) or (addr & ~4095) in code_pages, (hex(vm.reg_read(a.UC_ARM_REG_PC)), hex(addr), width)
        def write(vm, access, addr, width, value, _):
            assert STACK + 1024 <= addr < addr + width <= STACK + 2048
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ, read)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(start | 1, STOP, count=4096)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    assert vm.reg_read(a.UC_ARM_REG_SP) == STACK + 2048
    for i in range(4, 12):
        assert vm.reg_read(R(i)) == 0xface0000+i
    for i, register in enumerate(preserved_vfp):
        assert vm.reg_read(register) == 0x1234567887654321+i
    if not direct:
        assert tuple(vm.reg_read(R(i)) for i in range(1,4)) == (word, word & 65535, 0xface0002)
    result = vm.reg_read(R(0))
    assert result == expected, (hex(word), hex(result), hex(expected))
    if observed:
        assert {0x63d9018a, 0x63ad5a98} <= seen
        if not direct:
            assert {0x635da29c, 0x63ad5fb0, 0x63d90270, 0x63d90376} <= seen
        assert buckets == [bucket]
    return result, seen, buckets


if __name__ == '__main__':
    import sqlite3
    from index_identity import verify_index
    assert __debug__ and u.__version__ == '2.1.4'
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    digest = verify_index(sys.argv[2])
    keys = (WRAPPER, 0x635da098, 0x63ad5fb0, 0x63d9018a, 0x63ad5a98, 0x63d90270, 0x63ac40c8)
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro', uri=True) as db:
        rows = {hex(k): db.execute('select size,region from function where va=?', (k,)).fetchall() for k in keys}
    case_digest, pcs, buckets_seen, cases = sha256(), set(), set(), 0
    for low, start, reciprocal, average in product(
            (400, 800, 801, 900, 1000, 1100, 1200, 1599, 1600, 1601, 2000, 2400, 3199, 3200, 3201, 4500, 6400, 6401, 7000),
            (CALL, WRAPPER), (1,), (0, 1)):
        table = ((6400, 3200, 1600, 800), (17500, 12500, 8500, 6000),
                 (6500, 7300, 7900, 8400), (5000, 5600, 9600, 11400),
                 (256, 512, 768, 1024), reciprocal, average)
        word = 0xbabe0000 | low
        result, seen, buckets = replay(image, start, word, table, True)
        assert replay(image, start, word, table, False)[0] == result
        pcs |= seen
        buckets_seen.update(buckets)
        case_digest.update(pack('<5I', low, start, reciprocal, average, result))
        cases += 1
    direct_cases = 0
    for low, average, delta in product((800, 1600, 2400, 3200, 6400),
                                      (0, 1), (-12000, -9, -1, 0, 1, 9, 12000)):
        table = ((6400, 3200, 1600, 800), (17500, 12500, 8500, 6000),
                 (6500, 7300, 7900, 8400), (5000, 5600, 9600, 11400),
                 (256, 512, 768, 1024), 1, average)
        result, seen, buckets = replay(image, 0x63d9018a, low, table, True, delta)
        assert replay(image, 0x63d9018a, low, table, False, delta)[0] == result
        pcs |= seen
        buckets_seen.update(buckets)
        case_digest.update(pack('<IIiI', low, average, delta, result))
        direct_cases += 1
    # Place the second threshold immediately below, at and above lane A.
    ties = []
    for offset, average in product((-1,0,1), (0,1)):
        middle = 8500 - (7900*512 + 1024)//2048 + offset
        table = ((6400,3200,1600,800), (17500,12500,8500,6000), (6500,7300,7900,8400),
                 (5000,middle,9600,11400), (256,512,768,1024),1,average)
        result, _, bucket = replay(image, CALL, 1600, table, True)
        assert replay(image, CALL, 1600, table, False)[0] == result
        assert bucket == [2 if offset <= 0 else 1]
        ties.append((offset, average, bucket[0], result))
    high_table = ((6400,3200,1600,800), (57000,)*4, (58000,)*4, (100,200,300,400),
                  (256,512,768,1024), 1,0)
    upper, _, _ = replay(image, 0x63d9018a, 1600, high_table, True, -30000)
    assert replay(image, 0x63d9018a, 1600, high_table, False, -30000)[0] == upper == 0xffffffff
    parent_pcs = sorted(pc for pc in pcs if 0x63ad5fb0 <= pc < 0x63ad61aa)
    assert len(parent_pcs) == 126 and 0x63ad61a6 in parent_pcs
    print(json.dumps(dict(cases=cases, direct_cases=direct_cases, tie_cases=ties, upper=upper, parent_pcs=list(map(hex,parent_pcs)), case_sha256=case_digest.hexdigest(), index=digest, rows=rows,
                          observed_starts=len(pcs), buckets=sorted(buckets_seen), stock_sha256=SHA,
                          unicorn=u.__version__), indent=2))
```
