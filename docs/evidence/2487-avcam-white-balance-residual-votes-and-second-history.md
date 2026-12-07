# E2487 — White-balance residual votes and second smoothed result

On the same stock call as [E2486](2486-avcam-white-balance-region-labels-and-first-cutoff.md), the original code compares each accepted cell with its reference coordinate. Four directional counts determine the second smoothed white-balance value at output `+0xa6` and the flag at `+0xa1`. Both extractions reproduced 45 instrumented runs and 45 hook-free controls each. Execution was continuous from the dispatcher suffix to `0x63aefec0`, immediately after the flag store.

## Thresholds and directional counts

The dispatcher data record supplies the selector context through its first pointer and the statistic-bearing context through its second pointer. In the verifier these are distinct pages. At `0x63aefaf8` stock code reads exactly two bytes at offset `+0x2a2` from the second context. The same offset in the first context holds a different statistic. The table gives offsets relative to the calibration record for each selected horizontal/vertical threshold pair. Both endpoints in each row are inclusive. The comparison order accounts for the subtraction and halfword conversion in the original code.

| Statistic | Ordinary bank X/Y | Alternate bank X/Y |
| --- | --- | --- |
| 0x0000–0x3fff | +0x352/+0x354 | +0x252/+0x254 |
| 0x4000–0x5027 | +0x356/+0x358 | +0x256/+0x258 |
| 0x5028–0x6427 | +0x35a/+0x35c | +0x25a/+0x25c |
| 0x6428–0x7427 | +0x35e/+0x360 | +0x25e/+0x260 |
| 0x7428–0xffff | +0x362/+0x364 | +0x262/+0x264 |

The stock loop admits a cell when both the newly produced region label and the staged prior label differ from 255. Its two residuals subtract the corresponding reference halfwords at output `+0x474+i*8` and `+0x476+i*8` from the two input statistics. For the positive thresholds and representable signed residuals exercised here, the native counts include equality in both directions. Output bytes `+0x26e..+0x271` receive the X-positive, X-negative, Y-positive and Y-negative counts. At statistic 0x4000 the ordinary fixture admits 88 cells and gives (40, 27, 43, 26). With all prior labels admitted, 96 cells yield (47, 28, 48, 28). Over the same baseline observations, alternate thresholds (6, 5) give (34, 20, 43, 26).

## Magnitude, ramp and history

When the admitted count strictly exceeds the selected count threshold, the native integer square root takes the floor of the Euclidean length of the two signed vote imbalances. The magnitude goes to output `+0x272`. Its upper ramp knot is the floor of the admitted count times the selected slope byte divided by 100. Subtracting the selected span gives the lower knot. The fixtures use positive spans no larger than the upper knot. The forward Q8 ramp clamps and rounds halfway upward. The caller subtracts that integer from 256 before the history update. The ordinary bank uses count threshold, slope, result cutoff and span at `+0x350/+0x351/+0x3ab/+0x3ad`. The alternate fields are at `+0x250/+0x251/+0x266/+0x267`.

The baseline ordinary magnitude is 21 with knots 5 and 35. This gives Q8 119 and smoothed value 66 with history weights (1, 3, 0, 0). At upper knots 20, 21 and 22 with span 5, the inserted values are 0, 0 and 51. At lower knots 20, 21 and 22 with span 30, the values are 247, 256 and 256. At count cutoff 88 the stock code preserves the staged magnitude of 321 and inserts zero, which still yields 36 from retained history. The vote counts are written on both paths. The four-word Q16 history at history offset `+0xb0` uses the common weight bytes at `+0x3a6..+0x3a9`. Cutoffs 65, 66 and 67 yield flags 1, 0 and 0 for the smoothed value of 66. At the same statistic the alternate thresholds give Q8 111 and smoothed value 64.

## Scope

Both stock extracts have zero calibration through offset `+0x3ad`. All active thresholds, the second label plane, reference positions, coefficients and initial histories are prepared inputs. The verifier checks the selected registers, admitted count and Q8 before downstream use, and both complete 4 KiB output and history pages on every run. The initial fixture attempt produced an out-of-range reference coordinate for an invalid sample. The final fixture keeps reference coordinates within the declared unsigned halfword range. The count publication, later output processing and native return are beyond this record. The owner retains DECOMPILED and this evidence adds zero helper or owner credit.

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `awb_residual.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Save `awb_regions.py` from [E2486](2486-avcam-white-balance-region-labels-and-first-cutoff.md) in the same directory.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/awb_residual.py" "$IMAGE_A" "$INDEX" > "$PACKET/residual-a.json"
python -B "$PACKET/awb_residual.py" "$IMAGE_B" "$INDEX" > "$PACKET/residual-b.json"
cmp "$PACKET/residual-a.json" "$PACKET/residual-b.json"
```

Both receipts have SHA-256 `2df25327c8e98361e9ebcf210b4fd8f00409519f05f7d8ace3145b344e3df942`.

## awb_residual.py

```python
"""Replay the ordinary AWB residual stage through the second cutoff flag."""
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a
from math import isqrt
from awb_regions import ALTERNATE, SELECTOR_TABLE, classify
from index_identity import IMAGE_SHA256, INDEX_SHA256, verify_index

BASE, CAL, SLOT = 0x635c6000, 0x643349b8, 0x645a3cb4
START, CHILD, STOP = 0x63aee64e, 0x63aef858, 0x63aefec0
DATA, CTX, BANK, OBJ, OUT, HIST, STACK = range(0x25100000, 0x25107000, 0x1000)
SP = STACK + 0x800
CODE = ((START, 0x63aee6f0), (CHILD, STOP), (0x63ad696c, 0x63ad6980),
        (0x63d8dcce, 0x63d8dcd6), (0x63d9084a, 0x63d908f0),
        (0x63d909c6, 0x63d90a02), (0x63d90a3e, 0x63d90a64), (0x635d9b28, 0x635da034),
        (0x63ac4100, 0x63ac412c), (0x63ac4160, 0x63ac4194),
        (0x63ac4510, 0x63ac45cc), (0x63ac45f6, 0x63ac4686),
        (0x63ac478e, 0x63ac4816), (0x63ac4822, 0x63ac4834))
TAIL = 0x63aee26c


MEASURE = STACK + 4096

def threshold_pair(statistic, pairs):
    """Choose positive (x, y) magnitudes from ordinary calibration."""
    assert 0 <= statistic <= 65535
    for low, high, pair_index in (
        (0x4000, 0x5027, 1),
        (0x5028, 0x6427, 2),
        (0x6428, 0x7427, 3),
        (0x7428, 0xffff, 4),
    ):
        if low <= statistic <= high:
            return pairs[pair_index]
    return pairs[0]


def round_nonnegative(numerator, denominator):
    return (2 * numerator + denominator) // (2 * denominator)


def inverse_q8(query, lower, upper):
    """Complement the stock Q8 ramp; its first comparison uses the lower knot."""
    if query < lower:
        return 256
    if query >= upper:
        return 0
    return 256 - round_nonnegative(256 * (query - lower), upper - lower)


def residual_model(grid, labels, prior_labels, centers, thresholds, count_cutoff,
                   slope, span, history, weights):
    """Compute admitted residual votes, magnitude, inverse Q8, and Q16 history."""
    admitted = [i for i in range(len(grid)) if labels[i] != 255 and prior_labels[i] != 255]
    vectors = [tuple(s - c for s, c in zip(grid[i], centers[i])) for i in admitted]
    assert all(-32768 <= delta <= 32767 for vector in vectors for delta in vector)
    tx, ty = thresholds
    assert 0 < tx <= 32767 and 0 < ty <= 32767
    votes = (
        sum(x >= tx for x, _ in vectors), sum(x <= -tx for x, _ in vectors),
        sum(y >= ty for _, y in vectors), sum(y <= -ty for _, y in vectors),
    )
    count = len(admitted)
    magnitude = knots = None
    q8 = 0
    if count > count_cutoff:
        xp, xn, yp, yn = votes
        magnitude = isqrt((xp - xn)**2 + (yp - yn)**2)
        upper = slope * count // 100
        lower = (upper - span) & 0xffff
        knots = (lower, upper)
        q8 = inverse_q8(magnitude, lower, upper)
    updated = (q8 << 16, *history[:3])
    if sum(weights):
        updated = (round_nonnegative(sum(w * v for w, v in zip(weights, updated)),
                                     sum(weights)), *updated[1:])
    return dict(count=count, votes=votes, magnitude=magnitude, knots=knots, q8=q8,
                history=updated, smoothed=round_nonnegative(updated[0], 65536))


def run(image, enabled, mode, configured, invalid_count, weights, slope=80, span=40, *, statistic, count_cutoff, residual_slope,
        residual_span, result_cutoff, suppress_prior, selector=0, observe=True):
    alternate = selector in ALTERNATE
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(image)+4095)&~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, image)
    for page in range(DATA, MEASURE+4096, 4096):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    def write(address, fmt, *values):
        vm.mem_write(address, pack('<'+fmt, *values))
    write(DATA, 'III', CTX, MEASURE, BANK)
    write(CTX+0x2a2, 'H', statistic ^ 0x8000)
    write(MEASURE+0x2a2, 'H', statistic)
    write(CTX+0x59, 'B', selector)
    write(HIST+0xe1, 'B', int(alternate))
    write(CTX+0x7c, 'I', mode)
    write(OBJ+0x10, 'I', OUT)
    write(OBJ+0x20, 'I', HIST)
    if enabled:
        write(CAL+8, 'B', 16)
    rows, cols = (3, 4) if configured else (0, 0)
    if configured:
        write(CAL+0x344, '4H3B', 300, 100, 20, 15, 0, rows, cols)
        write(CAL+0x342, 'B', slope)
        write(CAL+0x26b, 'B', slope)
        write(CAL+0x3ac, 'B', span)
        write(CAL+0x26e, 'B', span)
        write(CAL+0x3a6, '4B', *weights)
    grid = [(300-20*(i%3)-(i%2)*19, 100+15*(i%4)+(i%3)*7) for i in range(99)]
    rejected = [(301, 100), (300, 160), (65535, 100), (240, 100), (300, 99)]
    for i in range(invalid_count):
        grid[i] = rejected[i % len(rejected)]
    regions = [(240, 301, 100, 160, (-256, 320), (256, 230)),
               (240, 301, 100, 160, (0, 239), (0, 301))]
    regions += [(400, 450, 160, 200, (0, 399), (0, 450))] * 6
    if configured:
        grid[-12:] = [(269, 100), (270, 100), (271, 100), (279, 100),
                      (280, 100), (281, 100), (240, 100), (300, 159),
                      (301, 159), (400, 160), (450, 199), (300, 65535)]
        write(CAL+0x34c, 'B', mode >> 8)
        write(CAL+0x3aa, 'B', mode & 255)
        for i, (xmin, xmax, ymin, ymax, low, high) in enumerate(regions):
            write(OUT+0xa8+i*32, '4H', ymin, ymax, xmax, xmin)
            write(OUT+0xc0+i*32, '4h', *high, *low)
    for i, sample in enumerate(grid):
        write(BANK+(0xeb+i)*8, '2H', *sample)
    caps = [1+i%3 for i in range(99)]
    vm.mem_write(OUT+0x400, bytes(caps))
    history = [21<<16, 110<<16, 230<<16, 251<<16]
    write(HIST+0xa0, '4I', *history)
    ordinary = ((3, 4), (5, 6), (7, 8), (9, 10), (11, 12))
    other = ((4, 3), (6, 5), (8, 7), (10, 9), (12, 11))
    for base, pairs in ((0x352, ordinary), (0x252, other)):
        write(CAL+base, '10H', *(value for pair in pairs for value in pair))
    pairs = other if alternate else ordinary
    for use_alt, base, tail in ((False, 0x350, (0x3ab, 0x3ad)),
                                (True, 0x250, (0x266, 0x267))):
        values = (count_cutoff, residual_slope, result_cutoff, residual_span)
        if use_alt != alternate:
            values = (99, 60, 200, 1)
        write(CAL+base, '2B', *values[:2])
        for offset, value in zip(tail, values[2:]):
            write(CAL+offset, 'B', value)
    prior_labels = bytes(255 if suppress_prior and i % 13 == 0 else i % 8
                        for i in range(99))
    vm.mem_write(OUT+0x20b, prior_labels)
    dx = (-12, -9, -7, -5, -3, 0, 3, 5, 7, 9, 12, 12, 12, 12)
    dy = (-12, -10, -8, -6, -4, 0, 4, 6, 8, 10, 12, 12, 12, 12)
    centers = [(max(100, min(500, x-dx[i % len(dx)])), max(50, min(300, y-dy[(i*3) % len(dy)])))
               for i, (x, y) in enumerate(grid)]
    for i, center in enumerate(centers):
        write(OUT+0x474+i*8, '2H', *center)
    write(OUT+0x272, 'H', 321)
    residual_history = (48<<16, 119<<16, 172<<16, 231<<16)
    write(HIST+0xb0, '4I', *residual_history)
    expected_out = bytearray(vm.mem_read(OUT, 4096))
    expected_hist = bytearray(vm.mem_read(HIST, 4096))
    stop = STOP if enabled and mode != 3 else TAIL
    if stop == STOP:
        histogram = [0]*99
        outside = 0
        for i, (x, y) in enumerate(grid):
            row = (300-x)//20 if rows and 240<x<=300 else 255
            col = (y-100)//15 if cols and 100<=y<160 else 255
            pack_into('<2H', expected_out, 0x274+4*i, row, col)
            if row == 255 or col == 255:
                outside += 1
            else:
                histogram[11*row+col] += 1
        for row in range(rows):
            for col in range(cols):
                i = 11*row+col
                expected_out[0x437+i] = histogram[i]
        expected_out[0x46e] = outside
        expected_hist[0x3c] = sum(x!=65535 and y!=65535 for x,y in grid)
        score = sum(min(a,b) for a,b in zip(histogram,caps))
        lower = slope*(99-outside)//100 if configured else 0
        upper = lower+span if configured else 0
        q8 = 0 if score<lower else 256 if score>=upper else ((score-lower)*256+(upper-lower)//2)//(upper-lower)
        history = [q8<<16, *history[:3]]
        if sum(weights):
            history[0] = (sum(w*v for w,v in zip(weights,history))+sum(weights)//2)//sum(weights)
        pack_into('<4I', expected_hist, 0xa0, *history)
        pack_into('<H', expected_out, 0xa4, (history[0]+32768)>>16)
        occupied = sum(value > 0 for value in histogram)
        result = unpack_from('<H', expected_out, 0xa4)[0]
        expected_out[0x46f] = occupied
        expected_out[0xa2] = int(occupied < mode >> 8)
        expected_out[0xa0] = int(occupied >= mode >> 8 and result > (mode & 255))
        labels = bytes(classify(sample, regions if configured else []) for sample in grid)
        expected_out[0x1a8:0x20b] = labels
        thresholds = threshold_pair(statistic, pairs)
        residual = residual_model(grid, labels, prior_labels, centers, thresholds,
                                  count_cutoff, residual_slope, residual_span,
                                  residual_history, weights)
        expected_out[0x26e:0x272] = bytes(residual["votes"])
        if residual["magnitude"] is not None:
            pack_into('<H', expected_out, 0x272, residual["magnitude"])
        pack_into('<4I', expected_hist, 0xb0, *residual["history"])
        pack_into('<H', expected_out, 0xa6, residual["smoothed"])
        expected_out[0xa1] = int(residual["smoothed"] > result_cutoff)
    vm.reg_write(a.UC_ARM_REG_SP, SP-16)
    vm.reg_write(a.UC_ARM_REG_R4, DATA)
    vm.reg_write(a.UC_ARM_REG_R5, OBJ)
    vm.reg_write(a.UC_ARM_REG_R6, 0x645a21e4)
    write(SP-16, '4I', 4, 5, 6, 0x63aced4d)
    trace, stores, statistic_reads = [], [], []
    def code(_vm, pc, width, _):
        assert any(lo<=pc and pc+width<=hi for lo,hi in CODE), hex(pc)
        trace.append(pc)
        if pc == 0x63aefd12:
            assert (vm.reg_read(a.UC_ARM_REG_R1), vm.reg_read(a.UC_ARM_REG_R2)) == thresholds
        if pc == 0x63aefe28:
            assert vm.reg_read(a.UC_ARM_REG_R7) == residual["count"]
        if pc == 0x63aefe82:
            assert vm.reg_read(a.UC_ARM_REG_R0) == residual["q8"]
    def memory(_vm, kind, address, width, value, _):
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        spans = [(SP-512,SP), (OUT,OUT+0x500), (HIST,HIST+0xe2)]
        if kind == u.UC_MEM_READ:
            if pc == 0x63aefaf8:
                statistic_reads.append((address, width))
            spans += [(DATA,DATA+12),(OBJ,OBJ+0x24),(MEASURE+0x2a2,MEASURE+0x2a4),(CTX,CTX+0x2a4),
                      (BANK+0xeb*8,BANK+(0xeb+99)*8),(CAL,CAL+0x3ae),
                      (OUT+0x474,OUT+0x788),(0x63ad6980,0x63ad6984),(SELECTOR_TABLE,SELECTOR_TABLE+33),
                      (SLOT,SLOT+4),(0x63af040c,0x63af0414),(0x63aee720,0x63aee724)]
        assert any(lo<=address and address+width<=hi for lo,hi in spans), (hex(pc),hex(address),width)
        if kind == u.UC_MEM_WRITE and address<STACK:
            stores.append((address,width,value))
    if observe:
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START|1, stop, count=65000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==stop, (hex(vm.reg_read(a.UC_ARM_REG_PC)), len(trace))
    if observe:
        assert CHILD in trace and (0x63aefb0a if alternate else 0x63aefb68) in trace
        assert statistic_reads == [(MEASURE+0x2a2, 2)]
    assert vm.mem_read(OUT,4096)==expected_out, [(hex(i),v,expected_out[i]) for i,v in enumerate(vm.mem_read(OUT,4096)) if v!=expected_out[i]][:10]
    assert vm.mem_read(HIST,4096)==expected_hist
    return dict(enabled=enabled, mode=mode, configured=configured, invalid=invalid_count,
                weights=weights, slope=slope, span=span, pc=hex(stop), instructions=len(trace), stores=len(stores),
                result=unpack_from('<H',expected_out,0xa4)[0],
                score=score if stop==STOP else None, lower=lower if stop==STOP else None,
                labels=list(labels) if stop==STOP else None,
                occupied=occupied if stop==STOP else None,
                boundary_samples=grid[-12:] if configured else None,
                flags=list(expected_out[0xa0:0xa3]),
                outside=outside if stop==STOP else None,
                selector=selector, statistic=statistic, count_cutoff=count_cutoff, residual_slope=residual_slope,
                residual_span=residual_span, result_cutoff=result_cutoff, suppress_prior=suppress_prior,
                thresholds=thresholds, residual=residual,
                trace_sha256=sha256(repr((trace,stores)).encode()).hexdigest())


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert verify_index(index)
    assert unpack_from("<I", image, SLOT-BASE) == (CAL,)
    assert image[CAL-BASE:CAL-BASE+0x3ae] == bytes(0x3ae)
    owner_offset = 0x63aef860 - BASE
    assert sha256(image[owner_offset:owner_offset+3436]).hexdigest() == (
        "14dd7758ef0abc7ff2933cf5c4b0c2597b220ef8d80f6c0196d544425cd52502")
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size,region from function where va=?',(0x63aef860,)).fetchall()==[(0x63aef860,3436,'code')]
        assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(0x63aee6a6,)).fetchall()==[(0x63aee5fa,CHILD,'bl')]
    base = dict(statistic=0x4000, count_cutoff=5, residual_slope=40, residual_span=30,
                result_cutoff=50, suppress_prior=True)
    cases = [dict(statistic=value) for value in
             (0x3fff, 0x4000, 0x5027, 0x5028, 0x6427, 0x6428, 0x7427, 0x7428)]
    cases += [dict(count_cutoff=98), dict(residual_slope=100),
              dict(residual_slope=8, residual_span=5), dict(suppress_prior=False)]
    def replay(overrides, weights=(1,3,0,0)):
        values = base | overrides
        observed = run(image, True, 0, True, 0, weights, **values)
        control = run(image, True, 0, True, 0, weights, **values, observe=False)
        assert observed["residual"] == control["residual"] and observed["flags"] == control["flags"]
        return observed
    results = [replay(case) for case in cases]
    reference = results[1]["residual"]
    results.extend(replay({"count_cutoff": value})
                   for value in (reference["count"]-1, reference["count"]))
    results.extend(replay({"result_cutoff": value})
                   for value in (reference["smoothed"]-1, reference["smoothed"],
                                 reference["smoothed"]+1))
    results.extend(replay({"residual_slope": slope, "residual_span": span})
                   for slope, span in ((23,5), (24,5), (25,5), (57,30), (58,30), (60,30)))
    assert [case["residual"]["q8"] for case in results[-6:]] == [0,0,51,247,256,256]
    results.extend(replay({}, weights) for weights in ((0,0,0,0),(1,1,1,1)))
    for selector in (1, 2):
        for statistic in (0, 0x3fff, 0x4000, 0x5027, 0x5028, 0x6427, 0x6428, 0x7427, 0x7428, 0xffff):
            results.append(replay(dict(selector=selector, statistic=statistic)))
    print(json.dumps({"hook_free_controls": len(results), "image_sha256": IMAGE_SHA256, "index_logical_sha256": INDEX_SHA256,
                      "cases": results}, indent=2))


if __name__=='__main__':
    if not __debug__ or u.__version__ != "2.1.4":
        raise RuntimeError("Run with assertions enabled and Unicorn 2.1.4")
    main(*sys.argv[1:])
```
