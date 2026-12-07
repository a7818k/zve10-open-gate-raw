# E2486 — White-balance region labels and first smoothed cutoff across calibration banks

A stock ILCE-6400 v2.00 white-balance call classifies 99 pairs of unsigned halfword measurements into eight ordered regions. Its first smoothed result also controls an output flag. Both extracts reproduced 63 instrumented cases and 63 hook-free controls apiece. The replay starts at dispatcher suffix `0x63aee64e`, follows the original BL at `0x63aee6a6` and stops before `0x63aefcc0` on enabled paths. Two bypass controls reach the dispatcher tail. [E2470](2470-avcam-white-balance-grid-classification-and-first-smoothed-result.md) covers the earlier histogram and first Q8 history calculation.

## First smoothed result

The stock selector looks up context byte `+0x59` in the packaged table at `0x63f6c024`. Values 1, 5, 19, 26, 31, 32 and 33 select the alternate bank. The replay exercises all 33 table entries plus the two adjacent bypass values. In bank order, the score cutoff, slope, minimum occupied bins, smoothed cutoff and ramp span come from ordinary offsets `+0x340/+0x342/+0x34c/+0x3aa/+0x3ac` or alternate offsets `+0x26a` through `+0x26e`. Both banks use the same staged history weights. The initial history mode agrees with the selector in these cases.

The native entry clears output byte `+0xa2`. Below the minimum occupancy it sets that byte to one and clears the result flag at `+0xa0`. At or above the minimum, the flag is one exactly when the rounded halfword at `+0xa4` exceeds the smoothed cutoff. Output `+0x46f` receives the occupied-bin count. A fixture with smoothed value 16 gives flags 1, 0 and 0 at cutoffs 15, 16 and 17. With 12 occupied bins, thresholds 12 and 13 distinguish effective equality from low occupancy.

In a paired bank test the inputs and score of 24 are fixed. The ordinary coefficients produce smoothed value 48 and the alternate coefficients produce 37. Raising the score cutoff to 25 gives 16 from the retained history in each bank. Both banks admit score equality. The earlier attempts at extending E2470 first exceeded its instruction allowance, then exposed reversed upper and lower coefficient offsets in the fixture. The corrected instrumented and hook-free runs compare both complete 4 KiB destination pages against the oracle.

## Eight ordered regions

For each of the 9 × 11 cells, either input halfword equal to 65535 leaves label 255. Otherwise the first matching descriptor wins. Each descriptor occupies 32 bytes. Both rectangle minima are inclusive and both maxima exclusive. Both slanted edges are strict. For each edge the stock code multiplies the signed Q9 slope by the second channel, adds the scaled signed intercept, shifts right arithmetically by nine and narrows to a halfword before comparing against the first channel. The upper slope/intercept pair is at output `+0xc0/+0xc2`, and the lower pair is at `+0xc4/+0xc6` relative to the first descriptor. Output `+0x1a8+i` receives the label.

At second channel 100, a region with bounds 270 and 280 accepts 271 and 279. A later overlapping region receives both equalities. At second channel 101 the negative half-step rounds down, admitting first channel 270 to the earlier region. A computed upper edge of −1 narrows to 65,535 and admits first channel 500. The same value as a lower edge rejects first channel 600. Those two results distinguish the halfword comparison from a signed, full-width comparison. The signed intercept load is visible in the instructions. Changing only its sign extension before the final halfword conversion cannot independently change the stored label. Another fixture assigns a distinct sample to every label from 0 through 7 and checks four rejected samples in the same grid.

## Scope

Both extraction paths contain the same stock build. Its packaged calibration span from `0x643349b8` through offset `+0x3ac` is zero. Gate-clear uses that reset state. With only bit 4 at `+0x08` enabled, the prepared statistics give zero occupied bins, a first smoothed value of 256 and 99 labels of 255. The nonzero cases stage the two calibration banks, eight descriptors, statistics and history. Their runtime producers remain open. The fixed 3,436-byte owner at `0x63aef860` retains its [E6012 DECOMPILED grade](../avcam-map/s4-band-functions-1.jsonl#L108). The replay verifies the prefix from the original call through the first flag and second classifier.

## Reproduction

Use Python with assertions enabled and Unicorn 2.1.4 from the repository root. Set `IMAGE_A` and `IMAGE_B` to separate stock ILCE-6400 v2.00 extractions. Each image contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image base is `0x635c6000`. Set `PACKET` to a temporary directory. Save the Python fence as `awb_regions.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/awb_regions.py" "$IMAGE_A" "$INDEX" > "$PACKET/regions-a.json"
python -B "$PACKET/awb_regions.py" "$IMAGE_B" "$INDEX" > "$PACKET/regions-b.json"
cmp "$PACKET/regions-a.json" "$PACKET/regions-b.json"
```

Both receipts have SHA-256 `5d5b4bac45c242395df5e031e81049e855621b5cfd5cb9e7dbb628bae61f3d96`.

## awb_regions.py

```python
"""Replay the enabled AWB grid gate through ordered region classification."""
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
from typing import NamedTuple
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, INDEX_SHA256, verify_index

BASE, CAL, SLOT = 0x635c6000, 0x643349b8, 0x645a3cb4
START, CHILD, STOP = 0x63aee64e, 0x63aef858, 0x63aefcc0
DATA, CTX, BANK, OBJ, OUT, HIST, STACK = range(0x25100000, 0x25107000, 0x1000)
SP = STACK + 0x800
CODE = ((START, 0x63aee6f0), (CHILD, STOP), (0x63ad696c, 0x63ad6980),
        (0x63d8dcce, 0x63d8dcd6), (0x63d9084a, 0x63d908f0),
        (0x63d909c6, 0x63d90a02), (0x635d9b28, 0x635da034),
        (0x63ac4100, 0x63ac412c), (0x63ac4160, 0x63ac4194),
        (0x63ac4510, 0x63ac45cc), (0x63ac45f6, 0x63ac4686),
        (0x63ac478e, 0x63ac4816), (0x63ac4822, 0x63ac4834))
TAIL = 0x63aee26c



def classify(sample, regions):
    x, y = sample
    if 65535 in sample:
        return 255
    for index, (xmin, xmax, ymin, ymax, lower, upper) in enumerate(regions):
        if not (xmin <= x < xmax and ymin <= y < ymax):
            continue
        low = (lower[0] * y // 512 + lower[1]) % 65536
        high = (upper[0] * y // 512 + upper[1]) % 65536
        if low < x < high:
            return index
    return 255


class Cutoffs(NamedTuple):
    score: int
    slope: int
    occupied: int
    smoothed: int
    span: int


SELECTOR_TABLE = 0x63f6c024
ALTERNATE = {1, 5, 19, 26, 31, 32, 33}
ORDINARY_FIELDS = (0x340, 0x342, 0x34c, 0x3aa, 0x3ac)
ALTERNATE_FIELDS = (0x26a, 0x26b, 0x26c, 0x26d, 0x26e)


def fixture_geometry(style):
    first = (240, 301, 100, 160, (-256, 320), (256, 230))
    overlapping = (240, 301, 100, 160, (0, 239), (0, 301))
    third = (400, 450, 160, 200, (0, 399), (0, 450))
    if style == "edges":
        regions = [first, overlapping, third,
                   (390, 451, 200, 201, (1024, -20), (0, 450)),
                   (490, 521, 200, 201, (0, 489), (256, -101)),
                   (590, 621, 200, 201, (256, -101), (0, 621)),
                   (690, 721, 200, 201, (0, 689), (0, 721)),
                   (790, 821, 200, 201, (0, 789), (0, 821))]
        probes = [(269, 101), (270, 101), (280, 101), (300, 160),
                  (400, 200), (450, 200), (500, 200), (600, 200),
                  (700, 200), (800, 200), (65535, 101), (300, 65535)]
    elif style == "eight":
        regions = []
        probes = []
        for slot in range(8):
            left = 230 + slot * 13
            regions.append((left, left+13, 100, 160, (0, left-1), (0, left+13)))
            probes.append((left, 110))
        probes.extend([(334, 110), (235, 160), (65535, 101), (250, 65535)])
    else:
        regions = [first, overlapping] + [third] * 6
        probes = [(269, 100), (270, 100), (271, 100), (279, 100),
                  (280, 100), (281, 100), (240, 100), (300, 159),
                  (301, 159), (400, 160), (450, 199), (300, 65535)]
    return regions, probes

def run(image, enabled, mode, configured, invalid_count, weights, slope=80, span=40,
        *, selector=0, banks=None, geometry="overlap", observe=True):
    alternate = selector in ALTERNATE
    if banks is None:
        cutoffs = Cutoffs(0, slope, mode >> 8, mode & 255, span)
        banks = (cutoffs, Cutoffs(0, 0, 0, 0, 0))
    cutoffs = banks[int(alternate)]

    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(image)+4095)&~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, image)
    for page in range(DATA, STACK+4096, 4096):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    def write(address, fmt, *values):
        vm.mem_write(address, pack('<'+fmt, *values))
    write(DATA, 'III', CTX, CTX, BANK)
    write(CTX+0x2a2, 'H', 0x4000)
    write(CTX+0x7c, 'I', mode)
    write(CTX+0x59, 'B', selector)
    write(HIST+0xe1, 'B', int(alternate))
    write(OBJ+0x10, 'I', OUT)
    write(OBJ+0x20, 'I', HIST)
    if enabled:
        write(CAL+8, 'B', 16)
    rows, cols = (3, 4) if configured else (0, 0)
    if configured:
        write(CAL+0x344, '4H3B', 300, 100, 20, 15, 0, rows, cols)
        for fields, values in zip((ORDINARY_FIELDS, ALTERNATE_FIELDS), banks):
            for offset, value in zip(fields, values):
                write(CAL+offset, 'B', value)
        write(CAL+0x3a6, '4B', *weights)
    grid = [(300-20*(i%3)-(i%2)*19, 100+15*(i%4)+(i%3)*7) for i in range(99)]
    rejected = [(301, 100), (300, 160), (65535, 100), (240, 100), (300, 99)]
    for i in range(invalid_count):
        grid[i] = rejected[i % len(rejected)]
    regions, probes = fixture_geometry(geometry)
    if configured:
        grid[-len(probes):] = probes
        for i, (xmin, xmax, ymin, ymax, low, high) in enumerate(regions):
            write(OUT+0xa8+i*32, '4H', ymin, ymax, xmax, xmin)
            write(OUT+0xc0+i*32, '4h', *high, *low)
    for i, sample in enumerate(grid):
        write(BANK+(0xeb+i)*8, '2H', *sample)
    caps = [1+i%3 for i in range(99)]
    vm.mem_write(OUT+0x400, bytes(caps))
    history = [21<<16, 110<<16, 230<<16, 251<<16]
    write(HIST+0xa0, '4I', *history)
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
        lower = cutoffs.slope*(99-outside)//100 if configured else 0
        upper = lower+cutoffs.span if configured else 0
        q8 = 0 if score<lower else 256 if score>=upper else ((score-lower)*256+(upper-lower)//2)//(upper-lower)
        if score < cutoffs.score:
            q8 = 0
        history = [q8<<16, *history[:3]]
        if sum(weights):
            history[0] = (sum(w*v for w,v in zip(weights,history))+sum(weights)//2)//sum(weights)
        pack_into('<4I', expected_hist, 0xa0, *history)
        pack_into('<H', expected_out, 0xa4, (history[0]+32768)>>16)
        occupied = sum(value > 0 for value in histogram)
        result = unpack_from('<H', expected_out, 0xa4)[0]
        expected_out[0x46f] = occupied
        expected_out[0xa2] = int(occupied < cutoffs.occupied)
        expected_out[0xa0] = int(occupied >= cutoffs.occupied and result > cutoffs.smoothed)
        labels = bytes(classify(sample, regions if configured else []) for sample in grid)
        expected_out[0x1a8:0x20b] = labels
    vm.reg_write(a.UC_ARM_REG_SP, SP-16)
    vm.reg_write(a.UC_ARM_REG_R4, DATA)
    vm.reg_write(a.UC_ARM_REG_R5, OBJ)
    vm.reg_write(a.UC_ARM_REG_R6, 0x645a21e4)
    write(SP-16, '4I', 4, 5, 6, 0x63aced4d)
    trace, stores = [], []
    def code(_vm, pc, width, _):
        assert any(lo<=pc and pc+width<=hi for lo,hi in CODE), hex(pc)
        trace.append(pc)
    def memory(_vm, kind, address, width, value, _):
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        spans = [(SP-512,SP), (OUT,OUT+0x500), (HIST,HIST+0xe2)]
        if kind == u.UC_MEM_READ:
            spans += [(DATA,DATA+12),(OBJ,OBJ+0x24),(CTX,CTX+0x2a4),
                      (BANK+0xeb*8,BANK+(0xeb+99)*8),(CAL,CAL+0x3ae),
                      (0x63ad6980,0x63ad6984),(SELECTOR_TABLE,SELECTOR_TABLE+33),
                      (SLOT,SLOT+4),(0x63af040c,0x63af0414),(0x63aee720,0x63aee724)]
        assert any(lo<=address and address+width<=hi for lo,hi in spans), (hex(pc),hex(address),width)
        if kind == u.UC_MEM_WRITE and address<STACK:
            stores.append((address,width,value))
    if observe:
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START|1, stop, count=50000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==stop, (hex(vm.reg_read(a.UC_ARM_REG_PC)), len(trace))
    if observe:
        assert (CHILD in trace)==(stop==STOP)
        if stop == STOP:
            bank_pc = 0x63aefa0a if alternate else 0x63aefa20
            second_bank_pc = 0x63aefb0a if alternate else 0x63aefb68
            assert bank_pc in trace and second_bank_pc in trace
    assert vm.mem_read(OUT,4096)==expected_out, [(hex(i),v,expected_out[i]) for i,v in enumerate(vm.mem_read(OUT,4096)) if v!=expected_out[i]][:10]
    assert vm.mem_read(HIST,4096)==expected_hist
    return dict(enabled=enabled, mode=mode, selector=selector, geometry=geometry, cutoffs=cutoffs, configured=configured, invalid=invalid_count,
                weights=weights, slope=slope, span=span, pc=hex(stop), instructions=len(trace), stores=len(stores),
                result=unpack_from('<H',expected_out,0xa4)[0],
                score=score if stop==STOP else None, lower=lower if stop==STOP else None,
                labels=list(labels) if stop==STOP else None,
                occupied=occupied if stop==STOP else None,
                boundary_samples=grid[-12:] if configured else None,
                flags=list(expected_out[0xa0:0xa3]),
                outside=outside if stop==STOP else None,
                trace_sha256=sha256(repr((trace,stores)).encode()).hexdigest())


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert verify_index(index)
    assert unpack_from('<I', image, SLOT-BASE)[0] == CAL
    assert {i+1 for i, value in enumerate(image[SELECTOR_TABLE-BASE:SELECTOR_TABLE-BASE+33])
            if value == 1} == ALTERNATE
    assert all(value in (0, 1) for value in image[SELECTOR_TABLE-BASE:SELECTOR_TABLE-BASE+33])
    assert image[CAL-BASE:CAL-BASE+0x3ad]==bytes(0x3ad)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size,region from function where va=?',(0x63aef860,)).fetchall()==[(0x63aef860,3436,'code')]
        assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(0x63aee6a6,)).fetchall()==[(0x63aee5fa,CHILD,'bl')]
    cases = [(False,0,False,0,(0,0,0,0)),(True,3,False,0,(0,0,0,0)),(True,0,False,0,(0,0,0,0))]
    cases += [(True,0,True,i,w) for i in (0,10,40,90,99) for w in ((0,0,0,0),(1,3,0,0))]
    cases += [(True,0,True,0,(1,1,1,1),10,s) for s in (15,16,30)]
    cases += [(True, mode, True, 0, (1,3,0,0)) for mode in (15,16,17,0xc00,0xd00)]
    def checked(*args, **kwargs):
        observed = run(image, *args, **kwargs)
        control = run(image, *args, **kwargs, observe=False)
        for key in ("pc", "result", "flags", "labels", "occupied"):
            assert control[key] == observed[key]
        return observed

    results = [checked(*case) for case in cases]
    edge = checked(True, 0, True, 0, (1, 3, 0, 0), geometry="edges")
    assert edge["labels"][-12:] == [1, 0, 1, 255, 3, 255, 4, 255, 6, 7, 255, 255]
    results.append(edge)
    ordinary = Cutoffs(0, 10, 0, 15, 30)
    alternate = Cutoffs(0, 20, 14, 17, 18)
    reference = {}
    for selector in range(35):
        current = checked(True, 0, True, 0, (1, 3, 0, 0), selector=selector,
                          banks=(ordinary, alternate), geometry="eight")
        assert current["labels"][-12:] == list(range(8)) + [255] * 4
        results.append(current)
        reference[selector] = current
    # Compare each bank just below, at and above the same positive score.
    for selector in (0, 1):
        score = reference[selector]["score"]
        measured = []
        for threshold in (score-1, score, score+1):
            values = [ordinary, alternate]
            values[selector] = values[selector]._replace(score=threshold)
            current = checked(True, 0, True, 0, (1, 3, 0, 0), selector=selector,
                              banks=values, geometry="eight")
            measured.append(current["result"])
            results.append(current)
        assert measured[0] == measured[1] and measured[1] > measured[2]
    print(json.dumps({"image_sha256": IMAGE_SHA256, "index_logical_sha256": INDEX_SHA256,
                      "hook_free_controls": len(results), "cases": results}, indent=2))


if __name__=='__main__':
    if not __debug__ or u.__version__ != "2.1.4":
        raise RuntimeError("Run with Python assertions enabled and Unicorn 2.1.4")
    main(*sys.argv[1:])
```
