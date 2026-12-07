# E2470 — Conditional AWB grid classification and first Q8 history result

The stock white-balance dispatcher suffix at 0x63aee64e reaches native grid entry 0x63aef858 through BL 0x63aee6a6 when calibration byte +0x08 bit 4 is set and context word +0x7c differs from 3. The fixed indexed owner is 0x63aef860. The replay starts with the saved frame and working registers documented by E2436. It continuously executes the original bit tests, mode check, call, classifier, Q8 ramp and history arithmetic. It stops at 0x63aefacc, immediately after the first result halfword store. Stock gate clear and enabled mode 3 both bypass the child and reach the original suffix tail at 0x63aee26c. E2438 and E2440 cover earlier children and do not supply a continuous entry-to-suffix run.

Both stock extracts have a zero-filled calibration record from its base at 0x643349b8 through offset +0x3ac. The original slot at 0x645a3cb4 supplies this calibration base during the replay. The packaged gate-off control leaves it intact. The enable-only case changes +0x08 and preserves the packaged coefficient bytes. It classifies all 99 fixture cells as outside and writes Q8 256 because the score and both knots equal zero. Live provenance is unknown at the pointed-to record, including the enable bit, dimensions, origins, steps, history coefficients and threshold bytes. The numerical configuration is staged at those exact offsets, and no upstream producer was replayed.

The nonzero configuration uses row origin 300, column origin 100, row step 20 and column step 15 from calibration +0x344 through +0x34a. Bytes +0x34d and +0x34e supply three rows and four columns. The stock 9-by-11 walk reads two u16 channels from bank + (0xeb + i) times 8. The descending row intervals are open below and closed above. The ascending column intervals are closed below and open above. Channel 65535 is invalid. The independent model checks both u16 bin indices per cell, including the 255 sentinel, every affected histogram cell and both complete output pages. A separate count at history +0x3c includes all samples with two nonsentinel channels, even outside the calibrated intervals.

For the bounded ordinary mode-selector fixture, the score sums the minimum of each bin count and its per-bin byte cap. Its lower knot is floor(slope times (99 minus outside count) divided by 100), with slope from +0x342. Its upper knot adds the byte from +0x3ac. Byte +0x340 selects the initial score cutoff, held at packaged zero here. The original ramp at 0x63d909c6 saturates to 0 or 256 and rounds the interior quotient to nearest with half ties upward. The original history helper at 0x63d90852 shifts the four Q16 cells, inserts the new sample, and replaces the first word with the rounded weighted mean when the coefficient sum is nonzero. The cases use weights at +0x3a6 of (0,0,0,0), (1,3,0,0) and (1,1,1,1). The original reader rounds Q16 back to the halfword at output +0xa4. With score 9 and knots 7 and 47, the unsmoothed result is 13 and the (1,3,0,0) result is 19. With score 24 and knots 9 and 24, the saturated insertion produces a smoothed result of 154.

The gate starts at the E2436 suffix boundary, and the fixture keeps the history mode byte consistent with the native selector result to avoid the separate mode-change path. Alternate selector banks, remaining grid calculations and full return are open. At the replay stop, the next instruction reads the just-produced halfword and the subsequent code compares it with another calibration cutoff. The read and subsequent decisions are outside the verified contract.

## Measurements and grade

The 16 cases per extraction comprise two gate or mode bypasses and 14 native prefixes. Each run compares the entire 4 KiB output page and the separate 4 KiB history page with an independent model. Execution is bounded to 20,000 instructions per case. The first attempted replay omitted the last two bytes of the dispatcher tail branch from the instruction allowlist. The completed replay admits that original branch and its exact stop.

The E6012 record for `0x63aef860` covers 3,436 indexed bytes. Both `2ed05404` and `44766014` contain the same grade. The measured prefix starts at the native entry eight bytes earlier. The remaining grid calculations and complete return are open, so the owner retains **DECOMPILED**. The previously documented dispatcher, numerical children and history helpers receive zero additional credit. Nonzero calibration values and the enabled gate are explicit fixtures.

## Reproduction

Save the Python fences under their indicated filenames in a temporary directory named by `PACKET`. Place `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in the same directory. From the repository root, use assertion-enabled Python with Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. The image base is `0x635c6000`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/awb_grid.py" "$IMAGE_A" "$INDEX" > "$PACKET/awb_grid-a.json"
python -B "$PACKET/awb_grid.py" "$IMAGE_B" "$INDEX" > "$PACKET/awb_grid-b.json"
cmp "$PACKET/awb_grid-a.json" "$PACKET/awb_grid-b.json"
```

The paired `awb_grid.py` receipts have SHA-256 `697140cf6bb176f62abd20976f9567a87398e756b379cca24d25133f407f21e1`.

## awb_grid.py

```python
"""Replay the enabled AWB grid gate through the first smoothed result."""
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE, CAL, SLOT = 0x635c6000, 0x643349b8, 0x645a3cb4
START, CHILD, STOP = 0x63aee64e, 0x63aef858, 0x63aefacc
DATA, CTX, BANK, OBJ, OUT, HIST, STACK = range(0x25100000, 0x25107000, 0x1000)
SP = STACK + 0x800
CODE = ((START, 0x63aee6f0), (CHILD, STOP), (0x63ad696c, 0x63ad6980),
        (0x63d8dcce, 0x63d8dcd6), (0x63d9084a, 0x63d908f0),
        (0x63d909c6, 0x63d90a02), (0x635d9b28, 0x635da034),
        (0x63ac4100, 0x63ac412c), (0x63ac4160, 0x63ac4194),
        (0x63ac4510, 0x63ac45cc), (0x63ac45f6, 0x63ac4686),
        (0x63ac478e, 0x63ac4816), (0x63ac4822, 0x63ac4834))
TAIL = 0x63aee26c


def run(image, enabled, mode, configured, invalid_count, weights, slope=80, span=40):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(image)+4095)&~4095, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, image)
    for page in range(DATA, STACK+4096, 4096):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    def write(address, fmt, *values):
        vm.mem_write(address, pack('<'+fmt, *values))
    write(DATA, 'III', CTX, 0, BANK)
    write(CTX+0x7c, 'I', mode)
    write(OBJ+0x10, 'I', OUT)
    write(OBJ+0x20, 'I', HIST)
    if enabled:
        write(CAL+8, 'B', 16)
    rows, cols = (3, 4) if configured else (0, 0)
    if configured:
        write(CAL+0x344, '4H3B', 300, 100, 20, 15, 0, rows, cols)
        write(CAL+0x342, 'B', slope)
        write(CAL+0x3ac, 'B', span)
        write(CAL+0x3a6, '4B', *weights)
    grid = [(300-20*(i%3)-(i%2)*19, 100+15*(i%4)+(i%3)*7) for i in range(99)]
    rejected = [(301, 100), (300, 160), (65535, 100), (240, 100), (300, 99)]
    for i in range(invalid_count):
        grid[i] = rejected[i % len(rejected)]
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
        lower = slope*(99-outside)//100 if configured else 0
        upper = lower+span if configured else 0
        q8 = 0 if score<lower else 256 if score>=upper else ((score-lower)*256+(upper-lower)//2)//(upper-lower)
        history = [q8<<16, *history[:3]]
        if sum(weights):
            history[0] = (sum(w*v for w,v in zip(weights,history))+sum(weights)//2)//sum(weights)
        pack_into('<4I', expected_hist, 0xa0, *history)
        pack_into('<H', expected_out, 0xa4, (history[0]+32768)>>16)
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
            spans += [(DATA,DATA+12),(OBJ,OBJ+0x24),(CTX,CTX+0x80),
                      (BANK+0xeb*8,BANK+(0xeb+99)*8),(CAL,CAL+0x3ad),
                      (SLOT,SLOT+4),(0x63af040c,0x63af0414),(0x63aee720,0x63aee724)]
        assert any(lo<=address and address+width<=hi for lo,hi in spans), (hex(pc),hex(address),width)
        if kind == u.UC_MEM_WRITE and address<STACK:
            stores.append((address,width,value))
    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START|1, stop, count=20000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==stop
    assert (CHILD in trace)==(stop==STOP)
    assert vm.mem_read(OUT,4096)==expected_out, [(hex(i),v,expected_out[i]) for i,v in enumerate(vm.mem_read(OUT,4096)) if v!=expected_out[i]][:10]
    assert vm.mem_read(HIST,4096)==expected_hist
    return dict(enabled=enabled, mode=mode, configured=configured, invalid=invalid_count,
                weights=weights, slope=slope, span=span, pc=hex(stop), instructions=len(trace), stores=len(stores),
                result=unpack_from('<H',expected_out,0xa4)[0],
                score=score if stop==STOP else None, lower=lower if stop==STOP else None,
                outside=outside if stop==STOP else None,
                trace_sha256=sha256(repr((trace,stores)).encode()).hexdigest())


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    verify_index(index)
    assert unpack_from("<I", image, SLOT-BASE)[0] == CAL
    assert image[CAL-BASE:CAL-BASE+0x3ad]==bytes(0x3ad)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size,region from function where va=?',(0x63aef860,)).fetchall()==[(0x63aef860,3436,'code')]
        assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(0x63aee6a6,)).fetchall()==[(0x63aee5fa,CHILD,'bl')]
    cases = [(False,0,False,0,(0,0,0,0)),(True,3,False,0,(0,0,0,0)),(True,0,False,0,(0,0,0,0))]
    cases += [(True,0,True,i,w) for i in (0,10,40,90,99) for w in ((0,0,0,0),(1,3,0,0))]
    cases += [(True,0,True,0,(1,1,1,1),10,s) for s in (15,16,30)]
    print(json.dumps([run(image,*case) for case in cases], indent=2))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    assert u.__version__ == "2.1.4"
    main(*sys.argv[1:])
```
