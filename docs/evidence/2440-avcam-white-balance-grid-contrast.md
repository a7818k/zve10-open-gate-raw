# E2440 — White-balance grid activity and two inverse Q8 weights

The stock white-balance dispatcher calls `0x63aed91c` at `0x63aee64a`. The child sums an activity measure across a sensor halfword grid, publishes that sum, and derives two inverse Q8 weights. The replay starts at the dispatcher's original argument moves at `0x63aee646`, follows the BL, and observes its original return at `0x63aee64e`. The surrounding dispatcher setup and later stages remain outside the replay.

The first input's +0x08 pointer selects the sensor record. The original loop reads a grid whose first halfword is at record +0x75e, with an 88-byte row stride and an eight-byte column stride. It processes the interior cells of the staged 9-row by 11-column region, so the active rectangle contains seven rows and nine columns. For each of those 63 cells, the code reads the center, upper, left, right and lower halfwords in that order. It adds the absolute value of four times the center minus the four neighbors to a word accumulator. Both signed accumulation instructions in the original conditional pair execute across the positive sensor fixtures.

## Weight calculation and stores

The stock calibration object at `0x643349b8` provides two bytes and a halfword. The shared lower anchor is byte +0x2f1 shifted left by four. The first upper anchor is byte +0x2f0 shifted left by four. The second upper anchor is the unshifted halfword at +0x2f2. Both outputs use the same accumulated grid metric.

- If the upper anchor is less than or equal to the lower anchor, or if the metric exceeds the upper anchor, the result is 0.
- If the anchors are ordered and the metric is below the lower anchor, the result is 256.
- Otherwise, the stock unsigned division rounds `(upper - metric) * 256 / (upper - lower)` to nearest with half ties up.

The first store writes the full metric word at second argument +0x08's pointee +0x1b8. The next two stores write the Q8 halfwords at second argument +0x10's pointee +0x9c and +0x9e. As a representative case, metric 128 with lower anchor 64 and upper anchors 192 and 161 yields Q8 values 128 and 87.

The private fixtures stage four positive sensor neighborhoods and ten calibration triples. They cover affine input, peaks, dips, nonuniform texture, equal anchors and the stock reset triple. The four grids exercise modest contrast. Accumulated values above 65,535 were outside the fixture set. Threshold units, sensor record provenance and downstream interpretation of the weights remain open. The verifier checks the exact 315 ordered halfword reads and all three ordered stores per call, the divide operands, and unchanged surrounding bytes. Each original return restores SP and all callee-saved registers.

## Grade

Each independent extraction completes 40 native returns and 12,600 ordered grid halfword reads. Thirty returns publish a nonzero activity metric. Each ramp returns zero in 20 cases, unity in 12 and an interior value in eight. All 87 local instructions and both edges of all eight local conditional branches execute.

The corrected index gives `0x63aed91c` one exact 232-byte S9R code/prologue row. The original entry equals the fixed key. The 220-byte body through the native return has SHA-256 `00de01021581976bea30a5f6804c01fea26fddd9025ea64765741e6a64d43adc`. Upstream `2ed05404` and receiving pins `078f8280` and `3b0028fc` retain the same E7027 DECOMPILED row at line 977 of `linked-v3-decompiled-functions-2.jsonl`. Searches across the pinned ledgers and evidence found no other fixed or native-entry credit. E1837 cites the called minimum helper separately. The evidence supports DECOMPILED → SPEC_READY at `0x63aed91c` for the supported grid and weight contract.

## Reproduce

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. From the repository root, run with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Supply two independent ILCE-6400 v2.00 stock extractions, each containing 16,674,456 ORIL bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, and the corrected SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-a.json"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > "$PACKET/receipt-b.json"
cmp "$PACKET/receipt-a.json" "$PACKET/receipt-b.json"
```

The two byte-identical receipts have SHA-256 `3ca53b9c11eac7cd879d08397c7c08946d80e2614b956a888b04db69bda34804`.

## Executable verifier

```python
"""Reproduce the native 7×9 white-balance grid sum and its two inverse Q8 ramps."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a
from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
BODY_SHA = "00de01021581976bea30a5f6804c01fea26fddd9025ea64765741e6a64d43adc"
KEY, END = 0x63aed91c, 0x63aed9f8
START, STOP = 0x63aee646, 0x63aee64e
CAL, SLOT, GOT = 0x643349b8, 0x645a3cb4, 0x645a21e4
DATA, DEST, STACK = 0x25100000, 0x25101000, 0x25102000
OBJECT, BANK = DATA+0x40, DATA+0x100
GRID = BANK+0x75e
SP = STACK+0x800
REG = tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
CODE = ((START,STOP),(KEY,END),(0x635d9b28,0x635d9d7a),(0x63d92ec6,0x63d92ece))
BRANCHES = (0x63aed956,0x63aed95c,0x63aed986,0x63aed98a,0x63aed98e,0x63aed9c2,0x63aed9c6,0x63aed9ca)
FIELDS = ((DEST+0x1b8,4),(DEST+0x39c,2),(DEST+0x39e,2))


def make_grid(kind):
    grid = [[512+5*x+3*y for x in range(11)] for y in range(9)]
    if kind == "peak":
        grid[4][5] += 16
    elif kind == "dip":
        grid[4][5] -= 16
    elif kind == "texture":
        for y,x,change in ((3,2,11),(4,7,-9),(6,2,13),(2,9,-15),(0,3,7)):
            grid[y][x] += change
    return grid


def oracle(grid, first_upper, lower, second_upper):
    local = [
        4*grid[y][x] - (grid[y-1][x]+grid[y+1][x]+grid[y][x-1]+grid[y][x+1])
        for y in range(1,8) for x in range(1,10)
    ]
    total = sum(map(abs,local))

    def ramp(high):
        if high <= lower or total > high:
            return 0
        if total < lower:
            return 256
        span = high-lower
        return ((high-total)*256 + span//2)//span

    return local, (total,ramp(first_upper),ramp(second_upper))


def verify(image_file,index_file):
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    image=Path(image_file).read_bytes()
    index=Path(index_file).resolve()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==IMAGE_SHA
    assert hashlib.sha256(index.read_bytes()).hexdigest()==INDEX_SHA

    def stock(va,n):
        assert BASE<=va<va+n<=BASE+len(image)
        return image[va-BASE:va-BASE+n]

    def word(va):
        return struct.unpack("<I",stock(va,4))[0]

    assert hashlib.sha256(stock(KEY,END-KEY)).hexdigest()==BODY_SHA
    assert 0x63aed92e+word(0x63aed9f8)==GOT and GOT+word(0x63aed9fc)==SLOT and word(SLOT)==CAL
    assert stock(CAL+0x2f0,4)==bytes(4)
    db=Index(index)
    assert db.shard(KEY)=="9R" and db.rows[KEY]==(232,"code","prologue")
    with sqlite3.connect(index.as_uri()+"?mode=ro",uri=True) as conn:
        assert conn.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(KEY,)).fetchall()==[
            (0x63aee64a,0x63aee5fa,"bl")]
    ledger = Path("docs/avcam-map/linked-v3-decompiled-functions-2.jsonl")
    rows = (json.loads(line) for line in ledger.read_text().splitlines())
    row, = (item for item in rows if item["va"] == hex(KEY))
    assert (row["index_size"], row["state"], row["body_sha256"]) == (232, "DECOMPILED", BODY_SHA)
    assert row["roles"]["linked_v3_decompiled"] == ["E7027"]
    assert not row.get("entry_va")

    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    for site,target in ((0x63aee64a,KEY),(0x63aed99c,0x635d9b28),(0x63aed9d8,0x635d9b28),
                        (0x63aed9a6,0x63d92ec6),(0x63aed9e2,0x63d92ec6)):
        ins,=md.disasm(stock(site,4),site)
        assert (ins.mnemonic,ins.op_str)==("bl",f"#{target:#x}")
    local={i.address for i in md.disasm(stock(KEY,END-KEY),KEY)}
    edges=set()
    for pc in BRANCHES:
        ins=next(md.disasm(stock(pc,4),pc))
        edges.update(((pc,pc+ins.size),(pc,int(ins.op_str[1:],0))))

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.mem_map(BASE,(len(image)+0xfff)&~0xfff,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(BASE,image)
    vm.mem_map(DATA,4096,u.UC_PROT_READ)
    for page in (DEST,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    grid_reads=[(GRID+88*row+8*col,2)
                for y,x in product(range(1,8),range(1,10))
                for row,col in ((y,x),(y-1,x),(y,x-1),(y,x+1),(y+1,x))]
    source_cells={GRID+88*y+8*x for y,x in product(range(9),range(11))}
    allowed_reads=((DATA+8,DATA+12),(OBJECT+8,OBJECT+0x14),(SP-64,SP),
                   (0x63aed9f8,0x63aeda00),(SLOT,SLOT+4),(CAL+0x2f0,CAL+0x2f4))
    trace,read_trace,writes,frames,divides=[],[],[],[],[]
    seen,covered,counts=set(),Counter(),Counter()
    digest=hashlib.sha256()

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        trace.append(pc)
        if pc==0x635d9b28:
            divides.append(tuple(cpu.reg_read(reg) for reg in REG[:2]))
        if pc==KEY:
            frames.append(tuple(cpu.reg_read(reg) for reg in (*REG[:2],a.UC_ARM_REG_SP,a.UC_ARM_REG_LR)))

    def read(_cpu,_access,va,n,_value,_data):
        if va in source_cells:
            assert n==2
            read_trace.append((va,n))
        else:
            assert any(lo<=va<va+n<=hi for lo,hi in allowed_reads),(hex(va),n)

    def write(_cpu,_access,va,n,value,_data):
        assert SP-64<=va<va+n<=SP or (va,n) in FIELDS,(hex(va),n)
        if (va,n) in FIELDS:
            writes.append((va,n,value&((1<<(8*n))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ,read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    thresholds=((0,0,0),(4,4,64),(9,12,193),(8,12,160),(4,8,128),(2,4,96),(4,12,161),(4,12,192),(3,12,173),(3,13,173))
    for kind,(lo,upper,upper2) in product(("affine","peak","dip","texture"),thresholds):
        grid=make_grid(kind)
        residual,expected=oracle(grid,upper*16,lo*16,upper2)
        fixture=bytearray([0xa3])*4096
        struct.pack_into("<I",fixture,8,BANK)
        struct.pack_into("<II",fixture,OBJECT-DATA+8,DEST,0)
        struct.pack_into("<I",fixture,OBJECT-DATA+0x10,DEST+0x300)
        for y,x in product(range(9),range(11)):
            struct.pack_into("<H",fixture,GRID-DATA+88*y+8*x,grid[y][x])
        vm.mem_write(DATA,bytes(fixture))
        vm.mem_write(DEST,bytes([0xa6])*4096)
        vm.mem_write(STACK,bytes([0xd2])*4096)
        vm.mem_write(CAL+0x2f0,struct.pack("<BBH",upper,lo,upper2))
        for seq in (trace,read_trace,writes,frames,divides):
            seq.clear()
        before=[0x52420000+i for i in range(len(REG))]
        before[4],before[5]=DATA,OBJECT
        for reg,value in zip(REG,before):
            vm.reg_write(reg,value)
        vm.reg_write(a.UC_ARM_REG_CPSR,0x13)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.emu_start(START|1,STOP,count=10000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==STOP and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(reg) for reg in REG[4:12])==tuple(before[4:12])
        assert frames==[(DATA,OBJECT,SP,STOP|1)]
        assert read_trace==grid_reads
        expected_divides=[]
        for high in (upper*16,upper2):
            low=lo*16
            metric=expected[0]
            if high>low and low<=metric<=high:
                span=high-low
                expected_divides.append(((high-metric)*256+span//2,span))
        assert divides==expected_divides
        assert writes==[(addr,n,value) for (addr,n),value in zip(FIELDS,expected)]
        assert {pc for pc in trace if pc in (0x63aed94c,0x63aed950)}==(
            ({0x63aed94c} if any(v<0 for v in residual) else set()) |
            ({0x63aed950} if any(v>=0 for v in residual) else set()))
        result=bytearray([0xa6])*4096
        for (addr,n),value in zip(FIELDS,expected):
            result[addr-DEST:addr-DEST+n]=value.to_bytes(n,"little")
        assert vm.mem_read(DEST,4096)==result and vm.mem_read(DATA,4096)==fixture
        seen.update(local.intersection(trace))
        covered.update((pc,target) for pc,target in zip(trace,trace[1:]) if pc in BRANCHES)
        counts["returns"]+=1
        counts["grid_reads"]+=len(read_trace)
        counts["nonzero_metric"]+=expected[0]>0
        for label,value in zip(("first","second"),expected[1:]):
            counts[f"{label}_{'zero' if value==0 else 'unity' if value==256 else 'interior'}"]+=1
        digest.update(kind.encode()+struct.pack("<6I",lo,upper,upper2,*expected))
    assert seen==local and len(local)==87
    assert set(covered)==edges and len(edges)==16
    print(json.dumps({"image_sha256":IMAGE_SHA,"index_sha256":INDEX_SHA,"body_sha256":BODY_SHA,"counts":counts,
                      "local_instructions":len(seen),"branch_edges":{f"{pc:#x}->{t:#x}":n for (pc,t),n in sorted(covered.items())},
                      "cases_sha256":digest.hexdigest(),"capstone":capstone.__version__,"unicorn":u.__version__},indent=2))


if __name__=="__main__":
    verify(*sys.argv[1:])
```
