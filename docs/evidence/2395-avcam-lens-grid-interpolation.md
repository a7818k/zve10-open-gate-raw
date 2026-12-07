# E2395 — Lens calibration grid interpolation and Q7 phase

The stock ILCE-6400 v2.00 routine at `0x63d0e454` reads a prepared lens
descriptor and its unsigned halfword calibration samples. Its three
stock incoming calls are `0x6383145a`, `0x63d0e5f2` and `0x63d0e6ea`.
The first is next to E2371's separately verified lens curve. Two original
calls inside the owner, `0x63d0e47e` and `0x63d0e4d8`, invoke E2390's
bracket search. Three other original calls invoke the unsigned divider.

The configuration builder at `0x63d0e010` sets the object's mode to 2 when
its original selector equals `0xff`, otherwise 1. Its first stock
load/store multiple copies the supplied descriptor and sample pointers
from input record offsets +4 and +8 to object offsets +0xc and +0x10.
The owner uses those exact slots. These are static native producer and
consumer links. The replay supplies private objects at the owner boundary.
The original acquisition of the incoming lens records, the units of their
keys and physical lens response remain open.

## Numerical contract

The descriptor begins with the two axis lengths as words. Unsigned first-axis
keys start at word index 2. Unsigned row keys start at index
`2 + first-axis length + row count`. The verifier rejects any original
read in the intervening words. The samples are a separate rectangular
row-major halfword array.

Mode 2 returns the first halfword of the sample array and skips both
searches. Mode 1 searches the first-axis keys using the unsigned word from
r1. It searches the row keys with the unsigned Q7 phase from r2 shifted
right by seven, except that a single row skips that search. Each selected
lower key becomes its own upper key at the last index or when the query
is below that lower key. Otherwise the next key is selected. Equal keys
also skip division on the corresponding axis.

For selected first-axis keys `x0` and `x1`, query `q`, and each selected
row's samples `a` and `b`, the owner takes the low halfword of
`u32((x1 - q) * a + (q - x0) * b) // (x1 - x0)`. When the keys are
equal it uses `a`. For distinct row keys `y0` and `y1`, the owner then
weights the two intermediate halfwords by distances from the full Q7
phase to the row keys multiplied by 128. It wraps the weighted sum to
u32, divides by the unscaled row-key difference, shifts right by seven
and retains the low halfword. Equal row keys return the first intermediate
halfword. This separates native integer narrowing and division order from
floating-point bilinear interpolation.

## Verification and grade

Each stock extraction completes 9,504 native returns, split equally
between initialized modes 1 and 2. The mode-1 fixtures use nonempty
rectangular tables with first-axis widths from 1 to 4 and row counts
of 1, 2 or 4. They include repeated keys, one-row cases, interval and
endpoint phases, and unsigned word-boundary keys. The verifier observes
both bracket calls and their returned indices, every original divider
operand, the four native ordered sample reads in mode 1 or the one read
in mode 2, unchanged inputs, restored SP and preserved r4–r11. The original
stack is the only writable guest range. The verifier executes the stock
owner, bracket helper and divider with no modeled service or replacement
callee.

Coverage is 132 of 134 owner instructions and 18 of 20 conditional
edges. The out-of-scope guard paths to the shared sentinel block at
`0x63d0e4ec` remain unexercised. Keep the existing DECOMPILED grade.
The existing E7035 ledger at upstream `4c855a43` records the same
374-byte indexed prologue and body SHA-256 with 95 of 134 instructions
visited. The branch at `8bf2003f` only adds the separate search grade in
E2390. The open-patch audit through #855 found no competing exact owner grade.
This record adds zero function or tag grade changes.

## Reproduction

Save the fenced verifier as `verify.py`. Run from the repository root with
assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. The verifier pins
the 16,674,456-byte stock ORIL image and the corrected 58,144-row index.
The stock image SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected index SHA-256 is
`14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

```sh
ORIL_PATH=firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
IMAGE_A="firmware/extracted_ILCE6400V200/$ORIL_PATH"
IMAGE_B="firmware/recheck-goal20-ILCE6400V200/$ORIL_PATH"
INDEX=artifacts/analysis/goal60-r144-index/current/avcam_map.sqlite
VERIFIER=/path/to/saved/verify.py
RECEIPTS=$(mktemp -d)

PYTHONPATH=. python3 -B "$VERIFIER" "$IMAGE_A" "$INDEX" > "$RECEIPTS/image-a.json"
PYTHONPATH=. python3 -B "$VERIFIER" "$IMAGE_B" "$INDEX" > "$RECEIPTS/image-b.json"
cmp "$RECEIPTS/image-a.json" "$RECEIPTS/image-b.json"
```

The two byte-identical JSON receipts have SHA-256
`40668d0c9749314bb051513499c5f9aad14846fbd8973a933794978041ca4ffb`.

## Executable verifier

```python
"""Verify the original lens calibration grid calculation in supported table shapes."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone as cs
import unicorn as u
from unicorn import arm_const as a
from tools.research.avcam_leaf_specs import Index

BASE = 0x635c6000
ENTRY, END, SEARCH, DIV = 0x63d0e454, 0x63d0e5ca, 0x63d0e3b2, 0x635d9b28
STOCK = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DB_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
INCOMING = {0x6383145a:0x6383144c,0x63d0e5f2:0x63d0e5e4,0x63d0e6ea:0x63d0e6de}
OUTGOING = {0x63d0e47e:SEARCH,0x63d0e4d8:SEARCH,0x63d0e572:DIV,0x63d0e580:DIV,0x63d0e5b8:DIV}
OBJ, CONFIG, GRID, STACK, RETURN = (0x21000000,0x21100000,0x21200000,0x21300000,0x21400000)
SP = STACK+0x800
MASK = (1 << 32)-1
R = tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
RANGES = ((ENTRY,END),(SEARCH,0x63d0e3e4),(DIV,0x635d9d7a))


def bracket(keys, query, low, high):
    if high-low <= 1:
        return low if query <= keys[high] else high
    mid = (low+high)//2
    if query == keys[mid]:
        return mid
    return (bracket(keys,query,low,mid) if query < keys[mid]
            else bracket(keys,query,mid,high))


def model(mode, xkeys, ykeys, cells, query, phase):
    nx, ny = len(xkeys), len(ykeys)
    searches, divides, samples = [], [], []
    if mode == 2:
        return cells[0], searches, divides, [0]

    ix = bracket(xkeys,query,0,nx-1)
    searches.append((0x63d0e47e,CONFIG+8,nx,query,ix))
    jx = ix+1 if ix+1<nx and xkeys[ix]<=query else ix

    row_query, subphase = divmod(phase,128)
    ybase = (nx+2+ny)&0xffff
    iy = jy = 0
    if ny != 1:
        iy = bracket(ykeys,row_query,0,ny-1)
        searches.append((0x63d0e4d8,CONFIG+4*ybase,ny,row_query,iy))
        jy = iy+1 if iy+1<ny and ykeys[iy]<=row_query else iy

    samples = [iy*nx+ix,jy*nx+ix,iy*nx+jx,jy*nx+jx]
    a0,a1,b0,b1 = (cells[i] for i in samples)
    x0,x1 = xkeys[ix],xkeys[jx]
    if x0!=x1:
        d = x1-x0
        n0 = ((x1-query)*a0+(query-x0)*b0)&MASK
        n1 = ((x1-query)*a1+(query-x0)*b1)&MASK
        v0,v1 = (n0//d)&0xffff,(n1//d)&0xffff
        divides += [(0x63d0e572,n0,d),(0x63d0e580,n1,d)]
    else:
        v0,v1 = a0,a1
    y0,y1 = ykeys[iy],ykeys[jy]
    if y0==y1:
        return v0,searches,divides,samples
    d = y1-y0
    n = ((128*(y1-row_query)-subphase)*v0+(128*(row_query-y0)+subphase)*v1)&MASK
    divides.append((0x63d0e5b8,n,d))
    return ((n//d)>>7)&0xffff,searches,divides,samples


def corpus():
    for xkeys,ykeys in product(((20,),(20,30),(10,10,10),(10,10,30,30),
                                (1,0x7fffffff,0x80000000,0xfffffffe)),
                               ((3,),(2,5),(2,2,7,7),(0,0x1fffffe,0x1ffffff))):
        for seed in (0,1,2):
            cells = tuple((seed*10007+i*6011+(seed+i)**3*4411)&65535
                          for i in range(len(xkeys)*len(ykeys)))
            qs = {0,MASK}
            qs.update(x+d for x in xkeys for d in (-1,0,1) if 0<=x+d<=MASK)
            phases = {0,MASK}
            phases.update(y*128+d for y in ykeys for d in (-1,0,1,63,127)
                          if 0<=y*128+d<=MASK)
            for mode,query,phase in product((1,2),sorted(qs),sorted(phases)):
                yield ("ordinary",mode,xkeys,ykeys,cells,query,phase)


def verify(image_path,index_path):
    image=Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==STOCK
    path=Path(index_path).resolve()
    assert sha256(path.read_bytes()).hexdigest()==DB_SHA
    index=Index(path)
    assert len(index.rows)==58144 and index.rows[ENTRY]==(374,"code","prologue") and index.shard(ENTRY)=="9R"
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
        assert dict(db.execute("select site_va,caller_va from call_edge where callee_va=?",(ENTRY,)))==INCOMING
        assert dict(db.execute("select site_va,callee_va from call_edge where caller_va=?",(ENTRY,)))==OUTGOING
    md=cs.Cs(cs.CS_ARCH_ARM,cs.CS_MODE_THUMB)
    for site,target in (list(OUTGOING.items())+[(site,ENTRY) for site in INCOMING]):
        op,=md.disasm(image[site-BASE:site-BASE+4],site)
        assert op.mnemonic=="bl" and int(op.op_str[1:],0)==target

    native=image[ENTRY-BASE:END-BASE]
    local_pcs={ins.address for ins in md.disasm(native,ENTRY)}
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {s&~0xfff for s,_ in RANGES}:
        cpu.mem_map(page,0x1000,u.UC_PROT_READ|u.UC_PROT_EXEC)
        cpu.mem_write(page,image[page-BASE:page-BASE+0x1000])
    for start,length,permissions in ((OBJ,0x1000,u.UC_PROT_READ),(CONFIG,0x1000,u.UC_PROT_READ),
                                     (GRID,0x1000,u.UC_PROT_READ),(STACK,0x1000,u.UC_PROT_READ|u.UC_PROT_WRITE)):
        cpu.mem_map(start,length,permissions)
    trace,searches,divides,samples=[],[],[],[]
    words,cells_n,unused_begin,unused_end=0,0,0,0

    def code(vm,pc,size,_):
        assert any(s<=pc<pc+size<=e for s,e in RANGES),hex(pc)
        if ENTRY<=pc<END:
            trace.append(pc)
        if pc==SEARCH:
            site=(vm.reg_read(a.UC_ARM_REG_LR)&~1)-4
            searches.append((site,*(vm.reg_read(r) for r in R[:3])))
        if pc in (0x63d0e482,0x63d0e4dc):
            searches[-1]=(*searches[-1],vm.reg_read(R[0]))
        if pc==DIV:
            site=(vm.reg_read(a.UC_ARM_REG_LR)&~1)-4
            divides.append((site,vm.reg_read(R[0]),vm.reg_read(R[1])))

    def read(_vm,_access,va,size,_value,_):
        if GRID<=va<GRID+0x1000:
            assert size==2 and (va-GRID)%2==0 and va+size<=GRID+2*cells_n
            samples.append((va-GRID)//2)
        elif CONFIG<=va<CONFIG+0x1000:
            assert size==4 and (va-CONFIG)%4==0 and va+size<=CONFIG+4*words
            assert not unused_begin<=va<unused_end
        elif OBJ<=va<OBJ+0x1000:
            assert size==4 and va-OBJ in (0,12,16)
        else:
            assert SP-256<=va and va+size<=SP,(hex(va),size)

    def write(_vm,_access,va,size,_value,_):
        assert SP-256<=va and va+size<=SP

    cpu.hook_add(u.UC_HOOK_CODE,code)
    cpu.hook_add(u.UC_HOOK_MEM_READ,read)
    cpu.hook_add(u.UC_HOOK_MEM_WRITE,write)
    reached,edges,counts=set(),Counter(),Counter()
    digest=sha256()
    stack=bytes([0x95])*0x1000

    for name,mode,xkeys,ykeys,cells,query,phase in corpus():
        nx,ny=len(xkeys),len(ykeys)
        words,cells_n=nx+2+2*ny,len(cells)
        unused_begin=CONFIG+4*(nx+2)
        unused_end=unused_begin+4*ny
        config=struct.pack(f"<{words}I",nx,ny,*xkeys,*([0xdadadada]*ny),*ykeys)
        grid=struct.pack(f"<{cells_n}H",*cells)
        obj=struct.pack("<5I",mode,0,0,CONFIG,GRID)
        cpu.mem_write(OBJ,obj)
        cpu.mem_write(CONFIG,config)
        cpu.mem_write(GRID,grid)
        cpu.mem_write(STACK,stack)
        cpu.reg_write(a.UC_ARM_REG_CPSR,0x13)
        cpu.reg_write(a.UC_ARM_REG_SP,SP)
        cpu.reg_write(a.UC_ARM_REG_LR,RETURN|1)
        for reg,value in zip(R,(OBJ,query,phase,*(0x52420000+i for i in range(3,13)))):
            cpu.reg_write(reg,value)
        for seq in (trace,searches,divides,samples):
            seq.clear()
        expected=model(mode,xkeys,ykeys,cells,query,phase)
        cpu.emu_start(ENTRY|1,RETURN,count=3000)
        assert cpu.reg_read(a.UC_ARM_REG_PC)==RETURN and trace[-1]==0x63d0e5c6
        assert cpu.reg_read(a.UC_ARM_REG_SP)==SP
        assert all(cpu.reg_read(R[i])==0x52420000+i for i in range(4,12))
        actual=(cpu.reg_read(R[0]),searches,divides,samples)
        assert actual==expected,(name,mode,tuple(xkeys[:8]),tuple(ykeys[:8]),query,phase,expected,actual)
        assert cpu.mem_read(OBJ,len(obj))==obj and cpu.mem_read(GRID,len(grid))==grid
        assert cpu.mem_read(CONFIG,len(config))==config
        assert cpu.mem_read(STACK,0x800-256)==stack[:0x800-256] and cpu.mem_read(SP,0x800)==stack[0x800:]
        reached.update(trace)
        edges.update(zip(trace,trace[1:]))
        counts[name]+=1
        counts[f"mode-{mode}"]+=1
        counts[f"searches-{len(searches)}"]+=1
        counts[f"divisions-{len(divides)}"]+=1
        digest.update(json.dumps([name,mode,nx,ny,query,phase,expected],separators=(",",":")).encode())
        digest.update(config)
        digest.update(grid)

    want_edges={
        0x63d0e46a:{0x63d0e46c,0x63d0e472},0x63d0e494:{0x63d0e496,0x63d0e49a},
        0x63d0e496:{0x63d0e498},0x63d0e4a0:{0x63d0e4a2,0x63d0e4a8},
        0x63d0e4c0:{0x63d0e4c2,0x63d0e500},0x63d0e4e8:{0x63d0e4ea,0x63d0e4f2},
        0x63d0e4ea:{0x63d0e506},0x63d0e4f8:{0x63d0e4fa,0x63d0e506},
        0x63d0e558:{0x63d0e55a,0x63d0e588},0x63d0e590:{0x63d0e592,0x63d0e5c2},
    }
    assert local_pcs-reached=={0x63d0e4ec,0x63d0e4f0}, sorted(hex(p) for p in local_pcs-reached)
    for pc,dests in want_edges.items():
        assert {dst for src,dst in edges if src==pc}==dests,(hex(pc),dests)
    print(json.dumps({"image_sha256":STOCK,"index_sha256":DB_SHA,"entry":hex(ENTRY),
                      "body_sha256":sha256(native).hexdigest(),"local_instructions":len(reached),
                      "cases_sha256":digest.hexdigest(),"counts":dict(counts),
                      "conditional_edges":{f"{pc:#x}->{dst:#x}":edges[pc,dst] for pc,dests in want_edges.items() for dst in sorted(dests)},
                      "capstone":cs.__version__,"unicorn":u.__version__},indent=2))


if __name__=="__main__":
    verify(*sys.argv[1:])
```
