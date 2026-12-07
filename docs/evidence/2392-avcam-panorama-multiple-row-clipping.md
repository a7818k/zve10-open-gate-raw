# E2392 — Panorama row traversal, clipping, and full-capacity writes

E2389 identified the panorama projection wrapper `0x63d27d0e` and verified one row. The corrected ILCE-6400 2.00 index assigns both that 98-byte row and its 548-byte child row `0x63d27946` to S9R. The original E1983 geometry owner `0x63d29dee` calls the wrapper at `0x63d29e0e`. The wrapper calls the child at `0x63d27d22`, the sole indexed direct BL to the child. This packet executes both actual entry routes against the same independently checked oracles.

## Traversal and output

- The child snapshots the row-bank count at `0x63d27962..0x63d27968`. It visits rows in ascending order. The bank count and backing pointer are unchanged in these fixtures.
- A row selects its inclusive starting index from its +2 halfword and snapshots its original rectangle count at `0x63d27978..0x63d27980`. That count determines the last traversal index even after an append raises the live count. The layout word comes from the current row's layout array with an ordinal reset to zero at each row. A nonzero starting index therefore skips initial source rectangles while selecting layout ordinal zero for its first processed rectangle.
- Each visible projection updates the live count when it is below capacity, then writes the new rectangle and marker to the old count's index. Rectangle size is 10 bytes, and writes occur in left, top, right, bottom and marker order, each as a halfword. Accepted appends never extend the traversal into those newly added slots. Rejected projections leave the count and row data unchanged for that step. Under sufficient capacity the original rectangles, empty slots beyond the appends, layout arrays and adjacent canaries are preserved.
- At full positive capacity the original `0x63d2785e` helper returns `count−1` without writing the count. A visible projection then replaces the last occupied slot. This holds when the row starts full and when a preceding append fills it. The traversal snapshots indices rather than source contents. If an earlier projection overwrites the final original slot before its turn, that turn reads the replacement. In the dedicated full-row fixture, two early projections replace slot 2 and its later turn reads `(20,24,23,27)`, then writes `(16,24,19,27)` to the same slot.

The verifier uses E2389's inclusive rectangle arithmetic. Layouts 1 and 2 place the projection immediately to the right and left, respectively, and vertically center using truncation toward zero. Layout 0 places the projection immediately below and horizontally centers it. The multiply runs at binary32 precision before widening and rounding with a +0.5 bias. The six prepared positive scale pairs span 0.5 through 2.0 and include non-dyadic decimal inputs narrowed to binary32. All admitted source rectangles have nonnegative u16 coordinates, ordered edges and positive rounded projected extents. All record vectors are aligned, private, disjoint and sized for their declared capacity. The replay covers mixed clipping, rejection, nonzero crop origins, three independent multi-rectangle rows, different starting indices, empty rows and a fully empty bank.

Of the 14 checked conditional sites, both edges occur at 13 in this domain. The negative-far-Y branch at `0x63d27aae` is infeasible here. For layouts 1 and 2, the far Y is `y0 + height − 1 − trunc((height − dy)/2)`, nonnegative for `y0 >= 0` and positive integer `height` and `dy`. If height is smaller than dy, the truncation term is nonpositive. Otherwise it is at most `height−1`. In layout 0, the far Y is `y1 + height`. The related negative-far-X route is verified by the valid layout-2 fixture with source left zero. Null or undersized backing records, nonpositive rounded extents, other layout values, upstream producers and physical panorama behavior remain outside the proof.

## Verification and reproduction

Use the fenced verifier with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7, and the corrected 58,144-function index. The two independently extracted stock ILCE-6400 v2.00 ORIL inputs are each 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
PYTHONPATH=. python -B "$VERIFIER" "$INDEX" "$IMAGE_A" > "$RECEIPT_A"
PYTHONPATH=. python -B "$VERIFIER" "$INDEX" "$IMAGE_B" > "$RECEIPT_B"
cmp "$RECEIPT_A" "$RECEIPT_B"
```

Per extraction there are 76 actual returns through the wrapper and 76 through direct child entry. Together they reproduce 1,048 appends, eight full-capacity replacements, 544 rejected projections and 602 clipped rectangles. The oracle checks exact ordered traversal and destination indices, source contents before the native loads, both scale words, marker, exact ordered writes, unchanged fixture bytes, original returns and restored callee-saved registers, SP and d8. All 183 child and 11 wrapper instruction PCs are observed. Every run has a 20,000-instruction cap and uses the original callees. The direct child's residual r0 is outside the semantic contract, while the wrapper's return is always verified as 1 on admitted inputs.

The equal JSON receipts have SHA-256 `442008a89bcb3902d360f2abdd533a44411f7f164e0847f3cd1edd308265a13a`. Their rolling fixture/result digest is `b7f957229756e1585825c36b7aec683b8d87eda23f6283ca96dc38eb9464ba4a`. The initial audit helper rejected the valid stack-argument read at the direct entry's incoming SP, then the read allowlist was corrected to include that single word. The first branch coverage attempt also identified the missing layout-2 left-zero fixture and the provably infeasible negative-far-Y branch; the final run checks both dispositions.

## Exact grade accounting

The corrected index assigns `0x63d27946` and `0x63d27d0e` to distinct S9R prologue rows. At local integration baseline `49e537c2c0d886e4cc5cf4760b3a8c2fedf5c6f8`, E2389 has already moved the wrapper to DECOMPILED. It mentions the child without grading it. E2054, E2062, E2069, E2071 and E2080 cite the child address as an adjacent code-range boundary, with no child grade. Neither exact address has a function-ledger grade row at upstream `4c855a4330ab3b86da7a35988d92831e57c91373` or the local baseline. Open PRs #836 through #847 and #849 through #851 contained no matches for either start or the native child BL.

Use one `UNMAPPED → SPEC_READY` transition for `0x63d27946` and one `DECOMPILED → SPEC_READY` upgrade for `0x63d27d0e` in the E2389-based integration. The global function denominator is 58,144, and the combined gain is about 0.000722 percentage points. No additional endpoint or panorama tag receives credit.

## Executable verifier

```python
"""Replay the stock panorama coordinate wrapper and multi-row geometry."""
import hashlib
from itertools import product
from collections import Counter
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a

BASE, SIZE = 0x635C6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, CHILD, CALL = 0x63D27D0E, 0x63D27946, 0x63D29E0E
RANGES = ((ENTRY, 0x63D27D2A), (CHILD, 0x63D27B68), (0x63D277DC, 0x63D277E6),
          (0x63D27856, 0x63D27880), (0x63D27898, 0x63D278A0), (0x63D2793E, CHILD))
FIXTURE, STACK, STOP = 0x23000000, 0x23001F00, 0x24000000
OBJ, CAL, META, RECT, MODE_ROW, MODE_DATA = (FIXTURE + offset for offset in
                                            (0x100, 0x300, 0x400, 0x500, 0x900, 0xA00))
REGS = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(12))
CANARY = tuple(0x11340000+i for i in range(8))
D8_CANARY = 0xA1B2C3D4E5F60718
RECTANGLES = ((5,6,9,10), (0,0,3,3), (4,7,9,14), (13,13,19,18), (38,40,41,48),
              (1,0,16,5), (15,16,21,27), (28,2,37,8), (5,17,9,23), (10,19,30,27))
SCALES = ((0.5,1.5), (1.0,1.0), (1.5,0.5), (2.0,1.25), (0.7,1.1), (1.85,0.625))
BOUNDS = ((0,0,99,99), (10,20,25,39), (2,3,6,9), (4,7,32,31))
MARKER = 0xA2B3
MAX_COUNT = 12


def f32(value):
    return struct.unpack("<f",struct.pack("<f",value))[0]


def project(mode, rectangle, scales, bounds):
    x,y,right,bottom = rectangle
    dx,dy = right-x+1,bottom-y+1
    def size(n,scale):
        return int(f32(n*scale)+0.5)
    if mode in (1,2):
        width,height = size(dx,scales[1]),size(dy,scales[0])
        top = y-int((height-dy)/2)
        left = right+1 if mode==1 else x-width
    else:
        width,height = size(dx,scales[0]),size(dy,scales[1])
        left,top = x-int((width-dx)/2),bottom+1
    assert width>0 and height>0
    end_x,end_y = left+width-1,top+height-1
    limit_x,limit_y = bounds[2]-bounds[0],bounds[3]-bounds[1]
    if end_x<0 or end_y<0 or left>limit_x or top>limit_y:
        return None
    clipped=(max(left,0),max(top,0),min(end_x,limit_x),min(end_y,limit_y))
    return clipped,clipped!=(left,top,end_x,end_y)


def check(path):
    image=path.read_bytes()
    assert len(image)==SIZE and hashlib.sha256(image).hexdigest()==SHA
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    all_code=set()
    for lo,hi in RANGES:
        body=list(md.disasm(image[lo-BASE:hi-BASE],lo))
        assert body[-1].address+body[-1].size==hi
        all_code.update(i.address for i in body)
    for site,target in ((CALL,ENTRY),(0x63D27D22,CHILD)):
        i,=md.disasm(image[site-BASE:site-BASE+4],site)
        assert i.mnemonic=="bl" and int(i.op_str[1:],16)==target
    wrapper={pc for pc in all_code if ENTRY<=pc<0x63D27D2A}
    child={pc for pc in all_code if CHILD<=pc<0x63D27B68}
    assert len(wrapper)==11
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({pc & ~4095 for pc in all_code}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(FIXTURE,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STACK&~4095,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.reg_write(a.UC_ARM_REG_C1_C0_2,0xF<<20)
    vm.reg_write(a.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(a.UC_ARM_REG_FPSCR,0)
    pcs,events,writes=[],[],[]
    visited=set()
    edges=set()
    def event(cpu,pc,_size,_data):
        assert pc in all_code,hex(pc)
        pcs.append(pc)
        def reg(name):
            return cpu.reg_read(getattr(a,"UC_ARM_REG_"+name.upper()))
        if pc==CHILD:
            args=tuple(cpu.reg_read(r) for r in REGS[:4])
            bank=struct.unpack("<I",cpu.mem_read(reg("sp"),4))[0]
            events.append(("child",*args,bank))
        elif pc==0x63D27968:
            events.append(("rows",reg("r0")))
        elif pc==0x63D27980:
            events.append(("row",reg("r5"),reg("sb"),(reg("r0")+1)&0xFFFFFFFF))
        elif pc==0x63D27998:
            events.append(("segment",reg("r5"),reg("r1")))
        elif pc==0x63D2799C:
            rect=struct.unpack("<4H",cpu.mem_read(reg("r0"),8))
            events.append(("source",reg("r5"),*rect))
        elif pc==0x63D279CA:
            events.append(("mode",reg("r5"),reg("fp"),reg("r1")))
        elif pc==0x63D27ADE:
            events.append(("destination",reg("r5"),reg("r0")))
    def on_read(_cpu,_access,addr,size,_val,_data):
        assert FIXTURE<=addr<addr+size<=FIXTURE+4096 or STACK-128<=addr<addr+size<=STACK+4,hex(addr)
    def on_write(_cpu,_access,addr,size,val,_data):
        if STACK-128<=addr<addr+size<=STACK:
            return
        assert FIXTURE<=addr<addr+size<=FIXTURE+4096,hex(addr)
        writes.append((addr,size,val&((1<<(size*8))-1)))
    vm.hook_add(u.UC_HOOK_CODE,event)
    vm.hook_add(u.UC_HOOK_MEM_READ,on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,on_write)
    original=vm.context_save()
    counts=Counter()
    digest=hashlib.sha256()
    mode_paths=set()

    def run(rows,scales,bounds,entry):
        vm.context_restore(original)
        mem=bytearray(b"\xA5"*4096)
        def put(addr,fmt,*vals):
            struct.pack_into(fmt,mem,addr-FIXTURE,*vals)
        put(OBJ+0x30,"<III",len(rows),len(rows),META)
        put(OBJ+0x70,"<I",MODE_ROW)
        put(OBJ+0x84,"<4H",bounds[0],bounds[2],bounds[1],bounds[3])
        put(OBJ+0x90,"<I",CAL)
        put(CAL+0xc,"<ffH",*scales,MARKER)
        sbits=struct.unpack("<2I",struct.pack("<2f",*scales))
        for row,(start,base_rects,modes,capacity) in enumerate(rows):
            assert 0<=start<=len(base_rects)<=capacity<=MAX_COUNT
            assert len(modes)==len(base_rects)-start
            meta,rect= META+16*row,RECT+0x100*row
            put(meta+2,"<HIII",start,len(base_rects),capacity,rect)
            put(MODE_ROW+12*row+8,"<I",MODE_DATA+0x40*row)
            for i,mode in enumerate(modes):
                put(MODE_DATA+0x40*row+4*i,"<I",mode)
            for i,rectangle in enumerate(base_rects):
                put(rect+i*10,"<5H",*rectangle,0x4444+i)
        vm.mem_write(FIXTURE,bytes(mem))
        for reg,value in zip(REGS[4:],CANARY):
            vm.reg_write(reg,value)
        if entry==ENTRY:
            vm.reg_write(REGS[0],OBJ)
        else:
            for reg,value in zip(REGS[:4],(OBJ+0x64,*sbits,MARKER)):
                vm.reg_write(reg,value)
            vm.mem_write(STACK,struct.pack("<I",OBJ+0x30))
        for reg,value in ((a.UC_ARM_REG_SP,STACK),(a.UC_ARM_REG_LR,STOP|1),
                          (a.UC_ARM_REG_D8,D8_CANARY)):
            vm.reg_write(reg,value)
        for trace in (pcs,events,writes):
            trace.clear()
        vm.emu_start(entry|1,STOP,count=20000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==STOP
        assert vm.reg_read(a.UC_ARM_REG_SP)==STACK
        assert vm.reg_read(a.UC_ARM_REG_D8)==D8_CANARY
        assert tuple(vm.reg_read(r) for r in REGS[4:])==CANARY
        if entry==ENTRY:
            assert vm.reg_read(REGS[0])==1
        counts["wrapper_returns" if entry==ENTRY else "child_returns"]+=1
        wanted_events=[("child",OBJ+0x64,*sbits,MARKER,OBJ+0x30),("rows",len(rows))]
        wanted_writes=[]
        for row,(start,base_rects,modes,capacity) in enumerate(rows):
            meta,rect=META+16*row,RECT+0x100*row
            count=len(base_rects)
            wanted_events.append(("row",row,start,count))
            active=list(base_rects)
            for step,mode in enumerate(modes):
                i=start+step
                a_rectangle=active[i]
                if a_rectangle!=base_rects[i]:
                    counts["reads_replaced_original_slot"]+=1
                wanted_events += [("segment",row,i),("source",row,*a_rectangle),("mode",row,step,mode)]
                proposed=project(mode,a_rectangle,tuple(map(f32,scales)),bounds)
                mode_paths.add((mode,"rejected" if proposed is None else "accepted"))
                if proposed is None:
                    counts["rejected"]+=1
                    continue
                coords,clipped=proposed
                counts["clipped" if clipped else "unclipped"]+=1
                if count<capacity:
                    slot=count
                    count+=1
                    active.append(coords)
                    wanted_writes.append((meta+4,4,count))
                    put(meta+4,"<I",count)
                    counts["appended"]+=1
                else:
                    assert count>0
                    slot=count-1
                    active[slot]=coords
                    counts["overwritten_at_capacity"]+=1
                wanted_events.append(("destination",row,slot))
                wanted_writes.extend((rect+slot*10+2*k,2,value)
                                     for k,value in enumerate((*coords,MARKER)))
                put(rect+slot*10,"<5H",*coords,MARKER)
        assert events==wanted_events,(events,wanted_events)
        assert writes==wanted_writes,(writes,wanted_writes)
        assert bytes(vm.mem_read(FIXTURE,4096))==mem
        visited.update(pcs)
        edges.update(zip(pcs,pcs[1:]))
        digest.update(repr((entry,rows,scales,bounds,wanted_events,wanted_writes)).encode())

    for order,scales,bounds in product(range(3),SCALES,BOUNDS):
        rows=tuple((row%2,tuple(RECTANGLES[(row*3+j+order)%len(RECTANGLES)] for j in range(4)),
                    tuple((row+j+order)%3 for j in range(4-row%2)),10)
                   for row in range(3))
        for entry in (ENTRY,CHILD):
            run(rows,scales,bounds,entry)
    # Positive, in-bounds source and destination with full capacity: the last slot is reused.
    full=((0,((5,6,9,10),(20,20,23,23),(27,27,30,30)),(1,0,2),3),
          (1,((0,0,3,3),(4,4,7,7),(10,10,13,13)),(0,1),4))
    for entry in (ENTRY,CHILD):
        run(full,(1.0,1.0),BOUNDS[0],entry)
        run(((0,((0,0,3,3),(4,4,7,7),(10,10,13,13)),(2,0,1),6),),
            (1.0,1.0),BOUNDS[0],entry)
        run(((0,(),(),2),(1,((1,1,4,4),),(),2)),SCALES[0],BOUNDS[0],entry)
        run((),SCALES[0],BOUNDS[0],entry)

    assert wrapper<=visited and child<=visited, [hex(pc) for pc in sorted(child-visited)]
    assert all((mode,status) in mode_paths for mode in range(3) for status in ("accepted","rejected"))
    assert counts["overwritten_at_capacity"] and counts["reads_replaced_original_slot"]
    conditional_sites=(0x63D27982,0x63D279D4,0x63D279E4,0x63D27A2A,0x63D27A34,
                       0x63D27A9E,0x63D27AA8,0x63D27AAE,0x63D27ABC,0x63D27AC0,
                       0x63D27AC6,0x63D27B50,0x63D27B5A,0x63D2786C)
    successors={site:{target for source,target in edges if source==site} for site in conditional_sites}
    assert successors.pop(0x63D27AAE)=={0x63D27AB0}
    assert all(len(targets)==2 for targets in successors.values()), {
        hex(site):[hex(target) for target in sorted(targets)]
        for site,targets in successors.items() if len(targets)!=2}
    return dict(image_sha256=SHA,capstone=capstone.__version__,unicorn=u.__version__,
                child_pcs=len(child),wrapper_pcs=len(wrapper),native_chain_pcs=len(visited),
                native_chain_edges=len(edges),checked_conditional_sites=len(conditional_sites),
                proven_single_edge=["0x63d27aae"],counts=dict(sorted(counts.items())),
                replay_sha256=digest.hexdigest())


def main():
    index,path=map(Path,sys.argv[1:])
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        for va,size in ((ENTRY,98),(CHILD,548)):
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchone()==(
                size,"code","prologue")
        for callee,caller,site in ((ENTRY,0x63D29DEE,CALL),(CHILD,ENTRY,0x63D27D22)):
            assert db.execute("select caller_va,site_va from call_edge where callee_va=?",(callee,)).fetchall()==[
                (caller,site)]
    print(json.dumps(check(path),indent=2))


if __name__=="__main__":
    main()
```
