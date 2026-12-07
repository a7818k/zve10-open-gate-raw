# E2164 — Photographic grid parameter preparation and first sample

The stock color-grid caller `0x63ac716e` has one exact 4,114-byte prologue in S9R. The corrected index identifies no incoming direct BL to the parent. Its photographic attribution follows the original outgoing calls to E2160's stencil, E2161's sampler and E2162's dimension selector, and their shared grid geometry fields documented in E2141. The original vendor name and upstream entry producer remain open.

This proof starts at the original parent entry for two separate numerical routes. It proposes **UNMAPPED → LOCATED** for the caller alone. The two routes do not establish a continuous handoff from the first route's output to the second route's sample.

## Nine prepared center pairs and two lengths

Incoming r3+0x19c supplies a prepared source record. Source byte +0x25 equal to one and incoming mode word one take the nine-pair branch. The original reads nine u16 coordinate pairs from +0x58 and copies the prepared lengths at +0x7c and +0x7e. The original grid geometry behind r1+8 supplies width `u16(+0x5c) >> 1` and height `u16(+0x5e)`. The stock preset selector runs for every pair and for the lengths. It reads the prepared raw selector byte and writes the normalized local byte. The fixtures cover all seven admitted selector values and all three stock packed dimensions.

For each axis with source value v, grid extent d and packed preset extent p, the original divides `v × d + floor(p/2)` by p using unsigned truncation and writes the result as a halfword. It publishes all nine pairs in order to the record behind descriptor +0x3c, then writes the vertical length to +0x26 and horizontal length to +0x24. The last packed dimensions remain at live SP+0x13c. Original divider operands, ten local selector writes and twenty destination halfword stores are checked. Execution stops at `0x63ac729e`, before the distinct following call. This verifier does not run a stencil from that stop.

## First sample and local byte packing

Source byte +0x25 unequal to one and incoming mode word zero select a separate path. The original reads x from source byte +0x1c, obtains y by halving the grid height with a logical shift, and calls the original sampler with both coordinates and the original object and descriptor arguments at `0x63ac72e6`. Source byte +0x1f supplies the prepared radius selection. The fixtures use either a single cell or a positive rectangular radius whose full sample stays in-grid.

The signed centered averages of lanes two and zero occupy the first and second output bytes. The unsigned average of lanes one and three occupies the third. The oracle checks the ordered source grid bytes and original parent stores at live SP+0x48 through +0x4a and SP+0x146. The verifier stops before the following instruction at `0x63ac7308`, after producing the first local sample bytes. It does not interpret any subsequent sample or publication.

Both stock extractions produced 63 rescale stops and 288 sample stops. The replay verifies bounds, actual stock child operands, exact non-stack store ordering, full private-page canaries and live stack position. Both routes use private numerical source records and grids at the declared addresses. No intermediate child result is supplied by the harness. Runtime producers, physical lane units, the other parent branches and any parent return remain outside this evidence. No child receives new credit.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. Save the two Python fences in `PACKET`. Supply two independent ILCE-6400 v2.00 stock ORIL extractions and the corrected image-matched av-cam SQLite index. Membership defaults to merged `cec10191`. It also passes on both files against `016e3213`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is `0877fe1a62861c2ee1373f3980d7e0eb42b4afc1e89cacb68cdc991715e40517`.

### verify.py

```python
"""Replay original grid caller through independent local preparation and sampling windows."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import calcsize,pack_into,unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE,ENTRY=0x635c6000,0x63ac716e
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RESCALE_STOP,SAMPLE_STOP=0x63ac729e,0x63ac7308
OBJECT,GEOM,DESCRIPTOR,OUTER,SRC,OUTPUT,STACK=(0x1d000000+i*4096 for i in range(7))
GRID=0x1d020000
SP=STACK+0x800
LIVE_SP=SP-0x170
RAW,LOCAL=0x6449a9da,0x6449a9d0
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
GETTERS=((0x63d8d396,0x63d8d3ae),)
CODE={
    RESCALE_STOP:((ENTRY,RESCALE_STOP),(0x63d91f40,0x63d91f50),(0x63d91f56,0x63d91f72),
                  (0x63b37edc,0x63b37efc),(0x635d9b28,0x635d9d7a),*GETTERS),
    SAMPLE_STOP:((ENTRY,0x63ac7188),(0x63ac72b2,SAMPLE_STOP),(0x63d8d482,0x63d8d526),
                 (0x63d8d32a,0x63d8d33c),(0x63d8d3ae,0x63d8d482),
                 (0x635d9b28,0x635da022),*GETTERS),
}
DATA={RESCALE_STOP:((0x63b37efc,0x63b37f0c),(0x63d91f50,0x63d91f56)),SAMPLE_STOP:()}
CHILDREN={0x63d91f40:(),0x635d9b28:(0,1),0x63d8d482:(0,1,2,3)}
SIZES=((320,240),(352,240),(384,208),(320,240),(320,240),(384,208),(384,208))


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def replay(image,stop,mode,fields,grid,expect_writes,expect_calls,check_result):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in (*CODE[stop],*DATA[stop]) for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(pages):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    private={p:bytearray(b"\xa7"*4096) for p in (OBJECT,GEOM,DESCRIPTOR,OUTER,SRC,OUTPUT,RAW&~4095)}
    for p,fmt,vals in fields:
        pack_into(fmt,private[p&~4095],p&4095,*vals)
    writable={p&~4095 for p,_,_ in expect_writes}
    for p,raw in private.items():
        vm.mem_map(p,4096,3 if p in writable else 1)
        vm.mem_write(p,bytes(raw))
    if grid:
        size=(len(grid)+4095)&~4095
        payload=grid+b"\x6a"*(size-len(grid))
        vm.mem_map(GRID,size,1)
        vm.mem_write(GRID,payload)
    vm.mem_map(STACK,4096,3)
    vm.mem_write(STACK,b"\x32"*4096)
    for i,r in enumerate(REG):
        vm.reg_write(r,(mode,OBJECT,DESCRIPTOR,OUTER)[i] if i<4 else 0xca340000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,0x1d010001)
    allowed=(*DATA[stop],*((p,p+calcsize(fmt)) for p,fmt,_ in fields))
    if grid:
        allowed+=((GRID,GRID+len(grid)),)
    writes,reads,calls=[],[],[]

    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE[stop]),(hex(stop),hex(pc))
        if pc in CHILDREN and (pc!=0x635d9b28 or stop==RESCALE_STOP):
            rset=CHILDREN[pc]
            calls.append((pc,*(vm.reg_read(REG[i]) for i in rset)))

    def memory(_,kind,p,n,v,__):
        if LIVE_SP-224<=p<p+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            writes.append((p,n,v%(1<<(n*8))))
            assert writes[-1:]==expect_writes[len(writes)-1:len(writes)],(hex(stop),writes[-1:])
        else:
            assert any(lo<=p<p+n<=hi for lo,hi in allowed),(hex(stop),hex(p),n)
            reads.append((p,n))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,stop,count=13000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==LIVE_SP
    assert writes==expect_writes and calls==expect_calls
    result=check_result(vm,reads)
    for p,n,v in writes:
        private[p&~4095][p&4095:(p&4095)+n]=v.to_bytes(n,"little")
    for p,raw in private.items():
        assert vm.mem_read(p,4096)==raw
    if grid:
        assert vm.mem_read(GRID,len(payload))==payload
    assert vm.mem_read(STACK,LIVE_SP-224-STACK)==b"\x32"*(LIVE_SP-224-STACK)
    assert vm.mem_read(SP,32)==b"\x32"*32
    return [hex(stop),mode,fields,result,calls,reads,writes]


def common(width,height):
    return [(OBJECT,"<I",(GEOM,)),(OBJECT+8,"<I",(GEOM,)),
            (GEOM+0x5c,"<HHI",(2*width+1,height,GRID)),(GEOM+0x19c,"<I",(SRC,)),
            (OUTER+0x19c,"<I",(SRC,)),(DESCRIPTOR+0x3c,"<I",(OUTPUT,))]


def rescale(image):
    for raw,(width,height),style in product(range(7),((17,12),(76,64),(79,33)),(0,1,2)):
        normalized=0 if raw==3 else raw
        pw,ph=SIZES[normalized]
        samples=[(21+13*i,36+11*i) if style==0 else (pw-2*i-1,ph//2-i)
                 if style==1 else (0,ph-1) for i in range(9)]
        lengths=(91,72) if style!=2 else (0,0)
        scaled=[]
        calls=[]
        for x,y in (*samples,lengths):
            nx,ny=x*width+pw//2,y*height+ph//2
            calls.extend(((0x63d91f40,),(0x635d9b28,nx,pw),(0x635d9b28,ny,ph)))
            scaled.append((nx//pw,ny//ph))
        writes=[(LOCAL,1,normalized)]*10
        for i,(x,y) in enumerate(scaled[:-1]):
            writes.extend(((OUTPUT+4*i,2,x),(OUTPUT+4*i+2,2,y)))
        lx,ly=scaled[-1]
        writes.extend(((OUTPUT+0x26,2,ly),(OUTPUT+0x24,2,lx)))
        fields=[*common(width,height),(RAW,"<B",(raw,)),(LOCAL,"<B",(0xd3,)),(SRC+0x25,"<B",(1,)),
                (SRC+0x58,"<20H",tuple(v for point in samples for v in point)+lengths)]
        def check(vm,_):
            assert tuple(vm.reg_read(r) for r in REG[:2])==(OBJECT,DESCRIPTOR)
            assert unpack("<I",vm.mem_read(LIVE_SP+0x13c,4))==(pw|(ph<<16),)
            return [pw,ph,scaled]
        yield replay(image,RESCALE_STOP,1,fields,b"",writes,calls,check)


def sample(image):
    for (width,height),position,seed,gate,radius in product(((17,12),(18,9),(43,53),(76,64)),
                                                    (0,1,2,3),(0,3,14),(0,2),((0,0),(1,2),(3,1))):
        rx,ry=radius
        x=(rx,max(rx,1),width//2,width-1-rx)[position]
        y=height//2
        grid=bytes((seed+79*i+29*j+17*k+11*i*k)&255 for j in range(height) for i in range(width) for k in range(4))
        coords=[(x,y)] if rx==0 else [(i,j) for j in range(y-ry,y+ry) for i in range(x-rx,x+rx)]
        assert all(0<=i<width and 0<=j<height for i,j in coords)
        cells=[grid[4*(j*width+i):4*(j*width+i)+4] for i,j in coords]
        def center(k):
            total=sum(cell[k]-128 for cell in cells)
            return ((abs(total)//len(cells))*(-1 if total<0 else 1))&255
        packed=bytes((center(2),center(0),sum(cell[1]+cell[3] for cell in cells)//(2*len(cells))))
        fields=[*common(width,height),(SRC+0x25,"<B",(gate,)),(SRC+0x1c,"<B",(x,)),
                (SRC+0x1e,"<B",(0,)),(SRC+0x1f,"<B",(16*rx+ry,))]
        calls=[(0x63d8d482,x,y,OBJECT,DESCRIPTOR)]
        def check(vm,reads):
            actual_grid=[p for p,n in reads if GRID<=p<GRID+len(grid) and n==1]
            assert actual_grid==[GRID+4*(j*width+i)+k for i,j in coords for k in (0,1,3,2)]
            assert bytes(vm.mem_read(LIVE_SP+0x48,3))==packed
            assert bytes(vm.mem_read(LIVE_SP+0x146,1))==packed[-1:]
            return list(packed)
        yield replay(image,SAMPLE_STOP,0,fields,grid,[],calls,check)


def verify(image):
    rows=[*rescale(image),*sample(image)]
    return {"image_sha256":SHA,"local_stops":{hex(e):sum(r[0]==hex(e) for r in rows)
            for e in (RESCALE_STOP,SAMPLE_STOP)},
            "ordered_non_stack_writes":sum(len(r[-1]) for r in rows),
            "transcript_sha256":sha256(json.dumps(rows,separators=(",",":")).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the original color-grid caller and the exact locally verified edges."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, RESCALE_STOP, SAMPLE_STOP, SHA, stock

SIZE=4114
EDGES=((0x63ac71cc,0x63d91f40),(0x63ac723a,0x63d91f40),(0x63ac71f2,0x635d9b28),
       (0x63ac720c,0x635d9b28),(0x63ac725c,0x635d9b28),(0x63ac726e,0x635d9b28),
       (RESCALE_STOP,0x63ac6f90),(0x63ac72e6,0x63d8d482),(0x63ac815c,0x63ac7030))


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(at):
        i,=cs.disasm(image[at-BASE:at-BASE+4],at,count=1)
        return i.mnemonic,i.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (SIZE,"code","prologue")]
        assert not db.execute("SELECT 1 FROM call_edge WHERE callee_va=? AND kind='bl'",(ENTRY,)).fetchone()
        for site,target in EDGES:
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=? AND caller_va=?",
                              (site,ENTRY)).fetchall()==[(ENTRY,target,"bl")]
            assert instruction(site)==("bl",f"#{target:#x}")
    assert instruction(0x63ac7184)==("bne.w","#0x63ac72b2")
    assert instruction(0x63ac7294)==("strh","r0, [r2, #0x26]")
    assert instruction(0x63ac7298)==("strh.w","sb, [r2, #0x24]")
    assert instruction(0x63ac7304)==("strb.w","r2, [sp, #0x146]")
    assert instruction(SAMPLE_STOP)==("uxth","r1, r3")
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        found=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1),found.stderr
        for hit in found.stdout.splitlines():
            path=hit.split(":",1)[1]
            assert Path(path).name.split("-",1)[0] in {"2160","2161","2162"},(ref,path)
            previous=subprocess.check_output(["git","show",hit],text=True)
            assert not any(line.lstrip().startswith(f"| `{ENTRY:#x}` |") for line in previous.splitlines())
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(name.startswith("docs/evidence/2164-") for name in names.splitlines())
    return {"image_sha256":SHA,"entry":hex(ENTRY),"index_size":SIZE,"domain":"9R","function_denominator":58144,
            "incoming_indexed_bl":0,"previous_grades":dict.fromkeys(refs,"UNMAPPED"),
            "original_children":{hex(site):hex(target) for site,target in EDGES}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["cec10191"]),indent=2))
```
