# E2167 — Opposed photographic grid searches and initial span reduction

The original 4,114-byte S9R caller `0x63ac716e` retains the LOCATED grade established by E2164. This replay follows E2164's original mode-zero first-sample branch continuously through an additional local search and initial span calculation. It proposes no function or tag transition.

The input byte at source +0x25 is zero. The incoming mode word is zero. The prepared grid is positive, and every sampled cell or nonempty rectangle is fully contained. The original starts a left reference sample at x from source +0x1c and y equal to half the grid height, rounded down. It then tests increasing x at that y until reaching, but excluding, half the grid width rounded down. The opposite reference is at `width−1−x`. Its candidates decrease while remaining strictly to the right of the midpoint. Both searches execute E2161's original sampler on each request.

For each candidate the original sums the absolute differences of the three returned bytes from that side's reference sample. The first two packed bytes are signed centered channels. The third is an unsigned average. At both original comparisons, only a strictly greater distance than source byte +0x1e selects a column. An equal distance continues the search. An exhausted side supplies zero. At `0x63ac7476` the two selected indices or zeros are live in r8 and r10, and the right reference bytes remain at live SP+0x144 through +0x146.

When both indices are nonzero, the original subtracts left from right and divides the positive span by 7 and by 14 with signed truncation. It also retains twice the span and a pointer to the private stack area at live SP+0xa4. The replay checks these values and both actual divider operands at the stop `0x63ac74b2`. Other cases stop at `0x63ac7476` before the separate continuation. No later sample, publication or parent return is claimed.

Both stock extractions agree on 540 original-entry trials: 153 both-side selections, 55 left only, 36 right only and 296 neither. The independent oracle checks 2,228 equal-threshold comparisons, 11,804 native sampler entries and 457,816 ordered grid-byte reads per image. Fixtures vary single-cell and in-grid rectangular samples, odd and even widths, zero and high thresholds, one-sided transitions and mixed channel differences. Every non-stack access is checked against declared private fields or the ordered grid reads. The replay checks immutable source and grid canaries, the live SP position and the exact original stops. The original producer, physical lane meanings and behavior after the measured window remain open.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the two Python fences in `PACKET`. Run from the repository root with both independent ILCE-6400 v2.00 stock ORIL extractions and the corrected image-matched SQLite index. Membership defaults to merged `cec10191`. Pass integration `f0ff25db` when available to verify the existing E2164 grade.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is `0a4baff515aa263dbf51f2baf01aa06a8b84bd10c25448d1367332421dc2417d`.

### verify.py

```python
"""Replay original opposed grid searches and first span arithmetic."""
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
DECIDE,SPACING=0x63ac7476,0x63ac74b2
LEFT_CMP,RIGHT_CMP=0x63ac738e,0x63ac7460
SAMPLE=0x63d8d482
OBJECT,GEOM,DESCRIPTOR,OUTER,SRC,STACK=(0x1d000000+i*4096 for i in range(6))
GRID=0x1d020000
SP=STACK+0x800
LIVE_SP=SP-0x170
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,0x63ac7188),(0x63ac72b2,DECIDE),
      (DECIDE,SPACING),(SAMPLE,0x63d8d526),(0x63d8d32a,0x63d8d33c),
      (0x63d8d396,0x63d8d482),(0x635d9b28,0x635da022))


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def signed8(x):
    return ((x+128)&255)-128


def projection(grid,w,h,x,y,rx,ry):
    cells=[(x,y)] if rx==0 else [(i,j) for j in range(y-ry,y+ry) for i in range(x-rx,x+rx)]
    assert all(0<=i<w and 0<=j<h for i,j in cells)
    bases=[4*(j*w+i) for i,j in cells]
    def centered(lane):
        total=sum(grid[base+lane]-128 for base in bases)
        return (abs(total)//len(bases)*(-1 if total<0 else 1))&255
    packed=(centered(2),centered(0),sum(grid[base+1]+grid[base+3] for base in bases)//(2*len(bases)))
    return packed,[GRID+base+lane for base in bases for lane in (0,1,3,2)]


def oracle(grid,w,h,x,threshold,radius):
    y=h//2
    midpoint=w//2
    rx,ry=radius
    calls,comparisons,grid_reads=[],[],[]
    def read(column):
        calls.append((column,y,OBJECT,DESCRIPTOR))
        packed,access=projection(grid,w,h,column,y,rx,ry)
        grid_reads.extend(access)
        return packed
    def side(seed,columns,pc):
        baseline=read(seed)
        final=baseline
        for column in columns:
            final=read(column)
            value=sum(abs(a-b) for a,b in zip((signed8(baseline[0]),signed8(baseline[1]),baseline[2]),
                       (signed8(final[0]),signed8(final[1]),final[2]),strict=True))
            comparisons.append((pc,column,value,threshold))
            if value>threshold:
                return column,baseline,final
        return 0,baseline,final
    left,l_base,l_last=side(x,range(x+1,midpoint),LEFT_CMP)
    right_seed=w-1-x
    right,r_base,r_last=side(right_seed,range(right_seed-1,midpoint,-1),RIGHT_CMP)
    return left,right,calls,comparisons,grid_reads,r_base,r_last


def replay(image,w,h,x,threshold,radius,grid):
    left,right,child,comp,access,baseline,last=oracle(grid,w,h,x,threshold,radius)
    stop=SPACING if left and right else DECIDE
    span=right-left
    if stop==SPACING:
        assert span>0
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(pages):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    private={p:bytearray(b"\xa7"*4096) for p in (OBJECT,GEOM,DESCRIPTOR,OUTER,SRC)}
    rx,ry=radius
    fields=[(OBJECT,"<I",(GEOM,)),(OBJECT+8,"<I",(GEOM,)),
            (GEOM+0x5c,"<HHI",(2*w+1,h,GRID)),(GEOM+0x19c,"<I",(SRC,)),
            (OUTER+0x19c,"<I",(SRC,)),(SRC+0x25,"<B",(0,)),
            (SRC+0x1c,"<B",(x,)),(SRC+0x1e,"<2B",(threshold,16*rx+ry))]
    for p,fmt,vals in fields:
        pack_into(fmt,private[p&~4095],p&4095,*vals)
    for p,raw in private.items():
        vm.mem_map(p,4096,u.UC_PROT_READ)
        vm.mem_write(p,bytes(raw))
    size=(len(grid)+4095)&~4095
    payload=grid+b"\x6a"*(size-len(grid))
    vm.mem_map(GRID,size,u.UC_PROT_READ)
    vm.mem_write(GRID,payload)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\x32"*4096)
    for i,r in enumerate(REG):
        vm.reg_write(r,(0,OBJECT,DESCRIPTOR,OUTER)[i] if i<4 else 0xca340000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,0x1d010001)
    allowed=tuple((p,p+calcsize(fmt)) for p,fmt,_ in fields)
    visits,compares,reads,division=[],[],[],[]
    def reg(i):
        return vm.reg_read(REG[i])
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),(hex(stop),hex(pc))
        if pc==SAMPLE:
            visits.append(tuple(reg(i) for i in range(4)))
        if pc==LEFT_CMP:
            compares.append((pc,reg(8),reg(1),reg(2)))
        if pc==RIGHT_CMP:
            compares.append((pc,reg(10),reg(1),reg(0)))
        if pc in (0x63ac7492,0x63ac74ae):
            division.append((reg(0),reg(1)))
        if pc==DECIDE:
            assert (reg(8),reg(10),reg(6))==(left,right,SRC)
            assert bytes(vm.mem_read(LIVE_SP+0x144,3))==bytes(baseline)
    def memory(_,kind,p,n,v,__):
        if LIVE_SP-224<=p<p+n<=SP:
            return
        assert kind==u.UC_MEM_READ
        if GRID<=p<p+n<=GRID+len(grid):
            assert n==1
            reads.append(p)
        else:
            assert any(lo<=p<p+n<=hi for lo,hi in allowed),(hex(p),n)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,stop,count=125000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==LIVE_SP
    assert visits==child and compares==comp and reads==access
    assert bytes(vm.mem_read(LIVE_SP+0x144,3))==bytes(baseline)
    assert bytes(vm.mem_read(LIVE_SP+0x48,3))==bytes(last)
    if stop==SPACING:
        assert division==[(span,7),(span,14)]
        assert (reg(0),reg(6),reg(10),reg(11))==(span//14,span//7,span,span*2)
        assert unpack("<2I",vm.mem_read(LIVE_SP+8,8))==(SRC,LIVE_SP+0xa4)
    else:
        assert (reg(8),reg(10),reg(6))==(left,right,SRC)
        assert not division
    for p,raw in private.items():
        assert vm.mem_read(p,4096)==raw
    assert vm.mem_read(GRID,len(payload))==payload
    assert vm.mem_read(STACK,LIVE_SP-224-STACK)==b"\x32"*(LIVE_SP-224-STACK)
    assert vm.mem_read(SP,32)==b"\x32"*32
    return [w,h,x,threshold,radius,hex(stop),left,right,visits,compares,reads,division]


def grid_pattern(w,h,style):
    vals=[]
    for j,i in product(range(h),range(w)):
        if style==0:
            cell=(128,81,128,81)
        elif style==1:
            cell=(128+(13 if i>=w//4 else 0),81,128,81)
        elif style==2:
            cell=(128,80+(18 if i>=w//4 else 0),128,80+(18 if i>=w//4 else 0))
        elif style==3:
            cell=(255 if i>=w//3 else 0,201,0 if i>=2*w//3 else 255,203)
        elif style==5:
            cell=(128,83,128+(18 if i<3*w//4 else 0),83)
        else:
            cell=tuple((17+19*i+21*j+41*k+7*i*k)&255 for k in range(4))
        vals.extend(cell)
    return bytes(vals)


def verify(image):
    rows=[]
    for (w,h),i,level,radius,kind in product(((21,12),(32,19),(55,28)),(3,4),(0,13,18,22,255),
           ((0,0),(1,1),(2,3)),range(6)):
        grid=grid_pattern(w,h,kind)
        rows.append(replay(image,w,h,i,level,radius,grid))
    outcome={name:0 for name in ("both","left","right","neither")}
    for row in rows:
        left,right=row[6:8]
        outcome["both" if left and right else "left" if left else "right" if right else "neither"]+=1
    assert all(outcome.values()),outcome
    ties=sum(weight==threshold for row in rows for _,_,weight,threshold in row[9])
    assert ties
    return {"image_sha256":SHA,"cases":len(rows),"outcomes":outcome,"equal_thresholds":ties,
            "samples":sum(len(row[8]) for row in rows),"grid_bytes_read":sum(len(row[10]) for row in rows),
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
from verify import BASE, DECIDE, ENTRY, LEFT_CMP, RIGHT_CMP, SAMPLE, SHA, SPACING, stock

SIZE=4114
EDGES=((0x63ac72e6,SAMPLE),(0x63ac7334,SAMPLE),(0x63ac73bc,SAMPLE),(0x63ac7406,SAMPLE),
       (0x63ac7492,0x635d9da0),(0x63ac74ae,0x635d9da0))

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
    assert instruction(LEFT_CMP)==("cmp","r1, r2")
    assert instruction(LEFT_CMP+2)==("bgt","#0x63ac73a2")
    assert instruction(RIGHT_CMP)==("cmp","r1, r0")
    assert instruction(RIGHT_CMP+2)==("bgt","#0x63ac7474")
    assert instruction(DECIDE)==("cmp.w","r8, #0")
    assert instruction(SPACING)==("ldr","r2, [sp, #0xc]")
    baselines={}
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        found=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1),found.stderr
        established=False
        for hit in found.stdout.splitlines():
            path=hit.split(":",1)[1]
            eid=Path(path).name.split("-",1)[0]
            assert eid in {"2160","2161","2162","2164"},(ref,path)
            previous=subprocess.check_output(["git","show",hit],text=True)
            if eid=="2164":
                assert "UNMAPPED → LOCATED" in previous and "0x63ac7308" in previous
                established=True
        baselines[ref]="LOCATED" if established else "UNMAPPED"
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(name.startswith("docs/evidence/2167-") for name in names.splitlines())
    return {"image_sha256":SHA,"entry":hex(ENTRY),"index_size":SIZE,"domain":"9R","function_denominator":58144,
            "incoming_indexed_bl":0,"previous_grades":baselines,
            "original_children":{hex(site):hex(target) for site,target in EDGES}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["cec10191"]),indent=2))
```
