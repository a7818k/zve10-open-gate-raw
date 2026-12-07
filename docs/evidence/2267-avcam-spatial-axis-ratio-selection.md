# E2267 — Photographic axis counts and Q10 scaling

The corrected stock ILCE-6400 v2.00 ORIL index assigns the exact 100-byte `0x63767710` and 44-byte `0x63cd26e0` starts to S9R. The stock parent at `0x63767774` invokes the first routine on two separate local axis records at BLs `0x63767934` and `0x6376793c`. The first axis helper calls the Q10 divider at `0x6376774e`. The replay checks both original entries through return and the stock two-axis sequence through `0x63767950`, immediately before its next instructions consume the count bytes. The caller window starts with its axis records prepared.

## Axis count and numerical status

The first routine reads unsigned source and destination extents from record +0 and +2, a count cap byte at +4, a half-size selection word at +8, and a step word at +0x20. Let `Q = source × 1024` and `a = 1` when the step word equals one, or zero otherwise. When the selection word is nonzero, use `Q = Q/2 - 512×a`. The source extents are positive, so this derived numerator is nonnegative. The first original unsigned division computes `floor((floor(Q/1024) + a)/(destination + a))`. The original unsigned minimum clamps that quotient to the byte cap, and the result is written to record byte +0x1e.

A count outside 1–32 returns one without changing the gain field at +0x14. Otherwise the original calls the divider described below. Its final gain returns status zero when it lies in the inclusive interval `[0x400, 0x2aa3ff]` and status two otherwise. Either result preserves the calculated count and gain. Native fixtures cover the exact lower endpoint, counts zero, one, 32 and 33, both above/below gain decisions, and the first gain above the upper limit. The upper predicate is also pinned to the original stock literal and unsigned comparison. The fixtures do not claim the exact upper limit is reachable from every combination of axis inputs.

## Exact and integral Q10 gains

The second routine takes the saved numerator Q in r0 and the record in r1. The positive divisor is `destination×count + a×(count−1)`. It writes the unsigned quotient to the word at +0x14. If record byte +0x24 is zero, it clears the low ten bits and writes that word a second time. A nonzero byte preserves the fractional bits. The routine returns the final written word in r0. The tests observe the actual dividend and divisor, both ordered stores when applicable, and all other record bytes unchanged.

Each independent stock extraction reproduces 2,592 direct divider returns, 4,536 axis returns (2,748 status zero, 1,566 status one and 222 status two), and 36 continuous successful two-axis windows. Every division in these fixtures has a positive divisor. In the paired window the original code passes distinct axis records at SP+0x130 and SP+0x108, with the first status in r6 and the second in r2. Both statuses equal zero at the stop. The earlier caller preparation and the caller's other status branch remain outside scope. The verifier compares preserved registers and SP, original writes and surrounding canaries.

Both exact S9R starts advance from UNMAPPED to SPEC_READY for these positive numerical records. Earlier Astra evidence mentions `0x63767710` only as the exclusive end of a literal-pool range. The outer caller and unindexed local arithmetic dependencies receive no new grade.

## Reproduction

Save the two Python fences together in `PACKET`. Use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9) and the corrected 58,144-row SQLite index. The two stock images are 16,674,456 bytes each at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership checks Git revisions `1dccd3a9`, `ad540ea5` and `92656712` by default.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching full receipt SHA-256 `dd85a4dc82e9bfb1ea4415396df7a4d947eb0958fbb9a69c2bb6fc00c08899c1`.

### verify.py

```python
"""Replay stock photographic Q10 axis arithmetic and a continuous two-axis call window."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
AXIS, SCALE, PREP, MIN, DIV = 0x63767710,0x63cd26e0,0x63cd26d0,0x63cd25f6,0x635d9b28
PAIR, STOP, LIMIT = 0x63767934,0x63767950,0x2aa3ff
DATA,STACK,RET=(0x10000000+i*4096 for i in range(3))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((AXIS,0x6376776e),(SCALE,0x63cd270c),(PREP,SCALE),(MIN,0x63cd25fe),
      (DIV,0x635d9d7a),(PAIR,0x63767946))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert image[0x63767770-BASE:0x63767774-BASE]==pack("<I",LIMIT)
    return image


def record(src,dest,cap,half,step,frac,count=1):
    row=bytearray(b"\xa5"*0x28)
    pack_into("<HHB",row,0,src,dest,cap)
    pack_into("<I",row,8,half)
    pack_into("<IB",row,0x20,step,frac)
    row[0x1e]=count
    return bytes(row)


def scale(q,dest,count,step,frac):
    adjusted=dest*count+(count-1 if step==1 else 0)
    assert adjusted>0
    exact=q//adjusted
    return exact if frac else exact//1024*1024,exact,(q,adjusted)


def axis(src,dest,cap,half,step,frac):
    q=src*1024
    if half:
        q=q//2-(512 if step==1 else 0)
    adj=int(step==1)
    count=min((q//1024+adj)//(dest+adj),cap)
    divides=[(q//1024+adj,dest+adj)]
    writes=[(0x1e,1,count)]
    if count not in range(1,33):
        return 1,writes,divides,None
    result,exact,division=scale(q,dest,count,step,frac)
    divides.append(division)
    writes.append((0x14,4,exact))
    if not frac:
        writes.append((0x14,4,result))
    return (0 if 1024<=result<=LIMIT else 2),writes,divides,result


class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in {a for lo,hi in CODE for a in range(lo&~4095,(hi+4095)&~4095,4096)}:
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (DATA,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RET,4096,u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def code(self,_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==DIV:
            self.divides.append(tuple(self.vm.reg_read(r) for r in R[:2]))
        if pc in (AXIS,SCALE):
            self.visits.append(pc)

    def access(self,_,kind,a,n,v,__):
        if SP-0x70<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert a==0x63767770 and n==4 or any(p<=a<a+n<=p+0x28 for p in self.rows),(hex(a),n)
        else:
            assert any(p<=a<a+n<=p+0x28 for p in self.rows)
            self.writes.append((a,n,v&((1<<(8*n))-1)))

    def run(self,entry,rows,args,result,writes,divides,visits):
        vm=self.vm
        fill=b"\xa5"*4096
        for page in (DATA,STACK):
            vm.mem_write(page,fill)
        self.rows=rows
        for p,data in rows.items():
            vm.mem_write(p,data)
        seeds=[0xface1000+i for i in range(13)]
        for r,val in zip(R,seeds,strict=True):
            vm.reg_write(r,val)
        for r,val in zip(R,args):
            vm.reg_write(r,val)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        self.divides,self.writes,self.visits=[],[],[]
        stop=STOP if entry==PAIR else RET
        vm.emu_start(entry|1,stop,count=1200)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==result
        assert self.divides==divides and self.visits==visits and self.writes==writes,(
            hex(entry),self.divides,self.visits,self.writes)
        if entry==PAIR:
            assert vm.reg_read(R[6])==vm.reg_read(R[2])==0
            seeds[6]=0
        assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
        for page in (DATA,STACK):
            goal=bytearray(fill)
            for ptr,data in rows.items():
                if page<=ptr<page+4096:
                    goal[ptr-page:ptr-page+len(data)]=data
            for ptr,n,value in writes:
                if page<=ptr<page+4096:
                    goal[ptr-page:ptr-page+n]=value.to_bytes(n,"little")
            if page==DATA:
                assert vm.mem_read(page,4096)==goal
            else:
                for offset,length in ((0,0x790),(0x800,0x800)):
                    assert vm.mem_read(page+offset,length)==goal[offset:offset+length]
        return result,self.writes,self.divides


def replay(image):
    vm=Replay(image)
    counts=Counter()
    digest=sha256()

    def capture(key,case,*args):
        digest.update(repr((key,case,vm.run(*args))).encode())
        counts[key]+=1

    for dest,cap,half,step,frac,n,q in product(
            (1,127,640),(1,32),(0,1),(1,2,3,0x101),(0,1,255),(1,2,32),
            (1023,1024,1025,0x2aa3ff,0x2aa400,0x3fff000)):
        result,exact,division=scale(q,dest,n,step,frac)
        row=record(640,dest,cap,half,step,frac,n)
        writes=[(DATA+0x14,4,exact)]
        if frac==0:
            writes.append((DATA+0x14,4,result))
        capture("scale",(q,dest,n,step,frac),SCALE,{DATA:row},(q,DATA),result,writes,[division],[SCALE])

    assert axis(65495,24,1,0,2,1)[3:]==(2794453,)
    assert axis(2729,1,1,0,2,1)[3:]==(LIMIT+1,)
    dimensions=((1,1),(2,1),(23,24),(24,24),(31,1),(32,1),(33,1),
                (63,2),(127,127),(128,127),(640,127),(1920,640),(65535,24),
                (65535,25),(65535,1),(65535,2),(65535,65535),
                (2728,1),(2729,1),(65495,24),(65496,24))
    for (src,dst),cap,half,step,frac in product(dimensions,(1,2,8,32,33,255),
                                                 (0,1,0xffffffff),(1,2,3,0x101),(0,1,255)):
        row=record(src,dst,cap,half,step,frac)
        result,writes,divides,value=axis(src,dst,cap,half,step,frac)
        capture(f"axis_return_{result}",(src,dst,cap,half,step,frac),AXIS,{DATA:row},(DATA,),result,
                [(DATA+offset,n,v) for offset,n,v in writes],divides,
                [AXIS] if value is None else [AXIS,SCALE])

    axes=((640,127,4,0,2,0),(1920,640,2,0,1,1),(1080,480,8,1,1,255),
          (65535,24,2,0,1,1),(1080,192,4,1,2,1),(639,239,2,0,3,1))
    for first,second in product(axes,repeat=2):
        first_ptr,second_ptr=SP+0x130,SP+0x108
        out_a,out_b=axis(*first),axis(*second)
        assert out_a[0]==out_b[0]==0
        writes=[(p+offset,n,v) for p,out in zip((first_ptr,second_ptr),(out_a,out_b),strict=True)
                for offset,n,v in out[1]]
        capture("two_axis_window",(first,second),PAIR,{first_ptr:record(*first),second_ptr:record(*second)},
                (first_ptr,),0,writes,out_a[2]+out_b[2],[AXIS,SCALE,AXIS,SCALE])
    return dict(image=SHA,counts=counts,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check both exact S9R calculation owners and their stock call ancestry."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import AXIS,BASE,DIV,MIN,PAIR,PREP,SCALE,SHA,stock

ROWS={AXIS:100,SCALE:44}
PARENT=0x63767774
EDGES={
    AXIS:((PAIR,PARENT),(0x6376793c,PARENT),(0x63cd28ac,0x63cd28a2),(0x63cd28b4,0x63cd28a2)),
    SCALE:((0x6376774e,AXIS),(0x63767a08,PARENT),(0x63767a10,PARENT)),
}
DEPENDENCY_DOCS={
    "docs/evidence/2231-avcam-continuous-astra-output-size-geometry.md",
    "docs/evidence/2235-avcam-requested-image-size-and-rectangle-alignment.md",
    "docs/evidence/2241-avcam-astra-calibration-mode-output-size.md",
}


def check(path,index,refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for site,target in ((0x6376771c,PREP),(0x63767734,DIV),(0x6376773a,MIN),
                        (0x63cd26f4,DIV),*((pc,entry) for entry,sites in EDGES.items() for pc,_ in sites)):
        assert op(site)==("bl",f"#{target:#x}")
    assert op(0x6376793a)==("add","r0, sp, #0x108")
    assert op(0x63767944)==("cbz","r0, #0x63767950")
    assert op(0x6376775a)==("ldr","r0, [pc, #0x14]")
    assert op(0x6376775c)==("cmp","r3, r0")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144 and sig["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,size in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (entry,)).fetchall()==[(pc,caller,"bl") for pc,caller in EDGES[entry]]

    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0) not in ROWS for row in map(json.loads,text.splitlines()))
        for entry in ROWS:
            hit=subprocess.run(["git","grep","-in",f"{entry:x}",ref,"--","docs/evidence",
                                "docs/map/sources","docs/avcam-map/shards"],capture_output=True,text=True)
            assert hit.returncode in (0,1) and not hit.stderr
            paths=set()
            for line in hit.stdout.splitlines():
                _,path,_,body=line.split(":",3)
                paths.add(path)
                assert "(0x6376770c,0x63767710)" in body
            assert paths==(DEPENDENCY_DOCS if entry==AXIS else set()),(entry,ref,paths)
    print(json.dumps(dict(image=SHA,shard="S9R",entries={hex(a):n for a,n in ROWS.items()},refs=refs),
                     sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("1dccd3a9","ad540ea5","92656712"))
```
