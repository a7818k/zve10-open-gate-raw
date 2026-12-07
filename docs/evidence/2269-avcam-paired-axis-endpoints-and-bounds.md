# E2269 — Paired photographic axis endpoints and bounds

E2267 verified the original Q10 ratio and count for each local image axis. These three exact S9R entries extend that calculation. The original geometry owner at `0x63767774` calls the two-axis finalizer and the rectangle predicate at `0x63767a2e` and `0x63767a44`. Two other indexed callers reach the paired adapter. This packet exercises the adapter and the two other numerical entries directly with private geometry records.

| Exact entry | Index bytes | Verified local result |
| --- | ---: | --- |
| `0x63cd28a2` | 40 | Calls the two E2267 axis calculations in order, returns the first nonzero result, or makes the original tail call to the finalizer. |
| `0x63cd281e` | 132 | Writes per-axis phase, span, endpoint and exponent fields. Returns zero or three for the final exponent bounds. |
| `0x63cd270c` | 190 | Evaluates five independent coordinates against an inclusive rectangle. Returns zero when they pass, or four otherwise. Its actual 62-byte body returns before adjacent code inside the index span. |

## Finalization

For each axis use destination extent `d`, count `n`, positive Q10 gain `g`, and half-size selector, step word and fraction byte from E2267's record. The fixtures have destination extent at least two, counts 1–32 and in-range coordinate products.

- If the fraction byte is nonzero, phase is `floor((floor(g/2)−512)/2)`; otherwise phase is zero.
- If the step word is nonzero, start the span from `floor(g×n/2)` and subtract 256 for a selected half-size axis, or 512 otherwise. A zero step starts from zero. When fractions are disabled, clear the low ten bits of this result. Then add phase.
- The two extent terms are `ceil((g×(ceil(d/2)×n−1)+phase)/1024)` and `ceil((g×(floor(d/2)×n−1)+span)/1024)`. The native helper multiplies both by four with half-size selected and by two otherwise. It adds origin to the first result and origin+1 to the second. The first endpoint is written as a halfword. The second field is the unsigned maximum of the two full-width endpoint calculations, then stored as a halfword. [E2319](2319-avcam-axis-endpoints-and-packed-image-extents.md) verifies cases that distinguish the order of comparison and narrowing.

The phase and span occupy words +0xc and +0x10. Endpoints occupy halfwords +0x1a and +0x1c. After these writes the finalizer initializes the first exponent byte to zero and the second to the low byte of `4−bias`. The three control bytes hold enable, target and bias in that order. When enabled, search from the second exponent through ten for the first value `e` whose power of two covers the product of the counts. If none qualifies, use eleven unless the starting exponent already exceeds ten. If `target−9 ≤ e`, the first exponent is `max(0,e−6)` and the second becomes the low byte of its old value plus `10−first−target+e`. The native return is three if the final first exponent exceeds four or the final second exceeds six, otherwise zero. Exponent writes use record byte +0x1f.

## Rectangle predicate and coverage

The original predicate treats width, height and origins as unsigned halfwords. It admits the first horizontal position when it is at least x, and both horizontal endpoints when they are at most `x+width−1`. Its vertical tests similarly require the second axis's first position to be at least y and its final endpoint at most `y+height−1`. It does not independently check endpoint ordering. The fixtures cross equality and one count either side of each bound independently.

Each stock extraction reproduces 144 adapter returns, 3,780 finalizer returns and 729 predicate returns. The adapter exercises every return status 0–3, including first-axis short-circuit, and the predicate executes both return values across three positive rectangle shapes. The verifier checks exact original division operands, reached numerical entries, ordered writes, private record contents, restored SP and preserved registers. No enclosing caller, unindexed helper or tag is scored. E0630 mentions the adapter and rectangle predicate without assigning function grades. E2267 cites those starts only as a call owner and adjacent code range boundary respectively.

## Reproduction

Save both Python fences together in `PACKET`. Use assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9) and the corrected 58,144-function SQLite index. Both independent stock ILCE-6400 v2.00 ORIL extracts are 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership defaults to `92656712` and `7fc25853`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching full receipt SHA-256 `cff69a80471e9fee6faed8bbb04cf909eb26c76b51163a3dffec15bf8e371275`.

### verify.py

```python
"""Replay stock paired Q10 axes, endpoint finalization and rectangular bounds."""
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
ADAPTER, ENDPOINT, BOUNDS, LIMIT = 0x63cd28a2,0x63cd281e,0x63cd270c,0x2aa3ff
DATA,STACK,RET=(0x10000000+i*4096 for i in range(3))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((AXIS,0x6376776e),(SCALE,0x63cd270c),(PREP,SCALE),(MIN,0x63cd25fe),
      (DIV,0x635d9d7a),(BOUNDS,0x63cd278c),(0x63cd27c2,ADAPTER),
      (ADAPTER,0x63cd28ca))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert image[0x63767770-BASE:0x63767774-BASE]==pack("<I",LIMIT)
    return image


def record(src,dest,cap,half,step,frac,count=1,gain=1024,origin=17):
    row=bytearray(b"\xa5"*0x28)
    pack_into("<HHB",row,0,src,dest,cap)
    pack_into("<I",row,8,half)
    pack_into("<IB",row,0x20,step,frac)
    pack_into("<I",row,0x14,gain)
    pack_into("<H",row,0x18,origin)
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
        if pc in (ADAPTER,AXIS,SCALE,ENDPOINT,BOUNDS):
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
        vm.emu_start(entry|1,RET,count=1200)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==result
        assert self.divides==divides and self.visits==visits and self.writes==writes,(
            hex(entry),self.divides,self.visits,self.writes)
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


def endpoints(addr,dest,half,step,frac,count,gain,origin):
    phase=(gain//2-512)//2 if frac else 0
    span=gain*count//2-(256 if half else 512) if step else 0
    if not frac:
        span=span//1024*1024
    span+=phase
    first=origin+(4 if half else 2)*((gain*(((dest+1)//2)*count-1)+phase+1023)//1024)
    other=origin+1+(4 if half else 2)*((gain*((dest//2)*count-1)+span+1023)//1024)
    partial=first&0xffff
    return [(addr+0xc,4,phase),(addr+0x10,4,span)],[
        (addr+0x1a,2,partial),(addr+0x1c,2,max(first,other)&0xffff)]


def finalize(ctrl,records):
    # Records give address, destination extent, half-size selector, step,
    # fraction byte, chosen count, Q10 gain and local origin.
    first,second=records
    a,b=first[0],second[0]
    a_phase,a_ends=endpoints(*first)
    b_phase,b_ends=endpoints(*second)
    writes=a_phase+b_phase+a_ends+b_ends
    enabled,target,bias=ctrl
    h,v=0, (4-bias)&255
    writes.extend(((a+0x1f,1,h),(b+0x1f,1,v)))
    if enabled:
        need=first[5]*second[5]
        e=next((power for power in range(v,11) if 2**power>=need),max(v,11))
        if target-9<=e:
            if e>6:
                h=e-6
                writes.append((a+0x1f,1,h))
            v=(v+10-h-target+e)&255
            writes.append((b+0x1f,1,v))
    return (3 if h>4 or v>6 else 0),writes


def replay(image):
    vm=Replay(image)
    counts=Counter()
    digest=sha256()
    out,first,second=DATA,DATA+0x80,DATA+0xc0

    def capture(key,case,*args):
        digest.update(repr((key,case,vm.run(*args))).encode())
        counts[key]+=1

    axes=((2,0,0,0,1,1024,1),(3,1,1,1,1,1537,6),(127,0,2,0,3,1024,13),
          (128,1,2,255,5,2049,19),(27,0,3,1,32,3079,203),(32,1,1,0,32,2048,41))
    for a,b,ctrl in product(axes,axes,product((0,1,255),(0,4,9,10,13,20,255),(0,1,4,5,255))):
        result,writes=finalize(ctrl,((first,*a),(second,*b)))
        def built(axis):
            dest,half,step,frac,count,gain,origin=axis
            return record(640,dest,32,half,step,frac,count,gain,origin)
        rows={out:bytes(ctrl)+bytes(37),first:built(a),second:built(b)}
        capture(f"finalize_return_{result}",(a,b,ctrl),ENDPOINT,rows,(out,first,second),
                result,writes,[],[ENDPOINT])

    axes=((640,127,4,0,2,0),(1920,640,2,0,1,1),(1080,480,8,1,1,255),
          (10,80,4,0,2,1),(2729,1,1,0,2,1),(640,20,32,0,2,1))
    for a,b,ctrl in product(axes,axes,((0,0,0),(1,9,4),(1,255,3),(1,4,3))):
        rows={out:bytes(ctrl)+bytes(37),first:record(*a),second:record(*b)}
        writes,divides,visited,passed=[],[],[ADAPTER],[]
        for addr,fixture in ((first,a),(second,b)):
            result,wr,dv,gain=axis(*fixture)
            writes.extend((addr+off,n,v) for off,n,v in wr)
            divides.extend(dv)
            visited.extend((AXIS,SCALE) if gain is not None else (AXIS,))
            if result:
                break
            passed.append((addr,fixture[1],*fixture[3:],wr[0][2],gain,17))
        if len(passed)==2:
            result,new_writes=finalize(ctrl,passed)
            writes.extend(new_writes)
            visited.append(ENDPOINT)
        capture(f"adapter_return_{result}",(a,b,ctrl),ADAPTER,rows,(out,first,second),
                result,writes,divides,visited)

    for (x,y,w,h),deltas in product(((7,13,1,1),(15,83,640,480),(400,625,1024,800)),
                                  product((-1,0,1),repeat=5)):
        xe,ye=x+w-1,y+h-1
        start_x,x1,x2,start_y,y1=(ref+d for ref,d in zip((x,xe,xe,y,ye),deltas,strict=True))
        rect=pack("<4H",w,h,x,y)+bytes(32)
        a=bytes(0x18)+pack("<3H",start_x,x1,x2)+bytes(10)
        b=bytes(0x18)+pack("<3H",start_y,0,y1)+bytes(10)
        result=0 if start_x>=x and xe>=max(x1,x2) and start_y>=y and ye>=y1 else 4
        capture(f"bounds_return_{result}",(x,y,w,h,deltas),BOUNDS,{out:rect,first:a,second:b},
                (out,first,second),result,[],[],[BOUNDS])
    assert {"adapter_return_0","adapter_return_1","adapter_return_2","adapter_return_3",
            "finalize_return_0","finalize_return_3","bounds_return_0","bounds_return_4"}==set(counts)
    return dict(image=SHA,counts=counts,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the paired-axis adapter, axis endpoint finalizer and rectangle predicate."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ADAPTER,AXIS,BASE,BOUNDS,ENDPOINT,SHA,stock

ROWS={ADAPTER:40,ENDPOINT:132,BOUNDS:190}
EDGES={
    ADAPTER:((0x63767bf2,0x63767acc),(0x63767fd8,0x63767f18)),
    ENDPOINT:((0x63767a2e,0x63767774),),
    BOUNDS:((0x63767a44,0x63767774),(0x63767c1c,0x63767acc),(0x63767ff4,0x63767f18)),
}
E0630="docs/evidence/0630-rcraw-enable-test-smod-v2.md"
E2267="docs/evidence/2267-avcam-spatial-axis-ratio-selection.md"


def check(path,index,refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    assert op(0x63cd28c4)==("b.w",f"#{ENDPOINT:#x}")
    assert op(0x63cd28ac)==op(0x63cd28b4)==("bl",f"#{AXIS:#x}")
    for pc,target in ((0x63cd2828,0x63cd274a),(0x63cd282e,0x63cd274a),
                      (0x63cd2834,0x63cd27ca),(0x63cd283a,0x63cd27ca)):
        assert op(pc)==("bl",f"#{target:#x}")
    assert all(op(pc)[0]=="pop" for pc in (0x63cd2740,0x63cd2744,0x63cd2748))
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144 and sig["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,size in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
            sql="select site_va,caller_va,kind from call_edge where callee_va=? order by site_va"
            assert db.execute(sql,(entry,)).fetchall()==[(a,b,"bl") for a,b in EDGES[entry]]
            for pc,_ in EDGES[entry]:
                assert op(pc)==("bl",f"#{entry:#x}")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0) not in ROWS for row in map(json.loads,text.splitlines()))
        for va in ROWS:
            found=subprocess.run(["git","grep","-in",f"{va:x}",ref,"--","docs/evidence",
                                  "docs/map/sources","docs/avcam-map/shards"],capture_output=True,text=True)
            assert found.returncode in (0,1) and not found.stderr
            expected={ADAPTER:{E0630,E2267},BOUNDS:{E0630,E2267},ENDPOINT:set()}[va]
            for line in found.stdout.splitlines():
                _,p,_,body=line.split(":",3)
                assert p in expected
                if p==E0630:
                    assert "`0x63CD28A2`, `0x63CD270C`" in body
                elif va==ADAPTER:
                    assert "(0x63cd28ac,0x63cd28a2)" in body
                else:
                    assert "(SCALE,0x63cd270c)" in body
            if va!=ENDPOINT:
                assert any(E0630 in line for line in found.stdout.splitlines())
    print(json.dumps(dict(image=SHA,shard="S9R",entries={hex(a):n for a,n in ROWS.items()},refs=refs),
                     sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("92656712","7fc25853"))
```
