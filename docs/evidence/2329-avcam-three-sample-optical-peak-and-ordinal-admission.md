# E2329 — Three-sample optical peak selection and history ordinal admission

For prepared sample records, the optical routine at `0x637e0c44` estimates the peak position between three coordinates. After initializing the owner fields, it checks the requested history ordinal before reading the sample arrays. Rejection writes the incoming position back unchanged, clears both validity words and returns reason 6. Two original calls enter this routine, at `0x637e169a` and `0x637e570a`. E2239 identifies the separate fit called by another branch of this same owner.

## Three-point fit

On the measured path the mode is nonzero, the two sample arrays are disjoint, and the central index is 1, 2 or 3. The original code reads the unsigned low halfword of each four-byte array slot. Slots at index + 1, index and index − 1 supply the low, middle and high coordinates and their respective responses. The replay supplies strictly increasing, sometimes unequally spaced coordinates and verifies the six copied halfwords and both validity words.

For the polynomial `a·x² + b·x + c`, subtracting adjacent sample equations gives `a = (slope_high − slope_low) / (x_high − x_low)` and `b = slope_high − a·(x_middle + x_high)`. The independent oracle computes these coefficients as rational numbers. For the stored binary64 results, it also accounts for intermediate rounding in the firmware's calculation of `b`. The native code stores `a` at result +0x50 and `b` at +0x48. Selection only needs these two coefficients.

| Fitted shape | Selected position before the final clamp | Return reason |
| --- | --- | --- |
| Concave | Truncate the finite, signed-32-bit-representable vertex `−b/(2a)` toward zero and sign-extend its low halfword | 0 |
| Convex with nondecreasing responses | High coordinate | 1 for a zero direction byte, 2 otherwise |
| Convex with nonincreasing responses | Low coordinate | 2 for a zero direction byte, 1 otherwise |
| Convex with an interior low response | Incoming position | 5 |
| Straight, including a constant response | Incoming position | 7 |

The routine clamps the selected position to the first and last coordinates using signed comparisons. It sets bit 7 of the returned reason when the result equals either endpoint. For example, prepared coordinates 11, 18 and 27 with responses 41, 149 and 101 yield position 20. Replacing the responses with 149, 41 and 149 retains an incoming interior position with reason 5.

## History predicates

The optical getter at `0x637e4824` follows the original packaged pointer at `0x64531b00` to the history header. Header fields are private scalar fixtures at its original address. A tail branch connects the optical call to `0x63ce2750`. This predicate rejects zero capacity, then asks `0x63ce05b4` whether the low 32 bits of `last + 1 − oldest` are zero. For a nonempty history it tests the requested ordinal against both signed, inclusive endpoints. Direct calls exercise empty and singleton histories, both rejected sides and both signed extremes. The tests make no assumption about which wrapped ordinal states arise during normal camera operation.

| Start | Indexed bytes | Native scope | Grade |
| --- | ---: | --- | --- |
| `0x637e0c44` | 708 | Prepared-sample fit and rejected-history return | UNMAPPED → DECOMPILED |
| `0x63ce2750` | 262 | Ordinal predicate through both original returns in its first 42 bytes | UNMAPPED → SPEC_READY |
| `0x63ce05b4` | 38 | Modular empty test through its original return in the first 16 bytes | UNMAPPED → SPEC_READY |

Neither helper previously held a separate grade. Earlier code intervals use their starts as exclusive ends. The membership audit checks exact index ownership, incoming calls and the prior references on both merged and integration bases.

## Observations and scope

Each stock extraction reproduced 2,312 outer returns and 150 direct returns per predicate. Of the 2,304 fitted triples, 1,080 were concave, 864 were convex and 360 were straight. The other eight outer calls rejected the ordinal. The fitted cases included 744 fractional vertices, 120 where signed halfword narrowing changed the truncated vertex, and 648 final clamps. The verifier checks stored coefficient bits, data reads and ordered writes, untouched neighboring fields, preserved registers, stack balance and return status. The mode-zero history-based sample selection, missing arrays, repeated coordinates, calibration provenance and physical focus behavior remain open.

## Reproduction

Run both fences from the repository root with Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-entry index. Both independent stock ILCE-6400 v2.00 extractions contain the 16,674,456-byte ORIL image at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 16b3b364
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 16b3b364
```

Both receipts have SHA-256 `ec31da58545c85f87b837fe7c17d82c190ab9c389299b07879a46bce0cbbe46c`.

### verify.py

```python
"""Replay the prepared three-sample optical peak calculation and its ordinal test."""
from collections import Counter
from fractions import Fraction
from hashlib import sha256
from itertools import product
import json
import math
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FIT, ADMIT, EMPTY = 0x637e0c44, 0x63ce2750, 0x63ce05b4
MINIMUM, POINTER, HEADER = 0x63cdfb4e, 0x64531b00, 0x641fd778
CODE = ((FIT,0x637e0ce4),(0x637e0d7c,0x637e0efa),(0x637e4824,0x637e482c),
        (0x63cecbd4,0x63cecbd8),(0x63ce2746,0x63ce277a),(0x63ce05aa,0x63ce05c4),
        (0x63cecac0,0x63cecac8),(MINIMUM,0x63cdfb5a))
PAGE, STACK, STOP = 0x23960000, 0x23961000, 0x23963000
SP, MASK = STACK+0x800, (1<<32)-1
R = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
D = tuple(getattr(arm,f"UC_ARM_REG_D{i}") for i in range(8,16))

def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    word=lambda at:unpack_from("<I",image,at-BASE)[0]
    assert (0x637e482a+word(0x637e482c))&MASK==POINTER and word(POINTER)==HEADER
    return image

def word(value):
    return pack("<I",value&MASK)

def half(value):
    return pack("<H",value)

def i32(x):
    x &= MASK
    return x-(1<<32) if x>=1<<31 else x

def fit_oracle(xs,ys,prior,reverse):
    low,mid,high=xs
    yl,ym,yh=ys
    slope_lo=Fraction(ym-yl,mid-low)
    slope_hi=Fraction(yh-ym,high-mid)
    exact_a=(slope_hi-slope_lo)/(high-low)
    exact_b=slope_hi-exact_a*(mid+high)
    a=float(exact_a)
    # Round the multiply, subtract and divide individually, as in the binary64 path.
    b=((ym-yh)-a*(mid*mid-high*high))/(mid-high)
    assert math.isclose(b,float(exact_b),rel_tol=2e-12,abs_tol=2e-10)
    if a<0:
        raw=math.trunc(-0.5*(b/a)) & 0xffff
        position=raw-65536 if raw>=32768 else raw
        reason=0
    elif a==0:
        position,reason=prior,7
    elif yl<=ym<=yh:
        position,reason=high,2 if reverse else 1
    elif yl>=ym>=yh:
        position,reason=low,1 if reverse else 2
    else:
        position,reason=prior,5
    selected=max(low,min(high,position))
    return a,b,selected,reason|(0x80 if selected in (low,high) else 0),position

class Replay:
    def __init__(self,image):
        vm=self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        code_pages={pc&~4095 for lo,hi in CODE for pc in range(lo,hi,2)}
        for p in code_pages|{POINTER&~4095}:
            vm.mem_map(p,4096,5 if p in code_pages else 1)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        for p in (HEADER&~4095,PAGE,STACK):
            vm.mem_map(p,4096,3)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        self.writes=[]
        self.reads=[]
        self.calls=[]
        self.counts=Counter()
        self.trace=sha256()
        vm.hook_add(u.UC_HOOK_BLOCK,self.block)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.read)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)

    def block(self,vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),(hex(pc),size)
        if pc in (ADMIT,EMPTY,MINIMUM):
            self.calls.append(pc)

    def read(self,vm,kind,addr,size,value,_):
        if SP-176<=addr<addr+size<=SP+4:
            return
        if PAGE<=addr<addr+size<=PAGE+4096 or HEADER<=addr<addr+size<=HEADER+0x27:
            self.reads.append((addr,size))
            return
        assert size==4 and addr in (0x637e482c,POINTER,0x637e0f00),(hex(addr),size)

    def write(self,vm,kind,addr,size,value,_):
        if SP-176<=addr<addr+size<=SP:
            return
        assert PAGE<=addr<addr+size<=PAGE+4096
        self.writes.extend((addr+i,(value>>(8*i))&255) for i in range(size))

    def run(self,entry,args,page,header,stack_arg,expected,ops,reads,calls):
        vm=self.vm
        vm.mem_write(PAGE,bytes(page))
        vm.mem_write(HEADER,bytes(header))
        vm.mem_write(STACK,bytes([0xcc])*4096)
        vm.mem_write(SP,word(stack_arg))
        for i,reg in enumerate(R):
            vm.reg_write(reg,0x71330000+i)
        for reg,value in zip(R,args):
            vm.reg_write(reg,value&MASK)
        for i,reg in enumerate(D):
            vm.reg_write(reg,0x404113ab00000000+i)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        self.writes.clear()
        self.reads.clear()
        self.calls.clear()
        vm.emu_start(entry|1,STOP,count=900)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==expected&MASK,(hex(entry),vm.reg_read(R[0]),expected)
        assert all(vm.reg_read(R[i])==0x71330000+i for i in range(4,12))
        assert all(vm.reg_read(reg)==0x404113ab00000000+i for i,reg in enumerate(D))
        ordered=[]
        for addr,data in ops:
            page[addr-PAGE:addr-PAGE+len(data)]=data
            ordered.extend((addr+i,x) for i,x in enumerate(data))
        assert self.writes==ordered, (len(self.writes),len(ordered),next(((hex(x[0]),x[1],hex(y[0]),y[1]) for x,y in zip(self.writes,ordered) if x!=y),None))
        assert self.reads==reads,(self.reads,reads)
        assert self.calls==calls,(self.calls,calls)
        assert bytes(vm.mem_read(PAGE,4096))==page and bytes(vm.mem_read(HEADER,len(header)))==header
        assert bytes(vm.mem_read(SP-224,32))==bytes([0xcc])*32
        assert bytes(vm.mem_read(SP,36))==word(stack_arg)+bytes([0xcc])*32
        self.counts[hex(entry)]+=1
        self.trace.update(pack("<4I",entry,expected&MASK,len(ops),len(calls)))
        for addr,data in ops:
            self.trace.update(word(addr-PAGE)+data)

def history(capacity,oldest,last,direction):
    header=bytearray([0xa7])*0x28
    for off,value in ((8,capacity),(16,oldest),(20,last)):
        pack_into("<I",header,off,value&MASK)
    header[0x26]=direction
    return header

def header_check(capacity,oldest,last,ordinal):
    empty=(last-oldest+1)&MASK==0
    reads=[(HEADER+8,4)]
    if capacity:
        reads += [(HEADER+20,4),(HEADER+16,4)]
        if not empty:
            reads.append((HEADER+16,4))
            if i32(ordinal)>=i32(oldest):
                reads.append((HEADER+20,4))
    accepted=bool(capacity and not empty and i32(oldest)<=i32(ordinal)<=i32(last))
    return int(accepted),reads,[ADMIT,EMPTY] if capacity else [ADMIT]

def verify(image):
    replay=Replay(image)
    stats=Counter()
    page_init=bytes((i*31+13)&255 for i in range(4096))
    for oldest,last in ((0,-1),(0,0),(3,4),(18,21),(-4,-1),(-3,4),
                        (0x7ffffffe,0x7fffffff),(0x80000000,0x80000001),
                        (0x80000000,0x7fffffff),(0x7ffffffd,0x80000002)):
        for cap,ordinal in product((0,1,60),(oldest-1,oldest,last,last+1,0)):
            header=history(cap,oldest,last,0)
            accepted,reads,calls=header_check(cap,oldest,last,ordinal)
            replay.run(ADMIT,(HEADER,ordinal),bytearray(page_init),header,0,accepted,[],reads,calls)
            empty=int(((last-oldest+1)&MASK)==0)
            replay.run(EMPTY,(HEADER,),bytearray(page_init),header,0,empty,[],
                       [(HEADER+20,4),(HEADER+16,4)],[EMPTY])
    for layout in (0,1):
        owner,source,output,xbase,ybase=[PAGE+o+layout*32 for o in (0x40,0x160,0x280,0x400,0x500)]
        for xs in ((10,16,22),(11,18,27),(88,89,96),(123,164,205),(17004,17033,17068),(32754,32766,32794)):
            shapes=list(product((41,101,149),repeat=3))
            shapes+=[(400,401,398),(335,307,200),(1000,800,400),
                     tuple(10000+2*(x-xs[0]) for x in xs),tuple(50000-2*(x-xs[0]) for x in xs)]
            for n,(ys,idx,direction) in enumerate(product(shapes,(1,2,3),(0,3))):
                seed=(xs[0]-2,xs[0],xs[1],xs[2]+5)[n%4]
                header=history(60,4,9,direction)
                page=bytearray(page_init)
                pack_into("<I",page,output-PAGE+4,7)
                pack_into("<I",page,output-PAGE+16,seed)
                pack_into("<2I",page,source-PAGE+0x1c,xbase,ybase)
                page[source-PAGE+0x24]=idx
                # The stock code reads index+1, index, index-1, keeping each low halfword.
                positions=[idx+1,idx,idx-1]
                for pos,x,y in zip(positions,xs,ys):
                    pack_into("<H",page,xbase-PAGE+4*pos,x)
                    pack_into("<H",page,ybase-PAGE+4*pos,y)
                a,b,result,status,raw=fit_oracle(xs,ys,seed,direction)
                writes=[(owner+12,word(0)),(owner+16,b"\x01")]
                geometry=((2,xs[1]),(0,xs[0]),(6,ys[0]),(8,ys[1]),(4,xs[2]),(10,ys[2]))
                writes += [(owner+off,half(val)) for off,val in geometry]
                writes += [(output+96,word(0)),(output+64,bytes(8)),(output+88,bytes(8)),
                           (output+100,word(1)),(output+80,pack("<d",a)),(output+72,pack("<d",b)),
                           (owner+12,word(16)),(output+104,word(16)),(output+16,word(result))]
                _,guard,calls=header_check(60,4,9,7)
                reads=[(output+16,4),(output+4,4)]+guard
                reads += [(source+0x1c,4),(source+0x24,1),(source+0x20,4),
                          (xbase+4*(idx+1),2),(ybase+4*(idx+1),2),(xbase+4*idx,2),
                          (ybase+4*idx,2),(xbase+4*(idx-1),2),(ybase+4*(idx-1),2),(owner+16,1)]
                if a>0 and (ys[0]<=ys[1]<=ys[2] or ys[0]>=ys[1]>=ys[2]):
                    reads.append((HEADER+0x26,1))
                replay.run(FIT,(owner,1+n%7,source,73),page,header,output,status,writes,reads,calls+[MINIMUM])
                stats["concave" if a<0 else "convex" if a>0 else "straight"]+=1
                stats[f"reason_{status&127}"]+=1
                if a<0:
                    vertex=-0.5*(b/a)
                    stats["fractional_vertex"]+=int(vertex!=math.trunc(vertex))
                    stats["signed_halfword_narrowing_changed_vertex"]+=int(raw!=math.trunc(vertex))
                stats["clamped"]+=int(raw!=result)
                stats["endpoint_flag"]+=int(status>=128)
        for cap,oldest,last,ordinal in ((0,4,9,5),(60,4,3,4),(60,4,9,3),(60,4,9,10)):
            seed=123+ordinal
            header=history(cap,oldest,last,0)
            page=bytearray(page_init)
            pack_into("<I",page,output-PAGE+16,seed)
            pack_into("<I",page,output-PAGE+4,ordinal)
            allowed,reads,calls=header_check(cap,oldest,last,ordinal)
            assert not allowed
            writes=[(owner+12,word(0)),(owner+16,b"\x01"),(owner+12,word(0)),
                    (output+104,word(0)),(output+16,word(seed))]
            replay.run(FIT,(owner,1,source,73),page,header,output,6,writes,
                       [(output+16,4),(output+4,4)]+reads,calls)
            stats["admission_rejected"]+=1
    return {"image":SHA,"unicorn":u.__version__,"returns":dict(sorted(replay.counts.items())),
            "cases":dict(sorted(stats.items())),"trace_sha256":replay.trace.hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Verify the three optical rows, actual call chain and prior-credit provenance."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,FIT,ADMIT,EMPTY,MINIMUM,POINTER,HEADER,SHA,stock

REFS=("edd7be1f","16b3b364")
ROWS={FIT:708,ADMIT:262,EMPTY:38}
INCOMING={
    FIT:((0x637e169a,0x637e153c),(0x637e570a,0x637e53d8)),
    ADMIT:((0x63cf38e0,0x63cf389a),(0x63cf521e,0x63cf5204)),
    EMPTY:((0x63ce275e,ADMIT),(0x63ce40aa,0x63ce40a6),
           (0x63cf38b0,0x63cf389a),(0x63cf5bf0,0x63cf5bdc),(0x63cfab98,0x63cfab8c)),
}
EDGES=((0x637e0c6a,FIT,0x637e4824),(0x637e0c78,FIT,0x63cecbd4),
       (0x637e0c84,FIT,0x63cecac0),(0x637e0c8a,FIT,0x63cecac0),
       (0x637e0c90,FIT,0x63cecac0),(0x637e0d5c,FIT,0x637e0a4c),
       (0x637e0ec0,FIT,MINIMUM),(0x63ce2756,ADMIT,0x63ce2746),
       (0x63ce275e,ADMIT,EMPTY),(0x63ce05b6,EMPTY,0x63ce05aa))
EXCLUSIVE={
    "2276-avcam-optical-fit-sample-buffers.md",
    "2277-avcam-optical-two-pass-quadratic-fit.md",
    "2325-avcam-optical-sample-history-rollover.md",
}
OLD_FIT="2239-avcam-optical-fit-caller-span-and-second-vertex.md"
SHARD="docs/avcam-map/shards/S9R_residue.json"

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    for entry,edges in INCOMING.items():
        for site,_ in edges:
            assert op(site)==("bl",f"#{entry:#x}")
    for site,_,target in EDGES:
        assert op(site)==("bl",f"#{target:#x}")
    assert op(0x63cecbd4)==("b.w",f"#{ADMIT:#x}")
    assert op(0x637e4824)==("ldr","r0, [pc, #4]")
    assert op(0x637e4826)==("add","r0, pc")
    assert op(0x637e4828)==("ldr","r0, [r0]")
    assert op(0x637e482a)==("bx","lr")
    word=lambda at:unpack_from("<I",image,at-BASE)[0]
    assert (0x637e482a+word(0x637e482c))&0xffffffff==POINTER
    assert word(POINTER)==HEADER
    assert op(0x63ce2774)==op(0x63ce2778)==("pop","{r3, r4, r5, pc}")
    assert op(0x63ce05c2)==("pop","{r3, pc}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(s),s)
        for entry,extent in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchone()==(extent,"code","prologue")
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(entry,)).fetchall()==[
                (site,owner,"bl") for site,owner in INCOMING[entry]]
        for site,owner,target in EDGES:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchone()==(owner,target,"bl")
    audited={}
    for ref in refs:
        has_rollover_record=bool(git("ls-tree",ref,"--","docs/evidence/2325-avcam-optical-sample-history-rollover.md").strip())
        for ledger in ("leaf-functions","setting-functions"):
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in
                       git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines())
        mentions={}
        for entry in ROWS:
            result=subprocess.run(("git","grep","-in",f"{entry:x}",ref,"--","docs/evidence",
                                    "docs/avcam-map","docs/map/sources"),capture_output=True,text=True)
            assert result.returncode==0 and not result.stderr
            found={}
            for line in result.stdout.splitlines():
                _,path,_,value=line.split(":",3)
                found.setdefault(path,[]).append(value)
            if entry==FIT:
                path=f"docs/evidence/{OLD_FIT}"
                assert set(found)=={path,SHARD}
                assert len(found[path])==1 and "(0x637e0d5c,0x637e0c44,OWNER)" in found[path][0]
                assert len(found[SHARD])==1 and "Not an MMIO page:" in found[SHARD][0]
            else:
                assert all(path.startswith("docs/evidence/") and Path(path).name in EXCLUSIVE for path in found)
                ids={Path(path).name[:4] for path in found}
                assert ids==({"2276","2277","2325"} if has_rollover_record else {"2276","2277"})
                edge="(0x63ce2742,0x63ce2750)" if entry==ADMIT else "(0x63ce05aa,0x63ce05b4)"
                assert all(len(lines)==1 and edge in lines[0].replace(" ","") for lines in found.values())
            mentions[hex(entry)]=sorted(found)
        audited[ref]=mentions
    return dict(image=SHA,rows={hex(a):n for a,n in ROWS.items()},incoming=9,
                authenticated_calls=len(EDGES),singleton=hex(HEADER),prior_mentions=audited)

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
