# E2325 — Optical sample history rollover and independent coordinate and response updates

The optical fit stores a signed coordinate and the binary64 reciprocal of its score in parallel 60-slot histories. E2276 verified the first eight appends to freshly initialized histories. This replay continues through 185 consecutive samples on each of two private layouts. After every append, the oracle checks the retained coordinate and reciprocal for each of the last 60 ordinals against the input sequence. E2277 verifies their later use in the optical fit.

| Original entry | Indexed bytes | What the native call establishes | Previous grade |
| --- | ---: | --- | --- |
| `0x63cecb68`, `0x63cecb8a` | 34, 36 | Initialize 60 four-byte or eight-byte slots and bind the original index selector | DECOMPILED |
| `0x63cecfe4` | 160 | Append the coordinate and reciprocal in order, returning the second writer's status | DECOMPILED |
| `0x63ce69ea`, `0x63cecfbe` | 34, 38 | Advance one history and conditionally write one word or one word pair | DECOMPILED |
| `0x63ce6996`, `0x63cecf6a` | 84, 84 | Test admission and update the selected first and last slot pointers at strides four and eight | UNMAPPED |
| `0x63ce402c`, `0x63ce4040` | 20, 44 | Compare the unsigned count with capacity and advance the three ordinal fields | UNMAPPED |

## Rollover and selection

The fresh pair has initial oldest ordinal zero and most recent ordinal −1. Each accepted append increments the most recent ordinal and the separate limit word. The oldest ordinal first advances when the incoming count reaches 60. Ordinary sample 61 therefore replaces slot zero and retains the previous 59 samples. The original paired constructor always passes selector zero. This selects the packaged accessor that reduces each biased unsigned index modulo 60. The complete paired runs check two full wraps and the first five samples of the fourth pass.

Direct calls to the two original constructors distinguish a second packaged selector. Exactly one selects bitwise AND with 59. Values zero, two and 255 select unsigned modulo 60. Both accessors first receive the low word of the ordinal plus the header bias. In the direct tests the bias is five. In 476 observed calls the AND result differs from reduction modulo 60. The paired camera caller demonstrates selector zero. The other selector is a direct numerical control.

## Admission and result

The count helper compares the low word of `last + 1 − oldest` against capacity as unsigned. On a full history, the update helper increments the oldest ordinal first. It then increments the limit and the most recent ordinal independently, returning the full flag. Unequal limit and last values distinguish these two updates. Both advance routines refuse a missing backing array, zero capacity, or a signed limit below the signed most recent ordinal. On admission, the code resolves the oldest and most recent slots independently and stores their addresses at header +0x24 and +0x28.

The single-history writers write the sample only when the returned ordinal differs from the all-ones sentinel. Four direct controls demonstrate that an accepted metadata advance to that ordinal can leave the payload unchanged. Another 32 controls distinguish the signed admission comparison from an unsigned comparison. These are initialized numerical fixtures. Production of such ordinal values during camera use remains open.

The paired append attempts the coordinate writer, performs the original signed-to-binary64 conversion and divides 1.0 by the score, then attempts the reciprocal writer. With the tested default floating-point control setting, a zero score yields positive infinity. Rejection by either lane leaves that lane unchanged in the ordinary missing-backing cases. Four cases isolate the two mixed outcomes. The returned ordinal or sentinel comes from the second writer.

Each extraction reproduced 2,084 complete native returns, including 378 paired appends. There were 250 sequential paired appends after a history first filled and 42 sequential zero-score cases. All nine graded entries ran from their original starts through their own return or original tail call. The verifier checks ordered writes as bytes, full backing and header pages, selector operands and stock pointer-slot reads, callee-saved registers, restored SP and outer stack canaries. Input arrays are private, stable and disjoint. E2276's paired initializer is a control and retains its existing SPEC_READY credit.

All nine entries reach SPEC_READY for the stated local contracts. The fixed index includes additional instructions beyond several genuine returns. Only the listed exact entries receive credit. Membership confirms E2276's original five DECOMPILED and one SPEC_READY additions in commit `3921f3f8`. The helper addresses that appeared as executed dependencies or code ranges in E2276 and E2277 had no separate grade.

## Reproduction

Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-entry SQLite index. Save the two Python fences under `PACKET`. Both original ILCE-6400 v2.00 extractions have 16,674,456 bytes at `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f be47574b
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f be47574b
```

Both receipts have SHA-256 `0e1e83e98c7957ea5a9db398259045adf02f3a78c931c3ae0e81b70819dd0da7`.

### verify.py

```python
"""Replay the bounded word and reciprocal histories used by the optical fit."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INIT4, INIT8, INIT_PAIR = 0x63cecb68, 0x63cecb8a, 0x63cecbae
ADV4, ADV8, PUT4, PUT8, PAIR = 0x63ce6996, 0x63cecf6a, 0x63ce69ea, 0x63cecfbe, 0x63cecfe4
FULL, STEP = 0x63ce402c, 0x63ce4040
MOD, BITMASK = 0x63ce3c28, 0x63ce3c3a
SLOTS = {MOD:0x645a7868, BITMASK:0x645a62b4}
CODE = ((0x63cecb68,0x63cecbd0),(0x63ce3f64,0x63ce3f7e),(0x637a7454,0x637a7488),
        (MOD,0x63ce3c40),(0x635d9b28,0x635d9d7a),(0x635d9d84,0x635d9d9e),
        (0x63ce6944,0x63ce6950),(ADV4,0x63ce6a0c),(0x63cecf5e,0x63ced01e),
        (0x63ce2742,0x63ce2750),(FULL,0x63ce405e),(0x63ce4098,0x63ce40a6),
        (0x63ce05aa,0x63ce05b4),(0x63ce05c4,0x63ce05ca))
MASK = (1<<32)-1
PAGE, STACK, STOP = 0x273a0000, 0x273a1000, 0x273a3000
SP, INPUT = STACK+0x800, PAGE+0x700
R = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))

def stock(path):
    b=Path(path).read_bytes()
    assert __debug__ and len(b)==16_674_456 and sha256(b).hexdigest()==SHA
    for target,slot in SLOTS.items():
        assert unpack_from("<I",b,slot-BASE)==(target|1,)
    return b

class Replay:
    def __init__(self,image):
        vm=self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        pages={p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
        for p in pages|{s&~4095 for s in SLOTS.values()}:
            vm.mem_map(p,4096,5 if p in pages else 1)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        for p in (PAGE,STACK):
            vm.mem_map(p,4096,3)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        self.counts=Counter()
        self.trace=sha256()
        self.writes=[]
        self.selectors=[]
        self.slots=[]
        vm.hook_add(u.UC_HOOK_BLOCK,self.block)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.read)

    def block(self,vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),(hex(pc),size)
        if pc in SLOTS:
            self.selectors.append((pc,vm.reg_read(R[0]),vm.reg_read(R[1])))

    def write(self,vm,kind,at,size,value,_):
        if SP-160<=at<at+size<=SP:
            return
        assert PAGE<=at<at+size<=PAGE+4096
        self.writes.extend((at+i,(value>>(8*i))&255) for i in range(size))

    def read(self,vm,kind,at,size,value,_):
        if PAGE<=at<at+size<=PAGE+4096 or SP-160<=at<at+size<=SP:
            return
        assert at in (*SLOTS.values(),0x637a7488,0x637a748c,0x637a7490) and size==4
        if at in SLOTS.values():
            self.slots.append(at)

    def reset(self,salt):
        self.page=bytearray(((i*23+salt)&255) for i in range(4096))
        self.vm.mem_write(PAGE,bytes(self.page))

    def field(self,header,offset):
        return unpack_from("<I",self.page,header+offset-PAGE)[0]

    def supply(self,at,data):
        self.page[at-PAGE:at-PAGE+len(data)]=data
        self.vm.mem_write(at,data)

    def run(self,entry,args,result,writes,selectors=(),slots=()):
        vm=self.vm
        before=bytes(self.page)
        assert bytes(vm.mem_read(PAGE,4096))==before
        expected=[]
        for at,data in writes:
            assert PAGE<=at<at+len(data)<=PAGE+4096
            self.page[at-PAGE:at-PAGE+len(data)]=data
            expected.extend((at+i,x) for i,x in enumerate(data))
        self.writes.clear()
        self.selectors.clear()
        self.slots.clear()
        for i,reg in enumerate(R):
            vm.reg_write(reg,0x65110000+i)
        for reg,value in zip(R,args):
            vm.reg_write(reg,value&MASK)
        vm.mem_write(STACK,bytes([0xc3])*4096)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.emu_start(entry|1,STOP,count=1200)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==result&MASK,(hex(entry),vm.reg_read(R[0]),result)
        assert all(vm.reg_read(R[i])==0x65110000+i for i in range(4,12))
        assert bytes(vm.mem_read(SP-192,32))==bytes([0xc3])*32
        assert bytes(vm.mem_read(SP,32))==bytes([0xc3])*32
        assert self.slots==list(slots) and self.selectors==list(selectors)
        assert self.writes==expected,(hex(entry),self.writes[:12],expected[:12])
        assert bytes(vm.mem_read(PAGE,4096))==self.page
        self.counts[hex(entry)]+=1
        self.trace.update(pack("<4I",entry,result&MASK,len(writes),len(selectors)))
        for at,data in writes:
            self.trace.update(pack("<I",at-PAGE)+data)
        for selector in selectors:
            self.trace.update(pack("<3I",*selector))

def word(value):
    return pack("<I",value&MASK)

def ctor(header,backing,stride,selector):
    target=BITMASK if selector==1 else MOD
    fields=[(8,0),(12,0),(16,0),(20,-1),(24,-1),(8,60),(0,0x7fffffff-60),
            (4,59 if selector==1 else 60),(28,target|1),(32,backing),
            (36,backing),(40,backing+59*stride)]
    return [(header+off,word(v)) for off,v in fields],SLOTS[target]

def signed(value):
    return value-(1<<32) if value&(1<<31) else value

def advance(replay,header,stride,payload=None):
    get=lambda off: replay.field(header,off)
    backing,capacity=get(32),get(8)
    first,last,limit=get(16),get(20),get(24)
    if not backing or not capacity or signed(limit)<signed(last):
        return MASK,[],[]
    size=(last+1-first)&MASK
    oldest=(first+int(size>=capacity))&MASK
    ordinal=(last+1)&MASK
    fields=([(16,oldest)] if oldest!=first else [])+[(24,limit+1),(20,ordinal)]
    target=get(28)&~1
    parameter=get(4)
    assert target in SLOTS and capacity==60
    indices=[(n+get(12))&MASK for n in (oldest,ordinal)]
    selected=[(x%parameter if target==MOD else x&parameter) for x in indices]
    pointers=[backing+stride*i for i in selected]
    fields.extend(zip((36,40),pointers))
    writes=[(header+offset,word(value)) for offset,value in fields]
    if payload is not None and ordinal!=MASK:
        assert len(payload)==stride
        writes.append((pointers[1],payload))
    return ordinal,writes,[(target,i,parameter) for i in indices]

def reciprocal(sample):
    return pack("<d",1.0/sample if sample else float("inf"))

def verify(image):
    replay=Replay(image)
    stats=Counter()
    scores=(3,-7,0,1,-1,2**31-1,-2**31,19,-311)
    for shift in (0,0x100):
        ctx=PAGE+shift
        whead,dhead=ctx+0x2d0,ctx+0x2fc
        a,b=ctor(whead,ctx,4,0)
        c,d=ctor(dhead,ctx+0xf0,8,0)
        replay.reset(shift+91)
        replay.run(INIT_PAIR,(ctx,),dhead,a+c+[(ctx+0x328,b"\x00")],slots=(b,d))
        history=[]
        for i in range(185):
            coordinate=(i*1234567 if i%3 else -i*29501)&MASK
            score=scores[i%len(scores)]
            left=word(coordinate)
            right=reciprocal(score)
            _,wa,sa=advance(replay,whead,4,left)
            result,wb,sb=advance(replay,dhead,8,right)
            replay.run(PAIR,(ctx,coordinate,score),result,wa+wb,sa+sb)
            history.append((left,right))
            for k,(x,y) in enumerate(history[-60:],max(0,i-59)):
                pos=k%60
                assert replay.page[ctx-PAGE+4*pos:ctx-PAGE+4*pos+4]==x
                at=ctx-PAGE+0xf0+8*pos
                assert replay.page[at:at+8]==y
            stats["pair_after_first_full"]+=int(i>=60)
            stats["zero_scores"]+=int(score==0)
        for unavailable4,unavailable8 in product((False,True),repeat=2):
            for h,backing,bad in ((whead,ctx,unavailable4),(dhead,ctx+0xf0,unavailable8)):
                replay.supply(h+32,word(0 if bad else backing))
            result4,wa,sa=advance(replay,whead,4,word(793))
            result8,wb,sb=advance(replay,dhead,8,reciprocal(-11))
            replay.run(PAIR,(ctx,793,-11),result8,wa+wb,sa+sb)
            stats["mixed_pair"]+=int((result4==MASK)!=(result8==MASK))
    for stride,select in product((4,8),(0,1,2,255)):
        replay.reset(stride+select)
        header,backing=PAGE+0x600,PAGE+0x100
        init,adv,put=(INIT4,ADV4,PUT4) if stride==4 else (INIT8,ADV8,PUT8)
        stores,slot=ctor(header,backing,stride,select)
        replay.run(init,(header,backing,select),header,stores,slots=(slot,))
        replay.supply(header+12,word(5))
        for i in range(147):
            payload=word(0x97e8*i) if stride==4 else reciprocal(scores[i%len(scores)])
            replay.supply(INPUT,payload)
            writing=i%3!=1
            result,writes,calls=advance(replay,header,stride,payload if writing else None)
            replay.run(put if writing else adv,(header,INPUT),result,writes,calls)
            stats["mask_differs_from_modulo"]+=sum(pc==BITMASK and (x&k)!=x%60 for pc,x,k in calls)
        for rejection in ("no_backing","zero_capacity","limit_behind"):
            replay.supply(header+32,word(0 if rejection=="no_backing" else backing))
            replay.supply(header+8,word(0 if rejection=="zero_capacity" else 60))
            replay.supply(header+24,word(replay.field(header,20)-int(rejection=="limit_behind")))
            replay.run(adv,(header,),MASK,[])
            replay.run(put,(header,INPUT),MASK,[])
            stats[rejection]+=2
    # These are local ordinal controls on initialized arrays. All selected slots stay in range.
    controls=((MASK-1,MASK-1),(MASK,0),(0,MASK),(0x7fffffff,0x80000000),
              (0x80000000,0x7fffffff),(41,42),(0x7fffffff,0x7fffffff))
    for stride,select,(last,limit),put_sample in product((4,8),(0,1),controls,(False,True)):
        replay.reset(stride+select+19)
        header,backing=PAGE+0x600,PAGE+0x100
        init,adv,put=(INIT4,ADV4,PUT4) if stride==4 else (INIT8,ADV8,PUT8)
        writes,slot=ctor(header,backing,stride,select)
        replay.run(init,(header,backing,select),header,writes,slots=(slot,))
        for offset,value in ((12,3),(16,(last-59)&MASK),(20,last),(24,limit)):
            replay.supply(header+offset,word(value))
        sample=word(0x01234567) if stride==4 else reciprocal(13)
        replay.supply(INPUT,sample)
        value,writes,calls=advance(replay,header,stride,sample if put_sample else None)
        replay.run(put if put_sample else adv,(header,INPUT),value,writes,calls)
        if (limit>=last)!=(signed(limit)>=signed(last)):
            stats["signed_guard_distinctions"]+=1
        if put_sample and value==MASK and writes:
            assert len(writes)==5
            stats["advanced_sentinel_without_payload"]+=1
    for capacity,oldest,count,gap in product((1,3,60),(0,5,31),(0,1,2,3,58,59,60,61,73,1<<31),(0,3)):
        replay.reset(17+count)
        h=PAGE+0x600
        last=(oldest+count-1)&MASK
        limit=(last+gap)&MASK
        for off,value in ((8,capacity),(16,oldest),(20,last),(24,limit)):
            replay.supply(h+off,word(value))
        full=int(count>=capacity)
        replay.run(FULL,(h,),full,[])
        updates=([(h+16,word(oldest+1))] if full else [])+[(h+24,word(limit+1)),(h+20,word(last+1))]
        replay.run(STEP,(h,),full,updates)
    return {"firmware_sha256":SHA,"native_returns":sum(replay.counts.values()),
            "entry_counts":dict(sorted(replay.counts.items())),"checks":dict(sorted(stats.items())),
            "trace_sha256":replay.trace.hexdigest(),"unicorn":u.__version__}

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Verify the indexed optical routines, packaged selectors, and E2276 credit."""
from pathlib import Path
import json
import sqlite3
import subprocess
import sys
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,ADV4,ADV8,FULL,STEP,PUT4,PUT8,INIT4,INIT8,INIT_PAIR,PAIR,SLOTS,BITMASK,MOD,stock

REFS = ("edd7be1f","be47574b")
ORIGIN = "3921f3f889f6a379de2052f68f7b80c3c0b92bbc"
SHARD = "docs/avcam-map/shards/S9R_residue.json"
E2276 = "docs/evidence/2276-avcam-optical-fit-sample-buffers.md"
E2277 = "docs/evidence/2277-avcam-optical-two-pass-quadratic-fit.md"
SIZES = {INIT4:34,INIT8:36,PAIR:160,PUT4:34,PUT8:38,ADV4:84,ADV8:84,FULL:20,STEP:44}
EXISTING = {INIT4,INIT8,PAIR,PUT4,PUT8}

def git(*args):
    return subprocess.check_output(["git",*args],text=True).strip()

def counts(ref):
    return json.loads(git("show",f"{ref}:{SHARD}"))["functions"]

def check(image,index,refs):
    dis=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=dis.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic,i.op_str
    edges=((0x637e0ac6,INIT_PAIR),(0x637e0b04,PAIR),(0x63cecff8,PUT4),(0x63ced016,PUT8),
           (0x63ce69f0,ADV4),(0x63cecfc4,ADV8),(0x63ce69b0,STEP),(0x63cecf84,STEP),
           (0x63ce4044,FULL),(0x63cecb70,0x63ce3f64),(0x63cecb92,0x63ce3f64))
    for pc,target in edges:
        assert op(pc)==("bl",f"#{target:#x}")
    for wrap,target in ((0x63cecb80,INIT4),(0x63cecba4,INIT8)):
        assert op(wrap+2)==("movs","r2, #0")
        assert op(wrap+4)==("b.w",f"#{target:#x}")
    pic=(0x637a745c+unpack_from("<I",image,0x637a7488-BASE)[0])&0xffffffff
    for offset,target in ((0x637a748c,BITMASK),(0x637a7490,MOD)):
        assert (pic+unpack_from("<I",image,offset-BASE)[0])&0xffffffff==SLOTS[target]
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert len(signals["functions"])==58144 and signals["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in SIZES.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchone()==(size,"code","prologue")
        for pc,target in edges:
            assert db.execute("select callee_va,kind from call_edge where site_va=?",(pc,)).fetchone()==(target,"bl")
    before,after=counts(ORIGIN+"^"),counts(ORIGIN)
    for field,delta in (("total",0),("located",0),("unmapped",-6),("decompiled",5),("spec_ready",1)):
        assert after[field]-before[field]==delta
    previous=git("show",f"{ORIGIN}:{E2276}")
    grade=next(line for line in previous.splitlines() if line.startswith("The fixed index assigns all six"))
    assert {v for v in SIZES if hex(v) in grade}==EXISTING
    assert hex(INIT_PAIR) in grade and grade.count("DECOMPILED")==2
    for ref in refs:
        rev=git("rev-parse",ref)
        git("merge-base","--is-ancestor",ORIGIN,rev)
        assert git("show",f"{rev}:{E2276}")==previous
        for ledger in ("leaf-functions","setting-functions"):
            vals=git("show",f"{rev}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(v)["va"]),0) not in SIZES for v in vals)
        for va in SIZES:
            res=subprocess.run(["git","grep","-il",f"{va:08x}",rev,"--","docs/evidence","docs/avcam-map","docs/map/sources"],text=True,capture_output=True)
            assert res.returncode in (0,1) and not res.stderr
            expected=set() if va==STEP else {E2276}
            if va in (INIT4,PAIR,ADV4,FULL):
                expected.add(E2277)
            assert {l.split(":",1)[1] for l in res.stdout.splitlines()}==expected
        assert "this record awards no credit to those routines" in git("show",f"{rev}:{E2277}")
    return {"firmware":SHA,"sizes":{hex(v):n for v,n in SIZES.items()},"already_decompiled":sorted(map(hex,EXISTING)),"refs":list(refs)}

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
