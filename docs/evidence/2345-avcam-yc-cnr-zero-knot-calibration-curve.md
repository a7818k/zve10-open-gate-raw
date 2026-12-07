# E2345 — YC CNR zero-knot calibration curve

The packaged ILCE-6400 v2.00 image contains the S9R helper
`0x63d43ffc`, a 304-byte corrected index row. Its native body
ends at the two-byte POP at `0x63d44122`. Two original BLs at
`0x63977952` and `0x6397b100` resolve this entry. The first belongs
to the YC CalcCnr owner `0x63977750` documented in
[E1988](1988-avcam-chroma-gain-and-capture-interpolation.md) and
[E2341](2341-avcam-yc-cnr-square-root-coefficient-scaling.md). The
second is in `0x6397aef8`. This record adds one
`UNMAPPED → SPEC_READY` function for the monotonic local curve
contract.

## Native numerical contract

The helper accepts an unsigned halfword-position zero knot in r0,
four unsigned halfword knots at r1, four signed halfword values at
r2, and an unsigned halfword-position query in r3. Inputs are aligned
private records holding four readable pairs, with monotonic knot
order. The zero knot and lookup query are independent.

If knot 0 is strictly below knot 1, insert the pair (zero knot, 0)
before the first existing knot strictly above the zero knot.
Otherwise insert it before the first existing knot strictly below
the zero knot. If the applicable search never finds such a knot,
duplicate the fourth pair as the fifth. This rule also explains
leading equality and equal-knot insertion priority. The resulting
five-pair arrays reside on the original private stack.

The original initializer and E1840 bracket code run in the replay.
The bracket independently compares its first and last generated knots
to choose the search direction. It counts knots at most the query
when ascending and knots strictly above the query when descending.
Index zero selects the first value and index five selects the last.
For interior indices, label the bracketing values `lo` and `hi` by
increasing knot position, even on descending curves. Let
`den = knot_hi - knot_lo`, `num = query - knot_lo` and
`delta = value_hi - value_lo`. The stock interpolation computes

```text
bias = floor(den/2) if delta >= 0 else -floor(den/2)
top = signed32(num*delta + bias)
coefficient = signed16(value_lo + trunc_toward_zero(top / den))
return abs(coefficient)
```

Monotonic repeated knots do not cause zero divisors in the selected
interior brackets. The native multiply-add retains the low word.
The original consumer narrows to signed halfword before the helper
takes the magnitude, so the returned magnitude can be 32768.
For example, knots (0, 1, 65534, 65535), values
(0, −32768, 32767, 8), zero knot 65535 and query 65533
distinguish signed-word wrapping from unbounded interpolation.
The original inputs are unchanged.

## Caller and replay boundaries

The joined run enters the original CalcCnr window at `0x63977932`.
It reads the selector byte at r6+0x5c, uses the original multiply-add
and shifted address calculation to choose an eight-byte coefficient
bank, reads the zero knot from fp−2 and the query from r6+0x5e, then
executes the original call and returns to `0x63977956`. The test
supplies one initialized numerical bank and starts after the prior
selector arithmetic. The subsequent CalcCnr processing and the
producers of the curve/calibration values remain outside the proof.

Each extraction executes 1,423 direct native returns and 1,423
joined caller-window returns per pass. The two passes run with and
without a memory write callback. No original instructions are patched
and neither pass writes CPSR. Both compare the exact generated knot
and coefficient arrays, native bracket mode and weights, output,
restored register and stack state, and unchanged input pages.
The corpus exercises all five insertion outcomes and all three bracket
modes, signed extrema, repeated and constant curves, endpoint
equality, and a modular multiply-add discriminator.

## Reproduction

Use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7, and
the corrected 58,144-row index from the repository root.
Both packaged ILCE-6400 v2.00 extractions are 16,674,456 bytes at
base `0x635c6000` with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The membership defaults are `edd7be1f` and `c324a9fe`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Twin receipt SHA-256
`54b5d505fb015fc1bb3999df453c6a998153cfacafdbbf01cadf025f44386d21`.

### verify.py

```python
"""Replay the original five-knot YC calibration curve."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack, unpack
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY=0x63d43ffc
BRACKET=0x63d40d20
INTERP=0x639497a4
CALLER,JOIN=0x63977932,0x63977956
STACK=0x20000000
SP=STACK+0x800
STATE=0x20100000
STOP=0x20200000
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
RANGES=((ENTRY,0x63d44124), (0x63d40d10,0x63d40daa),
        (INTERP,0x6394982e),(0x6394983a,0x63949840+2),(0x635d9da0,0x635da022),
        (CALLER,JOIN))

def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image

def s(value,bits):
    center=1<<(bits-1)
    return ((value+center)%(2*center))-center

def trunc_div(n,d):
    return (abs(n)//d)*(-1 if n<0 else 1)

def oracle(knots,values,zero,key):
    up=knots[0]<knots[1]
    i=next((i for i,k in enumerate(knots) if (k>zero if up else k<zero)),4)
    new_knots=knots[:i]+((zero,)+knots[i:] if i<4 else knots[-1:])
    new_values=values[:i]+((0,)+values[i:] if i<4 else values[-1:])
    ascending=new_knots[0]<=new_knots[-1]
    idx=sum(k<=key if ascending else k>key for k in new_knots)
    if idx==0 or idx==5:
        return abs(new_values[0 if idx==0 else -1]),new_knots,new_values,i,idx,0,1,1
    lo,hi=(idx-1,idx) if ascending else (idx,idx-1)
    den=new_knots[hi]-new_knots[lo]
    num=key-new_knots[lo]
    diff=new_values[hi]-new_values[lo]
    # The signed multiply-add uses a 32-bit destination before division.
    top=s(num*diff+((den//2) if diff>=0 else -(den//2)),32)
    out=abs(s(new_values[lo]+trunc_div(top,den),16))
    return out,new_knots,new_values,i,idx,1 if ascending else 2,num,den

def run(image):
    uc=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({p for a,b in RANGES for p in range(a&~4095,(b+4095)&~4095,4096)}):
        uc.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        uc.mem_write(page,image[page-BASE:page-BASE+4096])
    uc.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    uc.mem_map(STATE,0x5000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    anchor=STATE+0x100
    coefficient=anchor+8*(0x44e+2+7+1024)
    control=STATE+0x3000
    fp=control+0x100
    observations=[]
    joined=False

    def code(vm,pc,size,_):
        assert any(a<=pc and pc+size<=b for a,b in RANGES if joined or a!=CALLER),hex(pc)
        if pc==ENTRY:
            observations.append(tuple(vm.reg_read(r) for r in R[:4]))
        elif pc==BRACKET:
            st,k,z=(vm.reg_read(r) for r in R[:3])
            assert bytes(vm.mem_read(st,1))==b"\x05"
            observations.append((unpack("<5H",vm.mem_read(k,10)),z))
        elif pc==INTERP:
            st,v=(vm.reg_read(r) for r in R[:2])
            _,mode,num,den,idx=unpack("<4IB",vm.mem_read(st,17))
            observations.append((unpack("<5h",vm.mem_read(v,10)),mode,num,den,idx))

    def write(vm,access,addr,size,value,_):
        assert SP-128<=addr and addr+size<=SP,(hex(vm.reg_read(arm.UC_ARM_REG_PC)),hex(addr),size)

    uc.hook_add(u.UC_HOOK_CODE,code)
    rng=Random(2345)
    scenarios=[]
    for k in ((0,2,600,65535),(4,10,110,600),(600,110,10,4),(30000,2,2,0),(5,5,5,5),
              (60000,60000,10,2),(2000,2000,3000,6000),(2000,4000,4000,6000)):
        points=sorted({0,65535, *k, *((a+b)//2 for a,b in zip(k,k[1:])),*(max(0,a-1) for a in k),*(min(65535,a+1) for a in k)})
        # A leading descending tie uses the descending insertion rule. A wholly equal
        # axis is restricted to keys that preserve the generated bracket's monotonicity.
        for z in points:
            test=oracle(k,(-32768,32767,-120,111),z,0)
            nk=test[1]
            if tuple(sorted(nk))!=nk and tuple(sorted(nk,reverse=True))!=nk:
                continue
            for key in points:
                scenarios.append((k,(-32768,32767,-120,111),z,key))
    for _ in range(240):
        k=tuple(sorted(rng.sample(range(65536),4),reverse=bool(rng.getrandbits(1))))
        scenarios.append((k,tuple(rng.randrange(-32768,32768) for _ in range(4)),rng.randrange(65536),rng.randrange(65536)))
    wrapped=((0,1,65534,65535),(0,-32768,32767,8),65535,65533)
    assert (65533-1)*(32767+32768)>0x7fffffff
    assert oracle(*wrapped)[0]!=32766
    scenarios.append(wrapped)
    repeated=[]
    for traced in (True,False):
        hook=uc.hook_add(u.UC_HOOK_MEM_WRITE,write) if traced else None
        counts=Counter()
        digest=sha256()
        for knots,values,zero,key in scenarios:
            out,nk,nv,i,idx,mode,num,den=oracle(knots,values,zero,key)
            for joined in (False,True):
                uc.mem_write(SP-160,b"\xa6"*224)
                src=bytearray(b"\xcd"*0x5000)
                def set_at(va,fmt,*args):
                    piece=pack("<"+fmt,*args)
                    off=va-STATE
                    src[off:off+len(piece)]=piece
                set_at(anchor+0xaf0,"4H",*knots)
                set_at(coefficient,"4h",*values)
                set_at(control+0x5c,"B",7)
                set_at(control+0x5e,"H",key)
                set_at(fp-2,"H",zero)
                uc.mem_write(STATE,bytes(src))
                observations.clear()
                regs=(zero,1024 if joined else anchor+0xaf0,2 if joined else coefficient,key,0x80000,anchor,control,0x70000,1,0,0,fp,0)
                for r,v in zip(R,regs):
                    uc.reg_write(r,v)
                uc.reg_write(arm.UC_ARM_REG_SP,SP)
                uc.reg_write(arm.UC_ARM_REG_LR,STOP|1)
                stop=JOIN if joined else STOP
                uc.emu_start((CALLER if joined else ENTRY)|1,stop,count=2048)
                assert uc.reg_read(arm.UC_ARM_REG_PC)==stop
                assert uc.reg_read(R[0])==out,(knots,values,zero,key,out,observations)
                assert observations==[(zero,anchor+0xaf0,coefficient,key),(nk,key),(nv,mode,num,den,idx)],(joined,observations,knots,zero,key,nk,nv,mode,num,den,idx)
                assert uc.reg_read(arm.UC_ARM_REG_SP)==SP
                assert tuple(uc.reg_read(r) for r in R[4:12])==regs[4:12]
                assert uc.mem_read(SP-160,32)==b"\xa6"*32 and uc.mem_read(SP,64)==b"\xa6"*64
                assert uc.mem_read(STATE,0x5000)==src
                counts["joined" if joined else "direct"]+=1
                counts[f"mode_{mode}"]+=1
                counts[f"insert_{i}"]+=1
                digest.update(pack("<HBB",out,mode,i))
        if traced:
            uc.hook_del(hook)
        repeated.append((dict(counts),digest.hexdigest()))
    assert repeated[0]==repeated[1]
    return dict(image_sha256=SHA,counts_per_pass=repeated[0][0],result_sha256=repeated[0][1],passes=2)

if __name__=="__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    print(json.dumps(run(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Authenticate the original YC curve entry and its two native callers."""
from pathlib import Path
import json
import sqlite3
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,CALLER,BRACKET,INTERP,SHA,stock

REFS=("edd7be1f","c324a9fe")
INCOMING=((0x63977952,0x63977750,"bl"),(0x6397b100,0x6397aef8,"bl"))
OUTGOING=((0x63d4400c,0x63d40d10,"bl"),(0x63d4410c,BRACKET,"bl"),(0x63d44114,INTERP,"bl"))

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(a):
        i,=d.disasm(image[a-BASE:a-BASE+4],a,1)
        return i.mnemonic,i.op_str
    for a,_,_ in INCOMING:
        assert op(a)==("bl",f"#{ENTRY:#x}")
    for a,t,_ in OUTGOING:
        assert op(a)==("bl",f"#{t:#x}")
    assert op(CALLER)==("ldrb.w","r3, [r6, #0x5c]")
    assert op(0x63977936)==("mla","r2, r1, r8, r2")
    assert op(0x6397793a)==("ldrh","r0, [fp, #-0x2]")
    assert op(0x6397793e)==("add.w","r1, r5, #0xaf0")
    assert op(0x63977944)==("ldrh.w","r3, [r6, #0x5e]")
    assert op(0x6397794e)==("add.w","r2, r5, r2, lsl #3")
    assert op(0x63d44122)==("pop","{r4, r5, r6, r7, pc}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(sig),sig).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(304,"code","prologue")
        assert tuple(db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(ENTRY,)))==INCOMING
        assert tuple(db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(ENTRY,)))==OUTGOING
    for ref in refs:
        def show(path):
            return subprocess.check_output(("git","show",f"{ref}:{path}"),text=True)
        assert "YC CalcCnr owner 0x63977750" in show("docs/evidence/1988-avcam-chroma-gain-and-capture-interpolation.md")
        for ledger in ("leaf-functions","setting-functions"):
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY
                       for line in show(f"docs/avcam-map/{ledger}.jsonl").splitlines())
        hits=subprocess.run(("git","grep","-in","63d43ffc",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"),
                            capture_output=True,text=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
    return dict(image=SHA,shard="S9R",va=hex(ENTRY),index_size=304,
                incoming=[hex(row[0]) for row in INCOMING],refs=list(refs))

if __name__=="__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
