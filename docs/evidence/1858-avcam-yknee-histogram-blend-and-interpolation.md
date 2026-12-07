# E1858 — YKNEE histogram blend and interpolation

The pinned ILCE-6400 v2.00 packaged ORIL image has 16,674,456 bytes at `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0599 is the mapped luminance-processing lead. The original `YKNEE/EC_YCYKnee.cpp` string at `0x63f7a9c8` has an indexed xref in `0x63bc88ec`. Its ordinary selector-2 branch calls the histogram blend at `0x63bc897c`, writes the returned byte, then passes that value to the second helper at `0x63bc8986`. The same helpers also have a second original caller pair at `0x63bc8ce2/0x63bc8cee`. The earlier YDET packet establishes separate bin normalization and rebinning. The tested knee inputs are provided directly as numerical fixtures.

| Exact Thumb entry | Indexed size | Proposed state |
|---|---:|---|
| `0x63bc87ac` | 240 | 9R DECOMPILED for ordinary histogram blend, interpolation and recurrence |
| `0x63bc889c` | 80 | 9R SPEC_READY for the bounded derived knee value |
| `0x63dbfc58` | 38 | 9R SPEC_READY for nonnegative increasing interpolation |
| `0x63db490a` | 16 | 9R SPEC_READY for signed quotient with numerator passthrough |
| `0x63db52da` | 14 | 9R SPEC_READY for unsigned quotient with zero fallback |

## Histogram blend

r0 points to a record with 32 u8 bins at +0x290. r1 points to a parameter block with two coefficient bytes `g0,g1` at +0/+1 and two bin indices at +2/+3. Each bin index is capped at 31. If the resulting indices are L and H, the original sums bins `[L,H)` into `mid` and bins `[H,32)` into `tail`. The admitted fixtures have L≤H. The original publishes tail and mid as halfwords in that order, at offsets +0x60a and +0x608 of the staged record reached from the original pointer slot `0x645ac434`.

With `T=mid+tail`, compute `a=min(128,floor(g0*128*mid/T))` for nonzero T, otherwise a=0. Compute `b=min(128,floor(g1*T/128))`. The interpolation point is `16384-a*b`. The byte at parameter +7 supplies the low interpolated value and +6 supplies the high value, with both capped at 127. The fixture domain has low≤high after capping. The original interpolates between x endpoints 0 and 16384 using the staged slope contract below. It then reads the old u32 accumulator at r2 and writes `floor((256*interpolated+63*old)/64)` for fixture values whose sum fits u32. The normal result is the low byte after dividing the updated value by 256. Original pointer slot `0x645a29b0` selects a staged byte whose top bit, if set, overrides the returned value with the lower seven bits. This override preserves both sum stores and the accumulator update.

The 144 whole-function calls verify 432 ordered writes, including 36 zero-total cases, 48 return overrides and both coefficient caps. The receipt checks the original nested quotient, interpolation, and smoothing call operands. Non-increasing interpolator inputs, wrap-producing accumulator states, and provenance and later use of the staged records remain outside the proposed contract.

## Derived knee value

r0 supplies u16 values `a,b` at +8/+0x0a and u8 clamp operands `p,q` at +4/+5. The r1 input is a byte `s` zero-extended by the original caller. Let `ref=s XOR 128`. The helper divides signed numerator `64*(b-ref)` by signed denominator `max(a,b)-ref`, truncating toward zero. With a zero denominator the original signed quotient preserves the numerator. The helper clamps the low u16 of that result between the ordered pair of bounds obtained from `p` and `min(q,64)`. It returns the resulting byte unless the original byte reached by pointer slot `0x645a3f0c` has bit 7 set, in which case the return is its low seven bits. The full helper has no non-stack writes. The 240 original returns cover opposite operand order, zero denominator, upper bound capping, reordered clamp limits and override. Signed operand cases follow the same original division and halfword narrowing.

## Interpolation and quotient primitives

The interpolation helper takes `x,x0,x1,y0` in r0–r3 and y1 in the word at entry SP. The three x values are unsigned 32-bit register values with `0<=x0<=x<=x1<=UINT32_MAX`. The y values obey `0<=y0<=y1<=255`. The product in the second division lies in `0..INT32_MAX`. It first forms the integer slope `floor(65535*(y1-y0)/(x1-x0))` with an unsigned divide. A zero span yields slope zero. It then returns `y0+floor((x-x0)*slope/65535)` using signed division on the nonnegative product. Two truncations matter. The 100 standalone calls include five zero-span cases and 16 outputs differing from direct single-division linear interpolation.

The signed quotient helper `0x63db490a` takes s32 numerator and divisor in r0/r1 and returns the quotient truncated toward zero. A zero divisor returns the original numerator unchanged. Limit the ordinary contract to representable quotients. The unsigned helper `0x63db52da` takes u32 numerator and divisor, uses unsigned division for nonzero divisor, and returns zero otherwise. Both leave all non-stack memory unchanged. The 56 signed and 49 unsigned direct calls verify sign and width, exact zero-divisor fallback and the nested native divider where used. They have different behavior from the earlier rounded-quotient helpers. Every primitive listed here is checked independently from its caller.

## Reproduction

Use Unicorn 2.1.4 for the behavioral replay and Capstone 5.0.7 for membership. Supply the pinned image and the identity-matched first-party SQLite index enriched with string references. The scripts verify the full image hash. The behavioral replay uses disjoint aligned records, a private stack, exact executable and permitted read/write ranges, and a Thumb LR sentinel with restored stack pointer. The original pointer words are read from the image, with referenced state explicitly staged. No application producer or physical output is inferred. The five exact rows are attributed to 9R in the 58,144-row denominator. Eleven original BL edges and the source xref verify. The overlap check covers 109 local ledger and proposal paths. The enclosing module caller, the shared software dividers and the unindexed clamp and recurrence helpers receive no additional credit.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

Both receipts record 589 original returns and match SHA-256 `039214acc522aa4c68aac234b19af9e9c3077f8b53bc6a31c95a3ca49d486cf2`.

### replay.py

```python
"""Replay native YKNEE luminance blend, interpolation and guarded quotient arithmetic."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,stack_pointer=SP,fence=None,stack_delta=0,trace_memory=True):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,stack_pointer)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert stack_pointer-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    if trace_memory:
        vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        if fence is not None:
            vm.emu_start(entry|1,fence,count=limit)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==fence
        vm.emu_start((fence or entry)|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop], (hex(entry),regs,hex(vm.reg_read(arm.UC_ARM_REG_PC)),len(pcs),[hex(i) for i in pcs[-10:]])
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==stack_pointer+stack_delta
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


SQUOT,UQUOT,LERP,HIST,DERIVED=0x63db490a,0x63db52da,0x63dbfc58,0x63bc87ac,0x63bc889c
SDIV=(0x635d9da0,0x635da034)
UDIV=(0x635d9b28,0x635d9da0)
SCORE=0x6416e348
OVER1,OVER2=0x6449aaf0,0x6449abc6
DIVS=((SQUOT,0x63db491a),(UQUOT,0x63db52e8),SDIV,UDIV)
LERCODE=(LERP,0x63dbfc7e)
U32=0xffffffff


def trunc_signed(n,d):
    magnitude=abs(n)//abs(d)
    return -magnitude if (n<0)!=(d<0) else magnitude


def lerp_oracle(x,x0,x1,y0,y1):
    assert 0<=x0<=x<=x1 and 0<=y0<=y1<=255
    slope=(65535*(y1-y0))//(x1-x0) if x1!=x0 else 0
    assert (x-x0)*slope<=0x7fffffff
    return y0+(x-x0)*slope//65535


def quotient_cases():
    out={"signed":0,"unsigned":0,"zero_signed":0,"zero_unsigned":0}
    for unsigned in (False,True):
        entry=UQUOT if unsigned else SQUOT
        numerators=(0,1,129,32768,0x7fffffff,0x80000000,0xffffffff) if unsigned else (-2147483647,-1000,-129,-1,0,1,129,0x7fffffff)
        divisors=(0,1,3,128,32768,0x80000000,0xffffffff) if unsigned else (0,1,-3,3,127,-127,32768)
        divider=UDIV[0] if unsigned else SDIV[0]
        for n,d in product(numerators,divisors):
            expected=(n//d if unsigned else trunc_signed(n,d)) if d else 0 if unsigned else n
            ret,stores,calls,_,_,_=replay(entry,{0:n,1:d},DIVS,limit=180,stack_bytes=48,calls=(divider,))
            assert ret==expected&U32 and not stores and len(calls)==bool(d)
            key="unsigned" if unsigned else "signed"
            out[key]+=1
            out["zero_"+key]+=not d
    return out


def lerp_cases():
    totals={"returns":0,"zero_span":0,"staged_slope_difference":0}
    for (x0,x1),(y0,y1) in product(((0,16384),(2,5),(17,17),(200,18000),(55,199)),((0,0),(3,108),(31,127),(10,122),(254,255))):
        for x in sorted({x0,x1,(x0+x1)//2,min(x1,x0+1),max(x0,x1-1)}):
            expected=lerp_oracle(x,x0,x1,y0,y1)
            sp=SP-8
            ret,stores,calls,_,_,_=replay(LERP,{0:x,1:x0,2:x1,3:y0},(LERCODE,*DIVS),
                staged=((sp,pack("<I",y1)),),stack_pointer=sp,stack_bytes=80,limit=360,
                calls=(UQUOT,SDIV[0]))
            assert ret==expected and not stores
            assert calls[0][1][:2]==(65535*(y1-y0),x1-x0)
            slope=65535*(y1-y0)//(x1-x0) if x1!=x0 else 0
            assert calls[1][1][:2]==((x-x0)*slope,65535)
            totals["returns"]+=1
            totals["zero_span"]+=x0==x1
            totals["staged_slope_difference"]+=x0!=x1 and expected!=y0+(x-x0)*(y1-y0)//(x1-x0)
    return totals


def nominal_histogram(bins,params,previous,override):
    g0,g1,l,h,_,_,hi,lo=params
    start,end=min(31,l),min(31,h)
    mid=sum(bins[start:end])
    tail=sum(bins[end:])
    first=min(128, g0*128*mid//(mid+tail) if mid+tail else 0)
    second=min(128,(g1*(mid+tail))//128)
    point=16384-first*second
    interpolated=lerp_oracle(point,0,16384,min(127,lo),min(127,hi))
    accumulator=((interpolated*256 + 63*previous)&U32)//64
    out=(override&127) if override&128 else (accumulator//256)&255
    return (mid,tail,first,second,point,interpolated,accumulator,out)


def hist_cases():
    counts={"returns":0,"stores":0,"zero_sum":0,"overrides":0,"first_saturated":0,"second_saturated":0}
    original=((0x63bc8890,0x63bc889c),(0x645ac434,0x645ac438),(0x645a29b0,0x645a29b4))
    code=((HIST,0x63bc888e),*DIVS,LERCODE,(0x63db48f0,0x63db490a),
          (0x63dbf2d2,0x63dbf2ec),(0x63dbfc7e,0x63dbfca4))
    tables=((0,)*32,(255,)*32,tuple(i for i in range(32)),tuple(70 if i%4 else 150 for i in range(32)))
    parameter_rows=((0,0,0,0,20,40,100,20),(2,6,4,18,16,25,100,30),
      (255,255,6,18,16,17,149,121),(23,14,0,30,8,22,30,30),
      (4,83,31,255,1,31,200,150),(21,33,5,25,17,41,96,8))
    for bins,params,prior,override in product(tables,parameter_rows,(0,12345),(0,0x7f,0xa7)):
        mid,tail,first,second,point,interpolated,new,result=nominal_histogram(bins,params,prior,override)
        from_knee=bytearray(b"\xa5"*8)
        from_knee[:]=bytes(params)
        ret,writes,calls,_,(scores,memory),_=replay(HIST,{0:A,1:B,2:DEST},code,original=original,
            readonly=((A+0x290,A+0x2b0),(B,B+8),(OVER1,OVER1+1)),
            scratch=((SCORE+0x606,SCORE+0x60e),(DEST,DEST+8)),
            staged=((A+0x290,bytes(bins)),(B,from_knee),(OVER1,bytes([override])),
              (SCORE+0x606,b"\xa5"*8),(DEST,pack("<I",prior)+b"\xa5"*4)),limit=1800,stack_bytes=160,
            calls=(SQUOT,LERP,0x63dbfc9c))
        assert ret==result and writes==[(SCORE+0x60a,2,tail),(SCORE+0x608,2,mid),(DEST,4,new)]
        assert scores==b"\xa5"*2+pack("<HH",mid,tail)+b"\xa5"*2 and memory==pack("<I",new)+b"\xa5"*4
        assert calls[0][1][:2]==(params[0]*128*mid,mid+tail)
        assert calls[1][1]==(point,0,16384,min(127,params[7]))
        assert calls[2][1][:2]==(interpolated,DEST)
        counts["returns"]+=1
        counts["stores"]+=len(writes)
        counts["zero_sum"]+=not(mid+tail)
        counts["overrides"]+=bool(override&128)
        counts["first_saturated"]+=first==128
        counts["second_saturated"]+=second==128
    return counts


def derived_cases():
    totals={"returns":0,"zero_divisor":0,"overrides":0,"cap64":0}
    code=((DERIVED,0x63bc88e4),*DIVS,(0x63dbf2b8,0x63dbf2d2))
    original=((0x63bc88e4,0x63bc88ec),(0x645a3f0c,0x645a3f10))
    for (a,b),seed,(lower,upper),override in product(((128,128),(192,128),(180,220),(800,9000),(327,327)),
      (0,8,15,128),( (0,64),(4,127),(33,13),(15,63)),(0,0x7f,0x8a)):
        ref=seed^128
        denom=max(a,b)-ref
        numerator=(b-ref)*64
        value=(trunc_signed(numerator,denom) if denom else numerator)&65535
        lo,hi=sorted((lower,min(upper,64)))
        expected=(override&127) if override&128 else min(hi,max(lo,value))
        ret,writes,calls,_,_,_=replay(DERIVED,{0:A,1:seed},code,original=original,
          readonly=((A+4,A+12),(OVER2,OVER2+1)),staged=((A+4,pack("<BB2xHH",lower,upper,a,b)),(OVER2,bytes([override]))),
          limit=600,stack_bytes=96,calls=(SQUOT,))
        assert ret==expected and not writes,(a,b,seed,lower,upper,override,ret,expected)
        assert calls[0][1][:2]==(numerator&U32,denom&U32)
        totals["returns"]+=1
        totals["zero_divisor"]+=not denom
        totals["overrides"]+=bool(override&128)
        totals["cap64"]+=upper>64
    return totals


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"quotient":quotient_cases(),"interpolation":lerp_cases(),
                      "histogram_blend":hist_cases(),"derived_knee":derived_cases()},indent=2))
```

### membership.py

```python
"""Verify true entries, direct calls, and deterministic function shard."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
if not __debug__:
    raise RuntimeError("Run without -O so membership assertions remain enabled")
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x63bc87ac: 240, 0x63bc889c: 80, 0x63dbfc58: 38,
           0x63db490a: 16, 0x63db52da: 14}
calls = {
    0x63bc897c: 0x63bc87ac, 0x63bc8986: 0x63bc889c,
    0x63bc8ce2: 0x63bc87ac, 0x63bc8cee: 0x63bc889c,
    0x63bc8838: 0x63db490a, 0x63bc88bc: 0x63db490a,
    0x63bc886c: 0x63dbfc58, 0x63dbfc6c: 0x63db52da,
    0x63dbfc76: 0x635d9da0, 0x63db4910: 0x635d9da0,
    0x63db52de: 0x635d9b28,
}
source = b"YKNEE/EC_YCYKnee.cpp"
assert image[0x63f7a9c8-BASE:0x63f7a9c8-BASE+len(source)+1] == source+b"\0"
assert db.execute("SELECT function_va FROM string_ref WHERE string_va=?",
                  (0x63f7a9c8,)).fetchall() == [(0x63bc88ec,)]
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"

for ledger in sys.argv[3:]:
    content = Path(ledger).read_bytes().lower()
    assert all(f"{va:08x}".encode() not in content and str(va).encode() not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
