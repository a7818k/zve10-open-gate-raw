# E1873 — YC rounding, interpolation and YKNEE accumulation

The stock ILCE-6400 v2.00 packaged ORIL contains 16,674,456 bytes
at 0x635c6000, SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
The corrected 58,144-row index includes six distinct S9R prologues.
Five have independently established photographic call chains.

| Entry | Indexed bytes | Original use | Complete returns | Proposal |
| --- | ---: | --- | ---: | --- |
| 0x63d4195a | 18 | CalcApgain → 0x63d41ad0 at 0x6399f0c8 → rounded division at 0x63d41ad8 | 88 | SPEC_READY |
| 0x63d4196c | 26 | YC CaptureAfterDev → 0x63d45ed8 at 0x639a0c62 → interpolation at 0x63d45eea | 144 | SPEC_READY |
| 0x63d41986 | 34 | SHD LensMount gain caller at 0x63985ff0 | 137 | SPEC_READY |
| 0x63d419a8 | 26 | Signed table calls 0x6394e8c8 and 0x6397fe12. Exact algorithm, named owning optical path open. | 144 | Hold |
| 0x63d419c2 | 62 | YC focus, zoom, iris table preparation at 0x6394d8ee | 144 | SPEC_READY |
| 0x63dbfc7e | 52 | YKNEE blend 0x63bc87ac → 0x63dbfc9c at 0x63bc8874 → original tail branch 0x63dbfca0 | 55 | SPEC_READY for the confirmed 6/8 shift pair |

E1861 used 0x63d4195a as a dependency and credited the enclosing
0x63d41ad0. E1858 used the recurrence as a dependency of its
histogram blend and did not credit this row. The sibling rounding
and interpolation addresses above are distinct from E1865, E1870,
the earlier rounded quotients, and the two-stage YKNEE interpolator
whose scale constant is 65,535. No credit is assigned to shared
division primitives, caller wrappers, or the unindexed YKNEE tail
entry. The membership checker accepts the exact index identity,
reconstructs shard assignment and verifies ten original BLs, the
recurrence tail and five indexed original source references.

## Whole-entry integer contracts

Unsigned division takes r0=n and r1=d. Divisor zero returns zero.
Otherwise the original uses unsigned division of
low32(n+floor(d/2)) by d. This rounds nonwrapping values to nearest,
with half ties upward. The deliberately discriminating upper-word
fixtures also establish native wrap before division.

Signed division takes s32 n and d. A zero d returns zero. Let
h=trunc(d/2) toward zero. The original divides n-h for negative n
and n+h for nonnegative n by d, truncating toward zero. The biased
numerator and quotient must fit s32. For positive d this is nearest
rounding of the signed quotient with ties away from zero. For
negative divisors the signed bias changes direction, so that
description only applies to positive d. Negative divisors have
their own signed-bias fixtures.

All three interpolators take x,x0,x1,y0 in r0–r3 and read y1 as
a halfword at entry SP. The fixtures use ordered u16 x coordinates
with x0≤x≤x1. Let t=x−x0, w=x1−x0 and Δ=y1−y0.
With w=0 they return y0. For positive span:

- 0x63d4196c uses increasing u16 ordinates and returns the low
  halfword of y0 + unsigned_round(t·Δ,w).
- 0x63d419a8 uses sign-extended s16 ordinates and requires signed
  intermediate representability. It returns the sign-extended
  low halfword of y0 + signed_round(t·Δ,w).
- 0x63d419c2 uses increasing u16 ordinates. It evaluates
  slope=unsigned_round(32767·Δ,w), then returns the low halfword
  of y0 + unsigned_round(t·slope,32767). The two rounding stages
  differ from the direct operator in three tested inputs.

Both unsigned operators include constant curves and both endpoints.
The signed fixtures also include rising and falling curves, signed
extrema and positive and negative interior ties. The verifier checks
all nested native divider arguments, normal LR return, restored SP
and callee-saved registers. It admits no non-stack writes for these
five routines.

The YKNEE recurrence uses an aligned writable u32
accumulator. Its original caller supplies the shift parameters
6 and 8 and a nonnegative byte-valued sample. It stores one u32
value, low32(256·sample + 63·old) >> 6, then returns the low byte of
that stored value shifted right by eight. Ten cases distinguish
u32 wrap. Other shift pairs and callers are outside this contract.

## Reproduction

Run python verify.py "$ORIL_IMAGE" with Unicorn 2.1.4. With Capstone
5.0.7 and a corrected first-party index, run from the repository root
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...].
The audit checked 121 prior ledger paths. Both 712-case replay
receipts matched SHA-256
81a9a21ce4a2057403a9ad665c3df477118c80569cc001a41eee55093d828e7d.

### verify.py

```python
"""Replay original YC interpolation and YKNEE recurrence leaves."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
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
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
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
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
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
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,2):
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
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
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from itertools import product

UR, UI, SR, SI, Q15 = 0x63d4195a,0x63d4196c,0x63d41986,0x63d419a8,0x63d419c2
REC = 0x63dbfc7e
ARM_DIV = ((0x635d9b28,0x635da034),)
U32 = 2**32-1


def trunc(n,d):
    q=abs(n)//abs(d)
    return -q if (n<0) != (d<0) else q


def unsigned(n,d):
    return ((n+d//2)&U32)//d if d else 0


def signed(n,d):
    half=trunc(d,2) if d else 0
    biased=n-half if n<0 else n+half
    assert -2**31<=biased<2**31
    return trunc(biased,d) if d else 0


def numeric(entry,end,args,expected,observed,dep=(),stack_value=None):
    preserved={i:0xa5210000+i for i in range(4,12)}
    regs={**dict(enumerate(args)),**preserved}
    ret,writes,calls,pcs,_,final=replay(entry,regs,((entry,end),*dep,*ARM_DIV),
        staged=() if stack_value is None else ((SP,pack("<I",stack_value&U32)),),
        stack_bytes=160,limit=500,caller_stack_word=stack_value is not None,
        calls=tuple({0x635d9b28,0x635d9da0,UR,SR}-{entry}))
    assert ret==expected&U32 and not writes
    assert [final[i] for i in preserved]==list(preserved.values())
    assert [(pc,(args[0],args[1])) for pc,args in calls]==[
        (pc,(n&U32,d&U32)) for pc,n,d in observed]
    return ret


def rounded_cases():
    out=[]
    for n,d in product((0,1,2,3,17,255,256,65535,2**31,2**32-2,2**32-1),
                       (0,1,2,3,17,128,65535,2**32-1)):
        expected=unsigned(n,d)
        call=[] if not d else [(0x635d9b28,n+d//2,d)]
        out.append((n,d,numeric(UR,0x63d4196c,(n,d),expected,call)))
    return out


def signed_cases():
    out=[]
    for n,d in product((-2147483647,-2047,-8,-7,-6,-1,0,1,6,7,8,2047,2147483647),
                       (-32768,-8,-3,-2,-1,0,1,2,3,8,32767)):
        half=trunc(d,2) if d else 0
        biased=n-half if n<0 else n+half
        if not -2**31<=biased<2**31 or (biased==-2**31 and d==-1):
            continue
        expected=signed(n,d)
        call=[] if not d else [(0x635d9da0,biased,d)]
        out.append((n,d,numeric(SR,0x63d419a8,(n,d),expected,call)))
    return out


def interp_cases(kind):
    out=[]
    unsigned_rows=((0,0),(0,255),(100,101),(32,1234),(32768,65535),(0,65535))
    signed_rows=((-32768,-32000),(-40,20),(70,-130),(0,0),(-32768,32767),(32767,-32768))
    for (x0,x1),(y0,y1) in product(((0,0),(0,2),(1,5),(17,130),(65512,65535),(8,871)),
                                     signed_rows if kind==SI else unsigned_rows):
        for x in sorted({x0,x1,(x0+x1)//2,min(x1,x0+1),max(x0,x1-1)}):
            dx,span=x-x0,x1-x0
            if kind==SI:
                n=(y1-y0)*dx
                half=span//2
                bias=n-half if n<0 else n+half
                expected=y0+signed(n,span)
                expected=((expected+32768)&65535)-32768
                calls=[(SR,n,span)]
                if span:
                    calls.append((0x635d9da0,bias,span))
                ret=numeric(SI,0x63d419c2,(x,x0,x1,y0),expected,calls,
                            ((SR,0x63d419a8),),y1)
            else:
                n=(y1-y0)*(32767 if kind==Q15 else dx)
                rounded=unsigned(n,span)
                calls=[(UR,n,span)]
                if span:
                    calls.append((0x635d9b28,n+span//2,span))
                if kind==Q15:
                    calls.append((0x635d9b28,(dx*rounded+16383)&U32,32767))
                    expected=y0+((dx*rounded+16383)&U32)//32767
                else:
                    expected=y0+rounded
                ret=numeric(kind,0x63d419f2 if kind==Q15 else 0x63d41986,
                            (x,x0,x1,y0),expected&65535,calls,((UR,0x63d4196c),),y1)
            out.append((x,x0,x1,y0,y1,ret))
    return out


def recurrence_cases():
    out=[]
    for old,sample in product((0,1,63,64,127,255,256,32768,65535,0xfffffffe,0xffffffff),
                              (0,1,63,127,255)):
        expected=((sample*256+63*old)&U32)>>6
        retval=(expected>>8)&255
        ret,writes,_,pcs,(memory,),_=replay(REC,{0:sample,1:DEST,2:6,3:8},
            ((REC,0x63dbfc9c),),scratch=((DEST,DEST+8),),
            staged=((DEST,pack("<I",old)+b"\xa5"*4),),stack_bytes=32,limit=40)
        assert pcs[-1]==0x63dbfc9a and writes==[(DEST,4,expected)]
        assert memory==pack("<I",expected)+b"\xa5"*4 and ret==retval
        out.append((old,sample,expected,ret))
    return out


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"unsigned_divide":rounded_cases(),"signed_divide":signed_cases(),
                      "unsigned_interp":interp_cases(UI),"signed_interp":interp_cases(SI),
                      "q15_interp":interp_cases(Q15),"recurrence":recurrence_cases()},separators=(",",":")))
```

### membership.py

```python
"""Check exact arithmetic membership, stock edges, source context and overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x63d4195a:18,0x63d4196c:26,0x63d41986:34,0x63d419a8:26,0x63d419c2:62,0x63dbfc7e:52}
BL=(
    (0x63d41ad8,0x63d41ad0,0x63d4195a),(0x6399f0c8,0x6399efc0,0x63d41ad0),
    (0x63d45eea,0x63d45ed8,0x63d4196c),(0x639a0c62,0x639a0bd4,0x63d45ed8),
    (0x63985ff0,0x63985de8,0x63d41986),(0x6394e8c8,0x6394e6f4,0x63d419a8),
    (0x6397fe12,0x6397fd3c,0x63d419a8),(0x6394d8ee,0x6394d8b8,0x63d419c2),
    (0x63bc897c,0x63bc88ec,0x63bc87ac),(0x63bc8874,0x63bc87ac,0x63dbfc9c),
)
SOURCES=(
    (0x6399efc0,0x63f2a3b1,b"YC: CalcApgain:"),
    (0x639a0bd4,0x63f2a719,b"YC: api_YC_CaptureAfterDev"),
    (0x63985de8,0x63f2639b,b"YC: SHD::job_LensMountSHD_GainCalc:"),
    (0x6394d8b8,0x63f1fd43,b"YC: focus_ratio"),
    (0x63bc88ec,0x63f7a9c8,b"YKNEE/EC_YCYKnee.cpp"),
)


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    assert insn(0x63dbfc9c)==("movs","r2, #6") and insn(0x63dbfc9e)==("movs","r3, #8")
    assert insn(0x63dbfca0)==("b.w","#0x63dbfc7e")
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
        for site,caller,target in BL:
            assert insn(site)==("bl",f"#{target:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site,caller,target)).fetchone()
        for caller,va,label in SOURCES:
            assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(caller,va)).fetchone()
            assert image[va-BASE:va-BASE+len(label)]==label
    matcher=re.compile(r"(?<!\w)(?:"+"|".join(s for va in ROWS for s in (hex(va),str(va)))+r")(?!\w)",re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"possible address overlap in {path}"
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "indexed_rows":{hex(va):size for va,size in ROWS.items()},
            "direct_bl":[hex(site) for site,_,_ in BL],"recurrence_tail":"0x63dbfca0","overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```
