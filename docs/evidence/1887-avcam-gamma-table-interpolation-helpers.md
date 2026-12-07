# E1887 — Gamma table interpolation and signed division

The stock ILCE-6400 v2.00 image is 16,674,456 bytes at 0x635c6000
with SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
The corrected 58,144-row index attributes all four distinct prologues to
S9R.

| Entry | Indexed bytes | Original numeric use | Native returns |
| --- | ---: | --- | ---: |
| 0x63db52e8 | 26 | EC table caller 0x63ba88b8, BLs 0x63ba8960/0x63ba8a36/0x63ba8b3a | 138 |
| 0x63db5310 | 42 | EC gamma arithmetic caller 0x63baa3dc at 0x63baa402 | 191 |
| 0x63db533a | 26 | Same EC gamma caller at 0x63baa4fc | 136 |
| 0x63db5302 | 14 | Signed divide called by the two preceding entries at 0x63db532a/0x63db534a | 89 |

The original table caller consumes the unsigned interpolation result
with halfword stores at 0x63ba8a3a and 0x63ba8b4c. The second store
targets gamma work +0x6c0. The signed direct interpolation feeds a
local halfword at 0x63baa500. Original 0x63baa5c4 calls the shared
signed interpolation parent at 0x63baa5cc and reaches the already
documented E1803 fixed-point operator at 0x63baa656. These edges
identify the photographic use of the numerical primitives.

Each interpolation takes x,x0,x1,y0 in r0–r3 and reads the low
halfword at incoming SP as y1. The fixtures use unsigned ordered
positions 0≤x0≤x1≤65535 and aligned private stack. Coordinate
interpretation and runtime tone calibration remain outside the study.

- **Unsigned direct:** With increasing u16 ordinates and x inside the
  closed interval, it computes the low u16 of
  y0+floor(low32((x−x0)*(y1−y0))/(x1−x0)). A zero span uses
  a quotient of zero and returns y0. No rounding bias is added.
- **Signed direct:** In the same coordinate domain, with sign-extended
  s16 y0 and s16 y1, it forms the signed product of (x−x0) and
  (y1−y0), then divides by the span with truncation toward zero.
  The product must fit s32. Zero span uses quotient zero. The
  original returns the sign-extended halfword of y0 plus quotient.
- **Endpoint-clamped:** It accepts any u16 x, with the same ordinate
  and product bounds as the signed direct path. If x≤x0 it returns
  the original sign-extended y0. Otherwise if x≥x1 it returns
  sign-extended y1. For in-range interior coordinates it computes
  the signed direct formula and zero-extends the low halfword
  instead. Negative results distinguish these exact ABI behaviors.
  At equal knots the first test wins for x equal to the knot.
- **Signed divide:** r0 and r1 are s32 numerator and divisor. The
  native result is the quotient truncated toward zero when d is
  nonzero and the quotient fits s32. Zero divisor returns zero.
  The overflow pair INT32_MIN/−1 remains outside the specification.

The 554 native cases cover endpoints and nearby points, both signs
of nonzero slope, zero spans, signed extrema, and a nonzero upper
half of the fifth-argument stack word. The verifier checks original
native division operands, normal return, preserved callee-saved
registers and SP. These routines make no non-stack writes.

Propose four SPEC_READY rows within these numerical domains. This
requires no independent credit for the already known software divider,
the unsigned wrapper from E1858, the E1803 fixed-point operator or
their callers. E1858 used 0x63db52e8 solely as an exclusive range
endpoint. The signed zero result also differs from E1858's
signed numerator-passthrough wrapper. No overlap found with main
c409af8, the #299 calibration/extent topic or 127 prior ledger inputs.

Run python verify.py "$ORIL_IMAGE" with Unicorn 2.1.4. At the repository
root, use Capstone 5.0.7 and run
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...].
Membership binds the image and database hashes and independently
verifies nine stock BL instructions, index edges and three result
stores. Both native receipts matched SHA-256
7cf4a473fa2ca76ddf000c78d53fc2a792f70728ffa5e0f6d2aa7aab581fa5c2.

### verify.py

```python
"""Replay original EC tone-table interpolation and signed division."""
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

UINT, CLIP, SINT, SD = 0x63db52e8,0x63db5310,0x63db533a,0x63db5302
UQ, UDIV, SDIV = 0x63db52da,0x635d9b28,0x635d9da0
END = {UINT:0x63db5302,CLIP:0x63db533a,SINT:0x63db5354,SD:0x63db5310}
U32=2**32-1


def quotient(n,d):
    if not d:
        return 0
    q=abs(n)//abs(d)
    return -q if (n<0)!=(d<0) else q


def execute(entry,params,expected,expected_calls,last_arg=None):
    preserved={i:0x91230000+i for i in range(4,12)}
    deps=((UQ,UINT),(SD,CLIP),(UDIV,0x635da034))
    ret,writes,calls,pcs,_,regs=replay(entry,{**dict(enumerate(params)),**preserved},
        ((entry,END[entry]),*deps),calls=(UDIV,SDIV),stack_bytes=176,limit=500,
        staged=() if last_arg is None else ((SP,pack("<I",(last_arg&65535)|0x76fa0000)),),
        caller_stack_word=last_arg is not None)
    assert ret==expected&U32 and not writes
    assert [regs[i] for i in preserved]==list(preserved.values())
    assert [(pc,args[0],args[1]) for pc,args in calls]==[(pc,n&U32,d&U32) for pc,n,d in expected_calls]
    assert pcs[-1] in (END[entry]-2,0x63db530a)
    return ret


def interpolate(entry):
    out=[]
    signed=entry!=UINT
    ordinates=((-32768,-32000),(-240,123),(100,-220),(0,0),(32767,-32768),(1,32767)) if signed else (
        (0,0),(0,255),(1,2),(32768,65535),(0,65535),(100,124))
    for (x0,x1),(y0,y1) in product(((0,0),(0,2),(21,24),(128,255),(4095,8191),(16383,65535)),ordinates):
        points={x0,x1,min(x1,x0+1),max(x0,x1-1),(x0+x1)//2}
        if entry==CLIP:
            points|={max(0,x0-1),min(65535,x1+1)}
        for x in sorted(points):
            span=x1-x0
            n=(x-x0)*(y1-y0)
            calls=[]
            if entry==CLIP and x<=x0:
                expected=y0
            elif entry==CLIP and x>=x1:
                expected=y1
            else:
                if signed and not -2**31<=n<2**31:
                    continue
                if span:
                    if signed:
                        calls=[(SDIV,n,span)]
                    else:
                        calls=[(UDIV,n&U32,span)]
                q=quotient(n,span) if signed else (n&U32)//span if span else 0
                expected=(y0+q)&65535
                if entry==SINT and expected&0x8000:
                    expected-=65536
            result=execute(entry,(x,x0,x1,y0),expected,calls,y1)
            out.append((x,x0,x1,y0,y1,result))
    return out


def divide():
    out=[]
    for n,d in product((-2147483648,-10000,-129,-1,0,1,129,10000,2147483647),
                       (-32768,-8,-3,-1,0,1,2,3,8,32767)):
        if n==-2**31 and d==-1:
            continue
        expected=quotient(n,d)
        value=execute(SD,(n,d),expected,[(SDIV,n,d)] if d else [])
        out.append((n,d,value))
    return out


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"unsigned_interp":interpolate(UINT),
                      "endpoint_interp":interpolate(CLIP),"signed_interp":interpolate(SINT),
                      "signed_divide":divide()},separators=(",",":")))
```

### membership.py

```python
"""Check exact arithmetic membership, stock tone-table edges, numerical consumers and overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x63db52e8:26,0x63db5310:42,0x63db533a:26,0x63db5302:14}
BL=((0x63ba8960,0x63ba88b8,0x63db52e8),(0x63ba8a36,0x63ba88b8,0x63db52e8),
    (0x63ba8b3a,0x63ba88b8,0x63db52e8),(0x63baa402,0x63baa3dc,0x63db5310),
    (0x63baa4fc,0x63baa3dc,0x63db533a),(0x63db532a,0x63db5310,0x63db5302),
    (0x63db534a,0x63db533a,0x63db5302),(0x63baa5cc,0x63baa5c4,0x63baa3dc),
    (0x63baa656,0x63baa5c4,0x63dbbc16))
CONSUMERS=((0x63ba8a3a,("strh.w","r0, [r6, #0x46]")),
           (0x63ba8b4c,("strh.w","r0, [r4, #0x6c0]")),
           (0x63baa500,("strh.w","r0, [sp, #0x1c]")))


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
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
    assert all(insn(site)==expected for site,expected in CONSUMERS)
    matcher=re.compile(r"(?<!\w)(?:"+"|".join(s for va in ROWS for s in (hex(va),str(va)))+r")(?!\w)",re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"possible address overlap in {path}"
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "indexed_rows":{hex(va):size for va,size in ROWS.items()},
            "direct_bl":[hex(site) for site,_,_ in BL],"overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```
