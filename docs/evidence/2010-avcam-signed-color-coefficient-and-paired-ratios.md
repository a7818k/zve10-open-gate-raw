# E2010 — Signed color coefficient adjustment and paired Q13 ratios

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected 58,144-entry index assigns both exact prologues
to S9R.

| Entry | Indexed bytes | Original caller and direct BL | Verified returns per extraction |
| --- | ---: | --- | ---: |
| `0x63d8e874` | 40 | `0x63ac6a98` at `0x63ac6b10` | 144 |
| `0x63d915fa` | 140 | `0x63ac82a4` at `0x63ac83fc` | 720 |

The first caller loads a u16 coefficient from its private work
record and an s16 correction from its input record at +0x1ac.
It stores the native result back to the work halfword. The second
caller loads three consecutive words from its selected record
at +0x10. Both owning routines also call the CC matrix-and-gain
path used in E1805 and E2004.

## Coefficient adjustment

The first entry admits u16 x in r0 and sign-extended s16 y in r1.
A zero y returns x directly without division. Otherwise let
`d = 65536 + y`. The native return is
`min(65535, floor((65536*x + floor(d/2))/d))`.
This domain keeps d positive and the biased numerator in u32.
The fixtures exercise positive and negative corrections, unity,
zero coefficient, rounded division and saturation.

## Two packed ratios

Interpret r0, r1 and r2 as signed i32 x, d and z. For nonpositive
d the original returns `0xffffffff` without division. Otherwise
for each v in (x,z), form
`min(65535, floor((8192*max(v,0) + floor(d/2))/d))` using
a wide biased numerator. The original packs the x ratio in the
low halfword and the z ratio in the high halfword. The fixtures
include arbitrarily signed representatives, signed limits, zero,
half ties, exact unit ratios, and both sides of the output cap.

The verifier runs both original dividers, compares their top-level
operands, and checks each native return, SP and r4–r11. Original
execution and memory access are bounded to the declared code
ranges and private stack. Results describe local numerical fields.
The units, runtime producers and eventual pixel response stay open.

The older index labels `0x63ae8b02` as the enclosing CC prologue.
The two verified shared callers actually BL to `0x63ae8b00`,
where an extra stack allocation precedes that prologue. The
function releases those same eight bytes before returning.
The true entry is absent from the fixed index, so this correction
carries no additional function credit.

Use Unicorn 2.1.4, Capstone 5.0.7, Python and the corrected stock
SQLite index. Set PACKET to the directory with both scripts.
Run from the repository root with #424 commit `f0f1bfa0` in the
local Git object history. Membership checks the canonical rows,
both source links, and prior exact-address mentions in the pinned
docs, including the leaf ledger and bundled earlier research.
Optional private proposals can be supplied after the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two extraction receipts match SHA-256
`dec2fad956065355919db937b1fcd7547fe6c6f47d69584e9fd1955fbe705918`.
Two `UNMAPPED → SPEC_READY` rows add about 0.001032 overall
percentage points at the frozen denominator.

### verify.py

```python
"""Verify stock colour scale adjustment and packed two-channel ratios."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ADJUST, PACKED = 0x63d8e874, 0x63d915fa
STACK, RET = 0x10000000, 0x10001000
SP = STACK+2048
CODE = ((ADJUST,0x63d8e89c),(PACKED,0x63d91680),
        (0x63d3c1fe,0x63d3c210),(0x635d9b28,0x635da034),
        (0x63ac40c8,0x63ac40fe),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510))
R = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12))


def adjusted(x,y,_):
    if not y:
        return x
    d=65536+y
    return min(65535,(65536*x+d//2)//d)


def packed(x,d,z):
    half=lambda value:min(65535,(8192*max(0,value)+d//2)//d)
    return half(x)|(half(z)<<16) if d>0 else 0xffffffff


def verify(blob):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}):
        vm.mem_map(page,4096,5)
        vm.mem_write(page,blob[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,3)
    vm.mem_map(RET,4096,5)
    trace=[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (0x635d9b28,0x63ac40c8):
            width=2 if pc==0x635d9b28 else 4
            trace.append(tuple(cpu.reg_read(r) for r in R[:width]))

    def access(cpu,kind,a,n,value,_):
        assert SP-384<=a<a+n<=SP,(hex(a),n)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    cases = {
        ADJUST: product((0,1,2,127,128,255,256,257,32767,32768,65534,65535),
                        (-32768,-32767,-8192,-3,-2,-1,0,1,2,3,8192,32767),(0,)),
        PACKED: product((-2**31,-65536,-1,0,1,2,32767,65535,2**31-1),
                        (-2**31,-1,0,1,2,3,7,8192,65535,2**31-1),
                        (-2**31,-1,0,1,3,8191,65536,2**31-1)),
    }
    digest=sha256()
    counts={}
    saved=tuple(0xdaff1230+i for i in range(8))
    for entry,inputs in cases.items():
        count=0
        for args in inputs:
            x,d,z=args
            trace.clear()
            vm.mem_write(SP-384,b"\xa2"*384)
            for reg,value in zip(R,(*args,0x13fa,*saved)):
                vm.reg_write(reg,value&0xffffffff)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
            vm.emu_start(entry|1,RET,count=2000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert tuple(vm.reg_read(reg) for reg in R[4:])==saved
            expected=adjusted(*args) if entry==ADJUST else packed(*args)
            assert vm.reg_read(R[0])==expected,(hex(entry),args,expected,vm.reg_read(R[0]))
            if entry==ADJUST:
                div=65536+d
                assert trace==([(x*65536+div//2,div)] if d else [])
            else:
                nums=[max(0,val)*8192+d//2 for val in (x,z)]
                assert [call for call in trace if len(call)==4]==([(n&0xffffffff,n>>32,d,0) for n in nums] if d>0 else [])
            digest.update(pack("<I3iI",entry,*args,expected))
            count+=1
        counts[hex(entry)]=count
    return {"image_sha256":SHA,"cases":counts,"outputs_sha256":digest.hexdigest()}


if __name__=="__main__":
    assert __debug__
    img=Path(sys.argv[1]).read_bytes()
    assert len(img)==16_674_456 and sha256(img).hexdigest()==SHA
    print(json.dumps(verify(img),indent=2,sort_keys=True))
```

### membership.py

```python
"""Verify exact CC native entries, caller coupling, and attribution."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards
from verify import BASE, SHA, ADJUST, PACKED

ANCHOR = "f0f1bfa0"
ROWS = {ADJUST:40, PACKED:140}
CALLS = ((0x63ac6b10,0x63ac6a98,ADJUST),(0x63ac83fc,0x63ac82a4,PACKED),
         (0x63ac6c36,0x63ac6a98,0x63ae8b00),(0x63ac84ec,0x63ac82a4,0x63ae8b00))


def check(image,index,prior):
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with shards._connect(index) as db:
        data=shards._signals(db)
        owners=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for entry,size in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[(size,"code","prologue")]
        for site,caller,callee in CALLS:
            i=next(cs.disasm(image[site-BASE:site-BASE+4],site))
            assert (i.mnemonic,i.op_str)==("bl",f"#{callee:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site,caller,callee)).fetchone()
        assert not db.execute("SELECT 1 FROM function WHERE va=0x63ae8b00").fetchone()
    literals="|".join(form for entry in ROWS for form in (hex(entry),str(entry)))
    gitpat=rf"(^|[^[:alnum:]_])({literals})([^[:alnum:]_]|$)"
    result=subprocess.run(["git","grep","-nEi",gitpat,ANCHOR,"--","docs"],capture_output=True,text=True)
    assert result.returncode==1 and not result.stdout,(result.stdout,result.stderr)
    for filename in prior:
        assert not re.search(rf"(?<!\w)(?:{literals})(?!\w)",filename.read_text(),re.I),filename
    return {"denominator":58144,"rows":{hex(a):s for a,s in ROWS.items()},
            "anchor":ANCHOR,"shard":"9R","call_sites":[hex(site) for site,_,_ in CALLS]}


if __name__=="__main__":
    assert __debug__
    stock,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(check(stock.read_bytes(),index,prior),indent=2,sort_keys=True))
```
