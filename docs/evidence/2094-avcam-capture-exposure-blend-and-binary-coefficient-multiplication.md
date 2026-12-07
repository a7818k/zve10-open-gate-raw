# E2094 — Capture-exposure blend and binary coefficient arithmetic

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index includes three previously unmapped S9R starts.

| Entry | Indexed bytes | Original call provenance |
| --- | ---: | --- |
| `0x63db5366` | 240 | `0x63b9454c` in the EC capture owner `0x63b914e4`; `0x63dba68c` in `0x63dba66e` |
| `0x63db5472` | 104 | `0x63b47c78` in `0x63b47c58` |
| `0x63dba66e` | 48 | `0x63b97cb0` and `0x63b97d0c` in `0x63b97b48`; calls the blend at `0x63dba68c` |

For the blend, the EC caller reads a halfword at record +0x1f0 and a count byte from a separate record +0x95. The original writes the returned low halfword back to +0x1f0 after moving three prior values. The caller references the `EC: CapRawDSLR::ECShare is NULL!` format. E1938 mentions the blend start only as the exclusive end of a different function. The blend returns at `0x63db53b6`, before indexed end `0x63db5456`. The multiplier returns at `0x63db54a2`, before indexed end `0x63db54da`. The adapter returns at `0x63dba69c`, ending at its indexed boundary `0x63dba69e`. Each replay starts at its exact indexed entry and follows the original return.

Let A be incoming r0, B the historical value in r1, N the count in r2, G the gate in r3, and T the first stacked byte. If G is nonzero and `abs(B − A) ≤ T`, return B without calling the divider. Otherwise choose divisor `max(1,N)` and form `(A + (divisor − 1) × B) / divisor`. For B greater than A take the mathematical floor. For B at or below A take the ceiling. This is rounding toward A. The original invokes its signed divider on the nonnegative magnitude with a bias of divisor minus one when needed and restores the sign. The replay covers the two directions, both signs, exact and nonexact quotients, the inclusive threshold, a zero count and high stacked bytes that leave the threshold unchanged. The admitted domain encompasses signed-halfword and unsigned-halfword values for A and B, byte counts and thresholds, and a Boolean gate. Intermediate arithmetic is exact within that domain.

The multiplier caller gets the factor from the original table routine at `0x63b4d4c0`, reads an independent coefficient word at record +0x44, and passes shift 16. For signed word V, signed word M and shift S from 0 through 32, split M into its floor integer part and a nonnegative S-bit fractional remainder. The result is V times the integer part plus `floor(V / 2^(S − i))` for each set remainder bit i, reduced modulo 2^32. The original floors each contribution separately. A single final right shift of the full product can give a different answer. The replay checks all 33 shifts, positive and negative coefficients and multipliers, signed word extrema and genuine native register returns. The caller provenance identifies Q16 coefficient use. The physical unit and the broader imaging role of that caller remain open.

The adapter calls the original blend with the current unsigned halfword from r1 and uses r2 as the history unless it is zero, in which case it substitutes the current value. Incoming r3 supplies the count. It reads the low byte of the first stacked word as the gate and the low byte of the second as the threshold. The adapter narrows the blend result to an unsigned halfword, writes one byte through the private r0 destination, and returns the narrowed value. The byte is 1 when that value equals the original current value and 0 otherwise. The verifier compares the original child arguments, exact byte write and the rest of the output page. This establishes a local calculation composed from the same exposure blend. The meanings of other caller fields remain open.

The 780 blend returns include 150 threshold bypasses. All 2,970 multiplier and 320 adapter runs return, with 203 unchanged flags from the adapter. The replay checks exact original divider inputs where present, returned words, stack and register preservation and write bounds. The three exact starts qualify for SPEC_READY for these local numerical contracts. The blend and adapter describe exposure smoothing, and the third operation is fixed-point coefficient multiplication. The evidence does not identify a gamma table or later tone stage. Larger blend operands, signed-overflow behavior in the blend, wider shift counts and upstream calibration remain outside the measured domains.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. The trailing membership refs are optional.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 8b4bdc91
```

Both stock extractions produce receipt SHA-256 `60c8aaaf3abaf5e504683831beaee55fb0355bce23ec612921926c0736318a53`.

### verify.py

```python
"""Compare two original exposure arithmetic functions with integer models."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
MIX,SCALE,DIV,ADAPTER=0x63db5366,0x63db5472,0x635d9da0,0x63dba66e
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK,RET,OUT=0x1d000000,0x1d001000,0x1d002000
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((MIX,0x63db53b8),(SCALE,0x63db54a4),(DIV,0x635da022),(ADAPTER,0x63dba69e))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def mix_oracle(a,b,count,enabled,threshold):
    if enabled and abs(b-a)<=threshold:
        return b,None
    divisor=max(1,count)
    numerator=a+(divisor-1)*b
    away=(numerator<0 and b>a) or (numerator>=0 and b<=a)
    dividend=abs(numerator)+(divisor-1 if away else 0)
    return (dividend//divisor)*(-1 if numerator<0 else 1),(dividend,divisor)


def scale_oracle(v,multiplier,shift):
    place=1<<shift
    whole,remainder=divmod(multiplier,place)
    terms=[v//(place>>bit) for bit in range(shift) if remainder&(1<<bit)]
    return (v*whole+sum(terms))&0xffffffff


def run(image,entry,args,*stack_words):
    expected_write=[]
    expected_mix=[]
    if entry==ADAPTER:
        _,a,b,n=args
        gate,threshold=(word&255 for word in stack_words)
        expected_mix=[(a,b or a,n,gate,threshold)]
        expected,divider=mix_oracle(*expected_mix[0])
        expected&=0xffff
        expected_write=[(OUT,1,int(expected==a))]
    elif entry==MIX:
        expected,divider=mix_oracle(*args,stack_words[0]&255)
        expected&=0xffffffff
    else:
        expected=scale_oracle(*args[:3])
        divider=None
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(pages):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    expected_stack=b"\xa5"*32
    if stack_words:
        expected_stack=b"".join(pack("<I",word) for word in stack_words)+expected_stack[4*len(stack_words):]
        vm.mem_write(SP,expected_stack)
    vm.mem_map(OUT,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(OUT,b"\xa5"*4096)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,(args[i]&0xffffffff) if i<4 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    child=[]
    threshold_reads=[]
    outer_reads=[]
    mixes=[]
    writes=[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if entry==ADAPTER and pc==MIX:
            frame=vm.reg_read(arm.UC_ARM_REG_SP)
            mixes.append((*tuple(vm.reg_read(reg) for reg in REG[:4]),vm.mem_read(frame,1)[0]))
        if pc==DIV:
            child.append(tuple(vm.reg_read(reg) for reg in REG[:2]))
    def memory(_,kind,a,n,v,__):
        if SP-96<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            writes.append((a,n,v&255))
        elif entry==ADAPTER:
            assert n==1 and a in (SP,SP+4)
            outer_reads.append(a)
        else:
            assert a==SP and n==1 and entry==MIX,(hex(a),n)
            threshold_reads.append(a)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=400)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==expected,(entry,args,expected,vm.reg_read(REG[0]))
    assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x77880000+i for i in range(4,12)]
    assert child==([divider] if divider is not None else [])
    assert threshold_reads==([SP] if entry==MIX else [])
    assert vm.mem_read(SP,32)==expected_stack and vm.mem_read(STACK,32)==b"\xa5"*32
    assert mixes==expected_mix and writes==expected_write
    assert outer_reads==([SP+4,SP] if entry==ADAPTER else [])
    output=bytes([expected_write[0][2]])+b"\xa5"*4095 if expected_write else b"\xa5"*4096
    assert vm.mem_read(OUT,4096)==output
    return [entry,args,stack_words,expected,child,writes]


def verify(image):
    mixes=[run(image,MIX,(a,b,n,g),0xa5c31e00|t) for (a,b),n,g,t in product(
           ((0,0),(0,65535),(65535,0),(-32768,32767),(32767,-32768),(-6,-3),(-3,-6),
            (-3,2),(2,-3),(10,12),(12,10),(2,1),(1,2)),(0,1,2,3,17,255),(0,1),(0,1,2,3,255))]
    scales=[run(image,SCALE,(v,m,s,0)) for v,m,s in product(
            (-2147483648,-32769,-3,-1,0,1,3,32767,2147483647),
            (-2147483648,-65537,-1,0,1,3,65535,65536,65537,2147483647),range(33))]
    adapters=[run(image,ADAPTER,(OUT,a,b,n),0xcc00dd00|g,0xee11ff00|t)
              for (a,b),n,g,t in product(((0,0),(0,65535),(65535,0),(7,8),(8,7),
                                             (300,7),(7,300),(65535,65534)),
                                            (0,1,2,17,255),(0,1),(0,1,2,255))]
    rows=mixes+scales+adapters
    return {"image_sha256":SHA,"mix_returns":len(mixes),"scale_returns":len(scales),
            "threshold_bypasses":sum(not row[-2] for row in mixes),
            "adapter_returns":len(adapters),"unchanged_flags":sum(row[-1][0][2] for row in adapters),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check exact exposure arithmetic ownership and prior-credit boundaries."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ADAPTER, BASE, MIX, SCALE, SHA, stock

OWNERS={MIX:(240,((0x63b9454c,0x63b914e4),(0x63dba68c,0x63dba66e))),
        SCALE:(104,((0x63b47c78,0x63b47c58),)),
        ADAPTER:(48,((0x63b97cb0,0x63b97b48),(0x63b97d0c,0x63b97b48)))}
PRIOR="docs/evidence/1938-avcam-reference-exposure-integer-arithmetic.md"


def check(data,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(site):
        i=next(cs.disasm(data[site-BASE:site-BASE+4],site,count=1))
        return i.mnemonic,i.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,incoming) in OWNERS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(a,b,"bl") for a,b in incoming]
            for site,_ in incoming:
                assert insn(site)==("bl",f"#{va:#x}")
        related=b"EC: CapRawDSLR::ECShare is NULL![%d]"
        va,=db.execute("SELECT s.va FROM string s JOIN string_ref x ON x.string_va=s.va "
                      "WHERE x.function_va=? AND s.text=?",(0x63b914e4,related.decode())).fetchone()
        assert data[va-BASE:va-BASE+len(related)+1]==related+b"\0"
    for site,expected in ((0x63b94540,("ldrh.w","r1, [r4, #0x1f0]")),
                          (0x63b94544,("ldrb.w","r2, [sb, #0x95]")),
                          (0x63b9456c,("strh.w","r0, [r4, #0x1f0]")),
                          (0x63b47c6c,("bl","#0x63b4d4c0")),
                          (0x63b47c70,("movs","r2, #0x10")),
                          (0x63b47c74,("ldr","r0, [r7, #0x44]")),
                          (0x63b47c76,("mov","r1, r5"))):
        assert insn(site)==expected,(hex(site),insn(site),expected)
    for site,limit in ((0x63db53b6,"pop"),(0x63db54a2,"pop"),(0x63dba69c,"pop")):
        mnemonic,operands=insn(site)
        assert mnemonic==limit and operands.endswith(", pc}")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        audit=subprocess.run(["git","grep","-inE","63db5366|63db5472|63dba66e",ref,"--","docs"],
                             text=True,capture_output=True)
        assert audit.returncode in (0,1),audit.stderr
        for match in audit.stdout.splitlines():
            _,file,_,line=match.split(":",3)
            assert file==PRIOR and "(MIX,0x63db5366)" in line,(ref,file,line)
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "owners":{hex(va):size for va,(size,_) in OWNERS.items()},"uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
