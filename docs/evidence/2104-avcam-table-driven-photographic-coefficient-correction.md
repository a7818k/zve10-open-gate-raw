# E2104 — Table-driven photographic coefficient correction and fallback status

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns one 88-byte prologue at `0x63b47c58` to S9R. E2094 identifies it as the caller of the Q16 coefficient multiplier. This record follows the caller through all its returns. Its four original call sites are `0x63b47db6`, `0x63b47e78`, `0x63b47e9e` and `0x63b47f16`, in the same enclosing routine. Each immediately reads a halfword at caller record offset +0x6a4. E1858 already covers the signed quotient. Neither the quotient nor the multiplier is counted again.

The caller takes a starting scalar in r0, a reference operand in r1 and a writable status halfword in r2. The packaged pointer slot at `0x645aa31c` names the numeric record at `0x64331b10`. The fixture stages two words there, a reference at +0x40 and a signed coefficient at +0x44. It retains the original pointer slot and all other record bytes.

1. Subtract the incoming reference operand from the saved reference modulo 2³². If the difference has its sign bit set, write status 6 and return the sign-extended low halfword of the starting scalar. This branch reads neither the coefficient nor the factor table.
2. Otherwise the original leaf at `0x63b4d4c0` reads a little-endian halfword from `0x63e69c38 + 2*i`, where `i = (difference >> 7) & 511`. Every one of the 512 stored entries equals `round(65536 × (2^(i/512) − 1))`. The leaf adds 65536 and shifts left by the high halfword of the difference when that exponent is at most 15. For a larger exponent it returns `0xffffffff` after the same table read.
3. The caller scales the signed coefficient by this signed Q16 factor using E2094's separately rounded fractional terms. A factor of 65536 still calls the multiplier, then writes status 6 and returns the original signed halfword. In the remaining cases the numerator is `0x0f4600f0 − 1000 × scaled`, and the denominator is `factor − 65536`, both reduced to 32 bits. E1858's original signed quotient truncates toward zero. The result is the signed low halfword of the starting scalar minus that quotient, with the status halfword preserved.

The table contains 1,024 stock bytes with SHA-256 `e26cf619da9ebd41672fe9d91dcd9ef257e3b0f1b4cc05c8acf1989b36a7a0ad`. The replay derives its comparison values independently at 60 decimal digits of precision. An initial oracle treated the integer part of the Q16 factor as unsigned. The high-bit cases disagreed at the observed quotient input. The original arithmetic shift at `0x63db5484` and the signed E2094 contract resolve the discrepancy.

Both extractions reproduced 2,728 complete native returns, covering 241 negative differences, 73 unity factors, 1,703 ordinary scaled corrections and 711 cases with the exponent above 15. Exactly 314 returns wrote status 6. The verifier checks every original child invocation, every non-stack read and write, preserved registers, status canaries, the unchanged input record and the native epilogue. All table indices are exercised with four exponent choices, plus signed extrema and modular wrap cases. The proposed SPEC_READY credit covers this one numerical routine. The factor lookup has no exact index row. Physical units and the producer of the staged words remain open.

## Reproduction

Save both Python blocks in `PACKET`. Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. Supply the two independent stock extractions and the corrected image-matched SQLite index. The membership script defaults to merged revision 14eada64. Pass 7b676e10 as an additional prior revision where that Git object is available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64
```

The matching receipt SHA-256 is `5afef7140d746ec71436f6461f9f73b68dd6d47b9971f262569129a446db2ee5`.

### verify.py

```python
"""Verify one original photographic coefficient correction against a fixed-point model."""
from decimal import Decimal, localcontext
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, LOOKUP, MULT, QUOT, DIV = 0x63b47c58, 0x63b4d4c0, 0x63db5472, 0x63db490a, 0x635d9da0
CODE = ((ENTRY,0x63b47ca0),(LOOKUP,0x63b4d4e2),(MULT,0x63db54a4),
        (QUOT,0x63db491a),(DIV,0x635da022))
TABLE, ROOT, RECORD = 0x63e69c38, 0x645aa31c, 0x64331b10
STACK, OUT, RET = 0x1d000000, 0x1d002000, 0x1d003000
SP = STACK+0x800
MASK = 0xffffffff
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def signed(word,width=32):
    mask=(1<<width)-1
    return ((word&mask)^(1<<(width-1)))-(1<<(width-1))


def fractions(data):
    raw=data[TABLE-BASE:TABLE-BASE+1024]
    assert sha256(raw).hexdigest()=="e26cf619da9ebd41672fe9d91dcd9ef257e3b0f1b4cc05c8acf1989b36a7a0ad"
    with localcontext() as ctx:
        ctx.prec=60
        values=[round((Decimal(2)**(Decimal(i)/512)-1)*65536) for i in range(512)]
    assert list(unpack_from("<512H",raw))==values
    return values


def model(values,start,asked,reference,coefficient):
    delta=(reference-asked)&MASK
    calls=[]
    memory=[(0x63b47ca8,4),(0x63b47cac,4),(ROOT,4),(RECORD+0x40,4)]
    if delta&0x80000000:
        return "negative",signed(start,16),True,calls,memory
    index=(delta>>7)&511
    exponent=delta>>16
    factor=MASK if exponent>15 else ((65536+values[index])<<exponent)&MASK
    memory.extend([(0x63b4d4e4,4),(TABLE+2*index,2),(RECORD+0x44,4)])
    calls.extend([(LOOKUP,delta),(MULT,coefficient,factor,16)])
    if factor==65536:
        return "unity",signed(start,16),True,calls,memory
    integral,fraction=divmod(signed(factor),65536)
    value=signed(coefficient)
    scaled=(integral*value+sum(value//(1<<(16-i)) for i in range(16) if fraction&(1<<i)))&MASK
    numerator=(0x0f4600f0-1000*scaled)&MASK
    divisor=(factor-65536)&MASK
    calls.extend([(QUOT,numerator,divisor),(DIV,numerator,divisor)])
    memory.extend([(0x63b47ca0,4),(0x63b47ca4,4)])
    a,b=signed(numerator),signed(divisor)
    quotient=abs(a)//abs(b)
    if (a<0)!=(b<0):
        quotient=-quotient
    return ("saturated" if exponent>15 else "scaled"),signed(start-quotient,16),False,calls,memory


def vectors():
    for i in range(512):
        for exponent in (0,3,15,16):
            delta=(exponent<<16)|(i<<7)|((i*13+exponent)&127)
            asked=(0xfffff800+i*71)&MASK
            yield (0x11228000+i,asked,(asked+delta)&MASK,(0x80000000+i*987013)&MASK)
    for delta in (0,1,127,128,65535,65536,0x7ffff,0xf0000,0xfff80,0xfffff,
                  0x100000,0x7fffffff,0x80000000,0x80000001,0xffffffff):
        for coeff in (0,1,0xffff,0x10000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff):
            for start in (0x7fff,0x8000,0x1234ffff):
                asked=(start*123457)&MASK
                yield start,asked,(asked+delta)&MASK,coeff
    random=Random(2104)
    for _ in range(320):
        yield tuple(random.getrandbits(32) for _ in range(4))


class Replay:
    def __init__(self,data):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        def pages(lo,hi):
            return set(range(lo&~4095,(hi+4095)&~4095,4096))
        code=set().union(*(pages(lo,hi) for lo,hi in CODE))
        ro=pages(TABLE,TABLE+1024)|pages(ROOT,ROOT+4)
        for page in sorted(code|ro):
            mode=u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code else 0)
            vm.mem_map(page,4096,mode)
            vm.mem_write(page,data[page-BASE:page-BASE+4096])
        self.record_page=RECORD&~4095
        self.record=data[self.record_page-BASE:self.record_page-BASE+4096]
        for page in (self.record_page,OUT,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.memory)

    def code(self,vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        arity={LOOKUP:1,MULT:3,QUOT:2,DIV:2}.get(pc)
        if arity:
            self.calls.append((pc,*(vm.reg_read(reg) for reg in REG[:arity])))
        if pc==0x63b47c9e:
            self.epilogue+=1

    def memory(self,vm,access,address,size,value,_):
        if STACK<=address and address+size<=SP:
            return
        if access==u.UC_MEM_READ:
            self.reads.append((address,size))
        else:
            self.writes.append((address,size,value))

    def check(self,values,case,marker):
        start,asked,reference,coefficient=case
        path,expected,signal,calls,reads=model(values,*case)
        record=bytearray(self.record)
        offset=RECORD-self.record_page+0x40
        record[offset:offset+8]=pack("<2I",reference,coefficient)
        out=bytearray(b"\x6b"*4096)
        out[16:18]=pack("<H",marker)
        vm=self.vm
        vm.mem_write(self.record_page,bytes(record))
        vm.mem_write(OUT,bytes(out))
        vm.mem_write(STACK,b"\xa5"*4096)
        args=(start,asked,OUT+16,0x12345678)
        for i,reg in enumerate(REG):
            vm.reg_write(reg,args[i] if i<4 else 0x77880000+i)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        self.calls,self.reads,self.writes,self.epilogue=[],[],[],0
        vm.emu_start(ENTRY|1,RET,count=1400)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and self.epilogue==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(REG[0])==(expected&MASK)
        assert all(vm.reg_read(REG[i])==0x77880000+i for i in range(4,12))
        assert self.calls==calls and self.reads==reads,(case,self.calls,calls,self.reads,reads)
        assert self.writes==([(OUT+16,2,6)] if signal else [])
        if signal:
            out[16:18]=pack("<H",6)
        assert vm.mem_read(self.record_page,4096)==record and vm.mem_read(OUT,4096)==out
        assert vm.mem_read(STACK,64)==b"\xa5"*64 and vm.mem_read(SP,4096-(SP-STACK))==b"\xa5"*(4096-(SP-STACK))
        return path,expected,self.writes,calls


def main():
    data=stock(sys.argv[1])
    values=fractions(data)
    assert unpack_from("<I",data,ROOT-BASE)[0]==RECORD
    vm=Replay(data)
    digest=sha256()
    counts={}; writes=0
    for n,case in enumerate(vectors()):
        path,result,stores,calls=vm.check(values,case,(n*317)&0xffff)
        counts[path]=counts.get(path,0)+1
        writes+=len(stores)
        digest.update(repr((case,path,result,stores,calls)).encode()+b"\n")
    print(json.dumps(dict(image_sha256=SHA,returns=sum(counts.values()),paths=counts,
                          halfword_writes=writes,table_entries=len(values),result_sha256=digest.hexdigest()),indent=2))


if __name__=="__main__":
    main()
```

### membership.py

```python
"""Verify the local coefficient owner, stock table, original calls and prior credit."""
from pathlib import Path
import json
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, LOOKUP, MULT, QUOT, RECORD, ROOT, SHA, TABLE, fractions, stock

PARENT = 0x63b47cb0
INCOMING = (0x63b47db6,0x63b47e78,0x63b47e9e,0x63b47f16)
PRIOR = "docs/evidence/2094-avcam-capture-exposure-blend-and-binary-coefficient-multiplication.md"


def check(data,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def word(a):
        return unpack_from("<I",data,a-BASE)[0]
    def at(a):
        insn=next(decoder.disasm(data[a-BASE:a-BASE+4],a))
        return insn.mnemonic,insn.op_str
    for site in INCOMING:
        assert at(site)==("bl",f"#{ENTRY:#x}") and at(site+4)==("ldrh.w","r3, [r4, #0x6a4]")
    outgoing=((0x63b47c6c,LOOKUP),(0x63b47c78,MULT),(0x63b47c94,QUOT))
    for site,target in outgoing:
        assert at(site)==("bl",f"#{target:#x}")
    probes={0x63b47c5c:("ldr","r3, [pc, #0x48]"),0x63b47c60:("ldr","r2, [pc, #0x48]"),
            0x63b47c62:("add","r3, pc"),0x63b47c64:("ldr","r7, [r3, r2]"),
            0x63b4d4c2:("ldr","r3, [pc, #0x20]"),0x63b4d4c8:("add","r3, pc"),
            0x63b4d4ce:("ldrh.w","r0, [r3, r2, lsl #1]"),
            0x63b47c82:("movs","r3, #6"),0x63b47c84:("strh","r3, [r6]"),
            0x63b47c9c:("sxth","r0, r4"),0x63b47c9e:("pop","{r3, r4, r5, r6, r7, pc}")}
    assert all(at(pc)==op for pc,op in probes.items())
    assert word(0x63b47ca8)+0x63b47c66+word(0x63b47cac)==ROOT and word(ROOT)==RECORD
    assert word(0x63b4d4e4)+0x63b4d4cc==TABLE
    assert (word(0x63b47ca0),word(0x63b47ca4))==(0xfffffc18,0x0f4600f0)
    assert len(fractions(data))==512
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        owner=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[(88,"code","prologue")]
        assert owner.get(ENTRY,"9R")=="9R" and LOOKUP not in sig["functions"]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(a,PARENT,"bl") for a in INCOMING]
        assert db.execute("SELECT site_va,callee_va,kind FROM call_edge WHERE caller_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(a,b,"bl") for a,b in outgoing]
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            body=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,body.splitlines()))
        proc=subprocess.run(["git","grep","-in","63b47c58",ref,"--","docs"],capture_output=True,text=True)
        assert proc.returncode in (0,1),proc.stderr
        for match in proc.stdout.splitlines():
            _,path,_,line=match.split(":",3)
            assert path==PRIOR and ("in `0x63b47c58`" in line or "(0x63b47c78,0x63b47c58)" in line),(path,line)
    return dict(image_sha256=SHA,domain="9R",entry=hex(ENTRY),index_size=88,table_entries=512,
                exact_incoming=4,exact_outgoing=3,prior_refs=refs)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
