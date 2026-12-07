# E2119 — Active YC coefficient banks and saturating Q12 multiplication

This supplement extends the E2115 unity-bank evidence for the original YC child at `0x63984d00`. It is a 2,308-byte S9R index row reached by the original BL at `0x6398ba78` in the E1946 lens-shading owner. E2115 assigns it DECOMPILED on `edccaf55`. The new fixtures prove three active local routes and retain that grade. The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes, base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

The original uses the selector-four route when source +0x64 is the word 4. A nonzero byte at source +0x123 takes the active branch. The stock pointer slots resolve the numerical records at `0x64335c58`, `0x6441d848` and `0x643312f4`. Their contents at the examined fields are private fixtures. The original starts by clearing 256 bytes of its private frame through an ARM helper, then publishes one halfword per channel for each of 32 indices. Each channel's output occupies its own 64-byte destination run. The writes interleave in channel order at each index.

With a negative signed byte at coefficient record +0x13d, the source is four precomputed banks at +0x10, +0x50, +0x90 and +0xd0, each with 32 unsigned halfwords. Calibration byte +0x26a selects exactly one of the two Q12 multiplication helpers. Value 1 selects `0x63d44cea` and other admitted values select `0x63d44cd6`. The loop passes 4096 as the first factor and the source halfword as the second. Both therefore return the source capped at 16,383. The helper identity is distinguished by the executed PC and arguments.

The replay also admits a nonnegative coefficient byte at +0x13d with calibration +0x26a other than 1. For group g in 0–2 at selector record +3, the original table at `0x63e209d4` supplies two consecutive bank selectors 2g and 2g+1. At each output index i, E2107's original six-bank reader obtains a halfword from each selected bank at its own axis byte (selector +4 or +5) times the object stride byte plus i. A null bank yields 4096. The two samples and a fixed third sample of 4096 supply the original channel permutation at `0x63f2c0dd`. Its three four-byte rows are [0,2,2,1], [2,1,1,0] and [1,0,0,2]. For each channel, let c be the selected sample and w its calibration byte at +0x42a through +0x42d. Original arithmetic computes the low 32 bits of `(c−4096)×w`, logically shifts right by seven, adds 4096 and retains the low halfword. It passes that halfword and unity 4096 to the truncating Q12 helper. The output equals the narrowed adjusted value capped at 16,383. Fixtures distinguish per-channel fields, negative adjusted products, zero and positive stride, and each combination of paired bank presence.

Separate complete calls to the two original Q12 helpers vary both u16 factors so rounding has observable effects. The first returns `min(16383, floor(a×b/4096))`. The second adds 2048 before the shift, so exact half ties round upward. Both operations fit the 32-bit intermediate for u16 factors. Both native leaf bodies return without touching data memory. The corrected denominator has no exact row for either helper despite 14 direct BLs each. E2107 already credits the exact bank lookup, and the separate indexed `0x63d44d06` uses a different coefficient path outside this proof.

Each extraction verifies 624 native owner returns, with 48 precomputed and 576 stock-permutation cases, 79,872 ordered stores, 18,432 variable bank reads, 6,144 precomputed halfword reads and 9,240 capped outputs. The independent helper corpus adds 512 native returns and 57 operand pairs that distinguish the two rounding rules. The verifier checks original call inputs, return PC, final r0, preserved registers and stack, declared write bounds and output and input canaries. In these active routes r0 matches the final capped halfword. Admitted records are aligned, disjoint, and readable over their declared banks. The positive selector route with calibration +0x26a equal to 1 and other parent modes remain open, so there is no function or tag grade delta.

## Reproduction

Save the two blocks as `verify.py` and `membership.py` together in `PACKET`. Use Capstone 5.0.7, Unicorn 2.1.4 and the corrected image-matched index. Membership defaults to upstream `14eada64`, which precedes E2115. Append `14eada64 edccaf55` to also check the integrated DECOMPILED grade where available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Twin receipt SHA-256 is `070320b7a7c8b073055dd56d64f5b42b69c45c256733e2fd5107d71e9a4db092`.

### verify.py

```python
"""Verify three active numeric routes of the stock YC coefficient-bank owner."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,CLEAR,LOOKUP,TRUNC,ROUND=0x63984d00,0x63ab877c,0x63d44a56,0x63d44cd6,0x63d44cea
CAL,COEFF,SELECT=0x64335c58,0x6441d848,0x643312f4
PAIR,ROUTE=0x63e209d4,0x63f2c0dd
SRC,DST,OBJ,POINTERS,TABLES,STACK,RET=(0x20000000+i*4096 for i in range(7))
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE=((ENTRY,0x63984d6a),(0x63984e64,0x63985010),
      (0x63985b2e,0x63985b34),(CLEAR,0x63ab8800),
      (LOOKUP,0x63d44aa4),(TRUNC,0x63d44d02))
STATIC=(0x639855e4,0x639855e8,0x639855ec,0x639855f0,0x639855fc,0x63985600,
        0x645a99a8,0x645acd50,0x645aaed4)


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def sample(channel,index,salt):
    values=(0,1,2047,4095,4096,4097,8191,16383,16384,32768,65535)
    return values[(channel*3+index+salt)%len(values)]


class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        code={p for lo,hi in CODE for p in range(lo&-4096,(hi+4095)&-4096,4096)}
        rom={va&-4096 for va in (*STATIC,PAIR,ROUTE,CAL,CAL+0x42d,COEFF,SELECT)}
        for page in sorted(code|rom):
            vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code else 0))
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (SRC,OBJ,POINTERS,TABLES):
            vm.mem_map(page,4096,u.UC_PROT_READ)
        for page in (DST,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.read)

    def code(self,vm,pc,width,_):
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        n={CLEAR:3,LOOKUP:4,TRUNC:2,ROUND:2}.get(pc)
        if n:
            self.calls.append((pc,*(vm.reg_read(reg) for reg in REG[:n])))
        if pc==0x63985b30:
            self.epilogue+=1

    def write(self,vm,access,addr,width,value,_):
        if SP-512<=addr<addr+width<=SP:
            return
        assert DST<=addr<addr+width<=DST+0x100
        self.stores.append((addr,width,value&65535))

    def read(self,vm,access,addr,width,value,_):
        if TABLES<=addr<TABLES+4096:
            self.table_reads.append((addr,width))
        if COEFF+0x10<=addr<COEFF+0x110:
            self.direct_reads.append((addr,width))

    def check(self,kind,signed_lane,group,stride,axis,weights,nullmask,salt):
        vm=self.vm
        original=lambda a,n: bytes(vm.mem_read(a,n))
        src=bytearray(b"\x69"*4096)
        pack_into("<I",src,0x64,4)
        pack_into("<I",src,0x130,OBJ)
        src[0x123]=0x80
        vm.mem_write(SRC,bytes(src))
        obj=bytearray(b"\x6a"*4096)
        obj[4]=stride
        pack_into("<I",obj,0x14,POINTERS)
        vm.mem_write(OBJ,bytes(obj))
        pointers=bytearray(b"\x69"*4096)
        blob=bytearray(b"\x39"*4096)
        for bank in range(6):
            pointer=TABLES+bank*512
            pack_into("<I",pointers,4*bank,0 if nullmask>>bank&1 else pointer)
            for i in range(256):
                pack_into("<H",blob,bank*512+2*i,sample(bank,i,salt))
        vm.mem_write(POINTERS,bytes(pointers))
        vm.mem_write(TABLES,bytes(blob))
        vm.mem_write(CAL+0x26a,bytes((kind,)))
        vm.mem_write(CAL+0x42a,bytes(weights))
        coeff=bytearray(b"\x76"*0x140)
        coeff[0x13d]=signed_lane&255
        for j,i in product(range(4),range(32)):
            pack_into("<H",coeff,0x10+64*j+2*i,sample(j,i,salt))
        vm.mem_write(COEFF,bytes(coeff))
        vm.mem_write(SELECT+3,bytes((group,*axis)))
        dst=bytearray(b"\xa5"*4096)
        vm.mem_write(DST,bytes(dst))
        vm.mem_write(STACK,b"\xa5"*4096)
        for i,reg in enumerate(REG):
            vm.reg_write(reg,(SRC,DST)[i] if i<2 else 0x3caba000+i)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

        calls=[(CLEAR,SP-376+0x48,0,256)]
        stores,reads,direct=[],[],[]
        factors=(0,2,2,1,2,1,1,0,1,0,0,2)
        for i in range(32):
            if signed_lane>=0:
                picked=[]
                for side,key in enumerate(axis):
                    bank=2*group+side
                    calls.append((LOOKUP,OBJ,bank,key,i))
                    index=key*stride+i
                    assert index<256
                    null=nullmask>>bank&1
                    if not null:
                        reads.append((TABLES+bank*512+2*index,2))
                    picked.append(4096 if null else sample(bank,index,salt))
                picked.append(4096)
            for ch in range(4):
                if signed_lane>=0:
                    candidate=picked[factors[4*group+ch]]
                    shifted=((candidate-4096)*weights[ch]&0xffffffff)>>7
                    adjustment=(4096+shifted)&65535
                else:
                    direct.append((COEFF+0x10+64*ch+2*i,2))
                    adjustment=sample(ch,i,salt)
                calls.append((ROUND if kind==1 else TRUNC,4096,adjustment))
                dest=DST+64*ch+2*i
                value=min(adjustment,16383)
                pack_into("<H",dst,dest-DST,value)
                stores.append((dest,2,value))
        self.calls,self.stores,self.table_reads,self.direct_reads,self.epilogue=[],[],[],[],0
        vm.emu_start(ENTRY|1,RET,count=15000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and self.epilogue==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(REG[0])==stores[-1][2]
        assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x3caba000+i for i in range(4,12)]
        assert self.calls==calls and self.stores==stores
        assert self.table_reads==reads and self.direct_reads==direct
        assert original(DST,4096)==dst and original(SRC,4096)==src
        assert original(OBJ,4096)==obj and original(POINTERS,4096)==pointers
        assert original(TABLES,4096)==blob and original(COEFF,len(coeff))==coeff
        assert original(CAL+0x26a,1)==bytes((kind,)) and original(CAL+0x42a,4)==bytes(weights)
        assert original(SELECT+3,3)==bytes((group,*axis))
        assert original(STACK,64)==b"\xa5"*64 and original(SP,64)==b"\xa5"*64
        return (sha256(dst).hexdigest(),len(stores),len(reads),len(direct),sum(v==16383 for _,_,v in stores))


    def check_multiplier(self, entry, a, b):
        vm=self.vm
        for i,reg in enumerate(REG):
            vm.reg_write(reg,(a,b)[i] if i<2 else 0x5bab0000+i)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.mem_write(STACK,b"\xd5"*4096)
        self.calls,self.stores,self.table_reads,self.direct_reads,self.epilogue=[],[],[],[],0
        memory=[]
        def visit(_,kind,address,width,value,opaque):
            memory.append((kind,address,width))
        hook=vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,visit)
        try:
            vm.emu_start(entry|1,RET,count=64)
        finally:
            vm.hook_del(hook)
        quotient,remainder=divmod(a*b,4096)
        expected=min(16383,quotient+int(entry==ROUND and remainder>=2048))
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(REG[0])==expected
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x5bab0000+i for i in range(4,12)]
        assert self.calls==[(entry,a,b)] and not memory
        assert vm.mem_read(STACK,4096)==b"\xd5"*4096
        return expected


def verify(image):
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    assert [word(a) for a in (0x645a99a8,0x645acd50,0x645aaed4)]==[CAL,COEFF,SELECT]
    assert unpack_from("<6I",image,PAIR-BASE)==(0,1,2,3,4,5)
    assert image[ROUTE-BASE:ROUTE-BASE+12]==bytes((0,2,2,1,2,1,1,0,1,0,0,2))
    replay=Replay(image)
    cases=[]
    for kind,lane,salt in product((0,1,2,255),(-128,-1),range(6)):
        args=(kind,lane,0,1,(0,0),(0,0,0,0),0,salt)
        cases.append((args,replay.check(*args)))
    for kind,lane,group,(stride,axis),weights,salt in product(
        (0,2,255),(0,127),range(3),((0,(0,3)),(7,(2,9))),
        ((0,1,127,128),(129,255,65,200)),range(2)):
        for null in (0,1,2,3):
            args=(kind,lane,group,stride,axis,weights,null<<(2*group),salt)
            cases.append((args,replay.check(*args)))
    factors=(0,1,127,2047,2048,2049,4095,4096,4097,8191,8192,16382,16383,16384,32768,65535)
    multipliers=[]
    for a,b in product(factors,repeat=2):
        trunc=replay.check_multiplier(TRUNC,a,b)
        rounded=replay.check_multiplier(ROUND,a,b)
        multipliers.append((a,b,trunc,rounded))
    assert any(trunc!=rounded for _,_,trunc,rounded in multipliers)
    return {"image_sha256":SHA,"native_returns":len(cases),
            "precomputed_returns":sum(item[0][1]<0 for item in cases),
            "lookup_returns":sum(item[0][1]>=0 for item in cases),
            "ordered_stores":sum(item[1][1] for item in cases),
            "bank_halfword_reads":sum(item[1][2] for item in cases),
            "precomputed_halfword_reads":sum(item[1][3] for item in cases),
            "capped_outputs":sum(item[1][4] for item in cases),
            "helper_returns":2*len(multipliers),
            "rounding_discriminators":sum(a!=b for _,_,a,b in multipliers),
            "case_sha256":sha256(json.dumps([cases,multipliers]).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify the active YC owner, stock table sources and exact denominator limits."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from tools.research import avcam_shards
from verify import BASE,CAL,COEFF,ENTRY,LOOKUP,PAIR,ROUND,ROUTE,SELECT,SHA,TRUNC,stock


def verify(image_path,index_path,refs):
    data=stock(image_path)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(data[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    def word(va):
        return unpack_from("<I",data,va-BASE)[0]
    with sqlite3.connect(Path(index_path).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (2308,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()==[
            (0x6398ba78,0x6398b7d8,"bl")]
        for va in (TRUNC,ROUND):
            assert not db.execute("SELECT 1 FROM function WHERE va=?",(va,)).fetchall()
            edges=db.execute("SELECT site_va,kind FROM call_edge WHERE callee_va=?",(va,)).fetchall()
            assert len(edges)==14
            for site,kind in edges:
                assert kind=="bl" and insn(site)==("bl",f"#{va:#x}")
        assert db.execute("SELECT size FROM function WHERE va=?",(LOOKUP,)).fetchone()==(144,)
        assert db.execute("SELECT size FROM function WHERE va=?",(0x63d44d06,)).fetchone()==(72,)
    assert insn(0x6398ba78)==("bl",f"#{ENTRY:#x}")
    got=word(0x639855e4)+0x63984d14
    assert got==0x645a21e4
    assert word(got+word(0x639855e8))==CAL
    assert word(got+word(0x639855ec))==COEFF
    assert word(got+word(0x639855f0))==SELECT
    assert insn(0x63984ed8)==("add","r4, pc") and word(0x639855fc)+0x63984edc==PAIR
    assert insn(0x63984efc)==("add","r4, pc") and word(0x63985600)+0x63984f00==ROUTE
    assert insn(0x63984d54)==("bne.w","#0x63984eb4")
    assert insn(0x63984d68)==("blt","#0x63984e64")
    assert insn(0x63984ec4)==("blt","#0x63984fc0")
    for site in (0x63984eec,0x63984f06):
        assert insn(site)==("bl",f"#{LOOKUP:#x}")
    prior={}
    for ref in refs:
        files=subprocess.check_output(("git","ls-tree","-r","--name-only",ref,"docs/evidence"),text=True)
        record=[path for path in files.splitlines() if "/2115-" in path]
        if not record:
            assert ref=="14eada64",ref
            prior[ref]="UNMAPPED"
        else:
            path,=record
            note=subprocess.check_output(("git","show",f"{ref}:{path}"),text=True)
            assert "`0x63984d00` | 2,308" in note and "UNMAPPED → DECOMPILED" in note
            prior[ref]="DECOMPILED"
    return {"image_sha256":SHA,"entry":hex(ENTRY),"index_size":2308,"domain":"9R",
            "prior_grades":prior,"unindexed_helpers":[hex(TRUNC),hex(ROUND)]}


if __name__=="__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
