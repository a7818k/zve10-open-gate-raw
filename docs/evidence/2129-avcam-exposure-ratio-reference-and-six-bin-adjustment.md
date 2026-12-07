# E2129 — EC SRP exposure ratio and reference selection

Three exact S9R starts share the original EC SRP imaging caller `0x63bbd08c`. E1938 identified that caller through the original `EC: SRP InfoRam : NULL` source witness and followed two of its children to the already credited conversion at `0x63db5234`. This study tests the three callees directly and verifies their original incoming BLs independently. It does not execute the enclosing routine or make any claim about downstream exposure policy.

| Original entry | Indexed bytes | Incoming BL | Complete native returns per image | Proposed grade |
| --- | ---: | --- | ---: | --- |
| `0x63b4cf3c` | 172 | `0x63bbd382` | 180 | DECOMPILED |
| `0x63bbf848` | 92 | `0x63bbd228` | 1,260 | SPEC_READY |
| `0x63bbf8a4` | 196 | `0x63bbd4c4` | 1,920 | SPEC_READY |

All three starts were ungraded on merged `ffd8e757` and integration revision `8e932fc4`. E1938 mentions two as provenance for the conversion child. The shared conversions, getters, dividers and enclosing caller receive no new function credit. This contribution stands independently of E2125.

## Ratio and fallback

The original caller passes a halfword shifted by eight as its unsigned numerator, a halfword divisor, and r3 equal to 2. Its three incoming stack words are 0, 256 and 0. Under the zero first and third flags, `0x63b4cf3c` returns the truncated unsigned quotient for nonzero divisors. A zero divisor returns the supplied fallback if nonzero and otherwise the original numerator. The replay also tests cap selectors 0 and 1, which bound the result to the corresponding original word at `0x63e3c148` (255 or 65535). The known caller's selector 2 leaves the value uncapped. The rounded alternative and the zero-divisor reporting continuation are excluded.

## Reference selection

The original `0x63bbf848` converts fixed input `0xc00` through the stock reference arithmetic, then subtracts 42. Signed r1 at or above this threshold chooses the configured unsigned halfword +0x34. A smaller r1 chooses +0x36. The selected zero value is replaced by 4096. A record word +0x374 equal to 1 overrides with the nonzero +0x36 value. Finally a word +0x798 strictly above unsigned 32768 overrides with the nonzero halfword +0x18 from the second configured record. The return has no non-stack writes.

## Gated six-bin adjustment

The original `0x63bbf8a4` decodes the incoming halfword and the two limit halfwords with the original E1934 conversion. It enables the update when the second input record's word +0x6e8 equals 2, or when the configured byte +0x1c equals 1 and the first input record's byte +0xa4 equals 2. Otherwise it returns the decoded +0x36 limit without storing.

When enabled, the unsigned halfword at the first input +0x42 selects one of six configured halfword increments at +0x30 through +0x3a, from the highest bracket down across thresholds `0xe00`, `0xd00`, `0xc00`, `0xb00` and `0xa00`. It adds the increment to a decoded value below `0xe00`, with a ceiling of `0xe00` on this addition. Values already at or above that ceiling pass through the addition stage. It then takes the minimum with decoded +0x34 followed by the maximum with decoded +0x36. The decoder uses the original prepared reference byte and adds one when the intermediate low byte is 255. The re-encoded low halfword is both the return value and the store at first input +0x2c. The oracle distinguishes equality at each bin boundary, inactive gates, reference-zero/255 handling across the two selectors, and the decoder's low-byte-255 carry.

Private fixture records preserve the packaged pointer slot identities. The test admits numerical halfword codes, byte-sized reference settings and distinct private pages, with fixture controls and signed request values near the selection boundary. It makes no claim about physical units or the live producers of those records. Complete calls check original return PC, register and stack preservation, private-page canaries and every non-stack write. The verifier applies the repository's E0657 correction for Unicorn 2.1.4 at four exact conditional load sites to clear its transient memory-hook ITSTATE copy. Native IT conditions still execute in the current block. The receipt lists the four guarded sites. For each extraction, a second Unicorn instance replays all 1,260 selection fixtures and all 1,920 adjustment fixtures with no hooks or CPSR edits. The independent pass checks the same original return PC, output register, preserved registers, SP, full private-page bytes and stack canaries. Exact ordered memory events come from the instrumented pass.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save both Python fences in `PACKET` and run from the repository root with the two original ILCE-6400 v2.00 file extractions and corrected image-matched SQLite index. Membership defaults to merged `ffd8e757`. The optional integration revision `8e932fc4` passed both membership runs.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is `5743c7da5dedf04dae9772c7b42f266f7a80df3d89c24af5b97fe0140da6af18`.

### verify.py

```python
"""Replay three original numerical callees of the EC SRP imaging caller."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import calcsize, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RATIO, PICK, OFFSET = 0x63b4cf3c, 0x63bbf848, 0x63bbf8a4
SIZES = {RATIO:172,PICK:92,OFFSET:196}
ROOTS = {0x645a8e40:0x6442a168,0x645a7588:0x6433c070,0x645a3504:0x6442feb0}
LIMITS, ADJUST, GATE = ROOTS.values()
REFERENCE, CAPS = 0x64563b2c, 0x63e3c148
A, B, STACK, RET = (0x1d000000 + i*4096 for i in range(4))
SP = STACK+0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = 0xffffffff
CODE = {RATIO:((RATIO,0x63b4cf9c),(0x635d9b28,0x635d9d7a)),
        PICK:((PICK,0x63bbf898),), OFFSET:((OFFSET,0x63bbf958),)}
SHARED = ((0x63db520c,0x63db526c),(0x63b4d2c8,0x63b4d2d2),(0x635d9da0,0x635da022))
BLOCKED = {0x63b4cf60,0x63b4cf78,0x63b4cf82}


def stock(path):
    d=Path(path).read_bytes()
    assert __debug__ and len(d)==16674456 and sha256(d).hexdigest()==SHA
    return d


def trunc(a,b):
    return (1 if a>=0 else -1)*(abs(a)//b)


def conversion(ref):
    return trunc((59-(ref if ref==255 else max(1,min(50,ref))))*256,3)&65535


def replay(image, entry, args, private, writable, expect, writes, stackargs=(), *, hooks=True):
    uc=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code=CODE[entry] if entry==RATIO else (*CODE[entry],*SHARED)
    stock_data = [(0x63b4cf9c,0x63b4cfa0),(CAPS,CAPS+8)] if entry==RATIO else [
        (0x63bbf898,0x63bbf8a4),(0x63bbf958,0x63bbf968),(0x63b4d2d4,0x63b4d2d8),
        *((p,p+4) for p in ROOTS)]
    pages={p for lo,hi in (*code,*stock_data) for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(pages):
        uc.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        uc.mem_write(p,image[p-BASE:p-BASE+4096])
    fixtures={}
    for addr,fmt,values in private:
        page=addr&~4095
        data=fixtures.setdefault(page,bytearray(b"\x93"*4096))
        pack_into(fmt,data,addr-page,*values)
    for p, data in fixtures.items():
        uc.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p in writable else 0))
        uc.mem_write(p,bytes(data))
    uc.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    uc.mem_write(STACK,b"\x71"*4096)
    for i,value in enumerate(stackargs):
        uc.mem_write(SP+4*i,value.to_bytes(4,"little"))
    uc.mem_map(RET,4096,u.UC_PROT_EXEC)
    for i,r in enumerate(REG):
        uc.reg_write(r,args[i]&MASK if i<len(args) else 0x18a60000+i)
    uc.reg_write(arm.UC_ARM_REG_SP,SP)
    uc.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen,reads,repairs=[],[],[]

    def instruction(_,pc,n,__):
        assert pc not in BLOCKED and any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(pc),args,private,hex(uc.reg_read(arm.UC_ARM_REG_CPSR)),hex(uc.reg_read(arm.UC_ARM_REG_SP)))

    def memory(_,kind,a,n,v,__):
        # E0657: remove Unicorn's transient memory-hook IT copy while the
        # running compiled block still enforces the original conditions.
        cpsr=uc.reg_read(arm.UC_ARM_REG_CPSR)
        if cpsr & 0x0600fc00:
            pc=uc.reg_read(arm.UC_ARM_REG_PC)
            assert pc in (0x63bbf868,0x63bbf86a,0x63bbf920,0x63bbf922),hex(pc)
            repairs.append(pc)
            uc.reg_write(arm.UC_ARM_REG_CPSR,cpsr & ~0x0600fc00)
        if SP-128<=a<a+n<=SP or (kind==u.UC_MEM_READ and SP<=a<a+n<=SP+4*len(stackargs)):
            return
        if kind==u.UC_MEM_WRITE:
            seen.append((a,n,v% (1<<(8*n))))
            assert seen[-1:]==writes[len(seen)-1:len(seen)],(entry,args,private,seen,writes)
        else:
            assert any(lo<=a<a+n<=hi for lo,hi in (*stock_data,
                *((p,p+calcsize(fmt)) for p,fmt,_ in private))), (hex(a), n)
            reads.append((a,n))

    if hooks:
        uc.hook_add(u.UC_HOOK_CODE,instruction)
        uc.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    uc.emu_start(entry|1,RET,count=2048)
    got=uc.reg_read(REG[0])
    assert uc.reg_read(arm.UC_ARM_REG_PC)==RET and uc.reg_read(arm.UC_ARM_REG_SP)==SP
    assert got==expect and (not hooks or seen==writes),(hex(entry),args,got,expect)
    assert [uc.reg_read(r) for r in REG[4:12]]==[0x18a60000+i for i in range(4,12)]
    for a,n,v in writes:
        fixtures[a&~4095][a&4095:(a&4095)+n]=v.to_bytes(n,"little")
    for p,data in fixtures.items():
        assert uc.mem_read(p,4096)==data
    assert uc.mem_read(STACK,0x800-128)==b"\x71"*(0x800-128)
    assert uc.mem_read(SP+4*len(stackargs),32)==b"\x71"*32
    if hooks and entry in (PICK,OFFSET):
        clean=replay(image,entry,args,private,writable,expect,writes,stackargs,hooks=False)
        assert clean[4]==got and clean[5:]==[[],[],[]]
    return [entry,args,private,stackargs,got,reads,seen,repairs]


def ratio(image):
    for x,y,cap,fallback in product((0,1,255,256,65535,0xffffff00),(0,1,2,256,65535),(0,1,2),(0,256)):
        expected=x//y if y else (fallback or x)
        if cap<2:
            expected=min(expected,(255,65535)[cap])
        yield replay(image,RATIO,(x,y,0,cap),[],set(),expected,[],(0,fallback,0))


def pick(image):
    for ref,position,base,override,settings in product((0,1,25,50,51,254,255),(-1,0,1),(0,1,2),
          (0x7fff,0x8000,0x8001,0x10000),((0,0,0),(17,0,9),(0,29,13),(17,29,0),(17,29,11))):
        hi,lo,cap=settings
        threshold=((0x1c00-conversion(ref)) & 65535)-42
        control=threshold+position
        expected=(hi if control>=threshold else lo) or 0x1000
        if base==1 and lo:
            expected=lo
        if override>0x8000 and cap:
            expected=cap
        records=[(REFERENCE,"<I",(ref,)),(LIMITS+0x34,"<2H",(hi,lo)),
                 (ADJUST+0x18,"<H",(cap,)),(A+0x374,"<I",(base,)),(A+0x798,"<I",(override,))]
        yield replay(image,PICK,(A,control),records,set(),expected,[])


def offset(image):
    bins=(0x0e00,0x0d00,0x0c00,0x0b00,0x0a00)
    offsets=(3,17,0,47,91,150)
    for ref,code,gate,raw,limits in product((1,50,255), (0x900,*[v+d for v in bins for d in (-1,0,1)]),
        ((2,0,0),(0,1,2),(0,0,2),(0,1,1)),
        (0x1701,0x17ff,0x1900,0x1ba0,0x1d00),((0x2000,0x1700),(0x1a00,0x1800))):
        primary,flag,mode=gate
        delta=conversion(ref)
        def decode(value):
            adjusted=(value-0x1000+delta)&65535
            return (adjusted+int((adjusted&255)==255))&65535
        x,upper,lower=map(decode,(raw,*limits))
        if primary==2 or (flag==1 and mode==2):
            step=offsets[next((i for i,v in enumerate(bins) if code>=v),5)]
            adjusted=min(x+step,0xe00) if x<0xe00 else x
            result=(max(lower,min(upper,adjusted))+0x1000-delta)&65535
            writes=[(A+0x2c,2,result)]
        else:
            result,writes=lower,[]
        records=[(REFERENCE,"<I",(ref,)),(LIMITS+0x34,"<2H",limits),
                 (ADJUST+0x30,"<6H",offsets),(GATE+0x1c,"<B",(flag,)),
                 (A+0x42,"<H",(code,)),(A+0xa4,"<B",(mode,)),(B+0x6e8,"<I",(primary,)),
                 (A+0x2c,"<H",(0xb731,))]
        yield replay(image,OFFSET,(A,B,raw),records,{A},result,writes)


def verify(image):
    for addr,p in ROOTS.items():
        assert unpack_from("<I",image,addr-BASE)==(p,)
    assert unpack_from("<2I",image,CAPS-BASE)==(255,65535)
    results = [list(test(image)) for test in (ratio,pick,offset)]
    return {"image_sha256":SHA,"returns":{hex(r[0][0]):len(r) for r in results},
            "no_hook_returns":{hex(r[0][0]):len(r) for r in results[1:]},
            "itstate_separate_sites":sorted({hex(site) for rows in results for row in rows for site in row[-1]}),
            "transcript_sha256":sha256(json.dumps(results,separators=(",",":")).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the original common caller and unique corrected S9R membership."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, OFFSET, PICK, RATIO, SHA, SIZES, stock

CALLER = 0x63bbd08c
EDGES = {RATIO:0x63bbd382,PICK:0x63bbd228,OFFSET:0x63bbd4c4}
E1938 = "docs/evidence/1938-avcam-reference-exposure-integer-arithmetic.md"


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(site):
        i,=cs.disasm(image[site-BASE:site-BASE+4],site,count=1)
        return i.mnemonic,i.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,site in EDGES.items():
            assert domains.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (SIZES[entry],"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",
                              (entry,)).fetchall()==[(site,CALLER,"bl")]
            assert insn(site)==("bl",f"#{entry:#x}")
    label=b"EC: SRP InfoRam : NULL\0"
    start=0x63f7a737-BASE
    assert image[start:start+len(label)]==label
    assert insn(0x63bbd370)==("lsls","r0, r0, #8")
    assert insn(0x63bbd376)==("stm.w","sp, {r2, r3}")
    assert insn(0x63bbd37a)==("subs","r3, #0xfe")
    assert insn(0x63bbd37c)==("ldrh.w","r1, [r5, #0x71c]")
    assert insn(0x63bbd380)==("str","r2, [sp, #8]")
    assert insn(0x63bbf852)==("bl","#0x63db5234")
    assert insn(0x63bbf94e)==("bl","#0x63db5234")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,lines.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in EDGES
        for entry in EDGES:
            found=subprocess.run(["git","grep","-il",f"{entry:x}",ref,"--","docs"],
                                 text=True,capture_output=True)
            assert found.returncode in (0,1),found.stderr
            hits={line.split(":",1)[1] for line in found.stdout.splitlines()}
            assert hits <= ({E1938} if entry!=RATIO else set()),(ref,hex(entry),hits)
            old=subprocess.check_output(["git","show",f"{ref}:{E1938}"],text=True)
            assert not any(line.lstrip().startswith(f"| {entry:#x} |") for line in old.splitlines())
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entries":{hex(a):n for a,n in SIZES.items()},
            "previous_grades":{ref:dict.fromkeys(map(hex,EDGES),"UNMAPPED") for ref in refs}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```
