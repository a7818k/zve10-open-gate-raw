# E2132 — Photographic geometry record comparisons and ratio

Four original S9R entries support the documented photograph geometry path. E2130 verifies centered rectangle composition in `0x638069b0`. After composing its rectangles, that caller tests the changed-record result to decide whether to invoke an update. The other three routines are direct callees of the focal and geometry record producer `0x63805dfc` documented in E1990 and E2009. The existing centered rectangle, focal-pair and bitmap geometry entries retain their grades.

| Exact entry | Indexed span | Verified original incoming edge and result use | Native returns |
| --- | ---: | --- | ---: |
| `0x63cfd2a2` | 20 | BL `0x63806ad2`, then branch on zero | 1,024 |
| `0x63cfd6a2` | 124 | BL `0x63806226`, then full-word output at record +0x414 | 720 |
| `0x63cfe812` | 78 | BL `0x6380603a`, then byte output at record +0x33c | 2,640 |
| `0x63cfeb60` | 62 | BL `0x638061e0`, then branch on zero | 33 |

The replay executes the four entries directly. It checks complete original returns using aligned private, read-only records and a private stack. Index spans are classifier spans. Each admitted entry returns within its own bounded instruction interval, with original local numerical callees where needed. Physical units, runtime producers of these records and the original caller's downstream behavior remain open.

## Changed-record test

The original wrapper swaps its arguments when calling the comparator, then inverts the equality bit. The comparator reads byte +0, ignores bytes +1 to +3 and checks eight full words at +4 through +0x20. It reads the second argument's lane first at each comparison and stops at the first mismatch. The wrapper returns 0 if every compared lane agrees and 1 otherwise. The replay crosses all 512 compared-lane mismatch masks with an optional difference in ignored padding and checks the complete ordered read trace.

## Stock-table ratio

The original reads the unsigned halfword code at record +0x1da and scales `code − 384` by eight. For integer quotient and remainder `p, i = divmod(8 × (code − 384), 512)`, the stock table stores the nearest integer to `65536 × (2^(i/512) − 1)`. The original adds 65536 and shifts right by −p for negative p, or shifts left by p for 0 through 15 with low-word narrowing. For p above 15 the helper instead returns all ones. The table read occurs even on the all-ones path.

The ratio function returns zero for a divisor result of zero or all ones. Otherwise it reads the unsigned halfword at +0x1d8, shifts it left by 16, interprets that word as signed, divides by 10 with truncation toward zero, and divides the resulting word as unsigned by the original divisor. The zero factor guard belongs to the stock helper contract, while the admitted unsigned halfword code cannot produce a power below −6. The fixtures cover all 64 table indices reachable from the code, exponent changes, high-bit signed intermediate values and the first all-ones code at 1408.

## Geometry class predicates

The shared lookup maps unsigned indices 1 through 7 to stock words `[1, 1, 1, 1, 0, 1, 1]`. Values outside that interval return zero without a table entry read. For `0x63cfe812`, the result is 1 exactly when word +0x3e8 is zero, word +0x51c differs from 2, the lookup for word +0x378 is nonzero, word +0x60 is zero, byte +0x501 is zero, word +0x68 is zero, and word +0xe8 differs from 1. Each short-circuit read is verified at its actual width. The other predicate, `0x63cfeb60`, returns 1 immediately when word +0x40 equals 9. Otherwise the result is one minus the lookup result for word +0x378.

Round 53 proposes **UNMAPPED → SPEC_READY** for these four exact starts only. No tag, caller, internal helper or aggregate denominator is changed by the proposal itself.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save both Python fences in `PACKET` and run from the repository root with the two independently extracted ILCE-6400 v2.00 files and corrected image-matched av-cam SQLite index. Membership defaults to merged `ffd8e757`. Both images passed the checks at `ffd8e757` and optional integration revision `73d1cca5`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Each extraction reproduced 4,417 complete native returns. The verifier checks return values, ordered non-stack read bounds, preserved registers, SP and full-page private record canaries. The matching receipt SHA-256 is `61919b323373e9e1e2fa2748dd5bf2c696f51418d4a573775a806d3e1be24798`.

### verify.py

```python
"""Verify original local photographic record comparison, ratio and selectors."""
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
COMPARE,RATIO,ELIGIBLE,INVERSE = 0x63cfd2a2,0x63cfd6a2,0x63cfe812,0x63cfeb60
SIZES = {COMPARE:20,RATIO:124,ELIGIBLE:78,INVERSE:62}
TABLE, POWER_SLOT, POWER = 0x63e153f4,0x645a3144,0x64590384
A,B,STACK,RET = (0x1d000000+4096*i for i in range(4))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=0xffffffff
MEMBERS=(1,1,1,1,0,1,1)
PREDICATE=((0x6380b564,0x6380b578),)
CODE={COMPARE:((COMPARE,0x63cfd2b6),(0x63cfd24c,0x63cfd2a2)),
      RATIO:((RATIO,0x63cfd6d0),(0x63cfdcf8,0x63cfdcfc),(0x63d0d5c2,0x63d0d5cc),
             (0x639401e4,0x6394021c),(0x635d9da0,0x635da022),(0x635d9b28,0x635d9d7a)),
      ELIGIBLE:((ELIGIBLE,0x63cfe860),*PREDICATE),
      INVERSE:((INVERSE,0x63cfeb7e),*PREDICATE)}
DATA={COMPARE:(),RATIO:((POWER_SLOT,POWER_SLOT+4),(POWER,POWER+1024),(0x6394021c,0x63940224)),
      ELIGIBLE:((0x6380b578,0x6380b57c),(TABLE,TABLE+28)),
      INVERSE:((0x6380b578,0x6380b57c),(TABLE,TABLE+28))}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def replay(image,entry,args,fixtures,expected,exact_reads=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    all_pages={p for a,b in (*CODE[entry],*DATA[entry]) for p in range(a&~4095,(b+4095)&~4095,4096)}
    for p in all_pages:
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    private={}
    for addr,fmt,values in fixtures:
        page=addr&~4095
        buf=private.setdefault(page,bytearray(b"\xb7"*4096))
        pack_into(fmt,buf,addr-page,*values)
    for page,raw in private.items():
        vm.mem_map(page,4096,u.UC_PROT_READ)
        vm.mem_write(page,bytes(raw))
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xac"*4096)
    vm.mem_map(RET,4096,u.UC_PROT_EXEC)
    for i,r in enumerate(REG):
        vm.reg_write(r,args[i] if i<len(args) else 0x193b0000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen=[]

    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE[entry]),(hex(entry),hex(pc))

    def mem(_,kind,a,n,_value,__):
        if SP-128<=a<a+n<=SP:
            return
        assert kind==u.UC_MEM_READ
        assert any(lo<=a<a+n<=hi for lo,hi in (*DATA[entry],
            *((p,p+calcsize(fmt)) for p,fmt,_ in fixtures))), (hex(entry),hex(a),n)
        seen.append((a,n))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    vm.emu_start(entry|1,RET,count=3000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==expected,(hex(entry),fixtures,vm.reg_read(REG[0]),expected)
    assert [vm.reg_read(r) for r in REG[4:12]]==[0x193b0000+i for i in range(4,12)]
    for page,data in private.items():
        assert vm.mem_read(page,4096)==data
    assert vm.mem_read(STACK,0x800-128)==b"\xac"*(0x800-128)
    assert vm.mem_read(SP,32)==b"\xac"*32
    if exact_reads is not None:
        assert seen==exact_reads
    return [hex(entry),args,fixtures,expected,seen]


def compare(image):
    words=(0x12ff0087,0x2a,0x7700,0xfe79ff,0x80000000,0xffffffff,0,0x79,0x24)
    for mask,padding in product(range(512),(0,0x00ff0000)):
        changed=[v ^ (1 << (i+7)) if mask&(1<<i) else v for i,v in enumerate(words)]
        # Preserve the first tested byte except when its own mismatch bit is set.
        changed[0]=(words[0]^int(bool(mask&1)))^padding
        stop=next((i for i in range(9) if mask&(1<<i)),8)
        read=[(p+4*i,1 if i==0 else 4) for i in range(stop+1) for p in (B,A)]
        yield replay(image,COMPARE,(A,B),[(A,"<9I",words),(B,"<9I",changed)],int(bool(mask)),read)


def ratio(image,table):
    for numerator,code in product((0,1,9,99,256,16383,32767,32768,65535),
        (*range(384,448),0,1,8,127,255,383,448,449,511,512,1023,1024,1407,1408,1409,65535)):
        power,cell=divmod((code-384)*8,512)
        factor=(0 if power < -16 else MASK if power>15 else
                (65536+table[cell])>>-power if power<0 else ((65536+table[cell])<<power)&MASK)
        scaled=(numerator<<16)
        scaled=scaled if scaled<(1<<31) else scaled-(1<<32)
        tenth=((1 if scaled>=0 else -1)*(abs(scaled)//10))&MASK
        expected=0 if factor in (0,MASK) else tenth//factor
        data=[(A+0x1d8,"<2H",(numerator,code))]
        reads=[(A+0x1da,2),(0x6394021c,4),(0x63940220,4),(POWER_SLOT,4),(POWER+2*cell,2)]
        if factor not in (0,MASK):
            reads.append((A+0x1d8,2))
        yield replay(image,RATIO,(A,),data,expected,reads)


def selectors(image):
    codes=(0,1,2,3,4,5,6,7,8,0x100,0xffffffff)
    for index,mode in product(codes,(8,9,10)):
        yes=(1<=index<=7 and MEMBERS[index-1])
        reads=[(A+0x40,4)]
        if mode!=9:
            reads.append((A+0x378,4))
            if 1<=index<=7:
                reads.extend([(0x6380b578,4),(TABLE+4*(index-1),4)])
        yield replay(image,INVERSE,(A,),[(A+0x40,"<I",(mode,)),(A+0x378,"<I",(index,))],
                     int(mode==9 or not yes),reads)
    for index,outer,variant,rectangle,crop,aux,result in product(codes,(0,1),(0,1,2,3,0xffffffff),
             (0,1),(0,1),(0,1),(0,1,2)):
        active=not outer and variant!=2 and 1<=index<=7 and MEMBERS[index-1]
        expected=int(active and not (rectangle or crop or aux or result==1))
        fields=((0x378,"<I",index),(0x3e8,"<I",outer),(0x51c,"<I",variant),(0x60,"<I",rectangle),
                (0x501,"<B",crop),(0x68,"<I",aux),(0xe8,"<I",result))
        reads=[(A+0x3e8,4)]
        if not outer:
            reads.append((A+0x51c,4))
        reads.append((A+0x378,4))
        if 1<=index<=7:
            reads.extend([(0x6380b578,4),(TABLE+4*(index-1),4)])
        reads.append((A+0x60,4))
        if not rectangle:
            reads.append((A+0x501,1))
            if not crop:
                reads.append((A+0x68,4))
                if not aux:
                    reads.append((A+0xe8,4))
        yield replay(image,ELIGIBLE,(A,),[(A+off,fmt,(v,)) for off,fmt,v in fields],expected,reads)


def verify(image):
    assert unpack_from("<I",image,POWER_SLOT-BASE)==(POWER,)
    assert unpack_from("<7I",image,TABLE-BASE)==MEMBERS
    table=tuple(round(65536*(2**(i/512)-1)) for i in range(512))
    assert unpack_from("<512H",image,POWER-BASE)==table
    rows=[*compare(image),*ratio(image,table),*selectors(image)]
    return {"image_sha256":SHA,"returns":{hex(e):sum(r[0]==hex(e) for r in rows) for e in SIZES},
            "transcript_sha256":sha256(json.dumps(rows,separators=(",",":")).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify original caller links, exact index entries and absent prior grades."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, COMPARE, ELIGIBLE, INVERSE, RATIO, SHA, SIZES, stock

INCOMING = {COMPARE:(0x63806ad2,0x638069b0),RATIO:(0x63806226,0x63805dfc),
            ELIGIBLE:(0x6380603a,0x63805dfc),INVERSE:(0x638061e0,0x63805dfc)}


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(at):
        i,=cs.disasm(image[at-BASE:at-BASE+4],at,count=1)
        return i.mnemonic,i.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,(site,caller) in INCOMING.items():
            assert domains.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (SIZES[entry],"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(entry,)).fetchall()==[
                (site,caller,"bl")]
            assert insn(site)==("bl",f"#{entry:#x}")
    assert insn(0x63806a30)==("bl","#0x63cfd368")
    assert insn(0x63806a48)==("bl","#0x63cfd368")
    assert insn(0x63806ad6)==("cbz","r0, #0x63806aec")
    assert insn(0x63805fee)==("bl","#0x63cfdd0e")
    assert insn(0x6380603e)==("strb.w","r0, [r4, #0x33c]")
    assert insn(0x638061e4)==("cbz","r0, #0x638061f6")
    assert insn(0x6380622a)==("str.w","r0, [r4, #0x414]")
    assert insn(0x63cfd2aa)==("bl","#0x63cfd24c")
    assert insn(0x63cfd6aa)==("bl","#0x63cfdcf8")
    assert insn(0x63cfe82e)==("bl","#0x6380b564")
    assert insn(0x63cfeb6c)==("bl","#0x6380b564")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in SIZES
        found=subprocess.run(["git","grep","-ilE","|".join(f"{va:x}" for va in SIZES),
                              ref,"--","docs"],text=True,capture_output=True)
        assert found.returncode==1,(ref,found.stdout,found.stderr)
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(name.startswith("docs/evidence/2132-") for name in names.splitlines())
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entries":{hex(va):size for va,size in SIZES.items()},
            "previous_grades":{r:dict.fromkeys(map(hex,SIZES),"UNMAPPED") for r in refs}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```
