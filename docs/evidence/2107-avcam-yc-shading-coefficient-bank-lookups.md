# E2107 — YC lens-shading coefficient bank lookups

The stock ILCE-6400 v2.00 ORIL has 16,674,456 bytes at `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns exact S9R prologues `0x63984c78` (136 bytes) and `0x63d44a56` (144 bytes). E1946 names the original YC lens-shading gain path at `0x6398b7d8`. Its BL at `0x6398ba78` reaches `0x63984d00`, which directly calls both readers. The membership verifier confirms all 32 incoming BLs to the first reader and all eight to the second, in `0x63984d00` and `0x63985604`. It checks prior credit against `14eada64` and `13128e48`.

The first reader selects one of four pointers at offsets +0x70, +0x74, +0x78 and +0x7c in the object record reached through +0xc. A null selection returns zero without loading dimension bytes or coefficients. Let `d1..d4` be the four unsigned bytes at object +1 through +4, and `s0..s2` the low bytes of three incoming stack words. The index within a present bank is

```text
(((r3 × d1 + s0) × d2 + s1) × d3 + s2) × d4 + r2
```

where r2 and r3 are the incoming index words. The original loads the unsigned halfword at this index and returns that value minus 4096 as a 32-bit word. It reads only the low byte of each of the three stack words, including on the null path. The replay uses nonzero high-byte sentinels in those words and distinct contents in every candidate bank.

The second reader selects one of six pointers at offsets +0 through +0x14 in a record reached through object +0x14. A null selection returns 4096 before reading the stride. Otherwise it returns the zero-extended halfword at index `r2 × u8(object+4) + r3`. The fixtures independently vary both indices and the byte stride. Some use coefficient values 0, 4095, 4096, 4097, 32768 and 65535 to distinguish bias and extension.

Across both readers, 3,724 native calls return, including 1,792 four-bank calls and 1,932 six-bank calls. Exactly 1,862 calls select a null bank. The verifier checks exact table and coefficient reads, preserved private records, stack restoration and the native return. The admitted contracts use valid selectors 0–3 and 0–5, aligned disjoint private objects and sufficient readable capacity for the computed halfword. The fixtures include independent increments of every index component and zero stride/dimension values. The first reader's out-of-range selector routes to a report and stays outside the replay. The local lookup and null fallback contracts support SPEC_READY for the two exact starts. The evidence does not assign physical meaning to individual banks or extend to their live calibration.

## Reproduction

Save the two scripts under `PACKET`. Run with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Trailing baseline revisions are optional.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 13128e48
```

Both stock extractions produce receipt SHA-256 `7dae58d9aa564b7a69cba546d06344e0febaac246ea38c6acc17d900b47e0a11`.

### verify.py

```python
"""Compare the two stock YC coefficient bank readers with independent indexing."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, FOUR, SIX = 0x635c6000, 0x63984c78, 0x63d44a56
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJ, PTRS, STACK, RET, BANK0 = (0x1d000000+4096*i for i in range(5))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE={FOUR:((FOUR,0x63984c90),(0x63984c94,0x63984ce2),(0x63984cf0,0x63984cfc)),
      SIX:((SIX,0x63d44a60),(0x63d44a66,0x63d44aa4))}
JUMP={FOUR:0x63984c90,SIX:0x63d44a60}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def case(image,entry,selector,present,shape,coords,pattern):
    obj=bytearray(b"\xa5"*4096)
    ptrs=bytearray(b"\x91"*4096)
    base=0x70 if entry==FOUR else 0
    bank_count=4 if entry==FOUR else 6
    assert 0<=selector<bank_count
    bank=BANK0+4096*selector
    for i in range(bank_count):
        pointer=BANK0+4096*i if (i!=selector or present) else 0
        pack_into("<I",ptrs,base+4*i,pointer)
    reads=[(JUMP[entry]+selector,1)]
    stack_words=()
    if entry==FOUR:
        origin,major,minor1,minor2,minor3=coords
        lane_count,slab_count,row_count,row_stride=shape
        obj[1:5]=bytes(shape)
        pack_into("<I",obj,0xc,PTRS)
        reads.extend(((OBJ+0xc,4),(PTRS+base+4*selector,4)))
        if present:
            reads.extend((OBJ+i,1) for i in (3,2,4,1))
        stack_words=(0x88776600|minor1,0x44332200|minor2,0x1234ab00|minor3)
        lane=major*lane_count+minor1
        plane=lane*slab_count+minor2
        row=plane*row_count+minor3
        index=row*row_stride+origin
        args=(OBJ,selector,origin,major)
    else:
        r,c=coords
        width,=shape
        obj[4]=width
        pack_into("<I",obj,0x14,PTRS)
        reads.extend(((OBJ+0x14,4),(PTRS+4*selector,4)))
        if present:
            reads.append((OBJ+4,1))
        index=r*width+c
        args=(OBJ,selector,r,c)
    assert 0<=index<2048
    value=(0,4095,4096,4097,32768,65535,(257*index+7919*selector+32311)&65535)[pattern]
    result=(value-4096 if entry==FOUR else value) if present else (0 if entry==FOUR else 4096)
    if present:
        reads.append((bank+2*index,2))
    stack=bytearray(b"\xa5"*4096)
    word_bytes=b"".join(pack("<I",v) for v in stack_words)
    stack[0x800:0x800+len(word_bytes)]=word_bytes

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {lo&~4095 for lo,_ in CODE[entry]}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for addr,data in ((OBJ,obj),(PTRS,ptrs)):
        vm.mem_map(addr,4096,u.UC_PROT_READ)
        vm.mem_write(addr,bytes(data))
    for i in range(bank_count):
        p=BANK0+4096*i
        raw=bytearray(pack("<H",(137+253*i+pattern)&0xffff)*2048)
        if i==selector and present:
            pack_into("<H",raw,2*index,value)
        vm.mem_map(p,4096,u.UC_PROT_READ)
        vm.mem_write(p,bytes(raw))
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,bytes(stack))
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,args[i] if i<4 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    actual,stack_reads=[],[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE[entry]),hex(pc)
    def memory(_,kind,a,n,v,__):
        if SP-32<=a<a+n<=SP:
            return
        if SP<=a<a+n<=SP+len(word_bytes):
            assert kind==u.UC_MEM_READ and n==1
            stack_reads.append(a)
        else:
            assert kind==u.UC_MEM_READ and (a,n) in reads,(hex(a),n)
            actual.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=100)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==result&0xffffffff
    assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x77880000+i for i in range(4,12)]
    assert vm.mem_read(OBJ,4096)==obj and vm.mem_read(PTRS,4096)==ptrs
    assert vm.mem_read(SP,32)==stack[0x800:0x820]
    assert vm.mem_read(STACK,32)==b"\xa5"*32
    assert actual==reads,(entry,selector,actual,reads)
    assert stack_reads==([SP,SP+4,SP+8] if entry==FOUR else [])
    return [entry,selector,present,shape,coords,pattern,index,result,actual,stack_reads]


def verify(image):
    coord4=((0,0,0,0,0),(1,0,0,0,0),(0,1,0,0,0),(0,0,1,0,0),(0,0,0,1,0),
            (0,0,0,0,1),(4,7,3,2,1),(4,1,2,3,255))
    coord6=((0,0),(1,0),(0,1),(3,7),(9,17),(4,255))
    rows=[case(image,FOUR,s,p,sh,c,v) for s,p,sh,c,v in product(range(4),(0,1),
          ((1,1,1,1),(2,3,4,5),(0,0,0,0),(2,1,0,7)),coord4,range(7))]
    rows.extend(case(image,SIX,s,p,sh,c,v) for s,p,sh,c,v in product(range(6),(0,1),
                ((0,),(1,),(7,),(255,)),coord6,range(7)) if sh[0]*c[0]+c[1]<2048)
    return {"image_sha256":SHA,"four_bank_returns":sum(row[0]==FOUR for row in rows),
            "six_bank_returns":sum(row[0]==SIX for row in rows),
            "null_returns":sum(not row[2] for row in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify exact S9R coefficient bank owners, their callers and prior credits."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, FOUR, SIX, SHA, stock

PARENT, SIBLING = 0x63984d00, 0x63985604
SITES={
    FOUR:{
        PARENT:(0x639850ee,0x63985108,0x63985122,0x6398513c,0x63985156,0x63985172,0x6398518e,
                0x639851aa,0x63985252,0x6398526e,0x6398528a,0x639852a6,0x639852c2,0x639852e0,
                0x639852fe,0x63985324),
        SIBLING:(0x6398563a,0x63985654,0x6398566e,0x63985688,0x639856a2,0x639856be,0x639856da,
                 0x639856f6,0x6398579e,0x639857ba,0x639857d6,0x639857f2,0x6398580e,0x6398582c,
                 0x6398584a,0x63985870)},
    SIX:{
        PARENT:(0x63984d90,0x63984daa,0x63984eec,0x63984f06,0x639854b2,0x639854c6),
        SIBLING:(0x639859fe,0x63985a12)},
}
SIZES={FOUR:136,SIX:144}


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def branch(site,target):
        i,=cs.disasm(image[site-BASE:site-BASE+4],site)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in SIZES.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            emitted=sorted((site,parent,"bl") for parent,sites in SITES[va].items() for site in sites)
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==emitted
            for site,_,_ in emitted:
                branch(site,va)
        assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=?",(PARENT,)).fetchall()==[
            (0x6398ba78,0x6398b7d8)]
        for va in (0x63f26b58,0x63f26bb0):
            name,=db.execute("SELECT text FROM string WHERE va=?",(va,)).fetchone()
            assert name.startswith("YC: SHD::CalcLensShdGain")
            raw=name.encode()+b"\0"
            assert image[va-BASE:va-BASE+len(raw)]==raw
            assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",
                              (0x6398b7d8,va)).fetchone()
    branch(0x6398ba78,PARENT)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in SIZES
        audit=subprocess.run(["git","grep","-ilE","63984c78|63d44a56",ref,"--","docs"],
                             text=True,capture_output=True)
        assert audit.returncode==1 and not audit.stdout,(ref,audit.stdout,audit.stderr)
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "owners":{hex(va):{"size":size,"incoming_calls":sum(map(len,SITES[va].values()))}
                      for va,size in SIZES.items()},"uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
