# E2142 — Photographic geometry class and bitmap record

Two new exact S9R entries are local callees of `0x63805dfc`, the focal and geometry record producer documented in E1990, E2009 and E2140. At `0x63805e64` it calls the geometry class selector and then stores the returned byte at +0x25e. At `0x63805e76` it calls the separate geometry bitmap record builder before calling E2009's geometry pair publisher. These are distinct exact function starts from the earlier focal, axis and geometry work.

| Original entry | Indexed bytes | Complete native returns per extraction | Proposed grade |
| --- | ---: | ---: | --- |
| `0x6380b5c8` | 80 | 2,106 | SPEC_READY |
| `0x63cfe4ee` | 622 | 480 | DECOMPILED |

## Geometry class byte

The original returns zero when source word +0x154 is zero, word +0x38 equals one, or byte +0x74 is nonzero. Otherwise it reads the unsigned word at +0x518. Modes 2 through 10 give, in order, values 1, 2, a variant lookup, 1, 1, 3, 2, 2 and 2. Any other mode returns zero. The mode 4 variant lookup takes the word at +0x51c. Variants 1, 2 and 3 read the three packaged words `[1, 1, 2]`, while other values return zero. The stock jump-table byte and optional variant word reads are checked exactly. The function changes no non-stack data.

## Prepared geometry bitmap record

The original builder always initializes a destination byte at +0x11a to zero and initializes 16 slots. At ordinal i it writes halfword 65535 at +0x11c+2i, then byte 0 at +0x13c+i, byte 2 at +0x14c+i and byte 1 at +0x15c+i. It then copies word +0x114 from the source to destination +0x1b4.

For the tested ordinary modes 0, 1, 7 and 8, with an active stock class and source byte +0x5c1 zero, the builder reads all 41 bytes at source +0x5c4 in forward order. It processes each set bit from least to most significant and writes the one-based bit number to the next destination halfword. It also sets that slot's +0x14c lane to 1. The fixture uses source byte +0x547 equal to one, which bypasses the optional per-slot bitmap tests. The original finally publishes the selected count at +0x11a. Fixtures include zero bits, boundary-spanning bits, last-byte bits and 16 selected bits. The active-class path with nonzero +0x5c1 leaves the initialized record and copied word. An inactive class with eleven zero words at +0x4cc also leaves that record. The native return register preserves the initial class result, one or zero, across these admitted routes.

The separate selected-bit conditions for the other masks and special modes remain open. The admitted selected count is at most 16, the initialized capacity. The replay uses disjoint prepared private records and carries no claim about the live sources, later geometry decisions or physical units. The exact read and write event sequence, independent arithmetic and byte layout, preserved registers, restored SP and whole private-page canaries are checked.

## Nominal page accounting

An offline metadata check considered 162 distinct exact indexed function starts in 70 earlier photographic numerical replay packets. Each scratch verifier had to match a verbatim proof in an ordinary image-related evidence note on `f7b2c06e`, and each seed had to have an exact index row, a proposed numerical grade and an address in that published note. No seed owned a literal row in the index's nominal page range. No page receives a proposed grade. This outcome is bounded to that corpus.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. Save the Python fences in `PACKET`. Supply two independent stock ILCE-6400 v2.00 ORIL extractions and the corrected image-matched SQLite index. Membership defaults to `ffd8e757`. Both images also passed the optional integration check at `f7b2c06e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Both extractions reproduced 2,586 native returns with matching receipt SHA-256 `a59e77ed1f7710b2c67aa1ae4aa8464cd97d9f3c7cacb8a49e4091b6684c3635`.

### verify.py

```python
"""Verify stock local geometry class selection and a bounded bitmap record builder."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into,unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SELECT,BUILD=0x6380b5c8,0x63cfe4ee
SIZES={SELECT:80,BUILD:622}
A,B,STACK,RET=(0x1d000000+4096*i for i in range(4))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MAP=0x63e14758
MEMBERS=(1,1,1,1,0,1,1)
MEMBERS_VA=0x63e153f4
CLASS_BY_MODE=(1,2,None,1,1,3,2,2,2)
CODE={SELECT:((SELECT,0x6380b5e0),(0x6380b5ea,0x6380b612),(0x63cfe910,0x63cfe934)),
      BUILD:((BUILD,0x63cfe544),(0x63cfe594,0x63cfe5d0),(0x63cfe5d0,0x63cfe5f4),
             (0x63cfe614,0x63cfe63c),(0x63cfe74c,0x63cfe754),(0x6380b564,0x6380b578))}
DATA={SELECT:((0x6380b5e0,0x6380b5e9),(0x6380b614,0x6380b618),(MAP,MAP+12)),
      BUILD:((0x6380b578,0x6380b57c),(MEMBERS_VA,MEMBERS_VA+28))}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def replay(image,entry,inputs,source,result,reads,writes):
    uc=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in (*CODE[entry],*DATA[entry]) for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(pages):
        uc.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        uc.mem_write(p,image[p-BASE:p-BASE+4096])
    dest=bytearray(b"\x6a"*4096)
    for p,raw,perm in ((A,source,1),(B,dest,3),(STACK,b"\x58"*4096,3),(RET,bytes(4096),5)):
        uc.mem_map(p,4096,perm)
        uc.mem_write(p,bytes(raw))
    for i,r in enumerate(REG):
        uc.reg_write(r,(A,B)[i] if i<2 else 0xc7460000+i)
    uc.reg_write(arm.UC_ARM_REG_SP,SP)
    uc.reg_write(arm.UC_ARM_REG_LR,RET|1)
    got_reads,got_writes=[],[]

    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE[entry]),(hex(entry),hex(pc),inputs)

    def mem(_,kind,a,n,v,__):
        if SP-128<=a<a+n<=SP:
            return
        seen,expected,row=(got_reads,reads,(a,n)) if kind==u.UC_MEM_READ else (
            got_writes,writes,(a,n,v% (1<<(8*n))))
        seen.append(row)
        assert seen[-1:]==expected[len(seen)-1:len(seen)],(hex(entry),inputs,row,expected[len(seen)-1:len(seen)])

    uc.hook_add(u.UC_HOOK_CODE,code)
    uc.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    uc.emu_start(entry|1,RET,count=8500)
    assert uc.reg_read(arm.UC_ARM_REG_PC)==RET and uc.reg_read(arm.UC_ARM_REG_SP)==SP
    assert uc.reg_read(REG[0])==result and got_reads==reads and got_writes==writes,(hex(entry),inputs)
    assert [uc.reg_read(r) for r in REG[4:12]]==[0xc7460000+i for i in range(4,12)]
    for a,n,v in writes:
        dest[a-B:a-B+n]=v.to_bytes(n,"little")
    assert uc.mem_read(A,4096)==source and uc.mem_read(B,4096)==dest
    assert uc.mem_read(STACK,0x800-128)==b"\x58"*(0x800-128)
    assert uc.mem_read(SP,32)==b"\x58"*32
    return [hex(entry),inputs,result,reads,writes]


def selection(image):
    for gate,one,short,mode,variant in product((0,1,0xffffffff),(0,1,2),(0,1,255),
                                               (*range(12),0xffffffff),(0,1,2,3,4,0xffffffff)):
        record=bytearray(b"\xad"*4096)
        values=((0x154,gate),(0x38,one),(0x518,mode),(0x51c,variant))
        for off,v in values:
            pack_into("<I",record,off,v)
        record[0x74]=short
        reads=[(A+0x154,4),(A+0x38,4),(A+0x74,1)]
        result=0
        if gate and one!=1 and not short:
            reads.append((A+0x518,4))
            if 2<=mode<=10:
                reads.append((0x6380b5e0+mode-2,1))
                fixed=CLASS_BY_MODE[mode-2]
                if fixed is None:
                    reads.append((A+0x51c,4))
                    if 1<=variant<=3:
                        reads+= [(0x6380b614,4),(MAP+4*(variant-1),4)]
                        result=(1,1,2)[variant-1]
                else:
                    result=fixed
        yield replay(image,SELECT,(gate,one,short,mode,variant),record,result,reads,[])


def bitmap(image):
    patterns=((),(0,),(7,8),(319,327),(0,2,7,8,31,32,63,64,103,127,133,206,299,319,321,327))
    for category,mode,gate,pattern,word in product((0,1,5,7),(0,1,7,8),(0,1,255),patterns,(0,0x81e5c520)):
        active=1<=category<=7 and MEMBERS[category-1]!=0
        record=bytearray(b"\x87"*4096)
        for off,value in ((0x378,category),(0x37c,mode),(0x114,word)):
            pack_into("<I",record,off,value)
        record[0x547],record[0x5c1]=1,gate
        record[0x4cc:0x4f8]=bytes(44)
        record[0x5c4:0x5ed]=bytes(41)
        for bit in pattern:
            record[0x5c4+bit//8]|=1<<(bit%8)
        reads=[(A+0x378,4)]
        if 1<=category<=7:
            reads.extend(((0x6380b578,4),(MEMBERS_VA+4*(category-1),4)))
        reads.append((A+0x114,4))
        stores=[(B+0x11a,1,0)]
        for i in range(16):
            stores.extend(((B+0x11c+2*i,2,65535),(B+0x13c+i,1,0),
                           (B+0x14c+i,1,2),(B+0x15c+i,1,1)))
        stores.append((B+0x1b4,4,word))
        if active:
            reads.extend(((A+0x37c,4),(A+0x5c1,1)))
            if not gate:
                index=0
                for byte in range(41):
                    reads.append((A+0x5c4+byte,1))
                    for bit in (x for x in pattern if x//8==byte):
                        reads.append((A+0x547,1))
                        stores.extend(((B+0x11c+2*index,2,bit+1),(B+0x14c+index,1,1)))
                        index+=1
                stores.append((B+0x11a,1,len(pattern)))
        else:
            reads.extend((A+0x4cc+4*i,4) for i in range(11))
        yield replay(image,BUILD,(category,mode,gate,pattern,word),record,int(active),reads,stores)


def verify(image):
    assert unpack_from("<3I",image,MAP-BASE)==(1,1,2)
    assert unpack_from("<7I",image,MEMBERS_VA-BASE)==MEMBERS
    rows=[*selection(image),*bitmap(image)]
    return {"image_sha256":SHA,"returns":{hex(e):sum(r[0]==hex(e) for r in rows) for e in SIZES},
            "transcript_sha256":sha256(json.dumps(rows,separators=(",",":")).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify original geometry call provenance and exact S9R index membership."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BUILD, SELECT, SHA, SIZES, stock

CALLER=0x63805dfc
INCOMING={SELECT:(0x63805e64,),BUILD:(0x63805e76,)}


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(at):
        decoded,=cs.disasm(image[at-BASE:at-BASE+4],at,count=1)
        return decoded.mnemonic,decoded.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,sites in INCOMING.items():
            assert domains.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (SIZES[entry],"code","prologue")]
            actual=db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (entry,)).fetchall()
            assert actual==[(site,CALLER,"bl") for site in sites]
            for site in sites:
                assert instruction(site)==("bl",f"#{entry:#x}")
    for site,target in ((0x63806052,0x63cff0dc),(0x63805e7e,0x63cfd432),
                        (0x6380b5cc,0x63cfe910),(0x63cfe4fa,0x6380b564)):
        assert instruction(site)==("bl",f"#{target:#x}")
    assert instruction(0x63805e70)==("strb.w","r0, [r4, #0x25e]")
    assert instruction(0x63805e74)==("mov","r0, r5")
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in SIZES
        found=subprocess.run(["git","grep","-ilE","|".join(f"{va:x}" for va in SIZES),
                              ref,"--","docs"],text=True,capture_output=True)
        assert found.returncode==1,(ref,found.stdout,found.stderr)
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(name.startswith("docs/evidence/2142-") for name in names.splitlines())
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entries":{hex(va):size for va,size in SIZES.items()},
            "previous_grades":{r:dict.fromkeys(map(hex,SIZES),"UNMAPPED") for r in refs}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```
