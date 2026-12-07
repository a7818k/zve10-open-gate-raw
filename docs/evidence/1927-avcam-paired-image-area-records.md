# E1927 — Aspect geometry and paired image-area records

The reference is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The image-matched 58,144-row index has SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

| S9R entry | Index extent | Original incoming BL | Returns |
| --- | ---: | --- | ---: |
| `0x63c61bc4` | 212 bytes | `0x63c62050` in `0x63c61e32` | 48 |
| `0x63c63c76` | 210 bytes | `0x63c64286` in `0x63c6412a` | 48 |
| `0x63c61a18` | 428 bytes | `0x636a91c0` in `0x636a91b4` | 48 |

## Shared aspect preparation and distinct writeback

The first two routines use aligned writable object records in r0. They prepare the original `ModuleCalcAspectImageArea` formatter at `0x63c665b8` and call it at `0x63c61c1c` and `0x63c63cce`. The original typeinfo associated with the local formatter object is named `25ModuleCalcAspectImageArea` and linked through original slot `0x645abf18`. E1839 already credits the formatter and its internal ratio selector. Here the two parents receive separate credit for their input adaptation and output publication.

Both parents normalize their selector byte k to k for 0 through 4, to 5 for 6, and to zero otherwise. The six normalized values select five fixed ratios or a supplied two-halfword pair. The replay verifies the native call and the entire 12-byte argument record, including selector and width, height, and custom ratio. Test charts include 160×120, both adjacent dimensions, and larger photographic sizes. The second rectangle can differ from the first at 160×120. The verifier computes both areas independently using the E1839 integer formula.

- `0x63c61bc4` takes the selector from +0x232, the dimensions from +0x2bc/+0x2be and the custom ratio from +0x22c/+0x22e. It copies 56 original bytes from +0x294 to +0x2cc. If the computed second width differs from the input width, it adds the computed second x to the copied x at +0x2f0 and replaces width at +0x2f4. Otherwise it adds the computed second y to the copied y at +0x2f2 and replaces height at +0x2f6. The fixtures distinguish both axes and the unadjusted-size case.
- `0x63c63c76` reads its selector from +0xba, dimensions from +0x100/+0x102 and custom ratio from +0xb4/+0xb6. It publishes all ten u16 formatter outputs consecutively at +0x11c through +0x12e. The pair is width and height followed by two x/y/width/height rectangles.

The written coordinates are low halfwords. The admitted domain uses positive dimensions and custom ratios with representable rectangle outputs and fitting origin additions. Native arithmetic and record copies run to the parents' original return.

## Pack the two image areas

`0x63c61a18` takes a readable source in r0 and a disjoint writable output record in r1. It copies 68 bytes from source +0x244 to destination +0, then copies source word +0x214 to destination +0x44 and ten halfwords from +0x21c to +0x48. Separately it copies 68 bytes from source +0x30c to destination +0xdc, source word +0x2dc to +0x120 and ten halfwords from +0x2e4 to +0x124. The prepared rectangle regions in these groups are transferred as fields. No inferred camera mode meaning is assigned to their bytes.

Each group also writes five u32 values transformed from five source bytes. The first uses source +0x230/+0x231/+0x233/+0x23c/+0x23d and destination +0x5c through +0x6c. The second uses source +0x2f8/+0x2f9/+0x2fb/+0x304/+0x305 and destination +0x138 through +0x148. In order:

1. Preserve 2 or 3, else return one only for byte one.
2. Preserve 2 through 12, else return one only for byte one.
3. Return one only for byte one.
4. Return one only for byte zero.
5. Preserve 2 or 3, else return one only for byte one.

The function separately writes the same normalized aspect byte from +0x232 at destination +0x7c. It copies source +0x3b4 to destination +0x80 (one word), source +0x370 to +0x84 (68 bytes), source +0x35c to +0xc8 (20 bytes), source +0x3b8 to +0x158 (one word), and source +0x3c8 to +0x15c (one halfword).

## Native verification

Each of the 144 native calls returns zero, restores SP and r4–r11, and preserves every destination byte outside the expected writes. The verifier checks the size and multiplicity of every image-record byte read and written. Source bytes and output canaries distinguish the two layouts. The admitted local contracts support SPEC_READY for all three exact entries.

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. Run membership from the repository root with the corrected image-matched SQLite index and optional ledger paths after the database.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Both receipts match SHA-256 `7c8051b0271f8634a9781277b344b0eb01d13c6f90a8b372f084c40dfb37c0d4`. The exact entries were checked against upstream `b2de5a8` and #350 `94ec331`. Their only overlap is E1839's use of `0x63c61bc4` as the formatter's caller, which carries no prior grade for this entry.

### verify.py

```python
"""Replay three original picture-area record methods end to end."""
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
RET,STACK,A,B,DEST,OUT,FLAG=(0x10000000+i*4096 for i in range(7))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=1200,
           stack_bytes=0,calls=()):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    reads=[]
    pcs=[]
    observed=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    map_range(RET, RET + 4, u.UC_PROT_READ | u.UC_PROT_EXEC)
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
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            args = tuple(vm.reg_read(reg) for reg in REGS[:3])
            observed.append((pc,args,bytes(vm.mem_read(args[1],12))))

    def memory(machine,kind,addr,n,value,_):
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            reads.append((addr,n))
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.emu_start(entry|1,RET,count=limit)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return (tuple(vm.reg_read(reg) for reg in REGS), writes, reads, pcs, observed,
            [bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch])
from collections import Counter
from struct import pack_into

COPY_AREA, SCENE_AREA, PACK_AREAS = 0x63C61BC4,0x63C63C76,0x63C61A18
FORMAT, PAIRS = 0x63C665B8,((4,3),(3,2),(16,9),(1,1),(15,9))
SAVED = {r:0x51AE8100+r for r in range(4,12)}
VIEWS = ((0x636C8588,0x636C8596),(0x636C85A0,0x636C85AE))
TYPES = ((0x636B08F4,0x636B0902),(0x636B090C,0x636B091A))
MATH = ((0x636B4704,0x636B4712),(0x636B471C,0x636B472A))
COPY = (0x63AB8098,0x63AB829C)
ZERO = (0x63AB877C,0x63AB8900)
FORMAT_HELPERS = ((0x63C66550,0x63C666DA),(0x635D9B28,0x635DA022))
TABLE_SLOTS = (0x645ACB0C,0x645ABF18,0x645A68AC)
STUBS = (*VIEWS,*TYPES,*MATH)
LITERALS = tuple((lo+16,lo+24) for lo,_ in STUBS)+tuple((x,x+4) for x in TABLE_SLOTS)


def words(buf, offset, count):
    return unpack_from(f"<{count}H",buf,offset)


def coverage(elements):
    return Counter(i for a,n in elements for i in range(a,a+n))


def mapped_aspect(key):
    return key if key<5 else 5 if key==6 else 0


def rectangle_model(key,width,height,a,b):
    common=(width,height,0,0,width,height)
    if (width,height)!=(160,120):
        return common+(0,0,width,height)
    if key<5:
        a,b=PAIRS[key]
    w,h=(120*a)//b,(160*b)//a
    w=(a*h)//b if w>160 else w
    pad=(161-w)//2
    x=pad&~1
    active_w=((w+pad+1)//2)*2-x
    h=(active_w*b)//a if h>120 else h
    detail=(0,(121-h)//2,160,h) if active_w==160 else (x,0,active_w,120)
    return common+detail


def own_result(regs,pcs,last):
    assert regs[0]==0 and regs[4:12]==tuple(SAVED.values()) and pcs[-1]==last


def area_methods():
    result={}
    shapes=((160,120,7,5),(160,120,5,7),(160,121,11,10),(161,120,7,2),(640,480,7,5),(6000,4000,7,2))
    for entry,last in ((COPY_AREA,0x63C61C84),(SCENE_AREA,0x63C63D34)):
        cases=[]
        for key in (0,1,2,3,4,5,6,9):
            for i,(width,height,a,b) in enumerate(shapes):
                obj=bytearray((23*j+13*i+9)&255 for j in range(0x3D0))
                copy_form=entry==COPY_AREA
                tag,size,aspect=(0x232,0x2BC,0x22C) if copy_form else (0xBA,0x100,0xB4)
                obj[tag]=key
                pack_into("<2H",obj,size,width,height)
                pack_into("<2H",obj,aspect,a,b)
                if copy_form:
                    pack_into("<4H",obj,0x2B8,31,45,width,height)
                m=rectangle_model(mapped_aspect(key),width,height,a,b)
                expected=obj[:]
                if copy_form:
                    expected[0x2CC:0x304]=obj[0x294:0x2CC]
                    if m[8]!=width:
                        pack_into("<H",expected,0x2F0,words(obj,0x2B8,1)[0]+m[6])
                        pack_into("<H",expected,0x2F4,m[8])
                        overlay=[(DEST+0x2F0,2),(DEST+0x2F4,2)]
                        extra_read=(DEST+0x2F0,2)
                    else:
                        pack_into("<H",expected,0x2F2,words(obj,0x2BA,1)[0]+m[7])
                        pack_into("<H",expected,0x2F6,m[9])
                        overlay=[(DEST+0x2F2,2),(DEST+0x2F6,2)]
                        extra_read=(DEST+0x2F2,2)
                    out_writes=[(DEST+0x2CC,56),*overlay]
                    data_reads=[(DEST+0x294,56),extra_read]
                else:
                    pack_into("<10H",expected,0x11C,*m)
                    out_writes=[(DEST+0x11C,20)]
                    data_reads=[]
                regs,writes,reads,pcs,calls,(actual,)=replay(entry,{**SAVED,0:DEST},
                    ((entry,last+2),(0x63C712B6,0x63C712D4),ZERO,*FORMAT_HELPERS,*STUBS),
                    original=LITERALS,scratch=((DEST,DEST+len(obj)),),staged=((DEST,obj),),
                    stack_bytes=240,limit=1600,calls=(FORMAT,))
                own_result(regs,pcs,last)
                assert actual==expected
                assert coverage((x,n) for x,n,_ in writes)==coverage(out_writes)
                assert coverage((x,n) for x,n in reads if DEST<=x<DEST+len(obj))==coverage(
                    [(DEST+tag,1),(DEST+size,4),(DEST+aspect,4),*data_reads])
                frame=SP-(0x48 if copy_form else 0x40)
                forwarded = pack("<I4H",mapped_aspect(key),width,height,a,b)
                assert calls==[(FORMAT,(frame+0x28,frame+0x1C,frame+4),forwarded)]
                cases.append([key,width,height,a,b,len(pcs),sha256(actual).hexdigest()])
        result[hex(entry)]=cases
    return result


def ordinary(k, choices=()):
    return k if k in choices else int(k==1)


def pack_methods():
    result=[]
    for i in range(48):
        source=bytearray((19*j+71*i)&255 for j in range(0x3D0))
        source_fields=(0x230,0x231,0x233,0x23C,0x23D,0x232,0x2F8,0x2F9,0x2FB,0x304,0x305)
        for j,p in enumerate(source_fields):
            source[p]=(i+3*j) % 17 if i<34 else (0,1,2,3,6,15,0x7f,0x80,0xff)[(i-34+j)%9]
        output=bytearray(b"\xA3"*0x168)
        expected=output[:]
        copies=((0x244,0,0x44),(0x214,0x44,4),(0x21C,0x48,20),(0x3B4,0x80,4),
                (0x370,0x84,0x44),(0x35C,0xC8,20),(0x30C,0xDC,0x44),(0x2DC,0x120,4),
                (0x2E4,0x124,20),(0x3B8,0x158,4),(0x3C8,0x15C,2))
        for p,q,n in copies:
            expected[q:q+n]=source[p:p+n]
        functions=(lambda k:ordinary(k,(2,3)),lambda k:ordinary(k,range(2,13)),ordinary,
                   lambda k:int(k==0),lambda k:ordinary(k,(2,3)))
        v=[f(source[x]) for f,x in zip(functions,source_fields[:5])]
        v2=[f(source[x]) for f,x in zip(functions,source_fields[6:])]
        pack_into("<5I",expected,0x5C,*v)
        pack_into("<I",expected,0x7C,mapped_aspect(source[0x232]))
        pack_into("<5I",expected,0x138,*v2)
        regs,writes,reads,pcs,_,(actual,)=replay(PACK_AREAS,{**SAVED,0:A,1:DEST},
            ((PACK_AREAS,0x63C61BBA),(0x63C71234,0x63C712D4),COPY,*VIEWS),original=LITERALS,
            readonly=((A,A+len(source)),),scratch=((DEST,DEST+len(output)),),
            staged=((A,source),(DEST,output)),stack_bytes=64,limit=600)
        own_result(regs,pcs,0x63C61BB8)
        assert actual==expected,(i,[hex(j) for j,(l,r) in enumerate(zip(actual,expected)) if l!=r])
        assert coverage((a,n) for a,n,_ in writes)==coverage(
            [(DEST+q,n) for _,q,n in copies]+[(DEST+0x5C,20),(DEST+0x7C,4),(DEST+0x138,20)])
        assert coverage((a,n) for a,n in reads if A<=a<A+len(source))==coverage(
            [(A+p,n) for p,_,n in copies]+[(A+p,1) for p in source_fields])
        result.append([i,*v,*v2,len(pcs),sha256(actual).hexdigest()])
    return result


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"areas":area_methods(),"packed":pack_methods()},indent=2))
```

### membership.py

```python
"""Check indexed ownership and original class/call provenance."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS = ((0x63C61A18,428),(0x63C61BC4,212),(0x63C63C76,210))
CALLS = (
    (0x636A91C0,0x636A91B4,0x63C61A18),
    (0x63C62050,0x63C61E32,0x63C61BC4),
    (0x63C64286,0x63C6412A,0x63C63C76),
    (0x63C61C1C,0x63C61BC4,0x63C665B8),
    (0x63C63CCE,0x63C63C76,0x63C665B8),
)
MODULE = b"25ModuleCalcAspectImageArea"


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    database = Path(sys.argv[2]).resolve()
    db = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)

    def word(address):
        return unpack_from("<I", image, address - BASE)[0]

    for entry, size in ROWS:
        assert owners.get(entry, "9R") == "9R"
        assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (entry,)).fetchall() == [
            (size, "code", "prologue")
        ]
    header=word(0x645ABF18)
    assert header==0x644E9BA0 and word(header)==0
    assert image[word(word(header+4)+4)-BASE:].split(b"\0",1)[0]==MODULE
    disassembler = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, caller, target in CALLS:
        assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                          (site, caller, target)).fetchall() == [("bl",)]
        insn, = disassembler.disasm(image[site - BASE:site - BASE + 4], site)
        assert insn.mnemonic == "bl" and int(insn.op_str[1:], 0) == target
    for name in sys.argv[3:]:
        ledger = Path(name).read_text().lower()
        assert all(f"{entry:08x}" not in ledger and str(entry) not in ledger for entry, _ in ROWS), name
    print(json.dumps({"denominator": 58144, "image_sha256": SHA, "index_sha256": sha256(database.read_bytes()).hexdigest(),
                      "shard": "9R", "rows": [[hex(va), size] for va, size in ROWS],
                      "native_formatter_type": MODULE.decode(),
                      "calls": [[hex(site), hex(caller), hex(target)] for site, caller,target in CALLS],
                      "checked_ledgers": len(sys.argv) - 3}, indent=2))


if __name__ == "__main__":
    main()
```
