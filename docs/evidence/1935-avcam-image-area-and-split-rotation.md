# E1935 — Image-area preparation and split-rotation records

The input is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-row SQLite index has SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

| Exact S9R entry | Indexed bytes | Original caller and BL | Proposed grade |
| --- | ---: | --- | --- |
| `0x636b3948` | 336 | `0x636b3a98` at `0x636b3ab4` | SPEC_READY |
| `0x63c6fc3e` | 176 | `0x63c70646` at `0x63c7064c`, `0x63c70b96` at `0x63c70c10` | SPEC_READY |
| `0x63c686f0` | 446 | `0x636b3620` at `0x636b3646` | DECOMPILED |

The first and third entries call E1839's original formatter `0x63c665b8` at `0x636b3a0c` and `0x63c68762`. The local formatter's original typeinfo is `ModuleCalcAspectImageArea`. The split routine is called by an original `ModuleSplitDecodeCopyRotate` table entry at slot `0x644ea23c`. Prior formatter and caller support entries receive no additional credit.

## Paired image-area layout and exact-size replacement

`0x636b3948` takes the destination object in r0 and a disjoint prepared source in r1. It transfers the 68-byte source spans at +0 and +0x7c to destination +4 and +0x80, and the 24-byte rectangle spans at +0x44/+0xc0 to destination +0x48/+0xc4. The eight words at source +0x5c through +0x78 go to destination +0x60/+0x64/+0x78/+0x74/+0x7c/+0x68/+0x6c/+0x70 in that order. The eight corresponding words from source +0xd8 go to destination +0xdc/+0xe0/+0xf4/+0xf0/+0xf8/+0xe4/+0xe8/+0xec.

The native formatter receives the selector word at source +0x170, width and height at +0x14c/+0x14e, and custom ratio halfwords +0x164/+0x166. At exactly 160×120 the parent replaces the second local rectangle at destination +0xc4 with the formatter's 24-byte record, then restores the original source word at +0xc0 and the two original halfwords at +0xc4/+0xc6. The resulting computed geometry halfwords sit at destination +0xcc through +0xda. At all other tested sizes, including 160×121 and 161×120, it preserves the 24-byte copy from source +0xc0. Three more source transfers are +0x168 to +0x100 (4 bytes), +0x184 to +0x118 (4 bytes), and +0x178 to +0x10c (12 bytes). It clears destination words +0xfc/+0x104 and bytes +0x108 through +0x10a.

## Split-rotation records and rounded extents

`0x63c6fc3e` takes one writable aligned object in r0. It copies 124 bytes from +0x38 into +0x158 and then copies those 124 bytes to +0x1d4. It updates the second copy with these fields:

- Word +0x218 is source u32 +0x7c plus twice the product of unsigned halfwords +0x80 and +0x82. The fixtures use ordinary positive sizes and fitting sums. This word is checked only as stored data.
- Halfwords +0x21c/+0x21e and +0x220/+0x222 take the source pairs +0x82/+0x80 and +0x86/+0x84 in that order.
- Halfwords +0x224/+0x226 are the upward 16-aligned versions of source +0x8a/+0x88. Halfwords +0x228/+0x22a copy source +0x8e/+0x8c. Halfwords +0x22c/+0x22e align source +0x92/+0x90 upward to 16.

The source and first copy remain unchanged. Synthetic nominal extents distinguish alignment, field exchange and a positive product.

## Sibling image-area record with source word +0xec equal to one

`0x63c686f0` takes the destination object in r0 and disjoint prepared source in r1. It copies source +0 to destination +4 (68 bytes) and source +0x44 to +0x48 (24 bytes). The eight words at source +0x5c through +0x78 go to destination +0x60/+0x64/+0x68/+0x6c/+0x70/+0x78/+0x74/+0x7c. It also zero-extends source u16 +0xfe into destination u32 +0x228.

The formatter receives source selector +0xf4, dimensions +0xd0/+0xd2, and custom ratio +0xe8/+0xea. The parent copies the result to destination +0xc4. With source u32 +0xec equal to one, it then restores the first eight bytes of that record from source +0x44 and copies a further 68 bytes from source +0 into destination +0x80. The remaining native stores redistribute the first group's four words, publish fixed constants, and clear or copy the other fields checked by the verifier's byte model. The alternate route branches at `0x63c687a4` and leads to a separate consumer. It lies outside this evidence and the grade stays DECOMPILED.

## Native replay

All three groups complete 36 original calls each, with result zero and restored SP and r4–r11. The two formatter callers each exercise six admitted selectors, the exact-size discriminator and the nearby nonmatching sizes. The verifier checks the whole forwarded 12-byte formatter input and compares the entire destination, with exact image-record read and write byte multiplicities. Only complete ordinary calls are counted. The allowed code and data are the image's local copies, math, typeinfo links and fixture records.

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. Run membership from the repository root with the corrected image-matched SQLite index and optional exact ledgers.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

The matching receipts have SHA-256 `dfdc618efd109a08c35a24cc7f8c3ec27ff1cb0e5c77e14f9f2d4886b1ce6607`. None of the three exact owners is already credited on upstream `0e71269`, #356 `4ee5d8c` or #357 `45c5846`. Existing and pending exact proposal sources were also screened for these entries.

### verify.py

```python
"""Replay three original photographic image-layout paths end to end."""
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

SCENE, SPLIT, PREVIEW = 0x636B3948,0x63C6FC3E,0x63C686F0
FORMAT, PAIRS = 0x63C665B8,((4,3),(3,2),(16,9),(1,1),(15,9))
SAVED = {r:0x51AE8100+r for r in range(4,12)}
VIEWS = ((0x636C8FD4,0x636C8FE2),(0x636C8FEC,0x636C8FFA))
TYPES = ((0x636B08F4,0x636B0902),(0x636B090C,0x636B091A))
MATH = ((0x636B4704,0x636B4712),(0x636B471C,0x636B472A))
COPY = (0x63AB8098,0x63AB829C)
ZERO = (0x63AB877C,0x63AB8900)
FORMAT_HELPERS = ((0x63C66550,0x63C666DA),(0x635D9B28,0x635DA022))
TABLE_SLOTS = (0x645ABF18,0x645A68AC,0x645a42cc,)
STUBS = (*VIEWS,*TYPES,*MATH)
LITERALS = tuple((lo+16,lo+24) for lo,_ in STUBS)+tuple((x,x+4) for x in TABLE_SLOTS)


def words(buf, offset, count):
    return unpack_from(f"<{count}H",buf,offset)


def coverage(elements):
    return Counter(i for a,n in elements for i in range(a,a+n))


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


PERM1=(0x60,0x64,0x78,0x74,0x7C,0x68,0x6C,0x70)
PERM2=(0xDC,0xE0,0xF4,0xF0,0xF8,0xE4,0xE8,0xEC)
PERM3=(0x60,0x64,0x68,0x6C,0x70,0x78,0x74,0x7C)
AREAS=((160,120,7,5),(160,120,5,7),(160,121,11,10),(161,120,7,2),(640,480,7,5),(6000,4000,7,2))


def copy_fields(source,target,moves):
    for s,d,n in moves:
        target[d:d+n]=source[s:s+n]


def model_copy(entry, source, expected, dimensions, rectangle):
    pair,override_words,source_reads,dest_reads=[],[],[],[]
    if entry==SCENE:
        pair=[(0,4,0x44),(0x44,0x48,24),(0x7C,0x80,0x44),(0xC0,0xC4,24)]
        pair += [(0x5C+i*4,d,4) for i,d in enumerate(PERM1)]
        pair += [(0xD8+i*4,d,4) for i,d in enumerate(PERM2)]
        misc=((0x168,0x100,4),(0x184,0x118,4),(0x178,0x10C,12))
        zeros=((0xFC,4),(0x104,4),(0x108,3))
        source_reads=[(A+p,4) for p in (0x170,0x14C,0x164)]
        if dimensions==(160,120):
            pair += [(0xC0,0xC4,4),(0xC4,0xC8,2),(0xC6,0xCA,2)]
            override_words=[(DEST+0xC4,24)]
    else:
        pair=[(0,4,0x44),(0x44,0x48,24),(0xFE,0x228,2),(0,0x80,0x44)]
        pair += [(0x5C+i*4,d,4) for i,d in enumerate(PERM3)]
        src2=[(0x44,0xC4,4),(0x48,0xC8,2),(0x4A,0xCA,2)]
        expected[0xC4:0xDC]=pack("<I10H",0,*rectangle)
        pair+=src2
        override_words=[(DEST+0xC4,24),(DEST+0x228,4)]
        misc=((0xEC,0x100,4),(0x104,0x118,4),(0x114,0x22C,4),(0x118,0x230,4),(0x11C,0x234,4))
        source_reads=[(A+p,4) for p in (0xF4,0xD0,0xE8,0xEC)]
        dest_reads=[(DEST+p,4) for p in (0x6C,0x60,0x70,0x64)]
        zeros=((0xE4,4),(0xF4,4),(0xFC,4),(0x104,4),(0x108,3),(0x10C,12))
    copy_fields(source,expected,pair)
    if entry==SCENE and dimensions==(160,120):
        pack_into("<8H",expected,0xCC,*rectangle[2:])
        copy_fields(source,expected,pair[-3:])
    writes=[(DEST+d,n) for _,d,n in (*pair,*misc)]+override_words+[(DEST+d,n) for d,n in zeros]
    copy_fields(source,expected,misc)
    for d,n in zeros:
        expected[d:d+n]=bytes(n)
    if entry==PREVIEW:
        pack_into("<I",expected,0x228,words(source,0xFE,1)[0])
        writes.remove((DEST+0x228,2))
        for p,q in ((0x6C,0xE8),(0x60,0xDC),(0x70,0xEC),(0x64,0xE0)):
            expected[q:q+4]=expected[p:p+4]
            writes.append((DEST+q,4))
        pack_into("<I",expected,0xF0,2)
        pack_into("<I",expected,0xF8,1)
        writes.extend(((DEST+0xF0,4),(DEST+0xF8,4)))
    total_reads=[(A+s,n) for s,_,n in (*pair,*misc)]+source_reads+dest_reads
    return total_reads,writes


def area_cases():
    results={}
    for entry,last in ((SCENE,0x636B3A88),(PREVIEW,0x63C6889A)):
        cases=[]
        for selector in range(6):
            for i,(width,height,a,b) in enumerate(AREAS):
                source=bytearray((i*19+j*31+selector*7)&255 for j in range(0x190))
                if entry==SCENE:
                    offsets=(0x170,0x14C,0x164)
                else:
                    offsets=(0xF4,0xD0,0xE8)
                    pack_into("<I",source,0xEC,1)
                pack_into("<I",source,offsets[0],selector)
                pack_into("<2H",source,offsets[1],width,height)
                pack_into("<2H",source,offsets[2],a,b)
                expected=bytearray(b"\x86"*0x240)
                rectangle=rectangle_model(selector,width,height,a,b)
                expected_reads,expected_writes=model_copy(entry,source,expected,(width,height),rectangle)
                area_code=((SCENE,0x636B3A8A),) if entry==SCENE else (
                    (PREVIEW,0x63C6876A),(0x63C68788,0x63C687CA),(0x63C68808,0x63C6889C))
                regs,writes,reads,pcs,calls,(actual,)=replay(entry,{**SAVED,0:DEST,1:A},
                    (*area_code,COPY,*FORMAT_HELPERS,*STUBS),original=(*LITERALS,(0x636B3A94,0x636B3A98)),
                    readonly=((A,A+len(source)),),scratch=((DEST,DEST+len(expected)),),
                    staged=((A,source),(DEST,b"\x86"*len(expected))),stack_bytes=280,limit=2100,calls=(FORMAT,))
                own_result(regs,pcs,last)
                assert actual==expected,(hex(entry),selector,i,[hex(j) for j,(x,y) in enumerate(zip(actual,expected)) if x!=y])
                assert coverage((x,n) for x,n,_ in writes)==coverage(expected_writes)
                assert coverage((x,n) for x,n in reads if A<=x<A+len(source) or DEST<=x<DEST+len(expected))==coverage(expected_reads)
                assert len(calls)==1 and calls[0][2]==pack("<I4H",selector,width,height,a,b)
                cases.append([selector,width,height,a,b,len(pcs),sha256(actual).hexdigest()])
        results[hex(entry)]=cases
    return results


def split_cases():
    results=[]
    for seed in range(36):
        obj=bytearray((17*i+seed*9)&255 for i in range(0x260))
        pack_into("<I",obj,0x7C,400+37*seed)
        fields=(640+seed,480+seed,3+seed,17+seed,639+seed,479+seed,
                6+seed,123+seed,321+seed,176+seed)
        pack_into("<10H",obj,0x80,*fields)
        expected=obj[:]
        expected[0x158:0x1D4]=expected[0x1D4:0x250]=obj[0x38:0xB4]
        u=unpack_from("<I",obj,0x7C)[0]+2*fields[0]*fields[1]
        align=lambda x:((x+15)//16)*16
        pack_into("<I10H",expected,0x218,u,fields[1],fields[0],fields[3],fields[2],
                  align(fields[5]),align(fields[4]),fields[7],fields[6],
                  align(fields[9]),align(fields[8]))
        regs,writes,reads,pcs,_,(actual,)=replay(SPLIT,{**SAVED,0:DEST},((SPLIT,0x63C6FCEE),
            COPY,(0x63C665A4,0x63C665B8),(0x635D9B28,0x635DA022),*MATH),original=LITERALS,
            scratch=((DEST,DEST+len(obj)),),staged=((DEST,obj),),stack_bytes=112,limit=1300)
        own_result(regs,pcs,0x63C6FCEC)
        assert actual==expected
        assert coverage((x,n) for x,n,_ in writes)==coverage([(DEST+0x158,248),(DEST+0x218,24)])
        assert coverage((x,n) for x,n in reads if DEST<=x<DEST+len(obj))==coverage(
            [(DEST+0x38,124),(DEST+0x158,124),(DEST+0x7C,24)])
        results.append([seed,*fields,u,len(pcs),sha256(actual).hexdigest()])
    return results


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"areas":area_cases(),"split":split_cases()},indent=2))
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
ROWS = ((0x636B3948,336),(0x63C6FC3E,176),(0x63C686F0,446))
CALLS = (
    (0x636B3AB4,0x636B3A98,0x636B3948),
    (0x636B3A0C,0x636B3948,0x63C665B8),
    (0x63C7064C,0x63C70646,0x63C6FC3E),
    (0x63C70C10,0x63C70B96,0x63C6FC3E),
    (0x636B3646,0x636B3620,0x63C686F0),
    (0x63C68762,0x63C686F0,0x63C665B8),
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
    rotate_header,rotate_slot=0x644EA210,0x644EA23C
    assert word(rotate_header)==0 and word(rotate_slot)==0x63C70647
    rotate_type=image[word(word(rotate_header+4)+4)-BASE:].split(b"\0",1)[0]
    assert rotate_type==b"27ModuleSplitDecodeCopyRotate"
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
                      "native_formatter_type": MODULE.decode(), "native_split_caller_type": rotate_type.decode(),
                      "calls": [[hex(site), hex(caller), hex(target)] for site, caller,target in CALLS],
                      "checked_ledgers": len(sys.argv) - 3}, indent=2))


if __name__ == "__main__":
    main()
```
