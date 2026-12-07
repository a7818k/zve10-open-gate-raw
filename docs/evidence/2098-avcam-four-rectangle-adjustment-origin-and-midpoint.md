# E2098 — Four-record rectangle adjustment and origin arithmetic

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns three exact starts to S9R.

| Entry | Index span | Incoming calls |
| --- | ---: | --- |
| `0x63da3064` | 162 bytes | `0x63da3436` in `0x63da32bc` |
| `0x63da29e4` | 66 bytes | `0x63da2f68` in `0x63da2f2e`, and `0x63da2fe0` in `0x63da2fac` |
| `0x63da2802` | 66 bytes | `0x63da3198` and `0x63da31b4` in `0x63da3106` |

The four-record adapter calls E2092's two-axis composer four times. The two callers of the origin constructor also call that composer. The midpoint helper's original caller calls the E2086 clipper. These edges establish rectangle-processing provenance. E2092 cited the first owner solely as a caller. Exact prior-credit checks pass against `14eada64` and `d62591af`.

The four-record adapter takes a writable object with four adjacent 12-byte rectangles and a separate frame-limit record. Each rectangle has four geometry halfwords from +4 through +0xa. The independent model applies the E2092 extent rule to each axis, first expanding a low extent toward the minimum then shrinking toward the frame limit. It shifts the origin by half of each change, rounding the nonnegative half differences down, and packs the intermediate origin. The composer next places the working origin inside the frame and uses E2086's final clip. Records zero and one use the object's unsigned byte at +0x34 as the shared axis minimum. Records two and three use +0x33. The original updates only the four geometry halfwords in each record, in order. It preserves all four leading words and other object fields. The native epilogue returns at `0x63da30f2`, leaving an observed temporary stack address in r0.

The origin constructor prepares a separate output rectangle. For each axis the origin is the low halfword of `floor(source_dimension/2) − floor(requested_extent/2)`. Flooring both operands separately matters when one is odd. The requested horizontal extent comes from r3 and the vertical extent from the low halfword of the first stacked word. The stock header and zero fields are written first, followed by the horizontal origin, both requested extents and then the vertical origin. It returns the destination pointer. Zero and oversized outputs complete and can produce a negative packed origin.

The bin-midpoint helper supplies an original unsigned divider with the full input word and a divisor of one when its input divisor is zero. For divisor D and input V, it returns the signed low halfword of `floor(V/D) × D + floor(D/2)`. The arithmetic word can wrap before narrowing. The native return at `0x63da281a` precedes the nominal indexed end at `0x63da2844`. The following arithmetic starts remain excluded.

The replays use aligned private, disjoint records, all fields at their documented byte, halfword or word widths, and no substituted calls. The 334 complete returns cover 160 four-record compositions, 20 origin constructions and 154 midpoint results, with 2,740 non-stack stores. The fixtures include zero/subminimum frames, wrapped origins, independent extent minima and unsigned extrema. The verifier checks the original return, saved registers, stack, exact allowed reads, ordered stores, unchanged data pages and unsigned-divider inputs. The admitted contracts support SPEC_READY for exactly these three starts. Earlier callers and credited or unindexed children receive no additional grade.

## Reproduction

Save both scripts in `PACKET`. Run with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index from the repository root. Trailing revisions add prior-credit checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 d62591af
```

Both extractions produce receipt SHA-256 `290f4b10a8e411a767a7e18de52f6f4609b8ed10da179ddd73fb492160bba206`.

### verify.py

```python
"""Replay original four-box adjustment, origin derivation and bin midpoint."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
GROUP, ORIGIN, MID=0x63da3064,0x63da29e4,0x63da2802
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SRC, LIM, DST, STACK, RET=(0x1d000000+4096*i for i in range(5))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((GROUP,0x63da30f4),(ORIGIN,0x63da2a26),(MID,0x63da281c),(0x63da2a26,0x63da2a68),
      (0x63dac30e,0x63dac33e),(0x63dac202,0x63dac292),(0x63dac2c4,0x63dac304),
      (0x63b073e0,0x63b07400),(0x63b0a10c,0x63b0a122),(0x63763b60,0x63763b6e),
      (0x63763bc0,0x63763bd8),(0x63da2836,0x63da283a),(0x63da27f0,0x63da27f8),
      (0x635d9b28,0x635d9da0))
POOLS=(0x63b07400,0x63b07404,0x645a72e8,0x63763b70,0x63763b74,0x63763bd8,0x63763bdc)


def half(v):
    return v & 0xffff


def signed(v):
    return half(v+32768)-32768


def center(origin,extent,minimum,maximum):
    if extent<minimum:
        origin,extent=half(origin-(minimum-extent)//2),minimum
    if extent>maximum:
        origin,extent=half(origin+(extent-maximum)//2),maximum
    return origin,extent


def box_axis(origin,extent,minimum,limit):
    origin,extent=center(origin,extent,minimum,limit)
    origin=max(0,signed(origin))
    if origin+extent>limit:
        origin=signed(limit-extent)
    if origin<0:
        origin,extent=0,half(extent+origin)
    if origin+extent>limit:
        extent=half(limit-origin)
    return origin,extent


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def case(image,entry,values):
    pages={addr:bytearray(b"\xa5"*4096) for addr in (SRC,LIM,DST)}
    written=[]
    allowed={(va,4) for va in POOLS}
    stack_words=()
    expected_divisors=[]
    if entry==GROUP:
        rectangles,min_first,min_second,frame=values
        pack_into("<HH",pages[LIM],4,*frame)
        pack_into("<BB",pages[DST],0x33,min_second,min_first)
        args=(DST,LIM,0,0)
        allowed.update(((LIM+4,2),(LIM+6,2),(DST+0x33,1),(DST+0x34,1)))
        for i,(x,y,w,h) in enumerate(rectangles):
            p=DST+12*i
            pack_into("<4H",pages[DST],12*i+4,x,y,w,h)
            minimum=min_first if i<2 else min_second
            x,w=box_axis(x,w,minimum,frame[0])
            y,h=box_axis(y,h,minimum,frame[1])
            allowed.update((p+off,2) for off in (4,6,8,10))
            written.extend((p+4+2*j,2,v) for j,v in enumerate((x,y,w,h)))
        returned=SP-28
    elif entry==ORIGIN:
        width,height,sx,sy=values
        pack_into("<HH",pages[SRC],4,width,height)
        args=(DST,0,SRC,sx)
        stack_words=(0xa57a0000|sy,)
        allowed.update(((SRC+4,2),(SRC+6,2)))
        written=[(DST,4,0x644fa4e0)]+[(DST+off,2,0) for off in (4,6,8,10)]
        written.extend(((DST+4,2,half(width//2-sx//2)),(DST+8,2,sx),(DST+10,2,sy),
                        (DST+6,2,half(height//2-sy//2))))
        returned=DST
    else:
        value,divisor=values
        args=(value,divisor,0,0)
        unit=divisor or 1
        returned=signed((value//unit)*unit+unit//2)&0xffffffff
        expected_divisors=[(value,unit)]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    stock_pages={p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(stock_pages|{va&~4095 for va in POOLS}):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,data in pages.items():
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p==DST else 0))
        vm.mem_write(p,bytes(data))
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    vm.mem_write(SP,b"".join(pack("<I",word) for word in stack_words))
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,args[i] if i<4 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,stores,divisors=[],[],[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==0x635d9b28:
            divisors.append(tuple(vm.reg_read(reg) for reg in REG[:2]))
    def memory(_,kind,a,n,v,__):
        if SP-128<=a<a+n<=SP+4*len(stack_words):
            assert kind==u.UC_MEM_READ or a+n<=SP
            return
        if kind==u.UC_MEM_WRITE:
            stores.append((a,n,v&((1<<(8*n))-1)))
            assert stores==written[:len(stores)],(entry,values,stores,written)
        else:
            assert (a,n) in allowed,(hex(a),n)
            reads.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=1600)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==returned,(entry,values,hex(vm.reg_read(REG[0])),hex(returned))
    assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x77880000+i for i in range(4,12)]
    assert stores==written and divisors==expected_divisors
    for a,n,v in written:
        pages[a&~4095][a&4095:(a&4095)+n]=v.to_bytes(n,"little")
    assert all(vm.mem_read(p,4096)==v for p,v in pages.items())
    assert vm.mem_read(SP,32)==b"".join(pack("<I",word) for word in stack_words)+b"\xa5"*(32-4*len(stack_words))
    return [entry,values,reads,divisors,stores]


def verify(image):
    rows=[case(image,GROUP,(boxes,low,high,frame)) for boxes,low,high,frame in product(
          (((0,1,0,2),(3,4,9,10),(65535,65531,31,20),(31,52,8,77)),
           ((32768,32767,65535,0),(12,8,7,11),(55,63,0,1),(32,37,22,24))),
          (0,5,32,255),(0,9,31,255),((0,0),(1,7),(19,33),(40,74),(65535,32768)))]
    rows.extend(case(image,ORIGIN,(w,h,sx,sy)) for (w,h),(sx,sy) in product(
        ((0,0),(1,255),(2,3),(32,65),(65535,32768)),((0,0),(1,2),(11,12),(65535,65534))))
    rows.extend(case(image,MID,(value,unit)) for value,unit in product(
        (0,1,2,4,5,7,15,16,32767,32768,65535,0x7fffffff,0x80000000,0xffffffff),
        (0,1,2,3,5,16,255,32768,65535,0x80000000,0xffffffff)))
    return {"image_sha256":SHA,"group_returns":sum(row[0]==GROUP for row in rows),
            "origin_returns":sum(row[0]==ORIGIN for row in rows),"midpoint_returns":sum(row[0]==MID for row in rows),
            "ordered_stores":sum(len(row[-1]) for row in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the exact S9R entries and original numerical call lineage."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, GROUP, MID, ORIGIN, SHA, stock

OWNERS={GROUP:(162,((0x63da3436,0x63da32bc),)),
        ORIGIN:(66,((0x63da2f68,0x63da2f2e),(0x63da2fe0,0x63da2fac))),
        MID:(66,((0x63da3198,0x63da3106),(0x63da31b4,0x63da3106)))}
GROUP_EDGES=(0x63da3086,0x63da30a2,0x63da30ca,0x63da30e6)
PRIOR="docs/evidence/2092-avcam-centered-extent-bounds-and-paired-tracking-rectangles.md"


def check(data,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def edge(site,target):
        i,=cs.disasm(data[site-BASE:site-BASE+4],site)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,incoming) in OWNERS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,parent,"bl") for site,parent in incoming]
            for site,_ in incoming:
                edge(site,va)
    for site in GROUP_EDGES:
        edge(site,0x63da2a26)
    for site,target in ((0x63da280e,0x635d9b28),(0x63da29f0,0x63da2836),(0x63da29fc,0x63da2836),
                        (0x63da2a0c,0x63da27f0),(0x63da2a16,0x63da27f0),
                        (0x63da2f82,0x63da2a26),(0x63da2ff6,0x63da2a26),
                        (0x63da3230,0x63dac2c4)):
        edge(site,target)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        found=subprocess.run(["git","grep","-inE","63da3064|63da29e4|63da2802",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1)
        for match in found.stdout.splitlines():
            _,path,_,line=match.split(":",3)
            assert path==PRIOR and "63da3064" in line and any(
                f"(0x{site:08x},0x63da3064)" in line for site in GROUP_EDGES),(ref,path,line)
            assert "63da29e4" not in line and "63da2802" not in line
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "owners":{hex(va):size for va,(size,_) in OWNERS.items()},"uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
