# E2092 — Centered extent bounds and paired tracking rectangles

The stock ILCE-6400 v2.00 ORIL has 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index identifies three new S9R owners.

| Entry | Size | Original call provenance |
| --- | ---: | --- |
| `0x63dac30e` | 52 | Two BLs from `0x63da2a26` at `0x63da2a3c` and `0x63da2a4a` |
| `0x63da2a26` | 66 | Six BLs from three original callers. Stock tail branch at `0x63da2a64` to the E2086 clipper `0x63dac2c4` |
| `0x63da5a3c` | 46 | Three BLs, including two in `0x63b0d5e0`, which references `FC/Alg/fc_alg_tracking_face_object.cpp` |

The axis helper reads origin and extent from separate halfwords. If the extent is below the minimum, it subtracts half the growth from the origin and stores the minimum extent. It reads that stored extent again. If it exceeds the maximum, it adds half the shrinkage to the current origin and stores the maximum. Each nonnegative half-difference rounds down, and the stores retain low halfwords. For inverted limits, both branches can run. The verifier covers odd adjustments, zero extents and limits, both one-sided changes, sequential changes, quiet cases, and halfword wrap.

The two-axis owner takes a separate destination in r1, a writable rectangle in r2, a shared minimum in r3 and a frame-limit record through the fifth input slot. It invokes the helper for each axis. Its next pass interprets both packed origins as signed and clears negative values before testing upper bounds. If the origin plus extent exceeds its limit, the first pass substitutes the packed `limit − extent` origin. The tail branch then uses E2086's clip rule on this working record and publishes the result in the destination while preserving the leading word. The verifier checks the mutations of the working geometry as well as the final packed destination. It tests zero extents, zero and small frame limits, out-of-frame values and signed/unsigned halfword extrema.

The paired tracking composer calls the original rectangle constructor twice. It places two 12-byte records at destination +0 and +12. Each starts with the original header word and copies the source halfwords at +4, +6, +8 and +0xa. It writes the low bytes of r3 and the next two input words into destination +0x18 through +0x1a, leaves the following byte untouched and returns the destination pointer. The replay includes byte narrowing and full halfword values. The tracking caller establishes photographic attribution. The meaning of the three byte fields remains open.

The model compares 738 full native returns, including 320 single-axis cases, 400 compositions and 18 paired-record constructions. It checks 5,087 ordered non-stack stores, exact return addresses, restored stack and saved registers, allowed reads and whole-page canaries. The admitted contract uses aligned separate private records. Extents, stored origins and frame limits are halfwords, and scalar minimum and maximum inputs are admitted over the unsigned halfword domain. Input pointer aliasing and larger scalar control words are outside these contracts. The three exact rows qualify for SPEC_READY. E2086's clipper and the unindexed copy and clip helpers receive no new credit. Both `14eada64` and `8b4bdc91` pass the prior-credit audit.

## Reproduction

Save both scripts under `PACKET`. Run with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Trailing revisions add prior-credit checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 8b4bdc91
```

Both extractions yield receipt SHA-256 `42b7242eb8ae4e52d47ff856540dfd1155d46f9e6243a007485e33ef51912d6a`.

### verify.py

```python
"""Replay stock center adjustment, box composition, and paired geometry packing."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
AXIS, BOX, PAIR=0x63dac30e,0x63da2a26,0x63da5a3c
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SRC, LIM, DST, STACK, RET=(0x1d000000+4096*i for i in range(5))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((AXIS,0x63dac33e),(BOX,0x63da2a68),(PAIR,0x63da5a6a),(0x63b05890,0x63b058b0),
      (0x63dac202,0x63dac292),(0x63dac2c4,0x63dac304),(0x63b073e0,0x63b07400),
      (0x63763b60,0x63763b6e))
POOLS=(0x63b058b0,0x63b058b4,0x645a4370,0x63b07400,0x63b07404,0x645a72e8,
       0x63763b70,0x63763b74)


def half(v):
    return v & 0xffff


def signed(v):
    return half(v+32768)-32768


def center(origin,extent,minimum,maximum):
    stages=[]
    if extent<minimum:
        origin,extent=half(origin-(minimum-extent)//2),minimum
        stages.append((origin,extent))
    if extent>maximum:
        origin,extent=half(origin+(extent-maximum)//2),maximum
        stages.append((origin,extent))
    return (origin,extent),stages


def box_axis(origin,extent,minimum,limit):
    (origin,extent),stages=center(origin,extent,minimum,limit)
    origin=max(0,signed(origin))
    if origin+extent>limit:
        origin=signed(limit-extent)
    shifted=half(origin)
    if origin<0:
        origin,extent=0,half(extent+origin)
    if origin+extent>limit:
        extent=half(limit-origin)
    return (origin,extent),stages,shifted


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def case(image,entry,values):
    pages={addr:bytearray(b"\xa5"*4096) for addr in (SRC,LIM,DST)}
    written=[]
    allowed={(va,4) for va in POOLS}
    stack_words=()
    if entry==AXIS:
        x,w,minimum,limit=values
        pack_into("<HH",pages[SRC],0,x,w)
        args=(SRC,SRC+2,minimum,limit)
        _,steps=center(x,w,minimum,limit)
        for x,w in steps:
            written.extend(((SRC,2,x),(SRC+2,2,w)))
        allowed.update(((SRC,2),(SRC+2,2)))
        returned=SRC
    elif entry==BOX:
        x,y,w,h,minimum,limit_w,limit_h=values
        pack_into("<4H",pages[SRC],4,x,y,w,h)
        pack_into("<HH",pages[LIM],4,limit_w,limit_h)
        args=(0,DST,SRC,minimum)
        stack_words=(LIM,)
        final=[]
        for i,(origin,extent,limit) in enumerate(((x,w,limit_w),(y,h,limit_h))):
            result,stages,shifted=box_axis(origin,extent,minimum,limit)
            for origin,extent in stages:
                written.extend(((SRC+4+2*i,2,origin),(SRC+8+2*i,2,extent)))
            final.append((result,shifted))
        for i,(origin,_) in enumerate((center(x,w,minimum,limit_w)[0],center(y,h,minimum,limit_h)[0])):
            if signed(origin)<0:
                written.append((SRC+4+2*i,2,0))
        for i,(input_x,input_w,limit) in enumerate(((x,w,limit_w),(y,h,limit_h))):
            (origin,extent),_=center(input_x,input_w,minimum,limit)
            if max(0,signed(origin))+extent>limit:
                written.append((SRC+4+2*i,2,final[i][1]))
        x,w=final[0][0]
        y,h=final[1][0]
        written.extend((DST+4+2*i,2,v) for i,v in enumerate((x,y,w,h)))
        allowed.update((SRC+4+2*i,2) for i in range(4))
        allowed.update(((LIM+4,2),(LIM+6,2)))
        returned=SP-36
    else:
        first,second,a,b,c=values
        pack_into("<4H",pages[SRC],4,*first)
        pack_into("<4H",pages[LIM],4,*second)
        args=(DST,SRC,LIM,a)
        stack_words=(b,c)
        for i,geometry in enumerate((first,second)):
            written.append((DST+12*i,4,0x644fa520))
            written.extend((DST+12*i+4+2*j,2,v) for j,v in enumerate(geometry))
        written.extend((DST+0x18+i,1,v&255) for i,v in enumerate((a,b,c)))
        allowed.update((p+4+2*i,2) for p in (SRC,LIM) for i in range(4))
        returned=DST

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    stock_pages={p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(stock_pages|{va&~4095 for va in POOLS}):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,data in pages.items():
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p!=LIM else 0))
        vm.mem_write(p,bytes(data))
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    vm.mem_write(SP,b"".join(pack("<I",word) for word in stack_words))
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,args[i] if i<4 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,stores=[],[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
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
    vm.emu_start(entry|1,RET,count=700)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==returned
    assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x77880000+i for i in range(4,12)]
    assert stores==written
    for a,n,v in written:
        pages[a&~4095][a&4095:(a&4095)+n]=v.to_bytes(n,"little")
    assert all(vm.mem_read(p,4096)==v for p,v in pages.items())
    assert vm.mem_read(SP,32)==b"".join(pack("<I",word) for word in stack_words)+b"\xa5"*(32-4*len(stack_words))
    return [entry,values,reads,stores]


def verify(image):
    rows=[case(image,AXIS,args) for args in product((0,1,400,32768,65535),(0,3,8,65535),
                                                    (0,6,9,65535),(0,4,9,65535))]
    rows.extend(case(image,BOX,(half(x),half(y),w,h,minimum,lw,lh)) for (x,y),(w,h),minimum,(lw,lh)
                in product(((-32768,32767),(-12,-7),(0,0),(19,37),(65535,32768)),
                           ((0,0),(3,8),(20,31),(65535,32768)),(0,5,32,65535),
                           ((0,0),(1,7),(19,33),(25,9),(32768,65535))))
    rows.extend(case(image,PAIR,(a,b,m,n,k)) for a,b,(m,n,k) in product(
                ((0,0,0,0),(1,2,3,5),(65535,32768,42,32767)),
                ((3,9,11,17),(32768,65535,0,65535)),((0,1,255),(511,256,1025),(17,83,91))))
    return {"image_sha256":SHA,"axis_returns":sum(row[0]==AXIS for row in rows),
            "box_returns":sum(row[0]==BOX for row in rows),"pair_returns":sum(row[0]==PAIR for row in rows),
            "ordered_stores":sum(len(row[-1]) for row in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check original incoming edges and S9R credit for three rectangle entries."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import AXIS, BASE, BOX, PAIR, SHA, stock

OWNERS={
    AXIS:(52,((0x63da2a3c,BOX),(0x63da2a4a,BOX))),
    BOX:(66,((0x63da2f82,0x63da2f2e),(0x63da2ff6,0x63da2fac),(0x63da3086,0x63da3064),
             (0x63da30a2,0x63da3064),(0x63da30ca,0x63da3064),(0x63da30e6,0x63da3064))),
    PAIR:(46,((0x63b0d6ac,0x63b0d5e0),(0x63b0d8f0,0x63b0d5e0),(0x63da5caa,0x63da5b6c))),
}


def check(data,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(site):
        item,=cs.disasm(data[site-BASE:site-BASE+4],site)
        return item.mnemonic,item.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        dom=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,edges) in OWNERS.items():
            assert dom.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,caller,"bl") for site,caller in edges]
            for site,_ in edges:
                assert instruction(site)==("bl",f"#{va:#x}")
        name=b"FC/Alg/fc_alg_tracking_face_object.cpp"
        va,=db.execute("SELECT s.va FROM string s JOIN string_ref r ON r.string_va=s.va "
                       "WHERE r.function_va=? AND s.text=?",(0x63b0d5e0,name.decode())).fetchone()
        assert data[va-BASE:va-BASE+len(name)+1]==name+b"\0"
    assert instruction(0x63da2a54)==("bl","#0x63dac202")
    assert instruction(0x63da2a64)==("b.w","#0x63dac2c4")
    for site in (0x63da5a4e,0x63da5a58):
        assert instruction(site)==("bl","#0x63b05890")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        found=subprocess.run(["git","grep","-ilE","63dac30e|63da2a26|63da5a3c",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout,(ref,found.stdout,found.stderr)
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "owners":{hex(va):{"size":size,"incoming":[[hex(site),hex(c)] for site,c in edges]}
                      for va,(size,edges) in OWNERS.items()},"uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
