# E2101 — Rectangle side selection, centering and paired publication

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns these three exact starts to S9R.

| Entry | Bytes | Original incoming calls |
| --- | ---: | --- |
| `0x63da2f2e` | 126 | `0x63da42f8` in `0x63da42ac` |
| `0x63da2fac` | 116 | `0x63da42dc` in `0x63da42ac` |
| `0x63da2a68` | 92 | `0x63da2fc4` in `0x63da2fac` |

Both adapters call the E2098 rectangle-origin constructor and the E2092 centered-extent composer. The composer runs the E2086 clipper. The earlier records cite the two adapter addresses as callers and cite the selector address as the exclusive end of the composer. Membership establishes these three entries independently and checks prior credit on `14eada64` and `7b676e10`.

Both adapters take a writable destination, source dimensions, frame limits and a numeric scalar. The input dimension and frame records supply two unsigned halfwords at +4 and +6. The packaged pointer slot `0x645a5c6c` resolves to `0x643b64d8`. The verifier stages a private read-only parameter record at that address. The original parameter-copy routine reads its 41 individual bytes and writes destination +0x31 through +0x59 in order. It normalizes the bytes from parameter offsets +0x80, +0x81, +0x8b and +0x8c to zero or one. The other fields are copied at their original width. The fixtures verify their order with distinct source bytes and varied numerical inputs. The source of live parameter values remains open.

The first adapter takes half the scalar rounded down. If the copied byte at +0x36 is nonzero, the original divides that half by it and retains the low halfword quotient. That side seeds both rectangle extents. The E2098 constructor subtracts half the requested side from half each source dimension. E2092 adjusts both axes using minimum byte +0x33 and the separate frame limits, then publishes the result through the original clipper. The first output is the geometry at +0x18 and the four halfwords are copied into the record at +0x24. Each leading word remains intact.

The second adapter obtains its initial square side from the distinct selector at `0x63da2a68`. The selector reads the small and large extent bytes at +0x34/+0x35 and the low and high knot bytes at +0x4a/+0x4b. It writes the large extent to both +0x5a and +0x5c before testing the inputs. If large is at most small, high is at most low, or the scalar exceeds high, it retains the initial writes. For ordered endpoints and scalar below low, it overwrites both halfwords with small. Otherwise it overwrites both with `small + floor((large − small) × (scalar − low) / (high − low))`. The zero and inverted knot intervals never divide. The second adapter constructs and clamps that square using minimum byte +0x34. It publishes geometry first at +0 and then +0xc, preserving the two leading words.

The numerical model admits aligned, disjoint private records with unsigned halfword source dimensions, frame limits and scalar fields, and byte-sized parameters. The replay samples that domain, including width extrema and transitions between adjacent knots. It compares actual writes, original divider arguments, register returns, stack restoration and whole-page canaries. The 3,216 complete returns include 2,304 first-adapter, 768 second-adapter and 144 selector cases. They cover zero frames and dimensions, crossed extent and knot bounds, adjacent and exact knot inputs, width extrema, and initial versus overwrite store order. The original adapters return at `0x63da2f98` and `0x63da300c`, leaving a temporary stack-record address in r0. The selector returns via `0x63da2aa0` or `0x63da2abe`, and its two output halfwords define the selected side. Each native instruction executes unchanged in the bounded paths. These contracts support SPEC_READY for the three entries on the documented private-record domain. No grade is assigned to the common caller or any other child.

## Reproduction

Save both scripts under `PACKET`. Run with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Optional trailing revisions add prior-credit checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 7b676e10
```

Both stock extractions produce receipt SHA-256 `67ecc5ae75d2c3ccfd981e81db856e668de133a90ec618a762cac0506eb7f9d3` and 152,596 ordered non-stack stores.

### verify.py

```python
"""Replay the original paired rectangle adapters and local size interpolation."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
DIRECT,SCALED,BLEND=0x63da2f2e,0x63da2fac,0x63da2a68
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SRC, LIM, DST, STACK, RET=(0x1d000000+4096*i for i in range(5))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
PARAM=0x643b64d8
SLOT=0x645a5c6c
OFFSETS=(0x2b,0x1e,0x1f,0x28,0x29,0x2a,0xfa,0x2d,0x7a,0x2e,0x2f,
         *range(0x34,0x40),*range(0x5c,0x60),0x80,0x81,0x82,0x83,0x8d,0x85,
         0x8e,0xa0,0xa1,0x8b,0x8c,0x88,0x89,0x8a)
BOOL={0x80,0x81,0x8b,0x8c}
CODE=((DIRECT,0x63da2f9a),(SCALED,0x63da300e),(BLEND,0x63da2ac0),(0x63b1c074,0x63b1c19a),
      (0x63b01c48,0x63b01c60),(0x63763c08,0x63763c16),(0x63b0a144,0x63b0a15a),
      (0x63da29e4,0x63da2a68),(0x63dac30e,0x63dac33e),(0x63dac202,0x63dac292),
      (0x63dac2c4,0x63dac304),(0x63b073e0,0x63b07400),(0x63763b60,0x63763b6e),
      (0x63763bc0,0x63763bd8),(0x63da281c,0x63da283a),(0x63da27f0,0x63da27f8),
      (0x635d9da0,0x635da022))
POOLS=(0x63b07400,0x63b07404,0x645a72e8,0x63763b70,0x63763b74,0x63763bd8,0x63763bdc,
       0x63b1c19c,0x63b1c1a0,SLOT,0x63b01c60,0x63b01c64,0x645a2aec,0x63763c18,0x63763c1c)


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


def choose(small,large,low,high,x):
    if large<=small or high<=low or x>high:
        return large,False,None,large-small
    if x<low:
        return small,True,None,large-small
    numerator=(large-small)*(x-low)
    result=small+numerator//(high-low)
    return result,True,(numerator,high-low),result


def case(image,entry,values):
    pages={addr:bytearray(b"\xa5"*4096) for addr in (SRC,LIM,DST)}
    written=[]
    allowed={(va,4) for va in POOLS}
    stack_words=()
    expected_divisors=[]
    if entry==BLEND:
        small,large,low,high,x=values
        for off,v in ((0x34,small),(0x35,large),(0x4a,low),(0x4b,high)):
            pages[DST][off]=v
            allowed.add((DST+off,1))
        args=(DST,x,0,0)
        result,changed,division,returned=choose(small,large,low,high,x)
        returned&=0xffffffff
        if division is not None:
            expected_divisors.append(division)
        for pair in ([large,result] if changed else [large]):
            written.extend((DST+off,2,pair) for off in (0x5a,0x5c))
    else:
        extent,frame,minimum_a,minimum_b,large,scale,low,high,x=values
        params=bytearray((37*i+19)&255 for i in range(0x100))
        for k,off in enumerate(sorted(BOOL)):
            params[off]=0 if (x>>k)&1 else 9+k
        for target,v in ((0x1f,minimum_b),(0x28,minimum_a),(0x29,large),(0x2a,scale),(0x5e,low),(0x5f,high)):
            params[target]=v
        pack_into("<HH",pages[SRC],4,*extent)
        pack_into("<HH",pages[LIM],4,*frame)
        args=(DST,SRC,LIM,x)
        config=[int(bool(params[o])) if o in BOOL else params[o] for o in OFFSETS]
        written.extend((DST+0x31+i,1,v) for i,v in enumerate(config))
        allowed.update((PARAM+o,1) for o in OFFSETS)
        allowed.update(((LIM+4,2),(LIM+6,2),(SRC+4,2),(SRC+6,2)))
        allowed.update((DST+o,1) for o in (0x33,0x34,0x35,0x36,0x4a,0x4b))
        if entry==SCALED:
            size,changed,division,_=choose(minimum_a,large,low,high,x)
            if division is not None:
                expected_divisors.append(division)
            for pair in ([large,size] if changed else [large]):
                written.extend((DST+off,2,pair) for off in (0x5a,0x5c))
            allowed.update(((DST+0x5a,2),(DST+0x5c,2)))
            minimum=minimum_a
            blocks=(0,0xc)
        else:
            size=x//2
            if scale:
                expected_divisors.append((size,scale))
                size//=scale
            minimum=minimum_b
            blocks=(0x18,0x24)
        gx,wx=box_axis(half(extent[0]//2-size//2),size,minimum,frame[0])
        gy,wy=box_axis(half(extent[1]//2-size//2),size,minimum,frame[1])
        for block in blocks:
            written.extend((DST+block+4+2*j,2,v) for j,v in enumerate((gx,gy,wx,wy)))
            allowed.update((DST+block+4+2*j,2) for j in range(4))
        returned=SP-44
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    stock_pages={p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(stock_pages|{va&~4095 for va in POOLS}):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    if entry!=BLEND:
        vm.mem_map(PARAM&~4095,4096,u.UC_PROT_READ)
        vm.mem_write(PARAM,bytes(params))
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
        if pc==0x635d9da0:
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
    if entry!=BLEND:
        assert vm.mem_read(PARAM,len(params))==params
    assert vm.mem_read(SP,32)==b"".join(pack("<I",word) for word in stack_words)+b"\xa5"*(32-4*len(stack_words))
    return [entry,values,reads,divisors,stores]


def verify(image):
    assert int.from_bytes(image[SLOT-BASE:SLOT-BASE+4],"little")==PARAM
    rows=[case(image,BLEND,(a,b,lo,hi,i)) for (a,b),(lo,hi),i in product(
           ((0,0),(4,37),(80,17),(0,255)),((0,0),(7,25),(20,190),(100,70)),(0,6,7,8,24,25,26,255,65535))]
    for extent,frame,(ma,mb,b),(lo,hi),scale,x in product(
            ((0,0),(5,19),(61,82),(65535,32768)),((0,0),(2,5),(20,33),(640,480)),
            ((0,0,0),(5,8,37),(80,127,17)),((7,25),(25,7)),(0,1,3),(0,6,7,8,24,25,26,65535)):
        rows.append(case(image,DIRECT,(extent,frame,ma,mb,b,scale,lo,hi,x)))
        if scale==0:
            rows.append(case(image,SCALED,(extent,frame,ma,mb,b,scale,lo,hi,x)))
    return {"image_sha256":SHA,"direct_returns":sum(row[0]==DIRECT for row in rows),
            "scaled_returns":sum(row[0]==SCALED for row in rows),"blend_returns":sum(row[0]==BLEND for row in rows),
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
from verify import BASE, BLEND, DIRECT, SCALED, SHA, stock

OWNERS={DIRECT:(126,((0x63da42f8,0x63da42ac),)),
        SCALED:(116,((0x63da42dc,0x63da42ac),)),
        BLEND:(92,((0x63da2fc4,SCALED),))}
PRIOR={
    "docs/evidence/2092-avcam-centered-extent-bounds-and-paired-tracking-rectangles.md":
        ("(BOX,0x63da2a68)", "(0x63da2f82,0x63da2f2e)", "(0x63da2ff6,0x63da2fac)"),
    "docs/evidence/2098-avcam-four-rectangle-adjustment-origin-and-midpoint.md":
        ("in `0x63da2f2e`", "(0x63da2f68,0x63da2f2e)", "(0x63da2f82,0x63da2a26)",
         "(0x63da2a26,0x63da2a68)"),
}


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
    for site,target in ((0x63da2f3e,0x63b1c074),(0x63da2fbc,0x63b1c074),
                        (0x63da2f68,0x63da29e4),(0x63da2fe0,0x63da29e4),
                        (0x63da2f82,0x63da2a26),(0x63da2ff6,0x63da2a26)):
        edge(site,target)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        found=subprocess.run(["git","grep","-inE","63da2f2e|63da2fac|63da2a68",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1)
        for match in found.stdout.splitlines():
            _,path,_,line=match.split(":",3)
            assert path in PRIOR and any(value in line for value in PRIOR[path]),(ref,path,line)
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "owners":{hex(va):size for va,(size,_) in OWNERS.items()},"uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
