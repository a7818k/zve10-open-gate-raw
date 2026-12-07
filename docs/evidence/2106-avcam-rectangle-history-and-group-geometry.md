# E2106 — Populated rectangle-history extent and recentering

The stock ILCE-6400 v2.00 ORIL has 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns exact 366-byte entry `0x63da3106` to S9R. Both original BLs, `0x63da32fe` and `0x63da330a`, belong to `0x63da32bc`. E2098 cites this start as a caller of the bin midpoint leaf, and E2086 cites its call to the supplied-rectangle clipper. The new evidence covers this owner only and is disjoint from E2101.

The original input uses group 0 or 1. The group selects the private history at object +0x60 + 200 × group. Within that record, +0xc0 is a head index from 0 through 15 and +0xc4 is a populated count from 1 through 16. The 12-byte source rectangles begin at the history base. Their coordinates start at +4. The original visits newest to oldest by subtracting the sample index from the head and adding 16 when the result is negative. The caller tests that both banks have nonzero counts before the two calls.

For each axis let N be the populated count and let S be the sum of its N unsigned extent halfwords. The original first calculates `floor((S + (16 − N) × oldest_extent)/16)`. It passes that average and the step byte at object +0x52 to the E2098 midpoint helper. Zero step becomes one. For a nonzero step D, the low halfword of `floor(average/D) × D + floor(D/2)` is the tentative extent. In group zero the unsigned bytes at +0x34 and +0x35 bound that result as minimum and maximum, in that order. Inverted bounds therefore collapse to the upper bound. Group one skips those two bounds.

The initial origin uses the newest rectangle's origin and extent. It adds the logical right shift by one of the word difference between the newest and tentative extents, then retains the low halfword. The original interprets that halfword as signed, clears negative origins, shifts an axis toward the near edge when its outer end exceeds the frame, and runs E2086's original clipping rule. Frame widths and heights are unsigned halfwords in the separate limits record at +4 and +6. Only four output halfwords at destination +4, +6, +8 and +0xa change. The verifier checks both divider inputs, ordered output writes, the entire source and destination pages and the native return at `0x63da324e`. The register r0 residue is the original temporary stack-record address.

The 2,880 original returns cover both groups, ring indexing both with and without wrap, counts 1, 2, 8, 15 and 16, zero and odd extent profiles, differing oldest/newest values, independent limits, and step bytes 0, 1, 8 and 255. Fixtures include a zero frame, a small asymmetric frame, inverted group-zero bounds, and widths at the unsigned-halfword edge. The 11,520 non-stack writes agree with the model. The admitted domain is a populated history, index and count in the stated range, and aligned disjoint caller records. This supports SPEC_READY for this exact local numerical owner. The higher caller reaches a register-indirect call at `0x63da3460` on its populated continuation and receives no credit. Empty histories, indirect methods and live production of these records remain outside the proof.

## Reproduction

Save both scripts together in `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. The second trailing membership revision is optional.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 7b676e10
```

Both stock extractions produce receipt SHA-256 `b59cbce7ed2428c917e7fd7590e7d3c72336f9760d8f8770b2a9c0e6892cf0a1`.

### verify.py

```python
"""Replay original rectangle history normalization on private populated rings."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
ENTRY=0x63da3106
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SRC, LIM, DST, STACK, RET=(0x1d000000+4096*i for i in range(5))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,0x63da3252),(0x63da064e,0x63da067a),(0x63cd3bae,0x63cd3bc0),
      (0x63763b78,0x63763b90),(0x63763bc0,0x63763bd8),(0x63763b48,0x63763b56),
      (0x63b05890,0x63b058b0),(0x63da2802,0x63da2836),(0x63da27f8,0x63da2802),
      (0x63dac202,0x63dac292),(0x63dac2c4,0x63dac304),(0x63b073e0,0x63b07400),
      (0x63763b60,0x63763b6e),(0x635d9b28,0x635d9da0))
POOLS=(0x63b07400,0x63b07404,0x645a72e8,0x63763b70,0x63763b74,0x63763bd8,0x63763bdc,
       0x63763b90,0x63763b94,0x645a4370,0x63b058b0,0x63b058b4,0x63763b58,0x63763b5c)


def half(v):
    return v & 0xffff


def signed(v):
    return half(v+32768)-32768


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def axis(origin,latest,samples,unit,group,low,high,limit):
    average=(sum(samples)+(16-len(samples))*samples[-1])//16
    extent=half((average//unit)*unit+unit//2)
    if group==0:
        extent=min(max(extent,low),high)
    origin=signed(origin+(((latest-extent)&0xffffffff)>>1))
    origin=max(0,origin)
    if origin+extent>limit:
        origin=signed(limit-extent)
    if origin<0:
        origin,extent=0,half(extent+origin)
    if origin+extent>limit:
        extent=half(limit-origin)
    return origin,extent,average


def case(image,group,head,count,style,step,low,high,limits):
    pages={p:bytearray(b"\xa5"*4096) for p in (SRC,LIM,DST)}
    bank=0x60+0xc8*group
    for off,v in ((0x34,low),(0x35,high),(0x52,step)):
        pages[SRC][off]=v
    pack_into("<HH",pages[LIM],4,*limits)
    pack_into("<II",pages[SRC],bank+0xc0,head,count)
    logical=[]
    allowed={(v,4) for v in POOLS}
    allowed.update(((LIM+4,2),(LIM+6,2),(SRC+0x34,1),(SRC+0x35,1),(SRC+0x52,1),
                    (SRC+bank+0xc0,4),(SRC+bank+0xc4,4)))
    for i in range(count):
        values=(
            (3+7*i,19+i,13+3*i,21+2*i) if style==0 else
            (half(-15-i),half(-9-2*i),half(65535-103*i),32767+i) if style==1 else
            (640-i,480+i,0 if i%2 else 63,0 if i%2 else 3))
        logical.append(values)
        off=bank+12*((head-i)%16)
        pack_into("<4H",pages[SRC],off+4,*values)
        allowed.update((SRC+off+j,2) for j in (4,6,8,10))
    model=[axis(logical[0][i],logical[0][i+2],[v[i+2] for v in logical],step or 1,
                group,low,high,limits[i]) for i in range(2)]
    x,w,avg_x=model[0]
    y,h,avg_y=model[1]
    written=[(DST+4+2*i,2,v) for i,v in enumerate((x,y,w,h))]
    args=(SRC,group,DST,LIM)
    expected_divisors=[(avg_x,step or 1),(avg_y,step or 1)]
    stack_words=()
    values=(group,head,count,style,step,low,high,limits)
    entry=ENTRY
    returned=SP-52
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
        if SP-256<=a<a+n<=SP+4*len(stack_words):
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
    return [group,head,count,style,step,low,high,limits,reads,divisors,stores]


def verify(image):
    rows=[case(image,*values) for values in product(
           (0,1),(0,6,15),(1,2,8,15,16),(0,1,2),(0,1,8,255),
           (0,25),(17,),((0,0),(20,33),(640,480),(65535,32768)))]

    return {"image_sha256":SHA,"complete_returns":len(rows),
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
from verify import BASE, ENTRY, SHA, stock

OWNERS={ENTRY:(366,((0x63da32fe,0x63da32bc),(0x63da330a,0x63da32bc)))}
PRIOR={
    "docs/evidence/2086-avcam-rectangle-clip-centered-box-and-af-overlap-expansion.md":
        ("in `0x63da3106`", "(0x63da3230,0x63da3106)"),
    "docs/evidence/2098-avcam-four-rectangle-adjustment-origin-and-midpoint.md":
        ("in `0x63da3106`", "(0x63da3198,0x63da3106)", "(0x63da31b4,0x63da3106)"),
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
    for site,target in ((0x63da3132,0x63da064e),(0x63da313e,0x63da0654),
                        (0x63da3164,0x63da0654),(0x63da31ea,0x63da0654),
                        (0x63da3198,0x63da2802),(0x63da31b4,0x63da2802),
                        (0x63da3230,0x63dac2c4)):
        edge(site,target)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        found=subprocess.run(["git","grep","-inE","63da3106",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1)
        for match in found.stdout.splitlines():
            _,path,_,line=match.split(":",3)
            assert path in PRIOR and any(snippet in line for snippet in PRIOR[path]),(ref,path,line)
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "owners":{hex(va):size for va,(size,_) in OWNERS.items()},"uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
