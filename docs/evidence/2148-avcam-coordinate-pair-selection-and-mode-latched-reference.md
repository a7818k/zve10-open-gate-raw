# E2148 — Photographic reference pair publication

Two exact stock S9R entries prepare coordinate pairs in the focal and geometry record path. The original `0x63805dfc` caller, documented in E1990, E2002 and E2140, calls the pair producer at `0x638061a8` and the separate mode-latched publisher at `0x638061da`. E2002 mentions them only as original callers of its previously credited reference scaler. This proof enters each new routine directly and executes original local helpers. Existing grades for the scaler and enclosing caller stay unchanged.

| Entry | Indexed size | Scope | Native returns per image | Proposal |
| --- | ---: | --- | ---: | --- |
| `0x6380b714` | 356 | Inactive, cached, and shape `0x15` pair preparation | 576 | UNMAPPED → DECOMPILED |
| `0x6380b878` | 188 | Mode latch, bounded shape and index decisions, pair scaling and final flag | 666 | UNMAPPED → SPEC_READY |

## Direct, cached and scaled pair

The original looks up a class from word +0x378. For the tested inactive classes, source word +0x3e4 equal to 100 publishes unsigned halfwords +0xc8 and +0xca as words. Other values publish two 65535 words. The routine writes a zero output flag and retains the input request byte in separate local state.

The active branch initializes its pair cache to two 65535 words when the original ready word's low bit is clear. It then selects recomputation or a cached pair using the admitted zero/one request and previous bytes. The cached path publishes both saved words and flag one. On the prepared recompute path with shape word +0x40 equal to `0x15` and byte +0x507 equal to one, byte +0x508 selects unsigned halfwords +0x548 and +0x54a. Otherwise nonzero byte +0x509 selects +0x54c and +0x54e. With neither byte set the source pair is zero. If width and height halfwords +0x31c and +0x31e are both nonzero, the original writes `trunc(x × 640 / width)` and `trunc(y × 480 / height)`. A zero dimension produces two 65535 words. The recompute route also updates the prepared cache and publishes flag one. The active routes return the first published word. The inactive routes return zero. Other shape paths remain outside the replay.

## Mode-latched reference publication

The main selector is the source byte at +0x5c0. Mode 4 sets the local latch, mode 1 sets it unless the prepared prior mode word is already 1, and other modes clear it. The original writes the mode word only when it changes. A nonzero source word +0xcc clears the latch before use. An unarmed call writes flag zero and leaves the pair alone. When armed, the original initializes both output words to 65535 before testing the shape. Shapes 0, 4, 8, 9 and 12 admit the next stage. An index halfword +0x366 of 65535 keeps the initialized pair and returns 65535. Other rejected shapes leave r0 at the input pointer.

For an admitted shape and index, the original subtracts one from the index and calls E2002's original scaler. The unsigned index is capped to the last populated row. The replay uses a prepared table with 1–19 populated rows and the documented signed product domain. The scaler writes `trunc(x × 640 × 16 / width) >> 4` and `trunc(y × 480 × 16 / height) >> 4`, with an arithmetic final shift. If either signed dimension is nonpositive, the pair remains initialized and r0 receives the first selected source word. For positive dimensions r0 receives the second scaled word. Both accepted index routes publish flag one and clear the latch.

The fixtures use private, disjoint input and output records and private copies of the original local cache fields, reference dimensions and table at their packaged addresses. The replay bounds original code and non-stack reads. It checks all non-stack writes against an independent ordered model, then checks full-page canaries, the return register, restored SP and preserved registers. The table's original producer, physical units and downstream image use remain open.

The framing settings tags already have E2127's first native reports and retain their current grades. This study uses two new exact function rows.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the two Python fences in `PACKET`. Run from the repository root with two independent ILCE-6400 v2.00 original extractions and the corrected image-matched av-cam SQLite index. Membership defaults to merged `ffd8e757`. Both images also passed the optional `8b737455` check.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Matching receipts contain 1,242 complete native returns each and have SHA-256 `3c7662b44b6d4d620c884198c9d5367894c50941f278df188943f431154a65b4`.

### verify.py

```python
"""Replay original photographic coordinate pair publishers against independent math."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import calcsize, pack_into
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PAIR,VIEW=0x6380b714,0x6380b878
SIZES={PAIR:356,VIEW:188}
A,B,F,STACK,RET=(0x1d000000+4096*i for i in range(5))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=0xffffffff
CACHE, MODE, READY=0x6429fe2c,0x6429fe34,0x6429fe38
ARMED,PREVIOUS=0x644877c9,0x644877ca
WIDTH,HEIGHT,TABLE,COUNT=0x6429fb84,0x6429fb88,0x6429fadc,0x6429fb9c
CLASS=0x63e153f4
CODE={
    PAIR:((PAIR,0x6380b7ee),(0x6380b816,0x6380b81a),(0x6380b82e,0x6380b860),
          (0x6380b564,0x6380b578),(0x63cfd214,0x63cfd220),(0x63cfc802,0x63cfc80a),
          (0x635d9da0,0x635da022)),
    VIEW:((VIEW,0x6380b90e),(0x63806698,0x638066e8),(0x638065fc,0x63806622),
          (0x638064dc,0x638064f8),(0x63cfc802,0x63cfc80a),(0x635d9da0,0x635da022)),
}
LITERAL={
    PAIR:((0x6380b860,0x6380b878),(0x6380b578,0x6380b57c),(CLASS,CLASS+28)),
    VIEW:((0x6380b910,0x6380b930),(0x638066e8,0x638066f0),
          (0x63806624,0x63806628),(0x638064f8,0x638064fc)),
}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def signed(n):
    return ((n+0x80000000)&MASK)-0x80000000


def quotient(n,d):
    return (-1 if n<0 else 1)*(abs(n)//d)


def replay(image,entry,args,fixture,writes,result):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page_set={p for a,b in (*CODE[entry],*LITERAL[entry]) for p in range(a&~4095,(b+4095)&~4095,4096)}
    for p in sorted(page_set):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    private={p:bytearray(b"\x64"*4096) for p in (A,B,F,MODE&~4095,ARMED&~4095)}
    for p,fmt,v in fixture:
        pack_into(fmt,private[p&~4095],p&4095,*v)
    for p,page in private.items():
        vm.mem_map(p,4096,1 if p==A else 3)
        vm.mem_write(p,bytes(page))
    vm.mem_map(STACK,4096,3)
    vm.mem_write(STACK,b"\x73"*4096)
    vm.mem_map(RET,4096,5)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,args[i] if i<len(args) else 0x71120000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen,reads=[],[]
    fields=(*LITERAL[entry],*((p,p+calcsize(fmt)) for p,fmt,_ in fixture),
            (B,B+8))
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE[entry]),(hex(entry),hex(pc))
    def mem(_,kind,p,n,v,__):
        if SP-160<=p<p+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            seen.append((p,n,v% (1<<(8*n))))
            assert seen[-1:]==writes[len(seen)-1:len(seen)],(fixture,seen,writes)
        else:
            reads.append((p,n))
            assert any(lo<=p<p+n<=hi for lo,hi in fields),(hex(entry),hex(p),n)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    vm.emu_start(entry|1,RET,count=4000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    got=vm.reg_read(REG[0])
    assert got==result and seen==writes,(hex(entry),fixture,hex(got),hex(result),seen,writes)
    assert [vm.reg_read(r) for r in REG[4:12]]==[0x71120000+i for i in range(4,12)]
    for p,n,v in writes:
        private[p&~4095][p&4095:(p&4095)+n]=v.to_bytes(n,"little")
    for p,page in private.items():
        assert vm.mem_read(p,4096)==page
    assert vm.mem_read(STACK,0x800-160)==b"\x73"*(0x800-160)
    assert vm.mem_read(SP,32)==b"\x73"*32
    return [hex(entry),args,fixture,result,reads,writes]


def view(image):
    centers=tuple((380-17*i,71*i-160) for i in range(19))
    gates=[(*c,4,2,(640,480),19) for c in product((0,1,2,4,255),(0,1,4),(0,1,7),(0,1))]
    geometry=[(4,0,0,0,*c) for c in product((0,4,7,8,9,12,13,0xffffffff),
        (0,1,2,18,19,65535),((640,480),(341,271),(0,480),(640,-1)),(1,7,19))]
    for mode,old,armed,clear,kind,index,(width,height),count in (*gates,*geometry):
        writes=[]
        state=armed
        if mode!=1 or old!=1:
            state=int(mode in (1,4))
            writes.append((ARMED,1,state))
        if mode!=old:
            writes.append((MODE,4,mode))
        if clear:
            state=0
            writes.append((ARMED,1,0))
        out_flag,result=0,A
        if state:
            if kind in (0,4,8,9,12) and index==65535:
                result=65535
            writes.extend(((B,4,65535),(B+4,4,65535)))
            if kind in (0,4,8,9,12) and index!=65535:
                out_flag=1
                x,y=centers[min((index-1)&MASK,count-1)]
                result=x&MASK
                if width>0 and height>0:
                    xx=quotient(x*640*16,width)>>4
                    yy=quotient(y*480*16,height)>>4
                    result=yy&MASK
                    writes.extend(((B,4,xx&MASK),(B+4,4,yy&MASK)))
        writes.append((F,1,out_flag))
        if out_flag:
            writes.append((ARMED,1,0))
        fixture=[(A+0x5c0,"<B",(mode,)),(A+0xcc,"<I",(clear,)),(A+0x37c,"<I",(kind,)),
                 (A+0x366,"<H",(index,)),(MODE,"<I",(old,)),(ARMED,"<B",(armed,)),
                 (COUNT,"<I",(count,)),(WIDTH,"<2i",(width,height)),
                 (TABLE,"<38i",tuple(v for row in centers for v in row))]
        yield replay(image,VIEW,(A,B,F),fixture,writes,result)


def pairs(image):
    for cls,fallback,enable,init,cache_flag,variant,dim in product(
        (0,1,5),(100,101),(0,1),(0,1),(0,1),(0,1,2,3),((337,257),(0,480),(640,0))):
        original=(0x143,0x1c7)
        current=original
        writes=[]
        result=0
        if cls in (0,5):
            xy=(223,17) if fallback==100 else (65535,65535)
            ok=0
        else:
            if init==0:
                writes.extend(((CACHE,4,65535),(CACHE+4,4,65535),(READY,4,1)))
                current=(65535,65535)
            compute=enable==0 or cache_flag==0
            if compute:
                w,h=dim
                if w and h:
                    x,y=(123,173) if variant&1 else (111,185) if variant&2 else (0,0)
                    xy=(x*640//w,y*480//h)
                else:
                    xy=(65535,65535)
                result=xy[0]
                ok=1
            else:
                xy=current
                result=xy[0]
                ok=1
        writes.extend(((B,4,xy[0]),(B+4,4,xy[1])))
        if cls==1 and (enable==0 or cache_flag==0):
            writes.extend(((CACHE,4,xy[0]),(CACHE+4,4,xy[1])))
        writes.extend(((F,1,ok),(PREVIOUS,1,enable)))
        fixture=[(A+0x378,"<I",(cls,)),(A+0x3e4,"<I",(fallback,)),(A+0xc8,"<2H",(223,17)),
                 (A+0x40,"<I",(0x15,)),(A+0x507,"<3B",(1,variant&1,int(bool(variant&2)))),
                 (A+0x31c,"<2H",dim),(A+0x548,"<4H",(123,173,111,185)),
                 (CACHE,"<2I",original),(READY,"<I",(init,)),(PREVIOUS,"<B",(cache_flag,))]
        yield replay(image,PAIR,(A,enable,B,F),fixture,writes,result)


def verify(image):
    rows=[*pairs(image),*view(image)]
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
from verify import BASE, PAIR, VIEW, SHA, SIZES, stock

CALLER=0x63805dfc
INCOMING={PAIR:(0x638061a8,),VIEW:(0x638061da,)}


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
    for site,target in ((0x63806052,0x63cff0dc),(0x6380b828,0x63806698),
                        (0x6380b8f8,0x63806698),(0x63805fee,0x63cfdd0e)):
        assert instruction(site)==("bl",f"#{target:#x}")
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in SIZES
        found=subprocess.run(["git","grep","-ilE","|".join(f"{va:x}" for va in SIZES),
                              ref,"--","docs"],text=True,capture_output=True)
        assert found.returncode in (0,1),(ref,found.stderr)
        mentions={line.split(":",1)[1] for line in found.stdout.splitlines()}
        assert mentions<={"docs/evidence/2002-avcam-photo-geometry-selection-scaling-and-clipping.md"},(ref,mentions)
        for path in mentions:
            doc=subprocess.check_output(["git","show",f"{ref}:{path}"],text=True)
            assert not any(row.lstrip().startswith(f"| `{a:#x}` |")
                           for row in doc.splitlines() for a in SIZES)
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(name.startswith("docs/evidence/2148-") for name in names.splitlines())
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entries":{hex(va):size for va,size in SIZES.items()},
            "previous_grades":{r:dict.fromkeys(map(hex,SIZES),"UNMAPPED") for r in refs}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```
