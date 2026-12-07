# E2151 — Photographic indexed pairs and bounded crop argument packing

Two original local geometry paths extend E2002's index/clipping evidence and E2148's focal and geometry record path. Only the 114-byte entry `0x6380a670` is proposed for **UNMAPPED → LOCATED** in S9R. The existing 356-byte pair producer `0x6380b714` receives additional evidence and retains the E2148 grade where that record is present.

## Stock pair selection

The original owner `0x63805dfc` calls `0x6380b714` at `0x638061a8`. This replay supplies an active class, initialized cache and recompute request. For the tested shapes 0 and 8, and shape `0x15` with byte +0x507 zero, the routine reads halfword +0x366. Its 65535 sentinel produces two 65535 output words. Shapes 4 and 12 instead use halfword +0x380, including 65535 as a normal unsigned selection input. Other tested shapes 1, 7, 13 and 0xffffffff take the default sentinel route.

For a selected halfword, the routine subtracts one and invokes the original E2002 reference scaler. The unsigned index caps to the last populated row of the prepared table. Positive signed reference dimensions produce two signed scaled words. A nonpositive reference dimension leaves the prepared output pair untouched, and the parent copies the retained pair into its cache. The admitted original paths update that cache, publish flag one and return the first published word. Tests include unsigned index zero, positive dimensions and the dimension gates. Shape 9 instead reaches the original call at `0x6380b81a` before any non-stack write. No result is supplied for that call, and the path remains open. The matching receipt records 1,080 complete returns and 120 shape-9 stops per image.

## Crop argument preparation

The exact `0x6380a670` entry has an original incoming BL at `0x63809dbe` in `0x63809d9c`. Its bounded prefix calls E2002's stock row selector at `0x6380a684`, its internal extent selector at `0x6380a694`, and E2002's exact signed pair clipper at `0x6380a6a8`. It first selects the prepared table row using the unsigned halfword +0x366 minus one. The table fixture has 1, 7 or 19 populated rows. The full word +0x114 selects dimensions 640×360 for 0, 640×480 for 1, 480×480 for 4 and 640×428 for other tested modes. It clamps both signed axes between zero and the corresponding dimension minus one. The independent model covers lower, exact upper and over-extent values.

At the original first outside call `0x6380a6cc`, the checker verifies r0 equal to one, the original r1 word, r2 equal to `(x << 16) | y`, r3 equal to y, the little-endian halfword pair at SP+0xc and SP+0xe, byte +0x146 copied to SP+0x10, and the zero word at SP+0x14. The original call itself is outside the replay. Each image reproduces 495 such stops. The prefix reads only declared original literals and prepared ordinary geometry records. It leaves no non-stack writes.

Input records, original local table contents and caches are prepared private fixtures. Their live producers, physical units and downstream crop behavior remain open. Full native returns and interior stops are counted separately. Exact indexed membership and prior grade checks exclude separate credit for already mapped children or the unindexed extent helper.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. Save the two Python fences in `PACKET`. Supply two independent ILCE-6400 v2.00 stock extractions and corrected image-matched av-cam SQLite index. Membership defaults to merged `ffd8e757`. Both images also passed the optional integration revision `9c9d6aac`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Matching receipts have SHA-256 `a64c7600b50754d694b6b0886e4a0d210211dbd0890a22ed141072f09efe0aea`.

### verify.py

```python
"""Replay bounded stock coordinate-pair alternatives and local crop argument packing."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import calcsize, pack_into, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PAIR,CLIP=0x6380b714,0x6380a670
CLIP_STOP=0x6380a6cc
SHAPE9_STOP=0x6380b81a
SIZES={PAIR:356,CLIP:114}
A,B,F,STACK,RET=(0x1d000000+4096*i for i in range(5))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=0xffffffff
CACHE, MODE, READY=0x6429fe2c,0x6429fe34,0x6429fe38
ARMED,PREVIOUS=0x644877c9,0x644877ca
WIDTH,HEIGHT,TABLE,COUNT=0x6429fb84,0x6429fb88,0x6429fadc,0x6429fb9c
CLASS=0x63e153f4
TABLE_CODE=((0x638065fc,0x63806622),(0x638064dc,0x638064f8),(0x63cfc802,0x63cfc80a))
TABLE_DATA=((0x63806624,0x63806628),(0x638064f8,0x638064fc))
CODE={
    PAIR:((PAIR,0x6380b7fa),(0x6380b808,0x6380b81a),(0x6380b820,0x6380b860),
          (0x6380b564,0x6380b578),(0x63cfd214,0x63cfd220),(0x63806698,0x638066e8),
          (0x635d9da0,0x635da022),*TABLE_CODE),
    CLIP:((CLIP,CLIP_STOP),(0x63cfd6d0,0x63cfd702),(0x63cfdb80,0x63cfdba6),*TABLE_CODE),
}
LITERAL={
    PAIR:((0x6380b860,0x6380b878),(0x6380b578,0x6380b57c),(CLASS,CLASS+28),
          (0x6380b7fa,0x6380b807),(0x638066e8,0x638066f0),*TABLE_DATA),
    CLIP:((0x6380a6dc,0x6380a6e0),*TABLE_DATA),
}

def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def signed(n):
    return ((n+0x80000000)&MASK)-0x80000000


def quotient(n,d):
    return (-1 if n<0 else 1)*(abs(n)//d)


def replay(image,entry,args,fixture,writes,result,stop=RET):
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
    vm.emu_start(entry|1,stop,count=4000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    sp=vm.reg_read(arm.UC_ARM_REG_SP)
    got=vm.reg_read(REG[0])
    if stop==RET:
        assert sp==SP and got==result
        assert [vm.reg_read(r) for r in REG[4:12]]==[0x71120000+i for i in range(4,12)]
    elif stop==CLIP_STOP:
        x,y,tag,arg1=result
        assert sp==SP-48
        assert [vm.reg_read(r) for r in REG[:4]]==[1,arg1,(x<<16)|y,y]
        assert bytes(vm.mem_read(sp+0xc,5))==x.to_bytes(2,"little")+y.to_bytes(2,"little")+bytes([tag])
        assert bytes(vm.mem_read(sp+0x14,4))==bytes(4)
    else:
        assert stop==SHAPE9_STOP and sp==SP-40 and got==1 and not seen
    assert seen==writes,(hex(entry),fixture,seen,writes)
    for p,n,v in writes:
        private[p&~4095][p&4095:(p&4095)+n]=v.to_bytes(n,"little")
    for p,page in private.items():
        assert vm.mem_read(p,4096)==page
    assert vm.mem_read(STACK,0x800-160)==b"\x73"*(0x800-160)
    assert vm.mem_read(SP,32)==b"\x73"*32
    return [hex(entry),args,fixture,result,reads,writes,hex(stop)]


def axis(x,size,reference):
    return quotient(signed(x*reference*16),size)>>4


POINTS=((-59,-37),(0,0),(479,359),(639,479),(640,480))+tuple((13+83*i,337-97*i) for i in range(5,19))


def pairs(image):
    for shape,flag,first,second,count,(width,height) in product(
         (0,1,4,7,8,9,12,13,0x15,0xffffffff),(0,),(0,1,8,19,65535),(1,9,65535),
         (1,19),((640,480),(337,251),(0,480),(640,0))):
        fixture=[(A+0x378,"<I",(1,)),(A+0x40,"<I",(0x15 if shape==0x15 else 0,)),
                 (A+0x507,"<B",(flag,)),(A+0x37c,"<I",(shape,)),
                 (A+0x366,"<H",(first,)),(A+0x380,"<H",(second,)),
                 (PREVIOUS,"<B",(0,)),(READY,"<I",(1,)),(CACHE,"<2I",(819,565)),
                 (COUNT,"<I",(count,)),(WIDTH,"<2i",(width,height)),
                 (TABLE,"<38i",tuple(v for point in POINTS for v in point))]
        stop=SHAPE9_STOP if shape==9 else RET
        if stop==SHAPE9_STOP:
            yield replay(image,PAIR,(A,0,B,F),fixture,[],1,stop)
            continue
        selector=first if shape in (0,8,0x15) else second if shape in (4,12) else None
        if selector is None or (selector==65535 and shape in (0,8,0x15)):
            xx=yy=65535
        elif width<=0 or height<=0:
            # Inactive scaler keeps the caller's prepared output pair.
            xx=yy=0x64646464
        else:
            x,y=POINTS[min((selector-1)&MASK,count-1)]
            xx,yy=axis(x,width,640)&MASK,axis(y,height,480)&MASK
        stores=[] if xx==yy==0x64646464 else [(B,4,xx),(B+4,4,yy)]
        stores.extend(((CACHE,4,xx),(CACHE+4,4,yy),(F,1,1),(PREVIOUS,1,0)))
        yield replay(image,PAIR,(A,0,B,F),fixture,stores,xx,stop)


def clips(image):
    for mode,idx,count,tag in product((0,1,4,5,0xffffffff),(0,1,2,3,4,5,7,12,18,19,65535),
                                     (1,7,19),(0,151,255)):
        w,h={0:(640,360),1:(640,480),4:(480,480)}.get(mode,(640,428))
        x,y=POINTS[min((idx-1)&MASK,count-1)]
        x,y=min(max(x,0),w-1),min(max(y,0),h-1)
        fixture=[(A+0x366,"<H",(idx,)),(A+0x114,"<I",(mode,)),(A+0x146,"<B",(tag,)),
                 (COUNT,"<I",(count,)),(TABLE,"<38i",tuple(v for point in POINTS for v in point))]
        arg1,=unpack_from("<I",image,0x6380a6dc-BASE)
        yield replay(image,CLIP,(A,),fixture,[],(x,y,tag,arg1),CLIP_STOP)


def verify(image):
    rows=[*pairs(image),*clips(image)]
    return {"image_sha256":SHA,"complete_returns":sum(r[-1]==hex(RET) for r in rows),
            "shape9_stops":sum(r[-1]==hex(SHAPE9_STOP) for r in rows),
            "crop_argument_stops":sum(r[-1]==hex(CLIP_STOP) for r in rows),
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
from verify import BASE, CLIP, CLIP_STOP, PAIR, SHA, SHAPE9_STOP, SIZES, stock

INCOMING={PAIR:(0x638061a8,0x63805dfc),CLIP:(0x63809dbe,0x63809d9c)}


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(at):
        decoded,=cs.disasm(image[at-BASE:at-BASE+4],at,count=1)
        return decoded.mnemonic,decoded.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,(site,caller) in INCOMING.items():
            assert domains.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (SIZES[entry],"code","prologue")]
            actual=db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (entry,)).fetchall()
            assert actual==[(site,caller,"bl")]
            assert instruction(site)==("bl",f"#{entry:#x}")
    for site,target in ((0x6380a684,0x638065fc),(0x6380a694,0x63cfd6d0),
                        (0x6380a6a8,0x63cfdb80),(CLIP_STOP,0x6379d5d8),
                        (SHAPE9_STOP,0x63cfe798),(0x6380b828,0x63806698)):
        assert instruction(site)==("bl",f"#{target:#x}")
    prior_notes={}
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) != CLIP
        found=subprocess.run(["git","grep","-il",f"{CLIP:x}",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1),(ref,found.stderr)
        mentions={line.split(":",1)[1] for line in found.stdout.splitlines()}
        assert mentions<={"docs/evidence/2002-avcam-photo-geometry-selection-scaling-and-clipping.md"},(ref,mentions)
        for path in mentions:
            doc=subprocess.check_output(["git","show",f"{ref}:{path}"],text=True)
            assert not any(row.lstrip().startswith(f"| `{CLIP:#x}` |") for row in doc.splitlines())
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True).splitlines()
        assert not any(name.startswith("docs/evidence/2151-") for name in names)
        prior_notes[ref]="DECOMPILED" if any(name.startswith("docs/evidence/2148-") for name in names) else "UNMAPPED"
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entries":{hex(va):size for va,size in SIZES.items()},
            "new_owner_prior":dict.fromkeys(refs,"UNMAPPED"),"earlier_pair_grade":prior_notes}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```
