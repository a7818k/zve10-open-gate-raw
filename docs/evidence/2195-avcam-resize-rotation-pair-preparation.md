# E2195 — No-memory resize-rotate rectangle preparation

Slot `0x644ea080` contains original Thumb pointer `0x636c69c9`.
The packaged table header at `0x644ea070` has zero offset-to-top
and typeinfo `0x6451fa8c`, which names `23ModuleResizeRotateNoMem`.
The corrected index has one 574-byte prologue at `0x636c69c8` in
S9R. Two original direct BLs at `0x636a8d5e` and `0x636a8db6` are
indexed to caller `0x636a88c4`. E1894 credits the returning rectangle
helper `0x63c6eb00` and identifies this parent through its stock slot.
Only the parent receives new credit here.

## Original normal path

Given a private receiver r0 and a pair of input-record pointers at
r1+0 and r1+4, the original stores the corresponding words at each
source's `+0x64` and `+0x74` to receiver offsets `+4,+8,+0xc,+0x10`.
It clears two 24-byte stack locals and a separate byte. The native
E1894 helper then reads the second record at `+0x44` and writes both
locals. Its real return at the original continuation `0x636c6a12`
supplies zero. The original parent follows the successful local
path in every fixture.

For each axis let x or y be the sum of its two unsigned origin
halfwords, and W/H the source extent halfwords. The rounded-down
origin is a multiple of 16, and the aligned extent spans from that
origin to the upper edge rounded up to a multiple of 16. On an
odd y remainder with positive aligned origin, the helper decreases
that origin by one and increases the remainder by one. The height
remains unchanged by that adjustment. The two locals independently
encode the aligned and rotated dimensions:

- Frame `+0x34` retains the source header word and two halfwords,
  then has aligned x, adjusted y, aligned width, aligned height,
  zero, zero, aligned width, aligned height.
- Frame `+0x4c` contains the second record's `+4` word after the
  parent overwrites the initial cleared word. Its ten halfwords hold
  aligned height, aligned width, zero, zero, aligned height, aligned
  width, adjusted y remainder, right padding, H, W. Right padding
  is aligned width minus W minus the original x remainder.

The frame's byte `+0x67` is one only if either aligned extent differs
from its source extent. The checked normal path requires the first
record's unsigned word `+8` to be at least twice the aligned area.
At the boundary the first stack argument is one only when the
extent-change byte is set and aligned area exceeds the original
literal `0x7e900` (518,400). The cases include exact capacity,
both y parities, and changed rectangles below, at, and above the
area threshold.

Both stock extractions reproduce 128 normal handoffs, including
64 exact capacity cases and 64 odd-y cases. The verifier checks both
complete locals, full receiver and unchanged source records, the
live stack pointer, and r0–r3 at `0x636c6a6c`. This is an exclusive
stop before the BL to `0x63c6e7d6`. The subsequent two alternative
preparations, other post-call paths and the whole method return
remain open. The evidence supports UNMAPPED to LOCATED.

## Reproduction

Run from the repository root with Unicorn 2.1.4, Capstone distribution
5.0.9 (module 5.0.7), and the corrected 58,144-row SQLite index.
Supply two copies of the 16,674,456-byte ILCE-6400 v2.00 packaged
ORIL at `0x635c6000` with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is
`85ac5c6c6bd01431e85f1e718a1b60eaf50492d8f9f7749571639730abef3364`.
Membership defaults to `75337506` and `9dc48fa2`.

### verify.py

```python
"""Replay NoMem rectangle preparation up to its next original call."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,STOP,PAIR=0x636c69c8,0x636c6a6c,0x63c6eb00
OBJ,LINK,A,B,STACK=(0x26000000+4096*i for i in range(5))
SP=STACK+0x800
FRAME=SP-144
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,STOP+4),(PAIR,0x63c6ebb2),(0x63c6ebea,0x63c6ec40),
      (0x63c665a4,0x63c665b8),(0x636b471c,0x636b472a),(0x636b4704,0x636b4712),
      (0x635d9da0,0x635da022),(0x63ab877c,0x63ab88a0))


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def replay(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    exe={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+1,4096)}
    for page in sorted(exe|{0x645a6000}):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in exe else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (OBJ,LINK,A,B,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (OBJ,STACK) else 0))
    pcs=[]

    def code(cpu,pc,size,_):
        assert any(a<=pc and pc+size<=b for a,b in CODE),hex(pc)
        pcs.append(pc)
        if pc==STOP:
            cpu.emu_stop()

    vm.hook_add(u.UC_HOOK_CODE,code)
    count=dict(pairs=0,odd_y=0,changed=0,large_changed=0,exact_capacity=0)
    transcript=sha256()
    for (x,y),(w,h),delta,(a0,b0,a1,b1,btoken) in product(
        ((16,32),(19,34),(19,35),(48,55)),((48,32),(37,27),(719,704),(719,720),(719,736),(960,704),(1440,1080),(1920,1080)),
        (0,48),((1,2,3,4,0x14253647),(0x115,0x230,0x432,0x500,0xa1234567))):
        ax,ay=x//16*16,y//16*16
        rx,ry=x%16,y%16
        aw,ah=(x+w+15)//16*16-ax,(y+h+15)//16*16-ay
        ay-=ry%2
        ry+=ry%2
        changed=(aw,ah)!=(w,h)
        large=changed and aw*ah>0x7e900
        field0,fw,fh=0x38271516,0x103,0x204
        first=pack("<I10H",btoken,ah,aw,0,0,ah,aw,ry,aw-w-rx,h,w)
        second=pack("<I10H",field0,fw,fh,ax,ay,aw,ah,0,0,aw,ah)
        rec_a=bytearray(4096)
        rec_b=bytearray(4096)
        obj=bytes([0xa5])*4096
        golden=bytearray(obj)
        pack_into("<I",rec_a,8,2*aw*ah+delta)
        for at,value in ((4,btoken),(0x64,b0),(0x74,b1)):
            pack_into("<I",rec_b,at,value)
        for at,value in ((0x64,a0),(0x74,a1)):
            pack_into("<I",rec_a,at,value)
        pack_into("<I10H",rec_b,0x44,field0,fw,fh,5,9,0x123,0x456,x-5,y-9,w,h)
        pack_into("<4I",golden,4,a0,b0,a1,b1)
        for at,data in ((OBJ,obj),(LINK,pack("<II",A,B)),(A,rec_a),(B,rec_b),(STACK,b"\xa5"*4096)):
            vm.mem_write(at,bytes(data))
        for reg,value in zip(REG,[OBJ,LINK]+[0xc3210000+i for i in range(2,13)]):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,0x12345679)
        pcs.clear()
        vm.emu_start(ENTRY|1,0,count=1200)
        assert pcs[-1]==STOP and pcs.count(PAIR)==1 and 0x636c6a12 in pcs
        assert pcs.count(0x63ab877c)==2
        assert vm.reg_read(arm.UC_ARM_REG_SP)==FRAME
        assert [vm.reg_read(REG[i]) for i in (0,1,2,3)]==[OBJ,LINK,B,FRAME+0x4c]
        assert vm.mem_read(FRAME+0x34,24)==second
        assert vm.mem_read(FRAME+0x4c,24)==first
        assert vm.mem_read(FRAME+0x67,1)==bytes([changed])
        assert vm.mem_read(FRAME,4)==pack("<I",int(large)), (aw,ah,large)
        assert vm.mem_read(OBJ,4096)==golden
        assert vm.mem_read(A,4096)==rec_a and vm.mem_read(B,4096)==rec_b
        count["pairs"]+=1
        count["odd_y"]+=ry!=y%16
        count["changed"]+=changed
        count["large_changed"]+=large
        count["exact_capacity"]+=delta==0
        transcript.update(repr((x,y,w,h,delta,pcs)).encode()+first+second+golden)
    return dict(image=SHA,**count,transcript_sha256=transcript.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True,indent=2))
```

### membership.py

```python
"""Check the exact NoMem table owner, call sites and prior credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,PAIR,SHA,STOP,stock


def verify(path,index,refs):
    image=stock(path)
    word=lambda pc: unpack_from("<I",image,pc-BASE)[0]
    assert [word(p) for p in (0x644ea070,0x644ea074,0x6451fa90,0x644ea080,0x636c6bec)]==[
        0,0x6451fa8c,0x63ece100,ENTRY|1,0x7e900]
    assert image[0x63ece100-BASE:].split(b"\0",1)[0]==b"23ModuleResizeRotateNoMem"
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    incoming=(0x636a8d5e,0x636a8db6)
    expected={p:("bl",f"#{ENTRY:#x}") for p in incoming}
    expected.update({0x636c69de:("blx","#0x63ab877c"),0x636c69e8:("blx","#0x63ab877c"),
                     0x636c6a0e:("bl",f"#{PAIR:#x}"),STOP:("bl","#0x63c6e7d6")})
    for p,want in expected.items():
        i,=dec.disasm(image[p-BASE:p-BASE+4],p,count=1)
        assert (i.mnemonic,i.op_str)==want
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[(574,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==[(p,0x636a88c4,"bl") for p in incoming]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            blob=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0)!=ENTRY for r in map(json.loads,blob.splitlines()))
        hits=subprocess.run(["git","grep","-ilE","636c69c8|644ea080",ref,"--","docs"],capture_output=True,text=True)
        assert hits.returncode==0 and not hits.stderr
        assert hits.stdout.splitlines()==[f"{ref}:docs/evidence/1894-avcam-rotated-pair-and-strip-geometry.md"]
        old=subprocess.check_output(["git","show",hits.stdout.strip()],text=True)
        assert "| `0x63c6eb00` | 330 bytes |" in old and "| `0x636c69c8` |" not in old
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),size=574,shard="S9R",refs=refs)))


if __name__=="__main__":
    verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ("75337506","9dc48fa2"))
```
