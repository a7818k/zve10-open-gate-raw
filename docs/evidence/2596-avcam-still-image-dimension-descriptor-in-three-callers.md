# E2596 — Still-image dimension descriptor in three original callers

The original ILCE-6400 v2.00 helper at `0x63d36628` constructs exactly twelve bytes from two photographic state halfwords. Both stock extracts reproduce the independent byte model through all three original callers and the direct disjoint-record controls. The exact fixed row supports **UNMAPPED → SPEC_READY** for this local contract.

## Native contract

The source state must make unsigned halfwords `+0x22c` and `+0x230` readable. Let those values be width and height. On an aligned twelve-byte writable destination disjoint from the source fields, the native body writes the little-endian halfword sequence `(width, height, width, height, 0, 0)`. It first zeros destination `+8` and `+0xa`, then stores height at `+6` and width at `+4`. Its native ARM BLX at `0x63d36642` copies exactly four bytes from destination `+4` to destination `+0` through the original `0x63ab8098`. The two four-byte intervals are adjacent and disjoint. The result returns in r0 as the destination pointer. The helper does not round dimensions to an alignment multiple or change either source field.

| Native caller owner | Original BL | Observed caller window | Native continuation |
| --- | --- | --- | --- |
| `0x638cae38` | `0x638cb53a` | `0x638cb532` | `0x638cb53e` |
| `0x638d54b8` | `0x638d5542` | `0x638d54f6` | `0x638d5546` |
| `0x638d5a54` | `0x638d5d60` | `0x638d5d40` | `0x638d5d64` |

An independent Thumb immediate-branch and aligned-pointer scan finds the same three native BLs and no additional matches of those forms. All three call sites pass the state in r0 and state `+0x6afa` in r1. The first calculates the arguments after the preceding geometry helper. The second performs its original arithmetic and stores visible side fields before issuing the BL. The third uses the prior native r8 derivation `state+0x6a00` and assembles its own unrelated four-byte side field before the BL. Fixtures supply the ordinary numerical fields at those declared upstream boundaries. The enclosing parent windows stop at their native post-BL continuations.

## Verification and identity

Each stock extraction produces 180 returns in each of two profiles. Each original caller contributes 36 returns. The additional 72 direct cases use separate source and output pages with all halfword-aligned placements modulo eight. Original caller bases stay word-aligned, with destinations two modulo four. Dimensions include 1, the 7/8 and 15/16 edges, positive odd and even image sizes, 32767/32768 and 65535. Two independent initial output patterns distinguish unchanged bytes from missing writes.

The code observer visits all 13 native instructions. It checks the original incoming operands, each ordered halfword store, exact memcpy operands and both original links. The independent model checks the complete state, destination, separate metadata page, stack guards and preserved registers. A fresh zero-hook VM repeats all cases and checks the same outputs and continuation. Both replay receipts match byte for byte with SHA-256 `77202766df45b6b1c675cff5c6976e2ac5eb44507447960cab466ad4d0318725`.

The true executable body spans 32 bytes through POP at `0x63d36646` and has SHA-256 `14de215fee0d981321ea11dc93ea4f07a7b13a30e5af0ab724b216980e5c958f`. The 40-byte fixed index span includes eight bytes from the next owner and has SHA-256 `71f235084a672207762a84e50f72340a6671bee2789aa327b3acb5146c0cae25`. Both spans are unique in the stock image. The verifier asserts both identities separately. At upstream `3f861ca7` and topic `69d884a2`, the exact even/odd and decimal aliases and both digests reveal only [E1814](1814-avcam-still-crop-descriptors.md)/[E1817](1817-avcam-dual-cell-crop-and-aspect-height.md) references to the preceding helper's exclusive bound, and a call-list reference owned by `0x638d54b8`. None books the target. The full patch history across both pins returns only the same references in commits `6193fcbe`, `1a92980b` and `6ae96911`. This packet proposes only the one crop descriptor row.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in still_dimension_descriptor; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `still_dimension_descriptor.py` | `77202766df45b6b1c675cff5c6976e2ac5eb44507447960cab466ad4d0318725` |

## still_dimension_descriptor.py

```python
"""Reproduce the stock crop descriptor writer through all three original callers."""
from hashlib import sha256
from pathlib import Path
from struct import pack,pack_into
import json
import sqlite3
import sys
import unicorn as u
from unicorn import arm_const as a
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
TARGET,END,COPY=0x63d36628,0x63d36648,0x63ab8098
OBJ,META,STACK,OUT,STOP=(0x23000000+i*0x10000 for i in range(5))
SP=STACK+0xd00
SITES=((0x638cb532,0x638cb53a,0x638cae38),
       (0x638d54f6,0x638d5542,0x638d54b8),
       (0x638d5d40,0x638d5d60,0x638d5a54))
FENCES=((TARGET,END),(COPY,0x63ab82e0),*((start,call+4) for start,call,owner in SITES))
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
STORES={0x63d36630:(8,2),0x63d36632:(10,2),0x63d3663a:(6,3),0x63d3663c:(4,2)}
WIDTHS=((1,1),(7,8),(8,7),(15,16),(639,481),(1920,1080),(32767,32768),(32768,32767),(65535,65535))
NEW_BLOCK=0x6afa
FILL=(0xa6,0x59)

class Machine:
    def __init__(self,image,traced):
        self.vm=c=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.traced=traced
        self.events=[]
        self.stores=[]
        self.seen=set()
        pages={x for lo,hi in FENCES for x in range(lo&-4096,(hi+4095)&-4096,4096)}
        for p in pages:
            c.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            c.mem_write(p,image[p-BASE:p-BASE+4096])
        for page,size in ((OBJ,0x8000),(META,4096),(STACK,4096),(OUT,4096)):
            c.mem_map(page,size,u.UC_PROT_READ|u.UC_PROT_WRITE)
        if traced:
            c.hook_add(u.UC_HOOK_CODE,self.observe)

    def observe(self,c,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in FENCES),hex(pc)
        if TARGET<=pc<END:
            self.seen.add(pc)
        read=lambda j:c.reg_read(REG[j])
        if pc in (TARGET,COPY):
            self.events.append((pc,read(0),read(1),read(2),c.reg_read(a.UC_ARM_REG_LR)&~1))
        if pc in STORES:
            off,reg=STORES[pc]
            self.stores.append((read(1)+off,read(reg)&65535))

    def case(self,site,w,h,placement,fill):
        c=self.vm
        state=OBJ+placement
        output=state+NEW_BLOCK if site else OUT+0x80+placement
        before=bytearray([fill])*0x8000
        src_off=state-OBJ
        pack_into("<H",before,src_off+0x22c,w)
        pack_into("<H",before,src_off+0x230,h)
        pack_into("<II",before,src_off+0x21c,0x8301,0x10009)
        pack_into("<4H",before,src_off+0x6c14,37,43,151,157)
        c.mem_write(OBJ,bytes(before))
        c.mem_write(OUT,bytes([fill])*4096)
        c.mem_write(STACK,b"\x51"*4096)
        meta=bytearray([0x92])*4096
        marker=(w*0x30201+h*0x1020383)&0xffffffff
        pack_into("<I",meta,0x19,marker)
        c.mem_write(META,bytes(meta))
        after=before.copy()
        after_out=bytearray([fill])*4096
        expected=pack("<6H",w,h,w,h,0,0)
        if site:
            after[output-OBJ:output-OBJ+12]=expected
        else:
            after_out[output-OUT:output-OUT+12]=expected
        regs=[0x67430000+j for j in range(13)]
        regs[0:2]=(state,output)
        if site:
            start,call,owner=site
            stop=call+4
            regs[4]=state
            if call==0x638d5542:
                regs[5]=state+0x6c00
                for off,val in ((0x3ac,0x8301+37+43),(0x3bc,0x8301+37+43),
                                (0x3cc,0x8301),(0x3d0,0x10009),(0x3b0,0x10009+151+157),
                                (0x3c0,0x10009+151+157),(0x3b4,0),(0x3b8,0),(0x3c4,43),(0x3c8,151)):
                    pack_into("<I",after,src_off+off,val)
            if call==0x638d5d60:
                regs[3]=META+1
                regs[8]=state+0x6a00
                pack_into("<I",after,src_off+0x7158,marker)
        else:
            start,stop=TARGET,STOP
        saved=regs[4:12]
        if site and call==0x638d5542:
            saved[1]=state+0x6a00
        self.stores.clear()
        self.events.clear()
        c.reg_write(a.UC_ARM_REG_SP,SP)
        c.reg_write(a.UC_ARM_REG_LR,STOP|1)
        c.reg_write(a.UC_ARM_REG_CPSR,0x33)
        for reg,value in zip(REG,regs):
            c.reg_write(reg,value)
        c.emu_start(start|1,stop,count=300)
        assert c.reg_read(a.UC_ARM_REG_PC)==stop
        assert c.reg_read(a.UC_ARM_REG_SP)==SP
        assert c.reg_read(REG[0])==output
        assert [c.reg_read(x) for x in REG[4:12]]==saved
        assert c.mem_read(OBJ,0x8000)==after
        assert c.mem_read(OUT,4096)==after_out
        assert c.mem_read(META,4096)==meta
        assert c.mem_read(STACK,SP-STACK-0x40)==b"\x51"*(SP-STACK-0x40)
        assert c.mem_read(SP,STACK+4096-SP)==b"\x51"*(STACK+4096-SP)
        if self.traced:
            assert self.stores==[(output+8,0),(output+10,0),(output+6,h),(output+4,w)]
            owner_,copy=self.events
            assert owner_[:3]==(TARGET,state,output) and owner_[-1]==stop
            assert copy==(COPY,output,output+4,4,0x63d36646)
        return expected

def main():
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select * from function where va=?',(TARGET,)).fetchall()==[(TARGET,40,"code","prologue")]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=? order by site_va',(TARGET,)).fetchall()==[(call,owner) for _,call,owner in SITES]
    code=image[TARGET-BASE:END-BASE]
    row=image[TARGET-BASE:TARGET-BASE+40]
    assert image.count(code)==image.count(row)==1
    row_sha=sha256(row).hexdigest()
    native_sha=sha256(code).hexdigest()
    assert row_sha=="71f235084a672207762a84e50f72340a6671bee2789aa327b3acb5146c0cae25"
    assert native_sha=="14de215fee0d981321ea11dc93ea4f07a7b13a30e5af0ab724b216980e5c958f"
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    expected={i.address for i in md.disasm(code,TARGET)}
    for _,call,_ in SITES:
        bl,=md.disasm(image[call-BASE:call-BASE+4],call)
        assert (bl.mnemonic,bl.op_str)==("bl",f"#{TARGET:#x}")
    profiles={}
    for traced in (True,False):
        machine=Machine(image,traced)
        results={}
        for site in (*SITES,None):
            count=0
            digest=sha256()
            for w,h in WIDTHS:
                for placement in ((0,4) if site else (0,2,4,6)):
                    for fill in FILL:
                        got=machine.case(site,w,h,placement,fill)
                        digest.update(pack("<IHHBB",site[1] if site else TARGET,w,h,placement,fill)+got)
                        count+=1
            results[hex(site[1]) if site else "direct_disjoint"]={"cases":count,"sha256":digest.hexdigest()}
        if traced:
            assert machine.seen==expected
        profiles["traced" if traced else "hook_free"]=results
    assert profiles["traced"]==profiles["hook_free"]
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,row_sha256=row_sha, native_sha256=native_sha,
                          local_instructions=len(expected),**profiles),indent=2,sort_keys=True))

if __name__=="__main__":
    main()
```
