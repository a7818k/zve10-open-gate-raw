# E2160 — Photographic color-grid cell and stencil

The exact 78-byte S9R entry `0x63d8d526` writes a neutral numerical cell. Its enclosing 318-byte stencil entry `0x63ac7030` calls it at six original sites. The original color-grid caller `0x63ac716e` calls this stencil at `0x63ac815c` and separately calls the original grid sampler at `0x63ac72e6`. The same grid descriptor getters supply the width, height and data word used by E2141's prior color-lane packer. No vendor source name for the enclosing caller has been established. This evidence credits only the cell and stencil entries.

## Cell layout

The stock getters read the geometry record behind object +8. The original width is the unsigned halfword +0x5c shifted right by one, height is the unsigned halfword +0x5e, and the selected private grid pointer is the word at +0x60. For ordinary nonnegative coordinates supplied as register values in the u16 range, the original caps each axis to its last valid coordinate. The original address is `grid + 4 × (y × width + x)` after these caps. It writes exactly one cell: byte zero at offsets 1 and 3, then byte 128 at offsets 0 and 2, in that order. The original returns the height word.

Direct fixtures include a one-cell grid, non-square grids, an odd stored width word, exact and over-edge coordinates, and the unsigned halfword endpoint. Two private plane fixtures have different fill values. Only the plane pointed to by the current geometry record receives stores. The other plane and all padding retain their canaries.

## Stencil arithmetic and call order

The original reads a pointer to center data at descriptor +0x3c. A full-word mode equal to one uses nine unsigned halfword coordinate pairs. Any other mode uses seven. From that same data record it reads unsigned halfword lengths at +0x24 and +0x26. The stock pointer slot `0x645a3cb4` selects the prepared config record at `0x643349b8`. Multiply each length by the corresponding byte at config +0x523 or +0x524 and shift right by nine to obtain dx or dy.

For each center (x,y), the stock sequence visits:

1. Cells at `(i,y)` for `x−10 ≤ i < x+10`, then at `(x,j)` for `y−10 ≤ j < y+10`.
2. Both `(i,y−dy)` and `(i,y+dy)` in that order for each `x−dx ≤ i < x+dx`.
3. Both `(x−dx,j)` and `(x+dx,j)` in that order for each `y−dy ≤ j < y+dy`.

Zero projected extents leave the corresponding half-open loop empty. Equal points and overlapping segments can write a cell repeatedly. The oracle checks the exact call site, coordinate, grid arguments and all four ordered byte stores for each visit, including repeats. The stencil returns the height from its last original child call. The admitted domain keeps all coordinates within the prepared positive grid and uses disjoint aligned inputs and a private stack. Negative or wrapped stencil positions and runtime plane production remain outside this record. The evidence establishes neither a device format nor the physical interpretation of the byte lanes.

Both starts move from **UNMAPPED → SPEC_READY** for these defined local numerical contracts. Each extraction produced 60 direct cell returns and 128 full stencil returns, with 71,100 cell entry witnesses and 284,400 ordered byte stores. The verifier bounds original code and memory, checks restored SP and callee-saved registers, and checks both complete private plane areas and all prepared record canaries. No child, caller or tag receives additional credit.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. Save the Python fences in `PACKET`. Supply independent stock ILCE-6400 v2.00 ORIL extractions and the corrected image-matched SQLite index. Membership defaults to merged `cec10191`. Both images also passed optional integration revision `016e3213`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

The two receipts match SHA-256 `61897c48451f8d7f09eb8a93670e46f3fe0084717fffd52fa3460410e397cf0b`.

### verify.py

```python
"""Replay the original bounded color-grid cell writer and stencil builder."""
from hashlib import sha256
import json
from itertools import product
from pathlib import Path
from struct import calcsize,pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CELL,STENCIL=0x63d8d526,0x63ac7030
SIZES={CELL:78,STENCIL:318}
SELECTOR,CONFIG=0x645a3cb4,0x643349b8
OBJ,DESCRIPTOR,GEOMETRY,POINTS,STACK,RET=(0x1d000000+4096*i for i in range(6))
PLANES=(0x1d010000,0x1d020000)
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
GETTERS=((0x63d8d396,0x63d8d3ae),)
CODE={CELL:((CELL,0x63d8d572),*GETTERS),
      STENCIL:((STENCIL,0x63ac7164),(CELL,0x63d8d572),*GETTERS)}
LITERAL={CELL:(),STENCIL:((0x63ac7164,0x63ac716c),(SELECTOR,SELECTOR+4))}
SITES=(0x63ac7068,0x63ac708c,0x63ac70e8,0x63ac7100,0x63ac7138,0x63ac714c)


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def stencil_model(mode,points,lengths,factors):
    dx,dy=(n*f//512 for n,f in zip(lengths,factors,strict=True))
    calls=[]
    for x,y in points[:9 if mode==1 else 7]:
        assert min(x,y)>=max(10,dx,dy)
        calls.extend((SITES[0],i,y) for i in range(x-10,x+10))
        calls.extend((SITES[1],x,j) for j in range(y-10,y+10))
        for i in range(x-dx,x+dx):
            calls.extend(((SITES[2],i,y-dy),(SITES[3],i,y+dy)))
        for j in range(y-dy,y+dy):
            calls.extend(((SITES[4],x-dx,j),(SITES[5],x+dx,j)))
    return calls


def replay(image,entry,width_encoding,height,plane,mode,points,lengths,factors):
    width=width_encoding//2
    mapped=((4*width*height+4095)//4096)*4096
    assert 1<=width<=96 and 1<=height<=96 and 0<mapped<0x10000
    if entry==CELL:
        x,y=points[0]
        assert 0<=x<=65535 and 0<=y<=65535
        args=(x,y,OBJ,DESCRIPTOR)
        calls=[(RET,x,y)]
    else:
        args=(mode,OBJ,DESCRIPTOR,0)
        calls=stencil_model(mode,points,lengths,factors)
        assert all(0<=x<width and 0<=y<height for _,x,y in calls)
    plane_addr=PLANES[plane]
    expected=[]
    for _,x,y in calls:
        addr=plane_addr + 4*(min(x,width-1)+width*min(y,height-1))
        expected.extend((addr+i,1,v) for i,v in ((1,0),(3,0),(0,128),(2,128)))
    records={p:bytearray(b"\xa5"*4096) for p in (OBJ,DESCRIPTOR,GEOMETRY,POINTS,CONFIG&~4095)}
    fixtures=[(OBJ+8,"<I",(GEOMETRY,)),(GEOMETRY+0x5c,"<HHI",(width_encoding,height,plane_addr)),
              (DESCRIPTOR+0x3c,"<I",(POINTS,))]
    if entry==STENCIL:
        fixtures += [(POINTS,"<20H",tuple(v for xy in points for v in xy)+tuple(lengths)),
                     (CONFIG+0x523,"<2B",factors)]
    for at,fmt,data in fixtures:
        pack_into(fmt,records[at&~4095],at&4095,*data)
    allowed=(*LITERAL[entry],*((at,at+calcsize(fmt)) for at,fmt,_ in fixtures))
    uc=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in (*CODE[entry],*LITERAL[entry]) for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for p in sorted(pages):
        uc.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        uc.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,raw in records.items():
        uc.mem_map(p,4096,u.UC_PROT_READ)
        uc.mem_write(p,bytes(raw))
    planes=[bytearray(bytes([0x36+i*0x43])*mapped) for i in range(2)]
    for i,p in enumerate(PLANES):
        uc.mem_map(p,mapped,3 if i==plane else 1)
        uc.mem_write(p,bytes(planes[i]))
    uc.mem_map(STACK,4096,3)
    uc.mem_write(STACK,b"\x78"*4096)
    uc.mem_map(RET,4096,u.UC_PROT_EXEC)
    for i,r in enumerate(REG):
        uc.reg_write(r,args[i] if i<4 else 0x93310000+i)
    uc.reg_write(arm.UC_ARM_REG_SP,SP)
    uc.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen,reads,visited=[],[],[]

    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE[entry]),(hex(entry),hex(pc))
        if pc==CELL:
            lr=uc.reg_read(arm.UC_ARM_REG_LR)
            site=RET if entry==CELL else lr-5
            assert uc.reg_read(REG[2])==OBJ and uc.reg_read(REG[3])==DESCRIPTOR
            visited.append((site,uc.reg_read(REG[0]),uc.reg_read(REG[1])))

    def mem(_,kind,p,n,v,__):
        if SP-128<=p<p+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            seen.append((p,n,v&255))
            assert seen[-1:]==expected[len(seen)-1:len(seen)],(hex(entry),seen[-1:])
        else:
            assert any(lo<=p<p+n<=hi for lo,hi in allowed),(hex(entry),hex(p),n)
            reads.append((p,n))

    uc.hook_add(u.UC_HOOK_CODE,code)
    uc.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    uc.emu_start(entry|1,RET,count=90000)
    assert uc.reg_read(arm.UC_ARM_REG_PC)==RET and uc.reg_read(arm.UC_ARM_REG_SP)==SP
    assert uc.reg_read(REG[0])==height and visited==calls and seen==expected
    assert [uc.reg_read(r) for r in REG[4:12]]==[0x93310000+i for i in range(4,12)]
    active=planes[plane]
    for p,n,v in seen:
        active[p-plane_addr]=v
    for p,raw in zip(PLANES,planes,strict=True):
        assert uc.mem_read(p,mapped)==raw
    for p,raw in records.items():
        assert uc.mem_read(p,4096)==raw
    assert uc.mem_read(STACK,0x800-128)==b"\x78"*(0x800-128)
    assert uc.mem_read(SP,32)==b"\x78"*32
    return [hex(entry),width_encoding,height,plane,mode,points,lengths,factors,visited,reads,seen]


def verify(image):
    assert unpack_from("<I",image,SELECTOR-BASE)==(CONFIG,)
    rows=[]
    for (enc,h),plane in product(((2,1),(15,5),(22,9),(153,64),(192,96)),(0,1)):
        w=enc//2
        for x,y in ((0,0),(w-1,h-1),(w,h),(w+8,0),(0,h+8),(65535,65535)):
            rows.append(replay(image,CELL,enc,h,plane,0,((x,y),),(0,0),(0,0)))
    separated=((15,19),(36,20),(50,22),(19,35),(41,34),(57,35),(21,47),(41,49),(62,47))
    overlap=((25,27),(25,27),(26,29),(25,27),(39,31),(45,39),(50,45),(25,27),(52,45))
    for enc,plane,mode,centers,sizes in product((150,153),(0,1),(0,1,2,0xffffffff),(separated,overlap),
                      (((0,0),(5,255)),((12,35),(127,64)),((33,28),(128,200)),((5,40),(0,129)))):
        lengths,factors=sizes
        rows.append(replay(image,STENCIL,enc,64,plane,mode,centers,lengths,factors))
    return {"image_sha256":SHA,"returns":{hex(e):sum(r[0]==hex(e) for r in rows) for e in SIZES},
            "cell_invocations":sum(len(r[8]) for r in rows),
            "ordered_byte_writes":sum(len(r[10]) for r in rows),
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
from verify import BASE, CELL, CONFIG, SELECTOR, SHA, SITES, SIZES, STENCIL, stock
from struct import unpack_from

INCOMING={CELL:tuple((site,STENCIL) for site in SITES),STENCIL:((0x63ac815c,0x63ac716e),)}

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
            assert actual==[(site,caller,"bl") for site,caller in sites]
            for site,_ in sites:
                assert instruction(site)==("bl",f"#{entry:#x}")
    for site,target in ((0x63ac72e6,0x63d8d482),(0x63d8d534,0x63d8d3a8),
                        (0x63d8d53c,0x63d8d39e),(0x63d8d544,0x63d8d396),
                        (0x63d8de3c,0x63d8d39e),(0x63d8de46,0x63d8d396),(0x63d8de52,0x63d8d3a8)):
        assert instruction(site)==("bl",f"#{target:#x}")
    assert instruction(0x63ac7046)==("add","fp, pc")
    root,offset=unpack_from("<2I",image,0x63ac7164-BASE)
    assert (root+0x63ac704a+offset)&0xffffffff==SELECTOR
    assert unpack_from("<I",image,SELECTOR-BASE)==(CONFIG,)
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in SIZES
        found=subprocess.run(["git","grep","-ilE","|".join(f"{va:x}" for va in SIZES),
                              ref,"--","docs/evidence"],text=True,capture_output=True)
        assert found.returncode==1,(ref,found.stdout,found.stderr)
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(name.startswith("docs/evidence/2160-") for name in names.splitlines())
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entries":{hex(va):size for va,size in SIZES.items()},
            "previous_grades":{r:dict.fromkeys(map(hex,SIZES),"UNMAPPED") for r in refs}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["cec10191"]),indent=2))
```
