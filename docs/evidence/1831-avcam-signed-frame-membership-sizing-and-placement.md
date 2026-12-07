# E1831 — Signed-frame containment, scaling and canvas placement

This packet covers four exact Thumb entries in the ILCE-6400 v2.00 packaged ORIL image. The image is 16,674,456 bytes, based at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

In the original image, slot `0x645a72e8` points to `0x644fa4d8`. The first two words are offset-to-top zero and typeinfo `0x6452be20`. The second typeinfo word points to the NUL-terminated `N6Camera2FC9FrameBaseIsEE` at `0x63eebcc5`. The active vptr is `0x644fa4e0`. The separately documented unsigned class uses `0x644fa520`.

| Vptr slot | Original Thumb entry | Exact index size | Domain and proposed state |
|---|---:|---:|---|
| +0x14 | 0x63cd186a | 70 | 9R SPEC_READY |
| +0x10 | 0x63cd1982 | 54 | 9R SPEC_READY |
| +0x20 | 0x63cd1906 | 124 | 9R DECOMPILED |
| +0x2c | 0x63cd1b98 | 172 | 9R DECOMPILED |

For these fixtures the receiver begins with its vptr and stores signed 16-bit x/y at +4/+6 and unsigned 16-bit width/height at +8/+10. Buffers are naturally aligned and disjoint, and helpers use a private stack.

- **Point in left half** (`r0` rectangle, `r1` point). The native +0xc call at `0x63cd1874` first checks a point's signed coordinates against both closed intervals `[x,x+w]`, `[y,y+h]`, with bounds computed in signed 32-bit arithmetic. On success, `0x63cd1878–0x63cd188c` adds the additional inclusive condition `px<=x+w//2`. Returns exactly 0 or 1 with no writes beyond the stack. The 36 cases include negative origins, odd sizes, edge equality and exterior points. Ten return 1.
- **Reference center in rectangle** (`r0` containing rectangle, `r1` reference rectangle). Native dispatch at `0x63cd1996` fills a temporary point using +0x18. It stores the low halfwords of `reference.x+reference.w//2` and `reference.y+reference.h//2`, then signed containment at `0x63cd19a0` interprets these halfwords as s16. The complete ordinary contract uses representable reference centers and positive extents. Uses closed bounds and returns exactly 0 or 1 with no writes beyond the stack. Thirteen of 30 cases return 1.
- **Percentage scaling about a signed center** (`r0` rectangle, `r1` scale fields, `r2` destination). The original loads percentage fields at +4/+6 with `LDRSH`, lengths with `LDRH`, and calls signed division by 100 twice. For the tested positive s16 percentages and positive u16 dimensions, scaled widths and heights are `w*sx//100` and `h*sy//100` with products fitting signed 32 bits and destination lengths fitting u16. The native +0x18 call at `0x63cd193c` obtains the old center. For representable signed centers and origins, each output origin is `max(0, center-new_length//2)`. Stores are four halfwords in order +8, +10, +4, +6. Twenty-five calls cover identity, enlargement, reduction, mixed scales and signed-origin clamping. Thirteen clamp x and 17 clamp y. The observed residual register `r0` is the temporary point's stack address, not a public result contract. Other percentage signs and narrowing cases remain open.
- **Place and clip around a signed point** (`r0` rectangle to mutate, `r1` signed center, `r2/r3` maxima). For the 24 ordinary placements, initial lengths are positive and fit within the positive maxima. The original computes `center-length//2`, clamps negative origins to zero and shortens the corresponding extent by the negative displacement. It moves the origin to `max-extent` if the new far edge crosses the upper limit, as seen at `0x63cd1c04–0x63cd1c1c`. All tested centered areas retain positive overlap at left/top and produce origins representable as s16. Twelve calls shorten at the left, 12 at the top, three reposition at the right and three at the bottom. Final optional extent reductions at `0x63cd1c24–0x63cd1c3c` lie outside these tested paths. The observed residual `r0` points into the private frame and remains an observation.

The Python driver selects the outer method from its verified original table slot and enters it directly. Nested virtual `BLX` instructions execute unchanged and the replay verifies their next PCs. Return collection requires an unmapped Thumb LR sentinel and restored SP. The harness bounds instruction execution, data reads and writes. It uses original constructors, destructors and the positive signed-division path where reached. Only the four exact outer entries receive credit. Native containment helper `0x63cd1832` and center writer `0x63cd1890` have no exact function rows. The former's interior `0x63cd183a` row does not identify the callable entry.

The unsigned placement verifier in [E1826](https://github.com/ivica00/bionz-x-research/pull/233) uses 0x63cd1b98 only as the exclusive end of a different instruction range. Its evidence credits different vtable entries. The matching signed replay receipts have SHA-256 `1b152e376956c130b0221052aba40acbb32d2b6fc8a135c661e711f2389cefd7`.

## Reproduction

Run from the repository root using Python, Capstone 5.0.7 and Unicorn 2.1.4. Supply the pinned extracted image and an identity-matched SQLite index built with `tools.research.avcam_indexer` and enriched with `tools.research.avcam_xrefs`. Copy the two scripts alongside this evidence or supply their paths.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

Membership uses the same deterministic signal propagation and 9R fallback as `avcam_shards`. Additional local pending ledgers can be supplied as trailing paths. Both replays cover 115 native returns. They establish local object-level numerical behavior without a camera run or a claim about callers' use of these methods.

### replay.py

```python
"""Replay original Camera::FC signed-frame geometry."""
from hashlib import sha256
from itertools import product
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
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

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
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


VPTR=0x644fa4e0
GOT=0x645a72e8
TEMP_GOT=0x645a2380
HALF, TEST, SCALE, CLIP=(0x63cd186a,0x63cd1982,0x63cd1906,0x63cd1b98)
INSIDE=(0x63cd1832,0x63cd186a)
CENTER=(0x63cd1890,0x63cd18a6)
TEMP=((0x63763c8c,0x63763ca0),(0x63763c20,0x63763c2e))
TEMP_LITERALS=((0x63763ca0,0x63763ca8),(0x63763c30,0x63763c38),(TEMP_GOT,TEMP_GOT+4))
VTABLE=((VPTR,VPTR+0x30),)
DIV=((0x635d9da0,0x635d9ff4),)


def u32_at(address):
    return unpack_from("<I",DATA,address-BASE)[0]


def record(x,y,w,h):
    return pack("<IhhHH",VPTR,x,y,w,h)


def inside(frame,x,y):
    left,top,w,h=frame
    return left<=x<=left+w and top<=y<=top+h


def gates():
    cases={"point":0,"reference_center":0,"point_true":0,"center_true":0}
    for frame,(x,y) in product(((-25,-18,50,37),(-23,8,61,41),(7,-30,39,60)),
                               ((-26,-18),(-25,-18),(-25,19),(0,0),(1,0),(25,19),(26,19),(0,20),
                                (-10,8),(0,28),(25,25),(5,-7))):
        limit=frame[0]+frame[2]//2
        check=int(inside(frame,x,y) and x<=limit)
        val,w,nested,pcs,_,_=replay(HALF,{0:A,1:B},((HALF,0x63cd1890),INSIDE),
            readonly=((A,A+12),(B,B+12)),original=VTABLE,
            staged=((A,record(*frame)),(B,record(x,y,0,0))),calls=(INSIDE[0],),stack_bytes=48)
        assert val==check and not w and nested==[(INSIDE[0],(A,B,0,INSIDE[0]|1))]
        assert pcs[pcs.index(0x63cd1874)+1]==INSIDE[0]
        cases["point"]+=1
        cases["point_true"]+=val
    for frame,other in product(((-25,-18,50,37),(-23,8,61,41),(7,-30,39,60)),
            ((-81,-32,40,30),(-35,-24,20,12),(-33,-20,15,11),(-27,-24,4,14),(-18,-17,44,43),
             (0,-31,18,13),(1,-5,14,14),(23,16,34,29),(15,3,16,17),(17,3,16,17))):
        x,y,w,h=other
        expected=int(inside(frame,x+w//2,y+h//2))
        val,stores,nested,pcs,_,_=replay(TEST,{0:A,1:B},((TEST,0x63cd19ae),CENTER,INSIDE,*TEMP),
            readonly=((A,A+12),(B,B+12)),original=(*VTABLE,*TEMP_LITERALS),
            staged=((A,record(*frame)),(B,record(*other))),
            calls=(CENTER[0],INSIDE[0]),stack_bytes=64)
        assert val==expected and not stores
        assert pcs[pcs.index(0x63cd1996)+1]==CENTER[0] and pcs[pcs.index(0x63cd19a0)+1]==INSIDE[0]
        assert [(pc,args[:2]) for pc,args in nested]==[(CENTER[0],(B,SP-24)),(INSIDE[0],(A,SP-24))]
        cases["reference_center"]+=1
        cases["center_true"]+=val
    return cases


def scaling():
    totals={"cases":0,"clamped_x":0,"clamped_y":0}
    for (x,y,w,h),(sx,sy) in product(((-44,-22,63,37),(-7,-4,53,47),(-111,24,640,481),
                                      (57,-29,45,75),(121,77,193,101)),
                                    ((25,120),(100,100),(130,40),(180,180),(100,180))):
        nw,nh=w*sx//100,h*sy//100
        cx,cy=x+w//2,y+h//2
        nx,ny=max(0,cx-nw//2),max(0,cy-nh//2)
        ret,stores,calls,pcs,(out,),_=replay(SCALE,{0:A,1:B,2:DEST},
            ((SCALE,0x63cd1978),CENTER,*TEMP,*DIV),readonly=((A,A+12),(B,B+8)),
            original=(*VTABLE,*TEMP_LITERALS),scratch=((DEST,DEST+16),),
            staged=((A,record(x,y,w,h)),(B,pack("<Ihh",0,sx,sy)),(DEST,b"\xa5"*16)),
            calls=(CENTER[0],),stack_bytes=128,limit=2000)
        assert pcs[pcs.index(0x63cd193c)+1]==CENTER[0]
        assert ret==SP-24 and len(calls)==1 and calls[0][1][:2]==(A,SP-24)
        assert stores==[(DEST+8,2,nw),(DEST+10,2,nh),(DEST+4,2,nx),(DEST+6,2,ny)]
        assert out==b"\xa5"*4+pack("<hhHH",nx,ny,nw,nh)+b"\xa5"*4
        totals["cases"]+=1
        totals["clamped_x"]+=cx<nw//2
        totals["clamped_y"]+=cy<nh//2
    return totals


def clipping():
    totals={"cases":0,"left":0,"right":0,"top":0,"bottom":0}
    for (width,height),(cx,cy),(max_x,max_y) in product(((63,51),(640,370)),
            ((-12,18),(20,-8),(50,50),(120,100),(700,470),(743,495)),
            ((768,512),(1920,1080))):
        start_x,start_y=cx-width//2,cy-height//2
        new_w,new_h=width+min(0,start_x),height+min(0,start_y)
        assert new_w>0 and new_h>0
        x,y=max(start_x,0),max(start_y,0)
        shifted_x,shifted_y=min(x,max_x-new_w),min(y,max_y-new_h)
        want=[(DEST+4,2,x)]
        if start_x<0:
            want.append((DEST+8,2,new_w))
        if start_y<0:
            want.append((DEST+10,2,new_h))
        want.append((DEST+6,2,y))
        if x!=shifted_x:
            want.append((DEST+4,2,shifted_x))
        if y!=shifted_y:
            want.append((DEST+6,2,shifted_y))
        ret,w,_,pcs,(out,),_=replay(CLIP,{0:DEST,1:B,2:max_x,3:max_y},
            ((CLIP,0x63cd1c44),(0x63cd1b8c,0x63cd1b98)),
            readonly=((B,B+12),),scratch=((DEST,DEST+16),),
            staged=((B,record(cx,cy,0,0)),(DEST,record(-13,-31,width,height)+b"\xa5"*4)),
            stack_bytes=64)
        assert out==record(shifted_x,shifted_y,new_w,new_h)+b"\xa5"*4 and w==want
        assert pcs.count(0x63cd1b8c)==2
        assert ret==SP-(56 if start_y<0 else 48)
        totals["cases"]+=1
        totals["left"]+=start_x<0
        totals["top"]+=start_y<0
        totals["right"]+=x!=shifted_x
        totals["bottom"]+=y!=shifted_y
    assert all(totals.values())
    return totals


if __name__=="__main__":
    assert u32_at(GOT)==VPTR-8 and u32_at(VPTR-8)==0
    rtti=u32_at(VPTR-4)
    assert rtti==0x6452be20 and u32_at(rtti+4)==0x63eebcc5
    type_name=b"N6Camera2FC9FrameBaseIsEE\0"
    assert orig(0x63eebcc5,len(type_name))==type_name
    for slot,entry in ((0x14,HALF),(0x10,TEST),(0x20,SCALE),(0x2c,CLIP),
                       (0xc,INSIDE[0]),(0x18,CENTER[0])):
        assert u32_at(VPTR+slot)==entry|1
    print(json.dumps({"image_sha256":SHA,"gates":gates(),"scaling":scaling(),
                      "clipping":clipping()},indent=2))
```

### membership.py

```python
"""Verify signed FrameBase slots, exact SQLite rows, and shard ownership."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

if not __debug__:
    raise RuntimeError("Run without -O so membership assertions remain enabled")
base = 0x635c6000
digest = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == digest
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == digest and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)
entries = {0x63cd186a: (70, 0x14), 0x63cd1982: (54, 0x10),
           0x63cd1906: (124, 0x20), 0x63cd1b98: (172, 0x2c)}

def word(address):
    return unpack_from("<I", image, address - base)[0]

vptr = 0x644fa4e0
assert word(0x645a72e8) == vptr - 8 and word(vptr - 8) == 0
assert word(vptr - 4) == 0x6452be20 and word(0x6452be24) == 0x63eebcc5
name = b"N6Camera2FC9FrameBaseIsEE\0"
assert image[0x63eebcc5-base:0x63eebcc5-base+len(name)] == name
for va, (size, slot) in entries.items():
    assert word(vptr + slot) == va | 1
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"
for va in (0x63cd1826, 0x63cd1832, 0x63cd1890, 0x63cd1cf2):
    assert va not in data["functions"]
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
sites = (0x63cd1874, 0x63cd193c, 0x63cd1996, 0x63cd19a0)
for site in sites:
    (insn,) = disasm.disasm(image[site-base:site-base+2], site)
    assert (insn.mnemonic, insn.op_str) == ("blx", "r3")
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": len(data["functions"]), "signed_vptr": hex(vptr),
    "functions": {hex(va): {"size": size, "slot": hex(slot), "domain": owners.get(va, "9R")}
                  for va, (size, slot) in entries.items()},
    "native_blx_sites": [hex(site) for site in sites],
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
