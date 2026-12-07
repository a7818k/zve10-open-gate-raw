# E1843 — Subject-box trimming and FACE working geometry

The original ILCE-6400 v2.00 packaged ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. These three exact 9R entries are separate from the native clip, shift and scale helpers in [E1833](1833-avcam-face-region-clip-shift-and-scale.md).

| Exact Thumb entry | Indexed size | Original call sites | Proposed state |
|---|---:|---|---|
| `0x63cd1eb0` | 94 | `0x637649bc` | SPEC_READY for ordinary subject-box trimming |
| `0x63cd201c` | 52 | `0x63766602`, `0x63766664`, `0x63766692` | SPEC_READY for working-record construction |
| `0x63cd20b4` | 396 | `0x6376661c`, `0x63766680`, `0x637666ba` | LOCATED for the bounded Q16 geometry update |

The first call comes from the original `[TRK][DETSA]` face-count source family at `0x637648c8`. The other two entries are called by the E1833 FACE geometry routine. The replay enters the first two functions at their actual starts and executes their native returns. The third replay uses only the stated local arithmetic window.

## Proportional subject-box trim

r0 points to a writable aligned object with a u8 count at +0x14 and records starting at +0x18. Each record has four u16 fields in order x, y, width and height. Each record occupies eight bytes. All fixtures allocate space for the supplied count, use positive extents and keep the resulting coordinates and extents representable as u16.

```text
x_inset = floor(15 * width / 100)
y_inset = floor(40 * height / 100)
new_x = x + x_inset
new_y = y + y_inset
new_width = (width - 2*x_inset) rounded down to an even integer
new_height = height - y_inset - floor(height / 20)
```

The helper uses three native signed divisions per record with nonnegative inputs. It stores the four halfwords in geometric field order. A count of zero makes no object write and leaves r0 pointing to the object. The nonempty cases leave the final record's new height in r0. These register observations do not establish what the caller uses. Fifteen cases cross three record orders with counts 0–4 and verify 30 complete boxes, 120 ordered stores, all division arguments and unchanged neighboring bytes. The packet establishes neither a maximum producer count nor a minimum producer extent.

## FACE working-record construction

r0 points to the aligned writable destination, r1 to a separate aligned source containing six u16 values at +4 through +0x0e and two opaque words at +0x14 and +0x18. The ordered writes are listed as destination offsets with a value source.

| Destination offsets in actual order | Values in the same order |
|---|---|
| +0x3c, +0x40, +8 | 1, 0, original r2 |
| +0x10, +0x0c, +0x14, +0x18, +0x1c | source halfwords +8, +6, +0x0a, +0x0c, +0x0e |
| +0x24, +0x20 | source halfwords +6 and +4 |
| +0x44, +0x4c, +0x48 | source word +0x14, low byte of original r3, source word +0x18 |

Only the +0x4c store is a byte. The others are words and the six source halfwords are zero-extended. r0 retains the destination pointer. The 80 calls check 1,040 writes and discriminating high bits. This constructor uses no geometry shift and is distinct from the subsequent shift-only entry `0x63cd2050` covered in E1833.

## Bounded Q16 working geometry

The original window `0x63cd21b2–0x63cd222c` belongs to the exact indexed `0x63cd20b4`. It reads output extents at r4+0x20 and +0x24. Both must be at least 26 on the tested route. The width reference is staged in r5, the height reference is the word at r4+0x0c and the first width rounding bias is staged at current SP+0x18. Both references are positive and both signed division numerators fit s32.

For each axis, compute `q = floor((output_extent * 65536 + floor(reference_extent/2))/reference_extent)`. Apply that one Q16 factor to the corresponding origin and extent. Each resulting field is `floor((field*q+32768)/65536)`, where the product plus bias fits u32. The origin/extent inputs at +0x10/+0x14/+0x18/+0x1c are nonnegative. Stores are words in order x at +0x28, width at +0x30, y at +0x2c and height at +0x34. The 100 native slices verify the two division pairs and all 400 stores, including 21 half ties. The original state at the stop includes the new height in r0 and 24 in r1. The next divide, subsequent updates and other caller routes remain outside this window. The window's start has no exact index row and earns no separate function credit.

## Reproduction

Use Unicorn 2.1.4 and, for the index verifier, Capstone 5.0.7. Supply the pinned image and an identity-matched SQLite index enriched with the first-party string xrefs. Both scripts hash the image. The behavioral harness admits named code/data ranges, bounded private stack, and exact staged scratch. Every case checks native return or the stated interior stop, expected stores and preserved neighboring bytes. The index verifier checks 12 original BLs and deterministic shard placement. It found no existing credit for the exact addresses in 93 local ledger and proposal paths.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

The paired receipts match SHA-256 `e315713fb4af0a086626ca0dfb27bef173580cdad10fd999663373adc428dea4`. They cover 95 whole-function returns and 100 interior stops, with 1,560 ordered stores in total.

### replay.py

```python
"""Replay original ordinary subject-box and FACE geometry arithmetic."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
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
           stop=RET,calls=(),stack_bytes=None,stack_pointer=SP):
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
    vm.reg_write(arm.UC_ARM_REG_SP,stack_pointer)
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
                assert stack_pointer-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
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
        assert vm.reg_read(arm.UC_ARM_REG_SP)==stack_pointer
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


TRIM, PREP, OWNER = 0x63cd1eb0, 0x63cd201c, 0x63cd20b4
SLICE, STOP = 0x63cd21b2, 0x63cd222c
SDIV = (0x635d9da0,0x635da034)
UDIV = (0x635d9b28,0x635d9da0)


def trim_box(x,y,width,height):
    assert 0 <= x <= 65535 and 0 <= y <= 65535 and 1 <= width <= 65535 and 1 <= height <= 65535
    x_inset = width*15//100
    y_inset = height*40//100
    return x+x_inset, y+y_inset, (width-2*x_inset)&~1, height-y_inset-height//20


def trim_cases():
    counts = {"calls":0,"empty":0,"boxes":0,"halfword_stores":0}
    boxes = ((0,0,31,47),(10,28,100,100),(145,76,333,221),
             (409,833,121,75),(2,9,13,11),(29,41,39,20))
    for order,count in product((boxes,boxes[::-1],boxes[2:]+boxes[:2]),range(5)):
        start = bytearray(b"\xa5"*0x40)
        start[0x14] = count
        for i,box in enumerate(order[:count]):
            start[0x18+8*i:0x20+8*i] = pack("<4H",*box)
        expected = start[:]
        writes, div_args = [], []
        returned = A
        for i,box in enumerate(order[:count]):
            geometry = trim_box(*box)
            assert all(0 <= field <= 65535 for field in geometry)
            base = 0x18+8*i
            expected[base:base+8] = pack("<4H",*geometry)
            writes.extend((A+base+2*k,2,value) for k,value in enumerate(geometry))
            div_args.extend(((15*box[2],100),(40*box[3],100),(box[3],20)))
            returned = geometry[-1]
        ret,actual,nested,_,(out,),_=replay(TRIM,{0:A},((TRIM,0x63cd1f0e),SDIV,UDIV),
            scratch=((A,A+len(start)),),staged=((A,start),),calls=(SDIV[0],),
            limit=5000,stack_bytes=144)
        assert ret==returned and out==expected and actual==writes
        assert [args[:2] for _,args in nested]==div_args
        counts["calls"]+=1
        counts["empty"]+=not count
        counts["boxes"]+=count
        counts["halfword_stores"]+=len(writes)
    return counts


def prep_cases():
    counts = {"calls":0,"writes":0}
    for (geometry,extras),dimension,mode in product(
            (((0,12,1024,350,113,87),(0,9)),
             ((34,720,1280,960,4095,2048),(4105,8192)),
             ((115,128,127,129,280,281),(0xffffffff,0x81010203)),
             ((6016,4024,3991,2121,1,65535),(1,65535))),
            (0,13,128,1024), (0,1,255,256,0x001100af)):
        a,b,c,d,e,f=geometry
        p,q=extras
        writes=[(0x3c,4,1),(0x40,4,0),(0x08,4,dimension),(0x10,4,c),(0x0c,4,b),
                (0x14,4,d),(0x18,4,e),(0x1c,4,f),(0x24,4,b),(0x20,4,a),
                (0x44,4,p),(0x4c,1,mode&255),(0x48,4,q)]
        source = bytearray(b"\xf1"*0x20)
        source[4:16] = pack("<6H",*geometry)
        source[0x14:0x1c] = pack("<2I",*extras)
        expected=bytearray(b"\xa5"*0x50)
        for offset,n,value in writes:
            expected[offset:offset+n] = value.to_bytes(n,"little")
        ret,actual,nested,_,(out,),_=replay(PREP,{0:A,1:B,2:dimension,3:mode},((PREP,0x63cd2050),),
            readonly=((B+4,B+16),(B+0x14,B+0x1c)),scratch=((A,A+len(expected)),),
            staged=((A,b"\xa5"*len(expected)),(B,source)),stack_bytes=16)
        assert ret==A and out==expected and not nested
        assert actual==[(A+offset,n,value) for offset,n,value in writes]
        counts["calls"]+=1
        counts["writes"]+=len(writes)
    return counts


def affine_cases():
    totals={"runs":0,"writes":0,"ties":0}
    for (ref_width,ref_height), (out_width,out_height), (x,y,width,height) in product(
            ((128,256),(640,480),(333,517),(240,150),(1024,720)),
            ((32,64),(320,240),(39,29),(503,411),(240,150)),
            ((0,0,31,45),(101,43,261,159),(79,211,217,121),(68,51,121,71))):
        wx_n=(out_width<<16)+ref_width//2
        wy_n=(out_height<<16)+ref_height//2
        x_scale,y_scale=wx_n//ref_width,wy_n//ref_height
        affine=[(0x28,x*x_scale),(0x30,width*x_scale),(0x2c,y*y_scale),(0x34,height*y_scale)]
        assert ref_width > 0 and ref_height > 0 and out_width >= 26 and out_height >= 26
        assert max(wx_n, wy_n) <= 0x7fffffff
        assert all(0<=val<=0xffffffff-32768 for _,val in affine)
        writes=[(offset,4,(val+32768)//65536) for offset,val in affine]
        start=bytearray(b"\xa5"*0x40)
        start[0xc:0x28]=pack("<7I",ref_height,x,y,width,height,out_width,out_height)
        expected=start[:]
        for offset,n,value in writes:
            expected[offset:offset+n]=value.to_bytes(n,"little")
        sp=SP-0x40
        ret,actual,calls,_,(out,),regs=replay(SLICE,{4:A,5:ref_width},((SLICE,STOP+4),SDIV,UDIV),
             scratch=((A,A+len(start)),),staged=((A,start),(sp+0x18,pack("<I",ref_width//2))),
             calls=(SDIV[0],),stack_pointer=sp,stack_bytes=128,stop=STOP,limit=2500)
        assert out==expected and actual==[(A+offset,n,value) for offset,n,value in writes]
        assert [args[:2] for _,args in calls]==[(wx_n,ref_width),(wy_n,ref_height)]
        assert ret==writes[-1][-1] and regs[1]==24
        totals["runs"]+=1
        totals["writes"]+=len(writes)
        totals["ties"]+=sum(val%65536==32768 for _,val in affine)
    return totals


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"trim":trim_cases(),"prep":prep_cases(),
                      "affine":affine_cases()},indent=2))
```

### membership.py

```python
"""Verify true entries, direct calls, and deterministic function shard."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
if not __debug__:
    raise RuntimeError("Run without -O so membership assertions remain enabled")
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x63cd1eb0: 94, 0x63cd201c: 52, 0x63cd20b4: 396}
calls = {
    0x637649bc: 0x63cd1eb0,
    0x63766602: 0x63cd201c, 0x63766664: 0x63cd201c, 0x63766692: 0x63cd201c,
    0x6376661c: 0x63cd20b4, 0x63766680: 0x63cd20b4, 0x637666ba: 0x63cd20b4,
    0x63cd1ec8: 0x635d9da0, 0x63cd1ed8: 0x635d9da0, 0x63cd1efc: 0x635d9da0,
    0x63cd21ca: 0x635d9da0, 0x63cd21de: 0x635d9da0,
}
assert db.execute("SELECT va FROM function WHERE va=?", (0x63cd21b2,)).fetchone() is None
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"

for ledger in sys.argv[3:]:
    content = Path(ledger).read_bytes().lower()
    assert all(f"{va:08x}".encode() not in content and str(va).encode() not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
