# E1849 — FACE overlap test, nearest scale, and clip-center preparation

The ILCE-6400 v2.00 packaged ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Two original direct calls in `0x63766da8` identify the enclosing prologues. Its original FACE monitoring string references establish the caller family statically. These entries are distinct from the credited FACE clip, shift, and Q16 scaling routines in E1833 and the later subject-box arithmetic and working-record batch.

| Exact Thumb entry | Original BL | Indexed size | Proposed state |
|---|---|---:|---|
| `0x63cd2240` | `0x63766e2a` | 264 | 9R LOCATED for a subject-box overlap test |
| `0x63cd2348` | `0x63766e30` | 444 | 9R LOCATED for nearest scale and clip-center arithmetic |

Only the enclosing entries qualify for accounting. The three staged arithmetic window starts are absent as exact rows in the pinned 58,144-row index.

## One normal subject-box overlap test

The original window at `0x63cd226c` compares one current record and one candidate record in a list iteration. Each uses two s16 origins and two u16 positive extents. For each axis the native operations reduce to `overlap = min(end1,end2) - max(start1,start2)`. A negative x overlap takes the bypass immediately. A nonnegative x overlap reaches the same test for y. Touching edges give zero overlap for that axis and continue to the area comparison.

The area threshold is `floor(reference_width * reference_height / 4)`. The reference is the box with smaller width, with the current box retained on equal widths. Width arbitration can therefore select a reference with greater area than the other box. If both overlaps are nonnegative, the branch accepts when `overlap_x * overlap_y >= threshold`. The packet admits only products representable as s32. The replay checks the exact branch stop, the narrower-width dispatch and the original product operands on paths that compare areas. Acceptance stops at `0x63cd2326`, and the other normal geometric outcomes stop at `0x63cd2304`. Neither stop performs later list changes.

The 121 ordered rectangle pairs include negative signed origins, positive widths and heights, containment, separation on either axis, touching edges, and exact threshold equality. Forty-eight are accepted. The trace records 38 early negative-x outcomes, 16 negative-y outcomes after the x check, 10 zero-axis comparisons and two exact area ties. No object write occurs.

## Nearest scale and upcoming clip-center operands

The scale selection window `0x63cd23cc–0x63cd2402` receives a staged target and an aligned work-record array. It begins examining index 4, stops at the staged exclusive limit, and strides by 0x50 bytes. Each candidate combines the words at offsets +0x144 and +0x178 relative to the current cursor as `scale << shift`. The bounded comparison uses nonnegative target and shifted value representable as s32. It minimizes absolute distance from the target, replacing the current winner on equality. The fixture limit is 7, for three candidate records, with shifts 0–2. At the stop the original leaves the chosen index in r2 and the absolute difference in r12. Twenty traces include three later-index tie wins, first- and last-index winners, and cross-check both live registers. Generation of the target and candidate records is outside the replay.

The separate center window `0x63cd2474–0x63cd24ba` stages the precomputed nonnegative Q12 centers at current SP+0x30 and SP+0x34 and receives the selected work record at r4. The x/y divisors are the corresponding words at record +0 and +4 logically shifted left by the word at +0x38. The admitted shifts are 0–2, divisors are positive and the shifted factors and biased numerators fit u32. Each axis calculates `floor((scaled_center + floor(divisor/2))/divisor)`, with results representable as nonnegative s16. The original clears record +0x4c, publishes x as a halfword at current SP+0x110, copies the incoming radius byte to SP+0x114, and publishes y at SP+0x112. The original instructions increment r5 and retain its low byte. The fixtures exercise the increment from 2 to 3. At the stop it forwards the record and temporary center/radius address in r0 and r1. The clipping call at the stop is the existing verified E1833 routine `0x63cd1f9a`, and the replay stops before executing it. Sixty probes check both native divider argument pairs, 240 ordered writes to the work record and temporary output, untouched neighboring bytes in those objects, and 12 upward half ties. The write count excludes the two private stack spills at SP+4 and SP+8 in each case.

The three windows establish local geometric arithmetic. They leave the normal callers' complete record-building and list-update behavior open.

## Repeat

Use Unicorn 2.1.4 and an extracted pinned image. The exact membership verifier additionally needs Capstone 5.0.7 and the same first-party SQLite index enriched with string xrefs. Run membership from the repository root. Both scripts check the full image SHA-256. The replay bounds code, read/write spans, stack, and expected stops. Membership checks five exact BL edges and deterministic shard placement, and accepted 99 local ledger and proposal files without overlap.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

Both receipts cover 201 interior stops and have SHA-256 `a67f19e4893bb5e704c7e35f546ae14fba393976e32db3272f0b2ad38bedd04f`.

### replay.py

```python
"""Replay original FACE overlap and nearest-scale geometry windows."""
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


OVERLAP, SCALE = 0x63cd2240, 0x63cd2348
UDIV = (0x635d9b28,0x635d9da0)


def overlap_oracle(current, candidate):
    def intersect(axis):
        p, q = current, candidate
        return min(p[axis]+p[axis+2],q[axis]+q[axis+2])-max(p[axis],q[axis])
    assert all(-32768 <= n <= 32767 for n in current[:2]+candidate[:2])
    assert all(0 < n <= 65535 for n in current[2:]+candidate[2:])
    width, height = intersect(0), intersect(1)
    reference = candidate if current[2] > candidate[2] else current
    assert reference[2]*reference[3] <= 0x7fffffff
    assert width < 0 or height < 0 or width*height <= 0x7fffffff
    threshold = reference[2]*reference[3]//4
    return width >= 0 and height >= 0 and width*height >= threshold, width,height,threshold


def overlap_cases():
    totals={"runs":0,"accept":0,"negative_x":0,"negative_y":0,"threshold_ties":0,"width_swap":0,"zero_axis":0}
    base = (
        (-20,-12,64,40),(7,-2,64,91),(0,0,40,24),(30,0,40,24),(31,0,40,24),(40,0,40,24),(0,24,40,24),
        (60,28,17,41),(1,18,7,3),(72,75,14,13),(-10,-3,24,16))
    for current,candidate in product(base,repeat=2):
        accepted,width,height,threshold=overlap_oracle(current,candidate)
        stop=0x63cd2326 if accepted else 0x63cd2304
        sp=SP-0x50
        ret,stores,calls,pcs,_,regs=replay(
            0x63cd226c,{0:A,1:0,5:A,6:B},((0x63cd226c,0x63cd2306),(0x63cd2326,0x63cd2328)),
            readonly=((A+0x20,A+0x28),(B+4,B+12)),
            staged=((A+0x20,pack("<hhHH",*current)),(B+4,pack("<hhHH",*candidate)),(sp+0x10,pack("<I",0))),
            stack_pointer=sp,stack_bytes=0,stop=stop,limit=192)
        assert not stores and not calls
        assert (0x63cd2288 in pcs)==(current[2]>candidate[2])
        assert (0x63cd2302 in pcs)==(width>=0 and height>=0)
        if width>=0 and height>=0:
            assert regs[8]==width*height and regs[12]//4==threshold
        totals["runs"]+=1
        totals["accept"]+=accepted
        totals["negative_x"]+=width<0
        totals["negative_y"]+=width>=0 and height<0
        totals["threshold_ties"]+=width>=0 and height>=0 and width*height==threshold
        totals["width_swap"]+=current[2]>candidate[2]
        totals["zero_axis"]+=width>=0 and height>=0 and (width==0 or height==0)
    return totals


def nearest_cases():
    totals={"runs":0,"later_ties":0,"won_first":0,"won_last":0}
    records=(((512,0),(271,1),(506,0)),((268,1),(517,0),(1073,0)),
             ((300,1),(150,2),(199,2)),((431,0),(473,0),(311,1)))
    for target, candidates in product((400,530,600,799,1100),records):
        data=bytearray(b"\xa5"*0x220)
        values=[]
        for i,(scale,shift) in enumerate(candidates):
            off=0x50*i
            data[off+0x144:off+0x148]=pack("<I",scale)
            data[off+0x178:off+0x17c]=pack("<I",shift)
            values.append(scale<<shift)
        assert 0 <= target <= 0x7fffffff and all(0 <= n <= 0x7fffffff for n in values)
        gaps=[abs(n-target) for n in values]
        wanted=min(range(3),key=lambda i:(gaps[i],-i))
        ret,stores,_,_,_,regs=replay(
            0x63cd23cc,{0:target,8:A,10:7},((0x63cd23cc,0x63cd2404),),
            readonly=((A,A+len(data)),),staged=((A,data),),stack_bytes=0,stop=0x63cd2402,limit=256)
        assert not stores and regs[2]==4+wanted and regs[12]==gaps[wanted]
        totals["runs"]+=1
        totals["later_ties"]+=gaps.count(gaps[wanted])>1
        totals["won_first"]+=wanted==0
        totals["won_last"]+=wanted==2
    return totals


def center_cases():
    totals={"runs":0,"publications":0,"half_ties":0}
    for (x_q12,y_q12,x_shift),(x_scaled,y_scaled),radius in product(
            ((4096,4096,0),(2048,2048,1),(550,300,2),(4574,5317,0)),
            ((0,0),(32<<12,10<<12),(92719,87537),(152234,205215),(2048,6144)),(14,21,59)):
        denom_x,denom_y=x_q12<<x_shift,y_q12<<x_shift
        assert 0 < denom_x <= 0xffffffff and 0 < denom_y <= 0xffffffff
        assert 0 <= x_scaled+denom_x//2 <= 0xffffffff and 0 <= y_scaled+denom_y//2 <= 0xffffffff
        center_x=(x_scaled+denom_x//2)//denom_x
        center_y=(y_scaled+denom_y//2)//denom_y
        assert 0 <= center_x <= 32767 and 0 <= center_y <= 32767
        sp=SP-0x160
        rec=bytearray(b"\xa5"*0x50)
        rec[0:8]=pack("<II",x_q12,y_q12)
        rec[0x38:0x3c]=pack("<I",x_shift)
        expected=rec[:]
        expected[0x4c]=0
        ret,stores,calls,_,(out,tmp),regs=replay(
            0x63cd2474,{3:radius,4:A,5:2},((0x63cd2474,0x63cd24be),UDIV),
            scratch=((A,A+len(rec)),(sp+0x110,sp+0x118)),
            staged=((A,rec),(sp+0x30,pack("<II",x_scaled,y_scaled)),(sp+0x110,b"\xa5"*8)),
            calls=(UDIV[0],),stack_pointer=sp,stack_bytes=80,stop=0x63cd24ba,limit=1250)
        assert out==expected and tmp==pack("<hhB",center_x,center_y,radius)+b"\xa5"*3
        assert stores==[(A+0x4c,1,0),(sp+0x110,2,center_x),(sp+0x114,1,radius),(sp+0x112,2,center_y)]
        assert [(a[0],a[1]) for _,a in calls]==[(x_scaled+denom_x//2,denom_x),(y_scaled+denom_y//2,denom_y)]
        assert ret==A and regs[1]==sp+0x110 and regs[5]==3
        totals["runs"]+=1
        totals["publications"]+=len(stores)
        totals["half_ties"]+=sum(2*(n%d)==d for n,d in ((x_scaled,denom_x),(y_scaled,denom_y)))
    return totals


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"overlap":overlap_cases(),"nearest":nearest_cases(),
                      "center":center_cases()},indent=2))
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

entries = {0x63cd2240: 264, 0x63cd2348: 444}
calls = {
    0x63766e2a: 0x63cd2240,
    0x63766e30: 0x63cd2348,
    0x63cd2498: 0x635d9b28, 0x63cd24a8: 0x635d9b28,
    0x63cd24ba: 0x63cd1f9a,
}
for inner in (0x63cd226c, 0x63cd23cc, 0x63cd2474):
    assert db.execute("SELECT va FROM function WHERE va=?", (inner,)).fetchone() is None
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
