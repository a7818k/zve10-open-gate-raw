# E1958 — Metering point selection and region comparison

The pinned ILCE-6400 v2.00 ORIL contains 16,674,456 bytes at `0x635c6000`. Its SHA-256 is `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns these three exact Thumb entries to S9R.

| Entry | Indexed bytes | Original incoming BL site or sites | Grade |
| --- | ---: | --- | --- |
| `0x63b03eb8` | 276 | `0x63d9afbe` | DECOMPILED |
| `0x63d9af36` | 80 | `0x63b03f56` | DECOMPILED |
| `0x63d99194` | 22 | `0x63d99e44`, `0x63d9a33e` | SPEC_READY |

E1952 in PR #396 cites the first two entries as callers of its builder and scaler. This packet credits the two calling functions and the separate record comparator. Membership checks 14 original direct BL edges, both stock grid tables, the dispatch table and the original scale divisor.

## Parent dispatch and child continuation

The parent and child each load an object pointer from incoming r1+4, load the function pointer at byte offset 0x148 from its virtual table, and execute `BLX r3`. The parent's call is at `0x63b03ecc` and the child's at `0x63d9af46`. The replay supplies prepared records and stack frames at their respective continuation PCs, `0x63b03ece` and `0x63d9af48`, with the private virtual result pointer in r0. The virtual bodies and original entry setup are outside those two replays.

The parent initially constructs a region with the geometry record's unsigned halfword dimensions at +4 and +6 each shifted right by one for the center, and a default extent of 1,280 × 960. Before testing the full mode word at virtual result+0, it reads the selector halfword at +0xc and looks up both coordinates. The prepared selector domain is 0 through 8. The stock `u16[9]` remap at `0x63e69a1a` indexes the row-major array of two-halfword points at `0x63e699f6`.

| Selector | Point index | Stock (x, y) |
| ---: | ---: | --- |
| 0 | 4 | (320, 214) |
| 1 | 1 | (320, 143) |
| 2 | 5 | (421, 214) |
| 3 | 3 | (219, 214) |
| 4 | 7 | (320, 285) |
| 5 | 8 | (421, 285) |
| 6 | 6 | (219, 285) |
| 7 | 0 | (219, 143) |
| 8 | 2 | (421, 143) |

- Mode 1 replaces the default extent with 83 × 58 and keeps its center.
- Modes 3 and 5 reach the original child entry with a temporary output pointer, the same context and the same geometry pointer. These parent replays stop before the child prologue.
- Mode 11 replaces the center with the stock x and the scaled stock y. The firmware sign-extends the stock y halfword, and all nine stock y values are positive. The extent remains 1,280 × 960.
- Mode 12 reads x and y as unsigned halfwords at virtual result+4 and +6, uses x directly, scales y, and sets the extent to 66 × 56.
- Other mode words retain the initial centered region.

The child independently starts after its own virtual call. It uses the virtual result's unsigned halfwords at +4 and +6 for x and unscaled y, then uses the full word at +8 to set its extent. Submodes 0, 1 and 2 choose 28 × 22, 58 × 42 and 88 × 62. Other words retain 1,280 × 960. For the prepared coordinates, the shared vertical calculation divides the geometry height by 480 in binary32, multiplies y by that ratio in binary32, truncates to unsigned 32 bits and keeps the low 16 bits. The replay checks the complete prepared output records and store widths on both continuations, including the expected padding behavior. The parent has 504 native continuation returns and 72 stops at the child entry. The child has 84 separate native continuation returns.

## Complete record comparator

Supply either two distinct word-aligned records or the same aligned record in both arguments. Keep offsets 0 through 24 readable for the full equality path. Original `0x63d99194` calls the equality helper at `0x63d99146`, inverts its boolean with XOR 1 and returns 0 for equality or 1 for a mismatch. The helper reads paired words at +0, +4, +8, +12, +16 and +20, followed by the byte at +24. It stops at the first unequal pair. The word at +16 is loaded in full, with byte +19 masked before comparison. The compared bytes are 0–18 and 20–24. Bytes +25 through +27 are outside the read footprint. The 430 complete native returns check ordered read pairs, no writes outside the private stack and both same-pointer and separate equal records. Partial overlap was outside the fixture set.

## Reproduction

Place the accompanying `verify.py` and `membership.py` together in the directory named by `PACKET`. Use Python with Unicorn 2.1.4 and Capstone 5.0.7. From the repository root, supply two local original extractions as `ORIL_IMAGE` and `ORIL_REEXTRACTED_IMAGE`. Supply the corrected SQLite index for the pinned image as `AVCAM_INDEX`. Build a fresh index, if needed, with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/metering-grid-index`. The membership script checks the index's image identity and exact rows. Optional Git refs after the index add exact prior-document checks against those peer heads.

```sh
PYTHONDONTWRITEBYTECODE=1 python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
PYTHONDONTWRITEBYTECODE=1 python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 21ac1d48
```

Both receipts have SHA-256 `b030fb2ed1323d309db6af86aef69c2d8c40f071a31bb1d6917f0df030ae8606`.

### verify.py

```python
"""Run the original numeric parts of metering-region selection on private records."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from random import Random
from struct import pack, pack_into, unpack
import json
import sys

import unicorn
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
COMPARE, EQUAL = 0x63d99194, 0x63d99146
MAIN, MAIN_RESUME = 0x63b03eb8, 0x63b03ece
CHILD, CHILD_RESUME = 0x63d9af36, 0x63d9af48
FRAME, SCALE, RATIO, BUILD = 0x63d9af08, 0x63d9aee2, 0x63b03e60, 0x63d989b8
ORDER, POINTS, JUMPS = 0x63e69a1a, 0x63e699f6, 0x63b03f06
TABLE_ORDER = (4,1,5,3,7,8,6,0,2)
GRID_X, GRID_Y = (219,320,421), (143,214,285)
EXTENT = {0:(28,22),1:(58,42),2:(88,62)}
CODE = ((COMPARE,0x63d991a2),(EQUAL,0x63d99194),(MAIN_RESUME,JUMPS),
        (0x63b03f12,0x63b03fa4),(CHILD_RESUME,0x63d9af84),(FRAME,CHILD),
        (SCALE,FRAME),(RATIO,0x63b03e76),(BUILD,0x63d989f4))
STOCK = ((0x63b03fa4,0x63b03fac),(0x63b03e78,0x63b03e7c),
         (JUMPS,JUMPS+12),(ORDER,ORDER+18),(POINTS,POINTS+36))
STACK, RESULT, DESC, GEOM, CONTEXT, LEFT, RIGHT, RET = (0x14000000+i*0x10000 for i in range(8))
SP = STACK+0xc00
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
SAVED = [0x24570000+i for i in range(8)]
MEM = (STACK,RESULT,DESC,GEOM,CONTEXT,LEFT,RIGHT)
FIELDS = ((0,4),(4,4),(8,2),(10,2),(12,2),(14,2),(16,2),(18,1),(20,4),(24,1))

def f32(x):
    return unpack("<f",pack("<f",x))[0]

def scaled(y,height):
    return int(f32(y*f32(height/480.0))) & 65535

def frame(x,y,extent,pad=0xbd):
    out=bytearray([pad]*28)
    pack_into("<IIHHHHHB",out,0,0,0,x,y,*extent,0,0)
    pack_into("<IB",out,20,0,0)
    return out

def stock_image(path):
    if not __debug__:
        raise RuntimeError("Run the verifier with assertions enabled")
    image=Path(path).read_bytes()
    assert len(image)==SIZE and sha256(image).hexdigest()==SHA
    return image

class VM:
    def __init__(self,image):
        self.cpu=c=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_THUMB)
        for p in sorted({p for a,b in (*CODE,*STOCK) for p in range(a&~4095,(b+4095)&~4095,4096)}):
            c.mem_map(p,4096,unicorn.UC_PROT_READ|unicorn.UC_PROT_EXEC)
            c.mem_write(p,image[p-BASE:p-BASE+4096])
        for p in MEM:
            c.mem_map(p,4096,unicorn.UC_PROT_READ|unicorn.UC_PROT_WRITE)
        c.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        c.hook_add(unicorn.UC_HOOK_CODE,self.instruction)
        c.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,self.access)

    def instruction(self,cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc in (FRAME,SCALE,RATIO,BUILD,EQUAL):
            self.calls.append(pc)

    def access(self,cpu,kind,addr,size,value,_):
        if STACK<=addr<addr+size<=STACK+4096:
            return
        if kind==unicorn.UC_MEM_READ:
            assert any(a<=addr<addr+size<=b for a,b in (*STOCK,*self.allowed)),(hex(addr),size)
            self.reads.append((addr,size))
        else:
            self.writes.append((addr,size))

    def run(self,start,stop,regs,sp,allowed):
        self.calls,self.reads,self.writes=[],[],[]
        self.allowed=allowed
        c=self.cpu
        for r,v in zip(REG,regs,strict=True):
            c.reg_write(r,v)
        c.reg_write(arm.UC_ARM_REG_SP,sp)
        c.reg_write(arm.UC_ARM_REG_LR,RET|1)
        c.emu_start(start|1,stop,count=500)
        assert c.reg_read(arm.UC_ARM_REG_PC)==stop
        if stop==RET:
            assert c.reg_read(arm.UC_ARM_REG_SP)==SP
            assert tuple(c.reg_read(r) for r in REG[4:12])==tuple(SAVED)

    def data(self,mode,selector,dim,center,submode):
        c=self.cpu
        c.mem_write(RESULT,b"\xbd"*36)
        c.mem_write(STACK,b"\x54"*4096)
        c.mem_write(GEOM,pack("<IHH",0,*dim))
        c.mem_write(DESC,pack("<IHHIH",mode,*center,submode,selector))

    def parent(self,mode,selector,dim,center,submode):
        self.data(mode,selector,dim,center,submode)
        # The observed prologue reserves 0x5c bytes after saving r4-r9 and LR.
        c=self.cpu
        c.mem_write(SP-28,pack("<7I",*SAVED[:6],RET|1))
        regs=[DESC,0,0,0,RESULT,GEOM,CONTEXT,*SAVED[3:],0]
        stop=CHILD if mode in (3,5) else RET
        self.run(MAIN_RESUME,stop,regs,SP-120,((DESC,DESC+14),(GEOM,GEOM+8)))
        point=TABLE_ORDER[selector]
        grid_reads=[(ORDER+2*selector,2),(POINTS+4*point,2),(POINTS+4*point+2,2)]
        assert [(a,n) for a,n in self.reads if POINTS<=a<ORDER+18]==grid_reads
        assert [(a,n) for a,n in self.reads if JUMPS<=a<JUMPS+12]==(
            [(JUMPS+mode-1,1)] if 1<=mode<=12 else [])
        cx,cy=dim[0]//2,dim[1]//2
        extent=(1280,960)
        expected_calls=[FRAME,BUILD]
        write_tail=[]
        bulk=[(RESULT+i,4) for i in range(0,24,4)]+[(RESULT+24,1)]
        padding=0xbd
        if mode==1:
            extent=(83,58)
            write_tail=[(RESULT+12,2),(RESULT+14,2)]
        elif mode==11:
            cx,cy=GRID_X[point%3],scaled(GRID_Y[point//3],dim[1])
            write_tail=bulk
            expected_calls+=[RATIO,FRAME,BUILD]
            padding=0x54
        elif mode==12:
            cx,cy=center[0],scaled(center[1],dim[1])
            extent=(66,56)
            write_tail=bulk+[(RESULT+12,2),(RESULT+14,2)]
            expected_calls+=[SCALE,RATIO,FRAME,BUILD]
            padding=0x54
        expected=frame(cx,cy,extent)
        expected[19]=padding
        assert bytes(c.mem_read(RESULT,36))==expected+b"\xbd"*8
        constructor_order=(8,16,0,4,10,12,14,18,20,24)
        assert self.writes==[(RESULT+i,dict(FIELDS)[i]) for i in constructor_order]+write_tail
        assert self.calls==expected_calls
        if stop==RET:
            assert c.reg_read(REG[0])==RESULT
        else:
            assert tuple(c.reg_read(r) for r in REG[:3])==(SP-120+0x20,CONTEXT,GEOM)
        return [mode,selector,dim[0],dim[1],hex(stop),expected.hex()]

    def child(self,center,height,submode):
        self.data(0,0,(1920,height),center,submode)
        # BLX result, callee-saved registers and saved caller frame are private fixtures.
        c=self.cpu
        c.mem_write(SP-24,pack("<6I",0,*SAVED[:4],RET|1))
        regs=[DESC,0,0,0,RESULT,0,CONTEXT,GEOM,*SAVED[4:],0]
        self.run(CHILD_RESUME,RET,regs,SP-24,((GEOM+6,GEOM+8),(DESC+4,DESC+12)))
        extent=EXTENT.get(submode,(1280,960))
        expected=frame(center[0],scaled(center[1],height),extent)
        assert self.calls==[SCALE,RATIO,FRAME,BUILD]
        assert c.reg_read(REG[0])==RESULT and bytes(c.mem_read(RESULT,36))==expected+b"\xbd"*8
        stores=[(RESULT+i,dict(FIELDS)[i]) for i in (8,16,0,4,10,12,14,18,20,24)]
        if submode in EXTENT:
            stores.extend(((RESULT+12,2),(RESULT+14,2)))
        assert self.writes==stores
        return [submode,*center,height,expected.hex()]

    def compare(self,left,right,same=False):
        c=self.cpu
        r=LEFT if same else RIGHT
        c.mem_write(LEFT,bytes(left))
        c.mem_write(r,bytes(right))
        self.run(COMPARE,RET,[LEFT,r,0,0,*SAVED,0],SP,((LEFT,LEFT+25),(r,r+25)))
        expected_reads=[]
        differs=False
        for off,size in ((0,4),(4,4),(8,4),(12,4),(16,4),(20,4),(24,1)):
            expected_reads.extend(((LEFT+off,size),(r+off,size)))
            width=3 if off==16 else size
            if left[off:off+width]!=right[off:off+width]:
                differs=True
                break
        assert c.reg_read(REG[0])==int(differs)
        assert not self.writes and self.reads==expected_reads and self.calls==[EQUAL]
        return [int(differs),len(expected_reads),same]

def run(image):
    assert unpack("<9H",image[ORDER-BASE:ORDER-BASE+18])==TABLE_ORDER
    points=tuple((x,y) for y in GRID_Y for x in GRID_X)
    assert unpack("<18H",image[POINTS-BASE:POINTS-BASE+36])==tuple(v for p in points for v in p)
    vm=VM(image)
    rng=Random(2505)
    parents=[vm.parent(mode,sel,(rng.randrange(65536),h),(127,241),1)
             for mode in (0,*range(1,14),255,0xffffffff)
             for sel in range(9) for h in (0,479,480,641)]
    children=[vm.child((x,y),h,m) for m in (0,1,2,3,255,256,0x80000001)
              for x,y in ((0,0),(77,83),(65535,65534)) for h in (0,479,1080,65535)]
    comparisons=[]
    for _ in range(5):
        a=rng.randbytes(28)
        comparisons.append(vm.compare(a,a,True))
        comparisons.append(vm.compare(a,a))
        for offset in range(28):
            for mask in (1,128,255):
                b=bytearray(a)
                b[offset]^=mask
                comparisons.append(vm.compare(a,b))
    return {"image_sha256":SHA,"grid_selector":TABLE_ORDER,"points":points,
            "parent_outcomes":dict(Counter(case[4] for case in parents)),
            "child_continuation_returns":len(children),"complete_comparator_returns":len(comparisons),
            "order_sha256":sha256(json.dumps([parents,children,comparisons],separators=(",",":")).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(run(stock_image(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify the exact indexed metering entries, stock tables and earlier credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import (BASE, SHA, MAIN, MAIN_RESUME, CHILD, CHILD_RESUME, COMPARE, EQUAL,
                    FRAME, SCALE, RATIO, BUILD, ORDER, POINTS, JUMPS, TABLE_ORDER,
                    GRID_X, GRID_Y, stock_image)

ROWS = {MAIN:276,CHILD:80,COMPARE:22}
INCOMING = {
    MAIN:((0x63d9afbe,0x63d9afb6),),
    CHILD:((0x63b03f56,MAIN),),
    COMPARE:((0x63d99e44,0x63d99dec),(0x63d9a33e,0x63d9a316)),
}
EDGES = (
    (0x63b03edc,MAIN,FRAME),(0x63b03f16,MAIN,RATIO),(0x63b03f40,MAIN,FRAME),
    (0x63b03f56,MAIN,CHILD),(0x63b03f72,MAIN,SCALE),(0x63b03f82,MAIN,FRAME),
    (0x63d9af4c,CHILD,SCALE),(0x63d9af58,CHILD,FRAME),(0x63d99196,COMPARE,EQUAL),
    (0x63d9aee6,SCALE,RATIO),(0x63d9af2c,FRAME,BUILD),
)
PREVIOUS_MENTION = "docs/evidence/1952-avcam-metering-fallback-records.md"


def check(image,database,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(pc):
        return next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))

    uri=Path(database).resolve().as_uri()+"?mode=ro"
    with sqlite3.connect(uri,uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,owner,"bl") for site,owner in INCOMING[va]]
        assert db.execute("SELECT va FROM function WHERE va=?",(EQUAL,)).fetchall()==[]
        direct=set(EDGES)|{(site,owner,target) for target,edges in INCOMING.items() for site,owner in edges}
        for site,owner,target in sorted(direct):
            assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                              (site,owner,target)).fetchall()==[("bl",)]
            i=instruction(site)
            assert (i.mnemonic,int(i.op_str[1:],0))==("bl",target)

    for resume in (MAIN_RESUME,CHILD_RESUME):
        i=instruction(resume-2)
        assert (i.mnemonic,i.op_str,i.size)==("blx","r3",2)
    for literal,pc,target in ((0x63b03fa4,0x63b03ee8,ORDER),(0x63b03fa8,0x63b03ef0,POINTS)):
        assert (unpack_from("<I",image,literal-BASE)[0]+pc)&0xffffffff==target
    assert unpack_from("<9H",image,ORDER-BASE)==TABLE_ORDER
    assert unpack_from("<18H",image,POINTS-BASE)==tuple(w for y in GRID_Y for x in GRID_X for w in (x,y))
    assert instruction(JUMPS-4).mnemonic=="tbb"
    assert image[JUMPS-BASE:JUMPS-BASE+12]==bytes.fromhex("204b244b244b4b4b4b4b0634")
    assert unpack_from("<f",image,0x63b03e78-BASE)==(480.0,)

    previous={}
    for ref in refs:
        for va in ROWS:
            result=subprocess.run(["git","grep","-in",f"{va:08x}",ref,"--","docs"],
                                  text=True,capture_output=True)
            assert result.returncode in (0,1),(ref,result.stderr)
            matches=result.stdout.splitlines()
            for line in matches:
                assert va in (MAIN,CHILD) and line.startswith(f"{ref}:{PREVIOUS_MENTION}:"),line
                assert "CODE = " in line or ("(" in line and "0x" in line),line
            if matches:
                previous[f"{ref}/{va:#x}"]=len(matches)
    print(json.dumps({"image_sha256":SHA,"index_functions":58144,"shard":"9R",
                      "rows":{hex(va):size for va,size in ROWS.items()},
                      "direct_edges":[[hex(x) for x in edge] for edge in sorted(direct)],
                      "stock_tables":[hex(ORDER),hex(POINTS)],"checked_refs":refs,
                      "previous_caller_or_boundary_mentions":previous},indent=2))


if __name__=="__main__":
    check(stock_image(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["21ac1d48"])
```
