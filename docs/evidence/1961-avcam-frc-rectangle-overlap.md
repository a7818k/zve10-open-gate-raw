# E1961 — FRC rectangle overlap threshold

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected 58,144-entry index assigns the exact 100-byte
`0x63da06a2` code prologue to S9R.

The original owner `0x63b0964c` references
`FC/Alg/fc_alg_frc.cpp` at `0x63f7016c`. It passes its
stack-derived second record to the leaf at `0x63b097f8` and
branches on the result at `0x63b097fc`. The other original owner
`0x63b0a5b8` references `remove_overlap:%d` at `0x63f7055f`.
It calls the same leaf at `0x63b0a62a` and tests for zero. The
complete original callers and the origin of their input records
remain outside the replay.

The leaf takes two aligned records in r0 and r1. It reads x, y,
width and height as unsigned halfwords at offsets 4, 6, 8 and 10.
The leading word is outside the read set. The admitted domain uses
unsigned 16-bit coordinates and positive extents at most 32,767.
Centers, inclusive coordinates, and overlarge rectangles are
outside this contract. End coordinates are computed as full words.
Within the admitted range, individual ends and area products fit
signed 32-bit arithmetic, so the original signed area comparisons
and arithmetic right shifts agree with ordinary integer arithmetic.

For each axis, take the smaller end minus the larger start. If either
difference is zero or negative, r0 returns zero. Otherwise let A be
the product of the two intersection extents. The leaf returns one
exactly when A is strictly greater than floor(area/4) for at least
one of the two input rectangles, and zero otherwise. Equality to
both quarter thresholds returns zero. This is a quarter-area
criterion, independent of intersection-over-union. The leaf admits no
non-stack writes.

The independent oracle and 478 original returns cover edge contact,
nonoverlap, containment in both operand orders, equal quarter-area,
positive differences around the boundary, high coordinate words,
and all three original returns. The verifier checks the exact ordered
halfword reads, r0, restored SP, and preserved r4–r11. The two receipts
have SHA-256
`6e6832ceb18a7192c0d0c83e49ba0390e9224e9d4953dddd820ebeae789df605`.

The E1966 method screened this exact row but reached its generic
path budget. There is no earlier grade from that screen. The
independent local proof supports one S9R `UNMAPPED → SPEC_READY`
transition. Membership found no exact overlap with main `21ac1d48`,
checked peers through #398, or 153 prior proposal files.

Use Python and Unicorn 2.1.4. Membership uses Capstone 5.0.7 and the
corrected first-party index with string xrefs. Save the two Python blocks
below in the directory named by `PACKET`. From the repository root,
set `ORIL_IMAGE` and `ORIL_REEXTRACTED_IMAGE` to the independent extractions.
To build the index, run `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/frc-overlap-index` and set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`. Additional address ledgers can be supplied after the index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/leaf-functions.jsonl
```

### verify.py

```python
"""Replay the stock FRC rectangle overlap predicate."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, END = 0x63da06a2, 0x63da0706
RET, STACK, LEFT, RIGHT = (0x10000000+4096*i for i in range(4))
SP = STACK+0x800
REGS = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12))
SAVED = tuple(0xf1110000+i for i in range(8))
RETURNS = (0x63da06fc,0x63da0700,0x63da0704)


def oracle(left,right):
    (x,y,w,h),(xx,yy,ww,hh) = left,right
    ow = max(0,min(x+w,xx+ww)-max(x,xx))
    oh = max(0,min(y+h,yy+hh)-max(y,yy))
    area = ow*oh
    return int(area>0 and (area>(w*h)//4 or area>(ww*hh)//4))


def replay(image,left,right):
    for x,y,w,h in (left,right):
        assert 0<=x<=65535 and 0<=y<=65535
        assert 1<=w<=32767 and 1<=h<=32767
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code=ENTRY&~4095
    vm.mem_map(code,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(code,image[code-BASE:code-BASE+4096])
    for address,row in ((LEFT,left),(RIGHT,right)):
        vm.mem_map(address,4096,u.UC_PROT_READ)
        vm.mem_write(address,pack("<I4H",0xd27ea655,*row))
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.reg_write(REGS[0],LEFT)
    vm.reg_write(REGS[1],RIGHT)
    for reg,value in zip(REGS[4:],SAVED):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,returns=[],[]

    def step(cpu,pc,size,_):
        assert ENTRY<=pc<pc+size<=END,hex(pc)
        if pc in RETURNS:
            returns.append(pc)

    def memory(cpu,kind,addr,size,value,_):
        if SP-20<=addr<addr+size<=SP:
            return
        assert kind==u.UC_MEM_READ and size==2
        assert addr in tuple(p+x for p in (LEFT,RIGHT) for x in (4,6,8,10))
        reads.append(addr)

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,RET,count=100)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and len(returns)==1
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(vm.reg_read(reg) for reg in REGS[4:])==SAVED
    assert reads==[RIGHT+4,LEFT+4,RIGHT+8,LEFT+8,RIGHT+6,LEFT+6,RIGHT+10,LEFT+10]
    result=vm.reg_read(REGS[0])
    assert result==oracle(left,right),(left,right,result)
    return [left,right,result,hex(returns[0])]


def fixtures():
    result=[]
    for width,height,dx,dy in product((4,8,20,49),(1,4,20),(-1,0,1),(0,1,3)):
        anchor = (200,200,width,height)
        edge = (200+width-(width//4+dx),200+dy,width,height)
        result.extend(((anchor,edge),(edge,anchor)))
    result.extend((
        ((0,0,40,20),(40,0,4,4)), ((0,0,40,20),(0,20,4,4)),
        ((65535,65535,32767,32767),(65535,65535,32767,32767)),
        ((65535,65535,2,2),(65534,65534,4,4)),
        ((20,20,80,80),(21,21,1,1)), ((21,21,1,1),(20,20,80,80)),
    ))
    random = Random(2521)
    for _ in range(256):
        x,y=random.randrange(200,65000),random.randrange(200,65000)
        w,h,ww,hh=(random.randrange(1,513) for _ in range(4))
        dx,dy=random.randrange(-200,201),random.randrange(-200,201)
        result.append(((x,y,w,h),(x+dx,y+dy,ww,hh)))
    return result


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Run the verifier with assertions enabled")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cases=[replay(image,left,right) for left,right in fixtures()]
    assert {int(case[-1],16) for case in cases}==set(RETURNS)
    print(json.dumps({"image_sha256":SHA,"entry":hex(ENTRY),"native_returns":len(cases),
                      "cases":cases},separators=(",",":")))
```

### membership.py

```python
"""Check exact arithmetic membership, stock calibration edges, source context and overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x63da06a2:100}
BL=((0x63b097f8,0x63b0964c,0x63da06a2),(0x63b0a62a,0x63b0a5b8,0x63da06a2))
SOURCES=((0x63b0964c,0x63f7016c,b"FC/Alg/fc_alg_frc.cpp\0"),
         (0x63b0a5b8,0x63f7055f,b"remove_overlap:%d"))


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
        assert db.execute("SELECT site_va,caller_va,callee_va FROM call_edge "
                          "WHERE callee_va=? AND kind='bl' ORDER BY site_va",(0x63da06a2,)).fetchall()==list(BL)
        assert insn(0x63b097f6)==("add","r1, sp, #0x54")
        assert insn(0x63b097fc)==("cbz","r0, #0x63b0982e")
        assert insn(0x63b0a62e)==("cmp","r0, #0")
        assert insn(0x63b0a630)==("beq","#0x63b0a71e")
        for site,caller,target in BL:
            assert insn(site)==("bl",f"#{target:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site,caller,target)).fetchone()
        for caller,va,label in SOURCES:
            assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(caller,va)).fetchone()
            assert image[va-BASE:va-BASE+len(label)]==label
    matcher=re.compile(r"(?<!\w)(?:"+"|".join(s for va in ROWS for s in (hex(va),str(va)))+r")(?!\w)",re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"possible address overlap in {path}"
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "indexed_rows":{hex(va):size for va,size in ROWS.items()},
            "direct_bl":[hex(site) for site,_,_ in BL],"overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```
