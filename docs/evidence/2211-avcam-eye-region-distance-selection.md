# E2211 — Display-eye point distance ordering

The packaged ILCE-6400 v2.00 table at `0x64501d08` has zero
offset-to-top and typeinfo `0x64561248`. Its type name is
`Camera::FC::aed::AedDisplayEyeCalculator`. Slot `0x64501d18`
contains the original Thumb pointer `0x63d97dc3`. The corrected
index assigns the exact start `0x63d97dc2` one 292-byte S9R
prologue row. Neither checked revision gives it prior credit.
The preceding slot `0x64501d14` points to a separate 18-byte
wrapper. It calls a local destructor followed by a cleanup
callee. It is outside the numerical replay and earns no grade.

## Verified local point calculation

The bounded window begins at `0x63d97de2`, after the original
method's first indirect call at `0x63d97de0`. The replay
supplies private point data for this window and never invokes,
replaces or returns from that preceding call. The stock method
passes the point records at `+0x24` and `+0x30` separately to the
same helper `0x63d97d98` at original BLs `0x63d97de8` and
`0x63d97df6`. Both calls use the same reference point at
`+0x3c`. Each point record supplies binary32 coordinates at
its own offsets `+4` and `+8`.

For each candidate the original computes the sum of the two
squared coordinate differences from that reference. It uses
binary32 subtraction, multiplication and multiply-accumulate.
The fixtures use small integer and quarter-pixel coordinates
with exactly representable intermediate results. The independent
oracle can therefore compare the output bit patterns directly.
If the first squared distance is greater than the second, r8
is one. Otherwise r8 is zero, including equality. At the
exclusive stop `0x63d97e20`, s18 holds the lesser squared distance
and s16 the greater. Both point inputs and surrounding bytes
remain unchanged.

Each stock extraction reproduces 768 bounded calls through this
window. In 332 cases the first candidate is nearer, in 332 the
second is nearer, and 104 are ties. Distinct equidistant points
and zero distance are included. Each case checks both original
call argument pairs and the three numerical results.

The original next call at the stop and the subsequent indirect
call at `0x63d97e2e` do not execute. The remaining state update,
provider contracts, parent return and displayed result are outside
the proof. One function moves from UNMAPPED to LOCATED.

## Reproduction

Use Unicorn 2.1.4, Capstone distribution 5.0.9 (module 5.0.7)
and the corrected stock SQLite index with 58,144 function rows.
Supply two independent copies of the 16,674,456-byte ILCE-6400
v2.00 ORIL at base `0x635c6000`, with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save the scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is
`16ddc90699dc18723c7524b2dbe479e3d3b67b8f5e10222cf15a52891961178a`.
Membership defaults to `f7c96706` and `55d188ae`.

### verify.py

```python
"""Verify the native Aed eye-candidate distance comparison without provider calls."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into,pack,unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,START,STOP,DISTANCE=0x63d97dc2,0x63d97de2,0x63d97e20,0x63d97d98
RECORD=0x26000000
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def fbits(value):
    return unpack("<I",pack("<f",value))[0]


def replay(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page=START&~4095
    vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(RECORD,4096,u.UC_PROT_READ)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    calls,pcs=[],[]

    def step(cpu,pc,n,_):
        pcs.append(pc)
        if pc==STOP:
            cpu.emu_stop()
        else:
            assert START<=pc and pc+n<=STOP or DISTANCE<=pc and pc+n<=0x63d97dba,hex(pc)
        if pc==DISTANCE:
            calls.append(tuple(cpu.reg_read(REG[i])-RECORD for i in (0,1)))

    vm.hook_add(u.UC_HOOK_CODE,step)
    counts=dict(cases=0,first_nearer=0,second_nearer=0,tie=0)
    receipt=sha256()
    for reference,a,b,offset,seed in product(
        ((48.5,27.75),(80,51),(144.5,99.25)),
        ((12,15),(50,97),(63,21),(92,36),(135,92),(79,50),(80,51),(81,52)),
        ((12,15),(50,97),(63,21),(92,36),(135,92),(79,50),(80,51),(81,52)),
        (0x10,0x240),(0x79,0xb3)):
        obj=bytearray([seed])*4096
        for field,p in ((0x24,a),(0x30,b),(0x3c,reference)):
            pack_into("<2f",obj,offset+field+4,*p)
        vm.mem_write(RECORD,bytes(obj))
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.reg_write(REG[5],RECORD+offset)
        vm.reg_write(REG[7],RECORD+offset+0x3c)
        vm.reg_write(REG[8],0xabcdef01)
        for fp in (arm.UC_ARM_REG_S16,arm.UC_ARM_REG_S17,arm.UC_ARM_REG_S18):
            vm.reg_write(fp,fbits(-185))
        calls.clear()
        pcs.clear()
        vm.emu_start(START|1,0,count=80)
        assert pcs[-1]==STOP
        assert calls==[(offset+0x24,offset+0x3c),(offset+0x30,offset+0x3c)]
        da=sum((x-y)**2 for x,y in zip(a,reference))
        db=sum((x-y)**2 for x,y in zip(b,reference))
        actual=[vm.reg_read(r) for r in (REG[8],arm.UC_ARM_REG_S18,arm.UC_ARM_REG_S16)]
        assert actual==[int(da>db),fbits(min(da,db)),fbits(max(da,db))],(a,b,reference,actual)
        assert vm.mem_read(RECORD,4096)==obj
        counts["cases"]+=1
        counts["tie" if da==db else "first_nearer" if da<db else "second_nearer"]+=1
        receipt.update(repr((reference,a,b,offset,seed,actual)).encode())
    return dict(image_sha256=SHA,**counts,transcript_sha256=receipt.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check the stock eye-calculator slot, exact prologue and credit history."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,DISTANCE,ENTRY,SHA,stock


def check(path,index,refs):
    image=stock(path)
    word=lambda p:unpack_from("<I",image,p-BASE)[0]
    assert [word(p) for p in (0x64501d08,0x64501d0c,0x6456124c,0x64501d14,0x64501d18)]==[
        0,0x64561248,0x63f6f1a1,0x63d97ee7,ENTRY|1]
    assert image[0x63f6f1a1-BASE:].split(b"\0",1)[0]==b"N6Camera2FC3aed23AedDisplayEyeCalculatorE"
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for pc,want in {0x63d97de0:("blx","r3"),0x63d97e2e:("blx","r3"),
                    0x63d97de8:("bl",f"#{DISTANCE:#x}"),0x63d97df6:("bl",f"#{DISTANCE:#x}"),
                    0x63d97e20:("bl","#0x63d9853e"),
                    0x63d97eea:("bl","#0x63affdb0"),0x63d97ef0:("bl","#0x63ab27b0")}.items():
        i,=d.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        assert (i.mnemonic,i.op_str)==want
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in ((ENTRY,292),(0x63d97ee6,18)):
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[(size,"code","prologue")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,text.splitlines()))
        hits=subprocess.run(["git","grep","-ilE","63d97dc2|AedDisplayEyeCalculator",ref,"--",
                             "docs/evidence","docs/map/sources","docs/avcam-map"],text=True,capture_output=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),size=292,shard="S9R",refs=refs)))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("f7c96706","55d188ae"))
```
