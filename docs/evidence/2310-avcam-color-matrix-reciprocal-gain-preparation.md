# E2310 — Color-matrix reciprocal gain preparation

The packaged ILCE-6400 v2.00 ORIL contains the 880-byte CC matrix
caller `0x63ae8c68` in S9R. Its two indexed incoming BLs are
`0x63ae8ff2` in E2118's parent and `0x63aea4f2` in the E1987/E1991
color-correction chain. The downstream matrix operations are established
by E1805. Its verified optional-matrix window starts at `0x63ae8e10`.
This record examines the separate earlier preparation at
`0x63ae8ce0..0x63ae8db6`.

The verifier starts with the original live stack and r10 (sl)
pointing to the local numeric source record. The actual code loads
that pointer from the input object at `0x63ae8cdc`. The preceding
stage supplies the full selector word at SP+8. Here both those
values are fixtures for the original interior window.

- The stock loop copies nine unsigned halfwords from source
  +0x64 through +0x74 to SP+0x120 through SP+0x130 in order.
- Three inputs are the unsigned halfword at source +0x2f8, the
  floor average of the unsigned halfwords at +0x2fa and +0x2fc, and
  the unsigned halfword at +0x2fe. For each input the stock helper
  at `0x63d1161c` returns the unsigned minimum of the input and 2047.
  The original divider then computes floor(4194304 / capped input).
  Tested inputs and divisors are positive. Each quotient's low
  halfword is published at SP+0x148, +0x14a or +0x14c. The uncapped
  inputs are written at SP+0x158, +0x15a and +0x15c. The third capped
  input is spilled as a word to SP+4.
- If the full selector word equals one, the original code rewrites
  those two three-halfword groups to 0x4000 and 0x100, respectively.
  The stock calculations and initial writes still occur before the
  rewrite. Selectors 0, 2 and 0xffffffff distinguish the full-word
  equality.

Both independent extractions reproduce 5,600 completed windows and
98,000 ordered writes per image. The oracle checks exact halfword
reads and write order, positive-divider operands for all three
lanes, the unchanged input and untouched stack bytes. Cases include
a fractional middle average, mixed extremes, cap minus one, exact
cap and cap plus one, and low-halfword narrowing. The original code
reaches `0x63ae8db6` with its live SP unchanged. The replay stops
before the next instruction. Entry setup, later matrix selection,
the enclosing function's return and physical image response are
outside the measured window.

The corrected 58,144-row index assigns this one exact entry to S9R.
The frozen refs `34fad715` and `da9e8bb3` mention the owner in
E1987, E1991, E2004, E2114 and E2118 as linkage or a caller of
separately credited functions. The ledgers and shard notes on
those refs have no grade for the owner. The original preparation
and caller provenance support one `UNMAPPED → LOCATED` entry.
No new grade is assigned to downstream matrix helpers, the unindexed
cap helper or the divider.

## Reproduction

The original image is 16,674,456 bytes at base `0x635c6000`, with
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Run from the repository root with unoptimized Python, Unicorn 2.1.4,
Capstone 5.0.7 and the corrected image-matched index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 34fad715
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX" 34fad715
```

The identical JSON receipts hash to
`dc9920900753587b4ac350d351b6bb0f8633eedccd85dd3e787e749bf710ee6a`.

### verify.py

```python
"""Replay the stock color-matrix caller's coefficient preparation window."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,START,STOP=0x63ae8c68,0x63ae8ce0,0x63ae8db6
CAP,DIV=0x63d1161c,0x635d9b28
CODE=((START,STOP),(CAP,CAP+8),(DIV,0x635d9d7a))
SP,REC=0x10100800,0x10102000
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def stock(path):
    assert __debug__
    code=Path(path).read_bytes()
    assert len(code)==16674456 and sha256(code).hexdigest()==SHA
    return code

def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}:
        vm.mem_map(page,4096,5)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(SP&~4095,4096,3)
    vm.mem_map(REC,4096,1)
    calls=[]; writes=[]; reads=[]
    def instruction(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc in (CAP,DIV):
            calls.append((pc,cpu.reg_read(R[0]),cpu.reg_read(R[1])))
    def memory(cpu,kind,addr,n,value,_):
        if kind==u.UC_MEM_WRITE:
            assert SP<=addr<addr+n<=SP+0x164
            writes.append((addr-SP,n,value&((1<<(8*n))-1)))
        elif REC<=addr<REC+4096:
            reads.append((addr-REC,n))
        else:
            assert (addr,n)==(SP+4,4) or (addr,n)==(SP+8,4)
    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    digest=sha256()
    cases=stores=0
    lane_inputs=(1,17,127,255,256,1023,2046,2047,2048,65535)
    middle=((1,1),(2,3),(255,256),(2047,2048),(2048,2049),(2,65535),(65535,65535))
    for (red,blue),(g0,g1),selector,seed in product(
            product(lane_inputs,lane_inputs),middle,(0,1,2,0xffffffff),(0,1)):
        initial=bytearray([0x93])*4096
        source=bytearray([0x49])*4096
        lanes=tuple((311+4057*i+17033*seed)&65535 for i in range(9))
        pack_into("<9H",source,0x64,*lanes)
        pack_into("<4H",source,0x2f8,red,g0,g1,blue)
        pack_into("<I",initial,0x808,selector)
        vm.mem_write(SP&~4095,bytes(initial))
        vm.mem_write(REC,bytes(source))
        regs=[0x31900000+i for i in range(13)]
        regs[10]=REC
        for r,value in zip(R,regs,strict=True): vm.reg_write(r,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,0x10260001)
        calls.clear(); writes.clear(); reads.clear()
        vm.emu_start(START|1,STOP,count=800)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP, (hex(vm.reg_read(arm.UC_ARM_REG_PC)),calls)
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        values=(red,(g0+g1)//2,blue)
        caps=[min(2047,v) for v in values]
        quotients=[(1<<22)//v for v in caps]
        q=[v&65535 for v in quotients]
        assert calls==[(CAP,2047,v) for v in values]+[(DIV,1<<22,v) for v in caps]
        assert reads==[(0x64+2*i,2) for i in range(9)]+[(p,2) for p in (0x2f8,0x2fe,0x2fa,0x2fc)]
        expected=[(0x120+2*i,2,v) for i,v in enumerate(lanes)]
        expected.extend(((4,4,caps[2]),(0x148,2,q[0]),(0x14a,2,q[1]),
                         (0x158,2,values[0]),(0x15a,2,values[1]),(0x15c,2,values[2]),
                         (0x14c,2,q[2])))
        if selector==1:
            for i in range(3):
                expected.extend(((0x148+2*i,2,0x4000),(0x158+2*i,2,0x100)))
        assert writes==expected
        for offset,size,val in expected:
            initial[0x800+offset:0x800+offset+size]=val.to_bytes(size,"little")
        assert vm.mem_read(SP&~4095,4096)==initial and vm.mem_read(REC,4096)==source
        cases+=1
        stores+=len(writes)
        digest.update(repr((red,blue,g0,g1,selector,seed,calls,reads,writes)).encode())
    return dict(image=SHA,cases=cases,stores=stores,trace_sha256=digest.hexdigest())

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the original matrix caller and the two arithmetic callees."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, START, STOP, CAP, DIV, SHA, stock

REFS=("34fad715","da9e8bb3")
INCOMING=((0x63ae8ff2,0x63ae8fd8),(0x63aea4f2,0x63aea4a6))
CALLS=((0x63ae8d2a,CAP),(0x63ae8d44,CAP),(0x63ae8d50,CAP),
       (0x63ae8d5e,DIV),(0x63ae8d6c,DIV),(0x63ae8d7c,DIV))
OLD_IDS={"1987","1991","2004","2114","2118"}

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    for pc,target in (*CALLS,*((pc,ENTRY) for pc,_ in INCOMING)):
        assert op(pc)==("bl",f"#{target:#x}")
    assert op(START)==("add","r3, sp, #0x120")
    assert op(START-4)==("ldr.w","sl, [r6, #4]")
    assert op(STOP-4)==("strh.w","r0, [sp, #0x15c]")
    assert op(0x63ae8d80)==("ldr","r2, [sp, #8]")
    assert op(0x63ae8d86)==("cmp","r2, #1")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(signals),signals).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(880,"code","prologue")
        assert db.execute("select site_va,caller_va from call_edge where callee_va=? and kind='bl' order by site_va",(ENTRY,)).fetchall()==list(INCOMING)
        for site,target in CALLS:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchone()==(ENTRY,target,"bl")
        assert db.execute("select 1 from function where va=?",(CAP,)).fetchone() is None
    commits=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in ("leaf-functions","setting-functions"):
            rows=[json.loads(s) for s in git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl").splitlines()]
            assert all(int(str(row["va"]),0)!=ENTRY for row in rows)
        hit=subprocess.run(("git","grep","-il",f"{ENTRY:x}",commit,"--",
                            "docs/evidence","docs/avcam-map","docs/map/sources"),capture_output=True,text=True)
        assert hit.returncode==0 and not hit.stderr
        paths=[line.split(":",1)[1] for line in hit.stdout.splitlines()]
        assert all(path.startswith("docs/evidence/") for path in paths)
        assert {Path(path).name[:4] for path in paths}==OLD_IDS
        commits.append(commit)
    return dict(image=SHA,entry=hex(ENTRY),indexed_bytes=880,incoming=2,numeric_calls=6,refs=commits)

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
