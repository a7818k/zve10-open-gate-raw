# E2239 — Optical fit caller span and second vertex

The corrected index assigns the exact 504-byte Thumb entry `0x637e0a4c` to S9R. The direct caller reaches it at `0x637e0d5c`. Inside the measured owner, BL `0x637e0bb6` calls `0x63cecf2e`, whose genuine BL at `0x63cecf56` reaches the E2216 optical fit `0x63cece2a`. Two independent native windows characterize the caller's own span and vertex arithmetic.

The span check starts at `0x637e0a98` after the earlier control read. It uses the low nibble of the staged control, substituting 10 when it is zero. It reads the unsigned unit word at frame +0x98. In the admitted small positive unit range the original half-span is floor(multiplier × unit / 2). It stores center + half-span at frame +0x2c and center − half-span at +0x30, in that order. The verifier checks the distinct original word read at frame +0x18 and stops at `0x637e0ac0` before its value is used. The cases distinguish a zero nibble with nonzero upper bits from a true nonzero low nibble, odd products and signed center offsets.

The vertex check starts at `0x637e0bba`, after the original fit call returns. It uses a prepared frame containing binary64 b and c at +0x48 and +0x50 and a separately prepared fit ordinal in r0. With finite coefficients, c nonzero and representable intermediate and final values, the result is the signed truncation toward zero of `((-b)/c) × 0.5 + 0.5` in default binary64 arithmetic. Original code copies the candidate into r2 and r6 and preserves the original ordinal in r7. The verifier stops at `0x637e0be4`, before the outgoing call, and verifies that the frame remains unchanged. Positive and negative results, the truncation edge around zero, both signs of c and distinct ordinals are tested independently.

Both stock images reproduce 120 span stops and 264 vertex stops. Earlier production, the actual fit between windows, later output and the whole-owner return remain open. The two independently staged original windows support one UNMAPPED → LOCATED change. The original fitting backend retains its previous grades.

## Reproduction

Save both Python blocks under `PACKET`. Run from the repository root using assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row SQLite index. Both independent ILCE-6400 v2.00 original extractions have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to merged `bc787a14`. Both extracts also pass with `bc787a14 e565076d` after the index. Matching receipt SHA-256 is `deb1de44e0f7caac8e3293151600abc2b66598ce6cda5485687c1d9ce792eec4`.

### verify.py

```python
"""Check two native optical fitting windows with independent numerical fixtures."""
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
OWNER=0x637e0a4c
SPAN=(0x637e0a98,0x637e0ac0)
PEAK=(0x637e0bba,0x637e0be4)
FRAME=0x1f100000
SP=FRAME+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=0xffffffff


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page=OWNER&~4095
    vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(FRAME,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    accesses=[]
    active=SPAN

    def code(cpu,pc,n,_):
        assert active[0]<=pc<pc+n<=active[1],hex(pc)

    def memory(cpu,kind,va,size,value,_):
        if kind==u.UC_MEM_WRITE:
            assert active==SPAN and size==4 and va in (SP+0x2c,SP+0x30)
            accesses.append(("w",va,size,value&MASK))
        else:
            accesses.append(("r",va,size))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def execute(window,frame,registers):
        nonlocal active
        active=window
        accesses.clear()
        vm.mem_write(FRAME,bytes(frame))
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        for i,r in enumerate(REG):
            vm.reg_write(r,0x6f010000+i)
        for r,value in registers.items():
            vm.reg_write(REG[r],value&MASK)
        vm.emu_start(window[0]|1,window[1],count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==window[1]
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        return [vm.reg_read(r) for r in REG]

    digest=sha256()
    span_cases=peak_cases=0
    for control,unit,center in product((0,1,15,16,0x85,0xff),(1,2,7,64,1025),(-64,0,127,2048)):
        frame=bytearray([0xb1])*4096
        pack_into("<I",frame,0x898,unit)
        regs=execute(SPAN,frame,{4:center,8:control})
        half=((control&15) or 10)*unit//2
        upper,lower=(center+half)&MASK,(center-half)&MASK
        assert regs[8]==half
        assert accesses==[("r",SP+0x98,4),("w",SP+0x2c,4,upper),("r",SP+0x18,4),("w",SP+0x30,4,lower)],accesses
        pack_into("<II",frame,0x82c,upper,lower)
        assert vm.mem_read(FRAME,4096)==frame
        digest.update(pack("<IIiIII",control,unit,center,half,upper,lower))
        span_cases+=1

    for linear,quadratic,ordinal,seed in product(
        (-2048.5,-31.25,-7.5,-1.0,-0.75,0,0.75,1.0,7.5,31.25,2048.5),
        (-2,-0.5,0.5,2),(1,2,3),(0xa9,0x54)):
        frame=bytearray([seed])*4096
        pack_into("<2d",frame,0x848,linear,quadratic)
        regs=execute(PEAK,frame,{0:ordinal})
        expected=int((-linear/quadratic)*0.5+0.5)&MASK
        assert regs[2]==regs[6]==expected and regs[7]==ordinal and regs[0]==3
        assert accesses==[("r",SP+0x48,8),("r",SP+0x50,8),("r",0x637e0c38,4)],accesses
        assert vm.mem_read(FRAME,4096)==frame
        digest.update(pack("<2d3I",linear,quadratic,ordinal,seed,expected))
        peak_cases+=1
    return dict(image_sha256=SHA,span_stops=span_cases,peak_stops=peak_cases,
                transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify the weighted optical caller and prior exact S9R ownership."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,OWNER,PEAK,SHA,SPAN,stock


def check(image,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    edges=((0x637e0d5c,0x637e0c44,OWNER),(0x637e0bb6,OWNER,0x63cecf2e),
           (0x63cecf56,0x63cecf2e,0x63cece2a))
    ops={pc:("bl",f"#{other:#x}") for pc,_,other in edges}
    ops.update({
        SPAN[0]:("ands","r8, r8, #0xf"),0x637e0aae:("lsr.w","r8, r8, #1"),
        0x637e0ab6:("str","r2, [sp, #0x2c]"),0x637e0abe:("str","r3, [sp, #0x30]"),
        PEAK[0]:("vldr","d6, [sp, #0x48]"),0x637e0bc2:("vldr","d7, [sp, #0x50]"),
        0x637e0bd4:("vmla.f64","d7, d6, d7"),0x637e0bd8:("vcvt.s32.f64","s13, d7"),
        0x637e0be0:("vmov","r2, s13"),
    })
    for pc,want in ops.items():
        op,=dc.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        assert (op.mnemonic,op.op_str)==want,(hex(pc),op.mnemonic,op.op_str)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(OWNER,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(OWNER,)).fetchall()==[
            (504,"code","prologue")]
        assert db.execute("select site_va from call_edge where callee_va=?",(OWNER,)).fetchall()==[(0x637e0d5c,)]
        for pc,caller,callee in edges:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (pc,)).fetchall()==[(caller,callee,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(row)["va"]),0)!=OWNER for row in text.splitlines())
        hit=subprocess.run(["git","grep","-il",f"{OWNER:x}",ref,"--","docs/evidence",
                            "docs/map/sources","docs/avcam-map/shards"],capture_output=True,text=True)
        assert hit.returncode==0 and not hit.stderr
        path="docs/avcam-map/shards/S9R_residue.json"
        assert hit.stdout.splitlines()==[f"{ref}:{path}"]
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"],text=True))
        notes=[row["notes"] for row in shard["items"]["mmio"] if f"{OWNER:x}" in row.get("notes","").lower()]
        assert len(notes)==1 and "Phase 0 records function" in notes[0]
    print(json.dumps(dict(image=SHA,entry=hex(OWNER),shard="S9R",size=504,refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("bc787a14",))
```
