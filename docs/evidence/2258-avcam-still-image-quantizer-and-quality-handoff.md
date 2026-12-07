# E2258 — BRC quality fallback and local quantization

E1784 and E2254 give the tagged BRC diagnostics their previous credit. The exact still-image owner `0x638bc6e8` has a 896-byte S2A function row and an original direct BL at `0x638bb51a`. Its original call at `0x638bc8a0` reaches the quality helper at `0x638b9ff4`. The second call at `0x638bc8b8` reaches the quality clamp at `0x638ba05c`. Neither helper has an exact row in the corrected index. The 152-byte candidate row `0x638b9ffc` starts at the first helper's interior push, eight bytes after the native call target.

The first replay begins at `0x638bc896`, with a prepared frame and a two-binary64 coefficient record at +0xa8. The original helper loads its first word pair, compares that binary64 slope with zero, writes binary32 95 to frame +0xd4 and returns zero. The original caller then invokes the clamp, stores the resulting 95 and sets up the next graph call. All of these instructions execute natively. The supplied size word and second coefficient vary independently.

The positive-ratio windows independently begin at `0x638ba03e`, after the earlier floating-point call. The input ratio is provided directly in the original pair of word registers with a prepared local saved frame. The native continuation converts to binary32, restores the helper frame, tail-branches to the original quantizer at `0x635cccf0`, and returns to the actual parent continuation. For a finite strictly positive binary32 ratio v in the tested range, the quantizer first computes binary32 50/v when v>1, or rounds binary64 100−50v to binary32 otherwise. For that intermediate x, it computes floor(2×(x+0.25))/2 and clips to [1,95]. The parent then applies its separate [50,95] clamp. The verifier checks both stores separately, including cases where their values differ.

Both parent windows stop at the original graph-call instruction `0x638bc8da`. They verify the exact prepared registers, stack pointer arguments and original quality stores. No graph operation executes. A separate direct clamp corpus checks both clamp bounds, exact equality, their adjacent binary32 values and normal native return. The verifier uses original code and a separately staged local ratio, with no injected provider return. The earlier nonzero-coefficient model path and its floating-point producers remain open.

Each stock copy reproduces 18 zero-slope handoffs, 42 positive-ratio handoffs and 11 clamp returns. This supports one UNMAPPED → LOCATED function change for the 896-byte owner. Existing tag credit and the unindexed routines receive no new grade. The packet establishes local numerical preparation. Encoding, diagnostics, graph production and the owner's full return are beyond the observed boundaries.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row SQLite index. Both independent ILCE-6400 v2.00 extracts use the 16,674,456-byte stock ORIL at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to merged `4ce715f6`. Both copies pass explicit refs `4ce715f6 245d3dad` after the index. Matching receipt SHA-256 is `647e68b84d5b9c2b50740b57cd3727e603c526cf5361678084ca3d05579f2d66`.

### verify.py

```python
"""Verify original BRC quality preparation and local floating-point quantization."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER,START,SOLVE,CLAMP,QUANT=0x638bc6e8,0x638bc896,0x638b9ff4,0x638ba05c,0x635cccf0
AFTER,RESUME,HANDOFF=0x638bc8a4,0x638ba03e,0x638bc8da
CODE=((START,HANDOFF),(SOLVE,0x638ba058),(CLAMP,0x638ba08c),(QUANT,0x635ccd76))
STACK,DATA,END=0x22400000,0x22401000,0x22402000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def f32(x):
    return unpack_from("<f",pack("<f",x))[0]


def bits(x):
    return unpack_from("<I",pack("<f",x))[0]


def quantizer(ratio):
    v=f32(ratio)
    q=f32(50/v) if v>1 else f32(100-50*v)
    return min(95,max(1,int((q+0.25)*2)/2))


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {lo&~4095 for lo,_ in CODE}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(DATA,4096,u.UC_PROT_READ)
    vm.mem_map(END,4096,u.UC_PROT_EXEC)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    stops=set()
    writes=[]
    calls=[]
    digest=sha256()
    counts=Counter()

    def step(cpu,pc,size,_):
        if pc in stops:
            cpu.emu_stop()
            return
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (SOLVE,QUANT,CLAMP):
            calls.append((pc,*[cpu.reg_read(r) for r in R[:3]]))

    def capture(cpu,kind,addr,size,value,_):
        assert SP-32<=addr<addr+size<=SP+0x100
        if addr>=SP:
            writes.append((addr,size,value&((1<<(8*size))-1)))

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,capture)

    def run(entry,ends,frame,stackptr,regs):
        vm.mem_write(STACK,bytes(frame))
        vm.reg_write(arm.UC_ARM_REG_SP,stackptr)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        for i,r in enumerate(R):
            vm.reg_write(r,regs.get(i,0xb7d50000+i))
        calls.clear()
        writes.clear()
        stops.clear()
        stops.update(ends)
        vm.emu_start(entry|1,0,count=180)
        stop=vm.reg_read(arm.UC_ARM_REG_PC)
        assert stop in ends
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        regs=[vm.reg_read(r) for r in R]
        return stop,regs

    def verify_handoff(stop,regs,preclamp,quality,frame):
        assert stop==HANDOFF and regs[:4]==[SP+0x24,2,DATA+0x300,bits(quality)]
        assert writes==[(SP+off,4,val) for off,val in ((0xd4,bits(preclamp)),(0,SP+0xc8),
                        (4,SP+0xc0),(8,SP+0xb8),(0xc,SP+0xd0),(0x10,SP+0xa8),(0xd4,bits(quality)))]
        for addr,size,value in writes:
            pack_into("<I",frame,addr-STACK,value)
        assert vm.mem_read(SP,0x800)==frame[0x800:]
        assert vm.mem_read(STACK,0x7e0)==frame[:0x7e0]

    for target,intercept,seed in product((1001,90001,0x80000001),(0.0,45.125,-2.5),(0x5a,0xba)):
        frame=bytearray([seed])*4096
        pack_into("<I",frame,0x81c,target)
        pack_into("<2d",frame,0x8a8,0,intercept)
        stop,regs=run(START,(HANDOFF,),frame,SP,{6:2,10:DATA+0x300})
        assert [(pc,r0) for pc,r0,_,_ in calls]==[(SOLVE,SP+0xa8),(CLAMP,bits(95))]
        assert calls[0][2:]==(target,SP+0xd4)
        verify_handoff(stop,regs,95,95,frame)
        digest.update(pack("<IdB",target,intercept,seed))
        counts["zero_slope_handoffs"]+=1

    ratios=(0.015625,0.1,0.101,0.105,0.11,0.5,0.74,0.985,0.995,
            1.0,1.00000008,1.005,1.02,1.25,2,3.5,10,25,49,51,200)
    for ratio,seed in product(ratios,(0x5a,0xba)):
        frame=bytearray([seed])*4096
        pack_into("<4I",frame,0x7f0,0xb7d50004,0xb7d50005,2,AFTER|1)
        r0,r1=unpack_from("<II",pack("<d",ratio))
        stop,regs=run(RESUME,(HANDOFF,),frame,SP-16,
                      {0:r0,1:r1,5:SP+0xd4,9:SP+0xa8,10:DATA+0x300})
        q=quantizer(ratio)
        assert [(pc,r0) for pc,r0,_,_ in calls]==[(QUANT,SP+0xd4),(CLAMP,bits(q))]
        assert calls[0][2]==bits(ratio)
        verify_handoff(stop,regs,q,max(50,q),frame)
        digest.update(pack("<dfB",ratio,q,seed))
        counts["positive_ratio_handoffs"]+=1

    for quality in (0,1,49.5,49.999996185302734,50,50.000003814697266,
                    73,94.99999237060547,95,95.00000762939453,100):
        frame=bytes([0x9d])*4096
        stop,regs=run(CLAMP,(END,),frame,SP,{0:bits(quality)})
        q=min(95,max(50,f32(quality)))
        assert stop==END and regs[0]==bits(q) and not writes
        assert vm.mem_read(STACK,4096)==frame
        counts["clamp_returns"]+=1
        digest.update(pack("<2f",quality,q))
    return dict(image_sha256=SHA,observations=dict(counts),transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate the BRC owner, direct call sites and denominator limits."""
from pathlib import Path
import json
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CLAMP,HANDOFF,OWNER,QUANT,SHA,SOLVE,stock

EARLY="docs/evidence/1784-avcam-rectangle-and-fill-diagnostics.md"
RETRY="docs/evidence/2254-avcam-still-image-size-and-quality-retry.md"
SHARD="docs/avcam-map/shards/S2A_mode_sequencer.json"


def check(image,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(va):
        ins,=dc.disasm(image[va-BASE:va-BASE+4],va,1)
        return ins.mnemonic,ins.op_str

    edges=((0x638bb51a,0x638bb184,OWNER),(0x638bc8a0,OWNER,SOLVE),
           (0x638bc8b8,OWNER,CLAMP),(HANDOFF,OWNER,0x63d2a900))
    for site,_,target in edges:
        assert op(site)==("bl",f"#{target:#x}")
    assert op(SOLVE)==("vldr","d7, [r0]") and op(0x638b9ffc)[0]=="push"
    assert op(0x638ba050)==("b.w",f"#{QUANT:#x}")
    originals=((0x638ba058,"f",95),(0x638ba08c,"f",95),(0x638ba090,"f",50),
               (0x635ccd78,"d",100),(0x635ccd80,"d",50),(0x635ccd88,"f",50),(0x635ccd8c,"f",95))
    for va,fmt,value in originals:
        assert unpack_from("<"+fmt,image,va-BASE)==(value,)

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners[OWNER]=="2A"
        assert db.execute("select size,region,origins from function where va=?",(OWNER,)).fetchall()==[
            (896,"code","prologue")]
        for site,caller,target in edges:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(caller,target,"bl")]
        assert db.execute("select va from function where va in (?,?,?)",(SOLVE,CLAMP,QUANT)).fetchall()==[]
        assert db.execute("select size from function where va=?",(0x638b9ffc,)).fetchall()==[(152,)]
        assert db.execute("select site_va from call_edge where callee_va=?",(0x638b9ffc,)).fetchall()==[]
        assert db.execute("select site_va from call_edge where callee_va=?",(OWNER,)).fetchall()==[(0x638bb51a,)]
    for ref in refs:
        def show(path):
            return subprocess.check_output(["git","show",f"{ref}:{path}"],text=True)
        for ledger in ("leaf-functions","setting-functions"):
            text=show(f"docs/avcam-map/{ledger}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0)!=OWNER for line in text.splitlines())
        listing=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"--","docs/evidence"],text=True)
        expected={SHARD,EARLY}
        if RETRY in listing.splitlines():
            expected.add(RETRY)
            assert "support LOCATED → DECOMPILED for the single S2A tag" in show(RETRY)
        actual=subprocess.check_output(["git","grep","-il",f"{OWNER:x}",ref,"--","docs/evidence",
                                        "docs/map/sources","docs/avcam-map"],text=True)
        assert {line.removeprefix(ref+":") for line in actual.splitlines()}==expected
        assert "Only this original diagnostic is credited for that tag" in show(EARLY)
    print(json.dumps(dict(image=SHA,owner=hex(OWNER),shard="S2A",refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("4ce715f6",))
```
