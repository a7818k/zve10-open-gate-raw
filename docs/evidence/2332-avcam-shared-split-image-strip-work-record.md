# E2332 — Shared split-image strip work record

Four original still-image class tables share a method at
`0x63c6fa86`. The unchanged stock slots for
`ModuleSplitDecodeCopy`, `ModuleSplitDecodeCopyRotate`,
`ModuleSplitDecodeResize` and `ModuleSplitDecodeResizeRotate`
are `0x644ea1e8`, `0x644ea220`, `0x644ea288` and
`0x644ea2b8`, respectively. E2253 authenticates the same table
address points. Their common method calls `0x63c6f9d2` at
the original BL `0x63c6fb04`, passing the private receiver and
link arguments. This evidence enters that exact 180-byte S9R row.

The stock Thumb entry reserves 176 stack bytes including saves and
clears 136 bytes at entry SP−160 through the original ARM zero-fill.
The full word at link +0x18 gates the subsequent work. In the
quiet cases it is different from one. The helper returns zero with
SP and callee-saved registers restored and both input records intact.

On the selected path, link +4 supplies a disjoint, word-aligned
source record. The original ARM copy transfers its first 68 bytes.
The original word reads and stores then copy the next 44 bytes,
completing the work span +0 through +0x6f. The additional writes are:

| Work offset | Original input |
|---:|---|
| +0x7c, u16 | Low halfword of link word +0x1c |
| +0x7e, u8 | Bits 16–23 of link word +0x1c |
| +0x80, u16 | Link halfword +0x24 |
| +0x84, u32 | Receiver word +0x30 |

The remaining work bytes stay zero. The original loads set r0
to 20 and leave the linked source base in r4. Replay stops at
`0x63c6fa36` before the next BL. The selected continuation and
its enclosing return remain outside the verified contract. The
study does not infer meanings for the copied tail words or run
the downstream consumer.

Each original extraction reproduces 48 selected preparations and
288 quiet returns. The test varies three aligned source offsets,
distinct byte patterns and selector words with upper bits set.
The oracle compares both ARM call arguments, complete work record,
read/write bounds, unchanged inputs, boundary registers and outer
stack guards. The ordered work-store trace contains 12,960 entries
per extraction.

Exact native reference and index membership pass on `edd7be1f`
and `0dd5d52b`. The new row advances `UNMAPPED → LOCATED`.
The common caller, class methods and ARM helpers receive no
additional credit.

## Reproduction

Use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the
corrected 58,144-row index. Both independently extracted packaged
ILCE-6400 v2.00 ORIL inputs are 16,674,456 bytes at base
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both receipt files have SHA-256
`6df84c26d67fa4cbe368ed5ec7f4567752307b6758fdc9d5651a0915bf932b8d`.

### verify.py

```python
"""Check the original shared still-image strip work-record preparation."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,CLEAR,COPY,STOP=0x63c6f9d2,0x63ab877c,0x63ab8098,0x63c6fa36
CODE=((ENTRY,STOP),(0x63c6fa74,0x63c6fa7c),(CLEAR,0x63ab88a0),(COPY,0x63ab829c))
OBJ,LINK,SOURCE,STACK,RET=(0x23320000+4096*i for i in range(5))
SP=STACK+2048
BUF=SP-160
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image

def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in {a&~4095 for a,b in CODE}:
        vm.mem_map(p,4096,5)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,perm in ((OBJ,1),(LINK,1),(SOURCE,1),(STACK,3)):
        vm.mem_map(p,4096,perm)
    calls=[]; writes=[]
    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc in (CLEAR,COPY):
            assert not cpu.reg_read(arm.UC_ARM_REG_CPSR)&32
            calls.append((pc,*(cpu.reg_read(r) for r in R[:3])))
    def access(cpu,kind,p,n,v,_):
        if kind==u.UC_MEM_WRITE:
            assert SP-256<=p<p+n<=SP
            if BUF<=p<p+n<=BUF+136:
                writes.append((p-BUF,n,v&((1<<(8*n))-1)))
        else:
            assert any(a<=p<p+n<=b for a,b in (
                (SP-256,SP),(OBJ+0x30,OBJ+0x34),(LINK,LINK+0x26),(src,src+0x70)))
    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    digest=sha256()
    quiet=prepared=stores=0
    for off,seed,mode in product((0,4,36),range(16),(0,1,2,3,0x101,0x80000001,0xffffffff)):
        src=SOURCE+off
        obj=bytearray([0x4d])*4096
        link=bytearray([0x2c])*4096
        source=bytes((i*29+5*(i//16)+seed*(117+i))&255 for i in range(4096))
        obj30=(0x37605972+seed*0x786cc9d)&0xffffffff
        link1c=(0xe481cc09+seed*0x453adb7)&0xffffffff
        link24=(0x978f+seed*5307)&65535
        pack_into("<I",obj,0x30,obj30)
        pack_into("<I",link,4,src)
        pack_into("<2I",link,0x18,mode,link1c)
        pack_into("<H",link,0x24,link24)
        for a,b in ((OBJ,obj),(LINK,link),(SOURCE,source),(STACK,b"\xca"*4096)):
            vm.mem_write(a,bytes(b))
        regs=[OBJ,LINK]+[0x23321230+i for i in range(2,13)]
        for r,v in zip(R,regs,strict=True):vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear();writes.clear()
        end=STOP if mode==1 else RET
        vm.emu_start(ENTRY|1,end,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==end
        expected_calls=[(CLEAR,BUF,0,136)]
        frame=bytearray(136)
        if mode==1:
            expected_calls.append((COPY,BUF,src,68))
            frame[:0x70]=source[off:off+0x70]
            pack_into("<H",frame,0x7c,link1c&65535)
            frame[0x7e]=link1c>>16&255
            pack_into("<H",frame,0x80,link24)
            pack_into("<I",frame,0x84,obj30)
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-176
            assert vm.reg_read(arm.UC_ARM_REG_LR)==src+0x54
            assert vm.reg_read(R[0])==20 and vm.reg_read(R[4])==src
            prepared+=1
        else:
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==0 and [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
            quiet+=1
        assert calls==expected_calls and vm.mem_read(BUF,136)==frame
        assert vm.mem_read(OBJ,4096)==obj and vm.mem_read(LINK,4096)==link
        assert vm.mem_read(SOURCE,4096)==source
        assert vm.mem_read(STACK,2048-256)==b"\xca"*(2048-256)
        assert vm.mem_read(SP,2048)==b"\xca"*2048
        stores+=len(writes)
        digest.update(repr((off,seed,mode,writes,calls)).encode())
        digest.update(frame)
    return dict(image=SHA,quiet_returns=quiet,prepared_stops=prepared,scratch_stores=stores,
                trace_sha256=digest.hexdigest())

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify stock shared-class ancestry, indexed entry and prior grade."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,CLEAR,COPY,STOP,SHA,stock

REFS=("edd7be1f","0dd5d52b")
OWNER,SITE=0x63c6fa86,0x63c6fb04
SLOTS=(0x644ea1e8,0x644ea220,0x644ea288,0x644ea2b8)
EDGES=((0x63c6f9e0,CLEAR,"blx"),(0x63c6f9f4,COPY,"blx"),
       (STOP,0x63c58890,"bl"))

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    for slot in SLOTS:
        assert unpack_from("<I",image,slot-BASE)[0]==OWNER|1
    assert op(SITE)==("bl",f"#{ENTRY:#x}")
    assert op(SITE-4)==("mov","r0, r6") and op(SITE-2)==("mov","r1, r7")
    for pc,target,kind in EDGES:
        assert op(pc)==(kind,f"#{target:#x}")
    assert op(0x63c6f9e4)==("ldr","r3, [r5, #0x18]")
    assert op(0x63c6f9e6)==("cmp","r3, #1")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(s),s).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(180,"code","prologue")
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[(SITE,OWNER,"bl")]
        for pc,target,kind in EDGES:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(pc,)).fetchone()==(ENTRY,target,kind)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in
                       git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines())
        result=subprocess.run(("git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                               "docs/avcam-map","docs/map/sources"),capture_output=True,text=True)
        assert result.returncode==1 and not result.stdout and not result.stderr
    return dict(image=SHA,row=hex(ENTRY),bytes=180,slots=4,incoming=1,refs=list(refs))

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
