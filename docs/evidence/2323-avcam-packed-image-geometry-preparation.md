# E2323 — Packed image geometry preparation

The fixed ILCE-6400 v2.00 index assigns the exact 70-byte Thumb owner
`0x63cd28de` to S9R. Original BL `0x63768084` belongs to the image
geometry owner `0x63767f18`. Earlier in the same owner, BL
`0x63768076` reaches the different packed geometry routine covered
by E0776 and E2319. The two BLs pass different prepared inputs.
This packet enters only the exact new preparation routine.

The prepared private input contains unsigned width W at +0 and height
H at +2. The fixtures use 2 ≤ W ≤ 8191, 1 ≤ H ≤ 65532, and both
word-aligned and two-byte-aligned records. At native entry SP set
`b = SP−20`. The original entry stores incoming registers to its
private frame and calls the original ARM zero-fill via BLX
`0x63cd28e8` with arguments `(b,0,12)`. It then loads both input
halfwords. Let `x = floor(W/2)−1` and `y = H−1`. The four
preparation writes at relative offsets +0xa, +8, +0 and +2 contain
`y, x, x, y+3`, respectively. If x is at most 31, the original
writes +2 again with `y+4`. The final six-halfword record at b is
`(x, y+3+(x<=31), 0, 0, x, y)`.

Original BL `0x63cd291a` passes the stack record to `0x63cd5536`.
That child preserves the pointer in r4, loads record +2 into r0
and +0 into r1, and reaches its first outgoing BL at `0x63cd553e`.
The replay stops there before the outgoing instruction. The target
and the remainder of either enclosing routine are outside this
proof. At the stop, the live SP is entry SP−32, and LR still holds
the authentic return to `0x63cd291f`. No return or success
acknowledgment is supplied.

Each stock extraction reproduces 224 handoffs, including 126
small-width compensations. The oracle verifies all 2,366 ordered
scratch-record writes, including the entry register spills and the
zero-fill, plus exact input and child read widths, the final scratch
record, first outgoing arguments, unchanged input and outer stack
guards. Widths 64 and 65 are the last two compensated widths, and
66 is the first uncompensated width.

The index and historical audit pin `edd7be1f` and `be47574b`.
The verified local calculation supports one S9R
`UNMAPPED → LOCATED` entry. The neighboring packed extent grade,
the enclosing geometry owner, the clear operation and the first
consumer receive no additional credit.

## Reproduction

Use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the
corrected 58,144-row index from the repository root. Both original
ILCE-6400 v2.00 inputs have length 16,674,456 at base
`0x635c6000`, with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Twin receipt SHA-256 `0409cefbf6ec49e9db1e724f5182ab399b6a264a3780e68843f6ad5c16bf8a47`.

### verify.py

```python
"""Replay the stock local packed geometry preparation to its first handoff."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into,unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,CLEAR,LOCAL,STOP=0x63cd28de,0x63ab877c,0x63cd5536,0x63cd553e
CODE=((ENTRY,0x63cd291e),(CLEAR,0x63ab88a0),(LOCAL,STOP))
DATA,STACK,RET=(0x23230000+4096*i for i in range(3))
SP=STACK+2048
BUF=SP-20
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
    vm.mem_map(DATA,4096,1)
    vm.mem_map(STACK,4096,3)
    calls=[]; writes=[]; reads=[]
    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc in (CLEAR,LOCAL):
            calls.append((pc,tuple(cpu.reg_read(r) for r in R[:3]),
                          cpu.reg_read(arm.UC_ARM_REG_LR)))
    def memory(cpu,kind,p,n,v,_):
        if kind==u.UC_MEM_WRITE:
            assert SP-32<=p<p+n<=SP
            if BUF<=p<p+n<=BUF+12:
                writes.append((p-BUF,n,v&((1<<(8*n))-1)))
        elif p in (ctx,ctx+2) or BUF<=p<BUF+12:
            assert n==2
            reads.append((p,n))
        else:
            assert SP-32<=p<p+n<=SP
    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    counts=dict(cases=0,compensated=0,stores=0)
    digest=sha256()
    for width,height,alignment in product(
            (2,3,16,31,32,62,63,64,65,66,67,68,129,1920,4096,8191),
            (1,2,5,240,1080,4096,65532),(0,2)):
        ctx=DATA+alignment
        raw=bytearray([0x78])*4096
        pack_into("<2H",raw,alignment,width,height)
        vm.mem_write(DATA,bytes(raw))
        vm.mem_write(STACK,b"\x59"*4096)
        for i,r in enumerate(R):
            vm.reg_write(r,ctx if i==0 else 0x23230000+i)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear();writes.clear();reads.clear()
        vm.emu_start(ENTRY|1,STOP,count=150)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-32
        assert vm.reg_read(arm.UC_ARM_REG_LR)==0x63cd291f
        small=width//2-1
        h=height-1
        assert h+4<=65535
        first_h=h+3+int(small<=31)
        assert [vm.reg_read(r) for r in R[:2]]==[first_h,small]
        assert vm.reg_read(R[4])==BUF
        assert calls[0]==(CLEAR,(BUF,0,12),0x63cd28ed)
        assert calls[1][0]==LOCAL and calls[1][1][0]==BUF and calls[1][2]==0x63cd291f
        expected=[(4*i,4,0x23230001+i) for i in range(3)]
        expected.extend((off,4,0) for off in (0,4,8))
        expected.extend(((10,2,h),(8,2,small),(0,2,small),(2,2,h+3)))
        if small<=31:
            expected.append((2,2,first_h))
        assert writes==expected,(writes,expected)
        assert reads==[(ctx,2),(ctx+2,2),(BUF+2,2),(BUF,2)],reads
        assert unpack_from("<6H",vm.mem_read(BUF,12))==(small,first_h,0,0,small,h)
        assert vm.mem_read(DATA,4096)==raw
        assert vm.mem_read(STACK,2048-32)==b"\x59"*(2048-32)
        assert vm.mem_read(SP,2048)==b"\x59"*2048
        counts["cases"]+=1
        counts["stores"]+=len(writes)
        counts["compensated"]+=small<=31
        digest.update(repr((width,height,alignment,writes,reads,calls)).encode())
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the stock geometry owner and exact handoff boundary."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,CLEAR,LOCAL,STOP,SHA,stock

REFS=("edd7be1f","be47574b")
OUTGOING=((0x63cd28e8,CLEAR,"blx"),(0x63cd291a,LOCAL,"bl"))

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    assert op(0x63768084)==("bl",f"#{ENTRY:#x}")
    assert op(STOP)==("bl","#0x63777890")
    for pc,target,kind in OUTGOING:
        assert op(pc)==(kind,f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(s),s).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(70,"code","prologue")
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (0x63768084,0x63767f18,"bl")]
        assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(ENTRY,)).fetchall()==list(OUTGOING)
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(STOP,)).fetchone()==(
            LOCAL,0x63777890,"bl")
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(0x63767ec8,)).fetchall()==[
            (0x63768076,0x63767f18,"bl"),(0x6376877a,0x63768740,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in
                       git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines())
        result=subprocess.run(("git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                                "docs/avcam-map","docs/map/sources"),capture_output=True,text=True)
        assert result.returncode==1 and not result.stdout and not result.stderr
    return dict(image=SHA,row=hex(ENTRY),indexed_bytes=70,incoming=1,outgoing=2,refs=list(refs))

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
