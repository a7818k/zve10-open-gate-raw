# E2199 — Signed color coefficient clamp

The corrected index contains one 40-byte S9R prologue at
`0x63d9023a` and six direct BLs to the exact entry. The original
Q13 color routine established in E2174 calls it at `0x63d94cea`
with the upper bound 65,535 in r0:r1, the lower bound 1 in r2:r3,
and the computed signed coefficient in the two words at incoming
SP. The caller narrows the result immediately at `0x63d94cee`.
E2174, E2175 and E2185 exercise the clamp as a dependency. None
assigns this exact entry a grade.

For ordered signed 64-bit bounds L ≤ H and signed 64-bit input x,
the original returns min(H,max(L,x)) in r0:r1, low word first.
Its two comparisons use the low-word subtraction carry in a
signed high-word subtraction. Values above H return H. Values at
or below H take the second comparison and return the larger of x
and L. The routine reads the two stack arguments with LDRD. The
test verifies a native return from `0x63d90260`, restored SP and
r4–r11, an unchanged argument pair, and the exact private 16-byte
stack save with the rest of the stack page untouched.

Each extraction reproduces 106 cases, including 28 below the
lower bound, 26 above the upper bound and 52 within the closed
interval (ten equal to each bound). The original color bounds
are tested directly. Additional private ordered limits test
negative intervals, opposite signs, low-word borrow boundaries,
and full signed range. The additional limits establish general
ordered-bound arithmetic and are fixture values. The evidence
does not establish caller use of those limits, reversed bounds
or a physical color response. One entry advances from UNMAPPED
to SPEC_READY in the tested ordered-bound contract.

## Reproduction

Use Unicorn 2.1.4 and Capstone distribution 5.0.9 (module 5.0.7).
Supply the corrected 58,144-row stock SQLite index and two
independent ILCE-6400 v2.00 extractions. The ORIL is 16,674,456
bytes at base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save both scripts together. Run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both receipts have SHA-256
`5a0282f8ddeeb0f9c84c331b9068f1ad2fa1b7d69ce57b00f6db94abf200343c`.
Membership defaults to `75337506` and `2654002f`.

### verify.py

```python
"""Replay the stock signed doubleword clamp reached by the color Q13 lane."""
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
ENTRY,END,POP=0x63d9023a,0x63d90262,0x63d90260
STACK,RET=0x26000000,0x26001000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def words(n):
    return n&0xffffffff,(n>>32)&0xffffffff


def replay(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page=ENTRY&~4095
    vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_EXEC)
    pcs=[]

    def instruction(cpu,pc,size,_):
        assert pc==RET or ENTRY<=pc and pc+size<=END,hex(pc)
        pcs.append(pc)
        if pc==RET:
            cpu.emu_stop()

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    digest=sha256()
    counts=dict(lower=0,inside=0,upper=0,equal_lower=0,equal_upper=0)
    bounds=((1,65535),(-0x100000001,-0xfffffffe),(-0x100000002,0x100000001),
            (0xfffffffe,0x100000002),(-0x7ffffffffffffffe,0x7ffffffffffffffd))
    for (lo,hi),flag in product(bounds,(0,0xf0000000)):
        for x in sorted({-(1<<63),(1<<63)-1,-1,0,1,lo-1,lo,lo+1,hi-1,hi,hi+1}):
            expect=min(hi,max(lo,x))
            saved=[0x74100000+i for i in range(4,13)]
            for reg,value in zip(R,(*words(hi),*words(lo),*saved)):
                vm.reg_write(reg,value)
            vm.reg_write(arm.UC_ARM_REG_CPSR,0x33|flag)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
            stack=bytearray(b"\xa5"*4096)
            stack[0x800:0x808]=pack("<q",x)
            vm.mem_write(STACK,bytes(stack))
            pcs.clear()
            vm.emu_start(ENTRY|1,0,count=40)
            assert pcs[-2:]==[POP,RET]
            assert [vm.reg_read(reg) for reg in R[:2]]==list(words(expect)),(lo,hi,x)
            assert [vm.reg_read(reg) for reg in R[4:12]]==saved[:8]
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            stack[0x7f0:0x800]=pack("<4I",*saved[:3],RET|1)
            assert vm.mem_read(STACK,4096)==stack
            k="lower" if x<lo else "upper" if x>hi else "inside"
            counts[k]+=1
            counts["equal_lower"]+=x==lo
            counts["equal_upper"]+=x==hi
            digest.update(repr((lo,hi,x,flag,expect,pcs)).encode())
    return dict(image_sha256=SHA,cases=sum(counts[k] for k in ("lower","inside","upper")),
                counts=counts,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check exact clamp membership and stock Q13 caller provenance."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,SHA,stock

CALLS=((0x63ad6186,0x63ad5fb0),(0x63ad619a,0x63ad5fb0),(0x63ad627a,0x63ad61c0),
       (0x63af98a4,0x63af9814),(0x63d90b64,0x63d90b0a),(0x63d94cea,0x63d94cb8))
FILES={"2174-avcam-paired-linear-and-fixed-point-color-coefficients.md",
       "2175-avcam-hybrid-two-lane-color-coefficient-selection.md",
       "2185-avcam-color-reference-normalization-and-packed-coefficient-selection.md"}


def verify(path,index,refs):
    data=stock(path)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=md.disasm(data[pc-BASE:pc-BASE+4],pc,count=1)
        return insn.mnemonic,insn.op_str

    assert all(op(pc)==("bl",f"#{ENTRY:#x}") for pc,_ in CALLS)
    assert op(0x63d94cd8)==("movw","r0, #0xffff")
    assert op(0x63d94ce0)==("movs","r1, #0")
    assert op(0x63d94ce2)==("strd","r2, r3, [sp]")
    assert op(0x63d94ce6)==("movs","r2, #1") and op(0x63d94ce8)==("movs","r3, #0")
    assert op(0x63d94cee)==("uxth","r0, r0")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[(40,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(ENTRY,)).fetchall()==[
            (pc,owner,"bl") for pc,owner in CALLS]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,data.splitlines()))
        hit=subprocess.run(["git","grep","-il","63d9023a",ref,"--","docs/evidence","docs/map/sources","docs/avcam-map"],
                           text=True,capture_output=True)
        assert hit.returncode in (0,1) and not hit.stderr
        assert {Path(line.split(":",1)[1]).name for line in hit.stdout.splitlines()}<=FILES
    print(json.dumps(dict(image_sha256=SHA,index_size=40,shard="S9R",direct_calls=len(CALLS),refs=refs)))


if __name__=="__main__":
    verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ("75337506","2654002f"))
```
