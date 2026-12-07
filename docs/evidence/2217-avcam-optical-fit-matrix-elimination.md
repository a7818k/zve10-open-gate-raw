# E2217 — In-place elimination for the optical quadratic fit

The original `0x63cfc12e` has one 160-byte S9R prologue row.
Its single indexed incoming BL at `0x63cfc22e` belongs to E2216's
optical solver at `0x63cfc1ce`. Both original solver calls in
the Bell-weighted fit parent pass degree two. The solver places
the augmented matrix at aligned SP and passes it to the
elimination routine in r1 with r2 still equal to two. It
subsequently publishes the three right-hand values. E2215 uses
the elimination address as an exclusive boundary. E2216 runs it
as a solver dependency. Neither gives the exact leaf credit.

For the verified degree-two route, r1 points to a writable
96-byte augmented matrix consisting of three rows of four
binary64 values. The in-domain matrices represent finite optical
normal equations from distinct focus coordinates, positive sample
weights and nonnegative responses. All three pivots are positive.
For each pivot p in ascending order, the original divides the
pivot row from column p through the right-hand column by its
diagonal pivot. It then visits the other rows in ascending order.
Within each it subtracts the old column-p value times the revised
pivot-row entry from each field in the same suffix. The product
and the subtraction round separately to binary64 in the observed
default FPSCR mode. Already processed columns are not rewritten
during that pivot. The final result is the full in-place matrix.
The helper returns r0=0 at `0x63cfc1ca`, restores SP and
r4–r11, and preserves d8 in the tested path. Residual r1 retains
incoming r0, and r2 and r3 each hold 2. Incoming r0 is unused by
the matrix computation on this route.

Each original extraction reproduced 90 complete native returns,
with 2,430 ordered binary64 stores and full matrix and sentinel
comparisons. The independent oracle checks intermediate store
bytes as well as the final equations. It distinguishes asymmetric
sample spacing, uneven weights, changes in the signs of the
fitted slope, and an all-zero response. This supports
UNMAPPED → SPEC_READY for the local nonsingular degree-two
contract. Singular systems and other dimensions remain outside
the admitted scope.

The original fit parent at `0x63cece2a` retains its E2216
LOCATED grade. In the intact path, the two sample accessors call
through their record's `+0x1c` word at `0x63ce06e6` and
`0x63cecdac`. This study does not establish a stock pointer
provenance for either call and does not substitute their results.

## Reproduction

Use Unicorn 2.1.4, Capstone distribution 5.0.9 (module 5.0.7)
and the corrected 58,144-row SQLite index. The two independent
ILCE-6400 v2.00 ORIL extractions are 16,674,456 bytes at base
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save both scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both receipts have SHA-256
`3a440c21c7e0f1a9482863b387a9c4ad0397fc9014f3ac2a0afd1a932bf3bb54`.
Membership defaults to `ed4af0c6` and `726e4bd3`.

### verify.py

```python
"""Verify the original augmented-matrix elimination in the optical fit."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,END=0x63cfc12e,0x63cfc1ce
REC,STACK,RET=0x26001000,0x26002000,0x26003000
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def optical_system(xs,weights,a,b,c):
    ys=[a+b*x+c*x*x for x in xs]
    assert all(y>=0 for y in ys)
    m=[sum(w*x**k for w,x in zip(weights,xs)) for k in range(5)]
    v=[sum(w*y*x**k for w,x,y in zip(weights,xs,ys)) for k in range(3)]
    return [[*m[i:i+3],v[i]] for i in range(3)]


def eliminate(original):
    matrix=[row.copy() for row in original]
    expected=[]
    for p,row in enumerate(matrix):
        pivot=row[p]
        assert pivot>0
        for j in range(p,4):
            row[j]/=pivot
            expected.append((32*p+8*j,row[j]))
        for i,target in enumerate(matrix):
            if i==p:
                continue
            scale=target[p]
            for j in range(p,4):
                target[j]-=scale*row[j]
                expected.append((32*i+8*j,target[j]))
    return matrix,expected


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page=ENTRY&~4095
    vm.mem_map(page,4096,5)
    vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for p,perm in ((REC,3),(STACK,3),(RET,4)):
        vm.mem_map(p,4096,perm)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    pcs,writes=[],[]
    ptr=0

    def step(cpu,pc,n,_):
        pcs.append(pc)
        if pc==RET:
            cpu.emu_stop()
        else:
            assert ENTRY<=pc and pc+n<=END,hex(pc)

    def write(cpu,k,p,n,v,_):
        if REC<=p<REC+4096:
            assert n in (4,8)
            writes.extend((p-ptr+i,b) for i,b in enumerate((v&((1<<(8*n))-1)).to_bytes(n,"little")))
        else:
            assert SP-48<=p and p+n<=SP

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    count=0
    digest=sha256()
    for xs,weights,(a,b,c),offset in product(
        ((-4,-2,0,3,5),(1,2,5,9,13),(10,11,13,17,20)),
        ((1,1,1,1,1),(1,0.5,4,0.25,2),(4,3,2,1,1)),
        ((2048,0,-1),(2048,12,-2),(3072,-14,-3),(1536,8,0),(0,0,0)),
        (0x10,0x230)):
        original=optical_system(xs,weights,a,b,c)
        result,events=eliminate(original)
        assert all(abs(sum(row[j]*result[j][3] for j in range(3))-row[3])<1e-4 for row in original)
        ptr=REC+offset
        buf=bytearray(b"\x9e"*4096)
        expected=bytearray(buf)
        pack_into("<12d",buf,offset,*(v for row in original for v in row))
        pack_into("<12d",expected,offset,*(v for row in result for v in row))
        vm.mem_write(REC,bytes(buf))
        vm.mem_write(STACK,b"\x78"*4096)
        values=[0x3a42bb11,ptr,2,0x783b0011]+[0x75230000+i for i in range(4,13)]
        for reg,value in zip(REG,values):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.reg_write(arm.UC_ARM_REG_D8,0x123456789abcdef0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        pcs.clear()
        writes.clear()
        vm.emu_start(ENTRY|1,0,count=950)
        assert pcs[-2:]==[0x63cfc1ca,RET]
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(arm.UC_ARM_REG_D8)==0x123456789abcdef0
        assert [vm.reg_read(r) for r in REG[4:12]]==values[4:12]
        assert [vm.reg_read(r) for r in REG[:4]]==[0,values[0],2,2]
        assert vm.mem_read(REC,4096)==expected
        assert writes==[(p+i,b) for p,v in events for i,b in enumerate(pack("<d",v))],writes
        count+=1
        digest.update(repr((xs,weights,a,b,c,offset,writes)).encode()+expected)
    return dict(image=SHA,returns=count,ordered_binary64_stores=count*27,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True,indent=2))
```

### membership.py

```python
"""Check the exact elimination leaf under the stock degree-two optical solver."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,SHA,stock

SOLVE=0x63cfc1ce
PARENT=0x63cece2a
OLD={"2215-avcam-optical-curve-weighted-moments.md","2216-avcam-optical-curve-peak-and-fit-coefficients.md"}


def check(path,index,refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for site in (0x63cece9a,0x63cecf10):
        assert op(site)==("bl",f"#{SOLVE:#x}") and op(site-2)==("movs","r2, #2")
    assert op(0x63cfc22e)==("bl",f"#{ENTRY:#x}")
    assert op(0x63cfc22a)==("mov","r0, r5") and op(0x63cfc22c)==("mov","r1, sp")
    assert op(0x63cfc248)==("vstmia","r6!, {d7}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[(160,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (0x63cfc22e,SOLVE,"bl")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (SOLVE,)).fetchall()==[(p,PARENT,"bl") for p in (0x63cece9a,0x63cecf10)]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0)!=ENTRY for r in map(json.loads,data.splitlines()))
        hit=subprocess.run(["git","grep","-il","63cfc12e",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"],
                           capture_output=True,text=True)
        assert hit.returncode in (0,1) and not hit.stderr
        names={Path(line.split(":",1)[1]).name for line in hit.stdout.splitlines()}
        assert names<=OLD
        if names:
            assert names==OLD
            for name in sorted(names):
                old=subprocess.check_output(["git","show",f"{ref}:docs/evidence/{name}"],text=True)
                assert "| `0x63cfc12e` |" not in old
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),index_size=160,shard="S9R",refs=refs)))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("ed4af0c6","726e4bd3"))
```
