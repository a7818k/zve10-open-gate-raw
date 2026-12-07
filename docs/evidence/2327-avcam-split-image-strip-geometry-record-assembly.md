# E2327 — Split-image strip geometry record assembly

The corrected ILCE-6400 v2.00 index contains an exact 298-byte S9R
entry at `0x63c70814`. Both typed still-image strip methods call
this common builder. E2190's original `ModuleSplitDecodeResize`
slot at `0x644ea2a0` resolves to the owner of BL `0x63c70afc`.
E2193's `ModuleSplitDecodeResizeRotate` slot at `0x644ea2d0`
resolves to the owner of BL `0x63c70d20`. Both calls pass the
object and their link record in r0 and r1. The enclosing strip
methods retain their prior grades.

The measured builder takes aligned private object and link records.
The link at +4 points to a third, disjoint geometry record. The
builder copies these source spans into its working strip record.

| Source span | Object destination | Bytes |
|---|---:|---:|
| Object +0x38 | +0x3b8 | 68 |
| Object +0x390 | +0x3fc | 24 |
| Object +0x3a8 | +0x414 | 8 |
| Object +0x94 | +0x41c | 32 |
| Linked geometry +0 | +0x43c | 68 |
| Object +0x114 | +0x480 | 24 |
| Linked geometry +0x5c | +0x498 | 32 |
| Link +0x24 | +0x4d8 | 2 |
| Object +0x30 | +0x4dc | 4 |

Original BLXs at `0x63c7082c` and `0x63c708a0` perform the two
68-byte copies using the original ARM routine. The builder writes
3 at object +0x4b8 exactly when the full word at link +0x10 equals
2. Other values write zero. It clears word spans at +0x4bc/+0x4c0,
three bytes at +0x4c4 through +0x4c6, a word at +0x4c8 and four
halfwords at +0x4cc through +0x4d2. Intervening bytes and source
records are preserved. It returns zero through the native exit.

Each independent extraction reproduces 840 complete returns. The
fixtures include three word-aligned placements with different
offsets, 120 exact selector-two cases and wider values whose low byte
equals two. The oracle checks both copy operands, every byte written
and its write multiplicity, the entire object/input records, saved
registers, restored SP and outer stack guards. This is a prepared
strip-record calculation. Upstream creation of the private input
fields, enclosing strip progress and pixel production are outside
this proof. No optical output or device behavior is inferred.

Both `edd7be1f` and `16b3b364` show no prior grade or exact
address mention for this entry. The builder advances
`UNMAPPED → SPEC_READY` in S9R. The callers and ARM copy keep their existing grades.

## Reproduction

Use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the
corrected 58,144-row index, from the repository root. Both packaged
ILCE-6400 v2.00 inputs are 16,674,456 bytes at base `0x635c6000`,
with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both receipt files have SHA-256
`35c45b6fdc578657136cd7efcffae301fbb059a1b55008c9bd614c98d30f9d97`.

### verify.py

```python
"""Verify the stock split-image strip geometry record builder."""
from collections import Counter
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
ENTRY,COPY=0x63c70814,0x63ab8098
CODE=((ENTRY,0x63c7092e),(COPY,0x63ab829c))
OBJ,LINK,IN,STACK,RET=(0x23270000+4096*i for i in range(5))
SP=STACK+2048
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
    for p,perm in ((OBJ,3),(LINK,1),(IN,1),(STACK,3)):
        vm.mem_map(p,4096,perm)
    writes=Counter()
    calls=[]
    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc==COPY:
            assert not cpu.reg_read(arm.UC_ARM_REG_CPSR)&32
            calls.append(tuple(cpu.reg_read(r) for r in R[:3]))
    def access(cpu,kind,p,n,v,_):
        if SP-64<=p<p+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert obj+0x3b8<=p<p+n<=obj+0x4e0
            writes.update(range(p-obj,p-obj+n))
        else:
            assert any(a<=p<p+n<=b for a,b in (
                (obj,obj+0x4e0),(link,link+0x28),(source,source+0x7c)))
    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    digest=sha256()
    cases=special=counted=0
    for loc,seed,mode,flag in product((0,4,32),range(8),
            (0,1,2,3,0x102,0x80000002,0xffffffff),(0,1,255,256,65535)):
        obj,link,source=OBJ+loc,LINK+(loc^4),IN+(loc^4)
        body=bytearray((i*31+7*(i//32)+seed*17)&255 for i in range(4096))
        source_page=bytes((i*17+3*(i//8)+seed*129)&255 for i in range(4096))
        link_page=bytearray([0xf9])*4096
        pack_into("<I",link_page,link-LINK+4,source)
        pack_into("<I",link_page,link-LINK+0x10,mode)
        pack_into("<H",link_page,link-LINK+0x24,flag)
        for a,b in ((OBJ,body),(LINK,link_page),(IN,source_page),(STACK,b"\x51"*4096)):
            vm.mem_write(a,bytes(b))
        regs=[obj,link]+[0x25010000+i for i in range(2,13)]
        for r,v in zip(R,regs,strict=True): vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        writes.clear();calls.clear()
        vm.emu_start(ENTRY|1,RET,count=280)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==0 and [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        assert calls==[(obj+0x3b8,obj+0x38,68),(obj+0x43c,source,68)]
        expected=Counter()
        original=bytes(body)
        def write(offset,data):
            body[loc+offset:loc+offset+len(data)]=data
            expected.update(range(offset,offset+len(data)))
        for dst,src,n in ((0x3b8,0x38,68),(0x3fc,0x390,24),(0x414,0x3a8,8),
                          (0x41c,0x94,32),(0x480,0x114,24),(0x4dc,0x30,4)):
            write(dst,original[loc+src:loc+src+n])
        for dst,src,n in ((0x43c,0,68),(0x498,0x5c,32)):
            base=source-IN+src
            write(dst,source_page[base:base+n])
        write(0x4b8,(3 if mode==2 else 0).to_bytes(4,"little"))
        write(0x4bc,bytes(8))
        write(0x4c4,bytes(3))
        write(0x4c8,bytes(12))
        write(0x4d8,flag.to_bytes(2,"little"))
        assert writes==expected,(writes-expected,expected-writes)
        assert vm.mem_read(OBJ,4096)==body and vm.mem_read(LINK,4096)==link_page
        assert vm.mem_read(IN,4096)==source_page
        assert vm.mem_read(STACK,2048-64)==b"\x51"*(2048-64)
        assert vm.mem_read(SP,2048)==b"\x51"*2048
        cases+=1
        special+=mode==2
        counted+=sum(writes.values())
        digest.update(repr((loc,seed,mode,flag,calls,sorted(writes.items()))).encode())
        digest.update(body)
    return dict(image=SHA,cases=cases,selector_two=special,written_bytes=counted,
                trace_sha256=digest.hexdigest())

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify the typed strip callers, exact target and prior-credit ledger."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,COPY,SHA,stock

REFS=("edd7be1f","16b3b364")
INCOMING=((0x63c70afc,0x63c70a50),(0x63c70d20,0x63c70c34))
OUTGOING=(0x63c7082c,0x63c708a0)
TABLES=(0x644ea2a0,0x644ea2d0)

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    for slot,(site,owner) in zip(TABLES,INCOMING,strict=True):
        assert unpack_from("<I",image,slot-BASE)[0]==owner|1
        assert op(site)==("bl",f"#{ENTRY:#x}")
        assert op(site-4)==("mov","r0, "+("r7" if site==0x63c70afc else "r4"))
        assert op(site-2)==("mov","r1, "+("r5" if site==0x63c70afc else "r6"))
    for site in OUTGOING:
        assert op(site)==("blx",f"#{COPY:#x}")
    assert op(0x63c708e6)==("ldr","r3, [r7, #0x10]")
    assert op(0x63c708e8)==("cmp","r3, #2")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(s),s).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(298,"code","prologue")
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(ENTRY,)).fetchall()==[
            (site,owner,"bl") for site,owner in INCOMING]
        assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(ENTRY,)).fetchall()==[
            (site,COPY,"blx") for site in OUTGOING]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=[json.loads(s) for s in git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()]
            assert all(int(str(row["va"]),0)!=ENTRY for row in rows)
        result=subprocess.run(("git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"),
                              capture_output=True,text=True)
        assert result.returncode==1 and not result.stdout and not result.stderr
    return dict(image=SHA,row=hex(ENTRY),bytes=298,incoming=2,outgoing=2,refs=list(refs))

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
