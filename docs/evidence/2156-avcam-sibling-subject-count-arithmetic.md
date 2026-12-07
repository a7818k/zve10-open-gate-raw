# E2156 — Second subject-candidate count calculation

The stock subject-processing caller `0x63daf4ea` contains two direct paths to a second numerical count calculation. The original call at `0x63daf500` in that same caller uses the count calculation documented in E2152. The second calculation starts at `0x63daef0e` and occupies its own 44-byte S9R index row, ending at its native `pop …, pc` at `0x63daef38`.

| Original call in `0x63daf4ea` | Wrapper start | Wrapper BL to true inner entry | Inner BL to the count calculation | First result use |
| --- | --- | --- | --- | --- |
| `0x63daf5a6` | `0x63daf1e0` | `0x63daf220` to `0x63daf15a` | `0x63daf170` | `0x63daf174` stores r0 at SP+0xc |
| `0x63daf6b2` | `0x63daf30a` | `0x63daf34a` to `0x63daf25a` | `0x63daf270` | `0x63daf274` stores r0 at SP+0xc |

The corrected index places the two inner BL instructions in records beginning at `0x63daf15c` and `0x63daf25c`. Those index records begin two bytes after the actual branch targets. Only the exact numerical entry at `0x63daef0e` receives a grade. The stock consumers are established by original instructions. Replay begins at the numerical entry with private records and stops at its real return.

Let `A` and `B` be readable aligned records, `W(P,k)` the little-endian word at byte offset `k`, and `s32(x)` the signed representative of the low 32 bits of `x`. The wrapped return word follows the formula below.

```text
floor(s32(W(B,8)  - W(B,0)) / 32)
+ floor(s32(W(A,0)  - W(A,4)) / 32)
+ 16 * (floor(s32(W(A,12) - W(B,12)) / 4) - 1)
```

The original routine reads the six source words in order `B+8`, `B`, `A`, `A+4`, `A+12`, `B+12`. It invokes its own scale entry `0x63d9c108`, which reaches the native unsigned division with operands 512 and 32 and returns 16. The verifier checks that divider path and result, the six reads, the wrapped r0 at native return, restored SP and unchanged callee-saved registers. It admits stack writes only within the native frame.

The numerical contract matches the sibling in E2152. The native routine, scaler entry, individual caller sites and proof here are separate. The private numerical fixtures include signed subtraction wrap, both sides of shift boundaries, large unsigned stored words, identical pointers and a second pointer equal to the first plus four bytes. Shared-address words agree in every overlap fixture. The words are opaque, and the detector output, record allocation and external behavior are outside the experiment.

This transfers only `0x63daef0e` from UNMAPPED to SPEC_READY. `NotifyStillInfo` and `job_SB_ConvZpdHiResFrame` both remain LOCATED. Their sole tags describe a missing MakerNote data condition and a nonzero child status respectively, so those branches were not replayed.

## Reproduction

Use Python with Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite index described by E2152. The ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index has observed SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`. Run with assertions enabled from the repository root. Default membership checks `3e23890e` and `7cc4f412`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$SECOND_ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Both extractions produced the same 5,310 native returns across 1,975 distinct-input, 1,620 identical-address and 1,715 four-byte-overlap fixtures. The twin receipts match SHA-256 `1a9184ff9a3ca28cd300950bae58fcc52dfadf226cd6cafc1e6354535d8769e5`. Their fixture and outcome transcript hashes to `714c82f64c326fb0add2c998241aa9dcc8433acc6873d2cf073907c20bdecae2`.

### verify.py

```python
"""Replay the second original subject-count calculation on private aligned records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, SCALE = 0x63daef0e, 0x63d9c108
CODE = ((ENTRY,0x63daef3a),(SCALE,0x63d9c10e),(0x63d9bd26,0x63d9bd3a),
        (0x635d9b28,0x635d9b3e),(0x635d9d6c,0x635d9d7a))
FIRST, SECOND, STACK, RETURN = (0x1c000000+4096*i for i in range(4))
SP = STACK+0x800
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
MOD = 1 << 32


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def signed_difference(a,b):
    return (a-b+MOD//2)%MOD-MOD//2


def replay(image, fixture, topology):
    a,b,c,d,e,f=fixture
    expected=(signed_difference(d,c)//32+signed_difference(a,b)//32
              + (512//32)*(signed_difference(e,f)//4-1))%MOD
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({lo&~4095 for lo,_ in CODE}):
        cpu.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (FIRST,SECOND):
        cpu.mem_map(page,4096,u.UC_PROT_READ)
    cpu.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    cpu.mem_write(STACK,b"\x71"*4096)
    if topology=="separate":
        p,q=FIRST,SECOND
    elif topology=="overlap-four":
        assert d==e and b==c
        p,q=FIRST,FIRST+4
    else:
        assert topology=="same-address" and (a,e)==(c,f)
        p,q=FIRST,FIRST
    values=((p,a),(p+4,b),(p+12,e),(q,c),(q+8,d),(q+12,f))
    for addr,value in values:
        record=bytearray(4)
        pack_into("<I",record,0,value%MOD)
        cpu.mem_write(addr,bytes(record))
    args=(p,q,0x22222222,0x33333333,
          *[0x52ac0000+i for i in range(4,13)])
    for reg,value in zip(REG,args):
        cpu.reg_write(reg,value)
    cpu.reg_write(arm.UC_ARM_REG_SP,SP)
    cpu.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    pcs,reads=[],[]

    def instruction(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        pcs.append(pc)
        if pc==0x635d9b28:
            assert tuple(cpu.reg_read(reg) for reg in REG[:2])==(512,32)
        if pc==0x63daef18:
            assert cpu.reg_read(REG[0])==16

    def memory(_,kind,addr,n,value,__):
        if SP-24<=addr<addr+n<=SP:
            return
        assert kind==u.UC_MEM_READ and n==4 and addr in dict(values),hex(addr)
        reads.append(addr)

    cpu.hook_add(u.UC_HOOK_CODE,instruction)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    cpu.emu_start(ENTRY|1,RETURN,count=80)
    got=cpu.reg_read(REG[0])
    assert cpu.reg_read(arm.UC_ARM_REG_PC)==RETURN and got==expected,(fixture,got,expected)
    assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(cpu.reg_read(reg) for reg in REG[4:12])==args[4:12]
    assert pcs[-1]==0x63daef38 and pcs.count(0x635d9b28)==1 and pcs.count(ENTRY)==1
    assert reads==[q+8,q,p,p+4,p+12,q+12],reads
    return got,reads,pcs


def verify(image):
    edges=(-2147483648,-2147483647,-33,-32,-31,-5,-4,-3,-1,0,1,3,4,5,31,32,33,2147483647)
    anchors=(0,1,0x7fffffff,0x80000000,0xffffffff)
    joint=(-2147483648,-33,-4,0,4,33,2147483647)
    separate=[(a,a-x,b,b+y,c,c-z) for (x,y,z),(a,b,c) in product(
        product(joint,repeat=3),((v,anchors[i-1],anchors[i-2]) for i,v in enumerate(anchors)))]
    for edge,base,lane in product(edges,anchors,range(3)):
        difference=[0,0,0]
        difference[lane]=edge
        x,y,z=difference
        separate.append((base,base-x,base,base+y,base,base-z))
    alias=[(b,b-x,b,b+y,b,b) for x,y,b in product(edges,edges,anchors)]
    overlap=[(b,b-x,b-x,b+y-x,b+y-x,b+y-x-z) for x,y,z,b in product(joint,joint,joint,anchors)]
    counts={}
    digest=sha256()
    for topology,cases in (("separate",separate),("same-address",alias),("overlap-four",overlap)):
        unique=list(dict.fromkeys(cases))
        for fixture in unique:
            result=replay(image,fixture,topology)
            digest.update(json.dumps((topology,fixture,result),separators=(",",":")).encode())
        counts[topology]=len(unique)
    return {"image_sha256":SHA,"native_returns":sum(counts.values()),
            "topologies":counts,"transcript_sha256":digest.hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check both stock subject-count call chains and exact candidate membership."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SCALE, SHA, stock

CALLER=0x63daf4ea
ROUTES=(
    (0x63daf5a6,0x63daf1e0,0x63daf220,0x63daf15a,0x63daf170,0x63daf15c),
    (0x63daf6b2,0x63daf30a,0x63daf34a,0x63daf25a,0x63daf270,0x63daf25c),
)


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(site):
        i,=cs.disasm(image[site-BASE:site-BASE+4],site,count=1)
        return i.mnemonic,i.op_str

    for route in ROUTES:
        site,wrapper,call,true_entry,leaf_call,_=route
        for address,target in ((site,wrapper),(call,true_entry),(leaf_call,ENTRY)):
            assert op(address)==("bl",f"#{target:#x}")
        assert op(leaf_call+4)==("str","r0, [sp, #0xc]")
    assert op(0x63b238e0)==("bl","#0x63dae226")
    assert op(0x63daf500)==("bl","#0x63dae1fa")
    assert op(0x63daef14)==("bl",f"#{SCALE:#x}")
    assert op(SCALE)==("movs","r0, #0x20")
    assert op(SCALE+2)==("b.w","#0x63d9bd26")

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (44,"code","prologue")]
        actual=db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()
        assert actual==[(r[4],r[5],"bl") for r in ROUTES]

    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,lines.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        found=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout and not found.stderr,(ref,found)
        tags=json.loads(subprocess.check_output(
            ["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"],text=True))["items"]["tags"]
        for tag in ("NotifyStillInfo","job_SB_ConvZpdHiResFrame"):
            row,=(r for r in tags if r["tag"]==tag)
            assert row["state"]=="LOCATED" and row["strings"]==1
    return {"image_sha256":SHA,"va":hex(ENTRY),"index_size":44,"domain":"9R",
            "caller":hex(CALLER),"call_chains":[list(map(hex,r)) for r in ROUTES],
            "prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["3e23890e","7cc4f412"]),indent=2))
```
