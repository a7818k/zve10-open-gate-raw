# E2152 — DRT candidate-count arithmetic

The original DRT human-body count report uses the calculation at `0x63dae1fa`. E1923 ran six prepared cases in the report-argument window and identified the format `[DRT] HumanBody Detect num = %d.` at `0x63f73ba0`. This study checks the arithmetic as an independent routine through its native return.

The call at `0x63b238e0` in the reported owner `0x63b23884` passes one record to the adapter at `0x63dae226`. Its native tail branch at `0x63dae22e` passes pointers to fields at record offsets `+0x18` and `+8`. A separate direct call at `0x63daf500` in `0x63daf4ea` passes the original second argument as the first input and original first argument plus eight as the second input. The corrected stock index gives the calculation one 56-byte S9R row. The calculation’s own return instruction is at `0x63dae224`. The indexed extent includes adjacent adapter instructions. The adapter has no separate index row.

Let `A` and `B` denote readable, word-aligned records. Let `W(P,k)` be the little-endian word at byte offset `k` of record `P`. Define `S(x)` as the signed 32-bit representative of `x mod 2^32`. The original result word is

```text
 floor(S(W(B,8)  - W(B,0)) / 32)
+floor(S(W(A,0)  - W(A,4)) / 32)
+16 * (floor(S(W(A,12) - W(B,12)) / 4) - 1)
```

The result is reduced modulo `2^32`. Floors for negative values follow the original arithmetic shifts. A native call via `0x63d9c144` supplies scale 16 by unsigned division of 512 by 32. The experiment executes the original fixed division path, checks those operands and the native scale return, and checks the calculation’s result and restored stack and callee-saved registers at the original return. The routine reads six words, in order `B+8`, `B+0`, `A+0`, `A+4`, `A+12`, `B+12`. Only the native stack frame is writable.

The oracle spans 59,940 native returns per extraction. That comprises 29,160 direct distinct-record calls, 29,160 adapter calls and 1,620 calls with both pointers equal. The Cartesian fixtures sample signed endpoints, negative and positive shift boundaries, zero and unsigned storage rollover. They also exercise wrap of the sum. Word values are opaque numerical fields in private records. E1923 supplies the report context, and the report formatting, collectors, selected subjects and other DRT formats are outside this replay.

The sole transfer is S9R `0x63dae1fa` from UNMAPPED to SPEC_READY. Membership confirms no earlier function grade in `ffd8e757` or `9c9d6aac`. E1923 covers three of the four DRT formats. This arithmetic result supplies no tag transfer.

## Reproduction

Use the ILCE-6400 v2.00 ORIL stock image at `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use the corrected image-matched SQLite index described in E1923, observed SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`. Run from the repository root with Python, Unicorn 2.1.4 and Capstone 5.0.7. Keep Python assertions enabled.

```sh
python -B verify.py "$ORIL_IMAGE" > receipt.json
python -B verify.py "$SECOND_ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B membership.py "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two independent stock receipts match byte for byte, with SHA-256 `394cc0af73e08a5c46888a3d956a8caf2cd1c7ff3b3b0afe003d5745642035e4`. Their fixture and result transcript hashes to `d7b7bb5b31139cb8c17984dba0a586dd3d785534eb65879ba16874d51137c00b`.

### verify.py

```python
"""Replay the original DRT count calculation on private aligned records."""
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
ENTRY, ADAPTER, SCALE = 0x63dae1fa, 0x63dae226, 0x63d9c144
CODE = ((ENTRY,0x63dae232),(SCALE,0x63d9c14a),(0x63d9bd26,0x63d9bd3a),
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
        entry,p,q=ENTRY,FIRST,SECOND
    elif topology=="adapter":
        entry,p,q=ADAPTER,FIRST+0x18,FIRST+8
    else:
        assert topology=="same-address" and (a,e)==(c,f)
        entry,p,q=ENTRY,FIRST,FIRST
    values=((p,a),(p+4,b),(p+12,e),(q,c),(q+8,d),(q+12,f))
    for addr,value in values:
        record=bytearray(4)
        pack_into("<I",record,0,value%MOD)
        cpu.mem_write(addr,bytes(record))
    args=(FIRST if entry==ADAPTER else p,q,0x22222222,0x33333333,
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
        if pc==0x63dae204:
            assert cpu.reg_read(REG[0])==16

    def memory(_,kind,addr,n,value,__):
        if SP-24<=addr<addr+n<=SP:
            return
        assert kind==u.UC_MEM_READ and n==4 and addr in dict(values),hex(addr)
        reads.append(addr)

    cpu.hook_add(u.UC_HOOK_CODE,instruction)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    cpu.emu_start(entry|1,RETURN,count=80)
    got=cpu.reg_read(REG[0])
    assert cpu.reg_read(arm.UC_ARM_REG_PC)==RETURN and got==expected,(fixture,got,expected)
    assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(cpu.reg_read(reg) for reg in REG[4:12])==args[4:12]
    assert pcs[-1]==0x63dae224 and pcs.count(0x635d9b28)==1 and pcs.count(ENTRY)==1
    assert reads==[q+8,q,p,p+4,p+12,q+12],reads
    return got,reads,pcs


def verify(image):
    edges=(-2147483648,-2147483647,-33,-32,-31,-5,-4,-3,-1,0,1,3,4,5,31,32,33,2147483647)
    anchors=(0,1,0x7fffffff,0x80000000,0xffffffff)
    counts={}
    digest=sha256()
    for topology in ("separate","adapter","same-address"):
        count=0
        cases=product(edges,edges,edges,anchors) if topology!="same-address" else product(edges,edges,(0,),anchors)
        for x,y,z,base in cases:
            fixture=(base,base-x,base,base+y,base,base-z)
            result=replay(image,fixture,topology)
            count+=1
            digest.update(json.dumps((topology,fixture,result),separators=(",",":")).encode())
        counts[topology]=count
    return {"image_sha256":SHA,"native_returns":sum(counts.values()),
            "topologies":counts,"transcript_sha256":digest.hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check pinned canonical ownership and prior count credit for the DRT arithmetic."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ADAPTER, BASE, ENTRY, SCALE, SHA, stock

REPORTER, CALLER = 0x63b23884, 0x63daf4ea
BASELINES = ("ffd8e757","9c9d6aac")


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(site):
        i,=cs.disasm(image[site-BASE:site-BASE+4],site,count=1)
        return i.mnemonic,i.op_str

    for site,name,target in ((0x63daf500,"bl",ENTRY),(0x63b238e0,"bl",ADAPTER),
                             (0x63dae22e,"b.w",ENTRY),(0x63dae200,"bl",SCALE),
                             (0x63d9c146,"b.w",0x63d9bd26),(0x63d9bd34,"bl",0x635d9b28)):
        assert op(site)==(name,f"#{target:#x}"),(site,op(site))
    assert op(0x63daf4f8)==("mov","r0, r1")
    assert op(0x63daf4fa)==("mov","r1, r5")
    assert op(0x63b238de)==("mov","r0, r5")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (56,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",
                          (ENTRY,)).fetchall()==[(0x63daf500,CALLER,"bl")]
        assert (0x63b238e0,REPORTER,"bl") in db.execute(
            "SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(ADAPTER,)).fetchall()
        assert db.execute("SELECT size FROM function WHERE va IN (?,?) ORDER BY va",
                          (REPORTER,CALLER)).fetchall()==[(146,),(586,)]
        assert not db.execute("SELECT va FROM function WHERE va=?",(ADAPTER,)).fetchall()

    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,lines.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        found=subprocess.check_output(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs"],text=True)
        assert found.splitlines()==[f"{ref}:docs/evidence/1923-avcam-face-count-and-proxy-report-fields.md"],found
    return {"image_sha256":SHA,"va":hex(ENTRY),"index_size":56,"domain":"9R",
            "caller":hex(CALLER),"call_site":"0x63daf500",
            "prior_document":"E1923","prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or BASELINES),indent=2))
```
