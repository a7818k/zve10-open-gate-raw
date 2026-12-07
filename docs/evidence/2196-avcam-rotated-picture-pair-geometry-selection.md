# E2196 — Rotated picture-pair geometry selection

The documented E1894 original rotated-pair parent `0x63c6eee8` prepares two stack rectangle records using E1890's original converter, then calls `0x63c6e654` at `0x63c6ef26`. E1894 stopped before that call and credits the containing parent. The parent consumes the new helper's Boolean as a method selection. A zero branches toward the alternate method at `0x63c6ef96`. Neither downstream method executes in this study.

The actual 66-byte numerical body returns through one of three original stack restores. The corrected index assigns a distinct 140-byte S9R row to its exact entry, with unrelated adjacent instructions after those returns. Entry r1 is a link whose word +4 points to a reference record. Entry r2 and r3 are local rectangle records A and B. The original reads six ordered unsigned comparisons, returns zero at the first false comparison and returns one if all are true.

| Order | Unsigned halfword comparison |
| --- | --- |
| 1 | A+4 ≥ A+0x14 |
| 2 | A+6 ≥ A+0x16 |
| 3 | B+4 ≥ B+0x14 |
| 4 | B+6 ≥ B+0x16 |
| 5 | Reference+0x58 ≥ B+0x14 |
| 6 | Reference+0x5a ≥ B+0x16 |

The independent oracle checks the Boolean and exact ordered reads for positive halfword fields, including equality, smaller and larger values, and the signed halfword boundary. The runs use separate aligned readable records and a private stack. The original has no child call. Every admitted case checks the genuine return and its epilogue, SP and callee-saved registers, unchanged input pages and stack canaries. The output is a local selection Boolean. The method selected by the parent, pixel processing, and other geometry record fields lie outside the result.

E2196 proposes UNMAPPED → SPEC_READY for the one exact decision entry. It adds no grade for either previously credited parent or rectangle converter.

## Reproduction

Use Unicorn, Capstone and the corrected 58,144-row index with assertions enabled. Both independent packaged ILCE-6400 v2.00 ORIL inputs are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts together under `PACKET` and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both stock extractions reproduce 2,268 native returns with all seven outcomes. The matching receipt SHA-256 is `9d24cffba46ee438aea4668745ef8128217b8fa1c067cd2a7c637216b39f43cc`. Membership defaults to `75337506` and `9dc48fa2`. Optional trailing refs replace those defaults.

### verify.py

```python
"""Replay the stock rotated-pair geometry decision on private rectangle records."""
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
ENTRY, END = 0x63c6e654, 0x63c6e696
OWNER, CALL = 0x63c6eee8, 0x63c6ef26
A, B, LINK, REF, STACK, RET = range(0x15000000,0x15600000,0x100000)
SP = STACK+0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
PAIRS = (
    ((A+4,2),(A+0x14,2)),
    ((A+0x16,2),(A+6,2)),
    ((B+0x14,2),(B+4,2)),
    ((B+0x16,2),(B+6,2)),
    ((LINK+4,4),(REF+0x58,2)),
    ((REF+0x5a,2),),
)


def stock(path):
    image = Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.mem_map(ENTRY&~4095,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(ENTRY,image[ENTRY-BASE:END-BASE])
    for address in (A,B,LINK,REF):
        vm.mem_map(address,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    reads = []
    pcs = []

    def code(_,pc,n,data):
        assert ENTRY<=pc<pc+n<=END,hex(pc)
        pcs.append(pc)

    def memory(_,kind,addr,n,value,data):
        if SP-8<=addr<addr+n<=SP:
            return
        assert kind==u.UC_MEM_READ
        reads.append((addr,n))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    digest = sha256()
    returns = {}
    seed = tuple(0xb3840000+i for i in range(13))
    for bounds,relations in product(((1,15,31,127),(127,255,1023,2047),
                                     (8191,16383,32767,32768),(32768,49152,65534,65535)),
                                    product((-1,0,1),repeat=6)):
        ax,ay,bx,by = bounds
        if any(not 1<=base+rel<=65535 for base,rel in zip((ax,ay,bx,by,bx,by),relations)):
            continue
        candidate = {address:bytearray(b"\xc5"*4096) for address in (A,B,LINK,REF)}
        pack_into("<HH",candidate[A],4,ax+relations[0],ay+relations[1])
        pack_into("<HH",candidate[A],0x14,ax,ay)
        pack_into("<HH",candidate[B],4,bx+relations[2],by+relations[3])
        pack_into("<HH",candidate[B],0x14,bx,by)
        pack_into("<I",candidate[LINK],4,REF)
        pack_into("<HH",candidate[REF],0x58,bx+relations[4],by+relations[5])
        for address,page in candidate.items():
            vm.mem_write(address,bytes(page))
        vm.mem_write(STACK,b"\x51"*4096)
        for register,value in zip(R,seed,strict=True):
            vm.reg_write(register,value)
        for register,value in zip(R[:4],(0x61821916 if ax&1 else 0,LINK,A,B),strict=True):
            vm.reg_write(register,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        reads.clear()
        pcs.clear()
        vm.emu_start(ENTRY|1,RET,count=80)
        rejected=next((i for i,rel in enumerate(relations) if rel<0),None)
        result=vm.reg_read(R[0])
        assert result==int(rejected is None)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(reg) for reg in R[4:12])==seed[4:12]
        assert pcs[-1]==(0x63c6e690 if rejected is not None and rejected<4 else
                         0x63c6e694 if rejected==4 else 0x63c6e68c)
        expected_reads = [access for pair in PAIRS[:6 if rejected is None else rejected+1] for access in pair]
        assert reads==expected_reads,(bounds,relations,reads)
        assert all(bytes(vm.mem_read(addr,4096))==page for addr,page in candidate.items())
        assert bytes(vm.mem_read(STACK,0x7f8))==b"\x51"*0x7f8
        assert bytes(vm.mem_read(SP,0x800))==b"\x51"*0x800
        outcome="eligible" if rejected is None else f"first_smaller_{rejected+1}"
        returns[outcome]=returns.get(outcome,0)+1
        digest.update(json.dumps((bounds,relations,result,reads,pcs),separators=(",",":")).encode())
    assert len(returns)==7
    return {"image_sha256":SHA,"cases":sum(returns.values()),"paths":returns,"transcript_sha256":digest.hexdigest()}


if __name__=="__main__":
    assert __debug__
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Verify exact S9R membership and the original rotated rectangle caller."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CALL, ENTRY, OWNER, SHA, stock

PRIOR = "docs/evidence/1894-avcam-rotated-pair-and-strip-geometry.md"


def check(path, index, *refs):
    image = stock(path)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(va):
        insn, = decoder.disasm(image[va-BASE:va-BASE+4],va,count=1)
        return insn.mnemonic,insn.op_str

    for pc,want in {
        0x63c6ef0e:("bl","#0x63c6ee80"),
        0x63c6ef1a:("bl","#0x63c6ee80"),
        0x63c6ef22:("add","r2, sp, #0x28"),
        0x63c6ef24:("mov","r3, r7"),
        CALL:("bl",f"#{ENTRY:#x}"),
        0x63c6ef2a:("cmp","r0, #0"),
        0x63c6ef2c:("beq","#0x63c6ef92"),
        0x63c6ef96:("bl","#0x636c6fd0"),
    }.items():
        assert op(pc)==want,(hex(pc),op(pc),want)

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144 and sig["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (140,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()==[
            (CALL,OWNER,"bl")]
    refs=refs or ("75337506","9dc48fa2")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,data.splitlines()))
        hit=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence","docs/avcam-map/shards",
                            "docs/map/sources"],capture_output=True,text=True)
        assert hit.returncode==0 and not hit.stderr and hit.stdout.splitlines()==[f"{ref}:{PRIOR}"]
        previous=subprocess.check_output(["git","show",f"{ref}:{PRIOR}"],text=True)
        assert "(0x63C6EF26, 0x63C6EEE8, 0x63C6E654)" in previous and "At exclusive stop `0x63c6ef26`" in previous
    print(json.dumps(dict(entry=hex(ENTRY),index_size=140,owner=hex(OWNER),site=hex(CALL),shard="S9R",
                          refs=refs),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```
