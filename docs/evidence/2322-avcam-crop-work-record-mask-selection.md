# E2322 — Crop work-record mask selection

The original 44-byte S9R entry `0x63cbe632` has one original incoming BL at `0x63cbc040` in the 444-byte crop preparation owner `0x63cbbfa0`. E1957 independently identifies that owner through its direct call to the paired crop record transfer at `0x63cbc0a8`. This study verifies the separate earlier work-mask routine through its native return.

The first register argument points to a private crop object whose word at +4 points to the aligned work record. The second register argument is tested as a full word. Zero selects five values `(1, 1, 0, 0, 1)`; any nonzero word selects `(1, 1, 1, 1, 1)`. The original packer shifts them by 0, 1, 2, 3 and 4, respectively, then adds them. It writes exactly one word at work +0x1c4, either 0x13 or 0x1f. Native r0 returns the same work pointer. The evidence does not assign optical meaning to individual fields.

Two separate original caller windows establish where the second input comes from and which object receives the result. The first begins at `0x63cbbfe8`, reads the caller record's unsigned byte at +0x71 and XORs its low bit in r5. It stops at `0x63cbbff0`. The second begins at `0x63cbc03c`, where the original code loads the crop object from caller record +0xc, takes r1 from the previously measured r5, calls the exact helper and stops at `0x63cbc044`. The replay does not execute the intervening caller operations or claim a native return from the 444-byte owner. Both the normal 0/1 choice and direct numeric controls with higher bits are distinguished.

Each stock extraction produces 24 complete helper returns and 10 paired original caller-window cases. The oracle verifies both native packing argument lists, access widths and exact non-stack read order, the single work store, unchanged surrounding bytes, restored SP, preserved registers, and the original result. The disjoint private numerical fixtures establish no subsequent image or hardware response.

Only `0x63cbe632` advances from UNMAPPED to SPEC_READY. E1950 and E1957 mention the same address solely as an exclusive execution bound for a preceding record transfer. Membership verifies that history and checks both frozen baselines for competing credit. Neither of the two native callees has an exact denominator row.

## Reproduction

Save both Python fences together in `PACKET`. From the repository root, use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. Each independent ILCE-6400 v2.00 extraction supplies a 16,674,456-byte ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f be47574b
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f be47574b
```

The matching 213-byte receipts have SHA-256 `22d79cd519a51b1175c2c7771db74d8c499994f1bb5609379d0ae7f257d2d223`.

### verify.py

```python
"""Verify the original crop work mask and two immediate caller windows."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,GET,PACK=0x63cbe632,0x63cbe090,0x63cbe4fc
OWNER,FLAG,FLAG_STOP,CONSUME,CONSUME_STOP=0x63cbbfa0,0x63cbbfe8,0x63cbbff0,0x63cbc03c,0x63cbc044
ROOT,OBJ,WORK,STACK,END=(0x21000000+i*4096 for i in range(5))
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
RANGES=((ENTRY,ENTRY+44),(GET,GET+4),(PACK,PACK+26),(FLAG,FLAG_STOP),(CONSUME,CONSUME_STOP))


def stock(path):
    assert __debug__
    raw=Path(path).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def verify(raw):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({pc&~4095 for low,high in RANGES for pc in (low,high-1)}):
        vm.mem_map(page,4096,5)
        vm.mem_write(page,raw[page-BASE:page-BASE+4096])
    for page in (ROOT,OBJ,WORK,STACK):
        vm.mem_map(page,4096,3 if page in (STACK,WORK) else 1)
    reads,writes,calls=[],[],[]
    digest=sha256()

    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in RANGES),hex(pc)
        if pc==ENTRY:
            calls.append((pc,cpu.reg_read(REG[0]),cpu.reg_read(REG[1])))
        if pc==PACK:
            frame=cpu.reg_read(arm.UC_ARM_REG_SP)
            args=tuple(cpu.reg_read(reg) for reg in REG[:4])
            calls.append((pc,args,bytes(cpu.mem_read(frame,8)).hex()))

    def memory(cpu,kind,addr,n,value,_):
        if SP-32<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert (addr,n)==(WORK+0x1c4,4)
            writes.append((addr,n,value&0xffffffff))
        else:
            reads.append((addr,n))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    def run(start,stop,regs):
        values=[regs.get(i,0x33000000+i) for i in range(13)]
        for register,value in zip(REG,values,strict=True):
            vm.reg_write(register,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.mem_write(STACK,b"\x90"*4096)
        for seq in (calls,reads,writes):
            seq.clear()
        vm.emu_start(start|1,stop,count=240)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.mem_read(STACK,SP-32-STACK)==b"\x90"*(SP-32-STACK)
        assert vm.mem_read(SP,STACK+4096-SP)==b"\x90"*(STACK+4096-SP)
        assert [vm.reg_read(r) for r in REG[4:12] if start!=FLAG or r!=REG[5]]==[
            values[i] for i in range(4,12) if start!=FLAG or i!=5]
        return vm.reg_read(REG[5]) if start==FLAG else vm.reg_read(REG[0])

    descriptor=bytearray(b"\x6d"*4096)
    pack_into("<I",descriptor,4,WORK)
    vm.mem_write(OBJ,bytes(descriptor))
    direct=callers=0

    def experiment(start,stop,argument,seed):
        old=bytearray(bytes([seed])*4096)
        vm.mem_write(WORK,bytes(old))
        inputs=(1,1,int(bool(argument)),int(bool(argument)),1)
        expected=sum(value*(2**i) for i,value in enumerate(inputs))
        regs={0:OBJ,1:argument} if start==ENTRY else {4:ROOT,5:argument}
        assert run(start,stop,regs)==WORK
        assert reads==([(ROOT+0xc,4)] if start==CONSUME else [])+[(OBJ+4,4)]
        assert calls==[(ENTRY,OBJ,argument),(PACK,(WORK,*inputs[:3]),pack("<2I",*inputs[3:]).hex())]
        assert writes==[(WORK+0x1c4,4,expected)]
        pack_into("<I",old,0x1c4,expected)
        assert vm.mem_read(WORK,4096)==old and vm.mem_read(OBJ,4096)==descriptor
        digest.update(repr((start,argument,seed,calls,reads,writes)).encode())

    for argument,seed in product((0,1,2,255,256,65536,0x80000000,0xffffffff),(0x38,0x81,0xcc)):
        experiment(ENTRY,END,argument,seed)
        direct+=1
    for flag,seed in product((0,1,2,0x80,0xff),(0x27,0xb1)):
        root_record=bytearray(b"\x17"*4096)
        pack_into("<I",root_record,0xc,OBJ)
        root_record[0x71]=flag
        vm.mem_write(ROOT,bytes(root_record))
        argument=run(FLAG,FLAG_STOP,{4:ROOT})
        assert argument==flag^1 and reads==[(ROOT+0x71,1)] and not calls and not writes
        experiment(CONSUME,CONSUME_STOP,argument,seed)
        assert vm.mem_read(ROOT,4096)==root_record
        callers+=1

    return dict(image=SHA,direct_returns=direct,paired_caller_windows=callers,
                trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check the unique stock crop work-mask entry and historical mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, ENTRY, OWNER, GET, PACK, FLAG, CONSUME, stock

REFS=("edd7be1f","be47574b")
EARLIER={
    "docs/evidence/1950-avcam-crop-arguments-and-record-copies.md":
        "code = ((COPY_BEGIN, 0x63cbe632),)",
    "docs/evidence/1957-avcam-paired-crop-record-transfer.md":
        "(0x63cbe5f0,0x63cbe632)",
}


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    assert op(FLAG)==("ldrb.w","r5, [r4, #0x71]")
    assert op(FLAG+4)==("eor","r5, r5, #1")
    assert op(CONSUME)==("ldr","r0, [r4, #0xc]")
    assert op(CONSUME+2)==("mov","r1, r5")
    assert op(CONSUME+4)==("bl",f"#{ENTRY:#x}")
    edges=((0x63cbe63a,GET,"bl"),(0x63cbe64a,GET,"bl"),(0x63cbe658,PACK,"bl"))
    assert all(op(pc)==(kind,f"#{target:#x}") for pc,target,kind in edges)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domain=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domain.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (44,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (CONSUME+4,OWNER,"bl")]
        assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",
                          (ENTRY,)).fetchall()==list(edges)
        assert db.execute("select caller_va,callee_va from call_edge where site_va=0x63cbc0a8").fetchall()==[
            (OWNER,0x63cbebfa)]
        assert db.execute("select count(*) from function where va in (?,?)",(GET,PACK)).fetchone()==(0,)
    checked=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in ("leaf-functions","setting-functions"):
            data=git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in data.splitlines())
        hits=git("grep","-il",f"{ENTRY:x}",commit,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        assert {line.split(":",1)[1] for line in hits.splitlines()}==EARLIER.keys()
        for path,witness in EARLIER.items():
            lines=[line for line in git("show",f"{commit}:{path}").splitlines()
                   if f"{ENTRY:x}" in line.lower()]
            assert lines and all(f", 0x{ENTRY:x})" in line or f",0x{ENTRY:x})" in line for line in lines)
            assert any(witness in line for line in lines)
        checked.append(commit)
    return dict(image=SHA,entry=hex(ENTRY),indexed_bytes=44,caller=hex(OWNER),refs=checked)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
