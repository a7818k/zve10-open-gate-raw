# E2218 — Local recording-frame geometry row copy

E1989 established the original 60-byte frame geometry bank at `0x64359a08`. E2154 ran separate writer and report windows against that bank. Before the known reporter in the same original owner `0x6392add4`, the original argument slice at `0x6392b634` resolves the same bank base and selects `base + 60 × r5`. At `0x6392b646` it passes the selected row in r1, and a private object at SP+0x584 in r0, to the exact 34-byte S9R function `0x63d867d0`. Original calls from `0x638e645c` and `0x63c22462` also target this entry. E0602 mentions the former call as surrounding evidence and gives the child no grade.

The original child copies all 60 bytes from the aligned row to object +0x14, using three groups of four words and a final group of three. It issues the reads and writes in address order within each group. The saved geometry values at row +0x14/+0x16 and +0x20/+0x22 therefore survive unmodified at the corresponding object offsets. The verifier fills every byte independently and gives those four halfwords separate patterns, including high unsigned values. The original leaves the last three words in r0–r2 at return. That is a register observation without an inferred high-level return type.

The verifier calls the original child directly and enters the original parent argument slice independently. The latter uses selectors 0, 1 and 2, with distinct rows. It runs the authentic child call and stops at the real return address `0x6392b64a` before that instruction runs. Both routes verify exact ordered word accesses, the complete destination page outside the private child save area, unchanged sources, stack canaries and restored SP and callee-saved registers. The pages are private fixtures. The native argument slice verifies this bank consumer independently of any higher-level frame object preparation.

The original report owner still has a prior call at `0x6392bb58` and a later report at `0x6392bbfe`, as identified in E2154. This study does not cross either boundary or claim a continuous producer-to-report path. `PROXYPin` and `RECPin` retain DECOMPILED. The one exact numerical record copy qualifies for UNMAPPED → SPEC_READY.

## Reproduction

Use Python with assertions enabled, Capstone, Unicorn and the corrected 58,144-row index. Both independent ILCE-6400 2.00 images are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts together in `PACKET` and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both stock copies reproduce 96 direct returns and 96 original-parent child returns. The matching receipt SHA-256 is `7354189fb07e3cacabacfa1e585266423704580b224032c3b6aa02f2b0118e05`. Membership defaults to `ed4af0c6`. Both stock copies also pass with explicit `ed4af0c6 726e4bd3` following the index.

### verify.py

```python
"""Verify the original 60-byte photo geometry copy and same-bank caller."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,OWNER,PREFIX,CALL,STOP=0x63d867d0,0x6392add4,0x6392b634,0x6392b646,0x6392b64a
BANK,LITERAL=0x64359a08,0x6392ba48
OBJ,SRC,STACK,RET=range(0x16200000,0x16600000,0x100000)
SP=STACK+0x400
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRY,ENTRY+34),(PREFIX,STOP))


def stock(path):
    data=Path(path).read_bytes()
    assert len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for lo,hi in CODE:
        vm.mem_map(lo&~4095,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    vm.mem_write(LITERAL,image[LITERAL-BASE:LITERAL-BASE+4])
    vm.mem_map(BANK&~4095,4096,u.UC_PROT_READ)
    for address,perms in ((OBJ,3),(SRC,1),(STACK,3)):
        vm.mem_map(address,4096,perms)
    moves=[]
    calls=[]
    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==ENTRY:
            calls.append((cpu.reg_read(R[0]),cpu.reg_read(R[1]),cpu.reg_read(arm.UC_ARM_REG_LR)))
    def memory(_,kind,adr,n,value,data):
        if sp-20<=adr<adr+n<=sp:
            return
        assert n==4,(hex(adr),n)
        moves.append((kind,adr,value&0xffffffff if kind==u.UC_MEM_WRITE else 0))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    seed=tuple(0x8c5a0000+i for i in range(13))
    canary=b"\xa9"*4096
    digest=sha256()
    totals={"direct":0,"original_caller":0}
    for start,selector,pattern,placement in product((ENTRY,PREFIX),range(3),range(8),range(4)):
        sp=SP+8*placement
        bank=bytearray(canary)
        rows=[]
        for row in range(3):
            rec=bytearray((selector*7+row*53+pattern*29+i*17)&255 for i in range(60))
            for offset,value in ((0x14,640+10*pattern+row),(0x16,480+10*pattern+row),
                                 (0x20,0xffff-17*pattern-row),(0x22,0x8000+3*pattern+row)):
                pack_into("<H",rec,offset,value)
            rows.append(bytes(rec))
            off=BANK%4096+60*row
            bank[off:off+60]=rec
        vm.mem_write(BANK&~4095,bytes(bank))
        rec=rows[selector]
        source=SRC+4*placement if start==ENTRY else BANK+60*selector
        target=OBJ+4*placement if start==ENTRY else sp+0x584
        end=RET if start==ENTRY else STOP
        vm.mem_write(SRC,canary)
        if start==ENTRY:
            vm.mem_write(source,rec)
        vm.mem_write(OBJ,canary)
        vm.mem_write(STACK,canary)
        saved=list(seed[4:12])
        if start==PREFIX:
            saved[1]=selector
        for reg,value in zip(R,seed,strict=True):
            vm.reg_write(reg,value)
        for reg,value in zip(R[4:12],saved,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(R[0],target)
        vm.reg_write(R[1],source)
        vm.reg_write(arm.UC_ARM_REG_SP,sp)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear()
        moves.clear()
        vm.emu_start(start|1,end,count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==end and vm.reg_read(arm.UC_ARM_REG_SP)==sp
        assert tuple(vm.reg_read(reg) for reg in R[4:12])==tuple(saved)
        assert tuple(vm.reg_read(reg) for reg in R[:3])==unpack("<3I",rec[48:])
        assert calls==[(target,source,end|1)]
        words=unpack("<15I",rec)
        expected=[(u.UC_MEM_READ,LITERAL,0)] if start==PREFIX else []
        for begin,size in ((0,4),(4,4),(8,4),(12,3)):
            expected.extend((u.UC_MEM_READ,source+4*i,0) for i in range(begin,begin+size))
            expected.extend((u.UC_MEM_WRITE,target+0x14+4*i,words[i]) for i in range(begin,begin+size))
        assert moves==expected,(start,moves,expected)
        dst_page=target&~4095
        offset=target%4096+0x14
        found=bytes(vm.mem_read(dst_page,4096))
        reference=canary[:offset]+rec+canary[offset+60:]
        if start==ENTRY:
            assert found==reference
            assert bytes(vm.mem_read(STACK,sp-20-STACK))==canary[:sp-20-STACK]
            assert bytes(vm.mem_read(sp,4096-sp%4096))==canary[sp%4096:]
        else:
            assert found[:sp-20-STACK]==reference[:sp-20-STACK]
            assert found[sp-STACK:]==reference[sp-STACK:]
            assert bytes(vm.mem_read(OBJ,4096))==canary
        assert bytes(vm.mem_read(BANK&~4095,4096))==bank
        assert bytes(vm.mem_read(source,60))==rec
        totals["direct" if start==ENTRY else "original_caller"]+=1
        digest.update(repr((start,selector,pattern,placement,calls,moves)).encode())
    return dict(image_sha256=SHA,returns=totals,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    assert __debug__
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check original geometry bank identity and one exact copy owner."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BANK, BASE, CALL, ENTRY, LITERAL, OWNER, PREFIX, SHA, STOP, stock

CALLS=((0x638e6570,0x638e645c),(CALL,OWNER),(0x63c22478,0x63c22462))
PRIOR="docs/evidence/0602-av-cam-stage-encode-jpeg-main-yc.md"


def check(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return insn.mnemonic,insn.op_str
    word=lambda pc:unpack_from("<I",image,pc-BASE)[0]
    assert 0x6392b642+word(LITERAL)==BANK
    assert 0x6392bbbc+4+word(0x6392bedc)==BANK
    assert 0x6392bba0+word(0x6392bed4)==BANK
    anchors={
        PREFIX:("ldr.w","r3, [pc, #0x410]"),0x6392b638:("movs","r1, #0x3c"),
        0x6392b63a:("add.w","r0, sp, #0x580"),0x6392b63e:("add","r3, pc"),
        0x6392b640:("adds","r0, #4"),0x6392b642:("mla","r1, r1, r5, r3"),
        STOP:("add.w","r1, sp, #0x580"),
        0x6392bb9c:("add","r0, pc"),0x6392bbbc:("add","r0, pc"),
        0x6392bbba:("ldr","r0, [pc, #0x320]"),
    }
    assert all(op(pc)==want for pc,want in anchors.items())
    assert all(op(site)==("bl",f"#{ENTRY:#x}") for site,_ in CALLS)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (34,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(site,caller,"bl") for site,caller in CALLS]
    refs=refs or ("ed4af0c6",)
    for ref in refs:
        for domain,tag in (("S2A_mode_sequencer","RECPin"),("S9R_residue","PROXYPin")):
            shard=f"docs/avcam-map/shards/{domain}.json"
            content=subprocess.check_output(["git","show",f"{ref}:{shard}"],text=True)
            row,=[item for item in json.loads(content)["items"]["tags"] if item["tag"]==tag]
            assert (row["strings"],row["state"])==(1,"DECOMPILED")
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0)!=ENTRY for r in map(json.loads,raw.splitlines()))
        hit=subprocess.check_output(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                                     "docs/map/sources","docs/avcam-map/shards"],text=True)
        assert hit.splitlines()==[f"{ref}:{PRIOR}"]
        previous=subprocess.check_output(["git","show",f"{ref}:{PRIOR}"],text=True)
        assert "followed by `0x63d867d0` / `0x63d8708e`" in previous
    print(json.dumps(dict(image=SHA,shard="S9R",entry=hex(ENTRY),index_size=34,
                          source_bank=hex(BANK),incoming_bl=len(CALLS),refs=refs)))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```
