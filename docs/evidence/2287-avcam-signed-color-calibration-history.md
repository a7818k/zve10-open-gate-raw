# E2287 — Signed color calibration history and halfword rounding

The corrected 58,144-function index identifies the 208-byte S9R entry at `0x63d908f8`. Its two direct callers are `0x63ae2d4c` and `0x63ae2d72` inside the color calibration owner `0x63ae2b24`, already identified by E2166, E2185, E2200 and E2206. The first site sign-extends the low halfword before the call. The second loads a signed halfword from the caller record at +0x1c. Both call with count four. Both then read back the new head through the original signed Q16 conversion at `0x63ad682c`. E2283 covers a different unsigned updater at `0x63d90852`.

The signed routine shifts the first three prior words one slot toward the tail and inserts the signed sample shifted left by 16 at slot zero. It accumulates unsigned byte weights into a byte-width total and computes signed 64-bit products and sum `S = Σ(word × weight)` over the shifted array. For tested positive weight totals `W` below 256, the new head is `trunc((S + sign_adjustment)/W)`, where the adjustment is `−floor(W/2)` for a negative sum and `+floor(W/2)` otherwise. Truncation is toward zero. A zero weight total leaves the inserted sample at the head and skips the divide. The final pop restores SP and r4–r11. Its r0–r3 expose the saved scratch words from the last term in the measured four-slot path, including that term's byte weight in r0. The caller reads the updated record.

The two local caller windows start at their respective original BLs with prepared signed samples, history records and byte weights. They execute the signed updater, then the original read of the first Q16 word and its conversion to signed halfword. For the tested representable values the conversion adds 32768 to a nonnegative word, subtracts 32768 from a negative word and truncates the division by 65536 toward zero. The first window stops at `0x63ae2d5e` with the converted result in r0. The second stops at `0x63ae2d88` after the original caller writes the second output halfword. Earlier photographic source selection and the enclosing owner's return remain untested.

Both stock extractions reproduce 256 direct native returns and 256 caller windows. Signed positive, negative and zero results, an all-zero weight vector, explicit half ties and non-tie signed values are tested. The verifier checks exact divider operands, the ordered history updates, the caller's destination store, all other private bytes, stack canaries and restored registers on direct returns. Weight sums beyond 255, other slot counts, and physical calibration effects stay outside the tested contract.

The signed function advances UNMAPPED → DECOMPILED for the observed four-slot caller configuration. E2283's grades remain separate. The unindexed conversion and store routines, the enclosing color owner and the nearby unverified caller attribution for `0x63d906d4` receive no credit.

## Reproduction

Save the two Python blocks together in `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Both independent ILCE-6400 v2.00 ORIL extractions have 16,674,456 bytes at base `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf c4b9d72e
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf c4b9d72e
```

Both receipts hash to `3ed3d5f3a3c68d370a54be0094236b1f6c3066bbc801e450f32bf680a1567d55`. Membership defaults to `b0716cbf`, `c4b9d72e` and `f378be83`. Optional trailing revisions select other pre-credit baselines.

### verify.py

```python
"""Verify the signed calibration history update and both native rounding sites."""
from hashlib import sha256
from pathlib import Path
from struct import pack,pack_into
import json
import random
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
HISTORY,ROUND,DIV=0x63d908f8,0x63ad682c,0x63ac40c8
SITES=((0x63ae2d4c,0x63ae2d5e),(0x63ae2d72,0x63ae2d88))
DATA,STACK,RET=0x22800000,0x22801000,0x22802000
SP=STACK+0x800
MASK=0xffffffff
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((0x63d908f0,0x63d909b2),(ROUND,0x63ad685a),(DIV,0x63ac40fe),
      (0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510),(0x635d9b28,0x635da022),*SITES)


def stock(path):
    b=Path(path).read_bytes()
    assert __debug__ and len(b)==16_674_456 and sha256(b).hexdigest()==SHA
    assert b[0x63ad685c-BASE:0x63ad6860-BASE]==pack("<i",-32768)
    return b


def trunc(n,d):
    return n//d if n>=0 else -((-n)//d)


class Replay:
    def __init__(self,image):
        vm=self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        pages={p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}
        for page in pages:
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (DATA,STACK):
            vm.mem_map(page,4096)
        vm.mem_map(RET,4096,u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.step)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def step(self,vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc==DIV:
            self.divides.append(tuple(vm.reg_read(r) for r in R[:4]))

    def access(self,_,kind,addr,size,value,__):
        if SP-0x180<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            self.reads.append((addr,size))
            assert (addr,size) in self.allow_read,(hex(addr),size)
        else:
            self.writes.append((addr,size,value&((1<<(size*8))-1)))
            assert (addr,size) in self.allow_write,(hex(addr),size)

    def run(self,entry,stop,record,args,reads,writes,return_words=None):
        self.divides,self.reads,self.writes=[],[],[]
        self.allow_read,self.allow_write=set(reads),{w[:2] for w in writes}
        vm=self.vm
        vm.mem_write(DATA,bytes(record))
        vm.mem_write(STACK,b"\xa5"*4096)
        seeds=[0xbee71100+i for i in range(13)]
        for j,v in args.items():
            seeds[j]=v&MASK
        for r,v in zip(R,seeds,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.emu_start(entry|1,stop,count=2500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        if entry==HISTORY:
            assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
            assert tuple(vm.reg_read(r) for r in R[:4])==return_words
        assert self.reads==reads,(hex(entry),self.reads,reads)
        assert self.writes==writes,(hex(entry),self.writes,writes)
        expected=bytearray(record)
        for address,width,value in writes:
            expected[address-DATA:address-DATA+width]=value.to_bytes(width,"little")
        assert bytes(vm.mem_read(DATA,4096))==expected
        assert vm.mem_read(STACK,0x680)==b"\xa5"*0x680 and vm.mem_read(SP,0x800)==b"\xa5"*0x800
        return vm.reg_read(R[0])


def verify(image):
    vm=Replay(image)
    rng=random.Random(2287)
    digest=sha256()
    counts={"direct_returns":0,"caller_windows":0,"negative":0,"positive":0,"zero":0,"zero_weight":0}
    for i in range(128):
        sample=rng.randrange(-2048,2048)
        old=[rng.randrange(-(1<<29),1<<29) for _ in range(4)]
        w=[rng.randrange(64) for _ in range(4)]
        if i<6:
            sample,head,w=((0,1,[1,1,0,0]),(0,-1,[1,1,0,0]),
                           (0,65536,[1,1,0,0]),(0,-65536,[1,1,0,0]),
                           (-31,0,[0,0,0,0]),(0,0,[1,1,0,0]))[i]
            old[0]=head
        total=sum(w)
        assert 0<=total<=255
        staged=[sample<<16,*old[:3]]
        raw=sum(x*y for x,y in zip(staged,w,strict=True))
        numerator=raw+((-1 if raw<0 else 1)*(total//2))
        value=trunc(numerator,total) if total else staged[0]
        rounded=trunc(value+(-32768 if value<0 else 32768),65536)
        counts["negative" if value<0 else "positive" if value>0 else "zero"]+=1
        counts["zero_weight"]+=int(total==0)
        for number,(site,stop) in enumerate(SITES):
            ctx,bank,out,wptr=DATA,DATA+0x100,DATA+0x200,DATA+0x240
            buf=bank+0x20+0x10*number
            record=bytearray(b"\xa5"*4096)
            pack_into("<I",record,0x20,bank)
            pack_into("<I",record,0x14,out)
            pack_into("<4i",record,buf-DATA,*old)
            pack_into("<4B",record,wptr-DATA,*w)
            writes=[(buf+4*j,4,staged[j]&MASK) for j in (3,2,1,0)]
            if total:
                writes.append((buf,4,value&MASK))
            reads=[(buf+4*j,4) for j in (2,1,0)]+[(wptr+j,1) for j in range(4)]
            reads.extend((a,s) for j in range(4) for a,s in ((wptr+j,1),(buf+4*j,4)))
            expected_div=[(numerator&MASK,(numerator>>32)&MASK,total,0)] if total else []
            args={0:sample,1:buf,2:wptr,3:4,4:ctx}
            return_words=(w[3],0,staged[-1]&MASK,MASK if staged[-1]<0 else 0)
            vm.run(HISTORY,RET,record,args,reads,writes,return_words)
            assert vm.divides==expected_div
            counts["direct_returns"]+=1
            used=reads+[(ctx+0x20,4),(ctx+0x14,4),(buf,4)]
            if value<0:
                used.append((0x63ad685c,4))
            stored=writes+([(out+2,2,rounded&0xffff)] if number else [])
            assert vm.run(site,stop,record,args,used,stored)==rounded&MASK
            assert vm.divides==expected_div
            counts["caller_windows"]+=1
            digest.update(pack("<I4ii",site,value,*staged[1:],rounded))
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Confirm the signed history entry and both original photographic calls."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,HISTORY,ROUND,SITES,stock

REFS=("b0716cbf","c4b9d72e","f378be83")
OWNER=0x63ae2b24


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        ins,=dec.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return ins.mnemonic,ins.op_str

    for site,_ in SITES:
        assert op(site)==("bl",f"#{HISTORY:#x}")
    assert op(0x63ae2d42)==("sxth","r0, r0")
    assert op(0x63ae2d6c)==("ldrsh.w","r0, [r1, #0x1c]")
    assert op(0x63d909ae)==("pop.w","{r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, pc}")
    for site in (0x63ae2d5a,0x63ae2d80):
        assert op(site)==("bl",f"#{ROUND:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(HISTORY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(HISTORY,)).fetchall()==[
            (208,"code","prologue")]
        assert db.execute("select va from function where va=?",(ROUND,)).fetchall()==[]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (HISTORY,)).fetchall()==[(site,OWNER,"bl") for site,_ in SITES]
    audited=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for ledger in ("leaf-functions","setting-functions"):
            lines=git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(line)["va"]),0)!=HISTORY for line in lines)
        result=subprocess.run(["git","grep","-in","63d908f8",commit,"--","docs/evidence",
                               "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert result.returncode==1 and not result.stderr and not result.stdout
        audited.append(commit)
    return dict(image=SHA,indexed_bytes=208,entry=hex(HISTORY),owner=hex(OWNER),refs=audited)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
