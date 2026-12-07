# E2264 — Third photographic calibration bank and complete local callback

E2259 reproduced the first two photographic calibration transfers in the original callback, with the third slot absent. This replay runs the actual third transfer whenever its slot is present. The corrected index links the same original photographic caller `0x63bead58` to the exact callback at `0x63dc62ce` by BL at `0x63beae2a`. The original PC-relative pair resolves the source at `0x64451a5e`. An independent consumer at `0x6396a43c` also calls the third selector and transfer. The replay uses typed, initialized private source and destination records with the original callback and helpers executing unchanged.

| Exact S9R entry | Index bytes | Verified local data contract |
| --- | ---: | --- |
| `0x63d422d6` | 32 | Returns slot `context + 0x738 + 12×index` if slot word +4 is nonzero, or returns zero. |
| `0x63cce160` | 1170 | Processes 104 source halfwords into 58 words, sets slot byte +8 to one and returns the slot through its native completion tail. |
| `0x63dc62ce` | 112 | Applies the source gate and native bank selection, invokes all present transfers in order and returns through the original epilogue or third-transfer tail. |

The callback's gate is exact equality of the byte at source +0 with one. Other values bypass all slot reads and return the original source pointer. With the gate enabled, each selection reads context mode byte +0x7c8. Zero selects index 0. A nonzero value selects index 2. The three transfers consume source subrecords at +2, +0x48 and +0x60 respectively. Earlier stores follow the two independent E2259 contracts. If the third slot is absent, the callback returns zero. If it is present, the original callback restores its frame and tail-branches at `0x63dc6338` with the selected slot and source+0x60. The callee returns that slot. The packet tests independent slots and disjoint destination records.

The third transfer widens twelve single unsigned halfwords and packs the other 92 halfwords into 46 little-endian pairs. For an ordinary packed pair the earlier source halfword becomes the low 16 bits. The pairs at source offsets +0x2e/+0x30 and +0x3e/+0x40 reverse this order, relative to the start of the third subrecord. The destination spans `+0x14500` through `+0x145e8` inclusive in four-byte steps, with `+0x145ac` left unchanged. The verifier lists the single-word positions and checks the read order independently of the packing order. The verified original body reaches its tail branch at `0x63cce50e`. Code beyond that branch's instruction and within the 1,170-byte indexed span is outside its body. The original completion helper at `0x63cc4b16` sets slot +8 and returns without changing r0.

Both stock extractions reproduce 2,304 callback returns, including all eight independent presence combinations under the enabled gate and 288 returns through a present third slot. Each extraction also verifies 24 direct third-transfer returns and six direct third-selector returns. Fixtures include the entire unsigned halfword width, alternating and distinct lane values, three mode bytes, four gate bytes and opposite-bank decoys. Direct selectors test bank indices 0, 1 and 2. The oracle checks exact ordered reads, writes and call operands, restored registers, native r0 and SP, and complete private context, source and destination pages.

All three exact starts advance from UNMAPPED to SPEC_READY for these initialized local records. E0601 cites the selector as one photographic consumer dependency. E2259 covered the callback with its third slot absent and assigned credit only to the first two selectors and their transfers. No prior grade is transferred. This packet leaves the source record's broader provenance, physical effects and lane names outside scope.

## Reproduction

Save the two Python fences in `PACKET`. Use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9), and the corrected 58,144-function SQLite index. Each stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership defaults to `1dccd3a9` and `ad540ea5`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching full receipt SHA-256 `971a634d8f3d8848ff4a0cf374e8735ac477d23f6bdda13f70923a7597eef879`.

### verify.py

```python
"""Replay the original calibration bank selectors and all three photographic transfers."""
from collections import Counter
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
CALLBACK,FIRST,SECOND,THIRD=0x63dc62ce,0x63ccdec6,0x63ccde2e,0x63cce160
SELECT_A,SELECT_B,SELECT_C=0x63d422ba,0x63d4229c,0x63d422d6
GET,MODE,SET_READY=0x63cbe090,0x63d40fb4,0x63cc4b16
CONTEXT,SOURCE,STACK,RETURN=(0x10000000+i*4096 for i in range(4))
DEST_A,DEST_B,DEST_C=0x11000000,0x12000000,0x13000000
DESTS=(DEST_A,DEST_B,DEST_C)
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
SLOTS={SELECT_A:0x6a8,SELECT_B:0x684,SELECT_C:0x738}
FIELDS={FIRST:(35,0x1470c,2,DEST_A),SECOND:(12,0x14800,0x48,DEST_B),THIRD:(104,0x14500,0x60,DEST_C)}
SINGLE={2,5,8,11,12,21,35,36,45,50,56,57}
HIGH_READ_FIRST={1,4,7,10,20,34,44,49,55}
SWAPPED_PAIRS={14,18}
CODE=((CALLBACK,0x63dc633e),(THIRD,0x63cce512),(0x63cce0f0,THIRD),
      (0x63cc23c8,0x63cc26d4),
      (FIRST,0x63cce07e),(SECOND,FIRST),(SELECT_B,0x63d422f2),
      (GET,GET+4),(MODE,MODE+6),(SET_READY,SET_READY+6),(0x63cc1e22,0x63cc2026))


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16_674_456 and sha256(raw).hexdigest()==SHA
    return raw


class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in {p for lo,hi in CODE for p in range(lo&~4095,(hi+4095)&~4095,4096)}:
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (CONTEXT,SOURCE,STACK,RETURN,*(p+0x14000 for p in DESTS)):
            prot=u.UC_PROT_READ
            if page not in (SOURCE,RETURN):
                prot|=u.UC_PROT_WRITE
            if page==RETURN:
                prot|=u.UC_PROT_EXEC
            vm.mem_map(page,4096,prot)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def code(self,_,pc,width,__):
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        if pc in (SELECT_A,SELECT_B,SELECT_C,FIRST,SECOND,THIRD):
            self.calls.append((pc,*(self.vm.reg_read(reg) for reg in R[:2])))

    def access(self,_,kind,addr,size,value,__):
        if SP-48<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert CONTEXT<=addr<addr+size<=CONTEXT+4096 or SOURCE<=addr<addr+size<=SOURCE+4096
            self.reads.append((addr,size))
        else:
            assert CONTEXT<=addr<addr+size<=CONTEXT+4096 or any(
                p+0x14000<=addr<addr+size<=p+0x15000 for p in DESTS)
            self.writes.append((addr,size,value&((1<<(size*8))-1)))

    def run(self,entry,args,contexts,expected):
        vm=self.vm
        self.calls,self.reads,self.writes=[],[],[]
        pattern=b"\xa5"*4096
        for p in (CONTEXT,SOURCE,STACK,*(x+0x14000 for x in DESTS)):
            vm.mem_write(p,pattern)
        for addr,data in contexts:
            vm.mem_write(addr,data)
        for i,r in enumerate(R):
            vm.reg_write(r,0xface0010+i)
        for reg,val in zip(R,args):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(entry|1,RETURN,count=1700)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==[0xface0010+i for i in range(4,12)]
        r0,reads,writes,calls=expected
        assert vm.reg_read(R[0])==r0
        assert self.reads==reads and self.writes==writes and self.calls==calls,(
            hex(entry),self.reads,self.writes,self.calls)
        for p in (CONTEXT,SOURCE,*(x+0x14000 for x in DESTS)):
            goal=bytearray(pattern)
            for addr,data in contexts:
                if p<=addr<p+4096:
                    goal[addr-p:addr-p+len(data)]=data
            for addr,n,value in writes:
                if p<=addr<p+4096:
                    goal[addr-p:addr-p+n]=value.to_bytes(n,"little")
            assert vm.mem_read(p,4096)==goal
        return r0,reads,writes,calls


def publish(entry,slot,source,values):
    n,offset,_,dest=FIELDS[entry]
    assert len(values)==n
    if entry==THIRD:
        reads,writes=[],[]
        lane=0
        for i in range(58):
            paired=i not in SINGLE
            order=(lane+1,lane) if i in HIGH_READ_FIRST or i in SWAPPED_PAIRS else (
                (lane,lane+1) if paired else (lane,))
            reads.extend([(slot+4,4),*((source+2*j,2) for j in order)])
            value=values[lane]
            if paired:
                low,high=values[lane:lane+2]
                if i in SWAPPED_PAIRS:
                    low,high=high,low
                value=low|(high<<16)
            writes.append((dest+offset+4*(i+(i>=43)),4,value))
            lane+=1+paired
        assert lane==104
    else:
        reads=[item for i in range(n) for item in ((slot+4,4),(source+2*i,2))]
        writes=[(dest+offset+4*i,4,v) for i,v in enumerate(values)]
    if entry in (FIRST,THIRD):
        writes.append((slot+8,1,1))
    result=dest+0x14800 if entry==SECOND else slot
    return result,reads,writes,[(entry,slot,source)]


def payload(style):
    return tuple(((0,0xffff,0x8000,1)[(i+style)%4] if style<4 else
                   (i*1531+style*3637)&65535) for i in range(151))


def verify(image):
    vm=Replay(image)
    counts=Counter()
    digest=sha256()

    def check(entry,args,fixtures,expected):
        actual=vm.run(entry,args,fixtures,expected)
        counts[hex(entry)]+=1
        digest.update(repr((entry,args,fixtures,actual)).encode())

    for selector,dest in ((SELECT_C,DEST_C),):
        for bank,present in product(range(3),(0,1)):
            slot=CONTEXT+SLOTS[selector]+12*bank
            check(selector,(CONTEXT,bank),[(slot+4,pack("<I",dest if present else 0))],
                  (slot if present else 0,[(slot+4,4)],[],[(selector,CONTEXT,bank)]))

    for entry,style in product((THIRD,),range(24)):
        n,_,off,dest=FIELDS[entry]
        values=payload(style)[:n]
        slot=CONTEXT+0x60
        source=SOURCE+off
        check(entry,(slot,source),[(slot+4,pack("<I",dest)),(source,pack(f"<{n}H",*values))],
              publish(entry,slot,source,values))

    for mode,gated,present_a,present_b,present_c,style in product(
            (0,1,255),(0,1,2,255),(0,1),(0,1),(0,1),range(24)):
        bank=2 if mode else 0
        values=payload(style)
        fixtures=[(SOURCE,pack("<BB151H",gated,0x9e,*values)),(CONTEXT+0x7c8,bytes([mode]))]
        reads,writes,calls=[(SOURCE,1)],[],[]
        for selector,entry,present,dest in (
                (SELECT_A,FIRST,present_a,DEST_A),(SELECT_B,SECOND,present_b,DEST_B),
                (SELECT_C,THIRD,present_c,DEST_C)):
            anchor=CONTEXT+SLOTS[selector]
            for k in range(3):
                target=dest if (present if k==bank else not present) else 0
                fixtures.append((anchor+12*k+4,pack("<I",target)))
            if gated!=1:
                continue
            slot=anchor+12*bank
            reads.extend(((CONTEXT+0x7c8,1),(slot+4,4)))
            calls.append((selector,CONTEXT,bank))
            if present:
                n,_,off,_=FIELDS[entry]
                segment=values[(off-2)//2:(off-2)//2+n]
                _,r,w,c=publish(entry,slot,SOURCE+off,segment)
                reads.extend(r)
                writes.extend(w)
                calls.extend(c)
        result=(CONTEXT+SLOTS[SELECT_C]+12*bank if present_c else 0) if gated==1 else SOURCE
        check(CALLBACK,(SOURCE,CONTEXT),fixtures,(result,reads,writes,calls))
    return dict(image=SHA,returns=dict(counts),transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check three indexed calibration routines and original photographic call provenance."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CALLBACK,SELECT_C,SHA,THIRD,stock

ROWS={CALLBACK:112,SELECT_C:32,THIRD:1170}
E0601="docs/evidence/0601-av-cam-sigitp-bayer-detail-and-pqd-stage-map.md"
E2259="docs/evidence/2259-avcam-photographic-calibration-record-transfers.md"
EDGES={
    CALLBACK:((0x63beae2a,0x63bead58),),
    SELECT_C:((0x6396a464,0x6396a43c),(0x6396aad8,0x6396a524),(0x63dc632a,CALLBACK)),
    THIRD:((0x6396a47e,0x6396a43c),(0x6396a486,0x6396a43c)),
}


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(path,index,refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        one,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return one.mnemonic,one.op_str

    assert op(0x63beae24)==("ldr","r0, [pc, #0xfc]")
    assert op(0x63beae28)==("add","r0, pc")
    assert 0x63beae2c+unpack_from("<I",image,0x63beaf24-BASE)[0]==0x64451a5e
    assert op(0x63dc6330)==("add.w","r1, r5, #0x60")
    assert op(0x63dc6338)==("b.w",f"#{THIRD:#x}") and op(0x63cce50e)==("b.w","#0x63cc4b16")
    assert op(0x63cc4b18)==("strb","r3, [r0, #8]") and op(0x63cc4b1a)==("bx","lr")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,size in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            sql="select size,region,origins from function where va=?"
            assert db.execute(sql,(entry,)).fetchall()==[(size,"code","prologue")]
            sql="select site_va,caller_va,kind from call_edge where callee_va=? order by site_va"
            assert db.execute(sql,(entry,)).fetchall()==[(site,caller,"bl") for site,caller in EDGES[entry]]
            for site,_ in EDGES[entry]:
                assert op(site)==("bl",f"#{entry:#x}")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0) not in ROWS for row in rows)
        for entry in ROWS:
            allowed={CALLBACK:{E2259},SELECT_C:{E0601,E2259},THIRD:set()}[entry]
            found=subprocess.run(["git","grep","-il",f"{entry:x}",ref,"--","docs/evidence",
                                  "docs/map/sources","docs/avcam-map/shards"],capture_output=True,text=True)
            assert found.returncode in (0,1) and not found.stderr
            paths={line.split(":",1)[1] for line in found.stdout.splitlines()}
            assert paths<=allowed,(hex(entry),ref,paths)
            if entry==SELECT_C:
                assert E0601 in paths and "0x63d40fb4` and `0x63d422d6" in git("show",f"{ref}:{E0601}")
            if E2259 in paths:
                assert "third slot absent" in git("show",f"{ref}:{E2259}")
    print(json.dumps(dict(image=SHA,shard="S9R",entries={hex(k):v for k,v in ROWS.items()},refs=refs),
                     sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("1dccd3a9","ad540ea5"))
```
