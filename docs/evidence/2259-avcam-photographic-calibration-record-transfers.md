# E2259 — Two adjacent photographic calibration record transfers

The original photographic calibration caller at `0x63bead58` supplies the native call at `0x63beae2a` to `0x63dc62ce`. This is the same original caller that reaches the independently documented E2230 calibration branch at `0x63beadd0`. Its PC-relative instructions resolve the source address `0x64451a5e` for the new call. The replay enters the new callback with equivalent typed private records and supplies all source bytes explicitly. Their production and the meaning of individual lanes remain open. These transfers are separate from the seven labeled E2224 white-balance halfwords.

| Exact S9R entry | Index bytes | Native local contract |
| --- | ---: | --- |
| `0x63d422ba` | 28 | Select `context + 0x6a8 + 12×index` if its word at +4 is nonzero, otherwise return zero. |
| `0x63d4229c` | 30 | Select `context + 0x684 + 12×index` under the same presence rule. |
| `0x63ccdec6` | 440 | Widen 35 unsigned halfwords from parent source+2 into successive words at destination+0x1470c, set slot byte +8 to one, and return the slot. |
| `0x63ccde2e` | 152 | Widen 12 unsigned halfwords from parent source+0x48 into successive words at destination+0x14800. Its original final setter returns destination+0x14800. |

The parent checks source byte +0 for exact equality with one. Each enabled slot selection reads context mode byte +0x7c8. The original selection uses index 0 for mode zero and index 2 otherwise. When the slot is present it passes the slot address and the original source subrecord to its associated transfer. Every transfer lane loads the destination pointer from slot+4 and zero-extends the source halfword. Both destination fields and the final ready byte are original guest stores. The fixture keeps the third slot absent. The callback still runs its third native presence check and returns without invoking a third transfer. An alternate source gate returns the source pointer unchanged.

Each stock extraction reproduces 1,152 complete callback returns, 48 direct transfer returns, and 12 direct selector returns. The tests vary source gates, mode, both slot presence bits, opposite-bank decoys, and 24 lane patterns including zero, maximum and high-bit values. Direct selectors also test bank 1. The reference checks exact ordered reads, writes and direct-call operands, complete private pages, return r0, preserved registers and restored SP. The four evaluated starts advance from UNMAPPED to SPEC_READY for initialized, disjoint private records and in-range slot indices. No callback, third selector, leaf setter or tag receives additional credit. E2224's earlier mention of the 12-lane entry is solely the exclusive end of a different routine's code window.

The S2C `CC` tag stays DECOMPILED. E2224's enabled WB and CLIP reports are sequential. The path to CLIP follows an unconditional first formatter call whose successfully rendered output reaches an unresolved consumer. This packet supplies no continuation or guessed return.

## Reproduction

Save both Python fences together in `PACKET`. Use Python assertions, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9), and the corrected 58,144-row SQLite index. Use two independent stock ILCE-6400 v2.00 ORIL extractions, each 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership defaults to `4ce715f6` and `245d3dad`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching receipt SHA-256 `af1f30ec3dac8eb7c779a0bd3ef9383cb75c58c852f9d3144d31d9e9ab0d0cfb`.

### verify.py

```python
"""Replay the original calibration bank selectors and two photographic transfers."""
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
CALLBACK, FIRST, SECOND = 0x63dc62ce,0x63ccdec6,0x63ccde2e
SELECT_A,SELECT_B,SELECT_C=0x63d422ba,0x63d4229c,0x63d422d6
GET,MODE,SET_READY=0x63cbe090,0x63d40fb4,0x63cc4b16
CONTEXT,SOURCE,STACK,RETURN=(0x10000000+i*4096 for i in range(4))
DEST_A,DEST_B=0x11000000,0x12000000
DESTS=(DEST_A,DEST_B)
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
SLOTS={SELECT_A:0x6a8,SELECT_B:0x684,SELECT_C:0x738}
FIELDS={FIRST:(35,0x1470c,2,DEST_A),SECOND:(12,0x14800,0x48,DEST_B)}
CODE=((CALLBACK,0x63dc6330),(0x63dc633c,0x63dc633e),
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
        if pc in (SELECT_A,SELECT_B,SELECT_C,FIRST,SECOND):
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
    reads=[item for i in range(n) for item in ((slot+4,4),(source+2*i,2))]
    writes=[(dest+offset+4*i,4,v) for i,v in enumerate(values)]
    if entry==FIRST:
        writes.append((slot+8,1,1))
    result=slot if entry==FIRST else dest+0x14800
    return result,reads,writes,[(entry,slot,source)]


def payload(style):
    return tuple(((0,0xffff,0x8000,1)[(i+style)%4] if style<4 else
                   (i*1531+style*3637)&65535) for i in range(47))


def verify(image):
    vm=Replay(image)
    counts=Counter()
    digest=sha256()

    def check(entry,args,fixtures,expected):
        actual=vm.run(entry,args,fixtures,expected)
        counts[hex(entry)]+=1
        digest.update(repr((entry,args,fixtures,actual)).encode())

    for selector,dest in ((SELECT_A,DEST_A),(SELECT_B,DEST_B)):
        for bank,present in product(range(3),(0,1)):
            slot=CONTEXT+SLOTS[selector]+12*bank
            check(selector,(CONTEXT,bank),[(slot+4,pack("<I",dest if present else 0))],
                  (slot if present else 0,[(slot+4,4)],[],[(selector,CONTEXT,bank)]))

    for entry,style in product(FIELDS,range(24)):
        n,_,off,dest=FIELDS[entry]
        values=payload(style)[:n]
        slot=CONTEXT+0x60
        source=SOURCE+off
        check(entry,(slot,source),[(slot+4,pack("<I",dest)),(source,pack(f"<{n}H",*values))],
              publish(entry,slot,source,values))

    for mode,gated,present_a,present_b,style in product(
            (0,1,255),(0,1,2,255),(0,1),(0,1),range(24)):
        bank=2 if mode else 0
        values=payload(style)
        fixtures=[(SOURCE,pack("<BB47H",gated,0x9e,*values)),(CONTEXT+0x7c8,bytes([mode]))]
        reads,writes,calls=[(SOURCE,1)],[],[]
        for selector,entry,present,dest in (
                (SELECT_A,FIRST,present_a,DEST_A),(SELECT_B,SECOND,present_b,DEST_B),
                (SELECT_C,None,False,0)):
            anchor=CONTEXT+SLOTS[selector]
            for k in range(3):
                target=dest if (present if k==bank else not present) and entry is not None else 0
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
        check(CALLBACK,(SOURCE,CONTEXT),fixtures,(0 if gated==1 else SOURCE,reads,writes,calls))
    return dict(image=SHA,returns=dict(counts),transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the original calibration caller and exact S9R numerical owners."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CALLBACK,FIRST,SECOND,SELECT_A,SELECT_B,SELECT_C,SHA,stock

ROWS={FIRST:440,SECOND:152,SELECT_A:28,SELECT_B:30}
EARLIER="docs/evidence/2224-avcam-white-balance-coefficient-publication.md"


def check(path,index,refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        one,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return one.mnemonic,one.op_str

    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]

    edges=((0x63beae2a,0x63bead58,CALLBACK),(0x63dc62ec,CALLBACK,SELECT_A),
           (0x63dc630a,CALLBACK,SELECT_B),(0x63dc632a,CALLBACK,SELECT_C),
           (0x63dc62f4,CALLBACK,FIRST),(0x63dc6314,CALLBACK,SECOND))
    assert op(0x63beae24)==("ldr","r0, [pc, #0xfc]")
    assert op(0x63beae28)==("add","r0, pc")
    assert 0x63beae2c+word(0x63beaf24)==0x64451a5e
    assert op(0x63dc62f2)==("adds","r1, r5, #2")
    assert op(0x63dc6310)==("add.w","r1, r5, #0x48")
    assert op(0x63cce07a)==("b.w","#0x63cc4b16")
    assert op(0x63ccdec2)==("b.w","#0x63cc1e7a")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,size in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
        for site,caller,target in edges:
            assert op(site)==("bl",f"#{target:#x}")
            sql="select caller_va,kind from call_edge where site_va=? and callee_va=?"
            assert db.execute(sql,(site,target)).fetchall()==[(caller,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0) not in ROWS for row in map(json.loads,text.splitlines()))
        for va in ROWS:
            hit=subprocess.run(["git","grep","-il",f"{va:x}",ref,"--","docs/evidence",
                                "docs/map/sources","docs/avcam-map/shards"],capture_output=True,text=True)
            known=va==SECOND
            assert hit.returncode==int(not known) and not hit.stderr
            assert hit.stdout.splitlines()==([f"{ref}:{EARLIER}"] if known else [])
            if known:
                old=subprocess.check_output(["git","show",f"{ref}:{EARLIER}"],text=True)
                assert "(TOGGLE,0x63ccde2e)" in old
                assert all(not line.startswith("| `0x63ccde2e`") for line in old.splitlines())
        origin=subprocess.check_output(["git","show",
               f"{ref}:docs/evidence/2230-avcam-calibration-record-slot-selection.md"],text=True)
        assert "0x63beadd0" in origin and "0x63dc5a88" in origin
    print(json.dumps(dict(image=SHA,shard="S9R",exact_rows={hex(va):size for va,size in ROWS.items()},
                          refs=refs),sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("4ce715f6","245d3dad"))
```
