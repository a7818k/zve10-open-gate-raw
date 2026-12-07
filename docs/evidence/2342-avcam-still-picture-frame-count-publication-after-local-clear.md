# E2342 — Still-picture frame-count publication after a local clear

E1800 verifies the numeral pair passed to the original `sakuhinka` report. In the same parent `0x63678e50`, the later BL at `0x63678eaa` calls the exact 60-byte S9R entry `0x63c3b7ec`. The post-report caller interval starts at `0x63678e9c` with the two count words already in r4 and r5. The original instructions pass the object at parent +0x1838 in r0 and the count words in r2 and r3. The verifier stops at `0x63678eae` immediately after the genuine child return.

For the measured local contract the object is aligned and contains a pointer at +0x38 to a private writable byte span. Its word at +0x3c is the span length. The child passes the pointer, zero fill byte, and length to stock ARM fill at `0x63ab877c`. It then writes the incoming count pair, low word first, at object +0xc0/+0xc4. It returns with r0 holding the destination pointer. The tested span is readable and writable, disjoint from the object, and has enough room for every requested byte. The fixtures use lengths zero through 257 with representative boundaries at the short, word, and wider block cases, plus all four starting alignments. A zero length leaves the span untouched. The recorded count pair has no effect on the span clear and is preserved bit for bit.

The sibling caller at `0x63678e24` performs the same argument preparation but calls the separate unindexed leaf at `0x63c3b7e6` through BL `0x63678e32`. That original leaf stores the same two count words with no clear, leaves the object pointer in r0, and returns. The sibling window stops at `0x63678e36`. The earlier count reduction handles parent +8 and is outside both caller windows.

Each stock extraction gives 528 direct original returns, 528 primary caller windows and 528 sibling windows. The two clearing routes jointly write 69,744 zero bytes and include 48 zero-length cases. The verifier checks the actual Thumb-to-ARM call, exact pointer and length fields read, all written bytes in their original order, full object and span canaries, stack guards and preserved registers. The native return at `0x63c3b802` ends the 24-byte main body. Later instructions inside the 60-byte index span receive no credit.

The exact indexed entry advances from UNMAPPED to SPEC_READY for the prepared local count and clear contract. The unindexed sibling serves as a control. The original initialization of the span descriptor, the live count source, reporting and later call sites remain outside this proof.

## Reproduction

Save both Python fences under `PACKET`. From the repository root use Python assertions, Capstone, Unicorn 2.1.4, and the corrected 58,144-function index. Both independent ILCE-6400 v2.00 stock ORIL extractions have 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f ac37ca11
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f ac37ca11
```

The identical receipt SHA-256 is `1029b5d8729c41270f384fb2557563766d08346a7f107ae5b91ba9f0c38aba92`.

### verify.py

```python
"""Check original frame-count publication and its stock clear prelude."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,SIBLING,FILL=0x63c3b7ec,0x63c3b7e6,0x63ab877c
START,STOP=0x63678e9c,0x63678eae
OTHER,OTHER_STOP=0x63678e24,0x63678e36
CTX,BUFFER,STACK,RET=0x23420000,0x23423000,0x23424000,0x23425000
SP=STACK+2048
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE=((SIBLING,0x63c3b804),(FILL,0x63ab8894),(START,STOP),(OTHER,OTHER_STOP))


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw


def verify(raw):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in {p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}:
        vm.mem_map(p,4096,5)
        vm.mem_write(p,raw[p-BASE:p-BASE+4096])
    vm.mem_map(CTX,0x3000,3)
    vm.mem_map(BUFFER,4096,3)
    vm.mem_map(STACK,4096,3)
    writes,events,reads=[],[],[]
    counts=Counter()
    digest=sha256()
    obj=CTX+0x1838

    def step(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (ENTRY,SIBLING,FILL):
            args=tuple(cpu.reg_read(r) for r in R[:4])
            if pc==FILL:
                assert not cpu.reg_read(arm.UC_ARM_REG_CPSR)&32
                args=args[:3]
            else:
                assert cpu.reg_read(arm.UC_ARM_REG_CPSR)&32
            events.append((pc,args))

    def access(cpu,kind,address,size,value,_):
        if SP-16<=address<address+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert BUFFER<=address<address+size<=BUFFER+4096 or obj+0xc0<=address<address+size<=obj+0xc8
            writes.extend((address+i,value>>(8*i)&255) for i in range(size))
        else:
            assert (address,size) in ((obj+0x38,4),(obj+0x3c,4))
            reads.append((address-obj,size))

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    counts_fixture=((0,0),(1,0),(3054,0),(0xffffffff,0),(5,1),(0xabcdef01,0xfedcba98))
    before=bytes((i*29+19)&255 for i in range(4096))
    body=bytes((i*37+41)&255 for i in range(0x3000))
    for (start,stop,kind),length,residue,(lo,hi) in product(
            ((ENTRY,RET,"direct"),(START,STOP,"caller"),(OTHER,OTHER_STOP,"sibling")),
            (0,1,2,3,4,5,7,8,15,16,17,31,32,33,63,64,127,128,129,255,256,257),
            (0,1,2,3),counts_fixture):
        dst=BUFFER+64+residue
        expected_obj=bytearray(body)
        fields=obj-CTX
        pack_into("<II",expected_obj,fields+0x38,dst,length)
        vm.mem_write(CTX,bytes(expected_obj))
        vm.mem_write(BUFFER,before)
        vm.mem_write(STACK,bytes([193])*4096)
        regs=[0x23427000+i*17 for i in range(13)]
        regs[0],regs[2],regs[3],regs[4],regs[5],regs[6]=obj,lo,hi,lo,hi,CTX
        for reg,val in zip(R,regs,strict=True):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        writes.clear()
        events.clear()
        reads.clear()
        vm.emu_start(start|1,stop,count=400)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        after=regs.copy()
        if kind!="direct":
            after[6]=CTX+0x2580
        assert [vm.reg_read(reg) for reg in R[4:12]]==after[4:12]
        expected_calls=[(SIBLING if kind=="sibling" else ENTRY,(obj,regs[1],lo,hi))]
        if kind!="sibling":
            expected_calls.append((FILL,(dst,0,length)))
        assert events==expected_calls
        assert reads==([] if kind=="sibling" else [(0x38,4),(0x3c,4)])
        assert vm.reg_read(R[0])==(obj if kind=="sibling" else dst)
        zeroed=0 if kind=="sibling" else length
        expected_buffer=bytearray(before)
        expected_buffer[dst-BUFFER:dst-BUFFER+zeroed]=bytes(zeroed)
        pack_into("<II",expected_obj,fields+0xc0,lo,hi)
        expected_writes=[(dst+i,0) for i in range(zeroed)]
        expected_writes += [(obj+0xc0+i,expected_obj[fields+0xc0+i]) for i in range(8)]
        assert writes==expected_writes,(kind,length,residue,writes,expected_writes)
        assert vm.mem_read(CTX,len(body))==expected_obj and vm.mem_read(BUFFER,4096)==expected_buffer
        assert vm.mem_read(STACK,2032)==bytes([193])*2032 and vm.mem_read(SP,2048)==bytes([193])*2048
        counts[kind]+=1
        counts["zeroed_bytes"]+=zeroed
        counts["empty_clear_calls"]+=int(kind!="sibling" and length==0)
        digest.update(repr((kind,length,residue,lo,hi,events,writes)).encode())
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the frame-count publication entry, original callers and prior grades."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, FILL, SHA, SIBLING, stock

REFS=("edd7be1f","ac37ca11")
ORIGINAL=((0x63678eaa,0x63678e50,ENTRY),(0x63678e32,0x63678dd8,SIBLING))


def git(*args):
    return subprocess.check_output(("git",*args),text=True).strip()


def verify(image,index,refs):
    thumb,arm=(Cs(CS_ARCH_ARM,mode) for mode in (CS_MODE_THUMB,CS_MODE_ARM))
    def op(pc, decoder=thumb):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str
    for site,_,target in ORIGINAL:
        assert op(site)==("bl",f"#{target:#x}")
    assert op(0x63c3b7fa)==("blx",f"#{FILL:#x}")
    assert op(0x63c3b7fe)==("strd","r4, r5, [r6, #0xc0]")
    assert op(0x63c3b802)==("pop","{r4, r5, r6, pc}")
    assert op(SIBLING)==("strd","r2, r3, [r0, #0xc0]")
    assert op(FILL,arm)==("and","r3, r1, #0xff")
    assert op(0x63ab887c,arm)==("bxeq","lr")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(sig),sig).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(60,"code","prologue")
        assert db.execute("select size from function where va=?",(SIBLING,)).fetchone() is None
        for site,caller,callee in ORIGINAL:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchone()==(caller,callee,"bl")
        assert db.execute("select site_va from call_edge where callee_va=?",(ENTRY,)).fetchall()==[(0x63678eaa,)]
    commits=[]
    for ref in refs:
        rev=git("rev-parse",ref)
        for ledger in ("leaf-functions","setting-functions"):
            lines=git("show",f"{rev}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0)!=ENTRY for row in lines)
        found=subprocess.run(("git","grep","-il",f"{ENTRY:x}",rev,"--","docs/evidence","docs/avcam-map","docs/map/sources"),capture_output=True,text=True)
        assert found.returncode==1 and not found.stdout and not found.stderr
        commits.append(rev)
    return dict(image=SHA,entry=hex(ENTRY),index_size=60,prior_state="UNMAPPED",refs=commits)


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
