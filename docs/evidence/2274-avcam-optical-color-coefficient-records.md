# E2274 — Color calibration record initialization

The established E2145 color owner at `0x63acba68` calls stock Thumb entry `0x63ae4230` at BL `0x63acbab2`. The corrected first-party index assigns the exact 154-byte row to S9R and identifies six original BLs. The local body ends with the original tail branch at `0x63ae42b2`. The corresponding target is a stop, with its first instruction outside the replay.

The original reads the destination base from the private context at `r1 + 0x18`. Two original PC-relative literals select the authentic source-pointer slot `0x645a3cb4`, populated with a private calibration record in the fixture. The original writes two self-relative subrecord pointers at destination `+0x1320` and `+0x1324`, pointing to destination `+0x1288` and `+0x12d4`. It stores unity (1024) at `+0x132c` and `+0x1342` and zero in nine other halfword positions.

The two source bytes at `+0x146/+0x147` are widened and multiplied by 16 into destination `+0x1336/+0x1338`. Four source halfwords at `+0x13c/+0x142/+0x144/+0x140` are copied in that order to `+0x1344..+0x134a`. The three source bytes at `+0x12f/+0x130/+0x131` are widened to destination halfwords `+0x134c/+0x134e/+0x1350`. The tail receives destination `+0x1320` in r0 with the incoming caller frame restored.

The verifier checks the complete ordered read trace, all 22 stores, untouched bytes in the destination and source records, stack canaries, preserved registers and the exact native branch target. It varies the complete byte domain independently of five high-halfword patterns and two aligned destination placements. Both independent extractions pass 2,560 windows and 56,320 destination writes each.

Only `0x63ae4230` advances from UNMAPPED to DECOMPILED. The local initialization is complete through its tail transfer. The downstream work, final return and physical meaning of the coefficient lanes remain outside this evidence. Membership checks exact prologue and shard, all six original calls, the source pointer construction and the original tail, plus prior records and ledgers at `68e4011a`, `633888a9`, and locally observed peer heads `c095888f` (#612) and `9b93b07e` (#614).

## Reproduction

Save the two Python listings together and use Python with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7, and the corrected 58,144-entry index. Both ILCE-6400 v2.00 stock images are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run from the repository root.

```sh
python -B "$PACKET/verify.py" "$ORIL_A" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_B" "$AVCAM_INDEX"
```

The receipt SHA-256 is `fa9c81b6fcef635c8da1cf7d48a8d9377eaa82b40ec967b0d5afb785d05ba08d`; trace SHA-256 is `ec4c3b41cea59a68129ff7c2c2157baf964d71bdb970946213880bfc29590abb`. The membership tool's optional positional revision arguments can select another locally available, pre-credit snapshot.

### verify.py

```python
"""Verify original private four-lane color record initialization."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,TAIL,SLOT=0x63ae4230,0x63db1d3e,0x645a3cb4
CONTEXT,SOURCE,DEST,STACK=0x22500000,0x22501000,0x22502000,0x22504000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
LR,PC,S=arm.UC_ARM_REG_LR,arm.UC_ARM_REG_PC,arm.UC_ARM_REG_SP
HALF=(0x13c,0x142,0x144,0x140)
BYTE=(0x146,0x147,0x12f,0x130,0x131)


def stock(path):
    assert __debug__
    data=Path(path).read_bytes()
    assert len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def verify(data):
    vm=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    page=ENTRY&~4095
    vm.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
    vm.mem_write(page,data[page-BASE:page-BASE+4096])
    for loc in (CONTEXT,SOURCE,SLOT&~4095):
        vm.mem_map(loc,4096,UC_PROT_READ)
    vm.mem_map(DEST,8192,UC_PROT_READ|UC_PROT_WRITE)
    vm.mem_map(STACK,4096,UC_PROT_READ|UC_PROT_WRITE)
    vm.mem_write(SLOT,pack("<I",SOURCE))
    visits,writes,reads=[],[],[]
    digest=sha256()

    def step(cpu,pc,size,_):
        assert ENTRY<=pc<pc+size<=0x63ae42b6
        visits.append(pc)

    def write(cpu,_,address,size,value,ctx):
        if SP-16<=address and address+size<=SP:
            return
        assert DEST<=address<address+size<=DEST+8192
        writes.append((address-DEST,size,value&((1<<(size*8))-1)))

    def read(cpu,_,address,size,value,ctx):
        reads.append((address,size))

    vm.hook_add(UC_HOOK_MEM_READ,read)
    vm.hook_add(UC_HOOK_CODE,step)
    vm.hook_add(UC_HOOK_MEM_WRITE,write)
    cases=0
    for salt,high,offset in product(range(256),(0,1,0x7fff,0x8000,0xffff),(0,4)):
        visits.clear()
        writes.clear()
        reads.clear()
        src=bytearray([0x63])*4096
        dst=bytearray([0x97])*8192
        ctx=bytearray([0xa2])*4096
        stack=bytes([0x4d])*4096
        out=DEST+offset
        pack_into("<I",ctx,0x18,out)
        halves=[(high+salt*(i+1))&65535 for i in range(4)]
        bytes_=[(salt+i*53)&255 for i in range(5)]
        for pos,value in zip(HALF,halves):
            pack_into("<H",src,pos,value)
        for pos,value in zip(BYTE,bytes_):
            src[pos]=value
        for addr,block in ((CONTEXT,ctx),(SOURCE,src),(DEST,dst),(STACK,stack)):
            vm.mem_write(addr,bytes(block))
        init=[0x73450000+i for i in range(13)]
        init[1]=CONTEXT
        for reg,value in zip(R,init):
            vm.reg_write(reg,value)
        vm.reg_write(S,SP)
        vm.reg_write(LR,0x22506001)
        vm.emu_start(ENTRY|1,TAIL,count=100)
        assert vm.reg_read(PC)==TAIL and visits[-1]==0x63ae42b2
        assert vm.reg_read(S)==SP and vm.reg_read(LR)==0x22506001
        assert [vm.reg_read(r) for r in R[4:12]]==init[4:12]
        assert vm.reg_read(R[0])==out+0x1320
        expected=[(0x1320,4,out+0x1288),(0x132c,2,1024),(0x1324,4,out+0x12d4)]
        expected += [(p,2,0) for p in (0x132e,0x1330,0x1332,0x1334,0x133a,0x133c,0x133e)]
        expected += [(0x1336,2,16*bytes_[0]),(0x1338,2,16*bytes_[1]),(0x1340,2,0),
                     (0x1344,2,halves[0]),(0x1342,2,1024)]
        expected += [(0x1346+2*i,2,v) for i,v in enumerate(halves[1:]+bytes_[2:]+[0])]
        expected=[(p+offset,n,v) for p,n,v in expected]
        assert writes==expected,(writes,expected)
        assert reads==[(CONTEXT+0x18,4),(0x63ae42b8,4),(0x63ae42bc,4),(SLOT,4),
                       (SOURCE+0x146,1),(SOURCE+0x147,1),
                       *((SOURCE+p,2) for p in HALF),
                       *((SOURCE+p,1) for p in BYTE[2:]),
                       *((SP-16+i*4,4) for i in range(4))],reads
        for p,n,v in expected:
            dst[p:p+n]=v.to_bytes(n,"little")
        assert vm.mem_read(DEST,8192)==dst and vm.mem_read(SOURCE,4096)==src
        assert vm.mem_read(CONTEXT,4096)==ctx and vm.mem_read(STACK,0x7f0)==stack[:0x7f0]
        assert vm.mem_read(SP,0x800)==stack[0x800:]
        digest.update(repr((tuple(visits),tuple(reads),tuple(writes))).encode())
        cases+=1
    return dict(image_sha256=SHA,windows=cases,ordered_writes=cases*len(expected),
                trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check exact S9R ownership and the original color callers."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SHA, SLOT, TAIL, stock

REFS=("68e4011a","633888a9","c095888f","9b93b07e")
EDGES=((0x63ac821c,0x63ac8180),(0x63ac83c8,0x63ac82a4),(0x63ac98ee,0x63ac9850),
       (0x63acbab2,0x63acba68),(0x63acc5fa,0x63acc580),(0x63accb1c,0x63acc8bc))


def verify(data,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=dc.disasm(data[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    for site,_ in EDGES:
        assert op(site)==("bl",f"#{ENTRY:#x}")
    assert op(0x63ae4238)==("ldr","r3, [pc, #0x7c]")
    assert op(0x63ae4242)==("ldr","r4, [pc, #0x78]")
    assert op(0x63ae4244)==("add","r3, pc")
    assert op(0x63ae4262)==("ldr","r4, [r3, r4]")
    off,delta=unpack_from("<II",data,0x63ae42b8-BASE)
    assert (0x63ae4248+off+delta)&0xffffffff==SLOT
    assert op(0x63ae42b2)==("b.w",f"#{TAIL:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domain=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domain.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (154,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==[(site,caller,"bl") for site,caller in EDGES]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in raw.splitlines())
        hit=subprocess.run(["git","grep","-ilF",f"{ENTRY:x}",ref,"--","docs/evidence",
                            "docs/map/sources","docs/avcam-map"],capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr,hit
    print(json.dumps(dict(image_sha256=SHA,entry=hex(ENTRY),index_bytes=154,
                          native_calls=len(EDGES),shard="S9R",refs=refs)))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS)
```
