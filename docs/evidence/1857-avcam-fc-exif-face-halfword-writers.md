# E1857 — FC EXIF face-data halfword writers

The source is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes loaded at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. All three exact Thumb starts are unique 56-byte S9R prologue rows in the 58,144-function index.

| Entry | Output offsets relative to r1 | Normal return instruction | Diagnostic BL boundary |
| --- | --- | --- | --- |
| `0x63b08c3c` | +0, +1 | `0x63b08c68` | `0x63b08c4e`, line 404 |
| `0x63b08c74` | +0, +1 | `0x63b08ca0` | `0x63b08c86`, line 281 |
| `0x63b08cac` | +2, +3 | `0x63b08cd8` | `0x63b08cbe`, line 345 |

In the normal branch, r0 points to a readable aligned halfword and r1 addresses a nonnull writable byte buffer with room through the largest offset in the table. The original uses LDRH to read the halfword. It stores the least significant byte first and the most significant byte second, then returns 1 in r0. No signed extension is involved. The replay uses disjoint source and destination buffers and an aligned private eight-byte stack frame. Each exact entry is run with 11 different input words and both even and odd destination addresses. All 66 complete native calls verify restored SP, exact byte-store addresses and values, and untouched neighbors.

Original calls from four face-record routines establish the direct use of these leaf packers. The membership verifier checks these 12 BL instructions and indexed edges.

| Caller entry | BL to `0x63b08c3c` | BL to `0x63b08c74` | BL to `0x63b08cac` |
| --- | --- | --- | --- |
| `0x63b08d10` | `0x63b08d90` | `0x63b08d44` | `0x63b08d84` |
| `0x63b08e54` | `0x63b08ed4` | `0x63b08e88` | `0x63b08ec8` |
| `0x63b08f90` | `0x63b09010` | `0x63b08fc4` | `0x63b09004` |
| `0x63b090cc` | `0x63b0914c` | `0x63b09100` | `0x63b09140` |

For example, caller `0x63b08d10` passes an already advanced destination to the +0/+1 packer at `0x63b08d44`. It passes the same base at caller-relative +0x1a to both `0x63b08cac` and `0x63b08c3c`, which address adjacent halfwords from that base. The table above lists the offsets within each leaf's ABI. Full parent layouts lie outside this packet.

All three leaves resolve the same original source string `FC/Alg/fc_alg_exif_face_data.cpp` at `0x63f70074` and null-buffer text at `0x63f70095`. Each null-output fixture stops before the first diagnostic BL, checking the original source line and both string pointers. It leaves the source unmapped, so reaching the boundary also confirms no source halfword read on that route. These are three bounded stops. The diagnostic callee and its eventual return are outside the evidence.

E1847's earlier MakerNote helpers `0x63da0208` and `0x63da0222` load a word from an object-relative source, retain its low halfword and write it at destination +0x80/+0x81. The present leaves take a halfword pointer directly and use the offsets above. Only these three distinct entries are proposed as SPEC_READY for the nonnull serialization contract.

## Reproduction

Use Python and Unicorn 2.1.4. Run membership from the repository root with Capstone 5.0.7 and the corrected project SQLite index enriched with xrefs. Pass extra ledger paths after the database to check overlap.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Both receipts match SHA-256 `c2b51de50ba937b533b99c45d31b85155986eca6cbffb7b9e8c63292ef915488`. The membership replay checked 67 prior ledger inputs.

### verify.py

```python
"""Replay three original EXIF face-data halfword packers."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from itertools import product

VARIANTS = ((0x63b08c3c,0,0x194),(0x63b08c74,0,0x119),(0x63b08cac,2,0x159))
SOURCE_NAME = 0x63f70074
NULL_TEXT = 0x63f70095
VALUES = (0,1,0x7f,0x80,0xff,0x100,0x7fff,0x8000,0x80fe,0xff00,0xffff)


def main():
    name = b"FC/Alg/fc_alg_exif_face_data.cpp\0"
    message = b"SetNumToBinary : Param Error - buf [null]\n\0"
    assert orig(SOURCE_NAME,len(name)) == name and orig(NULL_TEXT,len(message)) == message
    normal, null = [], []
    for (entry,offset,line) in VARIANTS:
        for value,alignment in product(VALUES,(0,1)):
            outaddr = DEST+4+alignment
            ret,writes,_,pcs,(out,),_ = replay(
                entry,{0:B,1:outaddr},((entry,entry+6),(entry+0x22,entry+0x2e)),
                readonly=((B,B+2),),scratch=((DEST,DEST+16),),
                staged=((B,pack("<H",value)),(DEST,b"\xa5"*16)),stack_bytes=8)
            lo,hi = value&255,value>>8
            assert ret==1 and pcs[-1]==entry+0x2c
            assert writes==[(outaddr+offset,1,lo),(outaddr+offset+1,1,hi)]
            pos = outaddr+offset-DEST
            assert out == b"\xa5"*pos+bytes((lo,hi))+b"\xa5"*(14-pos)
            normal.append([hex(entry),value,alignment,offset,[lo,hi],ret])
        _,writes,_,pcs,_,regs = replay(entry,{0:B,1:0},((entry,entry+0x12),),
            original=((entry+0x30,entry+0x38),),stop=entry+0x12,stack_bytes=None)
        assert pcs[-1]==entry+0x10 and not writes and regs[:3]==(line,SOURCE_NAME,NULL_TEXT)
        null.append([hex(entry),hex(entry+0x12),line,hex(regs[1]),hex(regs[2])])
    print(json.dumps({"image_sha256":SHA,"normal_returns":normal,"null_pre_call_stops":null},indent=2))


if __name__=="__main__":
    main()
```

### membership.py

```python
"""Confirm exact EXIF face packer rows and caller membership."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
entries = (0x63b08c3c,0x63b08c74,0x63b08cac)
callers = (
    (0x63b08d10,(0x63b08d90,0x63b08d44,0x63b08d84)),
    (0x63b08e54,(0x63b08ed4,0x63b08e88,0x63b08ec8)),
    (0x63b08f90,(0x63b09010,0x63b08fc4,0x63b09004)),
    (0x63b090cc,(0x63b0914c,0x63b09100,0x63b09140)),
)
d = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for va in entries:
    assert owners.get(va,"9R")=="9R"
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(56,"code","prologue")]
for caller,sites in callers:
    for site,target in zip(sites,entries):
        insn, = d.disasm(image[site-BASE:site-BASE+4],site)
        assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
        assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(caller,target,"bl")]
for path in sys.argv[3:]:
    raw = Path(path).read_text().lower()
    assert all(f"{va:08x}" not in raw and str(va) not in raw for va in entries),path
print(json.dumps({"denominator":58144,"shard":"9R","entries":[[hex(va),56] for va in entries],
                  "verified_calls":{hex(caller):[hex(s) for s in sites] for caller,sites in callers},
                  "checked_ledgers":len(sys.argv[3:])},indent=2))
```
