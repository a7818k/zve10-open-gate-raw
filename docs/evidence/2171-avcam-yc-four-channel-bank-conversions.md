# E2171 — YC shading coefficient bank widening and saturation

The original YC lens-shading caller `0x6398d2bc` already appears in E2115 as the owner of BL `0x6398d396` to the named gain routine. Here three different BLs in that same owner reach two indexed S9R coefficient preparation routines. Immediately before each call, the original caller passes its local coefficient record at SP+0x10 in r1. The preceding call at `0x6398d5ee`, `0x6398d732` or `0x6398d850` also receives that record as r0. Those caller observations are static. The replay supplies the aligned four-bank coefficient record directly as a private fixture.

| Exact entry | Index bytes | Original BLs in the YC caller | Final value for unsigned source halfword x | Exclusive stop |
| --- | ---: | --- | --- | --- |
| `0x63d453be` | 112 | `0x6398d73a`, `0x6398d858` | `min(x, 16383)` | `0x63d45424`, before BL `0x63cc914a` |
| `0x63d456ae` | 122 | `0x6398d5f6` | `min(4 × x, 65535)` | `0x63d4571e`, before BL `0x63cdd04e` |

At each index i from 0 to 31 the original reads one unsigned halfword from each source bank, starting at record offsets +0x00, +0x40, +0x80 and +0xc0. It writes the corresponding word at offset `4 × i` in each output bank starting at +0x000, +0x080, +0x100 and +0x180 of the 512-byte stack buffer. For each i it stores the first three raw words, rewrites any over-cap words in the first two banks in bank order, stores the fourth raw word, then rewrites any over-cap words in the third and fourth banks in bank order. The second entry scales in a word before its unsigned comparison. Thus x=16,383 gives 65,532 there and x=16,384 gives 65,535 after saturation.

Both native windows reach their exact stop with original r0 preserved and r1 set to the base of the scratch buffer at live SP, which is entry SP−0x218. The first 512 bytes match the independent bank oracle and the remaining scratch word is unchanged. Each extraction reproduces 56 traced windows per entry, 7,168 ordered halfword reads and 10,752 ordered scratch stores for each entry. The fixtures independently rotate distinct coefficient sequences among all banks and indices, including values just below, at and above the caps. Adjacent and source canaries remain unchanged.

During traced replay Unicorn can materialize stale Thumb ITSTATE in predicated-store memory callbacks as documented by E0657. The trace corrects only the cached ITSTATE bits. A separate pass without any memory hooks or CPSR adjustments reproduces all 112 final buffers, boundary PCs, stack pointers and outgoing arguments on each image. Neither pass executes the outgoing BLs. These are two UNMAPPED → LOCATED advances based on the exact indexed owners and complete bounded preparation arithmetic. The later call contracts, enclosing epilogues, and upstream calibration selection remain outside the proof. No other functions or tags receive credit.

## Reproduction

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite index. The stock ILCE-6400 v2.00 ORIL has 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The observed index SHA-256 is `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`. Save both scripts together and run from the repository root with assertions enabled. Membership defaults to `cec10191` and `f0ff25db`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is `65bca6e23f42067bff4713378fdc4766dea6e080e028df25e1273461a6d65461`. Its fixture and outcome transcript hashes to `4ebc6492bb023fa524b5a49bcf863799e135afed6d9d1b0246c013b9ef76abe7`.

### verify.py

```python
"""Run two original YC coefficient conversions to their outgoing call boundary."""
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
NARROW,SCALE=0x63d453be,0x63d456ae
STOPS={NARROW:(0x63d45424,0x3fff,1),SCALE:(0x63d4571e,0xffff,4)}
STACK,SRC=0x1c000000,0x1c001000
SP=STACK+0x800
FRAME=SP-0x218
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def replay(image,entry,banks,trace=True):
    stop,cap,factor=STOPS[entry]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page=entry&~4095
    assert stop&~4095==page
    vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\x71"*4096)
    vm.mem_map(SRC,4096,u.UC_PROT_READ)
    source=b"".join(pack("<32H",*row) for row in banks)
    vm.mem_write(SRC,source)
    args=(0x248a0000,SRC,*[0x52ac0000+i for i in range(2,13)])
    for reg,value in zip(REG,args,strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,0x25500001)
    reads,writes=[],[]
    expected_reads=[(SRC+2*(bank*32+i),2) for i,bank in product(range(32),range(4))]
    expected_writes=[]
    for i,column in enumerate(zip(*banks,strict=True)):
        raw=tuple(x*factor for x in column)
        # The first three raw stores precede two possible rewrites. The fourth raw store follows them.
        for b in (0,1,2):
            expected_writes.append((FRAME+4*(b*32+i),4,raw[b]))
        for b in (0,1):
            if raw[b]>cap:
                expected_writes.append((FRAME+4*(b*32+i),4,cap))
        expected_writes.append((FRAME+4*(3*32+i),4,raw[3]))
        for b in (2,3):
            if raw[b]>cap:
                expected_writes.append((FRAME+4*(b*32+i),4,cap))
    expected_buffer=b"".join(pack("<32I",*(min(cap,factor*x) for x in bank)) for bank in banks)
    assert len(expected_buffer)==512

    stopped=[]
    def code(cpu,pc,width,__):
        if pc==stop:
            stopped.append(pc)
            cpu.emu_stop()
            return
        assert entry<=pc<pc+width<=stop,hex(pc)

    def memory(cpu,kind,addr,width,value,__):
        # E0657: a mid-block memory callback can materialize stale Thumb ITSTATE.
        cpsr=cpu.reg_read(arm.UC_ARM_REG_CPSR)
        if cpsr&0x0600fc00:
            cpu.reg_write(arm.UC_ARM_REG_CPSR,cpsr&~0x0600fc00)
        if SP-20<=addr<addr+width<=SP:
            assert kind==u.UC_MEM_WRITE and width==4
            return
        if kind==u.UC_MEM_READ:
            assert SRC<=addr<addr+width<=SRC+256 and width==2,hex(addr)
            reads.append((addr,width))
        else:
            assert kind==u.UC_MEM_WRITE and FRAME<=addr<addr+width<=FRAME+512 and width==4,hex(addr)
            writes.append((addr,width,value&0xffffffff))

    vm.hook_add(u.UC_HOOK_CODE,code)
    if trace:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=2300)
    assert stopped==[stop]
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==FRAME
    assert tuple(vm.reg_read(reg) for reg in REG[:2])==(args[0],FRAME),tuple(hex(vm.reg_read(reg)) for reg in REG[:2])
    assert vm.mem_read(FRAME,512)==expected_buffer
    if trace:
        assert (reads,writes)==(expected_reads,expected_writes),(hex(entry),reads[:8],writes[:12],expected_writes[:12])
    assert vm.mem_read(FRAME-32,32)==b"\x71"*32
    assert vm.mem_read(FRAME+512,4)==b"\x71"*4
    assert vm.mem_read(SP,32)==b"\x71"*32
    assert vm.mem_read(SRC,256)==source
    return writes,expected_buffer.hex()


def main(image):
    values=(0,1,4095,4096,8191,16382,16383,16384,16385,24576,32767,32768,65534,65535)
    digest=sha256()
    cases={}
    for entry in (NARROW,SCALE):
        count=stores=0
        for profile,rotation in product(range(4),range(len(values))):
            banks=tuple(tuple(values[(rotation+j+profile*(b+1)*i+b*3)%len(values)]
                              for i in range(32)) for b,j in enumerate((0,1,3,7)))
            writes,buffer=replay(image,entry,banks)
            _,untraced=replay(image,entry,banks,trace=False)
            assert untraced==buffer
            count+=1
            stores+=len(writes)
            digest.update(json.dumps((entry,profile,rotation,writes,buffer),separators=(",",":")).encode())
        cases[hex(entry)]={"traced_windows":count,"untraced_windows":count,"reads":count*128,"ordered_scratch_stores":stores}
    print(json.dumps({"image_sha256":SHA,"entries":cases,"transcript_sha256":digest.hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check the exact YC prologue owners and their original photographic caller."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, NARROW, SCALE, SHA, STOPS, stock

CALLER=0x6398d2bc
FUNCTIONS={NARROW:(112,(0x6398d73a,0x6398d858),0x63cc914a),
           SCALE:(122,(0x6398d5f6,),0x63cdd04e)}


def check(image,index,refs):
    c=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(site):
        i,=c.disasm(image[site-BASE:site-BASE+4],site,count=1)
        return i.mnemonic,i.op_str

    for va,(_,sites,boundary) in FUNCTIONS.items():
        stop=STOPS[va][0]
        assert op(stop)==("bl",f"#{boundary:#x}")
        assert op(stop-2)==("mov","r1, sp")
        for site in sites:
            assert op(site)==("bl",f"#{va:#x}")
            assert op(site-2)==("add","r1, sp, #0x10")
    for site in (0x6398d5ee,0x6398d732,0x6398d850):
        assert op(site)==("bl","#0x6398bae4")
    assert op(0x6398d396)==("bl","#0x6398b7d8")

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,sites,_) in FUNCTIONS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,CALLER,"bl") for site in sites]

    pattern="(^|[^0-9a-f])(0x)?("+"|".join(f"{va:x}" for va in FUNCTIONS)+")([^0-9a-f]|$)"
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,lines.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in FUNCTIONS
        found=subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence","docs/map/sources",
                              "docs/avcam-map/shards"],text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout and not found.stderr,(ref,found)
    return {"image_sha256":SHA,"domain":"9R","yc_caller":hex(CALLER),
            "rows":{hex(va):[size,[hex(site) for site in sites],hex(boundary)] for
                    va,(size,sites,boundary) in FUNCTIONS.items()},
            "prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["cec10191","f0ff25db"]),indent=2))
```
