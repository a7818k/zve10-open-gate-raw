# E2012 — ISO and multi-shot noise-reduction diagnostic text

The reference is the ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each S9R label below has exactly one stock format. E0771 identifies the comparison operands and reaches their mismatch report boundary. This evidence executes the stock setter, checker, and text formatter up to the first consumer of the formatted buffer.

| Tag | Input byte offset | Saved u32 address | Exact format VA |
| --- | ---: | ---: | ---: |
| `IsoSpeedRate` | +0x08 | `0x64407e74` | `0x63f7e033` |
| `IsoSpeedRateMin` | +0x09 | `0x64407e78` | `0x63f7e06c` |
| `IsoSpeedRateMax` | +0x0a | `0x64407e7c` | `0x63f7e0a8` |
| `IsoSpeedRateMinAvailable` | +0x0b | `0x64407e80` | `0x63f7e0e4` |
| `IsoSpeedRateMaxAvailable` | +0x0c | `0x64407e84` | `0x63f7e129` |
| `MultiShotNRLevel` | +0x0d | `0x64407e88` | `0x63f7e16e` |

Original setter `0x63bde344` zero-extends each prepared byte to a word. Its store order is min-available, rate, min, max, max-available, and multi-shot NR. The packaged pointer at `0x645a6be0` resolves to `0x643334e8`; bit 0 of its byte +0x32 is clear. The setter takes the quiet branch and returns 1 under that unchanged input-image condition. The setter and checker run in the same VM against the saved words. The checker `0x63bd72a0` compares marker 1 with the full incoming word. It compares saved u32 values with zero-extended request bytes in the table order. With equal fields or a marker other than 1, the tested checker returns with saved-record base `0x64407c40` in r0. The available labels name raw byte values retained in full words. The evidence does not constrain them to booleans or interpret them as photographic ISO enums.

For a selected mismatch, the stock formatter writes `FW: LiroSeq ParamCheckErr@CheckSetIsoSpeedRate[<tag>] cur:<old> req:<new>` as NUL-terminated ASCII. The original formats use two `%d` conversions. Stock setter-produced and request operands fall in 0–255, so the text is unsigned-valued decimal throughout that domain. The original local formatter returns the byte count excluding the terminator at `0x6393ff30`. At the first consumer entry `0x6393f794`, the guest presents `r0=1`, `r1=stack buffer` and `r2=min(length,128)`. The verifier checks all 129 bytes before and at the handoff, the saved words and surrounding canaries, and direct quiet returns and SP. It executes the packaged formatter with its original initial locale and initializer bytes and stops before executing the first consumer.

The replay includes 3,712 cases, comprising 3,135 first-consumer stops and 577 quiet returns. Each lane exercises every raw byte on both operands. All 64 mismatch subsets verify the first report reached at marker 1. At other markers, including `0x101`, the checker reads no saved fields and produces no report. Each later lane's isolated replay uses equal earlier lanes. The checker invokes earlier reports by calls that can return, while the final report is a tail branch. Execution after the first consumer, multiple reports in one run, and downstream exposure or noise reduction behavior remain outside this proof.

Each proposal is SPEC_READY for the local named report record under those conditions. It does not change any function, command, or downstream grading. Membership verifies the unique indexed format, each original PIC format and source pointer, and the comparison and logger branch. The generic corrected index lists only three of the six original format xrefs. All six are verified directly. The six published baseline rows are DECOMPILED on main `14eada64` and the refreshed head of PR #424, `92d76b97`.

## Reproduction

Place the accompanying scripts together under `PACKET`. Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Run from the repository root. Additional local revisions can be appended to membership.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64
```

Both independent local stock image extractions yield receipt SHA-256 `3a7b67f6bb32f5f920c6a1a4d5124fa18d89ab3a1b4d26d25e0028ce7f8f5c82`.

### verify.py

```python
"""Render the six stock ISO and multi-shot noise-reduction diagnostics from their saved and requested bytes."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bde344,0x63bd72a0,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64407e74,0x63f86284
GATE_SLOT, GATE=0x645a6be0,0x6433351a
ORDER=(3,0,1,2,4,5)
NAMES=("IsoSpeedRate","IsoSpeedRateMin","IsoSpeedRateMax",
       "IsoSpeedRateMinAvailable","IsoSpeedRateMaxAvailable","MultiShotNRLevel")
FORMATS=(0x63f7e033,0x63f7e06c,0x63f7e0a8,0x63f7e0e4,0x63f7e129,0x63f7e16e)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bde000,0x63bd7000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7e000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)

class Renderer:
    def __init__(self,image):
        assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for p in CODE+DATA:
            perms=u.UC_PROT_READ
            if p in CODE: perms|=u.UC_PROT_EXEC
            if p in (SAVED&~4095,LOCALE&~4095,INIT&~4095): perms|=u.UC_PROT_WRITE
            vm.mem_map(p,4096,perms)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(INPUT,4096,u.UC_PROT_READ)
        vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+23)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,21)==b"CheckSetIsoSpeedRate\0"
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if SAVED<=a<a+n<=SAVED+24:
            self.stores.append((a,n,value))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def saved_read(self,vm,kind,a,n,value,_):
        self.reads.append((a,n))

    def enter(self,vm,pc,size,_):
        self.calls.append(tuple(vm.reg_read(r) for r in R[:4]))

    def complete(self,vm,pc,size,_):
        self.buffer=vm.reg_read(arm.UC_ARM_REG_SP)
        self.length=vm.reg_read(R[0])
        self.text=bytes(vm.mem_read(self.buffer,129))

    def handoff(self,vm,pc,size,_):
        assert self.buffer==vm.reg_read(arm.UC_ARM_REG_SP)
        assert (vm.reg_read(R[0]),vm.reg_read(R[1]),vm.reg_read(R[2]))==(1,self.buffer,min(self.length,128))
        assert self.text==bytes(vm.mem_read(self.buffer,129))
        vm.emu_stop()

    def run(self,old,new,marker):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54)): vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,bytes([0xa5])*8192)
        self.stores=[];self.reads=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        vm.mem_write(INPUT+8,bytes(old))
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=32)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        assert self.stores==[(SAVED+4*i,4,old[i]) for i in ORDER]
        vm.mem_write(INPUT+8,bytes(new))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert unpack("<6I",vm.mem_read(SAVED,24))==tuple(old) and len(self.stores)==6
        assert vm.mem_read(SAVED-8,8)==self.original(SAVED-8,8)
        assert vm.mem_read(SAVED+24,8)==self.original(SAVED+24,8)
        assert vm.mem_read(SP,32)==b"\xa5"*32
        assert vm.mem_read(STACK,32)==b"\xa5"*32
        i=next((i for i in range(6) if old[i]!=new[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            assert self.reads==([(SAVED+4*j,4) for j in range(6)] if marker==1 else [])
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetIsoSpeedRate[{NAMES[i]}] cur:{old[i]} req:{new[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,old[i],new[i])]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        assert self.reads==[(SAVED+4*j,4) for j in range(i+1)]
        return expected.decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    for i in range(6):
        for x in range(256):
            old=[0x52]*6;new=old.copy();old[i]=x&255;new[i]=(x^255)&255
            records.append(renderer.run(old,new,1))
            new[i]=(x+1)&255
            records.append(renderer.run(old,new,1))
    for mask in range(64):
        old=[0,1,127,128,254,255]
        new=[v^(255 if mask&(1<<i) else 0) for i,v in enumerate(old)]
        records.append(renderer.run(old,new,1))
        for marker in (0,2,255,0x101,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for v in range(256):
        equal=[(v+11*i)&255 for i in range(6)]
        records.append(renderer.run(equal,equal,1))
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "no_report_returns":records.count(""),"result_sha256":sha256(json.dumps(records).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check exact S9R ISO-family tag ownership and original formatting call sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FORMATS, LABEL, LOGGER, NAMES, SET, SHA


def verify(image_path, index, refs):
    assert __debug__
    image=Path(image_path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(address):
        i=next(cs.disasm(image[address-BASE:address-BASE+4],address))
        return i.mnemonic,i.op_str

    def pic(load,add,register):
        mnemonic,operands=instruction(load)
        assert mnemonic=="ldr" and operands.startswith(f"{register}, [pc, #")
        assert instruction(add)==("add",f"{register}, pc")
        immediate=int(operands.split("#")[1][:-1],0)
        literal=((load+4)&~3)+immediate
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x4032").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd72aa)==("cmp","r6, #1")
        assert instruction(0x63bd72ae)==("bne","#0x63bd7338")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=0x63bd72b6+22*i
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            indexed=db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()
            assert indexed==([(CHECK,compare+8)] if i%2 else [])
            site=compare+(16 if i==5 else 12)
            assert instruction(site)==("b.w" if i==5 else "bl",f"#{LOGGER:#x}")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")

    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((rows[name]["state"],rows[name]["strings"])==("DECOMPILED",1) for name in NAMES)
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,"single_format_tags":len(FORMATS),
            "setter":hex(SET),"comparator":hex(CHECK),"prior_revisions":refs}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or ["14eada64"]),indent=2))
```
