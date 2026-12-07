# E2007 — Signed color-depth diagnostic text

The packaged ILCE-6400 v2.00 flat ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0773 identified the signed comparisons and format pointers. E0774 verified the six-byte settings writer. E2005 followed these saved values into an imaging snapshot. This record specifies the complete locally formatted output of each named tag when its comparison is the first reachable mismatch.

| Tag | Saved byte | Requested byte | Comparison | Sole stock format |
| --- | --- | --- | --- | --- |
| ColorDepthRed | 0x64408290 | +8 | 0x63bda0c0 | 0x63f81e5e |
| ColorDepthGreen | 0x64408291 | +9 | 0x63bda0d8 | 0x63f81e98 |
| ColorDepthBlue | 0x64408292 | +10 | 0x63bda0f0 | 0x63f81ed4 |
| ColorDepthCyan | 0x64408293 | +11 | 0x63bda108 | 0x63f81f0f |
| ColorDepthMagenta | 0x64408294 | +12 | 0x63bda120 | 0x63f81f4a |
| ColorDepthYellow | 0x64408295 | +13 | 0x63bda138 | 0x63f81f88 |

The original writer at `0x63bdad58` stores all six bytes before each comparison run. With marker 1, the checker at `0x63bda0a8` visits channels in table order and skips equal byte pairs. A mismatch passes the format, the stock name `CheckSetColorDepth` at `0x63f85dbb`, and both sign-extended bytes to the logger. Five sites use a link branch. Yellow restores the caller frame and uses a tail branch.

The stock formatter renders both bytes as signed decimal in the active stock locale fixture. Its buffer contains the following ASCII text followed by a NUL, with no newline.

```text
FW: LiroSeq ParamCheckErr@CheckSetColorDepth[ColorDepth<channel>] cur:<signed saved byte> req:<signed requested byte>
```

The original formatter returns the text length excluding the NUL. The first consumer call at `0x6393ff46` receives r0=1, r1 pointing at the local buffer, and r2 equal to the length capped at 128. Every admitted color message fits. The replay stops at the first instruction of `0x6393f794` and checks all arguments, the text, and its terminator. The equal-data and marker-gated paths return to the caller directly. The evidence establishes SPEC_READY for these six local diagnostic-format contracts. Delivery, subsequent reports after a consumer returns, and physical rendering remain open.

## Reproduction

Save the two scripts together in the directory named by `PACKET`. Use Python with Unicorn 2.1.4 and Capstone 5.0.7. Run the membership command from the repository root against the corrected 58,144-function index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

For each channel, both values independently span all 256 byte encodings across complementary and adjacent pairs. The replay also checks all 64 simultaneous mismatch masks against the first reachable tag, four other marker words on those masks, and equal channels across a full byte sweep. Each extraction produced 3,135 checked strings and 513 direct returns without a report. The identical 3,648-case receipts have SHA-256 `467b0e0c704877c3e30b91795789f734436176721acd61bee0721ac7891b78f3`. The membership check confirms one format and an original checker xref per tag.

### verify.py

```python
"""Render the six stock color-depth diagnostics from their saved and requested bytes."""
from hashlib import sha256
from pathlib import Path
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdad58,0x63bda0a8,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64408290,0x63f85dbb
NAMES=("Red","Green","Blue","Cyan","Magenta","Yellow")
FORMATS=(0x63f81e5e,0x63f81e98,0x63f81ed4,0x63f81f0f,0x63f81f4a,0x63f81f88)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bda000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f81000,0x63f85000,0x643aa000,0x6455e000,0x64408000)
def signed(x):
    return x if x<128 else x-256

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
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,19)==b"CheckSetColorDepth\0"
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[ColorDepth{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[ColorDepth{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if SAVED<=a<a+n<=SAVED+6:
            self.stores.append((a,n,value))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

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
        self.stores=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        vm.mem_write(INPUT+8,bytes(old))
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=32)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert self.stores==[(SAVED+i,1,v) for i,v in enumerate(old)]
        vm.mem_write(INPUT+8,bytes(new))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert bytes(vm.mem_read(SAVED,6))==bytes(old) and len(self.stores)==6
        i=next((i for i in range(6) if old[i]!=new[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetColorDepth[ColorDepth{NAMES[i]}] cur:{signed(old[i])} req:{signed(new[i])}".encode()
        assert self.calls==[(FORMATS[i],LABEL,signed(old[i])&0xffffffff,signed(new[i])&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text[:len(expected)+1]==expected+b"\0"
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
        for marker in (0,2,255,0xffffffff):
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
"""Check the six color diagnostic rows and the original comparison/format sites."""
from pathlib import Path
import json
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FORMATS, LOGGER, NAMES, SET, SHA
from hashlib import sha256

def verify(image_path, index, refs):
    assert __debug__
    image=Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def instruction(a):
        i=next(cs.disasm(image[a-BASE:a-BASE+4],a))
        return i.mnemonic,i.op_str
    db=sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True)
    try:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        assert db.execute("select handler,checker from command where command_id=0x40f2").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bda0b2)==("cmp","r6, #1") and instruction(0x63bda0b6)==("bne","#0x63bda14c")
        for i,(name,fmt) in enumerate(zip(NAMES,FORMATS)):
            tag="ColorDepth"+name
            assert db.execute("select string_va from string_tag where tag=?",(tag,)).fetchall()==[(fmt,)]
            assert db.execute("select function_va from string_ref where string_va=?",(fmt,)).fetchall()==[(CHECK,)]
            cmp_pc=0x63bda0c0+24*i
            assert instruction(cmp_pc)==("cmp","r2, r3")
            site=cmp_pc+(16 if i==5 else 12)
            assert instruction(site)==("b.w" if i==5 else "bl",f"#{LOGGER:#x}")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")
    finally:
        db.close()
    for ref in refs:
        s=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in s["items"]["tags"]}
        assert all(rows["ColorDepth"+n]["state"]=="DECOMPILED" and rows["ColorDepth"+n]["strings"]==1 for n in NAMES)
    return {"shard":"9R","single_format_tags":len(FORMATS),"comparator":hex(CHECK),"prior_revisions":refs}

if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or ["14eada64","92d76b97"]),indent=2))
```
