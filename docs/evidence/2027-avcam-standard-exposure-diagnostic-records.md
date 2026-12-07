# E2027 — Standard exposure step and shift diagnostics

The ILCE-6400 v2.00 stock ORIL is 16,674,456 bytes at `0x635c6000`,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0771 identifies the field comparisons. E0768 and E1777 verify
the local writer. This replay extends six separate one-format
S9R rows at baseline `d6f385ec` to their original formatted output.

| Tag | Request / saved | Type on both sides | Store | Compare | Format | Observed text bytes |
| --- | --- | --- | --- | --- | --- | ---: |
| StdExposureStep | +0x08 / 0x64407f36 | u8 | 0x63bdb72a | 0x63bdaa6e | 0x63f82b6b | 86–90 |
| StdExposureShiftMulti | +0x09 / 0x64407f37 | s8 | 0x63bdb732 | 0x63bdaa86 | 0x63f82ba7 | 92–98 |
| StdExposureShiftCenter | +0x0a / 0x64407f38 | s8 | 0x63bdb738 | 0x63bdaa9e | 0x63f82be9 | 93–99 |
| StdExposureShiftSpot | +0x0b / 0x64407f39 | s8 | 0x63bdb73e | 0x63bdaab6 | 0x63f82c2c | 91–97 |
| StdExposureShiftHighlight | +0x0c / 0x64407f3a | s8 | 0x63bdb744 | 0x63bdaace | 0x63f82c6d | 96–102 |
| StdExposureShiftAverage | +0x0d / 0x64407f3b | s8 | 0x63bdb74a | 0x63bdaae6 | 0x63f82cb3 | 94–100 |

The original writer at `0x63bdb720` copies the six complete request
bytes in table order. Its byte loads and stores preserve each raw
bit pattern without conversion, arithmetic or packing. The
packaged pointer `0x645a6be0 → 0x643334e8` has bit 0 clear at +0x32.
Under that unchanged configuration, the writer takes the quiet path
and returns 1 natively. Writer diagnostics on the alternate gate
are outside this replay. The checker reads the saved and requested
copies unsigned for Step and sign-extends both operands for the
five shifts.

The checker at `0x63bdaa58` tests the full marker word against 1.
It first checks Step, then the five shift fields in table order.
The first disagreement supplies the stock name
`CheckSetStandardExposureSetting` at `0x63f85d86` and the indexed
format to the stock logger. The Average disagreement tail-branches;
the other five paths call normally. When all values agree or the
marker disables comparisons, the original returns directly with
`0x64407c40` in r0 and restored SP.

```text
FW: LiroSeq ParamCheckErr@CheckSetStandardExposureSetting[<tag>] cur:<decimal> req:<decimal>
```

The verifier checks the original NUL-terminated ASCII, all 129
buffer bytes, text length excluding NUL, and consumer arguments
at `0x6393f794`. The original passes r0=1, r1=buffer, and r2 equal
to the length capped at 128. The consumer does not execute. Delivery,
subsequent reports, physical units and exposure changes remain open.

## Reproduction

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite
index for the pinned image. Place both scripts in PACKET. Run from
a checkout with `d6f385ec` in local Git history. Additional audit
revisions may follow the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Complementary and adjacent pairs exercise all 256 encodings on each
side of each comparison. The replay also covers all 64 simultaneous
mismatch masks, five alternate markers including `0x101`, and 256
equal records. Both extractions produce 3,135 first-consumer stops
and 577 quiet native returns, 3,712 cases each. The receipts match
SHA-256 `56b9e27324e86995318b060583f6d6a85920ca9d4bcd7aa21cd6ec15233dc96e`.

Membership checks six distinct prior DECOMPILED rows, exact writer
and checker instructions, and the original format and source-name
pointers. The six local tag upgrades contribute about 0.048128
overall percentage points. No other exposure-bias tag shares this
six-field checker and writer. No function or command grade is proposed.

### verify.py

```python
"""Render the six stock Standard Exposure diagnostics from their saved and requested bytes."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdb720,0x63bdaa58,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64407f36,0x63f85d86
GATE_SLOT, GATE=0x645a6be0,0x6433351a
NAMES=("StdExposureStep","StdExposureShiftMulti","StdExposureShiftCenter",
       "StdExposureShiftSpot","StdExposureShiftHighlight","StdExposureShiftAverage")
FORMATS=(0x63f82b6b,0x63f82ba7,0x63f82be9,0x63f82c2c,0x63f82c6d,0x63f82cb3)

def typed(value,index):
    return value-256 if index and value>=128 else value


LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdb000,0x63bda000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f82000,0x63f85000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+5)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,32)==b"CheckSetStandardExposureSetting\0"
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if SAVED<=a<a+n<=SAVED+6:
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
        vm.emu_start(SET|1,RETURN,count=120)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        assert self.stores==[(SAVED+i,1,v) for i,v in enumerate(old)]
        vm.mem_write(INPUT+8,bytes(new))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert bytes(vm.mem_read(SAVED,6))==bytes(old) and len(self.stores)==6
        assert vm.mem_read(SAVED-8,8)==self.original(SAVED-8,8)
        assert vm.mem_read(SAVED+6,8)==self.original(SAVED+6,8)
        assert vm.mem_read(SP,32)==b"\xa5"*32
        assert vm.mem_read(STACK,32)==b"\xa5"*32
        i=next((i for i in range(6) if old[i]!=new[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            assert self.reads==([(SAVED+j,1) for j in range(6)] if marker==1 else [])
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetStandardExposureSetting[{NAMES[i]}] cur:{typed(old[i],i)} req:{typed(new[i],i)}".encode()
        assert self.calls==[(FORMATS[i],LABEL,typed(old[i],i)&0xffffffff,typed(new[i],i)&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        assert self.reads==[(SAVED+j,1) for j in range(i+1)]
        return self.text[:self.length].decode()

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
    formats={}
    for tag in NAMES:
        sizes=[len(text) for text in records if f"[{tag}]" in text]
        assert sizes
        formats[tag]={"renders":len(sizes),"min_length":min(sizes),"max_length":max(sizes)}
    return {"formats":formats,"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "no_report_returns":records.count(""),"result_sha256":sha256(json.dumps(records).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check canonical standard exposure labels and original comparison and writer sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FORMATS, LABEL, LOGGER, NAMES, SET, SHA

REFS=("d6f385ec",)


def verify(path,index,refs):
    assert __debug__
    blob=Path(path).read_bytes()
    assert len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(a):
        i=next(cs.disasm(blob[a-BASE:a-BASE+4],a))
        return i.mnemonic,i.op_str
    def pic(load,add,register):
        op,args=instruction(load)
        assert op=="ldr" and args.startswith(f"{register}, [pc, #")
        assert instruction(add)==("add",f"{register}, pc")
        offset=int(args.split("#")[1][:-1],0)
        return (unpack_from("<I",blob,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x4115").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bdaa62)==("cmp","r6, #1")
        assert instruction(0x63bdaa66)==("bne","#0x63bdaafa")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=0x63bdaa6e+24*i
            offset=0x2f6+i
            if i==0:
                assert instruction(compare-6)==("ldrb.w","r2, [r0, #0x2f6]")
                assert instruction(compare-2)==("ldrb","r3, [r4, #8]")
            else:
                assert instruction(compare-8)==("ldrsb.w",f"r2, [r5, #{offset:#x}]")
                req="9" if i==1 else hex(i+8)
                assert instruction(compare-4)==("ldrsb.w",f"r3, [r4, #{req}]")
            source="r1" if i==0 else "r0" if i==5 else "r4"
            assert instruction(0x63bdb72c+6*i if i else 0x63bdb72a)==("strb.w",f"{source}, [r2, #{offset:#x}]")
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            assert instruction(compare+(12 if i<5 else 16))==("bl" if i<5 else "b.w",f"#{LOGGER:#x}")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")
    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((rows[t]["state"],rows[t]["strings"])==("DECOMPILED",1) for t in NAMES)
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "tags":dict(zip(NAMES,map(hex,FORMATS))),"prior_revisions":list(refs)}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or REFS),indent=2))
```
