# E2035 — Exposure bias, step and switch diagnostics

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0771 identifies the original comparison operands. E0767 and E1777
verify the writer and its local completion path. These three
distinct one-format S9R tags share the same original writer and checker.
EvStep and exp_comp use separate pairs and are outside this cohort.

| Tag | Request | Saved | Writer store | Compare | Stock format | Observed bytes |
| --- | --- | --- | --- | --- | --- | ---: |
| sc_ExposureBias | +0x08 s8 | 0x64407e50 s8 | 0x63bde9be | 0x63bd7b30 | 0x63f7eb96 | 75–81 |
| ExposureBiasStep | +0x09 u8 | 0x64407e54 word | 0x63bde9ca | 0x63bd7b46 | 0x63f7ebd2 | 76–88 |
| uc_ExposureBiasSW | +0x0a u8 | 0x64407e4f u8 | 0x63bde9ce | 0x63bd7b5c | 0x63f7ec0f | 77–81 |

The writer at `0x63bde9b4` saves the three fields in the listed
order. It copies the bias and switch byte encodings directly and
zero-extends Step before storing the word. It does not mask or
normalize the switch. Stock slot `0x645a6be0 → 0x643334e8` has
bit 0 clear in byte +0x32. The original writer returns 1 with
restored SP under that quiet gate. Alternate writer logging is
outside this replay.

The checker at `0x63bd7b18` requires marker word 1. It sign-extends
both bias operands, compares Step's full saved word with the
zero-extended request byte, then compares both switch bytes
unsigned. A mismatch in Bias or Step calls the logger and a
mismatch in Switch tail-branches. The verifier stops at the first
consumer of whichever report comes first. Equal or disabled
paths return directly with restored SP and `0x64407c40` in r0.

Step values from the setter are 0–255. Six supplementary
experiments run the original writer, check its saves, then stage
a wider saved Step word whose low byte agrees with the request.
They establish that high bits affect equality and native `%d`
renders the saved word as signed decimal, including both signed
32-bit endpoints. Each is tested at markers 1 and `0x101`.
These staged words establish no wider producer.

The original formatter uses the stock name `CheckSetExposureBias`
at `0x63f85547` to produce NUL-terminated ASCII:

```text
FW: LiroSeq ParamCheckErr@CheckSetExposureBias[<tag>] cur:<decimal> req:<decimal>
```

The replay verifies all 129 buffer bytes and the length excluding
NUL, and checks r0=1, r1=buffer, r2=min(length,128) at `0x6393f794`.
The first consumer does not execute. Delivery, later reports,
physical exposure changes and the units of these values are open.

## Reproduction

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected index
for the stock image. Place both scripts under PACKET. Membership
defaults to merged `14eada64`, and both it and `a2c3c52c` were
checked. All three tags are DECOMPILED in both trees. Optional
audit revisions can follow the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Complementary and adjacent pairs cover all 256 encodings on each
side of each byte comparison. The corpus includes all eight
mismatch masks at marker 1 and five alternate markers, 256 equal
records, and 12 staged Step controls. Each extraction produces
1,549 first-consumer stops and 303 quiet returns in 1,852 cases.
The twin receipt SHA-256 is
`ad80f1af27bd9b2c51c6f5ae7bb05557972f5597f723c09bec8a4bb02d731253`.

The three local diagnostic contracts support DECOMPILED to
SPEC_READY, adding approximately 0.024064 overall percentage
points. No command or function grade is proposed.

### verify.py

```python
"""Render the three stock exposure-bias diagnostics from their saved and requested bytes."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bde9b4,0x63bd7b18,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64407e4f,0x63f85547
FIELDS=((0x64407e50,1),(0x64407e54,4),(0x64407e4f,1))
GATE_SLOT, GATE=0x645a6be0,0x6433351a
NAMES=("sc_ExposureBias","ExposureBiasStep","uc_ExposureBiasSW")
FORMATS=(0x63f7eb96,0x63f7ebd2,0x63f7ec0f)

def typed(value,index):
    if index==0 and value>=128:
        return value-256
    if index==1 and value>=0x80000000:
        return value-0x100000000
    return value


LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bde000,0x63bd7000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7e000,0x63f85000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+8)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,21)==b"CheckSetExposureBias\0"
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if (a,n) in FIELDS:
            assert self.writing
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

    def run(self,old,new,marker,wide=None):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54)): vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,bytes([0xa5])*8192)
        self.stores=[];self.reads=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        vm.mem_write(INPUT+8,bytes(old))
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=120)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        assert self.stores==[(a,n,value) for (a,n),value in zip(FIELDS,old)]
        actual=old.copy()
        for (address,n),value in zip(FIELDS,old):
            assert vm.mem_read(address,n)==value.to_bytes(n,"little")
        if wide is not None:
            assert wide>255 and wide&255==old[1]
            actual[1]=wide
            vm.mem_write(FIELDS[1][0],wide.to_bytes(4,"little"))
        saved=bytes(vm.mem_read(SAVED&~4095,4096))
        vm.mem_write(INPUT+8,bytes(new))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert bytes(vm.mem_read(SAVED&~4095,4096))==saved and len(self.stores)==3
        assert vm.mem_read(SP,32)==b"\xa5"*32
        assert vm.mem_read(STACK,32)==b"\xa5"*32
        i=next((i for i in range(3) if actual[i]!=new[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            assert self.reads==(list(FIELDS) if marker==1 else [])
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetExposureBias[{NAMES[i]}] cur:{typed(actual[i],i)} req:{typed(new[i],i)}".encode()
        assert self.calls==[(FORMATS[i],LABEL,typed(actual[i],i)&0xffffffff,typed(new[i],i)&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        assert self.reads==list(FIELDS[:i+1])
        return self.text[:self.length].decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    for i in range(3):
        for x in range(256):
            old=[0x52]*6;new=old.copy();old[i]=x&255;new[i]=(x^255)&255
            records.append(renderer.run(old,new,1))
            new[i]=(x+1)&255
            records.append(renderer.run(old,new,1))
    for mask in range(8):
        old=[128,255,2]
        new=[v^(255 if mask&(1<<i) else 0) for i,v in enumerate(old)]
        records.append(renderer.run(old,new,1))
        for marker in (0,2,255,0x101,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for v in range(256):
        equal=[(v+11*i)&255 for i in range(3)]
        records.append(renderer.run(equal,equal,1))
    for wide in (0x100,0x10001,0x7fffffff,0x80000000,0x92345680,0xffffffff):
        equal=[0x80,wide&255,0xff]
        for marker in (1,0x101):
            records.append(renderer.run(equal,equal,marker,wide))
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
"""Check canonical exposure-bias labels and original comparison and writer sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FORMATS, LABEL, LOGGER, NAMES, SET, SHA

REFS=("14eada64",)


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
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x4055").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd7b22)==("cmp","r6, #1")
        assert instruction(0x63bd7b26)==("bne","#0x63bd7b70")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=(0x63bd7b30,0x63bd7b46,0x63bd7b5c)[i]
            left=(("ldrsb.w","r2, [r0, #0x210]"),("ldr.w","r2, [r5, #0x214]"),
                  ("ldrb.w","r2, [r5, #0x20f]"))
            right=(("ldrsb.w","r3, [r4, #8]"),("ldrb","r3, [r4, #9]"),
                   ("ldrb","r3, [r4, #0xa]"))
            assert instruction(compare-(8 if i==0 else 6))==left[i]
            assert instruction(compare-(4 if i==0 else 2))==right[i]
            stores=(("strb.w","r1, [r5, #0x210]"),("str.w","r2, [r5, #0x214]"),
                    ("strb.w","r3, [r5, #0x20f]"))
            assert instruction((0x63bde9be,0x63bde9ca,0x63bde9ce)[i])==stores[i]
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            assert instruction(compare+(12 if i<2 else 16))==("bl" if i<2 else "b.w",f"#{LOGGER:#x}")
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
