# E2014 — RGB matrix diagnostic text

The packaged ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`
with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0780 verifies the comparisons, and E0774 verifies the original saved
matrix writer. This replay extends the ten single-format S9R tags to the
first consumer of their complete stock diagnostic text.

| Indexed tag | Request offset | Saved field | Compare PC | Format pointer | Verified text bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| ss_RGBMatrixRR | +0x08 | 0x64408296 | 0x63bda1a0 | 0x63f81fc5 | 73–81 |
| ss_RGBMatrixRG | +0x0a | 0x64408298 | 0x63bda1be | 0x63f82000 | 73–81 |
| ss_RGBMatrixRB | +0x0c | 0x6440829a | 0x63bda1dc | 0x63f8203b | 72–81 |
| ss_RGBMatrixGR | +0x0e | 0x6440829c | 0x63bda1fa | 0x63f82076 | 72–81 |
| ss_RGBMatrixGG | +0x10 | 0x6440829e | 0x63bda218 | 0x63f820b1 | 72–81 |
| ss_RGBMatrixGB | +0x12 | 0x644082a0 | 0x63bda236 | 0x63f820ec | 73–81 |
| ss_RGBMatrixBR | +0x14 | 0x644082a2 | 0x63bda254 | 0x63f82127 | 73–81 |
| ss_RGBMatrixBG | +0x16 | 0x644082a4 | 0x63bda272 | 0x63f82162 | 73–81 |
| ss_RGBMatrixBB | +0x18 | 0x644082a6 | 0x63bda290 | 0x63f8219d | 73–81 |
| RGBMatrixSW | +0x1a | 0x644082a8 | 0x63bda2a6 | 0x63f821d8 | 68–72 |

The native writer at `0x63bdad88` assembles nine little-endian
halfwords from adjacent byte reads, stores them in order and copies
the switch as a byte. It returns 1. The checker at `0x63bda180`
uses marker 1 to enable comparisons in the table's order. Its
full-word gate makes `0x101` quiet. Saved halfwords sign-extend
via LDRSH. Request bytes are assembled little-endian and then
sign-extended via SXTH. Both switch operands zero-extend, and the
entire byte participates. A checker run with matching operands or
a disabled marker returns directly with `0x64407c40` in r0.

The first mismatch passes the stock format and the string
`CheckSetRGBMatrix` at `0x63f8640f` to the logger at `0x6393ff0c`.
The final switch site is a tail branch. The nine other sites
are ordinary link branches. The verifier checks the native formatter
output as NUL-terminated ASCII under the packaged locale and initializer
state. The two `%d` conversions render signed decimal coefficients
and nonnegative decimal switch values.

```text
FW: LiroSeq ParamCheckErr@CheckSetRGBMatrix[<tag>] cur:<decimal> req:<decimal>
```

The text lengths exclude NUL. At the first consumer entry
`0x6393f794`, the original supplies r0=1, r1=local buffer and
r2=length capped at 128. Every possible text for the admitted
operands fits below the cap. The replay checks the entire 129-byte
buffer before and at the handoff and stops before executing the
consumer. The proof covers each named format as the first reachable
mismatch. Delivery, subsequent comparisons after delivery and the
effect on pixels remain open.

## Reproduction

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched
SQLite index. Save both scripts under PACKET and run from a checkout
with the pinned prior revisions in local history. Membership confirms
the original writer and checker pair, uniquely indexed format and
source pointers, native branches and ten prior DECOMPILED grades. The canonical string cross-reference table records five of the ten sites. All ten resolve directly from stock instructions.
The defaults are main `14eada64`, integration `f0f1bfa0` and E2007
head `27b5e6df`. Optional audit refs may follow the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The nine coefficient fields use 25 representative signed halfwords
with isolated low-byte, high-byte and sign-bit changes, including
both signed limits. These are samples of the halfword domain.
The switch covers all 256 raw values independently on each side
with complementary and adjacent mismatches, and includes all 256
equal switch pairs. The replay tests all 1,024 simultaneous mismatch
subsets with marker 1 and five alternate marker words. Both stock
extractions gave 2,210 exact first-consumer stops and 5,377 quiet
returns, 7,587 cases each. The receipt SHA-256 is
`36943dc565676ddc921c4cf0812d11e2abf5d9d0026e7bf67572d7c784043914`.

The ten DECOMPILED to SPEC_READY tag proposals, scoped to the local
fixed-format records as in E2007, contribute approximately 0.080214
percentage points. There is no additional function or settings credit.

### verify.py

```python
"""Render the ten stock RGB matrix diagnostics through the first local text consumer."""
from hashlib import sha256
from pathlib import Path
from struct import pack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdad88,0x63bda180,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64408296,0x63f8640f
NAMES=tuple("ss_RGBMatrix"+row+col for row in "RGB" for col in "RGB")+("RGBMatrixSW",)
FORMATS=tuple(0x63f81fc5+0x3b*i for i in range(10))
OFFSETS=tuple(2*i for i in range(10))
WIDTHS=(2,)*9+(1,)

def payload(values):
    return pack("<9hB",*values)


LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bda000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f81000,0x63f82000,0x63f86000,0x643aa000,0x6455e000,0x64408000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+18)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,18)==b"CheckSetRGBMatrix\0"
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if SAVED<=a<a+n<=SAVED+19:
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
        vm.mem_write(INPUT+8,payload(old))
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        assert self.stores==[(SAVED+o,w,old[i]&((1<<(8*w))-1)) for i,(o,w) in enumerate(zip(OFFSETS,WIDTHS))]
        vm.mem_write(INPUT+8,payload(new))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert bytes(vm.mem_read(SAVED,19))==payload(old) and len(self.stores)==10
        assert vm.mem_read(SAVED-8,8)==self.original(SAVED-8,8)
        assert vm.mem_read(SAVED+19,8)==self.original(SAVED+19,8)
        assert vm.mem_read(SP,32)==b"\xa5"*32
        assert vm.mem_read(STACK,32)==b"\xa5"*32
        i=next((i for i in range(10) if old[i]!=new[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            assert self.reads==([(SAVED+o,w) for o,w in zip(OFFSETS,WIDTHS)] if marker==1 else [])
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetRGBMatrix[{NAMES[i]}] cur:{old[i]} req:{new[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,old[i]&0xffffffff,new[i]&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        assert self.reads==[(SAVED+o,w) for o,w in list(zip(OFFSETS,WIDTHS))[:i+1]]
        return self.text[:self.length].decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    coefficient_samples=(-32768,-32767,-16384,-257,-256,-255,-129,-128,-127,-2,-1,
                         0,1,2,127,128,129,254,255,256,257,16384,32512,32766,32767)
    for i in range(10):
        for x in (coefficient_samples if i<9 else range(256)):
            old=[-64,19,-33,57,0,-4,250,-720,496,0x52]
            old[i]=x
            new=old.copy()
            if i<9:
                new[i]=x^0xff
                records.append(renderer.run(old,new,1))
                new[i]=x^0x100
                records.append(renderer.run(old,new,1))
                new[i]=((x+32768)^0x8000)-32768
                records.append(renderer.run(old,new,1))
            else:
                new[i]=x^255
                records.append(renderer.run(old,new,1))
                new[i]=(x+1)&255
                records.append(renderer.run(old,new,1))
    for mask in range(1024):
        old=[-32768,-257,-1,0,1,255,256,32766,32767,0]
        new=[(v^(-1 if i<9 else 255)) if mask&(1<<i) else v for i,v in enumerate(old)]
        records.append(renderer.run(old,new,1))
        for marker in (0,2,255,0x101,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for v in range(256):
        equal=[coefficient_samples[(v+i)%len(coefficient_samples)] for i in range(9)]+[v]
        records.append(renderer.run(equal,equal,1))
    stats={}
    for tag in NAMES:
        sizes=[len(text) for text in records if f"[{tag}]" in text]
        assert sizes
        stats[tag]={"renders":len(sizes),"min_length":min(sizes),"max_length":max(sizes)}
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "no_report_returns":records.count(""),"formats":stats,"result_sha256":sha256(json.dumps(records).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check canonical RGB matrix labels and original comparison and writer sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FORMATS, LABEL, LOGGER, NAMES, SET, SHA

REFS=("14eada64","f0f1bfa0","27b5e6df")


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
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x40f3").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bda18a)==("cmp","r6, #1")
        assert instruction(0x63bda18e)==("bne.w","#0x63bda2ba")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=0x63bda1a0+30*i if i<9 else 0x63bda2a6
            xrefs=db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()
            assert xrefs==([(CHECK,compare+8)] if i in (0,2,4,6,8) else [])
            offset=f"#{0x656+2*i:#x}"
            if i<9:
                base="r0" if i==0 else "r5"
                assert instruction(compare-6)==("ldrsh.w",f"r2, [{base}, {offset}]")
                assert instruction(compare-2)==("sxth","r3, r3")
                assert instruction(0x63bdad94+12*i)==("strh.w",f"r2, [r3, {offset}]")
            else:
                assert instruction(compare-6)==("ldrb.w",f"r2, [r5, {offset}]")
                assert instruction(compare-2)==("ldrb","r3, [r4, #0x1a]")
                assert instruction(0x63bdadfc)==("strb.w",f"r2, [r3, {offset}]")
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            assert instruction(compare+(12 if i<9 else 16))==("bl" if i<9 else "b.w",f"#{LOGGER:#x}")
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
