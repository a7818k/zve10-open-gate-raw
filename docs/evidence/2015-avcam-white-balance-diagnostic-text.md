# E2015 — White-balance diagnostic text

The reference is the stock ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0770 and E0771 establish the typed operands and exact report edges. E0774 provides the surrounding white-balance setting context. The seven sole formats below are S9R tag rows.

| Tag | Request offset and type | Saved address and type | Exact format |
| --- | --- | --- | --- |
| `wb_mode` | +0x08 u8 | `0x64408264` u32 | `0x63f7d3d2` |
| `wb_adjust_LB` | +0x09 s8 | `0x64408268` s8 | `0x63f7d406` |
| `wb_adjust_CC` | +0x0a s8 | `0x64408269` s8 | `0x63f7d43f` |
| `wb_adjust_LB_Decimal` | +0x0b s16 LE | `0x6440826a` s16 | `0x63f7d478` |
| `wb_adjust_CC_Decimal` | +0x0d s16 LE | `0x6440826c` s16 | `0x63f7d4b9` |
| `wb_color_temp` | +0x0f u8 | `0x64408270` u8 | `0x63f7d4fa` |
| `wb_daylight_level` | +0x10 s8 | `0x64408271` s8 | `0x63f7d534` |

Original setter `0x63bdef88` saves LB before mode, then CC, the two decimal halfwords, temperature, daylight and a neighboring byte from request +0x11. Mode is zero-extended to u32. The setter assembles each unaligned request halfword from consecutive bytes. The original pointer slot `0x645a6be0` points to `0x643334e8`, whose packaged byte +0x32 has bit 0 clear. Under that unchanged condition the original setter returns 1 directly. The checker `0x63bd68c4` reads fields in table order only when the full marker is 1. The neighboring setter byte is outside the checker comparisons.

The checker treats the mode as a full saved word for equality. Its `%d` conversion treats that word as signed at the formatting boundary. The stock setter produces only 0–255. Seven separately identified fixtures stage a wide saved checker word after verifying the setter output. They establish magnitude, sign and same-low-byte mismatch, including the signed 32-bit endpoints. The three signed-byte pairs and the two signed-halfword pairs sign-extend on both sides. The decimal tags format integer values as supplied. Units, fractional interpretation, photographic enum validity and downstream color processing remain open.

A selected mismatch executes the original formatter to generate `FW: LiroSeq ParamCheckErr@CheckSetWBMode[<tag>] cur:<old> req:<new>`. At `0x6393ff30` r0 contains its byte length excluding NUL. At the first consumer entry `0x6393f794` the source registers are r0=1, r1=buffer and r2=min(length,128). The replay checks exact ASCII and NUL, full 129-byte buffer contents through handoff, the saved page and private stack canaries. It stops before consumer execution. The equal and marker-disabled cases reach native checker return with r0=`0x64407c40` and restored SP. Disabled marker fixtures include `0x101` to distinguish the full-word gate.

Byte-field lanes exercise all encodings independently. Halfword fixtures exercise every constituent byte, sign transitions, signed limits and powers-of-ten boundaries. All 128 mismatch subsets verify the first report reached at marker 1 and quiet returns at five disabled markers. Later-lane fixtures keep earlier lanes equal. Earlier reports use a call, and daylight uses a tail branch. Report delivery and subsequent comparisons following a consumer return are outside the measured contract.

Membership establishes all seven canonical single-format rows and resolves the original PIC format and source-name pointers. Three sites also appear in the generic index. All six earlier report calls and the final tail branch are checked directly. Baseline grades are DECOMPILED on `14eada64` and the refreshed color-depth branch `92d76b97`. The evidence supports SPEC_READY for the local records. No function or command grade changes.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Additional revisions for membership can be passed after the index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64
```

Each run completes 5,719 cases, with 4,822 verified first-consumer handoffs and 897 quiet returns.

The twin receipt SHA-256 is `3446615dbb355b5591bdc2dbabf0d40346e0620bdff31a45779d4bb33a0da066`.

### verify.py

```python
"""Render the seven stock white-balance diagnostics from their saved and requested bytes."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdef88,0x63bd68c4,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64408264,0x63f85606
GATE_SLOT, GATE=0x645a6be0,0x6433351a
ORDER=(1,0,2,3,4,5,6,7)
FIELDS=((0x08,0,4,8),(0x09,4,1,-8),(0x0a,5,1,-8),(0x0b,6,2,-16),
        (0x0d,8,2,-16),(0x0f,12,1,8),(0x10,13,1,-8),(0x11,14,1,8))
NAMES=("wb_mode","wb_adjust_LB","wb_adjust_CC","wb_adjust_LB_Decimal",
       "wb_adjust_CC_Decimal","wb_color_temp","wb_daylight_level")
FORMATS=(0x63f7d3d2,0x63f7d406,0x63f7d43f,0x63f7d478,0x63f7d4b9,0x63f7d4fa,0x63f7d534)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bde000,0x63bd6000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7d000,0x63f85000,0x643aa000,0x6455e000,0x64408000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+14)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,15)==b"CheckSetWBMode\0"
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if SAVED<=a<a+n<=SAVED+15:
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

    def run(self,old,new,marker,wide=None,extra=0x76):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54)): vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,bytes([0xa5])*8192)
        self.stores=[];self.reads=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        def request(values, extra):
            message=bytearray(b"\x9e"*0x18)
            for (offset,_,_,width),value in zip(FIELDS,(*values,extra)):
                n=abs(width)//8
                message[offset:offset+n]=value.to_bytes(n,"little")
            vm.mem_write(INPUT,bytes(message))

        request(old,extra)
        vm.reg_write(R[0],INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=64)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        expected_stores=[(SAVED+FIELDS[i][1],FIELDS[i][2],(*old,extra)[i]) for i in ORDER]
        assert self.stores==expected_stores
        original_page=self.original(SAVED & ~4095,4096)
        page=bytearray(original_page)
        for address,n,value in expected_stores:
            at=address-(SAVED & ~4095)
            page[at:at+n]=value.to_bytes(n,"little")
        assert vm.mem_read(SAVED & ~4095,4096)==page
        # Separate wide-mode fixture. The setter only produces zero-extended mode bytes.
        if wide is not None:
            vm.mem_write(SAVED,wide.to_bytes(4,"little"))
            at=SAVED & 4095
            page[at:at+4]=wide.to_bytes(4,"little")
        request(new,extra^255)
        vm.reg_write(R[0],INPUT)
        vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert vm.mem_read(SAVED & ~4095,4096)==page and self.stores==expected_stores
        assert vm.mem_read(SP,32)==b"\xa5"*32
        assert vm.mem_read(STACK,32)==b"\xa5"*32

        def signed(value,bits):
            return value-(1<<bits) if bits>0 and value & (1<<(bits-1)) else value

        old_typed=[signed(value,-field[3]) for value,field in zip(old,FIELDS)]
        new_typed=[signed(value,-field[3]) for value,field in zip(new,FIELDS)]
        if wide is not None:
            old_typed[0]=signed(wide,32)
        i=next((i for i,(a,b) in enumerate(zip(old_typed,new_typed)) if a!=b),None)
        expected_reads=[(SAVED+delta,n) for _,delta,n,_ in FIELDS[:7]]
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            assert self.reads==(expected_reads if marker==1 else [])
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetWBMode[{NAMES[i]}] cur:{old_typed[i]} req:{new_typed[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,old_typed[i]&0xffffffff,new_typed[i]&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        assert self.reads==expected_reads[:i+1]
        return expected.decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    for i in range(7):
        mask=(1<<abs(FIELDS[i][3]))-1
        values=range(256) if mask==255 else sorted({
            *(x<<8 for x in range(256)),*range(256),0x7fff,0x8001,0xffff,
            *((k+delta)&65535 for k in (10,100,1000,10000,-10,-100,-1000,-10000)
              for delta in (-1,0,1))})
        for x in values:
            old=[0x52]*7
            new=old.copy()
            old[i]=x
            for value in (x^mask,(x+1)&mask):
                new[i]=value
                records.append(renderer.run(old,new,1,extra=x&255))
    for mask in range(128):
        old=[0,1,127,0x7fff,0x8000,255,128]
        new=[v^((1<<abs(FIELDS[i][3]))-1) if mask&(1<<i) else v for i,v in enumerate(old)]
        for marker in (1,0,2,255,0x101,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for v in range(256):
        equal=[(v+11*i)&((1<<abs(field[3]))-1) for i,field in enumerate(FIELDS[:7])]
        equal[3]=v*257
        equal[4]=(255-v)*257
        records.append(renderer.run(equal,equal,1))
    for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
        equal=[wide&255,2,3,4,5,6,7]
        records.append(renderer.run(equal,equal,1,wide=wide))
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "no_report_returns":records.count(""),"result_sha256":sha256(json.dumps(records).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check exact S9R white-balance tag ownership and original formatting call sites."""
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
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x400c").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd68ce)==("cmp","r6, #1")
        assert instruction(0x63bd68d2)==("bne","#0x63bd6988")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=(0x63bd68da,0x63bd68f2,0x63bd690a,0x63bd6928,0x63bd6946,0x63bd695c,0x63bd6974)[i]
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            indexed=db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()
            assert indexed==([(CHECK,compare+8)] if i in (3,5,6) else [])
            site=compare+(16 if i==6 else 12)
            assert instruction(site)==("b.w" if i==6 else "bl",f"#{LOGGER:#x}")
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
