# E2023 — Standalone color-correction bank diagnostics

The reference is the stock ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0780 establishes the original comparisons and E0774 the surrounding setter behavior. The ten proposed S9R tags each have one original format in the standalone color-correction setting. They use distinct addresses and labels from picture-profile color correction.

| Tag | Request offset | Saved field | Operand type | Original compare | Format |
| --- | --- | --- | --- | --- | --- |
| `us_color_correct_phase1` | +0x0a | `0x644082cc` | u16 LE | `0x63bd959e` | `0x63f810e7` |
| `uc_color_correct_range1` | +0x0c | `0x644082ce` | u8 | `0x63bd95b4` | `0x63f8112b` |
| `uc_color_correct_saturation1` | +0x0d | `0x644082cf` | u8 | `0x63bd95ca` | `0x63f8116f` |
| `sc_color_correct_rgain1` | +0x0e | `0x644082d0` | s8 | `0x63bd95e2` | `0x63f811b8` |
| `sc_color_correct_bgain1` | +0x0f | `0x644082d1` | s8 | `0x63bd95fa` | `0x63f811fc` |
| `us_color_correct_phase2` | +0x10 | `0x644082d2` | u16 LE | `0x63bd9616` | `0x63f81240` |
| `uc_color_correct_range2` | +0x12 | `0x644082d4` | u8 | `0x63bd962c` | `0x63f81284` |
| `uc_color_correct_saturation2` | +0x13 | `0x644082d5` | u8 | `0x63bd9642` | `0x63f812c8` |
| `sc_color_correct_rgain2` | +0x14 | `0x644082d6` | s8 | `0x63bd965a` | `0x63f81311` |
| `sc_color_correct_bgain2` | +0x15 | `0x644082d7` | s8 | `0x63bd9672` | `0x63f81355` |

Setter `0x63bdc6ac` writes two zero-extended selector words, followed by the ten bank fields. Within each bank the native writer stores range before phase, then saturation and red and blue gains. Each phase is assembled from two little-endian input bytes and stored as a halfword. The other fields are stored as raw bytes. The packaged pointer slot `0x645a6be0` points to `0x643334e8`, where byte +0x32 bit 0 is clear. Under that unchanged condition the setter is quiet and returns 1 with restored SP. The verifier checks every ordered store and the full saved settings page after the setter and checker.

Checker `0x63bd9554` tests the full marker word against 1. At marker 1 it checks the two selector words before the banks, then reads saved fields in table order. Its path checks phase before range, bank 1 before bank 2. Equal selector operands allow both banks to be reached regardless of selector values in the tested byte domain. The two selector mismatches are precedence controls with no proposed grade changes. Quiet checker paths return directly with saved-record base `0x64407c40` in r0 and restored SP. Disabled markers include `0x101`; the checker reads no saved fields in those fixtures.

On a selected mismatch the original formatter produces `FW: LiroSeq ParamCheckErr@CheckSetColorCorrect[<tag>] cur:<old> req:<new>`. Both operands use `%d`, which yields nonnegative decimal for the unsigned phase, range and saturation values and signed decimal for the gains. The verifier checks the exact 129-byte buffer including its NUL and remaining zero bytes, native return length at `0x6393ff30` and r0=1, r1=buffer and r2=min(length,128) at `0x6393f794`. The original consumer does not execute. All reported comparisons before the final blue-gain mismatch use ordinary calls, and that final mismatch tail-branches. The replay establishes first-report precedence given equal earlier operands and does not cover multiple consumer handoffs within one checker invocation.

Isolated byte-field tests cover all 256 encodings on both operands. Phase fixtures cover all constituent bytes independently, values around powers of ten, `0x7fff`, `0x8000` and `0xffff`; the halfword Cartesian domain is not exhaustively enumerated. Every one of 1,024 bank mismatch masks runs at marker 1 and five disabled markers. Both extractions complete 12,628 cases with 7,251 verified first-consumer stops and 5,377 quiet returns. The proposed SPEC_READY grades apply only to the local named diagnostic records, with no changes to functions, commands or selectors. Settings interpretation, rendered image effects and delivery remain outside the proof.

The membership verifier checks exact S9R rows at `fe028e27`, loaded operand widths, and the original PC-relative format and source-name pointer at every branch. The first-party index includes two of the ten proposed format references. Direct stock instruction checks establish all ten.

## Reproduction

Save both scripts together under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Additional local revisions can be supplied after the index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" fe028e27
```

The twin receipt SHA-256 is `4c571c710b956023defca6f8bf1b3ce8693ea19f4f27d799161825e3dca07abd`.

### verify.py

```python
"""Render the ten stock standalone color-correction diagnostics from their saved and requested bytes."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdc6ac,0x63bd9554,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x644082c4,0x63f866e0
GATE_SLOT, GATE=0x645a6be0,0x6433351a
ORDER=(0,1,3,2,4,5,6,8,7,9,10,11)
FIELDS=((0x08,0,4,8),(0x09,4,4,8),(0x0a,8,2,16),(0x0c,10,1,8),
        (0x0d,11,1,8),(0x0e,12,1,-8),(0x0f,13,1,-8),(0x10,14,2,16),
        (0x12,16,1,8),(0x13,17,1,8),(0x14,18,1,-8),(0x15,19,1,-8))
NAMES=("uc_color_correct_type","uc_color_correct_ch","us_color_correct_phase1","uc_color_correct_range1",
       "uc_color_correct_saturation1","sc_color_correct_rgain1","sc_color_correct_bgain1","us_color_correct_phase2",
       "uc_color_correct_range2","uc_color_correct_saturation2","sc_color_correct_rgain2","sc_color_correct_bgain2")
FORMATS=(0x63f81065,0x63f810a7,0x63f810e7,0x63f8112b,0x63f8116f,0x63f811b8,
         0x63f811fc,0x63f81240,0x63f81284,0x63f812c8,0x63f81311,0x63f81355)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdc000,0x63bd9000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f81000,0x63f86000,0x643aa000,0x6455e000,0x64408000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+19)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,21)==b"CheckSetColorCorrect\0"
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if SAVED<=a<a+n<=SAVED+20:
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
        def request(values):
            message=bytearray(b"\x9e"*0x18)
            for (offset,_,_,width),value in zip(FIELDS,values):
                n=abs(width)//8
                message[offset:offset+n]=value.to_bytes(n,"little")
            vm.mem_write(INPUT,bytes(message))

        request(old)
        vm.reg_write(R[0],INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=100)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        expected_stores=[(SAVED+FIELDS[i][1],FIELDS[i][2],old[i]) for i in ORDER]
        assert self.stores==expected_stores
        original_page=self.original(SAVED & ~4095,4096)
        page=bytearray(original_page)
        for address,n,value in expected_stores:
            at=address-(SAVED & ~4095)
            page[at:at+n]=value.to_bytes(n,"little")
        assert vm.mem_read(SAVED & ~4095,4096)==page
        request(new)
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
        i=next((i for i,(a,b) in enumerate(zip(old_typed,new_typed)) if a!=b),None)
        expected_reads=[(SAVED+delta,n) for _,delta,n,_ in FIELDS]
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            assert self.reads==(expected_reads if marker==1 else [])
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetColorCorrect[{NAMES[i]}] cur:{old_typed[i]} req:{new_typed[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,old_typed[i]&0xffffffff,new_typed[i]&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        assert self.reads==expected_reads[:i+1]
        return expected.decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    for i in range(2,12):
        mask=(1<<abs(FIELDS[i][3]))-1
        values=range(256) if mask==255 else sorted({
            *(x<<8 for x in range(256)),*range(256),0x7fff,0x8001,0xffff,
            *(k+delta for k in (10,100,1000,10000) for delta in (-1,0,1))})
        for x in values:
            old=[0x52]*12
            new=old.copy()
            old[i]=x
            for value in (x^mask,(x+1)&mask):
                new[i]=value
                records.append(renderer.run(old,new,1))
    for mask in range(1024):
        old=[7,11,0x8055,1,127,0x80,0xff,0xff01,128,255,127,0x80]
        new=[v^((1<<abs(FIELDS[i][3]))-1) if i>=2 and mask&(1<<(i-2)) else v
             for i,v in enumerate(old)]
        records.append(renderer.run(old,new,1))
        for marker in (0,2,255,0x101,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for value in range(256):
        equal=[(value+11*i)&255 for i in range(12)]
        equal[2]=value*257
        equal[7]=(255-value)*257
        records.append(renderer.run(equal,equal,1))
    # Selector mismatches are placement controls, with no grade proposal.
    for i in (0,1):
        old=[1]*12
        new=[128]*12
        new[:i]=old[:i]
        records.append(renderer.run(old,new,1))
    # Equal raw selectors from both ends of the byte domain still admit both banks.
    for selectors in ((0,0),(1,1),(2,5),(128,254),(255,255)):
        for i in range(2,12):
            old=[*selectors,*([17]*10)]
            new=old.copy()
            new[i]=249
            records.append(renderer.run(old,new,1))
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "no_report_returns":records.count(""),"result_sha256":sha256(json.dumps(records).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check exact S9R standalone color-correction tag ownership and original formatting call sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FIELDS, FORMATS, LABEL, LOGGER, NAMES, SET, SHA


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
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x40c8").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd955e)==("cmp","r6, #1")
        assert instruction(0x63bd9562)==("bne.w","#0x63bd9686")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=(0x63bd956c,0x63bd9582,0x63bd959e,0x63bd95b4,0x63bd95ca,0x63bd95e2,
                     0x63bd95fa,0x63bd9616,0x63bd962c,0x63bd9642,0x63bd965a,0x63bd9672)[i]
            request,delta,width,bits=FIELDS[i]
            saved_offset=0x684+delta
            if width==2:
                assert instruction(compare-12)==("ldrb",f"r1, [r4, #{request+1:#x}]")
                assert instruction(compare-10)==("ldrb",f"r3, [r4, #{request:#x}]")
                assert instruction(compare-8)==("ldrh.w",f"r2, [r5, #{saved_offset:#x}]")
                assert instruction(compare-4)==("orr.w","r3, r3, r1, lsl #8")
            else:
                request_size=4 if bits<0 else 2
                src="r0" if i==0 else "r5"
                saved_op="ldr.w" if width==4 else ("ldrsb.w" if bits<0 else "ldrb.w")
                assert instruction(compare-request_size-4)==(saved_op,f"r2, [{src}, #{saved_offset:#x}]")
                request_text=str(request) if request<10 else hex(request)
                request_op="ldrsb.w" if bits<0 else "ldrb"
                assert instruction(compare-request_size)==(request_op,f"r3, [r4, #{request_text}]")
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            indexed=db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()
            assert indexed==([(CHECK,compare+8)] if i in (0,3,8) else [])
            site=compare+(16 if i==11 else 12)
            assert instruction(site)==("b.w" if i==11 else "bl",f"#{LOGGER:#x}")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")

    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((rows[name]["state"],rows[name]["strings"])==("DECOMPILED",1) for name in NAMES)
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,"single_format_proposals":len(FORMATS)-2,
            "setter":hex(SET),"comparator":hex(CHECK),"prior_revisions":refs}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or ["fe028e27"]),indent=2))
```
