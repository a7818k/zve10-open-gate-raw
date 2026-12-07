# E2036 — Preview frame-rate setting records

This study uses the 16,674,456-byte ILCE-6400 v2.00 ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 identifies the stock comparison operands and report sites. Each of these four S2C tags has one exact original format.

| Tag | Original writer | Original checker | Saved u32 address | Format |
| --- | --- | --- | --- | --- |
| `ee_frate_mode_req` | `0x63bdc3f0` | `0x63bd9e04` | `0x64407cfc` | `0x63f81b2f` |
| `ee_frate_mode_req_hi_speed` | `0x63bdc3b4` | `0x63bd9e38` | `0x64407d00` | `0x63f81b6d` |
| `ee_frate_mode_by_hdmi` | `0x63bdc378` | `0x63bd9e6c` | `0x64407d04` | `0x63f81bb4` |
| `ee_frate_mode_by_evf` | `0x63bdc33c` | `0x63bd9ea0` | `0x64407d08` | `0x63f81bf6` |

All four writers load request +8 with LDRB and store one zero-extended word. They resolve the same saved-record base, `0x64407c40`, and each changes only its own word. They return 1 with restored SP when the stock configuration word at `0x645a6be0` points to `0x643334e8` and bit 0 of byte +0x32 is clear, as it is in the packaged image. The checker uses the original base getter and full marker word 1. Each checker has one comparison. It loads its lane with LDR.W and compares all 32 saved bits with the zero-extended byte at +8. Equal operands and alternate markers reach native return with r0=`0x64407c40`; alternate markers read none of the four fields.

On a mismatch, the checker tail-branches to the stock formatter. The local report is `FW: LiroSeq ParamCheckErr@<checker>[<tag>] cur:<old> req:<new>`, followed by NUL. The embedded names are `CheckSetStillEeFrameRateMode`, `CheckSetStillHiSpeedEeFrameRateMode`, `CheckSetEeFrameRateMode_HDMI` and `CheckSetEeFrameRateMode_EVF`, in table order. The native saved-word writers supply 0–255. Separately staged checker fixtures with matching low bytes prove the comparison retains high bits, and the signed `%d` spelling for wide saved values includes both signed 32-bit limits. The request prints as nonnegative decimal.

The original formatter returns the length before NUL at `0x6393ff30`. The exact 129-byte buffer persists through first consumer `0x6393f794`, with r0=1, r1=buffer and r2=min(length,128). The consumer body does not execute. Each lane checks every byte encoding for equality and mismatch, plus full-word marker controls (including `0x101` and `0x10001`) and every writer/reader pair. All 3,204 cases have a native writer return, followed by 2,092 checked formatted handoffs and 1,112 native quiet checker returns. Exact saved page contents and stack canaries are preserved as specified. The evidence supports SPEC_READY for the four local report records. It establishes no preview timing units, display path, external interface behavior, or delivered reports.

Membership verifies every exact writer/checker pair, original tagged format and source-name reference and the canonical baseline grades. It passes with both merged `14eada64` and pending `a2c3c52c`. The portable verifier defaults to the merged baseline and needs no unmerged record. The four tag transitions add approximately 0.032086 overall percentage points. No function or command grade changes.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Additional local revisions can follow the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Twin receipt SHA-256 is `6660bee3fbd6a64f7935a20b6d7fed261bd57263df755801a2bb5313f4e81167`.

### verify.py

```python
"""Render four stock local preview frame-rate setting diagnostics."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER, FORMATTED=0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED=0x64407cfc
GATE_SLOT, GATE=0x645a6be0,0x6433351a
ROWS=(
    (0x40e1,0x63bdc3f0,0x63bd9e04,"ee_frate_mode_req","CheckSetStillEeFrameRateMode",0x63f859b1,0x63f81b2f),
    (0x410d,0x63bdc3b4,0x63bd9e38,"ee_frate_mode_req_hi_speed","CheckSetStillHiSpeedEeFrameRateMode",0x63f85bfe,0x63f81b6d),
    (0x40eb,0x63bdc378,0x63bd9e6c,"ee_frate_mode_by_hdmi","CheckSetEeFrameRateMode_HDMI",0x63f85e89,0x63f81bb4),
    (0x40ec,0x63bdc33c,0x63bd9ea0,"ee_frate_mode_by_evf","CheckSetEeFrameRateMode_EVF",0x63f8610d,0x63f81bf6),
)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdc000,0x63bd9000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f81000,0x63f85000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED,end=SAVED+15)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for _,_,_,name,label,label_va,fmt_va in ROWS:
            assert self.original(label_va,len(label)+1)==label.encode()+b"\0"
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(fmt_va,len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if SAVED<=a<a+n<=SAVED+16:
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

    def run(self,lane,old,new,marker,wide=None,reader=None):
        vm=self.vm
        offset=SAVED & 4095
        page=bytearray(self.original(SAVED&~4095,4096))
        # Distinct records detect aliasing. The four writer routes are independent.
        initial=[17,41,65,89]
        for i,raw in enumerate(initial):
            page[offset+4*i:offset+4*i+4]=raw.to_bytes(4,"little")
        vm.mem_write(SAVED&~4095,bytes(page))
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,bytes([0xa5])*8192)
        self.stores=[];self.reads=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        vm.mem_write(INPUT,bytes([0x97])*8+bytes([old])+b"\xfe"*7)
        vm.reg_write(R[0],INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(ROWS[lane][1]|1,RETURN,count=32)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        assert self.stores==[(SAVED+4*lane,4,old)] and not self.reads
        initial[lane]=old
        page[offset+4*lane:offset+4*lane+4]=old.to_bytes(4,"little")
        assert vm.mem_read(SAVED&~4095,4096)==page
        if wide is not None:
            # Explicit wide checker-only fixture, after checking the native writer.
            vm.mem_write(SAVED+4*lane,wide.to_bytes(4,"little"))
            page[offset+4*lane:offset+4*lane+4]=wide.to_bytes(4,"little")
            initial[lane]=wide
        if reader is None:
            reader=lane
        _,_,checker,tag,label,label_va,fmt=ROWS[reader]
        vm.mem_write(INPUT+8,bytes([new]))
        vm.reg_write(R[0],INPUT)
        vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(checker|1,RETURN,count=48000)
        assert vm.mem_read(SAVED&~4095,4096)==page and self.stores==[(SAVED+4*lane,4,old)]
        assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
        assert self.reads==([(SAVED+4*reader,4)] if marker==1 else [])
        current=initial[reader]
        if marker!=1 or current==new:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            return ""
        decimal=current-(1<<32) if current&(1<<31) else current
        expected=f"FW: LiroSeq ParamCheckErr@{label}[{tag}] cur:{decimal} req:{new}".encode()
        assert self.calls==[(fmt,label_va,current,new)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        return expected.decode()


def verify(image):
    renderer=Renderer(image)
    records=[]
    for lane in range(4):
        for v in range(256):
            for other in (v,v^255,(v+1)&255):
                records.append(renderer.run(lane,v,other,1))
        for marker in (0,2,255,0x101,0x10001,0xffffffff):
            for old,new in ((0,1),(255,254),(128,128)):
                records.append(renderer.run(lane,old,new,marker))
        for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
            records.append(renderer.run(lane,wide&255,wide&255,1,wide=wide))
    for writer in range(4):
        for reader in range(4):
            for request in (0x88,(17,41,65,89)[reader]):
                records.append(renderer.run(writer,0x88,request,1,reader=reader))
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "no_report_returns":records.count(""),"result_sha256":sha256(json.dumps(records).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify the four exact S2C preview setting writers and checker labels."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, LOGGER, ROWS, SAVED, SHA


def check(image,index,refs):
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def insn(a):
        i=next(cs.disasm(image[a-BASE:a-BASE+4],a))
        return i.mnemonic,i.op_str

    def word(a):
        return unpack_from("<I",image,a-BASE)[0]

    def pic(load,add,reg):
        op,args=insn(load)
        assert op=="ldr" and args.startswith(f"{reg}, [pc, #")
        assert insn(add)==("add",f"{reg}, pc")
        offset=int(args.split("#")[1][:-1],0)
        return (word(((load+4)&~3)+offset)+add+4)&0xffffffff

    assert pic(0x63be0c7c,0x63be0c7e,"r0")==0x64407c40
    formats={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for i,(command,writer,checker,tag,label,label_va,fmt) in enumerate(ROWS):
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?",(command,)).fetchall()==[
                (writer|1,checker|1)]
            delta=SAVED+4*i-0x64407c40
            assert pic(writer,writer+4,"r2") == 0x64407c40
            assert insn(writer+6)==("ldrb","r1, [r0, #8]")
            assert insn(writer+10)==("str.w",f"r1, [r2, #{delta:#x}]")
            assert insn(writer+20)==("ldrb.w","r3, [r3, #0x32]")
            assert insn(writer+24)==("tst.w","r3, #1")
            assert insn(writer+28)==("beq",f"#{writer+0x26:#x}")
            assert insn(writer+0x26)==("movs","r0, #1")
            assert insn(checker+6)==("bl","#0x63be0c7c")
            assert insn(checker+10)==("cmp","r5, #1")
            assert insn(checker+12)==("bne",f"#{checker+0x28:#x}")
            assert insn(checker+14)==("ldr.w",f"r2, [r0, #{delta:#x}]")
            assert insn(checker+18)==("ldrb","r3, [r4, #8]")
            assert insn(checker+20)==("cmp","r2, r3")
            assert insn(checker+22)==("beq",f"#{checker+0x28:#x}")
            assert pic(checker+24,checker+28,"r0")==fmt
            assert pic(checker+26,checker+30,"r1")==label_va
            assert insn(checker+36)==("b.w",f"#{LOGGER:#x}")
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()==[
                (checker,checker+28)]
            assert image[label_va-BASE:label_va-BASE+len(label)+1]==label.encode()+b"\0"
            formats[tag]=hex(fmt)
    assert len(formats)==len(set(formats.values()))==4
    assert insn(0x6393ff46)==("bl","#0x6393f794")
    path="docs/avcam-map/shards/S2C_isp_imaging.json"
    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))
        items=[r for r in shard["items"]["tags"] if r["tag"] in formats]
        assert len(items)==4
        assert {r["tag"]:(r["state"],r["strings"]) for r in items}=={k:("DECOMPILED",1) for k in formats}
    return {"image_sha256":SHA,"shard":"2C","denominator":58144,"refs":refs,"formats":formats}


if __name__=="__main__":
    print(json.dumps(check(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
