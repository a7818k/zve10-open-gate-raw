# E2117 — S1 key, Enter key and housing setting reports

E0771 identified the original comparisons for three single-string S9R tags. The original firmware stores one independent unsigned value for each field. With the packaged trace bit clear, each writer zero-extends the input byte at offset 8 into its 32-bit field and returns one. The two adjacent key words retain different values after either write order. The housing word is separate.

| Tag | Saved word | Writer entry | Checker entry | Comparison | Format pointer |
| --- | --- | --- | --- | --- | --- |
| housing | 0x644084a0 | 0x63bddc88 | 0x63bd7980 | 0x63bd7994 | 0x63f7e9bb |
| s1_key_on | 0x64407dcc | 0x63bdcab4 | 0x63bd90b4 | 0x63bd90c8 | 0x63f80a5c |
| enter_key_on | 0x64407dd0 | 0x63bdca78 | 0x63bd90e8 | 0x63bd90fc | 0x63f80a92 |

Each checker receives a directly supplied marker. With marker one it reads the entire saved word and compares it with an unsigned request byte. Equality returns quietly. A difference formats the saved word in signed decimal followed by the requested byte. The probe checks the original pointers, the bytes up to and including the NUL, the following padding, the reported length and the arguments at the first formatted handoff. It stops before the consumer executes. Other tested marker values returned without a saved-word read. The experiments describe local diagnostic values. Physical button events, housing detection and eventual delivery of the formatted message are outside the measured behavior.

Both unmodified ILCE-6400 v2.00 extractions reproduced 2,424 checker trials each. The corpus covers every byte value for each writer, wider prepared words for the checkers, seven marker values and all six interleavings of the three writes. There were 1,578 formatted outputs and 846 quiet returns. All checked neighbors and saved registers kept their expected values. The independent result files have SHA-256 `efd1ae653b9306828bc71ffbd4dec8460bd9f92a4b5f3a7af4ddd730100c3299`.

At both 14eada64 and 769ff0dc, these three tags are DECOMPILED. The original tables, the index's unique format references and the measured storage and reports support SPEC_READY for the three local diagnostics.

## Reproduction

Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Each input is a 16,674,456-byte stock image, loaded at 0x635c6000, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts together, use the repository's identity-matched index with string references, then run from the repository root.

```sh
python "$PACKET/membership.py" "$IMAGE_A" "$INDEX" 14eada64 769ff0dc
python "$PACKET/membership.py" "$IMAGE_B" "$INDEX" 14eada64 769ff0dc
python "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

### verify.py

```python
"""Replay the local S1 key, Enter key and housing reports on the identity-checked stock image."""
from dataclasses import dataclass
from hashlib import sha256
import json
from itertools import permutations, product
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SAVED, SAVED_END = 0x64407dcc, 0x644084a4
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bd7000, 0x63bd9000, 0x63bdc000, 0x63bdd000, 0x63be0000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7e000, 0x63f80000,
        0x63f85000, 0x63f86000, 0x643aa000, 0x6455e000, 0x64407000, 0x64408000, 0x645a6000, 0x64333000)
STACK, INPUT, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK + 0x1f00
REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)


@dataclass(frozen=True)
class Setting:
    tag: str
    label: str
    command_id: int
    row: int
    writer: int
    checker: int
    compare: int
    saved: int
    format_va: int
    label_va: int


SETTINGS = (
    Setting("housing","CheckSetHousingMode",0x404d,0x645777b8,0x63bddc88,0x63bd7980,
            0x63bd7994,0x644084a0,0x63f7e9bb,0x63f85a5a),
    Setting("s1_key_on","CheckSetS1KeyOn",0x40b2,0x64577d58,0x63bdcab4,0x63bd90b4,
            0x63bd90c8,0x64407dcc,0x63f80a5c,0x63f862d5),
    Setting("enter_key_on","CheckSetEnterKeyOn",0x40b3,0x64577d68,0x63bdca78,0x63bd90e8,
            0x63bd90fc,0x64407dd0,0x63f80a92,0x63f85c4a),
)


def signed(value, bits):
    return value - (1 << bits) if value & (1 << (bits-1)) else value


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
        self.image = image
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in CODE + DATA:
            perms = u.UC_PROT_READ
            if page in CODE:
                perms |= u.UC_PROT_EXEC
            if page in (LOCALE & ~4095, INIT & ~4095, SAVED & ~4095, SAVED_END & ~4095):
                perms |= u.UC_PROT_WRITE
            vm.mem_map(page, 4096, perms)
            vm.mem_write(page, self.original(page, 4096))
        vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(INPUT, 4096, u.UC_PROT_READ)
        vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=SAVED, end=SAVED_END-1)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.gate_read, begin=0x6433351a, end=0x6433351a)
        for addr in (LOGGER, FORMATTED, CONSUMER):
            vm.hook_add(u.UC_HOOK_CODE, self.stop, begin=addr, end=addr)
        assert int.from_bytes(self.original(0x645a6be0, 4), "little") == 0x643334e8
        assert self.original(0x6433351a, 1)[0] & 1 == 0
        for setting in SETTINGS:
            for addr,text in ((setting.label_va,setting.label),
                              (setting.format_va,f"FW: LiroSeq ParamCheckErr@%s[{setting.tag}] cur:%d req:%d")):
                encoded=text.encode("ascii")+b"\0"
                assert self.original(addr,len(encoded))==encoded

    def original(self, address, length):
        return self.image[address-BASE:address-BASE+length]

    def write(self, vm, kind, addr, size, value, _):
        if SAVED <= addr < addr+size <= SAVED_END:
            self.stores.append((addr, size, value & ((1 << (8*size))-1)))
        else:
            assert any(a <= addr < addr+size <= b for a, b in (
                (STACK, SP), (LOCALE, LOCALE+54), (INIT, INIT+8)))

    def read(self, vm, kind, addr, size, value, _):
        self.reads.append((addr, size))

    def gate_read(self, vm, kind, addr, size, value, _):
        self.gate_reads.append((addr, size))

    def stop(self, vm, pc, size, _):
        if pc == LOGGER:
            self.calls.append(tuple(vm.reg_read(r) for r in REGS))
            self.call_lr = vm.reg_read(arm.UC_ARM_REG_LR)
        elif pc == FORMATTED:
            self.length = vm.reg_read(REGS[0])
            self.buffer = vm.reg_read(arm.UC_ARM_REG_SP)
            self.text = bytes(vm.mem_read(self.buffer, 129))
        else:
            assert pc == CONSUMER and vm.reg_read(arm.UC_ARM_REG_SP) == self.buffer
            assert tuple(vm.reg_read(r) for r in REGS[:3]) == (1, self.buffer, min(128, self.length))
            assert vm.mem_read(self.buffer, 129) == self.text
            vm.emu_stop()

    def reset_record(self):
        self.start=SAVED-4
        self.record=bytearray((0x47+i*13)&255 for i in range(SAVED_END-self.start+4))
        self.vm.mem_write(self.start,bytes(self.record))

    def prepare(self,value):
        vm=self.vm
        for addr,size in ((LOCALE,54),(INIT,8)):
            vm.mem_write(addr,self.original(addr,size))
        body=bytearray(b"\x97"*32)
        body[8]=value
        vm.mem_write(INPUT,bytes(body))
        vm.mem_write(STACK,b"\xa5"*8192)
        self.reads,self.stores,self.calls,self.gate_reads=[],[],[],[]
        self.text=self.buffer=self.length=None
        for i in range(4,12):
            vm.reg_write(getattr(arm,f"UC_ARM_REG_R{i}"),0x11110000+i)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.reg_write(REGS[0],INPUT)

    def restored(self):
        vm=self.vm
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert all(vm.reg_read(getattr(arm,f"UC_ARM_REG_R{i}"))==0x11110000+i for i in range(4,12))

    def set(self,setting,value):
        self.prepare(value)
        vm=self.vm
        vm.emu_start(setting.writer|1,END,count=96)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(REGS[0])==1
        self.restored()
        assert not self.reads and not self.calls and self.gate_reads==[(0x6433351a,1)]
        assert self.stores==[(setting.saved,4,value)]
        offset=setting.saved-self.start
        self.record[offset:offset+4]=value.to_bytes(4,"little")
        assert vm.mem_read(self.start,len(self.record))==self.record

    def stage_word(self,setting,word):
        offset=setting.saved-self.start
        self.record[offset:offset+4]=word.to_bytes(4,"little")
        self.vm.mem_write(setting.saved,word.to_bytes(4,"little"))

    def check(self,setting,request,marker):
        self.prepare(request)
        vm=self.vm
        vm.reg_write(REGS[1],marker)
        vm.emu_start(setting.checker|1,END,count=48000)
        offset=setting.saved-self.start
        saved=int.from_bytes(self.record[offset:offset+4],"little")
        assert self.reads==([(setting.saved,4)] if marker==1 else [])
        assert not self.stores and not self.gate_reads and vm.mem_read(self.start,len(self.record))==self.record
        assert all(vm.mem_read(address,32)==b"\xa5"*32 for address in (STACK,SP))
        if marker!=1 or saved==request:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(REGS[0])==0x64407c40
            assert not self.calls and self.text is None
            self.restored()
            return ""
        assert vm.reg_read(arm.UC_ARM_REG_PC)==CONSUMER and self.call_lr==(END|1)
        assert self.calls==[(setting.format_va,setting.label_va,saved,request)]
        expected=f"FW: LiroSeq ParamCheckErr@{setting.label}[{setting.tag}] cur:{signed(saved,32)} req:{request}"
        assert self.length==len(expected) and self.text==expected.encode().ljust(129,b"\0")
        return expected


def verify(image):
    replay=Replay(image)
    digest=sha256()
    counts={}
    def count(key,results):
        counts[key]=[len(results),sum(map(bool,results)),results.count("")]
        digest.update(json.dumps(results).encode())
    for setting in SETTINGS:
        results=[]
        for value in range(256):
            replay.reset_record()
            replay.set(setting,value)
            for request in (value,value^255,(value+1)&255):
                results.append(replay.check(setting,request,1))
        for marker,req in product((0,1,2,255,0x101,0x10001,0xffffffff),(37,38)):
            replay.reset_record()
            replay.set(setting,37)
            results.append(replay.check(setting,req,marker))
        for word,marker in product((0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff),(1,0x101)):
            replay.reset_record()
            replay.set(setting,word&255)
            replay.stage_word(setting,word)
            results.append(replay.check(setting,word&255,marker))
        count(setting.tag,results)
    results=[]
    order_count=0
    values=(0x87,0x31,0xda)
    for order in permutations(range(len(SETTINGS))):
        order_count+=1
        replay.reset_record()
        for index in order:
            replay.set(SETTINGS[index],values[index])
        for i,setting in enumerate(SETTINGS):
            results.append(replay.check(setting,values[i],1))
            results.append(replay.check(setting,values[(i+1)%len(values)],1))
    count("all_orders",results)
    return dict(image_sha256=SHA,counts=counts,writer_orders=order_count,
                cases=sum(v[0] for v in counts.values()),formatted=sum(v[1] for v in counts.values()),
                quiet_returns=sum(v[2] for v in counts.values()),result_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify the three stock camera-body setting report owners, saved addresses and prior grades."""
from pathlib import Path
from hashlib import sha256
import json
import sqlite3
from struct import unpack_from, pack
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, LOGGER, SETTINGS, SHA


def check(image_path,index,refs):
    image=Path(image_path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(a):
        item=next(cs.disasm(image[a-BASE:a-BASE+4],a))
        return item.mnemonic,item.op_str
    def word(a):
        return unpack_from("<I",image,a-BASE)[0]
    def literal(a,r):
        kind,args=op(a)
        assert kind=="ldr" and args.startswith(f"{r}, [pc, #")
        return word(((a+4)&~3)+int(args.split("#")[1][:-1],0))
    def pointer(a,site,r):
        assert op(site)==("add",f"{r}, pc")
        return (literal(a,r)+site+4)&0xffffffff
    lower=0x64407c40
    assert pointer(0x63be0c7c,0x63be0c7e,"r0")==lower and op(0x63be0c80)==("bx","lr")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        for s in SETTINGS:
            w,c,a=s.writer,s.checker,s.compare
            row=(s.command_id,w|1,0,c|1)
            assert db.execute("select command_id,handler,flag,checker from command where command_id=?",
                              (s.command_id,)).fetchall()==[row]
            assert unpack_from("<4I",image,s.row-BASE)==row
            offset=0x63f8683e+6*(s.command_id-0x4000)-BASE
            assert image[offset:offset+6]==pack("<HBBBB",s.command_id,0,0,1,0)
            assert pointer(w,w+4,"r2")==lower
            assert op(w+6)==("ldrb","r1, [r0, #8]")
            assert op(w+10)==("str.w",f"r1, [r2, #{s.saved-lower:#x}]")
            assert (pointer(w+8,w+14,"r3")+literal(w+16,"r2"))&0xffffffff==0x645a6be0
            assert op(w+20)==("ldrb.w","r3, [r3, #0x32]") and op(w+24)==("tst.w","r3, #1")
            assert op(w+28)==("beq",f"#{w+38:#x}") and op(w+38)==("movs","r0, #1")
            assert op(w+40)==("pop","{r3, pc}")
            assert op(c+6)==("bl","#0x63be0c7c") and op(c+10)==("cmp","r5, #1")
            assert op(c+12)==("bne",f"#{a+20:#x}")
            assert op(a-6)==("ldr.w",f"r2, [r0, #{s.saved-lower:#x}]") and op(a-2)==("ldrb","r3, [r4, #8]")
            assert op(a)==("cmp","r2, r3") and op(a+2)==("beq",f"#{a+20:#x}")
            assert pointer(a+4,a+8,"r0")==s.format_va and pointer(a+6,a+10,"r1")==s.label_va
            assert op(a+12)==("pop.w","{r4, r5, r6, lr}") and op(a+16)==("b.w",f"#{LOGGER:#x}")
            assert db.execute("select string_va from string_tag where tag=?",(s.tag,)).fetchall()==[(s.format_va,)]
            assert db.execute("select function_va,site_va from string_ref where string_va=?",(s.format_va,)).fetchall()==[(c,a+8)]
    tags={s.tag for s in SETTINGS}
    for ref in refs:
        path="docs/avcam-map/shards/S9R_residue.json"
        items=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))["items"]["tags"]
        assert {r["tag"]:(r["state"],r["strings"]) for r in items if r["tag"] in tags}==dict.fromkeys(tags,("DECOMPILED",1))
        text=subprocess.check_output(["git","show",ref+":docs/evidence/0771-avcam-imaging-parameter-comparisons.md"],text=True)
        for s in SETTINGS:
            rows=[line for line in text.splitlines() if line.startswith(f"| `{s.tag}` |")]
            assert len(rows)==1 and f"{s.compare:#x}" in rows[0] and f"{s.saved:#x}" in rows[0]
    return dict(image_sha256=SHA,tags=sorted(tags),prior_refs=refs)


if __name__=="__main__":
    print(json.dumps(check(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64","769ff0dc"]),indent=2))
```
