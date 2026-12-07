# E2083 — Touch spot-color selection and shooting-mode reports

The ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 identified the three comparisons and their operands. E1777 established the shooting-mode stores. E1903 established the spot-color halfword stores, marker and the next-call boundary. This record connects both original writers to the three original tag reports and checks the complete text at the first local consumer. The packaged primary rows and separate policy rows are verified independently.

| Setting | Writer | Checker | Primary flag | Six-byte policy row |
| --- | --- | --- | ---: | --- |
| Touch shooting mode | `0x63bdb400` | `0x63bdab2c` | 1 | `2e 41 00 00 01 00` |
| Touch spot color | `0x63be02a4` | `0x63bd97c4` | 0 | `cd 40 00 00 01 01` |

With the packaged writer trace bit clear, the shooting-mode writer increments the byte at `0x64408209` exactly when the old mode differs from the request and the old mode is not 2. The increment wraps modulo 256. In every case it writes the new byte at `0x64408403` and returns 1 with the original stack pointer. The checker compares this byte with request +8. Its sole mismatch format is `0x63f82cf7`, with label `CheckSetTouchShootingMode`.

The spot-color writer assembles unsigned little-endian X and Y halfwords from request +8 and +10. It writes them in that order to `0x644082d8` and `0x644082da`, then stores 1 in the following byte. The trial stops at the original call instruction at `0x63be02e6` before running the callee. The separate checker receives this saved record. It checks X first with format `0x63f81484`. An equal X advances to Y with format `0x63f814c3`. The original X branch calls the logger and the Y branch tail-calls it. The verifier checks the different link values and the label `CheckSetTouchSpotColor`.

These are direct checker calls with explicitly supplied markers. A full marker word of 1 enables comparison. Other tested markers return the saved base without reading either setting. The spot-color primary flag is zero, and E1903 describes a separate preceding forward-policy boundary. No dispatch, delivery, physical UI action or second report following a consumer return is inferred. Each mismatch ends at the first local consumer with the complete NUL-terminated ASCII report, its length, and its checked arguments. Quiet returns preserve the saved record. Checks cover the full private 8 KiB state after every writer and reader.

Both stock extractions produced 5,468 checker trials each, comprising 3,108 first reports and 2,360 quiet returns. These cover 519 sampled halfwords per axis, all four coordinate mismatch combinations, every old mode byte and every starting counter byte, and alternating writer orders on one record. The three singleton S2F tags advance from DECOMPILED to SPEC_READY for their local diagnostics. Both command grades retain their prior states.

## Reproduction

Save the two scripts below in the same directory and run them from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the stock-matched SQLite index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 49d459e9
```

Each extraction produced receipt SHA-256 `af55036bb5d3c28dc19dbf221d9738f540ee16b9c864afc8356189bd57c5df91`.

### verify.py

```python
"""Verify the local touch-shooting mode and touch spot-color diagnostics."""
from struct import pack, unpack_from
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CONTEXT = 0x64407c40
LOW = 0x64407000
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63be0000, 0x63bdb000, 0x63bd9000, 0x63bda000, 0x6393f000,
        0x63ab7000, 0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000,
        0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f81000, 0x63f82000,
        0x63f86000, 0x643aa000, 0x6455e000, LOW, LOW+4096, 0x645a6000, 0x64333000)
STACK, INPUT, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK + 0x1f00
REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)


MODE, COUNTER = CONTEXT+0x7c3, CONTEXT+0x5c9
X, Y, MARK = CONTEXT+0x698, CONTEXT+0x69a, CONTEXT+0x69c
GATE = 0x6433351a
MODE_LABEL, SPOT_LABEL = 0x63f863de, 0x63f86663
TAGS = ("touch_shooting_mode", "touch_spot_color_X", "touch_spot_color_Y")
FORMATS = (0x63f82cf7, 0x63f81484, 0x63f814c3)
LABELS = ("CheckSetTouchShootingMode", "CheckSetTouchSpotColor", "CheckSetTouchSpotColor")
SPOT_STOP = 0x63be02e6


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
        self.image = image
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in CODE + DATA:
            perms = u.UC_PROT_READ
            if page in CODE:
                perms |= u.UC_PROT_EXEC
            if page in (LOCALE & ~4095, INIT & ~4095, LOW, LOW+4096):
                perms |= u.UC_PROT_WRITE
            vm.mem_map(page, 4096, perms)
            vm.mem_write(page, self.original(page, 4096))
        vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(INPUT, 4096, u.UC_PROT_READ)
        vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=LOW, end=LOW+8191)
        for addr in (LOGGER, FORMATTED, CONSUMER):
            vm.hook_add(u.UC_HOOK_CODE, self.stop, begin=addr, end=addr)
        assert int.from_bytes(self.original(0x645a6be0, 4), "little") == 0x643334e8
        assert self.original(0x6433351a, 1)[0] & 1 == 0
        vm.hook_add(u.UC_HOOK_MEM_READ, self.gate_read, begin=GATE, end=GATE)
        for name, va in zip(LABELS, (MODE_LABEL, SPOT_LABEL, SPOT_LABEL)):
            assert self.original(va, len(name)+1) == name.encode()+b"\0"
        for tag, va in zip(TAGS, FORMATS):
            raw = f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
            assert self.original(va, len(raw)) == raw

    def original(self, address, length):
        return self.image[address-BASE:address-BASE+length]

    def write(self, vm, kind, addr, size, value, _):
        if LOW <= addr < addr+size <= LOW+8192:
            self.stores.append((addr, size, value & ((1 << (8*size))-1)))
        else:
            assert any(a <= addr < addr+size <= b for a, b in (
                (STACK, SP), (LOCALE, LOCALE+54), (INIT, INIT+8)))

    def read(self, vm, kind, addr, size, value, _):
        self.reads.append((addr, size))

    def gate_read(self, vm, kind, addr, size, value, _):
        self.gates.append((addr, size))

    def stop(self, vm, pc, size, _):
        if pc == LOGGER:
            self.calls.append((tuple(vm.reg_read(r) for r in REGS), vm.reg_read(arm.UC_ARM_REG_LR)))
        elif pc == FORMATTED:
            self.length = vm.reg_read(REGS[0])
            self.buffer = vm.reg_read(arm.UC_ARM_REG_SP)
            self.text = bytes(vm.mem_read(self.buffer, 129))
        else:
            assert pc == CONSUMER and vm.reg_read(arm.UC_ARM_REG_SP) == self.buffer
            assert tuple(vm.reg_read(r) for r in REGS[:3]) == (1, self.buffer, min(128, self.length))
            assert vm.mem_read(self.buffer, 129) == self.text
            vm.emu_stop()

    def reset(self, mode, counter):
        self.record = bytearray(self.original(LOW,8192))
        for addr,size,value in ((MODE,1,mode),(COUNTER,1,counter),(MARK,1,0xb7),(X,2,0x8712),(Y,2,0x2683)):
            self.put(addr, size, value)
        self.vm.mem_write(LOW,bytes(self.record))

    def put(self, addr, size, value):
        self.record[addr-LOW:addr-LOW+size] = value.to_bytes(size,"little")

    def prepare(self, payload):
        vm = self.vm
        vm.mem_write(STACK,b"\xa5"*8192)
        vm.mem_write(INPUT,bytes(8)+payload)
        vm.reg_write(REGS[0],INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        self.reads, self.gates, self.stores, self.calls = [], [], [], []
        self.text = self.buffer = self.length = None

    def writer(self, coords, args):
        self.prepare(pack("<HH",*args) if coords else bytes(args))
        vm=self.vm
        if coords:
            x,y = args
            writes=[(X,2,x),(Y,2,y),(MARK,1,1)]
            reads=[]
            entry, stop, sp, result = 0x63be02a4, SPOT_STOP, SP-16, INPUT
        else:
            value, = args
            old = self.record[MODE-LOW]
            changed = old != value and old != 2
            reads = [(MODE,1)]
            writes = []
            if changed:
                reads.append((COUNTER,1))
                writes.append((COUNTER,1,(self.record[COUNTER-LOW]+1)&255))
            writes.append((MODE,1,value))
            entry, stop, sp, result = 0x63bdb400, END, SP, 1
        vm.emu_start(entry|1,stop,count=80)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(REGS[0])==result
        assert vm.reg_read(arm.UC_ARM_REG_SP)==sp and not self.calls
        assert self.reads==reads and self.stores==writes and self.gates==[(GATE,1)]
        for store in writes:
            self.put(*store)
        assert vm.mem_read(LOW,8192)==self.record

    def checker(self, coords, args, marker):
        self.prepare(pack("<HH",*args) if coords else bytes(args))
        vm=self.vm
        for addr,size in ((LOCALE,54),(INIT,8)):
            vm.mem_write(addr,self.original(addr,size))
        vm.reg_write(REGS[1],marker)
        index = None
        reads = []
        offsets = (X,Y) if coords else (MODE,)
        width = 2 if coords else 1
        for i,addr in enumerate(offsets):
            if marker != 1:
                break
            old = int.from_bytes(self.record[addr-LOW:addr-LOW+width],"little")
            reads.append((addr,width))
            if old != args[i]:
                index = i+1 if coords else 0
                break
        vm.emu_start((0x63bd97c4 if coords else 0x63bdab2c)|1,END,count=48000)
        assert self.reads==reads and not self.stores and not self.gates
        assert vm.mem_read(LOW,8192)==self.record
        assert all(vm.mem_read(a,32)==b"\xa5"*32 for a in (STACK,SP))
        if index is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(REGS[0])==CONTEXT
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls and self.text is None
            return ""
        expected = f"FW: LiroSeq ParamCheckErr@{LABELS[index]}[{TAGS[index]}] cur:{old} req:{args[i]}"
        label = SPOT_LABEL if coords else MODE_LABEL
        lr = 0x63bd97f1 if index == 1 else END|1
        assert self.calls==[((FORMATS[index],label,old,args[i]),lr)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==CONSUMER and self.length==len(expected)
        assert self.text==expected.encode().ljust(129,b"\0")
        return expected


def verify(image):
    replay=Replay(image)
    results={"mode":[],"coordinates":[],"alternating":[]}
    mode=results["mode"]
    for old in range(256):
        for value in (old,(old+1)&255,2,old^255):
            counter = (old+value)&255
            replay.reset(old,counter)
            replay.writer(False,(value,))
            for wanted in (value,value^255):
                mode.append(replay.checker(False,(wanted,),1))
    for counter in range(256):
        replay.reset(2,counter)
        for value in (1,1,2,0,255):
            replay.writer(False,(value,))
        mode.append(replay.checker(False,(255,),1))
    samples=sorted(set(range(256))|{x<<8 for x in range(256)}|{257,999,1000,9999,10000,32767,32768,65534,65535})
    reports=results["coordinates"]
    for axis in (0,1):
        for sample in samples:
            old=[0x1357,0x2684]
            old[axis]=sample
            replay.reset(7,sample&255)
            replay.writer(True,old)
            for candidate in (sample,sample^65535,(sample+1)&65535):
                new=old.copy()
                new[axis]=candidate
                reports.append(replay.checker(True,new,1))
    for marker in (0,1,2,255,0x101,0x10001,0xffffffff):
        replay.reset(2,255)
        replay.writer(False,(4,))
        replay.writer(True,(0xf102,0x3065))
        for req in (4,0):
            mode.append(replay.checker(False,(req,),marker))
        for mask in range(4):
            wanted=(0xf102^(0xffff if mask&1 else 0),0x3065^(0xffff if mask&2 else 0))
            reports.append(replay.checker(True,wanted,marker))
    for reverse in (False,True):
        replay.reset(3,255)
        for coords,args in [(True,(0xb109,0x8412)),(False,(11,))][::(-1 if reverse else 1)]:
            replay.writer(coords,args)
        for coords,args in ((True,(0xb109,0x8412)),(False,(11,)),(True,(0xb109,3)),(False,(91,))):
            results["alternating"].append(replay.checker(coords,args,1))
    summary={k:{"cases":len(v),"first_reports":sum(map(bool,v)),"quiet":v.count("")} for k,v in results.items()}
    return {"image_sha256":SHA,"sampled_halfwords":len(samples),"results":summary,
            "text_sha256":sha256(json.dumps(results).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check the two stock entries and three canonical touch-setting tags."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, SHA, CONTEXT, MODE, COUNTER, X, Y, MARK, TAGS, FORMATS, MODE_LABEL, SPOT_LABEL, LOGGER


def verify(image_path, index, refs):
    image=Path(image_path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def decode(pc):
        ins=next(cs.disasm(image[pc-BASE:pc-BASE+4],pc))
        return ins.mnemonic,ins.op_str

    def pointer(load, add, reg):
        name,operand=decode(load)
        assert name=="ldr" and operand.startswith(f"{reg}, [pc, #")
        literal=((load+4)&~3)+int(operand.split("#")[1][:-1],0)
        assert decode(add)==("add",f"{reg}, pc")
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff

    assert pointer(0x63be0c7c,0x63be0c7e,"r0")==CONTEXT
    assert decode(0x63be0c80)==("bx","lr")
    supplied=[
        (0x412e,0x645784c8,0x63bdb400,0x63bdab2c,1,0),
        (0x40cd,0x64577ee8,0x63be02a4,0x63bd97c4,0,1),
    ]
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for cid,row,writer,checker,flag,last in supplied:
            expected=(writer|1,checker|1,flag)
            assert db.execute("SELECT handler,checker,flag FROM command WHERE command_id=?",(cid,)).fetchall()==[expected]
            assert unpack_from("<4I",image,row-BASE)==(cid,writer|1,flag,checker|1)
            policy=0x63f8683e+6*(cid-0x4000)-BASE
            assert image[policy:policy+6]==pack("<HBBBB",cid,0,0,1,last)
            assert decode(checker+6)==("bl","#0x63be0c7c")
        checkers=(0x63bdab2c,0x63bd97c4,0x63bd97c4)
        sites=(0x63bdab40,0x63bd97e0,0x63bd97fc)
        for tag,fmt,label,checker,site in zip(TAGS,FORMATS,(MODE_LABEL,SPOT_LABEL,SPOT_LABEL),checkers,sites):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()==[(checker,site+8)]
            assert decode(site)==("cmp","r2, r3")
            assert pointer(site+4,site+8,"r0")==fmt and pointer(site+6,site+10,"r1")==label
        assert decode(0x63bd97ec)==("bl",f"#{LOGGER:#x}")
        for site in (0x63bd980c,0x63bdab50):
            assert decode(site)==("b.w",f"#{LOGGER:#x}")
    assert pointer(0x63be02ac,0x63be02b0,"r0")==CONTEXT
    for site,source,addr,op in ((0x63be02b8,"r1",X,"strh.w"),(0x63be02c6,"r2",Y,"strh.w"),(0x63be02ca,"r3",MARK,"strb.w")):
        assert decode(site)==(op,f"{source}, [r0, #{addr-CONTEXT:#x}]")
    assert pointer(0x63bdb400,0x63bdb404,"r2")==CONTEXT
    assert pointer(0x63bdb422,0x63bdb426,"r2")==CONTEXT
    assert decode(0x63bdb41e)==("strb.w",f"r1, [r2, #{COUNTER-CONTEXT:#x}]")
    assert decode(0x63bdb428)==("strb.w",f"r1, [r2, #{MODE-CONTEXT:#x}]")
    for ref in refs:
        path="docs/avcam-map/shards/S2F_peripherals_lens.json"
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))
        selected={r["tag"]:(r["state"],r["strings"]) for r in shard["items"]["tags"] if r["tag"] in TAGS}
        assert selected=={tag:("DECOMPILED",1) for tag in TAGS}
    return {"stock_sha256":SHA,"shard":"S2F","tags":TAGS,"prior_revisions":refs}


if __name__=="__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64","49d459e9"]),indent=2))
```
