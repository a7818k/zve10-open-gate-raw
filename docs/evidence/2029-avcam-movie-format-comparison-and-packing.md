# E2029 — Movie format comparisons and request packing

The reference is the 16,674,456-byte ILCE-6400 v2.00 ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0780 establishes the four original operand pairs. This replay executes their stock checker and formatter with prepared saved words in private firmware memory.

| Tag | Request byte | Saved word | Original compare | Sole format |
| --- | --- | --- | --- | --- |
| `mov_size_req` | +0x08 | `0x64407c64` | `0x63bd677e` | `0x63f7d210` |
| `frate_req` | +0x09 | `0x64407c68` | `0x63bd6798` | `0x63f7d249` |
| `mov_aspect_req` | +0x0a | `0x64407c70` | `0x63bd67ae` | `0x63f7d27f` |
| `mov_sizeh_req` | +0x0d | `0x64407c74` | `0x63bd67c4` | `0x63f7d2ba` |

Original checker `0x63bd6734` compares the full marker word with 1. It reads the four saved words in table order and compares each with the zero-extended requested byte. In the original shipped configuration, `0x645a6be0` resolves to `0x643334e8` and bit 4 of byte +0xe0 is clear. This skips the unrelated preamble. The report path with that bit set is outside the replay. All-equal and alternate marker paths return natively with restored SP and `0x64407c40` in r0.

A selected mismatch executes the original formatter and yields `FW: LiroSeq ParamCheckErr@CheckSetMovieFormat[<tag>] cur:<old> req:<new>` followed by NUL. The saved word is printed with signed `%d`; the requested byte renders as 0–255. The checker compares all 32 saved bits. Wide saved-word fixtures with matching request low bytes distinguish this from byte comparison and prove signed decimal through both signed word limits. The harness checks exact saved reads and 129-byte buffer contents, formatter length at `0x6393ff30`, and r0=1, r1=buffer and r2=min(length,128) at first consumer `0x6393f794`. It stops before the consumer executes. Later reports and secondary actions beyond that consumer remain outside the proof.

A separate producer-prefix replay starts at original setting entry `0x63bdfd40`. It stops at the first prerequisite call instruction `0x63bdfd48` with the request saved in r4 and rate byte in r6. It observes no relevant saved reads or writes. This path has no verified full writer return or proven mutation of the four saved words. A separate local interior replay starts at `0x63bdfd60` with r4 preloaded with the prepared request and saved words staged. On equality, it stops at `0x63bdfdb4` after bypassing the format request calculation. On the first difference it computes

```text
r2 = size << 24 | rate << 16 | aspect << 8 | sizeh
```

and stops at `0x63bdfdb0` before the next call executes. The byte order is verified independently of which field differed. This interior replay neither runs nor replaces either of the preceding dependencies. The bit packing establishes the local payload word. Enum meanings, physical dimensions, frame rates and downstream effects are outside this evidence.

Stock replays cover all byte encodings per isolated lane and all 16 mismatch masks, wide-word controls, and alternate marker words including `0x101`. The 2,428 checker runs yield 2,091 first-consumer stops and 337 quiet returns. There are 256 setting-prefix stops and 300 packing windows, of which 299 reach the packed-word boundary and one takes the all-equal bypass. Membership confirms four exact canonical single-format S9R rows at `d6f385ec`, including direct stock PIC checks for two formats omitted from the generic xrefs. Proposed SPEC_READY grades apply to the local named report data contracts with prepared saved inputs under the documented stock gate. No command or function grades are proposed.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the image-matched corrected SQLite index. An optional local revision may follow the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" d6f385ec
```

The twin receipt SHA-256 is `c7c4c6c5fbb165c3b5c113f0b8511d26b66e84a8103b246d2059865720872084`.

### verify.py

```python
"""Render the four stock movie-format diagnostics from their saved and requested bytes."""
from hashlib import sha256
from pathlib import Path
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdfd40,0x63bd6734,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64407c64,0x63f866bd
GATE_SLOT, GATE=0x645a6be0,0x643335c8
FIELDS=((8,0),(9,4),(10,12),(13,16))
NAMES=("mov_size_req","frate_req","mov_aspect_req","mov_sizeh_req")
FORMATS=(0x63f7d210,0x63f7d249,0x63f7d27f,0x63f7d2ba)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdf000,0x63bd6000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7d000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)

class Renderer:
    def __init__(self,image):
        assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for p in CODE+DATA:
            perms=u.UC_PROT_READ
            if p in CODE: perms|=u.UC_PROT_EXEC
            if p in (LOCALE&~4095,INIT&~4095): perms|=u.UC_PROT_WRITE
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
        assert self.original(LABEL,20)==b"CheckSetMovieFormat\0"
        assert int.from_bytes(self.original(GATE_SLOT,4),"little")==GATE-0xe0
        assert self.original(GATE,1)[0]&0x10==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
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

    def prepare(self,old,new,marker):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,b"\xa5"*8192)
        self.reads=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        record=bytearray((0x31+5*i)&255 for i in range(0x18))
        page=bytearray(self.original(SAVED&~4095,4096))
        for (offset,delta),saved,request in zip(FIELDS,old,new):
            record[offset]=request
            at=(SAVED&4095)+delta
            page[at:at+4]=saved.to_bytes(4,"little")
        vm.mem_write(SAVED&~4095,bytes(page))
        vm.mem_write(INPUT,bytes(record))
        vm.reg_write(R[0],INPUT)
        vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        return page

    def checker(self,old,new,marker):
        vm=self.vm
        page=self.prepare(old,new,marker)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert vm.mem_read(SAVED&~4095,4096)==page
        assert vm.mem_read(SP,32)==b"\xa5"*32
        assert vm.mem_read(STACK,32)==b"\xa5"*32
        i=next((i for i,(a,b) in enumerate(zip(old,new)) if a!=b),None)
        reads=[(SAVED+delta,4) for _,delta in FIELDS]
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            assert self.reads==(reads if marker==1 else [])
            return ""
        value=old[i]-(1<<32) if old[i]&(1<<31) else old[i]
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetMovieFormat[{NAMES[i]}] cur:{value} req:{new[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,old[i],new[i])]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        assert self.reads==reads[:i+1]
        return expected.decode()

    def setter_prefix(self,new):
        vm=self.vm
        page=self.prepare((0,0,0,0),new,1)
        # Stop at the original first call instruction before entering any dependency.
        vm.emu_start(SET|1,0x63bdfd48,count=12)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==0x63bdfd48
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-0x30
        assert [vm.reg_read(R[i]) for i in (0,4,6)]==[INPUT,INPUT,new[1]]
        assert vm.mem_read(SAVED&~4095,4096)==page and not self.reads
        return tuple(new)

    def packing_window(self,old,new):
        vm=self.vm
        page=self.prepare(old,new,1)
        vm.reg_write(R[4],INPUT)
        mismatch=next((i for i,(a,b) in enumerate(zip(old,new)) if a!=b),None)
        stop=0x63bdfdb4 if mismatch is None else 0x63bdfdb0
        vm.emu_start(0x63bdfd60|1,stop,count=45)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.mem_read(SAVED&~4095,4096)==page
        reads=[(SAVED+delta,4) for _,delta in FIELDS]
        assert self.reads==(reads if mismatch is None else reads[:mismatch+1])
        if mismatch is None:
            return None
        assert vm.reg_read(R[2])==int.from_bytes(bytes(new),"big")
        return vm.reg_read(R[2])


def verify(image):
    renderer=Renderer(image)
    reports=[]
    packets=[]
    prefixes=[]
    for lane in range(4):
        for v in range(256):
            old=[0x52]*4
            new=old.copy()
            old[lane]=v
            for difference in (v^255,(v+1)&255):
                new[lane]=difference
                reports.append(renderer.checker(old,new,1))
    for mask in range(16):
        old=[0,127,128,255]
        new=[v^255 if mask&(1<<i) else v for i,v in enumerate(old)]
        for marker in (1,0,2,255,0x101,0xffffffff):
            reports.append(renderer.checker(old,new,marker))
        packets.append(renderer.packing_window(old,new))
    for v in range(256):
        equal=[(v+11*i)&255 for i in range(4)]
        reports.append(renderer.checker(equal,equal,1))
        prefixes.append(renderer.setter_prefix(equal))
        new=[(v+17*i)&255 for i in range(4)]
        packets.append(renderer.packing_window(equal,new))
    for lane in range(4):
        for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
            new=[0x27,0x40,0xaf,0xf2]
            new[lane]=wide&255
            old=new.copy()
            old[lane]=wide
            reports.append(renderer.checker(old,new,1))
            packets.append(renderer.packing_window(old,new))
    return {"image_sha256":SHA,"checker_cases":len(reports),"formatted":sum(bool(s) for s in reports),
            "no_report_returns":reports.count(""),"setter_prefixes":len(prefixes),
            "packing_windows":len(packets),"packed_words":sum(x is not None for x in packets),
            "result_sha256":sha256(json.dumps([reports,prefixes,packets]).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check exact S9R movie-format tag ownership and original formatting call sites."""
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
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x4000").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd6742)==("cmp","r7, #1")
        assert instruction(0x63bd6748)==("bne","#0x63bd67ea")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=(0x63bd677e,0x63bd6798,0x63bd67ae,0x63bd67c4)[i]
            request,delta=FIELDS[i]
            assert instruction(compare-4)==("ldr",f"r2, [r5, #{0x24+delta:#x}]")
            displacement=str(request) if request<10 else hex(request)
            assert instruction(compare-2)==("ldrb",f"r3, [r4, #{displacement}]")
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            indexed=db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()
            assert indexed==([(CHECK,compare+8)] if i in (1,3) else [])
            site=compare+12
            assert instruction(site)==("bl",f"#{LOGGER:#x}")
        assert instruction(0x63bd6752)==("tst.w","r3, #0x10")
        assert instruction(0x63bd6756)==("beq","#0x63bd677a")
        assert instruction(0x63bdfd48)==("bl","#0x6392c120")
        assert instruction(0x63bdfd82)==("beq","#0x63bdfdb4")
        assert instruction(0x63bdfd9c)==("adds","r2, r7, r2")
        assert instruction(0x63bdfdb0)[0]=="bl"
        assert instruction(0x6393ff46)==("bl","#0x6393f794")

    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((rows[name]["state"],rows[name]["strings"])==("DECOMPILED",1) for name in NAMES)
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,"single_format_tags":len(FORMATS),
            "setting_entry":hex(SET),"comparator":hex(CHECK),"prior_revisions":refs}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or ["d6f385ec"]),indent=2))
```
