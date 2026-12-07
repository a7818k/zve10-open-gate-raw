# E2041 — Automatic lens correction request words

This study uses the 16,674,456-byte ILCE-6400 v2.00 ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 identifies these three stock comparison sites. E1777 establishes the surrounding local correction helper. E2039 verifies different S2F data-availability inputs to that helper. The three proposed single-format S9R rows below report the independently written request words.

| Tag | Original request writer | Saved word | Checker | Format |
| --- | --- | --- | --- | --- |
| `distortion_correction` | `0x63bdf45c` | `0x64407d8c` | `0x63bd8da8` | `0x63f806ed` |
| `shading_correction` | `0x63bdf4e4` | `0x64407d94` | `0x63bd8d40` | `0x63f8066a` |
| `chroma_aberr_correction` | `0x63bdf4a0` | `0x64407d9c` | `0x63bd8d74` | `0x63f806a9` |

Each writer zero-extends the byte at request +8 to its own word and calls the original `0x63bdb02c`. The packaged pointer `0x645a6be0` resolves to `0x643334e8`, with byte +0x32 bit 0 clear. Under that original condition all three writers return 1 with restored SP. In the same VM, the original availability writer `0x63bdf3f8` sets the four paired data words before any of the selected request writers. All native helper calls execute without replacements.

In the normal policy branch, each derived word is 1 exactly when the corresponding saved request and data words both equal 1. The word outputs are context +0x174, +0x178 and +0x17c, in that order. The effective byte at +0x168 matches the chromatic-aberration decision. All six request-writer orders and all eight request masks crossed with all eight paired data masks verify the intermediate writes and final policy after multiple fields change. The disable and manual controls separately show that disable byte 2 clears outputs when manual override is inactive. Manual override 1 takes precedence and writes three twos in the packaged non-7 mode, with the effective byte instead matching PFR data == 1. This proof leaves the mode-7 getter path and downstream decisions outside the replay.

Each checker uses the full marker word 1, compares its full saved word with the zero-extended request byte, and tail-branches to the original logger on mismatch. It reads no request setting word at other markers. Quiet markers and equal operands return natively with r0=`0x64407c40` and SP restored. All native writer-produced words are 0–255. Separately staged checker-only words with identical low bytes verify the full comparison width and signed `%d` conversion, including both signed 32-bit limits.

The stock formatter writes a NUL-terminated ASCII report of the form `FW: LiroSeq ParamCheckErr@<name>[<tag>] cur:<old> req:<new>`. The exact checker names are `CheckSetDistortionCorrection`, `CheckSetShadingCorrection` and `CheckSetChromaAberrCorrection` in table order. The replay checks all 129 buffer bytes and the byte length excluding NUL at `0x6393ff30`. The first consumer at `0x6393f794` receives r0=1, r1=buffer, and r2=min(length,128). Execution stops before entering its body. The proof covers local policy records and formatting. It leaves physical optical correction, downstream consumers and delivered reports open.

Each stock extraction runs 2,787 cases with 1,557 verified first-consumer handoffs and 1,230 quiet checker returns, including 384 joint normal-policy controls. Membership verifies canonical single-format DECOMPILED rows and stock writer/checker ownership on `14eada64`, `a2c3c52c` and #457 `bf3573c7`. The three local format contracts support SPEC_READY. No prior E2039, policy helper, function or command grade is repeated.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. The default uses merged `14eada64`. Optional audit refs may follow the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The twin receipt SHA-256 is `3bf4c3a30b4c24c3a3f575c93916db419bb6f7fb71566329e7ad1ebb2b9fdd6e`.

### verify.py

```python
"""Render the three automatic lens-correction request diagnostics from their saved and requested bytes."""
from hashlib import sha256
from pathlib import Path
from itertools import permutations, product
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DATA_WRITER, LOGGER, FORMATTED=0x63bdf3f8,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED,CTX=0x64407d8c,0x64407c40
GATE_SLOT,GATE=0x645a6be0,0x6433351a
POLICY=(0x174,0x178,0x17c,0x168)
REQUEST_OFFSETS=(0x14c,0x154,0x15c)
DATA_OFFSETS=(0x150,0x158,0x160,0x164)
ROWS=(
    (0x40a3,0x63bdf45c,0x63bd8da8,"distortion_correction","CheckSetDistortionCorrection",0x63f85f98,0x63f806ed),
    (0x40a1,0x63bdf4e4,0x63bd8d40,"shading_correction","CheckSetShadingCorrection",0x63f85dfb,0x63f8066a),
    (0x40a2,0x63bdf4a0,0x63bd8d74,"chroma_aberr_correction","CheckSetChromaAberrCorrection",0x63f85c5d,0x63f806a9),
)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdf000,0x63bd8000,0x63bda000,0x63bdb000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f80000,0x63f85000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)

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
        assert int.from_bytes(self.original(GATE_SLOT,4),"little")==GATE-0x32
        assert self.original(GATE,1)[0]&1==0
        for _,_,_,tag,label,name_va,fmt in ROWS:
            expected=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
            assert self.original(name_va,len(label)+1)==label.encode()+b"\0"
            assert self.original(fmt,len(expected))==expected
            assert image.count(f"[{tag}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if (SAVED&~4095)<=a<a+n<=(SAVED&~4095)+4096:
            assert self.writing
            self.stores.append((a,n,value&((1<<(8*n))-1)))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def saved_read(self,vm,kind,a,n,value,_):
        if not self.writing:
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

    def run(self,scheduled,data,reader,new,marker,manual=0,disable=0,wide=None):
        vm=self.vm
        page_base=SAVED&~4095
        page=bytearray(self.original(page_base,4096))
        def put(a,n,v):
            page[a-page_base:a-page_base+n]=v.to_bytes(n,"little")

        selectors=[17,41,65]
        for offset,value in zip(REQUEST_OFFSETS,selectors):
            put(CTX+offset,4,value)
        put(CTX+0x16c,4,manual)
        put(CTX+0x1f0,1,disable)
        assert int.from_bytes(self.original(CTX+0x90,4),"little")!=7
        vm.mem_write(page_base,bytes(page))
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,b"\xa5"*8192)
        self.reads=[];self.calls=[];self.text=None;self.length=None;self.buffer=None

        def request(values):
            vm.mem_write(INPUT,b"\xa7"*8+bytes(values)+b"\xfe"*8)
            vm.reg_write(R[0],INPUT)
            vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)

        def write(entry,values,logical_stores):
            request(values)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            self.writing=True
            self.stores=[]
            vm.emu_start(entry|1,RETURN,count=180)
            self.writing=False
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
            if manual==1:
                policy=(2,2,2,int(data[3]==1))
            elif disable==2:
                policy=(0,0,0,0)
            else:
                paired=tuple(int(a==1 and b==1) for a,b in zip(selectors,data))
                policy=(*paired,paired[-1])
            expected=logical_stores+[(CTX+offset,1 if offset==0x168 else 4,v)
                                      for offset,v in zip(POLICY,policy)]
            assert self.stores==expected
            for addr,n,value in expected:
                put(addr,n,value)
            assert vm.mem_read(page_base,4096)==page
            return policy

        states=[write(DATA_WRITER,data,[(CTX+offset,4,v) for offset,v in zip(DATA_OFFSETS,data)])]
        for lane,value in scheduled:
            selectors[lane]=value
            states.append(write(ROWS[lane][1],(value,),[(CTX+REQUEST_OFFSETS[lane],4,value)]))
        addr=CTX+REQUEST_OFFSETS[reader]
        old=selectors[reader]
        if wide is not None:
            vm.mem_write(addr,wide.to_bytes(4,"little"))
            put(addr,4,wide)
            old=wide
        request((new,))
        vm.reg_write(R[1],marker)
        _,_,checker,tag,name,name_va,fmt=ROWS[reader]
        self.stores=[]
        vm.emu_start(checker|1,RETURN,count=48000)
        assert vm.mem_read(page_base,4096)==page and not self.stores
        assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
        assert self.reads==([(addr,4)] if marker==1 else [])
        if marker!=1 or old==new:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==CTX
            return "",states
        decimal=old-(1<<32) if old&(1<<31) else old
        expected=f"FW: LiroSeq ParamCheckErr@{name}[{tag}] cur:{decimal} req:{new}".encode()
        assert self.calls==[(fmt,name_va,old,new)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        return expected.decode(),states


def verify(image):
    renderer=Renderer(image)
    cases=[]
    for lane,v in product(range(3),range(256)):
        for request in (v,v^255,(v+1)&255):
            cases.append(renderer.run(((lane,v),),(1,1,1,1),lane,request,1))
    for lane,marker in product(range(3),(0,2,255,0x101,0x10001,0xffffffff)):
        for old,new in ((0,1),(255,254),(128,128)):
            cases.append(renderer.run(((lane,old),),(1,0,1,0),lane,new,marker))
    for lane,wide in product(range(3),(0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff)):
        cases.append(renderer.run(((lane,wide&255),),(1,1,0,1),lane,wide&255,1,wide=wide))
    joint=0
    for order,data_mask,mask in product(permutations(range(3)),range(8),range(8)):
        data=tuple((data_mask>>i)&1 for i in range(3))+(1,)
        requests=tuple((mask>>i)&1 for i in range(3))
        writes=tuple((i,requests[i]) for i in order)
        reader=order[-1]
        cases.append(renderer.run(writes,data,reader,requests[reader],1))
        joint+=1
    for mode,disable,pfr,reader in product((0,1),(0,2),(0,1),range(3)):
        cases.append(renderer.run(((0,1),(1,1),(2,1)),(1,1,1,pfr),reader,1,1,manual=mode,disable=disable))
    formatted=sum(bool(text) for text,_ in cases)
    return {"image_sha256":SHA,"cases":len(cases),"formatted":formatted,"quiet_returns":len(cases)-formatted,
            "joint_policy_controls":joint,"result_sha256":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify the three exact S9R lens-correction selector writers and checker labels."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, LOGGER, ROWS, REQUEST_OFFSETS, SHA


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
            delta=REQUEST_OFFSETS[i]
            assert pic(writer+2,writer+6,"r4") == 0x64407c40
            assert insn(writer+4)==("ldrb","r3, [r0, #8]")
            assert insn(writer+10)==("str.w",f"r3, [r4, #{delta:#x}]")
            assert insn(writer+16)==("bl","#0x63bdb02c")
            assert insn(writer+24)==("ldrb.w","r3, [r3, #0x32]")
            assert insn(writer+28)==("tst.w","r3, #1")
            assert insn(writer+32)==("beq",f"#{writer+0x2e:#x}")
            assert insn(writer+0x2e)==("movs","r0, #1")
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
    assert len(formats)==len(set(formats.values()))==3
    assert insn(0x6393ff46)==("bl","#0x6393f794")
    path="docs/avcam-map/shards/S9R_residue.json"
    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"]))
        items=[r for r in shard["items"]["tags"] if r["tag"] in formats]
        assert len(items)==3
        assert {r["tag"]:(r["state"],r["strings"]) for r in items}=={k:("DECOMPILED",1) for k in formats}
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,"refs":refs,"formats":formats}


if __name__=="__main__":
    print(json.dumps(check(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
