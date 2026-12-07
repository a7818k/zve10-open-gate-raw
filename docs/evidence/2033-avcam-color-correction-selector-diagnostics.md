# E2033 — Color correction type and channel diagnostics

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
`0x635c6000`, with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E2022 and E2023 establish the two pairs of bank records and use
type and channel as precedence controls. Neither grants those four
separate one-format S9R tags credit. The following replay covers
both sides of each writer-produced selector domain, plus separately
staged original checker operands beyond that domain.

| Canonical tag | Input byte | Saved word | Writer store | Compare | Sole format |
| --- | --- | --- | --- | --- | --- |
| PP_color_correct_type | +0x27 | 0x64407e10 | 0x63bdd6a8 | 0x63bd81b4 | 0x63f7f6e5 |
| PP_color_correct_ch | +0x28 | 0x64407e14 | 0x63bdd6b0 | 0x63bd81cc | 0x63f7f727 |
| uc_color_correct_type | +0x08 | 0x644082c4 | 0x63bdc6be | 0x63bd956c | 0x63f81065 |
| uc_color_correct_ch | +0x09 | 0x644082c8 | 0x63bdc6c2 | 0x63bd9582 | 0x63f810a7 |

The profile writer/checker are `0x63bdd580 / 0x63bd7ebc`.
The standalone pair are `0x63bdc6ac / 0x63bd9554`. Both original
writers zero-extend the raw selector bytes into their separate
saved words. No masking, clamping or enumeration conversion occurs.
The packaged setting at `0x645a6be0 → 0x643334e8`, bit 0 of byte
+0x32 clear, keeps the original writers quiet. Each returns 1.
The checker follows in the same VM.

The full marker word must equal 1. The original checks type before
channel and both before either bank. When the type and channel
operands match, the replay can expose either bank's phase separately
at each of 256 correlated type/channel pairs. Each selector in that
set individually spans its byte domain. These fixtures establish
reachability of either bank without asserting that every setting pair
is meaningful or that every pair was run. The 16 mismatch subsets
across type, channel and the two phases show the first reachable report
order, including phase 1 before phase 2 if both differ. Outside the
four selected values, saved and request fields are held equal.

Each selector comparison uses the full saved word and a zero-extended
request byte. The normal setter produces values 0–255. Independently,
six wide saved words per selector are staged after the authentic
writer stores are checked. Each is paired with its identical low
request byte. The marker-1 run reports because the upper bits
differ, and marker `0x101` stays quiet. The signed `%d` conversion
is verified at both signed 32-bit endpoints and additional wide
values. No runtime producer of those wide values is established.

The native fixed formats render
`FW: LiroSeq ParamCheckErr@<name>[<tag>] cur:<decimal> req:<decimal>`
as NUL-terminated ASCII. The names are `CheckSetPictureProfile`
at `0x63f866a6` and `CheckSetColorCorrect` at `0x63f866e0`.
Each original logger call completes the local 129-byte buffer
and passes r0=1, r1=buffer, r2=min(length,128) to the first consumer
at `0x6393f794`. The verifier stops before that consumer executes.
Matching records and disabled markers return natively with restored
SP and `0x64407c40` in r0. Report delivery, subsequent reports after a
consumer return, and image effects are outside the claimed contract.

## Reproduction

Save both scripts under PACKET. Use Python, Unicorn 2.1.4, Capstone
5.0.7 and the corrected SQLite index for the pinned ORIL image.
Run from a checkout containing `d6f385ec` and `47baa644`, which
retain all four tags at DECOMPILED. Membership verifies each unique
canonical tag, both native writer/checker pairs, full-width loads,
and original PIC format and name pointers. No earlier scratch files
are needed.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Per family, complementary and adjacent mismatch pairs cover all
256 encodings on each selector operand. There are 1,912 cases per
family, with 1,048 selector handoffs, 515 phase-control handoffs, and
349 quiet returns. Among these, 24 cases per family are staged
wide-word controls split between marker 1 and `0x101`. Each extraction
has 3,824 cases. The two receipt files match SHA-256
`ab190e55c90885bd50fb1cfa45efc4a51dc936e45dcfa95f8b3f8f03d89606a5`.

Four DECOMPILED to SPEC_READY local-format changes add about 0.032086
overall percentage points. Phase controls retain their existing
attribution. No function, command or physical effect grade changes.

### verify.py

```python
"""Render the stock color-correction selector diagnostics through their first local consumer."""
from hashlib import sha256
from pathlib import Path
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER, FORMATTED, HANDOFF = 0x6393ff0c, 0x6393ff30, 0x6393f794
SAVED=0x64407c40
# Writer/checker pair, formatter label, and request/saved/width/format for both
# selectors and the first phase in each bank. The phase rows are controls.
FAMILIES={
    "profile": (0x63bdd580,0x63bd7ebc,0x63f866a6,"CheckSetPictureProfile",(
        ("PP_color_correct_type",0x27,0x64407e10,4,0x63f7f6e5),
        ("PP_color_correct_ch",0x28,0x64407e14,4,0x63f7f727),
        ("PP_color_correct_phase1",0x29,0x64407e18,2,0x63f7f767),
        ("PP_color_correct_phase2",0x2f,0x64407e1e,2,0x63f7f8cb))),
    "standalone": (0x63bdc6ac,0x63bd9554,0x63f866e0,"CheckSetColorCorrect",(
        ("uc_color_correct_type",8,0x644082c4,4,0x63f81065),
        ("uc_color_correct_ch",9,0x644082c8,4,0x63f810a7),
        ("us_color_correct_phase1",0xa,0x644082cc,2,0x63f810e7),
        ("us_color_correct_phase2",0x10,0x644082d2,2,0x63f81240))),
}
CONFIG_SLOT, CONFIG = 0x645a6be0, 0x643334e8
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdc000,0x63bd9000,0x63bdd000,0x63bd7000,0x63bd8000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x64408000,0x63f81000,0x63e39000,0x63e3a000,0x63ed8000,0x63f7e000,0x63f7f000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)
def s32(value):
    return value if value<0x80000000 else value-0x100000000

class Renderer:
    def __init__(self,image,family):
        assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
        self.image=image
        self.family=family
        self.setter,self.checker,self.label,self.name,self.fields=FAMILIES[family]
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for p in CODE+DATA:
            perms=u.UC_PROT_READ
            if p in CODE: perms|=u.UC_PROT_EXEC
            if p in (SAVED&~4095,0x64408000,LOCALE&~4095,INIT&~4095): perms|=u.UC_PROT_WRITE
            vm.mem_map(p,4096,perms)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(INPUT,4096,u.UC_PROT_READ)
        vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        self.widths={field[2]:field[3] for field in self.fields}
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        label=self.name.encode()+b"\0"
        assert self.original(self.label,len(label))==label
        assert int.from_bytes(self.original(CONFIG_SLOT,4),"little")==CONFIG
        assert self.original(CONFIG+0x32,1)[0]&1==0
        for tag,_,_,_,fmt_va in self.fields:
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
            assert self.original(fmt_va,len(fmt))==fmt
            assert image.count(f"[{tag}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if 0x64407dd8<=a<a+n<=0x64407e24 or 0x644082c4<=a<a+n<=0x644082d8:
            assert self.writing
            if a in self.widths:
                self.stores.append((a,n,value))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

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
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,b"\xa5"*8192)
        self.stores=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        baseline=bytearray((17+3*i)&127 for i in range(0x36))
        def request(values):
            for (_,offset,_,width,_),value in zip(self.fields,values):
                size=2 if width==2 else 1
                baseline[offset:offset+size]=value.to_bytes(size,"little")
            vm.mem_write(INPUT,bytes(baseline))
        request(old)
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(self.setter|1,RETURN,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        assert self.stores==[(address,width,value) for (_,_,address,width,_),value in zip(self.fields,old)]
        for (_,_,addr,width,_),value in zip(self.fields,old):
            assert bytes(vm.mem_read(addr,width))==value.to_bytes(width,"little")
        actual=old.copy()
        if wide is not None:
            lane,value=wide
            assert lane<2 and value>255 and value&255==old[lane]
            actual[lane]=value
            vm.mem_write(self.fields[lane][2],value.to_bytes(4,"little"))
        saved=tuple(bytes(vm.mem_read(a,4096)) for a in (0x64407000,0x64408000))
        request(new)
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(self.checker|1,RETURN,count=48000)
        assert tuple(bytes(vm.mem_read(a,4096)) for a in (0x64407000,0x64408000))==saved
        i=next((i for i in range(len(actual)) if actual[i]!=new[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==SAVED
            return ""
        tag,_,_,_,format_va=self.fields[i]
        lhs,rhs=actual[i],new[i]
        expected=f"FW: LiroSeq ParamCheckErr@{self.name}[{tag}] cur:{s32(lhs)} req:{rhs}".encode()
        assert self.calls==[(format_va,self.label,lhs,rhs)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        return self.text[:self.length].decode()


def verify(image):
    result={}
    for family in FAMILIES:
        renderer=Renderer(image,family)
        digest=sha256()
        cases,quiet,wide_cases=0,0,0
        formats={}
        def run(old,new,marker,wide=None):
            nonlocal cases,quiet,wide_cases
            text=renderer.run(old,new,marker,wide)
            cases+=1
            wide_cases+=wide is not None
            if text:
                tag=text.split("[")[1].split("]")[0]
                formats[tag]=formats.get(tag,0)+1
            else:
                quiet+=1
            digest.update((json.dumps([old,new,marker,wide,text])+"\n").encode())
        for lane in (0,1):
            for value in range(256):
                old=[0x51,0x83,0x5124,0x7c12]
                old[lane]=value
                for different in (value^255,(value+1)&255):
                    new=old.copy()
                    new[lane]=different
                    run(old,new,1)
        for value in range(256):
            old=[value,(213-value)&255,0,65535]
            run(old,old,1)
            for bank in (2,3):
                new=old.copy()
                new[bank]^=65535
                run(old,new,1)
        for mask in range(16):
            old=[128,255,32768,65535]
            new=[v^((255 if i<2 else 65535) if mask&(1<<i) else 0) for i,v in enumerate(old)]
            for marker in (1,0,2,255,0x101,0xffffffff):
                run(old,new,marker)
        for lane in (0,1):
            for value in (0x100,0x10001,0x7fffffff,0x80000000,0x92345680,0xffffffff):
                old=[1,2,3,4]
                old[lane]=value&255
                for marker in (1,0x101):
                    run(old,old,marker,wide=(lane,value))
        result[family]={"cases":cases,"quiet":quiet,"wide_cases":wide_cases,
                        "first_reports":formats,"result_sha256":digest.hexdigest()}
    return {"image_sha256":SHA,"families":result}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2,sort_keys=True))
```

### membership.py

```python
"""Verify distinct canonical selector tags and their original load/store and report sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from verify import BASE,FAMILIES,LOGGER,SAVED,SHA

REFS=("d6f385ec", "47baa644")
SITES={
    "profile": (0x4066,(0x63bdd6a8,0x63bdd6b0),(0x63bd81b4,0x63bd81cc),0x63bd7eca),
    "standalone": (0x40c8,(0x63bdc6be,0x63bdc6c2),(0x63bd956c,0x63bd9582),0x63bd9562),
}


def check(image,index,refs):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        return next(cs.disasm(image[va-BASE:va-BASE+4],va))
    def op(va):
        i=insn(va)
        return i.mnemonic,i.op_str
    def pc_literal(load,add,reg):
        m,args=op(load)
        assert m=="ldr" and args.startswith(f"{reg}, [pc, #")
        assert op(add)==("add",f"{reg}, pc")
        imm=int(args.split("#")[1][:-1],0)
        return (unpack_from("<I",image,((load+4)&~3)+imm-BASE)[0]+add+4)&0xffffffff
    tags={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for family,(setter,checker,label,name,fields) in FAMILIES.items():
            cid,stores,compares,gate=SITES[family]
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?",(cid,)).fetchone()==(setter|1,checker|1)
            assert op(checker+10)==("cmp","r6, #1")
            assert op(gate)==("bne.w","#0x63bd82f8" if family=="profile" else "#0x63bd9686")
            for i,(tag,req,addr,width,fmt) in enumerate(fields[:2]):
                pc=compares[i]
                offset=addr-SAVED
                assert width==4
                if family=="profile":
                    assert op(pc-8)==("ldr.w",f"r2, [r5, #{offset:#x}]")
                    assert op(pc-4)==("ldrb.w",f"r3, [r4, #{req:#x}]")
                    assert op(stores[i]-(6 if i==0 else 4))==("ldrb.w",f"sl, [r0, #{req:#x}]")
                    assert op(stores[i])==("str.w",f"sl, [r4, #{offset:#x}]")
                else:
                    left="r0" if i==0 else "r5"
                    assert op(pc-6)==("ldr.w",f"r2, [{left}, #{offset:#x}]")
                    assert op(pc-2)==("ldrb",f"r3, [r4, #{req}]")
                    assert op(stores[i])==("str.w",f"r{i+1}, [r4, #{offset:#x}]")
                assert op(pc)==("cmp","r2, r3")
                assert pc_literal(pc+4,pc+8,"r0")==fmt
                assert pc_literal(pc+6,pc+10,"r1")==label
                assert op(pc+12)==("bl",f"#{LOGGER:#x}")
                assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
                tags[tag]=hex(fmt)
        assert op(0x6393ff46)==("bl","#0x6393f794")
    assert len(tags)==len(set(tags.values()))==4
    for ref in refs:
        data=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in data["items"]["tags"]}
        assert all((rows[name]["strings"],rows[name]["state"])==(1,"DECOMPILED") for name in tags)
    return {"image_sha256":SHA,"shard":"9R","refs":list(refs),"formats":tags}


if __name__=="__main__":
    image,index=map(Path,sys.argv[1:3])
    print(json.dumps(check(image.read_bytes(),index,sys.argv[3:] or REFS),indent=2,sort_keys=True))
```
