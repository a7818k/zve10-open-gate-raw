# E2046 — Photographic scene-selection diagnostic text

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`. SHA-256 is `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 identifies these saved/request comparisons. The replay establishes their exact locally formatted reports.

| Tag | Saved word | Request byte | Writer store | Stock checker comparison | Format address |
| --- | --- | --- | --- | --- | --- |
| `scene` | 0x64407d7c | +8 | 0x63bdec38 | 0x63bd6cfe | 0x63f7d8e5 |
| `stl_mov_select` | 0x64407d80 | +9 | 0x63bdec3e | 0x63bd6d14 | 0x63f7d917 |
| `iscn_mode` | 0x64408460 | +8 | 0x63bdebf2 | 0x63bd6d50 | 0x63f7d952 |

Under the packaged configuration's clear writer-report bit, both original writers return 1 natively. Writer `0x63bdec24` zero-extends request bytes +8, +9 and +10 to successive words and increments the byte at `0x64407d88` unless it is already 255. The +10 word is outside the two named comparisons. The verifier stages each of the counter's 256 possible prior byte values and checks the original saturating increment. Writer `0x63bdebe8` saves the one byte at +8 to a word. Exact store order and the entire surrounding private page are verified.

Checker `0x63bd6ce8` compares `scene` before `stl_mov_select`. Checker `0x63bd6d3c` compares `iscn_mode`. Both require exact full marker word 1, compare the full saved word with a zero-extended request byte and return with no report when the fields match or the marker differs. The first scene report is a linked logger call. The others restore their frame and tail-branch to the same logger.

The original formatter produces NUL-terminated `FW: LiroSeq ParamCheckErr@<checker>[<tag>] cur:<saved> req:<request>`, where the source names are `CheckSetScnMode` and `CheckSetIscnMode`. The checker passes the saved word unchanged and native `%d` renders it signed. The verifier checks the exact 129-byte buffer and returned length, and stops before the first consumer `0x6393f794` executes. At that entry, r0 is 1, r1 points to the buffer and r2 is its text length capped at 128. The checker leaves the saved settings unchanged. Scene selection behavior, actual supported enums, image effects and later reports remain open.

Each lane exercises every byte value in complementary and adjacent unequal pairs. The corpus also covers all mismatch subsets in each checker, six alternate marker words and equal controls. Seven separately staged same-low-byte wide words per field distinguish full-width equality and signed decimal output. Those are checker fixtures applied after the stock byte-producing writer. Each wide word is also exercised with marker `0x10001`.

## Reproduction

Place both scripts in `PACKET`, run from the repository root, and use Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. To generate that index locally, run the first command with a fresh `INDEX_DIR` and set `AVCAM_INDEX` to `$INDEX_DIR/avcam_map.sqlite`.

```sh
python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out "$INDEX_DIR"
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The identical twin receipts have SHA-256 `429ea067ab12c1728545c357ff7a33e30ff2ab07b70f1f61a04306d6e960b92b`. Each covers 2,132 trials with 1,561 first formatted handoffs and 571 quiet returns. All three tags are single-format DECOMPILED S9R rows at default baseline `14eada64` and integrated audit baseline `6008595e`. The generic index has two report xrefs. Membership reconstructs the original PIC references for all three. The local contracts support SPEC_READY. There are no function or command proposals.

### verify.py

```python
"""Verify the three local scene-selection setting diagnostics."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER,FORMATTED,HANDOFF=0x6393ff0c,0x6393ff30,0x6393f794
GATE_SLOT,GATE=0x645a6be0,0x6433351a
ROWS=(
    (0x401d,0x63bdec24,0x63bd6ce8,0x64407d7c,
     "CheckSetScnMode",0x63f86364,("scene","stl_mov_select"),(0x63f7d8e5,0x63f7d917)),
    (0x401e,0x63bdebe8,0x63bd6d3c,0x64408460,
     "CheckSetIscnMode",0x63f855c2,("iscn_mode",),(0x63f7d952,)),
)
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bde000,0x63bd6000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7d000,0x63f85000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x64408000,0x645a6000,0x64333000)

class Renderer:
    def __init__(self,image):
        assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for p in CODE+DATA:
            perms=u.UC_PROT_READ
            if p in CODE: perms|=u.UC_PROT_EXEC
            if p in (0x64407000,0x64408000,LOCALE&~4095,INIT&~4095): perms|=u.UC_PROT_WRITE
            vm.mem_map(p,4096,perms)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(INPUT,4096,u.UC_PROT_READ)
        vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=0x64407d7c,end=0x64408463)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert unpack("<I",self.original(GATE_SLOT,4))==(GATE-0x32,)
        assert self.original(GATE,1)[0]&1==0
        for _,_,_,_,label,label_va,names,formats in ROWS:
            assert self.original(label_va,len(label)+1)==label.encode()+b"\0"
            for name,fmt_va in zip(names,formats):
                fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
                assert self.original(fmt_va,len(fmt))==fmt and image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if self.writing and 0x64407000<=a<a+n<=0x64409000:
            self.stores.append((a,n,value&((1<<(8*n))-1)))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def saved_read(self,vm,kind,a,n,value,_):
        if a in self.fields:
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

    def prepare(self,values,marker):
        vm=self.vm
        vm.mem_write(STACK,b"\xa5"*8192)
        vm.mem_write(INPUT,b"\x95"*8+bytes(values)+b"\x43"*(3-len(values)))
        vm.reg_write(R[0],INPUT)
        vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        self.reads,self.stores,self.calls=[],[],[]
        self.buffer=self.length=self.text=None

    def run(self,row,old,new,marker,count=0xff,wide=None):
        _,writer,checker,saved,label,label_va,names,formats=row
        self.fields=tuple(saved+4*i for i in range(len(names)))
        vm=self.vm
        page=saved&~4095
        initial=bytearray(self.original(page,4096))
        sequence=0x64407d88
        if len(names)==2:
            initial[sequence-page]=count
        vm.mem_write(page,bytes(initial))
        self.prepare(old,marker)
        self.writing=True
        vm.emu_start(writer|1,RETURN,count=96)
        self.writing=False
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and not self.calls
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(R[0])==1
        expected=[(a,4,value) for a,value in zip(self.fields,old)]
        if len(names)==2:
            expected.append((saved+8,4,0x43))
            if count!=255:
                expected.append((sequence,1,count+1))
        assert self.stores==expected
        for a,n,v in expected:
            initial[a-page:a-page+n]=v.to_bytes(n,"little")
        assert vm.mem_read(page,4096)==initial
        saved_values=list(old)
        if wide is not None:
            i,value=wide
            raw=value.to_bytes(4,"little")
            saved_values[i]=value
            address=self.fields[i]
            initial[address-page:address-page+4]=raw
            vm.mem_write(address,raw)
        self.prepare(new,marker)
        for a,n in ((INIT,8),(LOCALE,54)):
            vm.mem_write(a,self.original(a,n))
        vm.emu_start(checker|1,RETURN,count=48000)
        assert vm.mem_read(page,4096)==initial and not self.stores
        differing=next((i for i,v in enumerate(new) if saved_values[i]!=v),None)
        reads=[(a,4) for a in self.fields]
        if marker!=1 or differing is None:
            assert self.reads==(reads if marker==1 else [])
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==0x64407c40
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls and self.text is None
            return ""
        i=differing
        value=saved_values[i]
        signed=value if value<0x80000000 else value-0x100000000
        assert self.reads==reads[:i+1]
        assert self.calls==[(formats[i],label_va,value,new[i])]
        expected=f"FW: LiroSeq ParamCheckErr@{label}[{names[i]}] cur:{signed} req:{new[i]}".encode()
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF
        assert self.length==len(expected) and self.text==expected.ljust(129,b"\0")
        return expected.decode()


def verify(image):
    renderer=Renderer(image)
    results=[]
    for row in ROWS:
        size=len(row[6])
        for lane in range(size):
            for old in range(256):
                a=[0x61]*size
                a[lane]=old
                for new in (old^255,(old+1)&255):
                    b=a.copy()
                    b[lane]=new
                    results.append(renderer.run(row,a,b,1))
            for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
                a=[0x61]*size
                a[lane]=wide&255
                for marker in (1,0x10001):
                    results.append(renderer.run(row,a,a,marker,wide=(lane,wide)))
        for mask in range(1<<size):
            old=[0xc0]*size
            new=[v^255 if mask&(1<<j) else v for j,v in enumerate(old)]
            for marker in (1,0,2,255,0x101,0x10001,0xffffffff):
                results.append(renderer.run(row,old,new,marker,count=0xfe))
        for x in range(256):
            a=[(x+5*i)&255 for i in range(size)]
            results.append(renderer.run(row,a,a,1,count=x))
    return {"image_sha256":SHA,"cases":len(results),
            "formatted":sum(map(bool,results)),"quiet_returns":results.count(""),
            "result_sha256":sha256(json.dumps(results).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check the three stock scene-selection report references and prior S9R rows."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, HANDOFF, LOGGER, ROWS, SHA

REFS=("14eada64",)


def verify(path,index,refs):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    def pic(load,add,reg):
        op,args=insn(load)
        assert op=="ldr" and args.startswith(f"{reg}, [pc, #")
        assert insn(add)==("add",f"{reg}, pc")
        off=int(args.split("#")[1][:-1],0)
        literal=((load+4)&~3)+off
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff

    assert pic(0x63be0c7c,0x63be0c7e,"r0")==0x64407c40
    assert insn(0x6393ff46)==("bl",f"#{HANDOFF:#x}")
    xrefs={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for cmd,writer,check,saved,label,labelva,tags,formats in ROWS:
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?",(cmd,)).fetchone()==(writer|1,check|1)
            assert insn(check+6)==("bl","#0x63be0c7c")
            multi=len(tags)==2
            quiet=check+(0x40 if multi else 0x28)
            assert insn(check+0xa)==("cmp","r6, #1" if multi else "r5, #1")
            assert insn(check+(0xe if multi else 0xc))==("bne",f"#{quiet:#x}")
            assert insn(quiet)==("pop","{r4, r5, r6, pc}")
            store_pcs=(0x63bdec38,0x63bdec3e) if multi else (0x63bdebf2,)
            for lane,(tag,fmt,store) in enumerate(zip(tags,formats,store_pcs)):
                cmp=check+(0x16 if multi else 0x14)+0x16*lane
                tail=lane==len(tags)-1
                offset=saved+4*lane-0x64407c40
                base="r0" if lane==0 else "r5"
                assert insn(cmp-6)==("ldr.w",f"r2, [{base}, #{offset:#x}]")
                assert insn(cmp-2)==("ldrb",f"r3, [r4, #{8+lane}]")
                assert insn(cmp)==("cmp","r2, r3")
                assert insn(cmp+2)==("beq",f"#{(quiet if tail else cmp+16):#x}")
                assert pic(cmp+4,cmp+8,"r0")==fmt
                assert pic(cmp+6,cmp+10,"r1")==labelva
                assert insn(cmp+(16 if tail else 12))==("b.w" if tail else "bl",f"#{LOGGER:#x}")
                assert insn(store)==("str.w",f"r{lane+1}, [{('r5' if multi else 'r2')}, #{offset:#x}]")
                assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
                assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(fmt,)).fetchall()==(
                    [] if tag=="scene" else [(check,cmp+8)])
                assert image.count(f"[{tag}]".encode())==1
                xrefs[tag]=hex(fmt)
        assert insn(0x63bdec42)==("str.w","r3, [r5, #0x144]")
        assert insn(0x63bdec36)==("cmp","r0, #0xff")
        assert insn(0x63bdec46)==("beq","#0x63bdec4e")
        assert insn(0x63bdec4a)==("strb.w","r0, [r5, #0x148]")
    for ref in refs:
        rows=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))["items"]["tags"]
        selected={r["tag"]:(r["state"],r["strings"]) for r in rows if r["tag"] in xrefs}
        assert selected=={tag:("DECOMPILED",1) for tag in xrefs}
    return {"shard":"9R","format_xrefs":xrefs,"refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or REFS),indent=2))
```
