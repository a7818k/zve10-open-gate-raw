# E2137 — Native app, target and video frame record report text

E1800 identified the six original operand construction windows in `0x63921838`. This replay follows each one through first native formatting and handoff, with private records. Both original formats for each of `app`, `tgt` and `vd` are covered. The S9R tags are DECOMPILED on `ffd8e757` and `6d743e06`. The three tags retain DECOMPILED. Each short-output report is verified in isolation.

| Tag | Original format | Original report BL | Reproduced cases per extraction | Length range |
| --- | --- | --- | ---: | --- |
| `app` | `0x63f17496` | `0x63921882` | 184 | 95–121 |
| `app` | `0x63f17501` | `0x639218ae` | 124 | 87–107 |
| `tgt` | `0x63f17561` | `0x639218e0` | 196 | 93–121 |
| `tgt` | `0x63f175cb` | `0x6392190e` | 180 | 97–123 |
| `vd` | `0x63f17638` | `0x6392194e` | 200 | 95–123 |
| `vd` | `0x63f176a4` | `0x63921986` | 160 | 87–111 |

The first two windows read the app record via the pointer at descriptor +0. The target and video windows read descriptor +8. The first video format also reads the separate frame-rate pointer at +4 and loads its word at +0x14. The verifier checks every input width, exact original read order and argument placement. The two initial numerical operands are in R2 and R3 with the remainder on the incoming stack. Word lanes print signed decimals. The five distinct byte lanes across the target and video formats are zero-extended, including the values 128 and 255. Literal hyphens have no corresponding operand. The app and video second formats and target second format include the quality-related `ShsQua` word at their own offsets, respectively +0x128, +0x560 and +0x6c.

Each run enters at its own original operand construction window after at least one unanswered call. It prepares either the stock empty string at `0x63ed8aa6` or the short label `capture ` for the original R4 operand. Original prologue instructions identify the empty-string fallback and the stock descriptor linkage. The replay stages the descriptor and source records, alternating their private address allocation. It checks the native BL link register, the exact stock format and name-pointer arguments, and all register and stacked values. The corrected index attributes three of the six PC-relative sites automatically. Membership independently verifies all six original format resolutions and two canonical formats per tag.

The original formatter at `0x63abea24` returns through `0x6393ff30`. The verifier checks the exact formatted ASCII, the native returned length, and all 129 buffer bytes including NUL and zero padding. At `0x6393f794` it observes the same buffer with the original handoff arguments and stops before the consumer executes. Tests keep generated text at most 124 bytes, varying one field at a time through the nominal, widened and signed-discrimination values. The final cases return lengths 87–123. The six calls are consecutive and unconditional in the original owner after its earlier report. The replay provides no consumer return and therefore does not establish the combined chain, caller decisions, live record provenance or later delivery. Longer-format behavior remains outside the verified domain.

The preferred E1797 comparison tags remain held. The original movie-rate and slow-quality writers store four local words but reach the outbound continuation documented in E1903. Their linked reports do not prove later checker behavior. The frame-lock writer reaches a further call on the packaged trace configuration. The present replay does not execute those writers or continuations and proposes no grade for those three tags or for the enclosing report routine.

## Reproduction

Run from the repository root with Python assertions enabled, Unicorn 2.1.4, and Capstone 5.0.7. Both independent ILCE-6400 v2.00 stock extractions contain 16,674,456 bytes at `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each extraction verifies 1,044 complete first handoffs. The identical receipt SHA-256 is `d19d6b26691f73fe5106e415aefc53af0b4f9cef95d1ea1b2de6f75d66798abc`.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python membership.py "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
python membership.py "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite"
python verify.py "$IMAGE_A" > receipt.json
python verify.py "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

### verify.py

```python
"""Verify six original frame preference record formats through their first text handoff."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER, FORMATTED, HANDOFF = 0x6393ff0c, 0x6393ff30, 0x6393f794
CALLER, STOCK_NAME = 0x63921838, 0x63ed8aa6
STACK, RECORD, SECOND, REF, NAME = (0x13800000+i*4096 for i in range(5))
SP = STACK+0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63921000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,
        0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA = (0x63f17000,0x63ed8000,0x63e39000,0x63e3a000)
FORMS = (
    ("app",0x6392185a,0x63921882,0x6392199c,0x63f17496,
     ((0x24,4),(0x28,4),(0x30,4),(0x34,4),(0x38,4),(0x3c,4),(0x40,4),(0x44,4),(0x48,4)),
     (2,3,4,5,6,7,8,0,1),
     "FW: %s[app] Size:%d Fr:%d Asp:%d SizeH:%d Proxy:%d ProxySize:%d ProxyFr:%d RawOut:%d IsRawOut:- RawSize:%d"),
    ("app",0x63921886,0x639218ae,0x639219a0,0x63f17501,
     ((0x740,4),(0x11c,4),(0x120,4),(0x124,4),(0x128,4),(0x748,4)),
     (2,3,4,5,0,1),
     "FW: %s[app] ISMode:%d IsSuperStableMov:- ImgFr:%d ShsFr:- ShsTrig:%d ShsTerm:%d ShsQua:%d AG:%d"),
    ("tgt",0x639218b2,0x639218e0,0x639219a4,0x63f17561,
     ((0x28,4),(0x18,1),(0x1c,4),(0x34,4),(0x2c,4),(0x38,4),(0x3c,4),(0x40,4),(0x44,4),(0x48,1)),
     (2,1,3,4,5,6,7,8,9,0),
     "FW: %s[tgt] Size:%d IsPal:%d Fr:%d Asp:%d SizeH:%d Proxy:%d ProxySize:%d ProxyFr:%d RawOut:%d IsRawOut:%d"),
    ("tgt",0x639218e4,0x6392190e,0x639219a8,0x63f175cb,
     ((0x4c,4),(0x50,4),(0x54,1),(0x5c,4),(0x60,4),(0x64,4),(0x68,4),(0x6c,4),(0x58,4)),
     (2,3,4,5,6,7,8,0,1),
     "FW: %s[tgt] RawSize:%d ISMode:%d IsSuperStableMov:%d ImgFr:%d ShsFr:%d ShsTrig:%d ShsTerm:%d ShsQua:%d AG:%d"),
    ("vd",0x63921912,0x6392194e,0x639219ac,0x63f17638,
     ((0x74,4),(None,4),(0x80,4),(0x78,4),(0x84,4),(0x88,4),(0x8c,4),(0x590,4),(0x58c,1),(0x594,4)),
     (2,3,4,5,6,7,8,9,0,1),
     "FW: %s[vd]  Size:%d Fr:%d Asp:%d SizeH:%d Proxy:%d ProxySize:%d ProxyFr:%d RawOut:%d IsRawOut:%d RawSize:%d"),
    ("vd",0x63921952,0x63921986,0x639219b0,0x63f176a4,
     ((0x59c,4),(0x598,1),(0x550,4),(0x554,4),(0x558,4),(0x55c,4),(0x560,4),(0x5a0,4)),
     (2,1,3,4,5,6,7,0),
     "FW: %s[vd]  ISMode:%d IsSuperStableMov:%d ImgFr:%d ShsFr:%d ShsTrig:%d ShsTerm:%d ShsQua:%d AG:%d"),
)


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def signed(word):
    return word-0x100000000 if word&0x80000000 else word


class Replay:
    def __init__(self,image):
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in CODE+DATA+(LOCALE&~4095,INIT&~4095):
            perms=u.UC_PROT_READ
            if page in CODE:
                perms|=u.UC_PROT_EXEC
            if page in (LOCALE&~4095,INIT&~4095):
                perms|=u.UC_PROT_WRITE
            vm.mem_map(page,4096,perms)
            vm.mem_write(page,self.original(page,4096))
        vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        for page in (RECORD,SECOND,REF,NAME):
            vm.mem_map(page,4096,u.UC_PROT_READ)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.memory)
        assert self.original(STOCK_NAME,1)==b"\0"

    def original(self,address,size):
        return self.image[address-BASE:address-BASE+size]

    def code(self,vm,pc,n,_):
        if pc==LOGGER:
            assert self.phase==0
            assert [vm.reg_read(reg) for reg in REG[:4]]==[self.fmt,self.name,*self.values[:2]]
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(arm.UC_ARM_REG_LR)==(self.call+4)|1
            assert bytes(vm.mem_read(SP,4*(len(self.values)-2)))==pack(
                "<"+"I"*(len(self.values)-2),*self.values[2:])
            self.phase=1
        elif pc==FORMATTED:
            assert self.phase==1
            self.buffer=vm.reg_read(arm.UC_ARM_REG_SP)
            self.length=vm.reg_read(REG[0])
            self.text=bytes(vm.mem_read(self.buffer,129))
            assert self.length==len(self.expected), (self.expected,self.length,self.text)
            assert self.text==self.expected[:128].ljust(129,b"\0"),(self.expected,self.text)
            self.phase=2
        elif pc==HANDOFF:
            assert self.phase==2 and vm.reg_read(arm.UC_ARM_REG_SP)==self.buffer
            assert [vm.reg_read(reg) for reg in REG[:3]]==[1,self.buffer,min(128,self.length)]
            assert vm.mem_read(self.buffer,129)==self.text
            self.phase=3
            vm.emu_stop()
        elif self.phase==0:
            assert self.start<=pc<pc+n<=self.call+4,hex(pc)
        else:
            assert pc&~4095 in CODE and pc&~4095!=CALLER&~4095,hex(pc)

    def memory(self,vm,kind,addr,n,value,_):
        if kind==u.UC_MEM_WRITE:
            assert any(lo<=addr<addr+n<=hi for lo,hi in
                       ((STACK,SP+0x24),(LOCALE,LOCALE+54),(INIT,INIT+8))),hex(addr)
        elif self.phase==0:
            self.reads.append((addr,n))
        else:
            assert STACK<=addr<addr+n<=SP+0x24 or addr&~4095 in (
                *CODE,*DATA,NAME,LOCALE&~4095,INIT&~4095),hex(addr)

    def run(self,form,values,name,primary=RECORD,secondary=SECOND):
        tag,self.start,self.call,literal,self.fmt,fields,order,fmt=form
        self.phase=0
        self.values=values
        self.reads=[]
        self.name=NAME if name else STOCK_NAME
        self.expected=(fmt % (name,*map(signed,values))).encode("ascii")
        raw=fmt.encode("ascii")+b"\0"
        assert self.original(self.fmt,len(raw))==raw
        vm=self.vm
        vm.mem_write(STACK,b"\xa5"*4096)
        for addr,size in ((LOCALE,54),(INIT,8)):
            vm.mem_write(addr,self.original(addr,size))
        vm.mem_write(NAME,name.encode()+b"\0")
        vm.mem_write(REF,pack("<III",primary,secondary,primary))
        for addr in (RECORD,SECOND):
            vm.mem_write(addr,b"\x83"*4096)
        addresses=[secondary+0x14 if off is None else primary+off for off,_ in fields]
        for addr,value,(_,width) in zip(addresses,values,fields,strict=True):
            vm.mem_write(addr,value.to_bytes(width,"little"))
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(REG[4],self.name)
        vm.reg_write(REG[5],REF)
        vm.emu_start(self.start|1,0,count=48000)
        assert self.phase==3 and vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF
        assert vm.mem_read(STACK,32)==b"\xa5"*32 and vm.mem_read(SP+0x24,32)==b"\xa5"*32
        value_reads=[(addresses[i],fields[i][1]) for i in order]
        pointer_reads=[(REF+(0 if tag=="app" else 8),4)]
        if None in [off for off,_ in fields]:
            pointer_reads.append((REF+4,4))
        filtered=[r for r in self.reads if r[0]!=literal]
        assert filtered==pointer_reads+value_reads,(self.start,filtered,pointer_reads+value_reads)
        assert self.reads.count((literal,4))==1
        return self.length,self.text.hex()


def verify(image):
    replay=Replay(image)
    counts={}
    digest=sha256()
    word_values=(0,1,60,120,240,0x100,0x10000,0x80000000,0x7fffffff,0xffffffff)
    byte_values=(0,1,60,120,127,128,240,255)
    for form in FORMS:
        tag,_,_,_,fmt,fields,_,_=form
        lengths=[]
        for label in ("","capture "):
            anchor=tuple(1+i for i in range(len(fields)))
            cases=[anchor,tuple(255 for _ in fields)]
            for i,(_,w) in enumerate(fields):
                for value in word_values if w==4 else byte_values:
                    cases.append(tuple(value if i==j else v for j,v in enumerate(anchor)))
            for seq,values in enumerate(cases):
                primary,secondary=(RECORD,SECOND) if seq%2 else (SECOND,RECORD)
                assert len(form[-1] % (label,*map(signed,values)))<=124
                length,buffer=replay.run(form,values,label,primary,secondary)
                lengths.append(length)
                digest.update(json.dumps((fmt,label,values,length,buffer),separators=(",",":")).encode())
        counts[hex(fmt)]=[tag,len(lengths),sum(n>128 for n in lengths),min(lengths),max(lengths)]
    return {"image_sha256":SHA,"formats":counts,"reports":sum(c[1] for c in counts.values()),
            "truncated":sum(c[2] for c in counts.values()),"transcript_sha256":digest.hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check all six frame report memberships against the stock corrected index."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CALLER, FORMS, LOGGER, SHA, STOCK_NAME, stock

LOADS=((0x6392185c,0x63921862),(0x63921888,0x63921890),
       (0x639218b4,0x639218b8),(0x639218e6,0x639218ee),
       (0x63921916,0x6392191c),(0x63921954,0x6392195a))
INDEXED=(False,True,True,False,True,False)
TAGS={"app","tgt","vd"}


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(address):
        i,=decoder.disasm(image[address-BASE:address-BASE+4],address,count=1)
        return i.mnemonic,i.op_str

    def pic(load,add,reg):
        mnemonic,operands=op(load)
        assert mnemonic=="ldr" and operands.startswith(f"{reg}, [pc, #")
        assert op(add)==("add",f"{reg}, pc")
        literal=((load+4)&~3)+int(operands.split("#")[1][:-1],0)
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff,literal

    assert op(0x6392183a)==("mov","r4, r0")
    assert op(0x6392183e)==("cbnz","r0, #0x63921844")
    assert pic(0x63921840,0x63921842,"r4")==(STOCK_NAME,0x63921990)
    assert pic(0x63921844,0x63921848,"r5")==(0x6434ca54,0x63921994)
    sites={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        for form,(load,add),indexed in zip(FORMS,LOADS,INDEXED,strict=True):
            tag,start,call,literal,fmt,_,_,text=form
            assert start<=load<add<call
            assert pic(load,add,"r0")== (fmt,literal)
            assert op(call)==("bl",f"#{LOGGER:#x}")
            assert image[fmt-BASE:fmt-BASE+len(text)+1]==text.encode()+b"\0"
            assert db.execute("select function_va,site_va from string_ref where string_va=?",
                              (fmt,)).fetchall()==([(CALLER,add)] if indexed else [])
            sites[hex(fmt)]={"tag":tag,"original_call":hex(call),"automatic_xref":indexed}
        for tag in TAGS:
            want={form[4] for form in FORMS if form[0]==tag}
            assert len(want)==image.count(f"[{tag}]".encode())==2
            rows=db.execute("select string_va from string_tag where tag=?",(tag,)).fetchall()
            assert sorted(a for a, in rows)==sorted(want)
    for ref in refs:
        rows=json.loads(subprocess.check_output(
            ["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))["items"]["tags"]
        assert {row["tag"]:(row["state"],row["strings"]) for row in rows if row["tag"] in TAGS}==(
            dict.fromkeys(TAGS,("DECOMPILED",2)))
    return {"image_sha256":SHA,"owner":hex(CALLER),"formats":sites,"prior_revisions":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757","6d743e06"]),indent=2))
```
