# E2017 — Picture-profile tone and mode diagnostic text

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
`0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0773 identified the original comparisons. E0774 established the
profile writer. The seven tags below each have one format in S9R at
baseline `863803cf`. This packet follows the E2007 local output scope.

| Tag | Request | Saved comparison field | Original store | Compare PC | Stock format | Verified ASCII bytes |
| --- | --- | --- | --- | --- | --- | --- |
| PP_ColorMode | +0x08 u8 | 0x64407ddc, word | 0x63bdd598 | 0x63bd7ed4 | 0x63f7ef8d | 74–78 |
| PP_ColorModeLevel | +0x09 u8 | 0x64407de0, u8 | 0x63bdd590 | 0x63bd7eee | 0x63f7efc6 | 79–83 |
| PP_BlackLevel | +0x17 s8 | 0x64407df4, s8 | 0x63bdd610 | 0x63bd8040 | 0x63f7f31f | 75–81 |
| PP_BlackGammaRange | +0x18 u8 | 0x64407df8, word | 0x63bdd620 | 0x63bd8056 | 0x63f7f359 | 80–84 |
| PP_BlackGammaLevel | +0x19 s8 | 0x64407dfc, s8 | 0x63bdd61c | 0x63bd806e | 0x63f7f398 | 80–86 |
| PP_GammaType | +0x1a u8 | 0x64407dfd, u8 | 0x63bdd62c | 0x63bd8084 | 0x63f7f3d7 | 74–78 |
| PP_Mode | +0x35 u8 | 0x64407dd8, word | 0x63bdd718 | 0x63bd82e4 | 0x63f7fa2f | 69–73 |

The original setter `0x63bdd580` stores the full request byte for
each selected field. It zero-extends the three word stores. Its
native order differs from checker order at ColorModeLevel/ColorMode
and BlackGammaLevel/BlackGammaRange. The stock pointer slot
`0x645a6be0` resolves to `0x643334e8`, where the packaged bit 0
at +0x32 is clear. Each setter run follows that quiet branch and
returns 1 with restored SP.

The original checker `0x63bd7ebc` enables comparisons only for the
full marker word 1. BlackLevel and BlackGammaLevel sign-extend both
bytes. The other comparisons zero-extend the request byte, and
the checker reads the full saved word for the three word fields.
The writer-produced word domain is 0–255. The replay holds every
non-cohort field equal. All eight request bits are retained as
part of each value. The evidence establishes no bitfields, enum
limits, units or runtime producer for out-of-domain saved words.
Matching or marker-gated cases return with restored SP and
`0x64407c40` in r0.

The first reached mismatch passes the corresponding stock format
and `CheckSetPictureProfile` at `0x63f866a6` to the original logger.
Six sites call the logger and the final PP_Mode site tail-branches.
The original fixed format produces NUL-terminated ASCII:

```text
FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[<tag>] cur:<decimal> req:<decimal>
```

At the first consumer `0x6393f794`, the original presents r0=1,
r1 pointing at the buffer and r2 equal to the length capped at 128.
Each admitted result fits below the cap. The verifier checks the
129-byte buffer before and at this handoff and stops before the
consumer executes. The table excludes NUL from the length. Report
delivery, later comparisons after a consumer return and processing
of pixels are outside the local contract.

## Reproduction

Save both scripts under PACKET. Use Python, Unicorn 2.1.4,
Capstone 5.0.7, the corrected SQLite index for the pinned image
and a checkout with `863803cf` in local history. Additional local
revisions may follow the index path in the membership command.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Each admitted saved/request byte spans all 256 encodings in isolated
complementary and adjacent patterns. The replay covers all 128
simultaneous mismatch masks, five alternate marker words including
`0x101`, and 256 equality controls. The twin receipts cover 4,608
cases each with 3,711 rendered first-consumer stops and 897 quiet
native returns. Receipt SHA-256
`983932d23cc72bd48b2b93b23ae8949b477964af7c7fbd91b63f6a7844a82d8b`.

The exact local contracts support seven DECOMPILED to SPEC_READY
S9R tag changes, about 0.056150 overall percentage points. The packet
adds no function or command grade.

### verify.py

```python
"""Render the seven stock picture-profile tone diagnostics through their first local consumer."""
from hashlib import sha256
from pathlib import Path
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdd580,0x63bd7ebc,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, LABEL=0x64407dd8,0x63f866a6
FIELDS=(
    ("PP_ColorMode",0x08,0x64407ddc,4,False,0x63bdd598,0x63bd7ed4,0x63f7ef8d),
    ("PP_ColorModeLevel",0x09,0x64407de0,1,False,0x63bdd590,0x63bd7eee,0x63f7efc6),
    ("PP_BlackLevel",0x17,0x64407df4,1,True,0x63bdd610,0x63bd8040,0x63f7f31f),
    ("PP_BlackGammaRange",0x18,0x64407df8,4,False,0x63bdd620,0x63bd8056,0x63f7f359),
    ("PP_BlackGammaLevel",0x19,0x64407dfc,1,True,0x63bdd61c,0x63bd806e,0x63f7f398),
    ("PP_GammaType",0x1a,0x64407dfd,1,False,0x63bdd62c,0x63bd8084,0x63f7f3d7),
    ("PP_Mode",0x35,0x64407dd8,4,False,0x63bdd718,0x63bd82e4,0x63f7fa2f),
)
STORE_ORDER=(1,0,2,4,3,5,6)
CONFIG_SLOT, CONFIG = 0x645a6be0, 0x643334e8
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdd000,0x63bd7000,0x63bd8000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7e000,0x63f7f000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)
def signed(x):
    return x if x<128 else x-256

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
        self.fields={field[2] for field in FIELDS}
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,23)==b"CheckSetPictureProfile\0"
        assert int.from_bytes(self.original(CONFIG_SLOT,4),"little")==CONFIG
        assert self.original(CONFIG+0x32,1)[0]&1==0
        for tag,_,_,_,_,_,_,fmt_va in FIELDS:
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
            assert self.original(fmt_va,len(fmt))==fmt
            assert image.count(f"[{tag}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if 0x64407dd8<=a<a+n<=0x64407e24:
            assert self.writing
            if a in self.fields:
                self.stores.append((vm.reg_read(arm.UC_ARM_REG_PC),a,n,value))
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

    def run(self,old,new,marker):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54)): vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,bytes([0xa5])*8192)
        self.stores=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        baseline=bytearray((17+3*i)&127 for i in range(0x36))
        for i,field in enumerate(FIELDS):
            baseline[field[1]]=old[i]
        vm.mem_write(INPUT,bytes(baseline))
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        assert self.stores==[(FIELDS[i][5],FIELDS[i][2],FIELDS[i][3],old[i]) for i in STORE_ORDER]
        saved_page=bytes(vm.mem_read(SAVED&~4095,4096))
        for i,field in enumerate(FIELDS):
            assert bytes(vm.mem_read(field[2],field[3]))==old[i].to_bytes(field[3],"little")
        for i,field in enumerate(FIELDS):
            baseline[field[1]]=new[i]
        vm.mem_write(INPUT,bytes(baseline))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert bytes(vm.mem_read(SAVED&~4095,4096))==saved_page and len(self.stores)==7
        i=next((i for i in range(7) if old[i]!=new[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            return ""
        tag,_,_,_,is_signed,_,_,format_va=FIELDS[i]
        lhs,rhs=(signed(old[i]),signed(new[i])) if is_signed else (old[i],new[i])
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[{tag}] cur:{lhs} req:{rhs}".encode()
        assert self.calls==[(format_va,LABEL,lhs&0xffffffff,rhs&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        return self.text[:self.length].decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    for i in range(7):
        for x in range(256):
            old=[0x52]*7; new=old.copy(); old[i]=x; new[i]=x^255
            records.append(renderer.run(old,new,1))
            new[i]=(x+1)&255
            records.append(renderer.run(old,new,1))
    for mask in range(128):
        old=[0,1,127,120,254,255,126]
        new=[v^(255 if mask&(1<<i) else 0) for i,v in enumerate(old)]
        records.append(renderer.run(old,new,1))
        for marker in (0,2,255,0x101,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for v in range(256):
        equal=[(v+11*i)&255 for i in range(7)]
        records.append(renderer.run(equal,equal,1))
    stats={}
    for tag,*_ in FIELDS:
        lengths=[len(text) for text in records if f"[{tag}]" in text]
        assert lengths
        stats[tag]={"renders":len(lengths),"min_length":min(lengths),"max_length":max(lengths)}
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "formats":stats,
            "no_report_returns":records.count(""),"result_sha256":sha256(json.dumps(records).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify exact stock checker, writer, and pinned S9R single-format rows."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FIELDS, LABEL, LOGGER, SET, SHA

REF="863803cf"


def membership(path,index,refs):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def inst(a):
        i=next(cs.disasm(image[a-BASE:a-BASE+4],a))
        return i.mnemonic,i.op_str
    def pic(load,add,reg):
        op,operands=inst(load)
        assert op in ("ldr","ldr.w") and operands.startswith(f"{reg}, [pc, #")
        assert inst(add)==("add",f"{reg}, pc")
        offset=int(operands.split("#")[1][:-1],0)
        return (unpack_from("<I",image,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x4066").fetchone()==(SET|1,CHECK|1)
        assert inst(0x63bd7ec6)==("cmp","r6, #1") and inst(0x63bd7eca)==("bne.w","#0x63bd82f8")
        for i,(tag,req,saved,width,signed,store,cmp,fmt) in enumerate(FIELDS):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            req_size=4 if signed or i==6 else 2
            req_opcode="ldrsb.w" if signed else "ldrb.w" if i==6 else "ldrb"
            assert inst(cmp-req_size)==(req_opcode,f"r3, [r4, #{req:#x}]".replace("#0x8]", "#8]").replace("#0x9]", "#9]"))
            saved_opcode="ldr.w" if width==4 else "ldrsb.w" if signed else "ldrb.w"
            assert inst(cmp-req_size-4)==(saved_opcode,f"r2, [{'r0' if i==0 else 'r5'}, #{saved-0x64407c40:#x}]")
            assert inst(cmp)==("cmp","r2, r3")
            size=4 if i in (0,1) else 2
            assert pic(cmp+4,cmp+4+2*size,"r0")==fmt
            assert pic(cmp+4+size,cmp+6+2*size,"r1")==LABEL
            assert inst(cmp+(16 if i in (0,1,6) else 12))==("b.w" if i==6 else "bl",f"#{LOGGER:#x}")
            assert inst(store)[0]==("str.w" if width==4 else "strb.w")
        assert inst(0x6393ff46)==("bl","#0x6393f794")
    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        tags={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((tags[tag]["state"],tags[tag]["strings"])==("DECOMPILED",1) for tag,*_ in FIELDS)
    return {"image_sha256":SHA,"index_functions":58144,"shard":"9R","refs":list(refs),
            "tags":{field[0]:hex(field[-1]) for field in FIELDS}}


if __name__=="__main__":
    print(json.dumps(membership(*sys.argv[1:3],sys.argv[3:] or [REF]),indent=2))
```
