# E2013 — Picture-profile color-depth reports

This packet uses the 16,674,456-byte ILCE-6400 v2.00 ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0773 establishes the six single-format comparison sites. E0774 establishes the original profile writer. This replay follows the saved bytes through the picture-profile formatter also used in E2011.

| Tag | Saved byte | Request offset | Writer store | Checker comparison | Format VA |
| --- | --- | --- | --- | --- | --- |
| PP_ColorDepthRed | 0x64407dec | +0x0f | 0x63bdd5be | 0x63bd7f80 | 0x63f7f12f |
| PP_ColorDepthGreen | 0x64407ded | +0x10 | 0x63bdd5ca | 0x63bd7f98 | 0x63f7f16c |
| PP_ColorDepthBlue | 0x64407dee | +0x11 | 0x63bdd5d4 | 0x63bd7fb0 | 0x63f7f1ab |
| PP_ColorDepthCyan | 0x64407def | +0x12 | 0x63bdd5de | 0x63bd7fc8 | 0x63f7f1e9 |
| PP_ColorDepthMagenta | 0x64407df0 | +0x13 | 0x63bdd5e8 | 0x63bd7fe0 | 0x63f7f227 |
| PP_ColorDepthYellow | 0x64407df1 | +0x14 | 0x63bdd5f2 | 0x63bd7ff8 | 0x63f7f268 |

The native writer at `0x63bdd580` stores the six byte encodings in order and returns 1 on the stock configuration path. The original checker at `0x63bd7ebc` compares only when the full marker word is 1. Seven earlier profile fields are held equal through the same writer. Equal color bytes skip their reporter. Both operands sign-extend from 8 bits before the comparison and the call to `0x6393ff0c`. The replay holds later fields equal for the quiet cases, including using values below 128 in the three picture-detail fields with mixed signedness.

The native formatter produces `FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[PP_ColorDepth<channel>] cur:<signed saved byte> req:<signed requested byte>`, followed by NUL and with no newline. The formatter at return site `0x6393ff30` yields the ASCII byte length before the NUL. At the first consumer entry `0x6393f794` the harness checks r0=1, r1 pointing at the local buffer, and r2 equal to that length. The original caller caps the length at 128. Every observed report is 78–88 bytes. The consumer body, report delivery, later reports, and camera color behavior remain outside this local contract.

Each channel separately exercises all 256 encodings on both inputs with complementary and adjacent mismatch pairs. The joint corpus covers all 64 mismatch masks and five alternate marker words, including `0x10001` to exclude a 16-bit test. Quiet native returns cover every equal byte encoding. For multiple mismatches the observed report is always the first channel in table order. This evidence grades six distinct S9R tags SPEC_READY for their local diagnostic text. The bare E2007 ColorDepth and E2011 detail tags are separate.

## Reproduction

Place the two scripts in `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7, and the corrected 58,144-function SQLite index. Use two local extractions of the pinned image.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The twin receipts match SHA-256 `69764b85e765ddd81436d6033ecd4a51e8a8605fccad803ed096b3053a260cae`. Each covers 3,712 cases, with 3,135 reports checked at the original first consumer and 577 quiet checker returns. The membership check independently decodes the stock operand loads, local formatter calls and writer stores, confirms one indexed format and its checker reference per tag, and checks the previous grades at the pinned baseline and E2007 peer.

### verify.py

```python
"""Render the six stock picture-profile color-depth diagnostics from their saved and requested bytes."""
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
SAVED, LABEL=0x64407dec,0x63f866a6
NAMES=("Red","Green","Blue","Cyan","Magenta","Yellow")
FORMATS=(0x63f7f12f,0x63f7f16c,0x63f7f1ab,0x63f7f1e9,0x63f7f227,0x63f7f268)
WRITER_FIELD_PCS=(0x63bdd5be,0x63bdd5ca,0x63bdd5d4,0x63bdd5de,0x63bdd5e8,0x63bdd5f2)
CONFIG_SLOT, CONFIG = 0x645a6be0, 0x643334e8
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdd000,0x63bd7000,0x63bd8000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f7f000,0x63f86000,0x643aa000,0x6455e000,0x64407000,0x645a6000,0x64333000)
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
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,23)==b"CheckSetPictureProfile\0"
        assert int.from_bytes(self.original(CONFIG_SLOT,4),"little")==CONFIG
        assert self.original(CONFIG+0x32,1)[0]&1==0
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[PP_ColorDepth{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[PP_ColorDepth{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if 0x64407dd8<=a<a+n<=0x64407e24:
            assert self.writing
            if SAVED<=a<a+n<=SAVED+6:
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
        baseline=bytearray((17+3*i)&255 for i in range(0x36))
        for offset in (0x21,0x22,0x26):
            baseline[offset] &= 0x7f
        baseline[0x0f:0x15]=bytes(old)
        vm.mem_write(INPUT,bytes(baseline))
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        assert self.stores==[(WRITER_FIELD_PCS[i],SAVED+i,1,v) for i,v in enumerate(old)]
        baseline[0x0f:0x15]=bytes(new)
        vm.mem_write(INPUT,bytes(baseline))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert bytes(vm.mem_read(SAVED,6))==bytes(old) and len(self.stores)==6
        request=list(map(signed,new))
        saved=list(map(signed,old))
        i=next((i for i in range(6) if saved[i]!=request[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[PP_ColorDepth{NAMES[i]}] cur:{saved[i]} req:{request[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,saved[i]&0xffffffff,request[i]&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text[:len(expected)+1]==expected+b"\0"
        return self.text[:self.length].decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    for i in range(6):
        for x in range(256):
            old=[0x52]*6; new=old.copy(); old[i]=x; new[i]=x^255
            records.append(renderer.run(old,new,1))
            new[i]=(x+1)&255
            records.append(renderer.run(old,new,1))
    for mask in range(64):
        old=[0,1,127,128,254,255]
        new=[v^(255 if mask&(1<<i) else 0) for i,v in enumerate(old)]
        records.append(renderer.run(old,new,1))
        for marker in (0,2,255,0x10001,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for v in range(256):
        equal=[(v+11*i)&255 for i in range(6)]
        records.append(renderer.run(equal,equal,1))
    stats={}
    for name in NAMES:
        lengths=[len(text) for text in records if f"[PP_ColorDepth{name}]" in text]
        assert lengths
        stats[f"PP_ColorDepth{name}"]={"renders":len(lengths),"min_length":min(lengths),"max_length":max(lengths)}
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "formats":stats,
            "no_report_returns":records.count(""),"result_sha256":sha256(json.dumps(records).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check exact picture-profile diagnostic membership and original operand sites."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards
from verify import BASE, SHA, NAMES, FORMATS, CHECK, LABEL, LOGGER, WRITER_FIELD_PCS

COMPARISONS = tuple(0x63bd7f80 + 0x18*i for i in range(6))
REFS = ("14eada64", "27b5e6df")


def check(image, index, refs):
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    tags=["PP_ColorDepth"+name for name in NAMES]
    with shards._connect(index) as db:
        assert shards._signals(db)["meta"]["image_sha256"]==SHA
        cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
        def insn(va):
            return next(cs.disasm(image[va-BASE:va-BASE+4],va))
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        assert insn(0x63bd7ec6).op_str=="r6, #1"
        assert insn(0x63bd7eca).op_str=="#0x63bd82f8"
        assert insn(0x6393ff46).op_str=="#0x6393f794"
        for i, (va,tag) in enumerate(zip(FORMATS,tags)):
            text=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d"
            assert db.execute("SELECT text FROM string WHERE va=?",(va,)).fetchall()==[(text,)]
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(va,)]
            assert db.execute("SELECT function_va FROM string_ref WHERE string_va=?",(va,)).fetchall()==[(CHECK,)]
            cmp=COMPARISONS[i]
            left,right=insn(cmp-8),insn(cmp-4)
            assert (left.mnemonic,left.op_str)==("ldrsb.w",f"r2, [r5, #{0x1ac+i:#x}]")
            assert (right.mnemonic,right.op_str)==("ldrsb.w",
                                                   f"r3, [r4, #{0x0f+i:#x}]")
            assert insn(cmp).op_str=="r2, r3"
            assert insn(cmp+12).op_str==f"#{LOGGER:#x}"
            def literal(load, add):
                operand=insn(load).op_str
                offset=int(operand.split("#")[1].rstrip("]"),16)
                return (unpack_from("<I",image,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff
            assert literal(cmp+4,cmp+8)==va
            assert literal(cmp+6,cmp+10)==LABEL
            store=insn(WRITER_FIELD_PCS[i])
            assert (store.mnemonic,store.op_str)==("strb.w",f"{('r6','sl','r5','sl','r5','sl')[i]}, [r4, #{0x1ac+i:#x}]")
    for ref in refs:
        path="docs/avcam-map/shards/S9R_residue.json"
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"],text=True))
        rows={row["tag"]:row for row in shard["items"]["tags"]}
        assert all((rows[t]["strings"],rows[t]["state"])==(1,"DECOMPILED") for t in tags)
    return {"tags":tags,"refs":list(refs),"formats":[hex(va) for va in FORMATS]}


if __name__=="__main__":
    assert __debug__
    image,index=map(Path,sys.argv[1:3])
    print(json.dumps(check(image.read_bytes(),index,sys.argv[3:] or REFS),indent=2))
```
