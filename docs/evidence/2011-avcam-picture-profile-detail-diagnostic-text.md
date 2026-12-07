# E2011 — Picture-profile detail diagnostic text

The ILCE-6400 v2.00 stock ORIL is 16,674,456 bytes at `0x635c6000`,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0773 identifies the seven original comparisons. E0774 checks the
ordinary profile writer. This replay applies E2007's fixed-format
method to the distinct one-format S2C tags below.

| Tag | Request offset and type | Saved address (u8) | Original store | Comparison | Stock format | Render bytes |
| --- | --- | --- | --- | --- | --- | --- |
| PP_DetailMode | +0x20 u8 | 0x64407e06 | 0x63bdd664 | 0x63bd810c | 0x63f7f52f | 75–79 |
| PP_DetailLevel | +0x21 s8 | 0x64407e07 | 0x63bdd66c | 0x63bd8124 | 0x63f7f569 | 76–81 |
| PP_DetailVHBalance | +0x22 s8 | 0x64407e08 | 0x63bdd676 | 0x63bd813c | 0x63f7f5a4 | 80–85 |
| PP_DetailBWBalance | +0x23 u8 | 0x64407e09 | 0x63bdd680 | 0x63bd8154 | 0x63f7f5e3 | 80–84 |
| PP_DetailLimit | +0x24 u8 | 0x64407e0a | 0x63bdd68a | 0x63bd816c | 0x63f7f622 | 76–80 |
| PP_DetailCrispening | +0x25 u8 | 0x64407e0b | 0x63bdd694 | 0x63bd8184 | 0x63f7f65d | 81–85 |
| PP_DetailHighlightDetailSet | +0x26 s8 | 0x64407e0c | 0x63bdd69e | 0x63bd819c | 0x63f7f69d | 89–94 |

The original writer starts at `0x63bdd580`. Each run passes a
prepared full profile record, observes the seven byte stores and
requires a native return of 1 with the stack restored. The original
pointer slot `0x645a6be0` points to `0x643334e8`; the packaged bit
0 at +0x32 is clear and the writer's optional reports are quiet.
No instruction, call result or flag is injected.

The original checker at `0x63bd7ebc` compares saved and requested
fields at marker 1, with all surrounding profile fields held equal.
All saved detail bytes zero-extend. In the three s8 request fields
a high-bit byte sign-extends, so a pair of identical raw 0x80 bytes
reports 128 and −128. Otherwise matching wide operands skip the
corresponding report. Every selected mismatch passes the original
format and the stock name `CheckSetPictureProfile` at `0x63f866a6`
to the logger at `0x6393ff0c`.

The stock formatter produces the following ASCII string followed by
NUL. The table gives the verified length ranges excluding the NUL.

```text
FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[PP_Detail<field>] cur:<decimal> req:<decimal>
```

At `0x6393f794` the first consumer receives r0=1, r1 pointing to
the buffer, and r2 holding its length. The formatter's length cap is
128 and each possible text in this byte domain fits. The original
consumer does not execute. The quiet paths return directly from the
checker. Where several fields differ, the result identifies only
the first report reached before that consumer. Report delivery,
subsequent comparisons after delivery, and image effects remain
open. The proposed grades apply to the seven sole local formats,
following E2007, and carry no additional function or command credit.

## Reproduction

Save the scripts together. Use Python with Unicorn 2.1.4, Capstone
5.0.7 and the corrected image-matched SQLite index. Run membership
from a checkout with `14eada64` and E2007 head `27b5e6df` in Git
history. Optional alternative audit refs may follow the index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The 4,736 cases per extraction include complementary and adjacent
pairs spanning all 256 saved and requested byte encodings one field
at a time. They also cover all 128 mismatch masks, each with marker 1
and four disabled markers, 128 equality controls and all 384 identical
high-bit mixed-sign pairs. Both extractions produced 4,095 verified
strings and 641 quiet returns. Receipt SHA-256
`cd850bbef5ac447f669f220446c8cd8f889ec1d0f93ac0dddf91dd736eb2cfa5`.
Membership confirms the seven single-format canonical S2C tags,
their prior grades, original operand widths, writer stores and
stock format pointers. Seven `DECOMPILED → SPEC_READY` changes add
about 0.056150 overall percentage points.

### verify.py

```python
"""Render the seven stock picture-profile detail diagnostics from their saved and requested bytes."""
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
SAVED, LABEL=0x64407e06,0x63f866a6
NAMES=("Mode","Level","VHBalance","BWBalance","Limit","Crispening","HighlightDetailSet")
FORMATS=(0x63f7f52f,0x63f7f569,0x63f7f5a4,0x63f7f5e3,0x63f7f622,0x63f7f65d,0x63f7f69d)
SIGNED_REQUEST=(False,True,True,False,False,False,True)
WRITER_FIELD_PCS=(0x63bdd664,0x63bdd66c,0x63bdd676,0x63bdd680,0x63bdd68a,0x63bdd694,0x63bdd69e)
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
            fmt=f"FW: LiroSeq ParamCheckErr@%s[PP_Detail{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[PP_Detail{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if 0x64407dd8<=a<a+n<=0x64407e24:
            assert self.writing
            if SAVED<=a<a+n<=SAVED+7:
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
        baseline[0x20:0x27]=bytes(old)
        vm.mem_write(INPUT,bytes(baseline))
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        assert self.stores==[(WRITER_FIELD_PCS[i],SAVED+i,1,v) for i,v in enumerate(old)]
        baseline[0x20:0x27]=bytes(new)
        vm.mem_write(INPUT,bytes(baseline))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert bytes(vm.mem_read(SAVED,7))==bytes(old) and len(self.stores)==7
        request=[signed(x) if SIGNED_REQUEST[i] else x for i,x in enumerate(new)]
        i=next((i for i in range(7) if old[i]!=request[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[PP_Detail{NAMES[i]}] cur:{old[i]} req:{request[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,old[i]&0xffffffff,request[i]&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text[:len(expected)+1]==expected+b"\0"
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
        for marker in (0,2,255,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for v in range(128):
        equal=[(v+11*i)&127 for i in range(7)]
        records.append(renderer.run(equal,equal,1))
    for i,is_signed in enumerate(SIGNED_REQUEST):
        if is_signed:
            for v in range(128,256):
                both=[0]*7; both[i]=v
                records.append(renderer.run(both,both,1))
    stats={}
    for name in NAMES:
        lengths=[len(text) for text in records if f"[PP_Detail{name}]" in text]
        assert lengths
        stats[f"PP_Detail{name}"]={"renders":len(lengths),"min_length":min(lengths),"max_length":max(lengths)}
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
from verify import BASE, SHA, NAMES, FORMATS, SIGNED_REQUEST, LABEL, LOGGER, WRITER_FIELD_PCS

COMPARISONS = tuple(0x63bd810c + 0x18*i for i in range(7))
REFS = ("14eada64", "27b5e6df")


def check(image, index, refs):
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    tags=["PP_Detail"+name for name in NAMES]
    with shards._connect(index) as db:
        assert shards._signals(db)["meta"]["image_sha256"]==SHA
        cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
        def insn(va):
            return next(cs.disasm(image[va-BASE:va-BASE+4],va))
        for i, (va,tag) in enumerate(zip(FORMATS,tags)):
            text=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d"
            assert db.execute("SELECT text FROM string WHERE va=?",(va,)).fetchall()==[(text,)]
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(va,)]
            cmp=COMPARISONS[i]
            left,right=insn(cmp-8),insn(cmp-4)
            assert (left.mnemonic,left.op_str)==("ldrb.w",f"r2, [r5, #{0x1c6+i:#x}]")
            assert (right.mnemonic,right.op_str)==("ldrsb.w" if SIGNED_REQUEST[i] else "ldrb.w",
                                                   f"r3, [r4, #{0x20+i:#x}]")
            assert insn(cmp).op_str=="r2, r3"
            assert insn(cmp+12).op_str==f"#{LOGGER:#x}"
            def literal(load, add):
                operand=insn(load).op_str
                offset=int(operand.split("#")[1].rstrip("]"),16)
                return (unpack_from("<I",image,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff
            assert literal(cmp+4,cmp+8)==va
            assert literal(cmp+6,cmp+10)==LABEL
            store=insn(WRITER_FIELD_PCS[i])
            assert (store.mnemonic,store.op_str)==("strb.w",f"r5, [r4, #{0x1c6+i:#x}]")
    for ref in refs:
        path="docs/avcam-map/shards/S2C_isp_imaging.json"
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"],text=True))
        rows={row["tag"]:row for row in shard["items"]["tags"]}
        assert all((rows[t]["strings"],rows[t]["state"])==(1,"DECOMPILED") for t in tags)
    return {"tags":tags,"refs":list(refs),"formats":[hex(va) for va in FORMATS]}


if __name__=="__main__":
    assert __debug__
    image,index=map(Path,sys.argv[1:3])
    print(json.dumps(check(image.read_bytes(),index,sys.argv[3:] or REFS),indent=2))
```
