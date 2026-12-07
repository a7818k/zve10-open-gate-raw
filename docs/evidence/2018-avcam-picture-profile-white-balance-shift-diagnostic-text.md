# E2018 — Picture-profile white-balance shift diagnostic text

This packet uses the 16,674,456-byte ILCE-6400 v2.00 ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0773 verifies the comparisons and E0774 the picture-profile writer. These five S9R formats are part of the picture-profile request and use distinct fields and original call sites from the standalone white-balance records in E2015.

| Tag | Request operand | Saved operand | Original store | Comparison | Format address |
| --- | --- | --- | --- | --- | --- |
| `PP_WBShiftLB` | +0x0a s8 | `0x64407de1` s8 | `0x63bdd59c` | `0x63bd7f0a` | `0x63f7f004` |
| `PP_WBShiftCC` | +0x0b s8 | `0x64407de2` s8 | `0x63bdd5a6` | `0x63bd7f22` | `0x63f7f03d` |
| `PP_WBShiftRgain` | +0x0c s8 | `0x64407de3` s8 | `0x63bdd5ae` | `0x63bd7f3a` | `0x63f7f076` |
| `PP_WBShiftBgain` | +0x0d s8 | `0x64407de4` s8 | `0x63bdd5b6` | `0x63bd7f52` | `0x63f7f0b2` |
| `PP_WBShiftFilterType` | +0x0e u8 | `0x64407de8` u32 | `0x63bdd5c6` | `0x63bd7f68` | `0x63f7f0ee` |

The original writer at `0x63bdd580` saves the four raw byte encodings in order, then zero-extends FilterType to a word. The packaged slot `0x645a6be0` resolves to `0x643334e8`. Bit 0 of its byte +0x32 is already clear, so the original writer runs quietly and returns 1. The checker at `0x63bd7ebc` enters the comparisons for full marker word 1. Earlier profile color mode and level fields match in these fixtures. The stock path through the five comparisons has only equality branches around each diagnostic after the marker gate, with no profile-mode branch. Separate fixtures corroborate this with equal raw profile-mode values 0, 1, 5 and 10. These fixtures do not establish valid camera mode enums.

The first four tags sign-extend both operands. FilterType compares the full saved word with the unsigned requested byte. Its printed current value uses signed `%d`; the native writer supplies only 0–255. Seven additional fixtures stage a wide saved word after independently checking native writer stores and deliberately match the requested low byte. These demonstrate the full comparison width and signed decimal form, including INT32_MIN and INT32_MAX. The writer does not produce those wide values.

Each selected mismatch uses the stock formatter to produce `FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[<tag>] cur:<old> req:<new>`. It returns the character count excluding NUL at `0x6393ff30`. The first consumer at `0x6393f794` receives r0=1, r1=buffer and r2=min(length,128). The replay checks the exact 129-byte buffer and length and stops before the consumer executes. Equal and marker-disabled controls reach the original checker return with r0=`0x64407c40` and SP restored.

All byte encodings are tested on both sides per lane. All 32 mismatch masks exercise the first reachable report at marker 1, with five disabled-marker controls per mask. Later reports after an earlier consumer returns, transport and rendered pixels remain outside the measured contract. Both extractions produce 3,039 cases, comprising 2,618 first-consumer stops and 421 quiet checker returns. This supports SPEC_READY for the five local tagged formats with no function or command grade change.

Membership checks the canonical DECOMPILED single-format S9R rows at `863803cf`, writer stores, comparison operand types, and all five original PIC format and source-name pointers. FilterType is the single generic index xref for this group. The four remaining original sites are verified directly.

## Reproduction

Place the two scripts together under `PACKET` and run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 863803cf
```

The identical twin receipt SHA-256 is `ec0bb693e0e1cadc319c58a13685ce534c55284e921da22eae5dad37f7e1d415`.

### verify.py

```python
"""Render five stock picture-profile WB Shift diagnostics from their saved and requested bytes."""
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
SAVED, LABEL=0x64407de1,0x63f866a6
NAMES=("LB","CC","Rgain","Bgain","FilterType")
FORMATS=(0x63f7f004,0x63f7f03d,0x63f7f076,0x63f7f0b2,0x63f7f0ee)
WRITER_FIELD_PCS=(0x63bdd59c,0x63bdd5a6,0x63bdd5ae,0x63bdd5b6,0x63bdd5c6)

FIELDS=((0,1),(1,1),(2,1),(3,1),(7,4))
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
            fmt=f"FW: LiroSeq ParamCheckErr@%s[PP_WBShift{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[PP_WBShift{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if 0x64407dd8<=a<a+n<=0x64407e24:
            assert self.writing
            if SAVED<=a<a+n<=SAVED+11:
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

    def run(self,old,new,marker,mode=1,wide=None):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54)): vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,bytes([0xa5])*8192)
        self.stores=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        baseline=bytearray((17+3*i)&255 for i in range(0x36))
        for offset in (0x21,0x22,0x26):
            baseline[offset] &= 0x7f
        baseline[0x35]=mode
        baseline[0x0a:0x0f]=bytes(old)
        vm.mem_write(INPUT,bytes(baseline))
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        expected=[(pc,SAVED+offset,n,v) for pc,(offset,n),v in zip(WRITER_FIELD_PCS,FIELDS,old)]
        assert self.stores==expected
        assert int.from_bytes(vm.mem_read(SAVED+7,4),"little")==old[4]
        # Wide checker-only fixture; the original writer only produces 0..255 here.
        if wide is not None:
            vm.mem_write(SAVED+7,wide.to_bytes(4,"little"))
        settings=bytes(vm.mem_read(0x64407000,4096))
        baseline[0x0a:0x0f]=bytes(new)
        vm.mem_write(INPUT,bytes(baseline))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert bytes(vm.mem_read(0x64407000,4096))==settings and self.stores==expected
        assert vm.mem_read(SP,32)==b"\xa5"*32
        assert vm.mem_read(STACK,32)==b"\xa5"*32
        request=[*map(signed,new[:4]),new[4]]
        saved=[*map(signed,old[:4]),old[4]]
        if wide is not None:
            saved[4]=wide-(1<<32) if wide&(1<<31) else wide
        i=next((i for i in range(5) if saved[i]!=request[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[PP_WBShift{NAMES[i]}] cur:{saved[i]} req:{request[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,saved[i]&0xffffffff,request[i]&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        return self.text[:self.length].decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    for i in range(5):
        for x in range(256):
            old=[0x52]*5; new=old.copy(); old[i]=x; new[i]=x^255
            records.append(renderer.run(old,new,1))
            new[i]=(x+1)&255
            records.append(renderer.run(old,new,1))
    for mask in range(32):
        old=[0,1,127,128,255]
        new=[v^(255 if mask&(1<<i) else 0) for i,v in enumerate(old)]
        records.append(renderer.run(old,new,1))
        for marker in (0,2,255,0x10001,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for v in range(256):
        equal=[(v+11*i)&255 for i in range(5)]
        records.append(renderer.run(equal,equal,1))
    for mode in (0,1,5,10):
        for lane in range(5):
            old=[0,7,128,255,128]
            new=old.copy()
            new[lane]^=255
            records.append(renderer.run(old,new,1,mode))
        records.append(renderer.run([0]*5,[0]*5,1,mode))
    for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
        both=[0,1,128,255,wide&255]
        records.append(renderer.run(both,both,1,wide=wide))
    stats={}
    for name in NAMES:
        lengths=[len(text) for text in records if f"[PP_WBShift{name}]" in text]
        assert lengths
        stats[f"PP_WBShift{name}"]={"renders":len(lengths),"min_length":min(lengths),"max_length":max(lengths)}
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

COMPARISONS = tuple(0x63bd7f0a + 0x18*i for i in range(4)) + (0x63bd7f68,)
REFS = ("863803cf",)


def check(image, index, refs):
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    tags=["PP_WBShift"+name for name in NAMES]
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
            assert db.execute("SELECT function_va FROM string_ref WHERE string_va=?",(va,)).fetchall()==([(CHECK,)] if i==4 else [])
            cmp=COMPARISONS[i]
            if i<4:
                left,right=insn(cmp-8),insn(cmp-4)
                assert (left.mnemonic,left.op_str)==("ldrsb.w",f"r2, [r5, #{0x1a1+i:#x}]")
                assert (right.mnemonic,right.op_str)==("ldrsb.w",f"r3, [r4, #{0x0a+i:#x}]")
            else:
                left,right=insn(cmp-6),insn(cmp-2)
                assert (left.mnemonic,left.op_str)==("ldr.w","r2, [r5, #0x1a8]")
                assert (right.mnemonic,right.op_str)==("ldrb","r3, [r4, #0xe]")
            assert insn(cmp).op_str=="r2, r3"
            assert insn(cmp+12).op_str==f"#{LOGGER:#x}"
            def literal(load, add):
                operand=insn(load).op_str
                offset=int(operand.split("#")[1].rstrip("]"),16)
                return (unpack_from("<I",image,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff
            assert literal(cmp+4,cmp+8)==va
            assert literal(cmp+6,cmp+10)==LABEL
            store=insn(WRITER_FIELD_PCS[i])
            assert (store.mnemonic,store.op_str)==(
                ("strb.w",f"{('r5','sb','r8','ip')[i]}, [r4, #{0x1a1+i:#x}]") if i<4
                else ("str.w","r7, [r4, #0x1a8]"))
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
