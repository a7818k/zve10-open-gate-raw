# E2019 — Picture-profile knee, saturation and hue diagnostics

The ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0773 established the field comparisons and E0774 the writer. This packet follows those seven fields through the native local formatter shared with E2011 and E2013.

| Tag | Saved VA / request offset | Comparison loads | Writer store | Comparison | Format VA |
| --- | --- | --- | --- | --- | --- |
| PP_ColorSaturation | 0x64407df2 / +0x15 | s8 / s8 | 0x63bdd5fe | 0x63bd8010 | 0x63f7f2a8 |
| PP_ColorHue | 0x64407df3 / +0x16 | s8 / s8 | 0x63bdd606 | 0x63bd8028 | 0x63f7f2e7 |
| PP_KneeMode | 0x64407dfe / +0x1b | u8 / u8 | 0x63bdd634 | 0x63bd809a | 0x63f7f410 |
| PP_KneeMaxPoint | 0x64407dff / +0x1c | u8 / u8 | 0x63bdd63c | 0x63bd80b0 | 0x63f7f448 |
| PP_KneeSense | 0x64407e00 / +0x1d | u32 / u8 | 0x63bdd644 | 0x63bd80c6 | 0x63f7f484 |
| PP_KneePoint | 0x64407e04 / +0x1e | u8 / u8 | 0x63bdd64c | 0x63bd80dc | 0x63f7f4bd |
| PP_KneeSlope | 0x64407e05 / +0x1f | s8 / s8 | 0x63bdd656 | 0x63bd80f4 | 0x63f7f4f6 |

The original writer `0x63bdd580` stores the input byte for each field and returns 1 on the stock configuration path. It zero-extends KneeSense before the 32-bit store. The checker `0x63bd7ebc` requires the full marker word to be 1. With intervening and earlier non-target fields held equal, the first unequal field in the table reaches the local formatter. The three signed-byte fields sign-extend both operands. The unsigned byte fields zero-extend both operands. KneeSense compares the entire saved word against the zero-extended request byte. Its saved word is interpreted as signed by the native `%d` conversion.

Every local report has the form `FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[<tag>] cur:<saved> req:<request>`, followed by NUL and with no newline. The original formatter returns its byte length excluding NUL. Replay stops at the first instruction of the original consumer `0x6393f794` and verifies r0=1, r1 pointing to the formatter buffer, r2 equal to the length capped at 128, and the exact text and terminator. All observed messages are shorter than the cap. Report delivery, subsequent reports and physical image adjustments remain open.

All 256 byte values appear on both sides for every field in complementary and adjacent unequal pairs. The replay also checks all 128 mismatch masks, five alternate marker words, and quiet equal returns across the byte domain. Six supplementary KneeSense cases first run the original writer and then stage a wider private word with the same low byte as the requested byte. These cases each run with marker 1 and 0x10001. They distinguish full-word comparison and signed decimal presentation at high-bit values. The normal writer corpus always uses byte inputs.

## Reproduction

Place both scripts in `PACKET`. Run from the repository root with Python, Unicorn 2.1.4, Capstone 5.0.7, and the corrected SQLite index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Twin SHA-256 is `b43262661635d0e5548ca771bcb36426dd94dd4e848ad8d08105d4a354c7876f`. Each has 4,620 cases, comprising 3,717 formatted first handoffs and 903 quiet returns. Membership confirms seven single-format DECOMPILED S9R rows on `14eada64` and `863803cf`. The verifier reconstructs all seven original PIC format references. The corrected index heuristically records five of them.

### verify.py

```python
"""Render the seven stock picture-profile knee and color diagnostics from their saved and requested bytes."""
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
SAVED, LABEL=0x64407df2,0x63f866a6
NAMES=("PP_ColorSaturation","PP_ColorHue","PP_KneeMode","PP_KneeMaxPoint",
       "PP_KneeSense","PP_KneePoint","PP_KneeSlope")
FORMATS=(0x63f7f2a8,0x63f7f2e7,0x63f7f410,0x63f7f448,0x63f7f484,0x63f7f4bd,0x63f7f4f6)
WRITER_FIELD_PCS=(0x63bdd5fe,0x63bdd606,0x63bdd634,0x63bdd63c,0x63bdd644,0x63bdd64c,0x63bdd656)
STORES=(0x64407df2,0x64407df3,0x64407dfe,0x64407dff,0x64407e00,0x64407e04,0x64407e05)
OFFSETS=(0x15,0x16,0x1b,0x1c,0x1d,0x1e,0x1f)
WIDTHS=(1,1,1,1,4,1,1)
SIGNED=(True,True,False,False,False,False,True)
SENSE=4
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
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if 0x64407dd8<=a<a+n<=0x64407e24:
            assert self.writing
            if any(a<p+w and p<a+n for p,w in zip(STORES,WIDTHS)):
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

    def run(self,old,new,marker,wide=None):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54)): vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,bytes([0xa5])*8192)
        self.stores=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        baseline=bytearray((17+3*i)&255 for i in range(0x36))
        for offset in (0x21,0x22,0x26):
            baseline[offset] &= 0x7f
        for offset,value in zip(OFFSETS,old):
            baseline[offset]=value
        vm.mem_write(INPUT,bytes(baseline))
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        assert self.stores==list(zip(WRITER_FIELD_PCS,STORES,WIDTHS,old))
        stored=list(old)
        if wide is not None:
            assert wide & 255==old[SENSE]
            stored[SENSE]=wide
            vm.mem_write(STORES[SENSE],wide.to_bytes(4,"little"))
        for offset,value in zip(OFFSETS,new):
            baseline[offset]=value
        vm.mem_write(INPUT,bytes(baseline))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert [int.from_bytes(vm.mem_read(a,n),"little") for a,n in zip(STORES,WIDTHS)]==stored
        assert len(self.stores)==7
        request=[signed(v) if s else v for s,v in zip(SIGNED,new)]
        saved=[signed(v) if s else v for s,v in zip(SIGNED,stored)]
        i=next((i for i in range(7) if saved[i]!=request[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            return ""
        printed=saved[i] if saved[i]<0x80000000 else saved[i]-0x100000000
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[{NAMES[i]}] cur:{printed} req:{request[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,saved[i]&0xffffffff,request[i]&0xffffffff)]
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
        old=[0,1,127,128,254,255,17]
        new=[v^(255 if mask&(1<<i) else 0) for i,v in enumerate(old)]
        records.append(renderer.run(old,new,1))
        for marker in (0,2,255,0x10001,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for v in range(256):
        equal=[(v+11*i)&255 for i in range(7)]
        records.append(renderer.run(equal,equal,1))
    for wide in (0x100,0x10080,0x7fffffff,0x80000000,0xffffffff,0x12345678):
        equal=[0]*7
        equal[SENSE]=wide&255
        records.append(renderer.run(equal,equal,1,wide))
        records.append(renderer.run(equal,equal,0x10001,wide))
    stats={}
    for name in NAMES:
        lengths=[len(text) for text in records if f"[{name}]" in text]
        assert lengths
        stats[f"{name}"]={"renders":len(lengths),"min_length":min(lengths),"max_length":max(lengths)}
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
from verify import BASE, SHA, NAMES, FORMATS, CHECK, LABEL, LOGGER, WRITER_FIELD_PCS, STORES, OFFSETS, WIDTHS, SIGNED

COMPARISONS = (0x63bd8010,0x63bd8028,0x63bd809a,0x63bd80b0,0x63bd80c6,0x63bd80dc,0x63bd80f4)
REFS = ("14eada64", "863803cf")


def check(image, index, refs):
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    tags=NAMES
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
            assert db.execute("SELECT function_va FROM string_ref WHERE string_va=?",(va,)).fetchall() in ([],[(CHECK,)])
            cmp=COMPARISONS[i]
            left,right=insn(cmp-(8 if SIGNED[i] else 6)),insn(cmp-(4 if SIGNED[i] else 2))
            left_op="ldr.w" if WIDTHS[i]==4 else ("ldrsb.w" if SIGNED[i] else "ldrb.w")
            assert (left.mnemonic,left.op_str)==(left_op,f"r2, [r5, #{STORES[i]-0x64407c40:#x}]")
            assert (right.mnemonic,right.op_str)==("ldrsb.w" if SIGNED[i] else "ldrb",
                                                   f"r3, [r4, #{OFFSETS[i]:#x}]")
            assert insn(cmp).op_str=="r2, r3"
            assert insn(cmp+12).op_str==f"#{LOGGER:#x}"
            def literal(load, add):
                operand=insn(load).op_str
                offset=int(operand.split("#")[1].rstrip("]"),16)
                return (unpack_from("<I",image,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff
            assert literal(cmp+4,cmp+8)==va
            assert literal(cmp+6,cmp+10)==LABEL
            store=insn(WRITER_FIELD_PCS[i])
            assert store.mnemonic==("str.w" if WIDTHS[i]==4 else "strb.w")
            assert store.op_str==f"{('r5','sl','r5','r5','r5','r5','sl')[i]}, [r4, #{STORES[i]-0x64407c40:#x}]"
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
