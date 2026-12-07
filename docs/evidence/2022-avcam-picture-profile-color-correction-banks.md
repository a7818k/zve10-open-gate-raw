# E2022 — Picture-profile color-correction bank diagnostics

The pinned ILCE-6400 v2.00 stock ORIL is 16,674,456 bytes at
`0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0773 verified the original field comparisons, and E0774 verified the
profile writer. The ten `PP_color_correct_` suffixes below each identify
one canonical S9R format at the DECOMPILED baseline `fe028e27`.

| Tag suffix | Request | Saved address | Writer store | Comparison | Format | Text bytes |
| --- | --- | --- | --- | --- | --- | ---: |
| phase1 | +0x29 u16 LE | 0x64407e18 | 0x63bdd6c0 | 0x63bd81ec | 0x63f7f767 | 85–93 |
| range1 | +0x2b u8 | 0x64407e1a | 0x63bdd6c8 | 0x63bd8204 | 0x63f7f7ab | 85–89 |
| saturation1 | +0x2c u8 | 0x64407e1b | 0x63bdd6d0 | 0x63bd821c | 0x63f7f7ef | 90–94 |
| rev_saturation1 | +0x2d s8 | 0x64407e1c | 0x63bdd6d8 | 0x63bd8234 | 0x63f7f838 | 94–100 |
| rev_hue1 | +0x2e s8 | 0x64407e1d | 0x63bdd6e0 | 0x63bd824c | 0x63f7f885 | 87–93 |
| phase2 | +0x2f u16 LE | 0x64407e1e | 0x63bdd6f0 | 0x63bd826c | 0x63f7f8cb | 85–93 |
| range2 | +0x31 u8 | 0x64407e20 | 0x63bdd6f8 | 0x63bd8284 | 0x63f7f90f | 85–89 |
| saturation2 | +0x32 u8 | 0x64407e21 | 0x63bdd700 | 0x63bd829c | 0x63f7f953 | 90–94 |
| rev_saturation2 | +0x33 s8 | 0x64407e22 | 0x63bdd708 | 0x63bd82b4 | 0x63f7f99c | 94–100 |
| rev_hue2 | +0x34 s8 | 0x64407e23 | 0x63bdd710 | 0x63bd82cc | 0x63f7f9e9 | 87–93 |

The writer at `0x63bdd580` copies the listed raw request encodings
into the saved record before the checker runs in the same VM.
For each phase it assembles the two consecutive bytes using
`low | (high << 8)` and stores one halfword. With the packaged
configuration at `0x645a6be0 → 0x643334e8` and bit 0 of +0x32 clear,
the writer returns 1 without a report. The harness checks the
ordered stores and saved values. It does not stage replacement
saved words.

The original checker at `0x63bd7ebc` compares only for marker word
1. It loads each saved phase as unsigned u16 and assembles the
request phase from the same two little-endian bytes. Neither
phase masks a subset of its bits. Range and saturation zero-extend
both operands. Reverse saturation and reverse hue sign-extend both
operands. The verifier holds surrounding profile fields equal. The
table order gives the first disagreement within and across the two
banks, after the preceding type and channel comparisons. Type and
channel use byte requests and saved words. Their reports are checked
only as precedence controls and receive no proposed grade change.

Every selected mismatch calls the stock logger using the native
label `CheckSetPictureProfile` at `0x63f866a6` and its indexed
format. The stock formatter produces NUL-terminated ASCII:

```text
FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[PP_color_correct_<field>] cur:<decimal> req:<decimal>
```

The table gives observed lengths excluding NUL. The verifier checks
the entire 129-byte buffer and first consumer arguments at
`0x6393f794`, where r0=1, r1 points to the buffer and r2 is the
text length capped at 128. Execution stops before the first consumer
executes. Equal and alternate-marker paths return natively with
restored SP and `0x64407c40` in r0. Report delivery, later reports,
physical color processing and units are outside this proof.

## Reproduction

Save both scripts under PACKET. Use Python, Unicorn 2.1.4,
Capstone 5.0.7 and the corrected SQLite index for the pinned image.
Run from a checkout with `fe028e27` in its local history.
Membership resolves the original load, store and format operands
and the exact canonical rows. Optional audit revisions may follow
the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Both sides of each byte field span all 256 encodings in complementary
and adjacent cases. Each phase samples constituent-byte sweeps,
sign-bit boundaries, decimal boundaries, and isolated low-, high-
and sign-bit changes. These are samples of the 65,536-value
halfword domain. All 1,024 simultaneous mismatch masks are tested
with marker 1 and five alternate markers, including `0x101`.
Eight controls distinguish type, channel and first-phase precedence.
There are 13,618 cases per extraction, with 8,240 first-consumer
stops and 5,378 quiet native returns. The two receipts match
SHA-256 `16b02b7c594926e8a54185287acce38ae390077d624719d1a004bfd738657aa4`.

The ten local format contracts support DECOMPILED to SPEC_READY
tag changes, adding approximately 0.080214 overall percentage points.
No command or function grade is proposed.

### verify.py

```python
"""Render the stock picture-profile color-correction diagnostics through their first local consumer."""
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
    ("type",0x27,0x64407e10,4,False,0x63bdd6a8,0x63bd81b4,0x63f7f6e5),
    ("ch",0x28,0x64407e14,4,False,0x63bdd6b0,0x63bd81cc,0x63f7f727),
    ("phase1",0x29,0x64407e18,2,False,0x63bdd6c0,0x63bd81ec,0x63f7f767),
    ("range1",0x2b,0x64407e1a,1,False,0x63bdd6c8,0x63bd8204,0x63f7f7ab),
    ("saturation1",0x2c,0x64407e1b,1,False,0x63bdd6d0,0x63bd821c,0x63f7f7ef),
    ("rev_saturation1",0x2d,0x64407e1c,1,True,0x63bdd6d8,0x63bd8234,0x63f7f838),
    ("rev_hue1",0x2e,0x64407e1d,1,True,0x63bdd6e0,0x63bd824c,0x63f7f885),
    ("phase2",0x2f,0x64407e1e,2,False,0x63bdd6f0,0x63bd826c,0x63f7f8cb),
    ("range2",0x31,0x64407e20,1,False,0x63bdd6f8,0x63bd8284,0x63f7f90f),
    ("saturation2",0x32,0x64407e21,1,False,0x63bdd700,0x63bd829c,0x63f7f953),
    ("rev_saturation2",0x33,0x64407e22,1,True,0x63bdd708,0x63bd82b4,0x63f7f99c),
    ("rev_hue2",0x34,0x64407e23,1,True,0x63bdd710,0x63bd82cc,0x63f7f9e9),
)
PREFIX="PP_color_correct_"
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
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{PREFIX}{tag}] cur:%d req:%d".encode()+b"\0"
            assert self.original(fmt_va,len(fmt))==fmt
            assert image.count(f"[{PREFIX}{tag}]".encode())==1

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
        for (_,offset,_,width,*_),value in zip(FIELDS,old):
            size=2 if width==2 else 1
            baseline[offset:offset+size]=value.to_bytes(size,"little")
        vm.mem_write(INPUT,bytes(baseline))
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        assert self.stores==[(FIELDS[i][5],FIELDS[i][2],FIELDS[i][3],old[i]) for i in range(len(FIELDS))]
        saved_page=bytes(vm.mem_read(SAVED&~4095,4096))
        for i,field in enumerate(FIELDS):
            assert bytes(vm.mem_read(field[2],field[3]))==old[i].to_bytes(field[3],"little")
        for (_,offset,_,width,*_),value in zip(FIELDS,new):
            size=2 if width==2 else 1
            baseline[offset:offset+size]=value.to_bytes(size,"little")
        vm.mem_write(INPUT,bytes(baseline))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert bytes(vm.mem_read(SAVED&~4095,4096))==saved_page and len(self.stores)==12
        i=next((i for i in range(len(FIELDS)) if old[i]!=new[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            return ""
        tag,_,_,_,is_signed,_,_,format_va=FIELDS[i]
        lhs,rhs=(signed(old[i]),signed(new[i])) if is_signed else (old[i],new[i])
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetPictureProfile[{PREFIX}{tag}] cur:{lhs} req:{rhs}".encode()
        assert self.calls==[(format_va,LABEL,lhs&0xffffffff,rhs&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        return self.text[:self.length].decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    phase_samples=sorted({*(v for v in range(256)),*(v<<8 for v in range(256)),
                          0x7fff,0x8001,0x80ff,0xffff,999,1000,9999,10000})
    for i,field in enumerate(FIELDS[2:],start=2):
        width=field[3]
        for x in (phase_samples if width==2 else range(256)):
            old=[0x52]*12
            old[i]=x
            new=old.copy()
            changes=(x^1,x^0x100,x^0x8000) if width==2 else (x^255,(x+1)&255)
            for value in changes:
                new[i]=value
                records.append(renderer.run(old,new,1))
    for mask in range(1024):
        old=[0x19,0x25,0x80ff,0,1,127,128,0xffff,254,255,0,129]
        new=old.copy()
        for i,field in enumerate(FIELDS[2:],start=2):
            if mask&(1<<(i-2)):
                new[i]^=65535 if field[3]==2 else 255
        for marker in (1,0,2,255,0x101,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for value in range(256):
        equal=[value*257 if width==2 else (value+11*i)&255
               for i,(_,_,_,width,*_) in enumerate(FIELDS)]
        records.append(renderer.run(equal,equal,1))
    for mask in range(8):
        old=[0x52]*12
        new=old.copy()
        for i,field_index in enumerate((0,1,2)):
            if mask&(1<<i):
                new[field_index]^=255
        records.append(renderer.run(old,new,1))
    stats={}
    for name,*_ in FIELDS:
        tag=PREFIX+name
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
from verify import BASE, CHECK, FIELDS, PREFIX, LABEL, LOGGER, SET, SHA

REF="fe028e27"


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
        for name,req,saved,width,signed,store,cmp,fmt in FIELDS:
            tag=PREFIX+name
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            saved_offset=saved-0x64407c40
            if width==2:
                assert inst(cmp-16)==("ldrb.w",f"r1, [r4, #{req+1:#x}]")
                assert inst(cmp-12)==("ldrb.w",f"r3, [r4, #{req:#x}]")
                assert inst(cmp-8)==("ldrh.w",f"r2, [r5, #{saved_offset:#x}]")
                assert inst(cmp-4)==("orr.w","r3, r3, r1, lsl #8")
            else:
                load="ldrsb.w" if signed else "ldrb.w"
                saved_op="ldr.w" if width==4 else load
                assert inst(cmp-4)==(load,f"r3, [r4, #{req:#x}]")
                assert inst(cmp-8)==(saved_op,f"r2, [r5, #{saved_offset:#x}]")
            assert inst(cmp)==("cmp","r2, r3")
            assert pic(cmp+4,cmp+8,"r0")==fmt
            assert pic(cmp+6,cmp+10,"r1")==LABEL
            assert inst(cmp+12)==("bl",f"#{LOGGER:#x}")
            store_opcode={1:"strb.w",2:"strh.w",4:"str.w"}[width]
            assert inst(store)==(store_opcode,f"sl, [r4, #{saved_offset:#x}]")
        assert inst(0x6393ff46)==("bl","#0x6393f794")
    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        tags={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((tags[PREFIX+tag]["state"],tags[PREFIX+tag]["strings"])==("DECOMPILED",1) for tag,*_ in FIELDS)
    return {"image_sha256":SHA,"index_functions":58144,"shard":"9R","refs":list(refs),
            "tags":{PREFIX+field[0]:hex(field[-1]) for field in FIELDS[2:]},
            "controls":{PREFIX+field[0]:hex(field[-1]) for field in FIELDS[:2]}}


if __name__=="__main__":
    print(json.dumps(membership(*sys.argv[1:3],sys.argv[3:] or [REF]),indent=2))
```
