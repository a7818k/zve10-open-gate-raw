# E2025 — Manual lens-correction setting diagnostics

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0771 identified the comparisons. E1777 verified the software policy
helper. The ten rows below are distinct canonical single-format S9R
tags at baseline `fe028e27`.

| Tag | Request offset/type | Saved destination | Compare | Format VA | Observed ASCII bytes |
| --- | --- | --- | --- | --- | ---: |
| manual_lens_correction_sw | +0x08 u8 | 0x64407dac, word | 0x63bd9416 | 0x63f80df3 | 93–97 |
| color_shd_R_level | +0x09 s8 | 0x64408444 | 0x63bd942e | 0x63f80e39 | 85–91 |
| color_shd_B_level | +0x0a s8 | 0x64408445 | 0x63bd9446 | 0x63f80e77 | 85–91 |
| color_shd_mid_level | +0x0b s8 | 0x64408446 | 0x63bd945e | 0x63f80eb5 | 87–93 |
| shd_level | +0x0c s8 | 0x64408447 | 0x63bd9476 | 0x63f80ef5 | 77–83 |
| shd_mid_level | +0x0d s8 | 0x64408448 | 0x63bd948e | 0x63f80f2b | 81–87 |
| chroma_aberr_R_level | +0x0e s8 | 0x64408449 | 0x63bd94a6 | 0x63f80f65 | 88–94 |
| chroma_aberr_B_level | +0x0f s8 | 0x6440844a | 0x63bd94be | 0x63f80fa6 | 88–94 |
| distortion_level | +0x10 s8 | 0x6440844b | 0x63bd94d6 | 0x63f80fe7 | 84–90 |
| distortion_mid_level | +0x11 s8 | 0x6440844c | 0x63bd94ee | 0x63f81024 | 88–94 |

The original writer `0x63bdf360` zero-extends the complete switch byte
to its word slot, calls the in-image policy at `0x63bdb02c`, and then
stores the nine consecutive level bytes. No field packing or bit masking
occurs on these ten values. The stock configuration at
`0x645a6be0 → 0x643334e8` has bit 0 of +0x32 clear. Every writer run
returns 1 with restored SP and observes the exact ordered stores.

The main corpus uses the packaged zero settings for the helper's local
inputs. The switch value 1 writes three policy words of 2 at context
offsets +0x174, +0x178, +0x17c and effective byte 0 at +0x168.
Other switch values produce three zeros and effective byte 0 on that
fixture. Twelve separate prepared local controls vary the switch among
0, 1, 2 and 255 and vary the +0x1f0 disabling byte and the seven
paired-enable words together. When the switch differs from 1, the disable byte
value 2 clears all four outcomes. With all seven words set to 1 and no
disable, the normal case writes three ones and effective byte 1.
For switch 1, the stock mode in these fixtures yields three twos. The
first word depends on the nested helper, and the other two words are 2.
The effective byte records whether the word at +0x164 equals 1. The replay does not use mode 7 or drive
any downstream consumer. No native call result is substituted.

The original checker `0x63bd9400` requires marker word 1. It compares the
full saved switch word against the zero-extended request byte. Equality
allows the signed-byte comparisons in the listed order, including when
the equal switch differs from 1. The switch changes writer policy and
first-report precedence. It does not enable or disable those nine
comparisons. Both sides of each level sign-extend. All switch values
originate from the writer, so its text is bounded to 0–255.

The stock format and label `CheckSetManualLensCorrection` at
`0x63f85ea6` reach the original formatter. Its two decimal values
produce NUL-terminated ASCII:

```text
FW: LiroSeq ParamCheckErr@CheckSetManualLensCorrection[<tag>] cur:<decimal> req:<decimal>
```

The verifier checks the full 129-byte buffer, native text length
excluding NUL and arguments at the first consumer `0x6393f794`.
Here r0=1, r1 points to the buffer and r2 is the length capped at 128.
It stops before the consumer executes. The final distortion-mid
report is a tail branch. Earlier reports are linked calls. Equal or
disabled cases return directly with context `0x64407c40` in r0 and
restored SP. Delivery, later reports, calibration, and image effects
remain outside the verified contract.

## Reproduction

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched
SQLite index. Place both scripts under PACKET. Run from a repository
checkout with `fe028e27` in its local history. Optional audit refs can
follow the index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Each byte operand spans all 256 encodings in complementary and adjacent
mismatches. The replay checks all 1,024 mismatch subsets and five
alternate markers including `0x101`, plus 256 equal records and the
12 local policy controls. Both stock extractions produced 6,155
first-consumer stops and 5,377 quiet returns, 11,532 cases per image.
The twin receipt SHA-256 is
`6a8e18641d5ce8727bb071092bb8ed228165ab4c97afa260673f1c482a347298`.

Membership checks the exact canonical tag rows, source and format
pointers, load widths and native writer addresses. The ten local
diagnostic proposals advance from DECOMPILED to SPEC_READY, adding
approximately 0.080214 overall percentage points. They carry no
function, command or S2F grade.

### verify.py

```python
"""Render the ten stock manual lens-correction diagnostics through the first local text consumer."""
from hashlib import sha256
from pathlib import Path
from struct import pack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdf360,0x63bd9400,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
CONTEXT, LABEL=0x64407c40,0x63f85ea6
SAVED=(0x64407dac,*range(0x64408444,0x6440844d))
WIDTHS=(4,)+(1,)*9
POLICY=(CONTEXT+0x174,CONTEXT+0x178,CONTEXT+0x17c,CONTEXT+0x168)
GATE_SLOT,GATE=0x645a6be0,0x6433351a
NAMES=("manual_lens_correction_sw","color_shd_R_level","color_shd_B_level",
       "color_shd_mid_level","shd_level","shd_mid_level","chroma_aberr_R_level",
       "chroma_aberr_B_level","distortion_level","distortion_mid_level")
FORMATS=(0x63f80df3,0x63f80e39,0x63f80e77,0x63f80eb5,0x63f80ef5,
         0x63f80f2b,0x63f80f65,0x63f80fa6,0x63f80fe7,0x63f81024)


def payload(values):
    return pack("<B9b",*values)


LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdf000,0x63bd9000,0x63bda000,0x63bdb000,0x63be0000,0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
      0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f80000,0x63f81000,0x63f85000,0x643aa000,0x6455e000,0x64408000,0x64407000,0x645a6000,0x64333000)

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
        vm.hook_add(u.UC_HOOK_MEM_READ,self.saved_read,begin=SAVED[0],end=SAVED[-1])
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,29)==b"CheckSetManualLensCorrection\0"
        assert int.from_bytes(self.original(GATE_SLOT,4),"little")==GATE-0x32
        assert self.original(GATE,1)[0]&1==0
        for offset in (0x90,0x14c,0x150,0x154,0x158,0x15c,0x160,0x164,0x1f0):
            assert self.original(CONTEXT+offset,4)==bytes(4)
        for i,name in enumerate(NAMES):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{name}] cur:%d req:%d".encode()+b"\0"
            assert self.original(FORMATS[i],len(fmt))==fmt
            assert image.count(f"[{name}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if a in (*SAVED,*POLICY):
            assert self.writing
            self.stores.append((a,n,value))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def saved_read(self,vm,kind,a,n,value,_):
        if a in SAVED:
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

    def run(self,old,new,marker,disable=0,enable=0):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54)): vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,bytes([0xa5])*8192)
        self.stores=[];self.reads=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        for offset in (0x14c,0x150,0x154,0x158,0x15c,0x160,0x164):
            vm.mem_write(CONTEXT+offset,pack("<I",enable))
        vm.mem_write(CONTEXT+0x1f0,bytes([disable]))
        self.writing=True
        vm.mem_write(INPUT+8,payload(old))
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=200)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        if old[0]==1:
            policy=(2,2,2,enable)
        elif disable==2:
            policy=(0,0,0,0)
        else:
            policy=(enable,enable,enable,enable)
        expected=[(SAVED[0],4,old[0])]
        expected.extend((address,n,value) for address,n,value in zip(POLICY,(4,4,4,1),policy))
        expected.extend((a,1,v&255) for a,v in zip(SAVED[1:],old[1:]))
        assert self.stores==expected,(old[0],disable,enable,self.stores,expected)
        before=tuple(bytes(vm.mem_read(a,n)) for a,n in ((0x64407000,4096),(0x64408000,4096)))
        self.reads.clear()
        vm.mem_write(INPUT+8,payload(new))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert tuple(bytes(vm.mem_read(a,n)) for a,n in ((0x64407000,4096),(0x64408000,4096)))==before
        assert self.stores==expected
        assert vm.mem_read(SP,32)==b"\xa5"*32
        assert vm.mem_read(STACK,32)==b"\xa5"*32
        i=next((i for i in range(10) if old[i]!=new[i]),None)
        if marker!=1 or i is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert not self.calls and self.text is None
            assert vm.reg_read(R[0])==0x64407c40
            assert self.reads==(list(zip(SAVED,WIDTHS)) if marker==1 else [])
            return ""
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetManualLensCorrection[{NAMES[i]}] cur:{old[i]} req:{new[i]}".encode()
        assert self.calls==[(FORMATS[i],LABEL,old[i]&0xffffffff,new[i]&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        assert self.reads==list(zip(SAVED,WIDTHS))[:i+1]
        return self.text[:self.length].decode()

def verify(image):
    renderer=Renderer(image)
    records=[]
    def signed_byte(raw):
        return raw if raw<128 else raw-256
    for i in range(10):
        for raw in range(256):
            old=[37,-64,19,-33,57,0,-4,50,-72,96]
            old[i]=raw if i==0 else signed_byte(raw)
            new=old.copy()
            for candidate in (raw^255,(raw+1)&255):
                new[i]=candidate if i==0 else signed_byte(candidate)
                records.append(renderer.run(old,new,1))
    for mask in range(1024):
        old=[2,-128,-127,-1,0,1,2,126,127,-2]
        new=[(v^(-1 if i else 255)) if mask&(1<<i) else v for i,v in enumerate(old)]
        for marker in (1,0,2,255,0x101,0xffffffff):
            records.append(renderer.run(old,new,marker))
    for raw in range(256):
        same=[raw]+[signed_byte((raw+i*11)&255) for i in range(1,10)]
        records.append(renderer.run(same,same,1))
    for switch in (0,1,2,255):
        for disable,enabled in ((2,0),(2,1),(0,1)):
            old=[switch]+[0]*9
            new=old.copy()
            new[-1]=-128
            records.append(renderer.run(old,new,1,disable=disable,enable=enabled))
    stats={}
    for tag in NAMES:
        sizes=[len(text) for text in records if f"[{tag}]" in text]
        assert sizes
        stats[tag]={"renders":len(sizes),"min_length":min(sizes),"max_length":max(sizes)}
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "no_report_returns":records.count(""),"formats":stats,"result_sha256":sha256(json.dumps(records).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check canonical manual lens-correction labels and original comparison and writer sites."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, FORMATS, LABEL, LOGGER, NAMES, SAVED, SET, SHA

REFS=("fe028e27",)


def verify(path,index,refs):
    assert __debug__
    blob=Path(path).read_bytes()
    assert len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(a):
        i=next(cs.disasm(blob[a-BASE:a-BASE+4],a))
        return i.mnemonic,i.op_str
    def pic(load,add,register):
        op,args=instruction(load)
        assert op=="ldr" and args.startswith(f"{register}, [pc, #")
        assert instruction(add)==("add",f"{register}, pc")
        offset=int(args.split("#")[1][:-1],0)
        return (unpack_from("<I",blob,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x40c7").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd940a)==("cmp","r6, #1")
        assert instruction(0x63bd940e)==("bne","#0x63bd9502")
        for i,(tag,fmt) in enumerate(zip(NAMES,FORMATS)):
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            compare=0x63bd9416+24*i
            offset=SAVED[i]-0x64407c40
            if i==0:
                assert instruction(compare-6)==("ldr.w",f"r2, [r0, #{offset:#x}]")
                assert instruction(compare-2)==("ldrb","r3, [r4, #8]")
                assert instruction(0x63bdf36e)==("str.w",f"r3, [r4, #{offset:#x}]")
                assert instruction(0x63bdf374)==("bl","#0x63bdb02c")
            else:
                assert instruction(compare-8)==("ldrsb.w",f"r2, [r5, #{offset:#x}]")
                req=str(i+8) if i==1 else hex(i+8)
                assert instruction(compare-4)==("ldrsb.w",f"r3, [r4, #{req}]")
                pc=(0x63bdf37a,0x63bdf380,0x63bdf386,0x63bdf38e,0x63bdf394,
                    0x63bdf39a,0x63bdf3a0,0x63bdf3a6,0x63bdf3ac)[i-1]
                op,args=instruction(pc)
                assert op=="strb.w" and args.endswith(f", [r4, #{offset:#x}]")
            assert instruction(compare)==("cmp","r2, r3")
            assert pic(compare+4,compare+8,"r0")==fmt
            assert pic(compare+6,compare+10,"r1")==LABEL
            assert instruction(compare+(12 if i<9 else 16))==("bl" if i<9 else "b.w",f"#{LOGGER:#x}")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")
    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        rows={r["tag"]:r for r in shard["items"]["tags"]}
        assert all((rows[t]["state"],rows[t]["strings"])==("DECOMPILED",1) for t in NAMES)
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "tags":dict(zip(NAMES,map(hex,FORMATS))),"prior_revisions":list(refs)}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or REFS),indent=2))
```
