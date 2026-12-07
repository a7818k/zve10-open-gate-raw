# E2020 — Picture Effect selector and option diagnostics

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
`0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E0773 identified the selector and comparison sites. E0774 and
E0783 verified the local writer and its selector-11 byte helper.
This replay extends ten distinct single-format S9R diagnostics
through the native first consumer of their formatted text.

| Selector | Report tag | Request offset | Compare | Format VA |
| ---: | --- | ---: | ---: | ---: |
| 1 | toy_camera_effect | +0x0b | 0x63bd8b58 | 0x63f802d2 |
| 3 | posterization_effect | +0x0a | 0x63bd8b84 | 0x63f80351 |
| 5 | soft_high_key_effect | +0x12 | 0x63bd8c24 | 0x63f8056b |
| 6 | part_color_effect | +0x0c | 0x63bd8b98 | 0x63f80392 |
| 7 | rough_monochrome_effect_grainy_level | +0x0d | 0x63bd8bac | 0x63f803d0 |
| 8 | soft_focus_effect_level | +0x0e | 0x63bd8bc0 | 0x63f80421 |
| 9 | hdr_art_effect_level | +0x09 | 0x63bd8bd4 | 0x63f80465 |
| 11 | miniature_focus_area | +0x0f | 0x63bd8be8 | 0x63f804a6 |
| 12 | watercolor_effect_level | +0x10 | 0x63bd8bfc | 0x63f804e7 |
| 13 | illust_effect_level | +0x11 | 0x63bd8c10 | 0x63f8052b |

The original setter at `0x63bdf7e4` always zero-extends the request
selector byte at +8 to the saved word `0x64407d34`. For the ten
listed selectors it copies the listed request byte, zero-extended,
to `0x64407d38`. For selector 1 it also copies +0x13 to the saved
byte at `0x64407d3c`. For selector 11 the native helper writes one
to `0x644d0f11`. Input records are prepared privately and checked
against the actual native saved stores before the second record is
presented to the checker. The packaged setting at pointer slot
`0x645a6be0 → 0x643334e8`, byte +0x32 bit 0 clear, keeps the
setter quiet. Every setter run returns 1.

The checker at `0x63bd8b14` compares only with marker word 1.
Its first comparison uses the complete saved selector word and
the zero-extended request byte. An unequal selector selects the
separate `picture_effect` format at `0x63f80297` and reaches the first
consumer without reading the saved option. On equality the checker
subtracts one, takes the unsigned 0–12 table bound and dispatches
using the original 13-entry Thumb byte table. Selectors 2, 4 and 10
return through the table. Zero and 14–255 return at the outer bound.
These 246 selectors store no option and have no option comparison
when the selector matches. This describes the local software
branch domain. Availability and rendering of effects are open.

Each active route compares the full saved option word against the
selected zero-extended request byte. The setter-produced values
are 0–255. In selector 1 only, equality of the option exposes the
next comparison, `toy_camera_shd_level` at `0x63f80310`, which
sign-extends both bytes. A mismatching toy option uses an ordinary
logger call. What would happen after its first consumer returns
is outside the replay. The other option mismatch paths tail-branch
to the logger. Selector and toy shade are verified controls and
retain their prior ledger grades in this packet.

The original formatter writes NUL-terminated ASCII with no newline.

```text
FW: LiroSeq ParamCheckErr@CheckSetPictureEffect[<tag>] cur:<decimal> req:<decimal>
```

The stock label is at `0x63f860f7`. The harness checks the exact
logger operands, the 129-byte formatter buffer, the returned length
excluding NUL and the first consumer registers at `0x6393f794`.
Here r0=1, r1 points to the buffer and r2 is the length capped at
128. The longest observed text is 101 bytes. The replay stops
before consumer execution. Every quiet checker path returns
natively with restored SP and `0x64407c40` in r0.

## Reproduction

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected
image-matched SQLite index. Save both scripts under PACKET. Run
from a checkout with baseline `863803cf` in local history.
Membership resolves the stock table destinations, canonical
one-format tags, comparison widths and exact PIC operands. It
accepts additional audit refs after the index path.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > first.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The 7,944 cases per extraction cover all 256 selectors with matching,
nonselected-only changes, selected changes when applicable, and
selector mismatch controls. Each selector also runs under five
alternate marker words. Complementary and adjacent mismatch pairs
span all byte values on both sides for each option and for toy shade.
All eight combinations of selector, toy option and shade mismatch
verify first-report precedence. Both extractions produced 5,905
first-consumer stops and 2,039 native quiet returns. Twin receipt
SHA-256 `d719962e47edc4e901f150db8e01e3799a99669adce61b3482e0ebc183bcdca9`.

Ten DECOMPILED to SPEC_READY local format changes add approximately
0.080214 overall percentage points. There is no additional command
or function grade.

### verify.py

```python
"""Render the stock selector-dependent picture-effect diagnostics through their first local consumer."""
from hashlib import sha256
from pathlib import Path
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SET, CHECK, LOGGER, FORMATTED=0x63bdf7e4,0x63bd8b14,0x6393ff0c,0x6393ff30
HANDOFF=0x6393f794
SAVED, PARAM, SHADE, FLAG, LABEL=0x64407d34,0x64407d38,0x64407d3c,0x644d0f11,0x63f860f7
FIELDS = {
    1: ("toy_camera_effect",0x0b,0x63bd8b58,0x63f802d2),
    3: ("posterization_effect",0x0a,0x63bd8b84,0x63f80351),
    5: ("soft_high_key_effect",0x12,0x63bd8c24,0x63f8056b),
    6: ("part_color_effect",0x0c,0x63bd8b98,0x63f80392),
    7: ("rough_monochrome_effect_grainy_level",0x0d,0x63bd8bac,0x63f803d0),
    8: ("soft_focus_effect_level",0x0e,0x63bd8bc0,0x63f80421),
    9: ("hdr_art_effect_level",0x09,0x63bd8bd4,0x63f80465),
    11: ("miniature_focus_area",0x0f,0x63bd8be8,0x63f804a6),
    12: ("watercolor_effect_level",0x10,0x63bd8bfc,0x63f804e7),
    13: ("illust_effect_level",0x11,0x63bd8c10,0x63f8052b),
}
CONTROLS=(("picture_effect",0x08,0x63bd8b2c,0x63f80297),
          ("toy_camera_shd_level",0x13,0x63bd8b70,0x63f80310))
CONFIG_SLOT, CONFIG = 0x645a6be0, 0x643334e8
LOCALE, INIT=0x643aa2c0,0x6455e6d4
STACK, INPUT, RETURN=0x13000000,0x13002000,0x13003000
SP=STACK+0x1f00
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
CODE=(0x63bdf000,0x63bd8000,0x63bd6000,0x63be0000,0x6393f000,
      0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,0x63abd000,
      0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA=(0x63e39000,0x63e3a000,0x63ed8000,0x63f80000,0x63f86000,0x643aa000,
      0x6455e000,0x64407000,0x644d0000,0x645a6000,0x64333000)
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
            if p in (SAVED&~4095,FLAG&~4095,LOCALE&~4095,INIT&~4095): perms|=u.UC_PROT_WRITE
            vm.mem_map(p,4096,perms)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(INPUT,4096,u.UC_PROT_READ)
        vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.read,begin=SAVED,end=SHADE)
        vm.hook_add(u.UC_HOOK_CODE,self.enter,begin=LOGGER,end=LOGGER)
        vm.hook_add(u.UC_HOOK_CODE,self.complete,begin=FORMATTED,end=FORMATTED)
        vm.hook_add(u.UC_HOOK_CODE,self.handoff,begin=HANDOFF,end=HANDOFF)
        assert self.original(LABEL,22)==b"CheckSetPictureEffect\0"
        assert int.from_bytes(self.original(CONFIG_SLOT,4),"little")==CONFIG
        assert self.original(CONFIG+0x32,1)[0]&1==0
        for tag,_,_,fmt_va in (*FIELDS.values(),*CONTROLS):
            fmt=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
            assert self.original(fmt_va,len(fmt))==fmt
            assert image.count(f"[{tag}]".encode())==1

    def original(self,a,n):
        return self.image[a-BASE:a-BASE+n]

    def write(self,vm,kind,a,n,value,_):
        if a in (SAVED,PARAM,SHADE,FLAG):
            assert self.writing
            self.stores.append((a,n,value))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in ((STACK,SP),(INIT,INIT+8),(LOCALE,LOCALE+54))), (hex(a),n)

    def read(self,vm,kind,a,n,value,_):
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

    def run(self,old,new,marker):
        vm=self.vm
        for a,n in ((INIT,8),(LOCALE,54),(SAVED,9),(FLAG,1)):
            vm.mem_write(a,self.original(a,n))
        vm.mem_write(STACK,b"\xa5"*8192)
        self.stores=[];self.reads=[];self.calls=[];self.text=None;self.length=None;self.buffer=None
        vm.mem_write(INPUT,bytes(old))
        self.writing=True
        vm.reg_write(R[0],INPUT);vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.emu_start(SET|1,RETURN,count=120)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(R[0])==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls
        self.writing=False
        selector=old[8]
        stores=[(SAVED,4,selector)]
        if selector in FIELDS:
            stores.append((PARAM,4,old[FIELDS[selector][1]]))
        if selector==1:
            stores.append((SHADE,1,old[0x13]))
        if selector==11:
            stores.append((FLAG,1,1))
        assert self.stores==stores
        for addr,n,v in stores:
            assert bytes(vm.mem_read(addr,n))==v.to_bytes(n,"little")
        if selector not in FIELDS:
            assert bytes(vm.mem_read(PARAM,4))==self.original(PARAM,4)
        if selector!=1:
            assert bytes(vm.mem_read(SHADE,1))==self.original(SHADE,1)
        if selector!=11:
            assert bytes(vm.mem_read(FLAG,1))==self.original(FLAG,1)
        records=tuple(bytes(vm.mem_read(a,n)) for a,n in ((SAVED-4,17),(FLAG-4,9)))
        vm.mem_write(INPUT,bytes(new))
        vm.reg_write(R[0],INPUT);vm.reg_write(R[1],marker)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        self.reads.clear()
        vm.emu_start(CHECK|1,RETURN,count=48000)
        assert tuple(bytes(vm.mem_read(a,n)) for a,n in ((SAVED-4,17),(FLAG-4,9)))==records
        reads=[]
        selected=None
        if marker==1:
            reads.append((SAVED,4))
            if selector!=new[8]:
                selected=CONTROLS[0]
            elif selector in FIELDS:
                reads.append((PARAM,4))
                option=FIELDS[selector]
                if old[option[1]]!=new[option[1]]:
                    selected=option
                elif selector==1:
                    reads.append((SHADE,1))
                    if old[0x13]!=new[0x13]:
                        selected=CONTROLS[1]
        assert self.reads==reads
        if selected is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(R[0])==0x64407c40
            assert not self.calls and self.text is None
            return ""
        tag,offset,_,fmt=selected
        lhs,rhs=old[offset],new[offset]
        if offset==0x13:
            lhs,rhs=signed(lhs),signed(rhs)
        expected=f"FW: LiroSeq ParamCheckErr@CheckSetPictureEffect[{tag}] cur:{lhs} req:{rhs}".encode()
        assert self.calls==[(fmt,LABEL,lhs&0xffffffff,rhs&0xffffffff)]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and self.length==len(expected)
        assert self.text==expected+b"\0"*(129-len(expected))
        return self.text[:self.length].decode()


def profile(selector):
    record=bytearray((0x5b+7*i)&255 for i in range(0x14))
    record[8]=selector
    return record


def verify(image):
    renderer=Renderer(image)
    records=[]
    for sel in range(256):
        old=profile(sel)
        new=bytearray(v^255 for v in old)
        new[8]=sel
        records.append(renderer.run(old,old,1))
        records.append(renderer.run(old,new,1))
        quiet=bytearray(new)
        if sel in FIELDS:
            off=FIELDS[sel][1]
            quiet[off]=old[off]
        if sel==1:
            quiet[0x13]=old[0x13]
        records.append(renderer.run(old,quiet,1))
        for marker in (0,2,255,0x101,0xffffffff):
            records.append(renderer.run(old,new,marker))
        new[8]=(sel+1)&255
        records.append(renderer.run(old,new,1))
    for selector,(_,offset,_,_) in (*FIELDS.items(),(1,CONTROLS[1])):
        for value in range(256):
            old=profile(selector)
            old[offset]=value
            new=old.copy()
            for changed in (value^255,(value+1)&255):
                new[offset]=changed
                records.append(renderer.run(old,new,1))
    # Isolate selector > option > shade precedence along the two-report toy path.
    for mask in range(8):
        old=profile(1)
        new=old.copy()
        for i,offset in enumerate((8,0x0b,0x13)):
            if mask&(1<<i):
                new[offset]^=255
        records.append(renderer.run(old,new,1))
    stats={}
    for tag,_,_,_ in (*FIELDS.values(),*CONTROLS):
        lengths=[len(text) for text in records if f"[{tag}]" in text]
        assert lengths
        stats[tag]={"renders":len(lengths),"min_length":min(lengths),"max_length":max(lengths)}
    return {"image_sha256":SHA,"cases":len(records),"formatted":sum(bool(s) for s in records),
            "no_report_returns":records.count(""),"formats":stats,
            "result_sha256":sha256(json.dumps(records).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify selector dispatch, canonical tags and original PIC format references."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECK, CONTROLS, FIELDS, LABEL, LOGGER, SET, SHA

REF="863803cf"


def verify(path,index,refs):
    assert __debug__
    blob=Path(path).read_bytes()
    assert len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(a):
        i=next(cs.disasm(blob[a-BASE:a-BASE+4],a))
        return i.mnemonic,i.op_str
    def pic(load,add,reg):
        op,args=instruction(load)
        assert op=="ldr" and args.startswith(f"{reg}, [pc, #")
        assert instruction(add)==("add",f"{reg}, pc")
        offset=int(args.split("#")[1][:-1],0)
        return (unpack_from("<I",blob,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff
    rows=(*FIELDS.values(),*CONTROLS)
    table=0x63bd8b44
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        assert db.execute("SELECT handler,checker FROM command WHERE command_id=0x409a").fetchone()==(SET|1,CHECK|1)
        assert instruction(0x63bd8b1e)==("cmp","r6, #1")
        assert instruction(0x63bd8b22)==("bne.w","#0x63bd8c38")
        assert instruction(0x63bd8b3a)==("subs","r2, #1")
        assert instruction(0x63bd8b3c)==("cmp","r2, #0xc")
        assert instruction(0x63bd8b3e)==("bhi","#0x63bd8c38")
        assert instruction(0x63bd8b40)==("tbb","[pc, r2]")
        for sel in range(1,14):
            destination=FIELDS[sel][2]-6 if sel in FIELDS else 0x63bd8c38
            assert table+2*blob[table-BASE+sel-1]==destination
        for tag,off,cmp,fmt in rows:
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(fmt,)]
            assert instruction(cmp)==("cmp","r2, r3")
            if off==0x13:
                assert instruction(cmp-8)==("ldrsb.w","r2, [r5, #0xfc]")
                assert instruction(cmp-4)==("ldrsb.w","r3, [r4, #0x13]")
            else:
                assert instruction(cmp-6)==("ldr.w",f"r2, [r0, #{0xf4 if off==8 else 0xf8:#x}]")
                assert instruction(cmp-2)==("ldrb",f"r3, [r4, #{str(off) if off<10 else hex(off)}]")
            assert pic(cmp+4,cmp+8,"r0")==fmt
            assert pic(cmp+6,cmp+10,"r1")==LABEL
            continuation=cmp+12
            if off==0x0b:
                assert instruction(continuation)==("bl",f"#{LOGGER:#x}")
            elif continuation!=0x63bd8c30:
                assert instruction(continuation)==("b","#0x63bd8c30")
        assert instruction(0x63bd8c34)==("b.w",f"#{LOGGER:#x}")
        assert instruction(0x6393ff46)==("bl","#0x6393f794")
    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        tags={row["tag"]:row for row in shard["items"]["tags"]}
        assert all((tags[tag]["state"],tags[tag]["strings"])==("DECOMPILED",1) for tag,*_ in rows)
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,"refs":list(refs),
            "promoted_formats":{t:hex(a) for t,_,_,a in FIELDS.values()},
            "control_formats":{t:hex(a) for t,_,_,a in CONTROLS}}


if __name__=="__main__":
    print(json.dumps(verify(*sys.argv[1:3],sys.argv[3:] or [REF]),indent=2))
```
