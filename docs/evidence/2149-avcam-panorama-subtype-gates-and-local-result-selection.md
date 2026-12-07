# E2149 — Panorama sweep subtype gates and status selection

The stock ILCE-6400 v2.00 panorama code produces different outcomes for subtypes 2, 3 and 4 even when width and height match. E2056 measured the first report operands for subtype bytes 0 through 3. This study runs the original gates for all 256 byte values at two dimension pairs, verifies their stock formatted text, and replays a separate later field-selection stage. E1878 provided the rotation-end format and its incoming register. Here the original selection before that format also runs.

The ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. All outputs come from local executions of the original Thumb instructions on prepared records.

## Gates from the two original entries

The start entry at `0x638babc0` reads the mode at +8, subtype at +0xc, and unsigned halfword dimensions at +0xe and +0x10. The end entry at `0x638bae10` reads the equivalent fields at +0x20, +0x24, +0x26 and +0x28. In the table, advance means arrival at the next local instruction stage at `0x638bac8e` or `0x638baf04`.

| Mode word | Condition that advances |
| --- | --- |
| 0 | Dimensions differ from 1920 × 1080. |
| 1 | Dimensions differ from 1920 × 1080, or the subtype is outside {2, 3}. |
| 2 or 3 | Dimensions are 1920 × 1080 and the subtype is outside {2, 3}. |
| 4 | Dimensions are 10480 × 4096 and the unsigned subtype exceeds 1. |
| Negative in signed 32-bit interpretation | Dimensions are 1920 × 1080. The tested words are 0x80000000 and 0xffffffff. |
| Positive signed values above 4 | The start function returns 1. The end function formats its early error with source line 0x2f0. |

For example, mode 2 at 1920 × 1080 emits its early diagnostic for subtype 3 and advances for subtype 4. The byte subtraction and unsigned comparison in modes 1 through 3 isolate exactly {2, 3}. Mode 4 uses an unsigned greater-than-one comparison. The gate replay covers all 256 bytes for modes 0 through 4 at both exact dimension pairs. Additional cases vary one dimension and exercise the signed comparisons.

## Later selection from a prepared record

A separate stock window begins at `0x638bacec`. It runs after the earlier setup instructions. Modes, subtypes and four distinct field values are supplied independently. The original chooses one word to store at `0x6432d9e4`.

| Subtype | Mode | Source field |
| --- | --- | --- |
| 0, 1 | Unsigned mode ≤ 1 | +0x1c |
| 0, 1 | Other modes | +0x24 |
| 2, 3 | 0, 1, 4 | +0x18 |
| 2, 3 | Other modes | +0x20 |
| Above 3 | Any tested | Leaves the slot untouched and formats the early error with line 0xde. |

If the selected word is zero, the original stores zero and formats the early error with line 0xe3. A nonzero word reaches the next stage at `0x638bad50`. The verifier varies which individual field is zero and checks the slot and the complete input record.

## Start, end and rotation outputs

- The start routine's separate post-operation windows at `0x638bad5c` and `0x638bad6c` render the JPEG open and close labels for nonzero incoming statuses. The end label at `0x638bad7a` renders the prepared full status word.
- In the end routine, the window at `0x638bb110` reads record word +0x2c. Only an incoming status of 7 with a nonzero word substitutes that word for the status. Incoming zero bypasses the report. Other nonzero statuses retain their full width. The output uses the end format at `0x63f089c5`.
- The rotation window at `0x638be356` converts a nonzero preceding return value to status 0x20. If the preceding return was zero, it reads the separate status slot at `0x6432e5ec`. Given a stable nonzero slot it reads it again and prints the value. A zero slot advances to the geometry update at `0x638be36a`. This proves the local selection with independently staged values. The preceding operation and producer of the shared word remain open.

Every formatted case runs through the original caller, original variadic reporter and the native formatter at `0x63abea24`. At `0x638bb926` the verifier checks its returned length, exact ASCII, terminator and untouched suffix in the 129-byte caller buffer. The seven fixed formats account for four start strings, two end strings and the singleton rotation string. For each stock extraction there are **6,145 trials**, of which 2,760 format output and 3,385 reach a recorded quiet boundary. These local observations advance all three S9R tags from LOCATED to DECOMPILED. Live record production, intervening stages, later report delivery and actual panorama output remain open.

## Reproduction

Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function index. Save the two Python fences in `PACKET` and run the following from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$SECOND_ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" ffd8e757 8b737455
PYTHONPATH=. python "$PACKET/membership.py" "$SECOND_ORIL_IMAGE" "$AVCAM_INDEX" ffd8e757 8b737455
```

The two independently extracted images produced identical receipt bytes, SHA-256 `4b40c4d979af299292c64c26db747ff67c4488f9e30cbdf6ba81f590bbc2d507`.

### verify.py

```python
"""Reproduce the original photographic sweep gates and their in-memory status text."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16674456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START, END = 0x638babc0, 0x638bae10
ADVANCE = (0x638bac8e, 0x638baf04)
LOG, FORMAT, FORMATTED = 0x638bb910, 0x63abea24, 0x638bb926
FILE = 0x63f08903
STACK, SP, REC, RETURN = 0x13000000, 0x13003c00, 0x13005000, 0x13006000
R = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
WORK = ((0x643aa2c0, 54), (0x6455e6d4, 8))
CPAGES = (0x638ba000, 0x638bb000, 0x638be000, 0x63ab7000, 0x63ab8000,
          0x63ab9000, 0x63abb000, 0x63abc000, 0x63abd000, 0x63abe000,
          0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DPAGES = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f08000, 0x63f09000, 0x6432d000, 0x6432e000, 0x643aa000, 0x6455e000)
ADMIT_FMT = (0x63f088da, 0x63f0899e)
SIMPLE = {0x63f0891f:"[PanoramaSweepStart] Jpeg Open  err: 0x%08x",
          0x63f0894b:"[PanoramaSweepStart] Jpeg Close  err: 0x%08x",
          0x63f08978:"[PanoramaSweepStart] End  err: 0x%08x",
          0x63f089c5:"[PanoramaSweepEnd] End : 0x%08x",
          0x63f09b78:"[panoramaSRotateLeftStitchImage][Debug] End  err: 0x%08x"}
GATE_CALLS = ((0x638bac0e,0x638bac3c,0x638bac6a),(0x638bae7a,0x638baeac,0x638baefc))
LINES = ((0x8e,0x96,0x84,0xa5,0x9e), (0x301,0x309,0x2f7,0x318,0x311,0x2f0))
STATUS = (0, 1, 2, 7, 8, 15, 0xff, 0x101, 0x80000000, 0xffffffff)
SOURCE = "still_cnt_panoramaSweep.cpp"
ROTATION_STATUS = 0x6432e5ec
SELECTED_WORD = 0x6432d9e4


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
    return image


def gate(owner, mode, subtype, width, height):
    """Return an original line-index expectation, or a specific no-report stop."""
    full_hd=(width,height)==(1920,1080)
    pair=subtype in (2,3)
    if 4 < mode < 0x80000000:
        return RETURN if owner==0 else 5
    if mode==0:
        return 0 if full_hd else ADVANCE[owner]
    if mode==1:
        return 1 if full_hd and pair else ADVANCE[owner]
    if mode in (2,3) and pair:
        return 2
    if mode==4:
        return ADVANCE[owner] if (width,height)==(10480,4096) and subtype>1 else 4
    return ADVANCE[owner] if full_hd else 3


class Sweep:
    def __init__(self,image):
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        def text_at(p):
            return image[p-BASE:image.index(b"\0",p-BASE)].decode("ascii")
        assert text_at(FILE)==SOURCE
        for va,expected in SIMPLE.items():
            assert text_at(va)==expected
        for i,label in enumerate(("Start","End")):
            assert text_at(ADMIT_FMT[i])==f"[PanoramaSweep{label}] Err: 0x%08x : %s:%d"
        for page in (*CPAGES,*DPAGES):
            perms=u.UC_PROT_READ
            if page in CPAGES: perms|=u.UC_PROT_EXEC
            if page==SELECTED_WORD&~4095 or any(page==lo&~4095 for lo,n in WORK): perms|=u.UC_PROT_WRITE
            vm.mem_map(page,4096,perms)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(REC,4096,u.UC_PROT_READ)
        vm.mem_map(STACK,16384,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        self.initial=vm.context_save()
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_CODE,self.report,begin=LOG,end=LOG)
        vm.hook_add(u.UC_HOOK_CODE,self.format,begin=FORMAT,end=FORMAT)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.rotation_read,begin=ROTATION_STATUS&~4095,
                    end=(ROTATION_STATUS&~4095)+4095)
        self.counts={}
        self.covered=set()
        self.digest=sha256()

    def rotation_read(self,vm,kind,addr,width,value,data):
        assert (addr,width)==(ROTATION_STATUS,4)
        self.rotation_reads+=1

    def write(self,vm,kind,addr,width,value,data):
        if (addr,width)==(SELECTED_WORD,4):
            self.selected_writes.append(value & 0xffffffff)
            return
        assert any(lo<=addr<addr+width<=lo+length for lo,length in ((STACK,SP-STACK),*WORK)), hex(addr)

    def report(self,vm,pc,width,data):
        call,args,text=self.expected
        assert vm.reg_read(arm.UC_ARM_REG_LR)==call+5
        assert tuple(vm.reg_read(reg) for reg in R[:len(args)])==args
        self.events.append(pc)

    def format(self,vm,pc,width,data):
        frame=vm.reg_read(arm.UC_ARM_REG_SP)
        args=self.expected[1]
        assert tuple(vm.reg_read(r) for r in R[:3])==(frame+4,129,args[0])
        assert vm.reg_read(arm.UC_ARM_REG_LR)==(FORMATTED|1)
        self.events.append(pc)

    def run(self,kind,start,stop,registers,record,expected,selected=()):
        vm=self.vm
        vm.context_restore(self.initial)
        vm.mem_write(STACK,b"\xa5"*16384)
        for lo,n in WORK: vm.mem_write(lo,self.image[lo-BASE:lo-BASE+n])
        vm.mem_write(REC,bytes(record))
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        for i,value in registers.items(): vm.reg_write(R[i],value)
        self.expected=expected
        self.selected_writes=[]
        self.rotation_reads=0
        self.events=[]
        vm.emu_start(start|1,stop,count=50000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        if expected is None:
            assert self.events==[]
            if stop==RETURN:
                assert (vm.reg_read(R[0]),vm.reg_read(arm.UC_ARM_REG_SP))==(1,SP)
            text=b""
        else:
            _,args,rendered=expected
            text=rendered.encode("ascii")
            assert self.events==[LOG,FORMAT] and stop==FORMATTED
            frame=vm.reg_read(arm.UC_ARM_REG_SP)
            assert len(text)<129 and vm.reg_read(R[0])==len(text)
            assert vm.mem_read(frame+4,129)==text+b"\0"+b"\xa5"*(128-len(text))
            self.covered.add(args[0])
        assert tuple(self.selected_writes)==selected
        assert bytes(vm.mem_read(REC,len(record)))==bytes(record)
        key=kind+("_formatted" if expected else "_quiet")
        self.counts[key]=self.counts.get(key,0)+1
        self.digest.update(pack("<II",start,stop)+text+b"\0")

    def entry(self,owner,mode,subtype,width,height):
        decision=gate(owner,mode,subtype,width,height)
        record=bytearray(96)
        pack_into("<IBxHH",record,(8,0x20)[owner],mode,subtype,width,height)
        if decision in (RETURN,*ADVANCE):
            stop,exp=decision,None
        else:
            line=LINES[owner][decision]
            label=("Start","End")[owner]
            args=(ADMIT_FMT[owner],1,FILE,line)
            exp=(GATE_CALLS[owner][min(decision,2)],args,
                 f"[PanoramaSweep{label}] Err: 0x00000001 : {SOURCE}:{line}")
            stop=FORMATTED
        self.run("entry",(START,END)[owner],stop,{0:REC},record,exp)

    def selected_record(self,mode,subtype,zero_offset):
        record=bytearray(96)
        pack_into("<IB",record,8,mode,subtype)
        fields={off:(0 if off==zero_offset else 0xaf000000+off) for off in (0x18,0x1c,0x20,0x24)}
        for off,value in fields.items():
            pack_into("<I",record,off,value)
        if subtype in (2,3):
            offset=0x18 if mode<=1 or mode==4 else 0x20
        elif subtype<=1:
            offset=0x1c if mode<=1 else 0x24
        else:
            offset=None
        line=0xde if offset is None else (0xe3 if fields[offset]==0 else None)
        selected=() if offset is None else (fields[offset],)
        self.vm.mem_write(SELECTED_WORD,pack("<I",0x12345678))
        args=(ADMIT_FMT[0],1,FILE,line)
        exp=None if line is None else (0x638bac6a,args,f"[PanoramaSweepStart] Err: 0x00000001 : {SOURCE}:{line}")
        self.run("field",0x638bacec,0x638bad50 if line is None else FORMATTED,{5:REC},record,exp,selected)
        assert self.vm.mem_read(SELECTED_WORD,4)==pack("<I",selected[0] if selected else 0x12345678)

    def result(self,start,registers,record,fmt,call,status,quiet=None):
        exp=None if fmt is None else (call,(fmt,status),SIMPLE[fmt]%status)
        self.run("result",start,quiet if fmt is None else FORMATTED,registers,record,exp)


def verify(path):
    replay=Sweep(stock(path))
    # Cross the whole subtype byte with both distinguished dimension pairs.
    for owner,mode,sub,dimensions in product(range(2),range(5),range(256),((1920,1080),(10480,4096))):
        replay.entry(owner,mode,sub,*dimensions)
    for owner,mode,sub,dimensions in product(range(2),(0,1,2,3,4,5,0x7fffffff,0x80000000,0xffffffff),
            (0,1,2,3,4,255),((1919,1080),(1920,1079),(10479,4096),(10480,4095),(1920,1080))):
        replay.entry(owner,mode,sub,*dimensions)
    for status in STATUS:
        for start,fmt,bypass in ((0x638bad5c,0x63f0891f,0x638bad66),(0x638bad6c,0x63f0894b,0x638bad84)):
            replay.result(start,{0:status},bytearray(96),fmt if status else None,0x638bad76,status,bypass)
        replay.result(0x638bad7a,{4:status},bytearray(96),0x63f08978,0x638bad80,status)
        replay.result(0x638be39a,{5:status},bytearray(96),0x63f09b78,0x638be3a0,status)
        for override in STATUS:
            record=bytearray(96)
            pack_into("<I",record,0x2c,override)
            value=override if status==7 and override else status
            replay.result(0x638bb110,{4:REC,6:status},record,0x63f089c5 if value else None,
                          0x638bb120,value,0x638bb124)
    for mode,subtype,zero in product((0,1,2,3,4,5,0xffffffff),(0,1,2,3,4,5,255),
                                      (None,0x18,0x1c,0x20,0x24)):
        replay.selected_record(mode,subtype,zero)
    for preceding,stored in product(STATUS,STATUS):
        replay.vm.mem_write(ROTATION_STATUS,pack("<I",stored))
        value=0x20 if preceding else stored
        replay.result(0x638be356,{0:preceding},bytearray(96),0x63f09b78 if value else None,
                      0x638be3a0,value,0x638be36a)
        assert replay.rotation_reads==(0 if preceding else (2 if stored else 1))
    assert replay.covered==set(ADMIT_FMT)|set(SIMPLE)
    print(json.dumps(dict(image_sha256=SHA,cases=replay.counts,formats=len(replay.covered),
                          result_sha256=replay.digest.hexdigest()),indent=2))


if __name__=="__main__":
    verify(sys.argv[1])
```

### membership.py

```python
"""Authenticate E2149 panorama formats, source operands, and shared report edges."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, END, FILE, LOG, SHA, SIMPLE, SOURCE, START, stock

SHARD='docs/avcam-map/shards/S9R_residue.json'
START_FMT,END_FMT=0x63f088da,0x63f0899e
SSI=0x638bd9d0
# (format load, PC-add, source load, PC-add, line instruction, line, branch, BL)
START_ROUTES=(
    (0x638bac00,0x638bac08,0x638bac04,0x638bac0c,0x638bac06,0x8e,0,0x638bac0e),
    (0x638bac30,0x638bac38,0x638bac34,0x638bac3a,0x638bac36,0x96,0,0x638bac3c),
    (0x638babe0,0x638babe8,0x638babe4,0x638babea,0x638babe6,0x84,0x638babec,0x638bac6a),
    (0x638bac80,0x638bac88,0x638bac84,0x638bac8a,0x638bac86,0xa5,0x638bac8c,0x638bac6a),
    (0x638bac5e,0x638bac66,0x638bac62,0x638bac68,0x638bac64,0x9e,0,0x638bac6a),
    (0x638bad34,0x638bad3c,0x638bad38,0x638bad3e,0x638bad3a,0xde,0x638bad40,0x638bac6a),
    (0x638bad42,0x638bad4a,0x638bad46,0x638bad4c,0x638bad48,0xe3,0x638bad4e,0x638bac6a),
)
END_ROUTES=(
    (0x638bae6a,0x638bae74,0x638bae6e,0x638bae78,0x638bae70,0x301,0,0x638bae7a),
    (0x638bae9e,0x638baea8,0x638baea2,0x638baeaa,0x638baea4,0x309,0,0x638baeac),
    (0x638bae48,0x638bae52,0x638bae4c,0x638bae54,0x638bae4e,0x2f7,0x638bae56,0x638baefc),
    (0x638baeee,0x638baef8,0x638baef2,0x638baefa,0x638baef4,0x318,0,0x638baefc),
    (0x638baed0,0x638baeda,0x638baed4,0x638baedc,0x638baed6,0x311,0x638baede,0x638baefc),
    (0x638bae26,0x638bae30,0x638bae2a,0x638bae32,0x638bae2c,0x2f0,0x638bae34,0x638baefc),
)
# (owner, format VA, load, PC-add, BL)
STATUS=(
    (START,0x63f0891f,0x638bad60,0x638bad62,0x638bad76),
    (START,0x63f0894b,0x638bad70,0x638bad72,0x638bad76),
    (START,0x63f08978,0x638bad7a,0x638bad7e,0x638bad80),
    (END,0x63f089c5,0x638bb11a,0x638bb11e,0x638bb120),
    (SSI,0x63f09b78,0x638be39a,0x638be39e,0x638be3a0),
)
TAGS={
    'PanoramaSweepStart':[START_FMT,0x63f0891f,0x63f0894b,0x63f08978],
    'PanoramaSweepEnd':[END_FMT,0x63f089c5],
    'panoramaSRotateLeftStitchImage':[0x63f09b78],
}


def main(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str
    def pic(load,add,reg):
        kind,operands=op(load)
        dst,offset=operands.split(', [pc, #')
        assert kind=='ldr' and reg==dst and op(add)==('add',reg+', pc')
        literal=((load+4)&~3)+int(offset[:-1],0)
        return (unpack_from('<I',image,literal-BASE)[0]+add+4)&0xffffffff
    def original_text(va):
        pos=va-BASE
        return image[pos:image.index(bytes(1),pos)].decode('ascii')
    assert original_text(FILE)==SOURCE
    formats={**SIMPLE,START_FMT:'[PanoramaSweepStart] Err: 0x%08x : %s:%d',
             END_FMT:'[PanoramaSweepEnd] Err: 0x%08x : %s:%d'}
    seen=set()
    for owner,fmt,routes in ((START,START_FMT,START_ROUTES),(END,END_FMT,END_ROUTES)):
        for load,add,src_load,src_add,line_pc,line,branch,call in routes:
            assert pic(load,add,'r0')==fmt and pic(src_load,src_add,'r2')==FILE
            assert op(line_pc) in (('movs',f'r3, #{line:#x}'),('movw',f'r3, #{line:#x}'),('mov.w',f'r3, #{line:#x}'),
                                   ('adds',f'r3, #{line:#x}'))
            if branch:
                assert op(branch)==('b',f'#{call:#x}') and src_add+2==branch
            else:
                assert src_add+2==call
            seen.add((call,owner,LOG))
    for owner,fmt,load,add,call in STATUS:
        assert pic(load,add,'r0')==fmt
        seen.add((call,owner,LOG))
    assert op(0x638bad64)==('b','#0x638bad74') and op(0x638bad74)==('mov','r1, r4')
    assert op(0x638bb110)==('ldr','r5, [r4, #0x2c]')
    assert op(0x638bb116)==('beq','#0x638bb13a') and op(0x638bb13c)==('b','#0x638bb11a')
    for load,add in ((0x638bad00,0x638bad04),(0x638bad08,0x638bad0c),
                     (0x638bad1a,0x638bad1e),(0x638bad2c,0x638bad30),(0x638bad22,0x638bad24)):
        assert pic(load,add,'r3')+4==0x6432d9e4
    for pc,want in {
        0x638babc4:('ldr','r4, [r0, #8]'),0x638babcc:('bgt.w','#0x638bad9a'),
        0x638bae1a:('ldr','r5, [r4, #0x20]'),0x638bae24:('ble','#0x638bae36'),
        0x638bacec:('ldrb','r3, [r5, #0xc]'),0x638bacf2:('cmp','r2, #1'),
        0x638bacfa:('bls','#0x638bad00'),0x638bad02:('ldr','r2, [r5, #0x18]'),
        0x638bad0a:('ldr','r2, [r5, #0x20]'),0x638bad12:('bhi','#0x638bad34'),
        0x638bad18:('bhi','#0x638bad2c'),0x638bad1c:('ldr','r2, [r5, #0x1c]'),
        0x638bad2e:('ldr','r2, [r5, #0x24]'),0x638bad28:('cbnz','r3, #0x638bad50'),
        0x638bad2a:('b','#0x638bad42'),0x638be358:('bne','#0x638be3c6'),
        0x638be360:('cbz','r2, #0x638be36a'),
    }.items():
        assert op(pc)==want
    assert op(0x638bad20)==('str','r2, [r3, #4]')
    assert op(0x638bad26)==('ldr','r3, [r3, #4]')
    assert pic(0x638be35a,0x638be35c,'r3')==0x6432e5ec
    assert op(0x638be35e)==('ldr','r2, [r3]') and op(0x638be362)==('ldr','r5, [r3]')
    assert op(0x638be3c6)==('movs','r4, #0x20')
    assert op(0x638be39c)==('mov','r1, r5')
    assert len(seen)==10
    seen.update(((0x635cd65a,0x635cd450,START),(0x63d34678,0x63d3453c,END)))
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        for tag,expected in TAGS.items():
            rows=db.execute('SELECT s.va,s.text FROM string s JOIN string_tag t ON s.va=t.string_va '
                            'WHERE t.tag=? ORDER BY s.va',(tag,)).fetchall()
            assert rows==[(va,formats[va]) for va in expected]
            assert all(original_text(va)==formats[va] for va in expected)
        for fmt,owner,site in ((START_FMT,START,0x638babe8),(END_FMT,END,0x638bae30)):
            assert db.execute('SELECT function_va,site_va FROM string_ref WHERE string_va=?',
                              (fmt,)).fetchall()==[(owner,site)]
        for call,owner,callee in sorted(seen):
            assert op(call)==('bl',f'#{callee:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (call,owner,callee)).fetchall()==[('bl',)]
    for ref in refs or ('ffd8e757',):
        tags=json.loads(subprocess.check_output(['git','show',f'{ref}:{SHARD}']))['items']['tags']
        rows=[r for r in tags if r['tag'] in TAGS]
        assert len(rows)==3
        for row in rows:
            assert row['state']=='LOCATED' and row['strings']==len(TAGS[row['tag']])
        collision=subprocess.run(['git','grep','-il','E2149',ref,'--','docs'],capture_output=True,text=True)
        assert collision.returncode==1 and not collision.stdout
    print(json.dumps(dict(image_sha256=SHA,shard='S9R',formats={k:len(v) for k,v in TAGS.items()},
                          report_load_routes=18,distinct_report_calls=10,original_entry_calls=2,
                          refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
