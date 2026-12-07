# E2192 — Original Resize and ResizeRotate axis rectangle fields

The original named class tables contain two independently indexed
S9R methods. The verifier resolves each header, named typeinfo
and actual odd Thumb pointer. The corrected index has no direct
incoming BL to either method. E1874 verified a different Resize
slot at `0x644ea29c`. E1871 and E1874 provide prior local geometry
context. No helper or planner is credited here.

| Method class | Entry | Indexed bytes | Table slot | Complete normal returns |
| --- | --- | ---: | --- | ---: |
| ModuleSplitDecodeResize | `0x636c7ddc` | 470 | `0x644ea298` | 256 |
| ModuleSplitDecodeResizeRotate | `0x636c7fec` | 496 | `0x644ea2c8` | 256 |

Both methods run from their original entry through the real return.
All inputs are prepared private rectangle records. The stock temporary
construction and cleanup write the table address `0x644e9eb8` to
the stack temporary. The original alignment selector chooses 16
when the word at receiver `+0xcc` is one and eight otherwise. The
native round-down and, for Resize, remainder helpers execute in
full. The two methods return with r0 still pointing to the expired
stack temporary at incoming SP−36 and SP−20, respectively. The
result is in the receiver record. SP, r4–r11 and D8 are preserved.

## Numerical contract

All offsets below refer to the receiver. Arithmetic follows
binary32 rounding after each floating-point operation. Truncation
is toward zero. Q12(x) denotes truncation of 4096×x. The admitted
geometry uses positive finite scales, nonnegative positions and
fractions, and representable halfwords. Prepared current pad,
prior remainder, position and alignment are checked as independent
record fields. The fixture pairs (remainder, pad, output height, origin,
prior origin) are (2, 7, 192, 61, 12) and (5, 11, 173, 74, 19).

For Resize, the first route is selected when word `+0xf4` is
zero. On a later route, matching the halfword `+0x12a` against
word `+0x378` and finding that offset plus extent is unequal to
the halfword height at `+0x134` selects the nominal binary32
length from `+0x37c`. The first route also selects that length.
Other later routes divide word extent `+0x12c` by binary32
scale `+0x38c`. Write q for the chosen length and f for q−trunc(q).
The first route takes combined fraction c=f, later routes take
c=f+the incoming carry at `+0x384`. The output halfword `+0x3a6`
is trunc(q) plus one when c is at least one. Halfword `+0x3ae`
stores Q12(c) after subtracting one from c on that carry route.
Halfword `+0x3aa` is zero on the first route and Q12 of incoming
carry otherwise. Halfword `+0x3a2` is zero on the first route
and the sum of the halfwords at `+0x3b0` and `+0x3b2` otherwise.
The method clears `+0x3a8` and `+0x3ac`.

For ResizeRotate, the nominal path requires halfword `+0x128`
equal to word `+0x378`, with current offset plus extent unequal to
word height `+0x134`. That path uses nominal length `+0x37c`;
otherwise it divides word `+0x12c` by binary32 scale `+0x388`.
The outputs at `+0x3a4` and `+0x3ac` are trunc(q) and Q12(f).
On the nominal first strip `+0x3a0` and `+0x3a8` are zero.
On the nominal later strip `+0x3a0` is the sum of the two
padding halfwords. On the other branch, it is the latter padding
halfword alone when `+0x638` is clear. For those two later paths,
`+0x3a8` stores Q12 of the incoming carry when carry+f is below
one, or Q12(1−f) otherwise. For the nonnominal branch with
`+0x638` equal to one, let t be the halfword at `+0x3b4` minus q.
The paired fields hold trunc(t) and Q12(t−trunc(t)), respectively.
The method clears `+0x3aa` and `+0x3ae`.

Both methods copy 24 bytes to `+0x390` before overlaying the
output fields. The source is `+0x7c` for Resize and `+0x218`
for ResizeRotate. Both publish aligned-down halfword origin
`+0xb6` plus incoming word `+0xf8` to halfword `+0xbe`, copy
halfword `+0x3b4` to `+0xc2`, and replace binary32 `+0x384`
with the fractional part of the position at `+0x380`. Resize
alone subtracts pad `+0x3b2` from the truncated position, records
its alignment remainder in halfword `+0x3b0` and writes the
aligned portion to word `+0xf8`.

The replay checks the full final object and the actual return on
each of 512 cases per extraction. It includes nominal first,
nominal later, matching-extent final and shorter strips, both
alignments, and below, at and above the fractional carry boundary.
The applicable geometry result is local to the prepared records.
The indexed extents include adjacent instructions after the
verified returns. Pixel resampling, caller input production and
those adjacent paths are outside this study.

## Reproduction

Use Unicorn 2.1.4, Capstone distribution 5.0.9 (module 5.0.7)
and the corrected SQLite index containing 58,144 function entries.
The stock ILCE-6400 v2.00 ORIL at base `0x635c6000` has
16,674,456 bytes and SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save the two scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The matching receipt digest is
`90650f68dae3555dfb26c345183084c45abe509a6c46c5084d2e7b9d6d733f90`.
Membership defaults to `75337506` and `a3016969`.

### verify.py

```python
"""Verify two original still-rectangle resizing methods through native return."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RESIZE, ROTATE=0x636c7ddc,0x636c7fec
OBJ,STACK,RETURN=0x26000000,0x26001000,0x26002000
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((RESIZE,0x636c7f9e),(ROTATE,0x636c81cc),(0x636b4704,0x636b4712),
      (0x636b471c,0x636b472a),(0x63c66c38,0x63c66c4c),(0x63c6fcee,0x63c6fd00),
      (0x63c66e0a,0x63c66e18),(0x635d9b28,0x635d9da0))
TABLE_SLOT=0x645a68ac


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def f32(x):
    return unpack("<f",pack("<f",x))[0]


def model(rect,entry,case):
    path,align,extent,scale,nominal,carry,remainder,pad,outheight,origin,prior,pos,flag=case
    copied=0x7c if entry==RESIZE else 0x218
    rect[0x390:0x3a8]=rect[copied:copied+24]

    def h(at,value):
        assert 0<=value<=0xffff
        pack_into("<H",rect,at,value)

    def frac(q):
        return f32(q-int(q))

    quotient=nominal if path in ("first","whole_nonfinal") else f32(extent/scale)
    fractional=frac(quotient)
    if entry==RESIZE:
        h(0x3a8,0)
        h(0x3ac,0)
        combined=fractional if path=="first" else f32(carry+fractional)
        cross=int(combined>=1)
        h(0x3a2,0 if path=="first" else remainder+pad)
        h(0x3a6,int(quotient)+cross)
        h(0x3aa,0 if path=="first" else int(carry*4096))
        h(0x3ae,int(f32(combined-cross)*4096))
        next_offset=int(pos)-pad
        h(0x3b0,next_offset%align)
        pack_into("<I",rect,0xf8,next_offset-next_offset%align)
    else:
        h(0x3aa,0)
        h(0x3ae,0)
        h(0x3a4,int(quotient))
        h(0x3ac,int(fractional*4096))
        if path=="first":
            h(0x3a0,0)
            selected=0
        elif path=="whole_nonfinal":
            h(0x3a0,remainder+pad)
            selected=f32(1-fractional) if f32(carry+fractional)>=1 else carry
        elif flag:
            complement=f32(outheight-quotient)
            h(0x3a0,int(complement))
            selected=frac(complement)
        else:
            h(0x3a0,pad)
            selected=f32(1-fractional) if f32(carry+fractional)>=1 else carry
        h(0x3a8,int(selected*4096))
    h(0xbe,origin-origin%align+prior)
    h(0xc2,outheight)
    pack_into("<f",rect,0x384,frac(pos))


def replay(image):
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    exe={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+1,4096)}
    for page in sorted(exe | {TABLE_SLOT&~4095}):
        cpu.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in exe else 0))
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (OBJ,STACK):
        cpu.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    pcs=[]

    def code(vm,pc,size,_):
        assert pc==RETURN or any(a<=pc and pc+size<=b for a,b in CODE),hex(pc)
        pcs.append(pc)
        if pc==RETURN:
            vm.emu_stop()

    cpu.hook_add(u.UC_HOOK_CODE,code)
    cpu.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    initial=bytes((71*i+5)%256 for i in range(4096))
    counts={}
    transcript=sha256()
    for entry,align,path,values,carry,flag,geometry in product(
        (RESIZE,ROTATE),(8,16),("first","whole_nonfinal","whole_final","partial"),
        ((97,1.25,79.3125,45.125),(99,1.5,65.5,67.375),(101,1.75,60.75,81.75),(96,1.25,76.25,64.0)),
        (0.125,0.75),(0,1),((2,7,192,61,12),(5,11,173,74,19))):
        extent,scale,nominal,pos=values
        offset=0 if path=="first" else 114
        full=extent if path!="partial" else extent+20
        height=offset+extent+(31 if path!="whole_final" else 0)
        remainder,pad,outheight,origin,prior=geometry
        case=(path,align,extent,scale,nominal,carry,*geometry,pos,flag)
        rect=bytearray(initial)
        for at,value in ((0xcc,int(align==16)),(0xf4,offset),(0xf8,prior),
                         (0x12c,extent),(0x134,height),(0x378,full)):
            pack_into("<I",rect,at,value)
        for at,value in ((0xb6,origin),(0x128,extent),(0x12a,extent),
                         (0x3b0,remainder),(0x3b2,pad),(0x3b4,outheight),(0x638,flag)):
            pack_into("<H",rect,at,value)
        for at,value in ((0x37c,nominal),(0x380,pos),(0x384,carry),(0x388,scale),(0x38c,scale)):
            pack_into("<f",rect,at,value)
        expected=bytearray(rect)
        model(expected,entry,case)
        cpu.mem_write(OBJ,bytes(rect))
        cpu.mem_write(STACK,b"\xa5"*4096)
        regs=[OBJ,0x1a2b3c4d,0xdeadbeef,0x11223344]+[0xcafe0000+i for i in range(4,13)]
        for reg,value in zip(REG,regs):
            cpu.reg_write(reg,value)
        cpu.reg_write(arm.UC_ARM_REG_D8,0x123456789abcdef0)
        cpu.reg_write(arm.UC_ARM_REG_FPSCR,0)
        cpu.reg_write(arm.UC_ARM_REG_SP,SP)
        cpu.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        pcs.clear()
        cpu.emu_start(entry|1,0,count=2000)
        result=bytes(cpu.mem_read(OBJ,4096))
        assert result==expected,(hex(entry),case,[(hex(i),a,b) for i,(a,b) in enumerate(zip(result,expected)) if a!=b])
        assert pcs[-1]==RETURN and pcs[-2]==(0x636c7f9c if entry==RESIZE else 0x636c81ca)
        assert all(pcs.count(pc)==1 for pc in (0x636b471c,0x63c66c38,0x63c6fcee,0x636b4704))
        assert pcs.count(0x63c66e0a)==int(entry==RESIZE)
        assert cpu.mem_read(SP-(36 if entry==RESIZE else 20),4)==pack("<I",0x644e9eb8)
        assert cpu.reg_read(REG[0])==SP-(36 if entry==RESIZE else 20)
        assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
        assert cpu.reg_read(arm.UC_ARM_REG_D8)==0x123456789abcdef0
        assert [cpu.reg_read(r) for r in REG[4:12]]==regs[4:12]
        key=f"{entry:#x}/{path}"
        counts[key]=counts.get(key,0)+1
        transcript.update(repr((entry,case,pcs)).encode())
        transcript.update(result)
    return dict(image=SHA,cases=counts,transcript_sha256=transcript.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check indexed resize owners, stock class table and original geometry callees."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,RESIZE,ROTATE,SHA,TABLE_SLOT,stock

ROWS={
    RESIZE:(470,0x644ea278,0x6451fb28,0x63ece25e,b"23ModuleSplitDecodeResize",0x644ea298),
    ROTATE:(496,0x644ea2a8,0x6451fb34,0x63ece278,b"29ModuleSplitDecodeResizeRotate",0x644ea2c8),
}
CALLS={0x636c7de8:0x636b471c,0x636c7dfc:0x63c66c38,0x636c7f40:0x63c6fcee,
       0x636c7f72:0x63c66e0a,0x636c7f92:0x636b4704,0x636c7ff2:0x636b471c,
       0x636c8006:0x63c66c38,0x636c8190:0x63c6fcee,0x636c81c6:0x636b4704}


def verify(path,index,refs):
    image=stock(path)
    word=lambda p: unpack_from("<I",image,p-BASE)[0]
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for pc,target in CALLS.items():
        i,=dec.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    assert word(TABLE_SLOT)==0x644e9eb0
    for pc,a,b in ((0x636b470c,0x636b4714,0x636b4718),(0x636b4724,0x636b472c,0x636b4730)):
        assert (pc+word(a)+word(b))&0xffffffff==TABLE_SLOT
    assert all(word(a)==0x45800000 for a in (0x636c7fa8,0x636c81d8))
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,header,typ,name,text,slot) in ROWS.items():
            assert [word(p) for p in (header,header+4,typ+4,slot)]==[0,typ,name,va|1]
            assert image[name-BASE:name-BASE+len(text)+1]==text+b"\0"
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[(size,"code","prologue")]
            assert not db.execute("select site_va from call_edge where callee_va=?",(va,)).fetchall()
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            blob=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0) not in ROWS for r in map(json.loads,blob.splitlines()))
        check=subprocess.run(["git","grep","-ilE","636c7ddc|636c7fec",ref,"--","docs/evidence","docs/map","docs/avcam-map"],
                             capture_output=True,text=True)
        assert check.returncode==1 and not check.stdout and not check.stderr,(ref,check.stdout,check.stderr)
    print(json.dumps(dict(image=SHA,refs=refs,shard="S9R",rows={hex(a):r[0] for a,r in ROWS.items()})))


if __name__=="__main__":
    verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ("75337506","a3016969"))
```
