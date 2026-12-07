# E2341 — YC CNR square-root coefficient scaling

The packaged ILCE-6400 v2.00 image contains the S9R function
`0x6397c444`, with a 354-byte corrected index extent. Its original
code returns at the POP at `0x6397c56e`. The membership check resolves
four incoming BL instructions. One, at `0x63977ad0`, belongs to the
`YC: CalcCnr` owner `0x63977750` established in
[E1988](1988-avcam-chroma-gain-and-capture-interpolation.md).
That owner's separate BL at `0x63977c46` calls the already-credited
`0x639753cc`. This record adds one `UNMAPPED → SPEC_READY` row.

## Local contract

The two output pointers arrive in r0 and r1. The caller loads the
first scale factor `a` as a word from r4+0x10 and the second factor
`b` as a halfword from r4+0x16. The child converts both register
operands as unsigned words. The verified shape bounds `b` to the
caller's unsigned halfword range. The child reads unsigned
halfwords `x` and `y` at incoming SP and SP+4. The joined window at
`0x63977abe` supplies `x` in r2 and obtains `y` from r6+0xe. It
writes its two stack arguments and forms the output addresses at
r7+0x18 and r7+0x1e.

The original PIC calculation resolves slot `0x645a8eb8`. Its stock word
points to `0x64336658`, and byte +0x10bd of that calibration record
supplies unsigned `g`. The harness preserves the original slot word
and independently fills only the used calibration byte in private
memory. The producer of that byte and the code preceding the chosen
caller window are outside this measurement.

Let F denote round-to-nearest binary32. The first radicand is
`F(F(F(112896 + F(8*g*x)) + F(9*y)) / (786432 + 8192*g))`.
The integer denominator is exactly representable in binary32 across the
byte range. The second radicand is
`F(F(C + F(F(x*x)*2**-20)) + F(F(y*y)*D))`, where
`C = F(0.107666)` and `D = F(3.352760913344355e-08)`.
The membership check binds both constants to the original literal
words. For each radicand take the binary64 square root, multiply in
binary64 by the factor after converting it through binary32, then
narrow the product to binary32. The original chooses the cap for a
product strictly greater than the cap, otherwise converts by
truncating towards zero. It writes the first result as a word with
cap 131071, then the second as a halfword with cap 4095. It restores
the stack and the preserved GP and VFP registers used by the method,
and r0 still contains the first output pointer.

The verified arithmetic covers finite nonnegative radicands on the
caller-width ranges described above, private aligned stack, and
separate aligned inputs and outputs. The ordinary routes return
without reaching the out-of-contract square-root fallback. The
caller window stops at `0x63977ad4` immediately after its original BL
returns. No later caller branch or calibration-state production is
part of this grade.

## Reproduction

Use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the
corrected 58,144-row index from the repository root. Both independent
stock extractions are 16,674,456 bytes at base `0x635c6000` with
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Membership defaults to `edd7be1f` and `ac37ca11`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Each extraction gives 422 direct returns and 422 joined caller windows
in each of two passes. The traced pass checks exact write addresses,
widths, values and order. The second pass uses no memory callbacks
and repeats the case digest, destination canary and register checks.
Neither pass changes CPSR. Cases include zero operands, high-bit
halfwords and word factors, independent nonzero lane values, exact
unclipped equality at both caps and adjacent clipping-boundary cases.
Per pass, counting both entry routes, 354 first-lane cases and 672
second-lane cases exceed their caps. Two results in each lane equal
its cap without exceeding it.

Twin receipt SHA-256
`33a2dd9e2e34ccbc679481ca01fbc3683bc8c5a62810757ff9ba086ce391c627`.

### verify.py

```python
"""Replay the original YC two-lane square-root scaling routine."""
import hashlib
import json
import math
from pathlib import Path
import random
import struct
import sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_D8, UC_ARM_REG_D9,
    UC_ARM_REG_FPEXC, UC_ARM_REG_FPSCR)

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, END = 0x6397c444, 0x6397c572
CALLER, JOIN = 0x63977abe, 0x63977ad4
DATA, STACK, STOP = 0x20000000, 0x20100000, 0x20200000
SP = STACK + 0x800
OUT, ANCHOR, IN = DATA+0x100, 0x64336658, DATA+0x200
COEFF = DATA+0x300
CAPS = 131071,4095
CAL = (0x6397c468 + 12737916 + 27860) & 0xffffffff

def stock(path):
    image = Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image

def f32(value):
    return struct.unpack("<f",struct.pack("<f",value))[0]

def oracle(g,x,y,a,b):
    first = f32(f32(f32(112896 + f32(8*g*x)) + f32(9*y)) / (786432+8192*g))
    sq_x,sq_y = f32(x*x),f32(y*y)
    second = f32(f32(f32(0.107666) + f32(sq_x * 2**-20)) +
                 f32(sq_y * f32(3.352760913344355e-08)))
    result = tuple(f32(math.sqrt(r)*f32(s)) for r,s in ((first,a),(second,b)))
    return tuple(min(cap,int(value)) for cap,value in zip(CAPS,result)),tuple(value>cap for cap,value in zip(CAPS,result))

def pack(fmt,*values):
    return struct.pack("<"+fmt,*values)

def run(image):
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    # Only the body and the proven joining instruction window are executable.
    for addr in (ENTRY,CALLER):
        page=addr&~0xfff
        uc.mem_map(page,0x1000,UC_PROT_READ|UC_PROT_EXEC)
        uc.mem_write(page,image[page-BASE:page-BASE+0x1000])
    for addr,size in ((DATA,0x1000),(STACK,0x1000),((ANCHOR+0x10bd)&~0xfff,0x1000)):
        uc.mem_map(addr,size,UC_PROT_READ|UC_PROT_WRITE)
    page=CAL&~0xfff
    uc.mem_map(page,0x1000,UC_PROT_READ)
    uc.mem_write(page,image[page-BASE:page-BASE+0x1000])
    assert bytes(uc.mem_read(CAL,4))==pack("I",ANCHOR)
    writes=[]
    joined=False
    entry_hits=[]

    def code(u,pc,size,_):
        assert (ENTRY<=pc and pc+size<=END) or (joined and CALLER<=pc and pc+size<=JOIN),hex(pc)
        assert pc not in (0x6397c4c2,0x6397c510),hex(pc)
        if pc==ENTRY:
            entry_hits.append(tuple(u.reg_read(reg) for reg in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)))

    def mem_write(u,access,addr,size,value,_):
        pc=u.reg_read(UC_ARM_REG_PC)
        assert (SP-40<=addr and addr+size<=SP) or (
            joined and SP<=addr and addr+size<=SP+8) or (
            OUT<=addr and addr+size<=OUT+0x30),(hex(pc),hex(addr),size)
        if OUT<=addr<OUT+0x30:
            writes.append((pc,addr,size,value))

    uc.hook_add(UC_HOOK_CODE,code)
    uc.reg_write(UC_ARM_REG_FPEXC,0x40000000)
    rng=random.Random(2341)
    ordinary=[(g,x,y,a,b) for g in (0,1,128,255)
              for x,y in ((0,0),(1,2),(32767,32768),(32768,32767),(65535,65535),(65535,0),(0,65535))
              for a,b in ((0,0),(1,1),(300,800),(100000,65535),(0xffffffff,32768))]
    ordinary += [(rng.randrange(256),rng.randrange(65536),rng.randrange(65536),
                  rng.randrange(100000),rng.randrange(65536)) for _ in range(256)]
    # Choose coefficients on both sides of each cap near ordinary axis-aligned coordinates.
    for g,x,y in ((0,0,0),(255,1234,50),(48,500,300)):
        for axis in (0,1):
            lo,hi=0,400000
            while hi-lo>1:
                m=(lo+hi)//2
                factors=(m,200) if axis==0 else (200,m)
                if oracle(g,x,y,*factors)[1][axis]:
                    hi=m
                else:
                    lo=m
            above=hi
            ordinary.extend((g,x,y,i,200) if axis==0 else (g,x,y,200,i)
                            for i in range(max(1,above-2),above+2))
    ordinary.extend(((0,0,89,344717,1),(0,0,99,1,12461)))
    assert oracle(*ordinary[-2])==( (131071,0),(False,False))
    assert oracle(*ordinary[-1])==( (0,4095),(False,False))
    result=dict()
    all_digest=[]
    for trace in (True,False):
        mh=uc.hook_add(UC_HOOK_MEM_WRITE,mem_write) if trace else None
        summary=dict(direct=0,joined=0,saturated=[0,0],at_cap=[0,0])
        digest=hashlib.sha256()
        for i,(g,x,y,a,b) in enumerate(ordinary):
            for joined in (False,True):
                writes.clear()
                entry_hits.clear()
                uc.mem_write(ANCHOR+0x10bd,pack("B",g))
                out_bytes=bytes([0xa5])*0x40
                uc.mem_write(OUT,out_bytes)
                stack_bytes=bytes([0x6d])*0x80
                stack_bytes=stack_bytes[:0x40]+pack("II",x|0xbeef0000,y|0xcafe0000)+stack_bytes[0x48:]
                uc.mem_write(SP-0x40,stack_bytes)
                uc.mem_write(IN+0xe,pack("H",y))
                uc.mem_write(COEFF+0x10,pack("IH",a,0xfedc))
                uc.mem_write(COEFF+0x16,pack("H",b))
                expected,sat=oracle(g,x,y,a,b)
                dest0,dest1=(OUT+0x18,OUT+0x1e) if joined else (OUT+4*(i%3),OUT+0x22+2*(i%3))
                regs={UC_ARM_REG_R0:dest0,UC_ARM_REG_R1:dest1,UC_ARM_REG_R2:a,
                      UC_ARM_REG_R3:b,UC_ARM_REG_R4:COEFF,UC_ARM_REG_R5:0x12345678,
                      UC_ARM_REG_R6:IN,UC_ARM_REG_R7:OUT,UC_ARM_REG_R8:0x88776655,
                      UC_ARM_REG_SP:SP,UC_ARM_REG_LR:STOP|1,UC_ARM_REG_D8:0x123456789abcdef0,
                      UC_ARM_REG_D9:0x0fedcba987654321,UC_ARM_REG_FPSCR:0}
                if joined:
                    regs[UC_ARM_REG_R2]=x
                for reg,value in regs.items():
                    uc.reg_write(reg,value)
                stop=JOIN if joined else STOP
                uc.emu_start((CALLER if joined else ENTRY)|1,stop,count=250)
                assert uc.reg_read(UC_ARM_REG_PC)==stop
                assert uc.reg_read(UC_ARM_REG_R0)==dest0
                assert entry_hits==[(dest0,dest1,a,b)]
                for reg in (UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7,UC_ARM_REG_R8,
                            UC_ARM_REG_SP,UC_ARM_REG_D8,UC_ARM_REG_D9):
                    assert uc.reg_read(reg)==regs[reg]
                assert bytes(uc.mem_read(SP-0x40,24))==stack_bytes[:24]
                assert bytes(uc.mem_read(SP,0x40))==(pack("II",x,y)+stack_bytes[0x48:] if joined else stack_bytes[0x40:])
                want=bytearray(out_bytes)
                struct.pack_into("<I",want,dest0-OUT,expected[0])
                struct.pack_into("<H",want,dest1-OUT,expected[1])
                actual=bytes(uc.mem_read(OUT,len(want)))
                assert actual==want,(g,x,y,a,b,expected,actual.hex(),joined,trace)
                if trace:
                    assert writes==[(0x6397c554,dest0,4,expected[0]),
                                    (0x6397c55c if sat[1] else 0x6397c568,dest1,2,expected[1])],writes
                summary["joined" if joined else "direct"]+=1
                for j,cap in enumerate(CAPS):
                    summary["saturated"][j]+=sat[j]
                    summary["at_cap"][j]+=expected[j]==cap and not sat[j]
                digest.update(pack("IIIIIII?",g,x,y,a,b,*expected,joined))
        if trace:
            uc.hook_del(mh)
        all_digest.append(digest.hexdigest())
        if result:
            assert summary==result
        result=summary
    assert len(set(all_digest))==1
    return dict(image_sha256=SHA,case_sequence_sha256=all_digest[0],
                observed_cases_per_pass=result,passes=["traced writes","no memory callbacks"],entry=hex(ENTRY))

if __name__=="__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    print(json.dumps(run(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check original caller attribution, numerical constants, and exclusive row ownership."""
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,ENTRY,ANCHOR,CAL,f32,stock

REFS=("edd7be1f","ac37ca11")
INCOMING=((0x63977638,0x63977320,"bl"),(0x63977ad0,0x63977750,"bl"),
          (0x6397b27e,0x6397aef8,"bl"),(0x6397b6a2,0x6397aef8,"bl"))
OLD="docs/evidence/1988-avcam-chroma-gain-and-capture-interpolation.md"

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic,i.op_str
    def word(pc):
        return struct.unpack_from("<I",image,pc-BASE)[0]
    for site,_,_ in INCOMING:
        assert op(site)==("bl",f"#{ENTRY:#x}")
    assert op(0x63977c46)==("bl","#0x639753cc")
    assert image[0x63f25145-BASE:].split(b"\0",1)[0].startswith(b"YC: CalcCnr: ApiIdx = 0x%x")
    assert op(0x63977abe)==("add.w","r0, r7, #0x18")
    assert op(0x63977ac2)==("ldrh","r3, [r4, #0x16]")
    assert op(0x63977ac4)==("add.w","r1, r7, #0x1e")
    assert op(0x63977ac8)==("str","r2, [sp]")
    assert op(0x63977aca)==("ldrh","r2, [r6, #0xe]")
    assert op(0x63977acc)==("str","r2, [sp, #4]")
    assert op(0x63977ace)==("ldr","r2, [r4, #0x10]")
    assert op(0x6397c454)==("ldr","r4, [pc, #0x140]")
    assert op(0x6397c462)==("ldr","r2, [pc, #0x138]")
    assert op(0x6397c464)==("add","r4, pc")
    assert op(0x6397c470)==("ldrb.w","r2, [r2, #0x3d]")
    assert (0x6397c468+word(0x6397c598)+word(0x6397c59c))&0xffffffff==CAL
    assert word(CAL)==ANCHOR
    literals=(112896.,8192.,786432.,2**-20,f32(0.107666),f32(3.352760913344355e-08),131071.,4095.)
    assert struct.unpack_from("<8fI",image,0x6397c574-BASE)==(*literals,131071)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(s),s).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchone()==(354,"code","prologue")
        assert tuple(db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(ENTRY,)))==INCOMING
    for ref in refs:
        prior=git("show",f"{ref}:{OLD}")
        assert "YC CalcCnr owner 0x63977750, BL 0x63977c46" in prior
        for ledger in ("leaf-functions","setting-functions"):
            for line in git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines():
                assert int(str(json.loads(line)["va"]),0)!=ENTRY
        scan=subprocess.run(("git","grep","-in","6397c444",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"),
                            capture_output=True,text=True)
        assert scan.returncode==1 and not scan.stdout and not scan.stderr
    return dict(image=SHA,shard="S9R",va=hex(ENTRY),index_size=354,incoming=[hex(row[0]) for row in INCOMING],refs=list(refs))

if __name__=="__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
