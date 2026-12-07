# E2336 — Capture-exposure logarithmic corrections

Three exact S9R entries combine the E1893 stock logarithm lookup with
local capture-exposure arithmetic. The two correction paths meet in
E1992's capture-exposure owner at `0x63b8278c`. The third goes from the
other E1992 owner at `0x63b8a3e4` through original BL `0x63b8abe2` into
`0x63b88bbc`, whose BL `0x63b88fd0` reaches the reciprocal publisher.
The next instruction compares its returned word against r7.

| Exact entry | Indexed bytes | Native effect |
|---:|---:|---|
| `0x63db9788` | 60 | Record-based logarithmic correction |
| `0x63db97c4` | 36 | Scalar multiply-add logarithmic correction |
| `0x63b87794` | 148 | Piecewise reciprocal and biased logarithm halfwords |

All three rows advance `UNMAPPED → SPEC_READY` for the admitted
local numerical records. Both logarithm table modes are tested.
Input and calibration pages are prepared privately at their stock
resolved addresses. Their producers, calibration units and physical
effect remain outside the numerical contract.

## Stock logarithm and two corrections

Let U32 and U16 retain the low 32 or 16 bits, respectively. The oracle
for L(v) takes v as a u32, substitutes one for zero, and finds the
highest set bit k using integer bit length. It shifts v to set
bit 31 and uses normalized bits 30 through 23 to select a byte from
the original table. The entry returns 256×k plus that table byte.
The mode byte at `0x6441ca68` selects the table at `0x63f7ab7b`
when zero and `0x63f7aa5e` otherwise. E1893 pins the same data and
the bias `B(v) = U16(6400 + L(500000) − L(v))`.

Both original corrections return zero at unsigned exposure code 5607
or below. In the greater branch they form v as follows:

- The record form takes the code from u16[+0x226]. It forms the low
  word of `u32[+0xc] × (u32[+0x220] + u32[+0x104]) −
  u32[+0x40] × u16[+0x126]`.
- The scalar form takes the code in r0 and uses the low word of
  `r1 × r2 + r3`.

They return the sign-extended low halfword of `max(0, B(v) − code)`.
The source records are unchanged. Through the original caller window
`0x63b82a62..0x63b82a86`, the byte at context +0xbf7 selects the record
BL `0x63b82a7e` when zero or the scalar BL `0x63b82a76` otherwise.
The scalar path reads a halfword code from +0x1f0 and the multiplier,
scale and offset words from +0x1ec, +0x40 and +0x20c. The replay checks
that the original continuation subtracts the returned correction
from the existing r9 word.

## Reciprocal publication

The third entry reads ordered knot bytes from calibration +0x428 and
+0x429, scales them by 16 and scales the two ordinates at +0x42a and
+0x42b by eight. A nonzero u16 at the original input-override address
replaces r0. Below the first knot the routine selects the first ordinate.
At or above the second knot it selects the second ordinate. Between the
knots it applies the original signed linear interpolation, truncating the
division toward zero. Coincident knots skip interpolation. A nonzero
u16 at the second override address replaces the intermediate ordinate y.

For y below 4096, the original first halfword is
`U16(floor(1048576 / (4096 − y)))`. At or above 4096 it is 256.
The second halfword is `U16(L(first) − 2048)` and is also returned
zero-extended in r0. The stores occur in that order at the two
private output halfwords behind stock slot `0x645ac434`. The tests cover
increasing and decreasing ordinates, both overrides, equal knots,
the 4095/4096 edge and reciprocal narrowing to zero.

Each extraction gives 2,496 direct native returns and 720 separate
original-caller windows. The direct runs comprise 240 record corrections,
240 scalar corrections and 2,016 reciprocal publications. The oracle
checks the original arithmetic call operands, exact ROM byte addresses,
write order, preserved input bytes, stack guards and restored registers
at the respective native return or caller stop. The memberships account
for all eight incoming and seven outgoing direct calls for the three
exact rows. E1893 owns the bias child and E2308 owns a distinct
capture-exposure quotient. No helper or caller credit is duplicated.

## Reproduction

Use assertion-enabled Python, Unicorn 2.1.4 and Capstone 5.0.7 from the
repository root. The two independently extracted packaged ILCE-6400
v2.00 ORIL images are 16,674,456 bytes at base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Membership checks the corrected 58,144-row index and pinned refs
`edd7be1f`, `32996725` and `4b502d9e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both receipts have SHA-256
`f8447a2a0df61d516a9a3d53da6255c35261e4f49989ce94775c63413093293b`.

### verify.py

```python
"""Replay the original still-capture exposure logarithm corrections."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into,unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
A,B,C=0x63db9788,0x63db97c4,0x63b87794
CALLER,BOUNDARY=0x63b82a62,0x63b82a86
GATE,BIAS,LOG,INTERP,DIV=0x63db971a,0x63b4d088,0x63b4cfa0,0x63db52be,0x635d9da0
MODE,PAR,INPUT,INTERMEDIATE,OUT=0x6441ca68,0x64333ef8,0x6443e41e,0x6443e3ca,0x6416fefc
SLOTS={0x645a4798:MODE,0x645a2554:PAR,0x645aa4b8:INPUT,0x645a4f30:INTERMEDIATE,
       0x645ac434:OUT-0x1bb4}
ROM=(0x63f7ab7b,0x63f7aa5e)
MASK=0xffffffff
STACK,RECORD,RET=0x23360000,0x23361000,0x23362000
SP=STACK+2048
CONTROL=STACK+0x3000
CODE=((A,0x63db97e8),(C,0x63b87814),(GATE,0x63db9728),
      (LOG,0x63b4cfd8),(BIAS,0x63b4d0a4),(INTERP,0x63db52da),
      (0x635d9b28,0x635da034),(CALLER,BOUNDARY))
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    for slot,target in SLOTS.items():
        assert unpack_from("<I",image,slot-BASE)[0]==target
    assert unpack_from("<I",image,0x63b4d0a4-BASE)[0]==500000
    return image

def signed(n,bits):
    return (n+(1<<(bits-1)))%(1<<bits)-(1<<(bits-1))

def trunc(n,d):
    assert d>0
    return (abs(n)//d)*(-1 if n<0 else 1)

def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    executable={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    rom_pages={p&~4095 for p in (*ROM,*SLOTS)}
    for p in executable|rom_pages:
        vm.mem_map(p,4096,5 if p in executable else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in {p&~4095 for p in (MODE,PAR+0x428,INPUT,INTERMEDIATE,OUT,STACK,RECORD,CONTROL)}:
        vm.mem_map(p,4096,3 if p in (STACK,OUT&~4095) else 1)
    calls=[];writes=[];lookups=[]
    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc==INTERP:
            guest_sp=cpu.reg_read(arm.UC_ARM_REG_SP)
            upper=unpack_from("<I",cpu.mem_read(guest_sp,4))[0]
            calls.append((pc,*(cpu.reg_read(r) for r in R[:4]),upper))
        elif pc==DIV:
            calls.append((pc,cpu.reg_read(R[0]),cpu.reg_read(R[1])))
        elif pc in (GATE,BIAS,LOG):
            calls.append((pc,cpu.reg_read(R[0])))
    def access(cpu,kind,p,n,v,_):
        if SP-192<=p<p+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert (p,n) in ((OUT,2),(OUT+2,2))
            writes.append((p,n,v&65535))
            return
        for t in ROM:
            if t<=p<t+256:
                assert n==1
                lookups.append(p)
                return
        assert any(a<=p<p+n<=b for a,b in (
            (RECORD,RECORD+0x228),(CONTROL+0xbf7,CONTROL+0xbf8),(MODE,MODE+1),(PAR+0x428,PAR+0x42c),
            (INPUT,INPUT+2),(INTERMEDIATE,INTERMEDIATE+2),(0x63b87814,0x63b87828),
            (0x63b4cfd8,0x63b4cfe8),(0x63b4d0a4,0x63b4d0a8),
            *((s,s+4) for s in SLOTS))), (hex(p),n)
    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    counts=dict(record=0,scalar=0,reciprocal=0,threshold_zero=0,correction_zero=0,
                interpolated=0,reciprocal_fallback=0,caller_windows=0)
    corpus=sha256()

    def log(v,mode,reads):
        v=v&MASK or 1
        k=v.bit_length()-1
        cell=(v<<(31-k)>>23)&255
        addr=ROM[mode]+cell
        reads.append(addr)
        return 256*k+image[addr-BASE]
    def run(entry,args,mode,record,expected,want_calls,want_reads,want_writes,selector=None):
        vm.mem_write(RECORD,record)
        vm.mem_write(MODE,bytes([mode]))
        vm.mem_write(STACK,b"\xc1"*4096)
        output=bytearray([0x7f])*4096
        vm.mem_write(OUT&~4095,bytes(output))
        seed=args+[0x23361200+i for i in range(len(args),13)]
        if selector is not None:
            vm.mem_write(CONTROL+0xbf7,bytes([selector]))
            seed[5],seed[6],seed[9]=RECORD,CONTROL,12345
        for r,v in zip(R,seed,strict=True):vm.reg_write(r,v&MASK)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear();writes.clear();lookups.clear()
        stop=RET if selector is None else BOUNDARY
        vm.emu_start(entry|1,stop,count=1024)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        if selector is not None:
            seed[9]=(seed[9]-expected)&MASK
        assert vm.reg_read(R[0])==expected&MASK and [vm.reg_read(r) for r in R[4:12]]==seed[4:12]
        assert calls==want_calls,(calls,want_calls)
        assert lookups==want_reads and writes==want_writes
        for at,size,v in want_writes:pack_into("<H",output,at-(OUT&~4095),v)
        assert vm.mem_read(OUT&~4095,4096)==output and vm.mem_read(RECORD,len(record))==record
        assert vm.mem_read(STACK,2048-192)==b"\xc1"*(2048-192)
        assert vm.mem_read(SP,2048)==b"\xc1"*2048
        corpus.update(repr((entry,args,mode,selector,calls,lookups,writes,expected)).encode())

    for entry,mode,code,case in product((A,B),(0,1),(1,4096,5606,5607,5608,5609,6144,8191,12288,65535),range(12)):
        raw=bytearray([0x7e])*4096
        stride,divisor,gain,ceiling,meter=((1,1,1,0,1),(8,5,250,200,12),
           (3,31,64000,1300,21),(65535,7,65535,0x7fffffff,41),
           (0x80000001,95,64,521,23),(3,17,7,0xffffffff,53),
           (2,8,19,901,2),(1,1,37,37,0),(1,1,39,38,0),
           (1,1,1024,0,0),(2,9,500000,0,0),(7,3,2,1,7))[case]
        pack_into("<I",raw,0xc,stride)
        pack_into("<I",raw,0x40,divisor)
        pack_into("<I",raw,0x104,ceiling)
        pack_into("<H",raw,0x126,meter)
        pack_into("<I",raw,0x220,gain)
        pack_into("<H",raw,0x226,code)
        pack_into("<I",raw,0x1ec,stride)
        pack_into("<H",raw,0x1f0,code)
        pack_into("<I",raw,0x20c,gain)
        val=(stride*(gain+ceiling)-divisor*meter)&MASK if entry==A else (stride*divisor+gain)&MASK
        reads=[]
        call=[(GATE,code)]
        result=0
        if code>5607:
            call.extend(((BIAS,val),(LOG,500000),(LOG,val)))
            bias=(6400+log(500000,mode,reads)-log(val,mode,reads))&65535
            result=signed(max(0,bias-code),16)
            counts["correction_zero"]+=result==0
        else:
            counts["threshold_zero"]+=1
        run(entry,[RECORD] if entry==A else [code,stride,divisor,gain],
            mode,bytes(raw),result,call,reads,[])
        counts["record" if entry==A else "scalar"]+=1
        for selector in ((0,) if entry==A else (1,255)):
            run(CALLER,[],mode,bytes(raw),result,call,reads,[],selector)
            counts["caller_windows"]+=1

    for mode,knots,measured,override,late in product((0,1),
            ((5,11,20,90),(5,11,90,20),(5,5,41,83),(0,255,0,255)),
            (0,79,80,81,108,175,176,177,4079,4080,4096,65535),
            (0,112,2048),(0,8,2048,4095,4096,4097,65535)):
        x0,x1,y0,y1=knots
        vm.mem_write(PAR+0x428,bytes((x0,x1,y0,y1)))
        for p,v in ((INPUT,override),(INTERMEDIATE,late)):
            vm.mem_write(p,v.to_bytes(2,"little"))
        key=override or measured
        x0*=16;x1*=16;y0*=8;y1*=8
        expected=[]
        if key<x0:
            y=y0
        elif key>=x1:
            y=y1
        else:
            expected.extend(((INTERP,key,x0,y0,x1,y1),(DIV,((key-x0)*(y1-y0))&MASK,x1-x0)))
            y=(y0+trunc((key-x0)*(y1-y0),x1-x0))&65535
            counts["interpolated"]+=1
        y=late or y
        if y<4096:
            expected.append((DIV,1<<20,4096-y))
            reciprocal=((1<<20)//(4096-y))&65535
        else:
            reciprocal=256
            counts["reciprocal_fallback"]+=1
        expected.append((LOG,reciprocal))
        reads=[]
        result=(log(reciprocal,mode,reads)-2048)&65535
        run(C,[measured],mode,bytes([0x7e])*4096,result,expected,reads,
            [(OUT,2,reciprocal),(OUT+2,2,result)])
        counts["reciprocal"]+=1
    assert all(counts.values())
    return dict(image=SHA,counts=counts,trace_sha256=corpus.hexdigest())

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify raw-capture exposure origins, stock slots and prior history."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,A,B,C,GATE,BIAS,LOG,INTERP,DIV,SLOTS,SHA,stock

REFS=("edd7be1f","32996725","4b502d9e")
ROWS={A:60,B:36,C:148}
INCOMING={
    A:((0x63b82a7e,0x63b8278c),(0x63b8a95e,0x63b8a3e4)),
    B:((0x63b829b8,0x63b8278c),(0x63b82a76,0x63b8278c),(0x63b84b62,0x63b848e8),
       (0x63b84d16,0x63b848e8),(0x63b8a7c8,0x63b8a3e4)),
    C:((0x63b88fd0,0x63b88bbc),),
}
OUTGOING={
    A:((0x63db9794,GATE),(0x63db97b0,BIAS)),
    B:((0x63db97ce,GATE),(0x63db97d8,BIAS)),
    C:((0x63b877cc,INTERP),(0x63b877f0,DIV),(0x63b87806,LOG)),
}
ANCHOR="docs/evidence/1992-avcam-capture-metadata-and-exposure-reference-fields.md"

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]
    for entry,edges in INCOMING.items():
        for site,_ in edges:
            assert op(site)==("bl",f"#{entry:#x}")
    for edges in OUTGOING.values():
        for site,target in edges:
            assert op(site)==("bl",f"#{target:#x}")
    assert op(0x63b8abe2)==("bl","#0x63b88bbc")
    assert op(0x63b82a68)==("ldrh.w","r0, [r5, #0x1f0]")
    assert op(0x63b82a7c)==("mov","r0, r5")
    assert op(0x63b82a82)==("rsb","sb, r0, sb")
    assert op(0x63b88fd4)==("cmp","r7, r0")
    assert op(0x63b8779a)==("add","r4, pc")
    got=(word(0x63b87814)+0x63b8779e)&0xffffffff
    assert {((got+word(p))&0xffffffff) for p in
            (0x63b87818,0x63b8781c,0x63b87820,0x63b87824)}==SLOTS.keys()-{0x645a4798}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(s),s)
        for entry,extent in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchone()==(extent,"code","prologue")
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(entry,)).fetchall()==[
                (site,owner,"bl") for site,owner in INCOMING[entry]]
            assert db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(entry,)).fetchall()==[
                (site,target,"bl") for site,target in OUTGOING[entry]]
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=0x63b8abe2").fetchone()==(
            0x63b8a3e4,0x63b88bbc,"bl")
        assert db.execute("select count(*) from function where va in (?,?,?)",(GATE,LOG,INTERP)).fetchone()==(0,)
        name=db.execute("select text from string_ref join string on va=string_va where function_va=? and site_va=?",
                        (0x63b8278c,0x63b82938)).fetchone()
        assert name is not None and name[0].startswith("FW: EC::CapISO ")
    for ref in refs:
        doc=git("show",f"{ref}:{ANCHOR}")
        assert "(0x63b829ec,0x63b8278c,0x63db892e)" in doc
        assert "(0x63b8a88a,0x63b8a3e4,0x63db892e)" in doc
        for ledger in ("leaf-functions","setting-functions"):
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in
                       git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines())
        result=subprocess.run(("git","grep","-ilE","63db9788|63db97c4|63b87794",ref,"--",
                               "docs/evidence","docs/avcam-map","docs/map/sources"),capture_output=True,text=True)
        assert result.returncode==1 and not result.stdout and not result.stderr
    return dict(image=SHA,rows={hex(a):n for a,n in ROWS.items()},incoming=8,outgoing=7,refs=list(refs))

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
