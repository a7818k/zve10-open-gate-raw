# E2339 — YC gain scaling and narrowed coefficient publication

The packaged ILCE-6400 v2.00 image has one exact 128-byte S9R row at
`0x6397534c`. Its original caller executes BL `0x639768fc` in
`0x63976580`. Original BL `0x63977fac` in the stock
`YC: CAMNRSTL::job_YC_CalcParam` owner reaches that caller. The same
owner calls the E1988 CalcCnr owner at `0x63977fc2`. That separate
owner calls the calibrated sibling.
The membership check verifies these branch instructions and the
original PC-relative source name. The separately credited E1988
calibrated sibling `0x639753cc` retains its grade.

## Indexed gain helper

Both modes of the replay use the stock calibration pointer slot
`0x645a8eb8`, which resolves `0x64336658`. The verifier supplies
independent private unsigned byte gains at calibration +0x14a0 and
+0x14a1. It leaves the stock pointer and instructions intact.

The first gain g scales unsigned words in r1 and r2. For each word
`v`, compute `min(131071, ((v × g) mod 2³²) >> 4)`.
The original writes those two words at destination +4 and +8.
The second gain h scales the unsigned halfword operands supplied
through r3 and the low halfword at incoming SP. In that order it
writes `min(4095, (v × h) >> 4)` as halfwords at +0xe and +0xc.
The destination pointer remains in r0 on return. The verified
value domain reflects the original in-place caller, which reads
word fields +4/+8 and halfword fields +0xc/+0xe. The original caller
window enters at `0x639768f0`, executes the original BL and stops
at `0x63976900`, before the next branch.

Each extraction gives 784 direct returns and 784 caller windows.
The direct corpus records 266 word-product wraps, 630 word caps
and 560 halfword caps. Tests distinguish gain zero, unity (16),
gain bytes on both sides of unity, exact clipping boundaries
and varied full-width word inputs.

## Corroborating local gain routines

Two adjacent stock routines run from their genuine starts and
through their separate original in-place caller windows.

- At `0x6397547c`, nine row-major unsigned halfwords use three
  byte gains from calibration +0x14a3 through +0x14a5, one per column.
  Each result is `min(511, (sample × gain) >> 4)`. The nine
  consecutive stores start at destination +0x30. The original
  in-place window `0x63976fa0..0x63976faa` passes that same array
  as the source. This is a witness for the call instruction in a
  bounded window. The index's enclosing `0x63976f68` association
  carries no function provenance here.
- At `0x639754d4`, two signed halfwords use the same unsigned
  byte gain from calibration +0x14a6. Each product is divided by
  16 with truncation toward zero and clamped to **−2047 through
  +2047**. The lower bound is the original literal
  `0xfffff801`. The two stores are at destination +0x12/+0x14.
  The actual in-place window `0x63977e50..0x63977e5a` passes
  destination +0x12 as the source.

These corroborating cases add 64 direct matrix returns and 64
matrix windows, and 112 direct signed-pair returns and 112 pair
windows per extraction. Their genuine first instructions precede
the heuristic indexed pushes at `0x6397547e` and `0x639754da`.
They carry no denominator credit. E1988 mentions `0x6397547c` only
as the exclusive end of an original literal range.

The harness compares exact gain read order and destination store
order, call inputs, output bytes, preserved private data, stack guards
and restored registers. A second pass runs the complete corpus
without memory hooks and compares the outputs, register checks
and call operands. Neither pass changes CPSR. Image calibration
production and physical response are outside the proof. This adds
one S9R `UNMAPPED → SPEC_READY` row.

## Reproduction

Use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the
corrected 58,144-row index from the repository root. Both independent
stock extractions are 16,674,456 bytes, base `0x635c6000`, image
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The pinned membership refs are `edd7be1f` and `4b502d9e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Twin receipt SHA-256 `68af3f0b7fd477a410f45ab4bccd1a2b05d145344c575e7f0bfc942527e03d9b`.

### verify.py

```python
"""Check original YC gain scaling and narrowed record stores."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
MAIN,MATRIX,PAIR=0x6397534c,0x6397547c,0x639754d4
SLOT,CAL=0x645a8eb8,0x64336658
WINDOWS={MAIN:(0x639768f0,0x63976900),MATRIX:(0x63976fa0,0x63976faa),
         PAIR:(0x63977e50,0x63977e5a)}
CODE=((MAIN,0x639753bc),(MATRIX,0x639754ca),(PAIR,0x63975532),*WINDOWS.values())
DATA,SOURCE,STACK,RET=(0x23390000+4096*i for i in range(4))
SP=STACK+2048
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    def word(p):
        return unpack_from("<I",image,p-BASE)[0]
    for pc,p,q in ((0x63975352,0x639753c4,0x639753c8),
                   (0x63975480,0x639754cc,0x639754d0),
                   (0x639754d8,0x63975538,0x6397553c)):
        assert (pc+4+word(p)+word(q))&0xffffffff==SLOT
    assert word(SLOT)==CAL and word(0x63975534)==0xfffff801
    assert (word(0x639753bc),word(0x639753c0))==(0x1fffe,0x1ffff)
    return image

def verify(image, observe):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in pages|{SLOT&~4095}:
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    cal_page=(CAL+0x14a0)&~4095
    for p,perm in ((DATA,3),(SOURCE,1),(STACK,3),(cal_page,1)):
        vm.mem_map(p,4096,perm)
    writes=[]; gains=[]; calls=[]
    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc==entry:
            args=tuple(cpu.reg_read(r) for r in R[:(4 if entry==MAIN else 2)])
            if entry==MAIN:
                args+= (unpack_from("<H",cpu.mem_read(SP,2))[0],)
            calls.append(args)
    def access(cpu,kind,p,n,val,_):
        if kind==u.UC_MEM_WRITE:
            if SP-48<=p<p+n<=SP or (window and (p,n)==(SP,4)):
                return
            assert dst<=p<p+n<=dst+0x44
            writes.append((p-dst,n,val&((1<<(8*n))-1)))
        elif CAL+0x14a0<=p<p+n<=CAL+0x14a7:
            assert n==1
            gains.append(p-CAL)
        else:
            assert any(a<=p<p+n<=b for a,b in (
                (dst,dst+0x44),(SOURCE,SOURCE+0x20),(SP-48,SP+4),
                (SLOT,SLOT+4),(0x639753bc,0x639753cc),(0x639754cc,0x639754d4),
                (0x63975534,0x63975540)))
    vm.hook_add(u.UC_HOOK_CODE,step)
    if observe:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    digest=sha256()
    counts=dict(main_direct=0,main_window=0,matrix_direct=0,matrix_window=0,pair_direct=0,pair_window=0,
                word_wrapped=0,word_capped=0,half_capped=0,signed_low=0,signed_high=0)
    cases=((0,0,0,0),(1,63,1,63),(0x1fffe,0x1ffff,4094,4095),
           (0x20000,0x1ffff,4096,4095),(0xffffffff,0x80000001,65535,32769),
           (0x10000000,0x7fffffff,4095,4096),(0x80000,0x101,8192,25),
           (0x101,0x80000,25,8192))
    def run(args,body,source,expected,gain_reads,extra,call_args,initial_sp=None):
        vm.mem_write(DATA,bytes(body))
        vm.mem_write(SOURCE,bytes(source))
        vm.mem_write(STACK,b"\xae"*4096)
        if initial_sp is not None:
            vm.mem_write(SP,pack("<I",initial_sp))
        regs=args+[0x23390100+i for i in range(len(args),13)]
        regs[4]=regs[5]=dst
        for r,v in zip(R,regs,strict=True): vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        writes.clear();gains.clear();calls.clear()
        start,stop=WINDOWS[entry] if window else (entry,RET)
        vm.emu_start(start|1,stop,count=280)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==dst and [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        if observe:
            assert writes==expected and gains==gain_reads,(writes,expected,gains,gain_reads)
        assert calls==[call_args],(calls,call_args)
        for off,n,v in expected:
            body[dst-DATA+off:dst-DATA+off+n]=v.to_bytes(n,"little")
        assert vm.mem_read(DATA,4096)==body and vm.mem_read(SOURCE,4096)==source
        expected_stack=(pack("<I",extra) if entry==MAIN else b"\xae"*4)+b"\xae"*2044
        assert vm.mem_read(SP,2048)==expected_stack
        assert vm.mem_read(STACK,2048-48)==b"\xae"*(2048-48)
        digest.update(repr((entry,window,dst,expected,gain_reads,calls)).encode())

    for entry,window,placement in product((MAIN,MATRIX,PAIR),(False,True),(0,16)):
        dst=DATA+placement
        if entry==MAIN:
            for (v1,v2,h0,h1),g0,g1 in product(cases,(0,1,15,16,17,127,255),(0,1,15,16,17,127,255)):
                vm.mem_write(CAL+0x14a0,bytes((g0,g1)))
                body=bytearray([0x59])*4096
                pack_into("<IIHH",body,placement+4,v1,v2,h0,h1)
                word=lambda v:min(0x1ffff,((v*g0)&0xffffffff)>>4)
                half=lambda v:min(0xfff,(v*g1)>>4)
                expected=[(4,4,word(v1)),(8,4,word(v2)),(0xe,2,half(h1)),(0xc,2,half(h0))]
                args=[dst,v1,v2,h1]
                run([] if window else args,body,bytearray([0xf0])*4096,expected,
                    [0x14a0,0x14a0,0x14a1,0x14a1],h0,tuple(args+[h0]),None if window else h0)
                counts["main_window" if window else "main_direct"]+=1
                if not window:
                    counts["word_wrapped"]+=sum(v*g0>0xffffffff for v in (v1,v2))
                    counts["word_capped"]+=sum(((v*g0)&0xffffffff)>>4>0x1ffff for v in (v1,v2))
                    counts["half_capped"]+=sum(v*g1>>4>0xfff for v in (h0,h1))
        elif entry==MATRIX:
            for key,gs in product(range(8),((0,16,255),(15,17,31),(255,0,1),(16,16,16))):
                vs=tuple((i*237+key*719)&65535 for i in range(9))
                if key==0:vs=(510,511,512,511,512,510,512,510,511)
                vm.mem_write(CAL+0x14a3,bytes(gs))
                body=bytearray([0x59])*4096
                source=bytearray([0xf0])*4096
                ptr=dst+0x30 if window else SOURCE
                pack_into("<9H",body if window else source,placement+0x30 if window else 0,*vs)
                expected=[(0x30+2*i,2,min(511,(v*gs[i%3])>>4)) for i,v in enumerate(vs)]
                run([] if window else [dst,ptr],body,source,expected,[0x14a3,0x14a4,0x14a5]*3,0,(dst,ptr))
                counts["matrix_window" if window else "matrix_direct"]+=1
        else:
            for (v,w),g in product(((-32768,32767),(-2048,-2047),(-2046,2047),(-1,1),(-111,103),
                                    (15,-15),(2048,2047),(2047,2048)),(0,1,15,16,17,127,255)):
                vm.mem_write(CAL+0x14a6,bytes([g]))
                body=bytearray([0x59])*4096
                source=bytearray([0xf0])*4096
                ptr=dst+0x12 if window else SOURCE
                pack_into("<2h",body if window else source,placement+0x12 if window else 0,v,w)
                scaled=[(abs(x)*g//16)*(-1 if x<0 else 1) for x in (v,w)]
                expected=[(0x12+2*i,2,max(-2047,min(2047,x))&65535) for i,x in enumerate(scaled)]
                run([] if window else [dst,ptr],body,source,expected,[0x14a6]*2,0,(dst,ptr))
                counts["pair_window" if window else "pair_direct"]+=1
                if not window:
                    counts["signed_low"]+=sum(x<-2047 for x in scaled)
                    counts["signed_high"]+=sum(x>2047 for x in scaled)
    assert all(counts.values())
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())

if __name__=="__main__":
    image=stock(sys.argv[1])
    result=verify(image,True)
    assert verify(image,False)==result
    print(json.dumps(result,sort_keys=True))
```

### membership.py

```python
"""Authenticate the indexed gain entry and the two unindexed siblings."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,MAIN,MATRIX,PAIR,SHA,stock

REFS=("edd7be1f","4b502d9e")
INCOMING=((0x639768fc,0x63976580,MAIN),(0x63976fa6,0x63976f68,MATRIX),
          (0x63977e56,0x63977d44,PAIR))
ANCHORS=((0x63977fac,0x63977e7c,0x63976580),(0x63978bb6,0x63978008,0x63976580),
         (0x63977fda,0x63977e7c,0x63977d44),(0x63977fc2,0x63977e7c,0x63977750))
OLD="docs/evidence/1988-avcam-chroma-gain-and-capture-interpolation.md"

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]
    for site,_,target in (*INCOMING,*ANCHORS):
        assert op(site)==("bl",f"#{target:#x}")
    assert op(0x639768f0)==("ldrh","r2, [r4, #0xc]")
    assert op(0x639768f4)==("ldrh","r3, [r4, #0xe]")
    assert op(0x639768f6)==("str","r2, [sp]")
    assert op(0x639768f8)==("ldr","r1, [r4, #4]")
    assert op(0x639768fa)==("ldr","r2, [r4, #8]")
    assert op(0x63976f94)==("b","#0x63976fa0")
    assert op(0x63976fa2)==("add.w","r1, r4, #0x30")
    assert op(0x63977e52)==("add.w","r1, r5, #0x12")
    assert op(0x63977f82)==("ldr","r0, [pc, #0x80]")
    assert op(0x63977f84)==("add","r0, pc")
    assert (0x63977f88+word(0x63978004))&0xffffffff==0x63f2517e
    assert image[0x63f2517e-BASE:].split(b"\0",1)[0].startswith(
        b"YC: CAMNRSTL::job_YC_CalcParam:")
    assert op(MATRIX)==("ldr","r3, [pc, #0x4c]") and op(MATRIX+2)[0]=="push"
    assert op(PAIR)==("ldr","r3, [pc, #0x60]") and op(PAIR+6)[0]=="push"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(s),s).get(MAIN,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(MAIN,)).fetchone()==(128,"code","prologue")
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(MAIN,)).fetchall()==[
            (0x639768fc,0x63976580,"bl")]
        assert db.execute("select 1 from call_edge where caller_va=?",(MAIN,)).fetchone() is None
        for site,owner,target in (*INCOMING,*ANCHORS):
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchone()==(owner,target,"bl")
        for interior,entry,extent in ((MATRIX+2,MATRIX,92),(PAIR+6,PAIR,106)):
            assert db.execute("select 1 from function where va=?",(entry,)).fetchone() is None
            assert db.execute("select size,origins from function where va=?",(interior,)).fetchone()==(extent,"prologue")
            assert db.execute("select 1 from call_edge where callee_va=?",(interior,)).fetchone() is None
    for ref in refs:
        a=git("show",f"{ref}:{OLD}")
        assert "| 0x639753cc | 178 | YC CalcCnr owner" in a
        assert "(0x63975474,0x6397547c)" in a
        for ledger in ("leaf-functions","setting-functions"):
            assert all(int(str(json.loads(line)["va"]),0) not in (MAIN,MATRIX,PAIR,MATRIX+2,PAIR+6) for line in
                       git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines())
        hits=subprocess.run(("git","grep","-inE","6397534c|6397547c|639754d4",ref,"--","docs/evidence",
                            "docs/avcam-map","docs/map/sources"),capture_output=True,text=True)
        line,=hits.stdout.splitlines()
        assert hits.returncode==0 and not hits.stderr
        assert f":{OLD}:" in line and "(0x63975474,0x6397547c)" in line
    return dict(image=SHA,row=hex(MAIN),indexed_bytes=128,corroborating=[hex(MATRIX),hex(PAIR)],refs=list(refs))

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
