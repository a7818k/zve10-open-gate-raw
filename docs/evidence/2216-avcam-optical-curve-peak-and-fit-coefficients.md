# E2216 — Weighted optical quadratic solve and first vertex handoff

The original weighted optical fit parent `0x63cece2a` has a single incoming BL from `0x63cecf2e` at `0x63cecf56`. Its weighting context uses the named original `Camera::LC::BellWeightFunction` object. Both stock calls to `0x63cfc1ce` pass degree two. The exact corrected S9R index rows are 260 bytes for the parent and 146 bytes for the solver. The weighting and moment accumulator routines remain separate evidence.

## Native degree-two solve

The solver receives an aligned moment record in r0 and disjoint writable coefficient record in r1. The first five binary64 words are moments M0 through M4. Three binary64 values Y0 through Y2 begin at +0x28. With the stock caller's r2=2, original code clears and builds a private three-row augmented matrix using row i = [M_i, M_(i+1), M_(i+2), Y_i]. It calls the local original elimination routine. In pivot order 0, 1, 2, this divides the current row suffix by its pivot and subtracts multiples of that normalized suffix from each other row in order. This fixture domain uses finite positive-weight nonsingular systems with every pivot nonzero and finite intermediate results. With default FPSCR, arithmetic is binary64 with an ordinary product followed by subtraction.

The original writes all three final right-hand values to the output in order. Its native r0 result is zero for all-zero outputs or the one-based ordinal of the highest nonzero output coefficient. This observes the actual binary64 result, including small rounding residuals. It is not matrix rank or a geometric success flag. The test computes its reference moments from prepared distinct sample coordinates and positive weights. It checks each output byte and checks the resulting coefficients against all three equations. Complete native returns cover all four ordinal values. The verifier allows only original local code, read-only moment input, a private stack and the 24 output bytes. Stack and callee-saved registers are restored. Singular inputs and degree selectors outside the two verified original calls are outside this evidence.

## First fit and second weighting handoff

The parent replay enters at `0x63cece94` with the original live frame, private first-fit moments at SP+8, output address in r5, context record in r4 and prepared r7/r10 values. It executes the first original coefficient solve, then loads its b and c coefficients from output +8 and +0x10. For finite c ≠ 0 and a representable result, the original computes `trunc(((-b)/c) × 0.5 + 0.5)` as a signed word. It passes this vertex candidate in r1 to the next weighting setup with r0=SP+0x58. Original r7 and r10 supply r2 and r3, and the original context byte +0x328 becomes the word at SP. The probe stops at call instruction `0x63cececc`. It checks positive, negative and zero candidates and preserves the already prepared record bytes. Earlier source selection, accumulation and the second fit are outside this window.

The complete local degree-two solver supports UNMAPPED → SPEC_READY, and the continuous parent window supports UNMAPPED → LOCATED. Neither helper, accumulator nor weighting operation receives additional credit here.

## Reproduction

Use Python with assertions enabled, Capstone, Unicorn and the corrected 58,144-row SQLite index. Both stock ILCE-6400 v2.00 ORIL inputs have 16,674,456 bytes, base `0x635c6000`, and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts in `PACKET` and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both extractions reproduce 45 solver returns and 30 original parent stops, with matching receipt SHA-256 `a4f93932ca94abb5849ee5fcce1aa0613812c05265fe27ceb4d13e857164d5d9`. Membership defaults to `f7c96706`. Both extractions also pass with explicit `f7c96706 55d188ae` after the index.

### verify.py

```python
"""Solve private finite optical normal equations and replay the original peak handoff."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SOLVE,ELIM,CLEAR=0x63cfc1ce,0x63cfc12e,0x63ab877c
PARENT,INTERIOR,STOP=0x63cece2a,0x63cece94,0x63cececc
OBJ,MOMENTS,OUT,STACK,RET=range(0x17900000,0x17e00000,0x100000)
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((SOLVE,0x63cfc260),(ELIM,SOLVE),(CLEAR,0x63ab88a0),(INTERIOR,STOP))
MASK=(1<<32)-1


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def systems():
    for (xs,weights),(a,b,c) in product((
        ((1,2,3,5,8),(1,1,1,1,1)),
        ((1,3,4,7,11),(1,2,.5,4,.25)),
        ((-5,-3,-1,1,3,5),(1,2,4,4,2,1)),
        ((-6,-3,0,3,6),(.25,1,2,1,.25)),
        ((2,3,7),(1,1,1))),
        ((1000,0,-1),(1000,8,-2),(1000,-8,-2),(750,13,-3),(750,-11,-4),
         (900,0,1),(0,0,0),(900,0,0),(240,15,0))):
        ys=tuple(a+b*x+c*x*x for x in xs)
        assert all(y>=0 for y in ys)
        m=[sum(w*x**k for x,w in zip(xs,weights,strict=True)) for k in range(5)]
        y=[sum(w*score*x**k for x,w,score in zip(xs,weights,ys,strict=True)) for k in range(3)]
        yield xs,weights,ys,tuple(m+y)


def eliminate(values):
    a=[list(values[i:i+3])+[values[5+i]] for i in range(3)]
    for p in range(3):
        pivot=a[p][p]
        assert pivot!=0
        a[p][p:]=[v/pivot for v in a[p][p:]]
        for j in range(3):
            if j!=p:
                scale=a[j][p]
                a[j][p:]=[v-scale*q for v,q in zip(a[j][p:],a[p][p:],strict=True)]
    result=tuple(row[3] for row in a)
    return result,max((i for i,v in enumerate(result,1) if v!=0),default=0)


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={lo&~4095 for lo,_ in CODE}
    for page in pages:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,perm in ((OBJ,1),(MOMENTS,1),(OUT,3),(STACK,3)):
        vm.mem_map(page,4096,perm)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    calls=[]
    writes=[]
    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (SOLVE,ELIM,CLEAR):
            calls.append((pc,tuple(cpu.reg_read(r) for r in R[:3])))
    def memory(_,kind,address,size,value,data):
        if SP-0x180<=address<address+size<=SP+0x68:
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=address<address+size<=OUT+24
            writes.append((address-OUT,size,value&((1<<(8*size))-1)))
            return
        assert kind==u.UC_MEM_READ
        assert (MOMENTS<=address<address+size<=MOMENTS+64
                or OUT<=address<address+size<=OUT+24 or (address,size)==(OBJ+0x328,1)),hex(address)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    regs=tuple(0x9b310000+i for i in range(13))
    digest=sha256()
    counts=Counter()
    for xs,weights,ys,values in systems():
        sol,highest=eliminate(values)
        assert all(abs(sum(values[i+j]*sol[j] for j in range(3))-values[5+i])<1e-6 for i in range(3))
        words=pack("<8d",*values)
        output=pack("<3d",*sol)
        for entry,qualifier in ((SOLVE,0),(INTERIOR,19)):
            if entry==INTERIOR and (sol[2]==0 or abs((-sol[1]/sol[2])*0.5+0.5)>=2**31):
                continue
            canary=b"\x75"*4096
            stack=bytearray(canary)
            stack[0x808:0x848]=words
            vm.mem_write(STACK,bytes(stack))
            vm.mem_write(MOMENTS,words)
            vm.mem_write(OUT,canary)
            vm.mem_write(OBJ+0x328,bytes((qualifier,)))
            for reg,value in zip(R,regs,strict=True):
                vm.reg_write(reg,value)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
            vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
            for reg,val in ((arm.UC_ARM_REG_D8,0x3ff68c533e1d22ce),(arm.UC_ARM_REG_D9,0x3ff68c533e1d22cf)):
                vm.reg_write(reg,val)
            if entry==SOLVE:
                inputs=(MOMENTS,OUT,2)
                end=RET
                saved=regs[4:12]
                origin=MOMENTS
            else:
                inputs=(OBJ,OUT,0)
                end=STOP
                saved=(OBJ,OUT,0,99,*regs[8:10],0x123,regs[11])
                for reg,val in zip(R[4:12],saved,strict=True):
                    vm.reg_write(reg,val)
                origin=SP+8
            for reg,val in zip(R,inputs):
                vm.reg_write(reg,val)
            calls.clear()
            writes.clear()
            vm.emu_start(entry|1,end,count=5000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==end
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert bytes(vm.mem_read(OUT,4096))==output+canary[24:]
            actual_byte_writes=[(off+j,(value>>(8*j))&255) for off,n,value in writes for j in range(n)]
            assert actual_byte_writes==list(enumerate(output))
            assert calls[0]==(SOLVE,(origin,OUT,2))
            assert [pc for pc,_ in calls]==[SOLVE,CLEAR,ELIM]
            scratch=SP-28-0x64
            assert calls[1][1]==(scratch,0,0x60) and calls[2][1]==(origin,scratch,2)
            assert tuple(vm.reg_read(reg) for reg in R[4:12])==saved
            assert vm.reg_read(arm.UC_ARM_REG_D8)==0x3ff68c533e1d22ce
            assert vm.reg_read(arm.UC_ARM_REG_D9)==0x3ff68c533e1d22cf
            assert bytes(vm.mem_read(STACK,0x680))==canary[:0x680]
            assert bytes(vm.mem_read(SP+0x68,0x798))==canary[0x868:]
            if entry==SOLVE:
                assert vm.reg_read(R[0])==highest
                counts[f"solve_return_{highest}"]+=1
            else:
                peak=int((-sol[1]/sol[2])*0.5+0.5)
                assert tuple(vm.reg_read(reg) for reg in R[:4])==(SP+0x58,peak&MASK,99,0x123),(sol,peak,tuple(hex(vm.reg_read(reg)) for reg in R[:4]))
                assert unpack("<I",bytes(vm.mem_read(SP,4)))[0]==qualifier
                counts["peak_negative" if peak<0 else "peak_zero" if peak==0 else "peak_positive"]+=1
            assert bytes(vm.mem_read(MOMENTS,64))==words
            assert bytes(vm.mem_read(SP+4,0x64))==stack[0x804:0x868]
            digest.update(repr((entry,xs,weights,ys,values,sol,highest,calls,writes,end)).encode())
    assert all(counts[key] for key in ("solve_return_0","solve_return_1","solve_return_3",
                                      "peak_negative","peak_zero","peak_positive"))
    return dict(image_sha256=SHA,cases=dict(counts),transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    assert __debug__
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Authenticate the original optical fit and local peak call sites."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CLEAR, ELIM, PARENT, SHA, SOLVE, STOP, stock

ROWS={
    PARENT:(260,((0x63cecf56,0x63cecf2e),)),
    SOLVE:(146,((0x63cece9a,PARENT),(0x63cecf10,PARENT))),
}


def verify(path,index,*refs):
    image=stock(path)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=cs.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str
    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]
    table,ti,name=0x644fbc90,0x645319bc,0x63efb5e3
    assert (word(table-8),word(table-4),word(ti+4),word(table))==(0,ti,name,0x63cecd05)
    assert image[name-BASE:].split(b"\0",1)[0]==b"N6Camera2LC18BellWeightFunctionE"
    anchors={
        0x63cece48:("bl","#0x637e1408"),
        0x63cece58:("bl","#0x63cecd9a"),
        0x63cece98:("movs","r2, #2"),
        0x63cecf0e:("movs","r2, #2"),
        0x63cece9e:("vldr","d6, [r5, #8]"),
        0x63cecea6:("vldr","d7, [r5, #0x10]"),
        0x63ceceb4:("vdiv.f64","d6, d6, d7"),
        0x63cecec0:("vmla.f64","d7, d6, d7"),
        0x63cecec4:("vcvt.s32.f64","s13, d7"),
        STOP:("bl","#0x63cecd5c"),
        0x63cfc1e0:("blx",f"#{CLEAR:#x}"),
        0x63cfc22e:("bl",f"#{ELIM:#x}"),
    }
    assert all(op(pc)==want for pc,want in anchors.items())
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        names=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,(size,calls) in ROWS.items():
            assert names.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,caller,"bl") for site,caller in calls]
            assert all(op(site)==("bl",f"#{va:#x}") for site,_ in calls)
    refs=refs or ("f7c96706",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0) not in ROWS for r in map(json.loads,raw.splitlines()))
        hit=subprocess.run(["git","grep","-ilE","63cece2a|63cfc1ce",ref,"--","docs/evidence",
                            "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    print(json.dumps(dict(image=SHA,rows={hex(k):v[0] for k,v in ROWS.items()},refs=refs,shard="S9R")))


if __name__=="__main__":
    assert __debug__
    verify(*sys.argv[1:])
```
