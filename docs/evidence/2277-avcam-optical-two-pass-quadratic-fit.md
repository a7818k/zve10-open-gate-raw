# E2277 — Original two-pass optical quadratic fit on native sample records

The 60-byte S9R adapter at `0x63cecf2e` loads the first and last signed coordinates through the context's first sample header at +0x2d0. It forwards them with the supplied center and output pointer to the 260-byte fit at `0x63cece2a`, then returns the fit's r0 unchanged. The corrected index records the two unique incoming calls at `0x637e0bb6` and `0x63cecf56`, respectively. The adapter advances UNMAPPED → SPEC_READY for the valid populated optical record contract. The fit advances LOCATED → DECOMPILED from the E2216 first-vertex window. The native fit returns in this evidence cover the nonsingular degree-two case with a nonzero second quadratic coefficient and native ordinal 3. The ordinal describes the highest nonzero coefficient as documented by E2216.

The replay constructs each record with the original initializer at `0x63cecbae` and appends each signed coordinate and positive score through `0x63cecfe4`. Original append writes the coordinate as a signed word and the reciprocal of the score as binary64. The 60-slot headers hold the stock selector-zero accessor address at +0x2ec and +0x318. At `0x637a7458` the original PC-relative base resolves to `0x645a21e4`. The selector reaches packaged slot `0x645a7868`, whose Thumb word is `0x63ce3c29`. The original store at `0x637a7484` publishes the two header values during initialization. Both fits use this original accessor for each coordinate and reciprocal. The private slope byte at +0x328 is a prepared input set after native append.

The fit uses the E2214 Bell weight table at `0x644fbc90`, whose first Thumb word is `0x63cecd05`. For the admitted small signed coordinates and center, radius is the greater endpoint distance. Weight is `max(0, radius + 1 − penalty)`, where penalty is half the absolute distance rounded down for zero slope, and `floor(slope × distance / 16)` for positive slope. Each pass accumulates five moments `Σ(w × x^k)` and three right-hand terms `Σ((x^k × reciprocal) × w)` in sample order, then solves the three degree-two normal equations in native binary64 pivot order from E2215–E2217. The first coefficients supply the new center `trunc(((-b)/c) × 0.5 + 0.5)`. The second pass replaces all three coefficients, destroys the local weight object and returns the second solver's ordinal. An independent model rebuilds the weighted normal equations, checks the residual and compares both sets of 24 coefficient bytes.

Each extraction covers 54 complete native adapter and inner-fit returns, plus 54 independently repeated caller windows from `0x637e0bb0` through the second vertex calculation. The caller starts with a prepared stack pointer to the exact native-created sample record and stops at the original `0x637e0be4` call boundary, before diagnostic execution. Its r7 preserves the actual ordinal and r2/r6 hold the final signed vertex. This closes the local fit gap between the two E2239 windows without assigning new credit to the containing caller. The runs check 1,152 accumulation calls, 90 changes of weight vector between passes, four changes of rounded vertex, and negative, zero and positive first vertices. Registers preserved by the fit and its adapter include r4–r11 and d8–d15, with SP restored. Sample/context bytes remain unchanged throughout the fit. Code and data accesses are bounded to the original permitted instructions and literals and private records.

Fixtures use 3, 5, 6 or 8 ordered distinct coordinates, positive score words, centers near the span midpoint and slope bytes 0, 8 or 16. The claims are limited to initialized records, representable finite vertices, and finite nonsingular fits. Other selectors, singular fits, capacity limits, physical autofocus behavior and diagnostic delivery remain outside this work. E2276 accounts separately for the sample constructors/append, and this record awards no credit to those routines, the accessor, Bell helpers, moment/solver routines or the E2239 caller.

## Reproduction

Save the Python blocks as `verify.py` and `membership.py` in the same directory. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. Both stock ILCE-6400 v2.00 firmwares supply the same 16,674,456-byte ORIL image based at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The twin receipt SHA-256 is `b24393f5e07cf8afbf2144af754ba642382fda3553b123656f5da3a33e9070e0`. Membership defaults to the immutable baseline and integration revisions `68e4011a`, `633888a9`, `36619c24`, and peer heads `c095888f` (#612), `9b93b07e` (#614), `c4b60cff` (#632). The only prior grade for either entry is E2216's LOCATED fit parent. The other mentions in E2214/E2215/E2217/E2239 establish attribution or describe dependencies. Explicit historical refs can also be supplied after the index argument.

### verify.py

```python
"""Replay the original two-pass optical fit on stock-created private samples."""
from collections import Counter
from hashlib import sha256
from itertools import product
from math import isfinite
from pathlib import Path
from struct import pack,unpack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INIT,APPEND,WRAP,FIT=0x63cecbae,0x63cecfe4,0x63cecf2e,0x63cece2a
ACCESSOR,ACC,SOLVE,ELIM=0x63ce3c28,0x63cfc260,0x63cfc1ce,0x63cfc12e
CTOR,SET,WEIGHT,DESTROY=0x637e1408,0x63cecd5c,0x63cecd04,0x637e13d0
CALLER,STOP=0x637e0bb0,0x637e0be4
CONTEXT,OUT,STACK,RET=(0x22800000+i*4096 for i in range(4))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
D=[getattr(arm,f"UC_ARM_REG_D{i}") for i in range(8,16)]
CODE=((0x63cecb68,0x63cecbd0),(0x63ce3f64,0x63ce3f7e),
      (0x637a7454,0x637a7488),(ACCESSOR,0x63ce3c3a),
      (0x63ce6944,0x63ce6950),(0x63ce6996,0x63ce6a0c),
      (0x63cecf5e,0x63ced01e),(0x63ce2742,0x63ce2750),
      (0x63ce402c,0x63ce405e),(0x63ce4098,0x63ce40a6),
      (0x63ce05aa,0x63ce05b4),(0x63ce05c4,0x63ce05ca),
      (WEIGHT,0x63cecd30),(0x63cecd54,0x63cecf24),(WRAP,0x63cecf5e),
      (0x63ce06d8,0x63ce06ee),(0x63cdfe54,0x63cdfe5a),(0x63ce9526,0x63ce952c),
      (0x63cdf89c,0x63cdf8a4),(0x637e13b8,0x637e13c6),(DESTROY,0x637e13e8),
      (0x637e13f0,0x637e13fe),(CTOR,0x637e143e),
      (ELIM,0x63cfc2ee),(0x63ab877c,0x63ab88a0),(CALLER,STOP))
ROM=((0x645a7868,4),(0x637a7488,4),(0x637a7490,4),
     (0x645aab74,4),(0x645a8fdc,4),(0x644fbc90,4),
     (0x637e13c8,4),(0x637e13cc,4),(0x637e13e8,4),(0x637e13ec,4),
     (0x637e1400,4),(0x637e1404,4),(0x637e1440,4),(0x637e1444,4),(0x637e0c38,4))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert image[0x645a7868-BASE:0x645a786c-BASE]==pack("<I",ACCESSOR|1)
    assert image[0x644fbc90-BASE:0x644fbc94-BASE]==pack("<I",WEIGHT|1)
    return image


def vertex(result):
    _,b,c=result
    assert all(isfinite(x) for x in result) and c!=0
    return int((-b/c)*0.5+0.5)


def model(xs,ys,center,slope):
    radius=max(abs(center-xs[0]),abs(center-xs[-1]))
    weights=[max(0,radius+1-(abs(center-x)//2 if not slope else slope*abs(center-x)//16)) for x in xs]
    assert sum(w>0 for w in weights)>=3
    m,y=[0.0]*5,[0.0]*3
    for x,value,weight in zip(xs,ys,weights,strict=True):
        for k in range(5):
            m[k]+=float(x**k)*weight
            if k<3:
                y[k]+=(float(x**k)*value)*weight
    mat=[m[i:i+3]+[y[i]] for i in range(3)]
    for p in range(3):
        pivot=mat[p][p]
        assert pivot and isfinite(pivot)
        mat[p][p:]=[v/pivot for v in mat[p][p:]]
        for i in range(3):
            if i!=p:
                factor=mat[i][p]
                mat[i][p:]=[a-factor*b for a,b in zip(mat[i][p:],mat[p][p:],strict=True)]
    values=tuple(row[3] for row in mat)
    assert all(abs(sum(m[i+j]*values[j] for j in range(3))-y[i])<1e-11 for i in range(3))
    return values,weights


class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        text={a for lo,hi in CODE for a in range(lo&~4095,(hi+4095)&~4095,4096)}
        for page in text|{address&~4095 for address,_ in ROM}:
            vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in text else 0))
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (CONTEXT,OUT,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RET,4096,u.UC_PROT_EXEC)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def code(self,cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        regs=tuple(cpu.reg_read(r) for r in R[:4])
        if pc in (0x63ce06e6,0x63cecdac):
            assert regs[3]==ACCESSOR|1
        if pc==0x63cfc278:
            assert regs[3]==WEIGHT|1
        if pc in (WRAP,FIT,WEIGHT,CTOR,SET,DESTROY,ACC,SOLVE,ELIM,ACCESSOR,0x63cecf20,0x63cecf5a):
            self.calls.append((pc,regs))
        if pc in (0x63cece9e,0x63cecf14):
            self.coeffs.append(bytes(cpu.mem_read(self.out,24)))
        if pc==0x63cfc27a:
            self.weights.append(regs[0])

    def access(self,_,kind,addr,size,value,__):
        if SP-0x300<=addr<addr+size<=SP or (self.entry==CALLER and SP<=addr<addr+size<=SP+0x58):
            return
        if kind==u.UC_MEM_WRITE:
            if self.entry in (INIT,APPEND):
                assert CONTEXT<=addr<addr+size<=CONTEXT+0x329
            else:
                assert OUT<=addr<addr+size<=OUT+24
            return
        assert (CONTEXT<=addr<addr+size<=CONTEXT+0x329 or OUT<=addr<addr+size<=OUT+24
                or (addr,size) in ROM),(hex(addr),size)

    def run(self,entry,args,out=OUT):
        vm=self.vm
        self.entry,self.out=entry,out
        self.calls,self.coeffs,self.weights=[],[],[]
        vm.mem_write(STACK,b"\xa5"*4096)
        vm.mem_write(OUT,b"\xa5"*4096)
        seeds=[0xface1100+i for i in range(13)]
        if entry==CALLER:
            vm.mem_write(SP+0x14,pack("<I",CONTEXT))
            seeds[4]=args[0]&0xffffffff
        for reg,value in zip(R,seeds,strict=True):
            vm.reg_write(reg,value)
        if entry!=CALLER:
            for reg,value in zip(R,args):
                vm.reg_write(reg,value&0xffffffff)
        for i,reg in enumerate(D):
            vm.reg_write(reg,0x3fd0000000000100+i)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        finish=STOP if entry==CALLER else RET
        vm.emu_start(entry|1,finish,count=18000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==finish and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        if entry==CALLER:
            assert vm.reg_read(R[6])==vm.reg_read(R[2])
            seeds[6],seeds[7]=vm.reg_read(R[6]),vm.reg_read(R[7])
        assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
        assert [vm.reg_read(r) for r in D]==[0x3fd0000000000100+i for i in range(8)]
        assert vm.mem_read(STACK,0x500)==b"\xa5"*0x500
        return vm.reg_read(R[7] if entry==CALLER else R[0])

    def prepare(self,xs,scores,slope):
        vm=self.vm
        vm.mem_write(CONTEXT,b"\xa5"*4096)
        assert self.run(INIT,(CONTEXT,))==CONTEXT+0x2fc
        assert all(vm.mem_read(CONTEXT+off,4)==pack("<I",ACCESSOR|1) for off in (0x2ec,0x318))
        for index,(x,score) in enumerate(zip(xs,scores,strict=True)):
            assert self.run(APPEND,(CONTEXT,x,score))==index
            seen=[args[:2] for pc,args in self.calls if pc==ACCESSOR]
            assert seen==[(0,60),(index,60)]*2
        assert vm.mem_read(CONTEXT,len(xs)*4)==pack(f"<{len(xs)}i",*xs)
        assert vm.mem_read(CONTEXT+0xf0,len(xs)*8)==pack(f"<{len(xs)}d",*(1.0/y for y in scores))
        vm.mem_write(CONTEXT+0x328,bytes([slope]))


def verify(image):
    vm=Replay(image)
    counts=Counter()
    digest=sha256()
    fixtures=(((-6,-3,0,3,6),(17,7,5,7,17)),((-5,-2,0,3,7),(13,5,4,8,29)),
              ((-6,-4,-2,1,4,5),(43,17,9,6,10,19)),
              ((-10,-6,-4,1,3,4,8,13),(80,33,12,7,5,9,24,74)),
              ((-3,1,4),(17,5,26)),((-12,-9,-5,-3,0),(13,5,4,8,29)))
    for (xs,scores),shift,slope in product(fixtures,(-2,0,2),(0,8,16)):
        center=(xs[0]+xs[-1])//2+shift
        ys=[1/y for y in scores]
        first,w1=model(xs,ys,center,slope)
        center2=vertex(first)
        second,w2=model(xs,ys,center2,slope)
        vm.prepare(xs,scores,slope)
        saved=bytes(vm.vm.mem_read(CONTEXT,4096))
        for entry,out in ((WRAP,OUT),(CALLER,SP+0x40)):
            result=vm.run(entry,(CONTEXT,OUT,center) if entry==WRAP else (center,),out)
            assert result==3
            for pc in (FIT,WRAP,0x63cecf20,0x63cecf5a):
                assert sum(site==pc for site,_ in vm.calls)==1
            assert [args[1:3] for pc,args in vm.calls if pc==SOLVE]==[(out,2)]*2
            assert vm.coeffs==[pack("<3d",*first),pack("<3d",*second)],(
                xs,center,slope,vm.coeffs,pack("<3d",*first),pack("<3d",*second))
            assert vm.weights==w1+w2
            acc=[args for pc,args in vm.calls if pc==ACC]
            assert [a[1] for a in acc]==[x&0xffffffff for x in xs]*2
            assert [a[2:] for a in acc]==[unpack("<2I",pack("<d",y)) for y in ys]*2
            assert [a[:2] for pc,a in vm.calls if pc==ACCESSOR]==[(j,60) for j in range(len(xs)) for _ in range(2)]*2
            assert sum(pc==ELIM for pc,_ in vm.calls)==2 and sum(pc==DESTROY for pc,_ in vm.calls)==1
            assert [a[1:] for pc,a in vm.calls if pc in (CTOR,SET)]==[
                tuple(v&0xffffffff for v in (center,xs[0],xs[-1])),
                tuple(v&0xffffffff for v in (center,xs[0],xs[-1])),
                tuple(v&0xffffffff for v in (center2,xs[0],xs[-1]))], [(hex(pc),a) for pc,a in vm.calls if pc in (CTOR,SET)]
            assert bytes(vm.vm.mem_read(CONTEXT,4096))==saved
            assert bytes(vm.vm.mem_read(out,24))==pack("<3d",*second)
            if entry==CALLER:
                assert vm.vm.reg_read(R[6])==vertex(second)&0xffffffff
            counts[hex(entry)]+=1
            counts["accumulations"]+=len(acc)
            counts["reweighted"]+=w1!=w2
            counts["second_vertex_changed"]+=center2!=vertex(second)
            counts[f"first_vertex_sign_{(center2>0)-(center2<0)}"]+=1
            digest.update(pack("<I3i",entry,center,center2,vertex(second))+b"".join(vm.coeffs))
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check corrected optical function membership, incoming edges and prior attribution."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, WRAP, FIT, ACCESSOR, WEIGHT, stock

REFS=("68e4011a","633888a9","36619c24","c095888f","9b93b07e","c4b60cff")
ROWS={WRAP:(60,0x637e0bb6,0x637e0a4c),FIT:(260,0x63cecf56,WRAP)}
PRIOR="docs/evidence/2216-avcam-optical-curve-peak-and-fit-coefficients.md"
MENTION_IDS={"2214","2215","2216","2217","2239"}


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    for va,(_,site,_) in ROWS.items():
        assert op(site)==("bl",f"#{va:#x}")
    assert op(0x637a7458)==("add","r3, pc")
    assert op(0x637a7484)==("str","r3, [r0, #0x1c]")
    table=(0x637a745c+word(0x637a7488))&0xffffffff
    assert table==0x645a21e4 and table+word(0x637a7490)==0x645a7868
    assert word(0x645a7868)==ACCESSOR|1 and word(0x644fbc90)==WEIGHT|1
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,(size,site,caller) in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",
                              (va,)).fetchall()==[(site,caller,"bl")]
    audited={}
    authoritative=git("show",f"3ca08215:{PRIOR}")
    assert "continuous parent window supports UNMAPPED → LOCATED" in authoritative
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        assert git("show",f"{commit}:{PRIOR}")==authoritative
        for ledger in ("leaf-functions","setting-functions"):
            data=git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl")
            assert not any(int(str(json.loads(line)["va"]),0) in ROWS for line in data.splitlines())
        mentions=git("grep","-ilE","63cecf2e|63cece2a",commit,"--","docs/evidence","docs/map/sources",
                     "docs/avcam-map").splitlines()
        ids={Path(item.split(":",1)[1]).name.split("-",1)[0] for item in mentions}
        assert "2216" in ids and ids<=MENTION_IDS,(ref,mentions)
        audited[commit]=sorted(ids)
    return dict(image=SHA,rows={hex(k):v for k,v in ROWS.items()},refs=audited,
                prior_document_sha256=sha256(authoritative.encode()).hexdigest())


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
