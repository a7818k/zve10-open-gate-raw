# E2226 — Complete normal YC grid interpolation

E2220 established the eight signed-byte columns of the four-lane
calibration path and credited the exact S9R interpolator
`0x6398970c` as DECOMPILED on `c3649228`. Its indexed extent is
1,184 bytes. The stock lane routine at `0x63d44d06` calls it at
`0x63d44d24`. The corrected index identifies 31 incoming BLs
from ten owners. This study executes the interpolator from its
original entry and includes the original E2221 calibration reader,
both stock blend routines and every local return route.

## Normal local contract

Register r0 identifies the aligned private source record and r1
selects one of its 58 in-range coefficient columns. Word source
`+0x130` supplies the grid record. Its first four bytes give the
four positive axis dimensions. For axis a, the u8 lower coordinate
is at source `+0x8e+4*a` and its u16 Q8 fraction is at
`+0x90+4*a`. A singleton axis uses the same coordinate twice.
Otherwise the upper coordinate is the lower one plus one. The
admitted lower and upper coordinates select real cells. The
routine does not clamp an out-of-range lower coordinate or
a nonsingleton upper neighbor.

Each slice reads eight corner samples from the original E2221
reader at `0x63983914`. A zero depth flag at source `+0x10c`
uses the lower slice alone. A nonzero flag also reads the eight
corners of the upper slice. The original reader determines the
bank, signedness, width, null behavior and override from the
selected column. The result can therefore come from a signed
byte, signed halfword, unsigned halfword, zero for a missing bank,
or a selected stock-slot-backed override. Columns 30–35 still
invoke the reader for each corner in the chosen depth route,
while the reader ignores coordinate k for its cell index.
The replay checks the exact corner order and every actual bank
cell read, including repeated corners and reduced-axis banks.

With samples a and b and fraction t in the admitted range 0–256,
let n = (b−a)×t. The native interpolation returns a plus the
signed increment. Calibration byte `+0x26a` equal to one rounds
that increment to the nearest integer by adding 128 to abs(n)
before dividing by 256 and restoring its sign. This rounds exact
half ties away from zero. Other byte values use truncation toward
zero. For each slice the routine combines axis 0 first, axis 3
second and axis 1 last. If it has two slices it then combines
their results along axis 2. The replay uses the actual original
round and truncate helpers. An independent integer oracle checks
every blend operand group and the final r0 result. The native
return at `0x63989b9e` restores SP and r4–r11. Original writes
stay within the private stack.

Each extraction reproduces 25,056 native interpolator returns.
The corpus includes 16,704 two-slice calls, 334,080 native
corner calls, 309,024 blend calls and 167,040 bank cell reads.
It includes 1,728 override and 1,362 negative result cases.
Three axis shapes exercise ordinary and singleton dimensions.
Zero, unity, half and asymmetric Q8 fractions exercise both
interpolation rules. Present and absent banks are independent
of the override bit. Both the first and following stack operands
are checked at each original reader call.

This supports DECOMPILED → SPEC_READY for the stated normal
numerical contract. Zero dimensions, out-of-range selectors,
invalid coordinates and live calibration production remain
outside the supported domain. No diagnostic or external
continuation executes. The E2221 reader and the already
documented calling and rounding helpers receive no new grade.

## Reproduction

Use Unicorn 2.1.4, Capstone distribution 5.0.9 (module 5.0.7)
and the corrected 58,144-row SQLite index. Both independent
ILCE-6400 v2.00 stock ORIL extracts are 16,674,456 bytes at base
`0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save both scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Membership defaults to `ed4af0c6` and `c3649228`.
The matching receipt SHA-256 is
`2c584aa0f4dc4b4dcc0995f54ca6770a00220dd2d7bf6be93d7a3df0f324ef24`.

### verify.py

```python
"""Replay the complete original YC interpolator and native calibration reader."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
MIX,CELL,TRUNC,ROUND=0x6398970c,0x63983914,0x63d44aa4,0x63d44ab6
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP1,MAP2,BANK,STACK,RET=(0x26000000+4096*i for i in range(7))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(TRUNC,0x63d44ae2))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def layout(s):
    if 28<=s<=35:
        return MAP2,s-27 if s<=31 else s-16,2,True,s>=30
    byte=8<=s<=11 or 38<=s<=41
    return MAP1,s if s<28 else s-4,1 if byte else 2,byte or s in (36,37),False


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in sorted(code|{0x645a9000,0x645ac000}):
        vm.mem_map(p,4096,5 if p in code else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (SRC,GRID,MAP1,MAP2,BANK,CAL&~4095,OVERRIDE&~4095):
        vm.mem_map(p,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,3)
    vm.mem_map(RET,4096,4)
    samples,blends,pcs,reads=[],[],[],[]
    counts=Counter()
    digest=sha256()

    def step(cpu,pc,size,_):
        pcs.append(pc)
        if pc==RET:
            cpu.emu_stop()
            return
        assert any(a<=pc and pc+size<=b for a,b in CODE),hex(pc)
        if pc==CELL:
            r0,r1,i,j=[cpu.reg_read(r) for r in REG[:4]]
            assert (r0,r1)==(GRID,selector)
            frame=cpu.reg_read(arm.UC_ARM_REG_SP)
            k,m=(int.from_bytes(cpu.mem_read(frame+4*i,4),"little") for i in range(2))
            samples.append((i,j,k,m))
        if pc in (TRUNC,ROUND):
            r0,r1,r2=[cpu.reg_read(r) for r in REG[:3]]
            assert SP-128<=r0<=SP-4
            av=int.from_bytes(cpu.mem_read(r0,4),"little",signed=True)
            bv=(r1^0x80000000)-0x80000000
            blends.append((pc,av,bv,r2))

    def access(cpu,kind,p,n,_,data):
        if kind==u.UC_MEM_WRITE:
            assert SP-160<=p and p+n<=SP,(hex(p),n)
        elif BANK<=p<BANK+4096:
            reads.append((p,n))

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    shapes=(((2,3,2,4),(0,1,0,1)),((3,1,1,2),(1,0,0,0)),((1,1,1,1),(0,0,0,0)))
    fractions=((0,0,0,0),(256,256,256,256),(128,128,128,128),(17,91,161,209))
    for selector,(dims,at),frac,mode,depth,plane in product(
        range(58),shapes,fractions,(0,1,3),(0,1,0x80),
        ((False,0),(True,0),(False,0x20),(True,0x20))):
        absent,flag=plane
        bankmap,index,width,signed,flat=layout(selector)
        grid=bytearray(4096)
        grid[:4]=bytes(dims)
        pack_into("<2I",grid,0xc,MAP1,MAP2)
        bank=bytearray(b"\xa5"*4096)
        for i in range(dims[0]*dims[1]*dims[2]*dims[3]):
            value=((i*i*2777+i*419+0x8123+selector*1283)&0xffff) if width==2 else ((i*i*7+i*37+19+selector*31)&255)
            bank[width*i:width*(i+1)]=value.to_bytes(width,"little")
        src=bytearray(4096)
        for i,(x,t) in enumerate(zip(at,frac,strict=True)):
            src[0x8e+4*i]=x
            pack_into("<H",src,0x90+4*i,t)
        src[0x10c]=depth
        pack_into("<I",src,0x130,GRID)
        pointers=bytearray(4096)
        pack_into("<I",pointers,4*index,0 if absent else BANK)
        replacement=0x9234+selector if selector<8 else 0
        for p,b in ((GRID,grid),(SRC,src),(BANK,bank),(bankmap,pointers),
                    (MAP1 if bankmap==MAP2 else MAP2,bytes(4096)),
                    (CAL+0x26a,bytes([mode])),(CAL+0x276+2*min(selector,7),pack("<H",replacement)),
                    (OVERRIDE+0x13a,bytes([flag])),(STACK,b"\x75"*4096)):
            vm.mem_write(p,bytes(b))
        values=[SRC,selector]+[0x6c890000+i for i in range(2,13)]
        for r,v in zip(REG,values):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        samples.clear()
        blends.clear()
        reads.clear()
        pcs.clear()
        vm.emu_start(MIX|1,0,count=1700)
        assert pcs[-2:]==[0x63989b9e,RET]
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REG[4:12]]==values[4:12]

        expected_coords=[]
        expected_reads=[]
        corners={}
        for z,dx,dy,dw in product(range(2 if depth else 1),range(2),range(2),range(2)):
            increments=(dx,dy,z,dw)
            xy=tuple(x+(inc if dim>1 else 0) for x,dim,inc in zip(at,dims,increments,strict=True))
            i,j,k,m=xy
            offset=((i*dims[1]+j)*dims[3]+m) if flat else (((i*dims[1]+j)*dims[2]+k)*dims[3]+m)
            expected_coords.append(xy)
            if not absent:
                expected_reads.append((BANK+width*offset,width))
            corners[increments]=replacement if selector<8 and flag else (
                0 if absent else int.from_bytes(bank[width*offset:width*(offset+1)],"little",signed=signed))
        assert samples==expected_coords
        assert reads==expected_reads,(selector,reads,expected_reads)
        expected_blends=[]

        def interp(a,b,t):
            expected_blends.append((ROUND if mode==1 else TRUNC,a,b,t))
            n=(b-a)*t
            return a+(1 if n>=0 else -1)*((abs(n)+(128 if mode==1 else 0))//256)

        def slice_value(z):
            x=[interp(corners[0,j,z,m],corners[1,j,z,m],frac[0]) for j,m in product(range(2),repeat=2)]
            y=[interp(x[a],x[a+1],frac[3]) for a in (0,2)]
            return interp(*y,frac[1])

        r=slice_value(0)
        if depth:
            r=interp(r,slice_value(1),frac[2])
        obs=vm.reg_read(REG[0])
        assert obs==r&0xffffffff,(selector,frac,mode,depth,obs,r)
        assert Counter(blends)==Counter(expected_blends),(selector,blends,expected_blends)
        assert vm.mem_read(BANK,4096)==bank and vm.mem_read(SRC,4096)==src
        counts["returns"]+=1
        counts["cell_calls"]+=len(samples)
        counts["blend_calls"]+=len(blends)
        counts["bank_reads"]+=len(reads)
        counts["deep_returns"]+=bool(depth)
        counts["negative_returns"]+=r<0
        counts["override_returns"]+=selector<8 and flag!=0
        digest.update(repr((selector,dims,at,frac,mode,depth,plane,obs,samples,reads,blends)).encode())
    return dict(image_sha256=SHA,**counts,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check the original YC interpolation entry, helper calls, and baseline grade."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CAL,CELL,MIX,ROUND,SHA,TRUNC,stock

OLD="docs/evidence/2220-avcam-four-channel-calibration-coefficient-interpolation.md"
REFS=("ed4af0c6","c3649228")


def verify(path,index,refs):
    image=stock(path)
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=d.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    assert op(0x63d44d24)==("bl",f"#{MIX:#x}")
    assert op(0x6398977a)==("ldrb.w","r3, [r3, #0x26a]")
    assert op(0x63989780)==("bne.w","#0x63989990")
    assert op(0x63989b9e)[0]=="pop.w"
    word=lambda a:unpack_from("<I",image,a-BASE)[0]
    assert ((0x63989728+word(0x63989ba4)+word(0x63989ba8))&0xffffffff)==0x645a99a8
    assert word(0x645a99a8)==CAL
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        ds=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert ds.get(MIX,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(MIX,)).fetchall()==[(1184,"code","prologue")]
        incoming=db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(MIX,)).fetchall()
        assert len(incoming)==31 and (0x63d44d24,0x63d44d06,"bl") in incoming
        assert len({owner for _,owner,_ in incoming})==10
        assert all(kind=="bl" and op(pc)==("bl",f"#{MIX:#x}") for pc,_,kind in incoming)
        for target,count in ((CELL,32),(TRUNC,15),(ROUND,15)):
            calls=db.execute("select site_va,kind from call_edge where caller_va=? and callee_va=?",(MIX,target)).fetchall()
            assert len(calls)==count
            assert all(kind=="bl" and op(pc)==("bl",f"#{target:#x}") for pc,kind in calls)
    prior={}
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=MIX for row in map(json.loads,text.splitlines()))
        hit=subprocess.run(["git","grep","-il","6398970c",ref,"--","docs/evidence","docs/map/sources","docs/avcam-map"],
                           capture_output=True,text=True)
        assert hit.returncode in (0,1) and not hit.stderr
        if hit.stdout:
            assert hit.stdout.splitlines()==[f"{ref}:{OLD}"]
            earlier=subprocess.check_output(["git","show",f"{ref}:{OLD}"],text=True)
            assert "| `0x6398970c` | 1184 | DECOMPILED |" in earlier
            prior[ref]="DECOMPILED"
        else:
            prior[ref]="UNMAPPED"
    assert prior.get("ed4af0c6","UNMAPPED")=="UNMAPPED"
    assert prior.get("c3649228","DECOMPILED")=="DECOMPILED"
    print(json.dumps(dict(image=SHA,entry=hex(MIX),size=1184,shard="S9R",prior=prior)))


if __name__=="__main__":
    verify(sys.argv[1],sys.argv[2],sys.argv[3:] or REFS)
```
