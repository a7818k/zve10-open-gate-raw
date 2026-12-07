# E2301 — ShapeQsrfShd color selection and signed output scaling

The exact 372-byte S9R entry at `0x6398a2bc` contains the stock `YC: ShapeQsrfShd: color invalid %x` label. Membership resolves its original literal and verifies all eight incoming BLs from two YC callers. Seven original BL sites invoke the E2226 interpolator at `0x6398970c`. The admitted numerical routes execute the original entry through its native return using aligned private photo-calibration source and output records.

| Original color selector | Interpolation selector order | Default four output lanes before scale |
| --- | --- | --- |
| 0 | 29, 28, 31, 30 | Four native interpolated values |
| 1, 2 | No interpolation | Four zeros |
| 3 | 33, 32, 35, 34 | Four native interpolated values |

The four native interpolation outputs retain the same order in the final output record. Original code then reads byte +0x1d4 through packaged slot `0x645a99a8`. If it equals one, it clears lanes 1 and 3 using zero-based numbering. The fifth output starts at zero. The original override pointer is in packaged slot `0x645acd50`. When bit zero of its byte +0x140 is set, a color-indexed group of five signed halfwords at `+0x110 + 10 × color` replaces all five lanes, after the clearing rule. For an admitted scale word 0–255, the original signed divisions write the first four outputs as `trunc(lane × scale / 255)`. Truncation is toward zero. The fifth sign-extended output skips scaling. Native stores occur at output +0xc, +8, +4, +0x10, and +0. Native r0 retains output +0.

E2226 establishes the shared numerical child. This verification prepares the two stock-shaped grid bank layouts for selectors 28–35 and uses the original child, original sample reader, and original rounders. It checks the selector passed at each call, each corner coordinate, the signed scaled numerator and divisor, five ordered writes, native return, saved registers, and adjacent stack and output bytes. Each original extraction completes 3,072 native host returns covering both grid depths, repeated singleton and distinct neighbors, separate rounding modes, populated and null calibration banks, three clearing-byte values, four scales, and all four color selectors with and without the final override.

The result supports UNMAPPED → DECOMPILED for the host only. The invalid-color path remains outside the replay at its original logger boundary. All child grades remain separate. E2220 includes `0x6398a2bc` only as the exclusive upper bound of a previous literal range, which supplies no prior function credit. Membership checks the original row, branch instructions, packaged slots, and prior attribution against `b0716cbf` and `8dfdac7e`.

## Reproduction

Save both Python blocks under `PACKET`. Run from the repository root using Python with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party 58,144-function SQLite index. Both original ILCE-6400 v2.00 ORIL extractions are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf baf529da
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf baf529da
```

Both receipts hash to `53f81cf627cc8f4fa7541fd3e345dd820eb0e521f5d5ef3df621d820a2802b39`. Optional trailing revisions select already available pre-credit views.

### verify.py

```python
"""Verify the stock ShapeQsrfShd calculation with original calibration interpolation."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack,pack_into
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
HOST,MIX,CELL,DIV=0x6398a2bc,0x6398970c,0x63983914,0x635d9da0
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP1,MAP2,BANK=(0x22400000+4096*i for i in range(5))
STACK,OUT,RET=(0x22500000+4096*i for i in range(3))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=0xffffffff
CODE=((HOST,0x6398a2d4),(0x6398a2d8,0x6398a324),(0x6398a32e,0x6398a35e),
      (0x6398a362,0x6398a3ba),(0x6398a3d0,0x6398a404),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),
      (DIV,0x635da022))
RO=((0x645a9000,0x645aa000),(0x645ac000,0x645ad000))
SEQ=((29,28,31,30),(),(),(33,32,35,34))


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16_674_456 and sha256(raw).hexdigest()==SHA
    assert raw[0x6398a2d4-BASE:0x6398a2d8-BASE]==bytes((2,45,45,20))
    assert raw[0x6398a35e-BASE:0x6398a362-BASE]==bytes((2,13,24,35))
    for slot,pointer in ((0x645a99a8,CAL),(0x645acd50,OVERRIDE)):
        assert raw[slot-BASE:slot-BASE+4]==pack("<I",pointer)
    return raw


def trunc(n,d):
    return n//d if n>=0 else -((-n)//d)


def blend(a,b,f,rounded):
    n=(b-a)*f
    return a+trunc(n+(128 if n>=0 else -128)*rounded,256)


def bank_value(selector,i):
    return ((i*i*23+i*113+selector*107)%561)-280


def bank_index(selector):
    return selector-27 if selector<32 else selector-16


def oracle(selector,dims,at,fractions,rounded,depth,absent):
    read_corners=[]

    def value(dx,dy,dz,dw):
        i,j,k,m=(coord+(inc if dim>1 else 0)
                 for coord,dim,inc in zip(at,dims,(dx,dy,dz,dw),strict=True))
        flat=((i*dims[1]+j)*dims[3]+m) if selector>=30 else (
             ((i*dims[1]+j)*dims[2]+k)*dims[3]+m)
        read_corners.append((i,j,k,m))
        return 0 if absent else bank_value(selector,flat)

    def plane(z):
        corner={(x,y,w):value(x,y,z,w) for x,y,w in product(range(2),repeat=3)}
        x={(y,w):blend(corner[0,y,w],corner[1,y,w],fractions[0],rounded)
           for y,w in product(range(2),repeat=2)}
        y=[blend(x[j,0],x[j,1],fractions[3],rounded) for j in range(2)]
        return blend(*y,fractions[1],rounded)

    first=plane(0)
    if depth:
        first=blend(first,plane(1),fractions[2],rounded)
    return first,read_corners


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in code_pages|{a for a,_ in RO}:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in code_pages else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (SRC,GRID,MAP1,MAP2,CAL&~4095,OVERRIDE&~4095):
        vm.mem_map(p,4096,u.UC_PROT_READ)
    vm.mem_map(BANK,4*4096,u.UC_PROT_READ)
    stack,out,ret,sp=STACK,OUT,RET,SP
    vm.mem_map(stack,4096)
    vm.mem_map(out,4096)
    vm.mem_map(ret,4096,u.UC_PROT_EXEC)
    calls,reads,stores,divs=[],[],[],[]
    digest=sha256()

    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc==MIX:
            assert cpu.reg_read(R[0])==SRC
            calls.append(cpu.reg_read(R[1]))
        elif pc==CELL:
            f=cpu.reg_read(arm.UC_ARM_REG_SP)
            aux=cpu.mem_read(f,8)
            reads.append((cpu.reg_read(R[1]),cpu.reg_read(R[2]),cpu.reg_read(R[3]),
                          int.from_bytes(aux[:4],"little"),int.from_bytes(aux[4:],"little")))
        elif pc==DIV:
            divs.append((cpu.reg_read(R[0]),cpu.reg_read(R[1])))

    def access(_,kind,a,n,value,__):
        if sp-0x200<=a<a+n<=sp:
            return
        if kind==u.UC_MEM_WRITE:
            assert out<=a<a+n<=out+20,(hex(a),n)
            stores.append((a-out,n,value&MASK))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in (
            (HOST,0x6398a414),(0x63989ba4,0x63989bac),(CELL,0x6398443c),(SRC,SRC+0x134),(GRID,GRID+0x14),
            (MAP2,MAP2+20*4),(BANK,BANK+4*4096),(CAL+0x1d4,CAL+0x1d5),
            (CAL+0x26a,CAL+0x26b),(OVERRIDE+0x110,OVERRIDE+0x141),*RO)),(hex(a),n)

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    n=0
    for color,shape,frac,rounded,depth,policy,override,scale,masked in product(
        range(4),(((2,2,2,2),(0,0,0,0)),((1,2,1,2),(0,0,0,0))),
        ((128,91,209,17),(0,256,128,256)),(False,True),(0,1),(0,1,2),(0,1),(0,1,113,255),(0,1)):
        dims,at=shape
        grid=bytearray(4096)
        grid[:4]=bytes(dims)
        pack_into("<2I",grid,0xc,MAP1,MAP2)
        source=bytearray(4096)
        source[0x10c]=depth
        pack_into("<I",source,0x130,GRID)
        for i,(coord,fraction) in enumerate(zip(at,frac,strict=True)):
            source[0x8e+4*i]=coord
            pack_into("<H",source,0x90+4*i,fraction)
        pointers=bytearray(4096)
        expected_reads=[]
        expected=[]
        for j,selector in enumerate(SEQ[color]):
            absent=masked and j==1
            addr=BANK+j*4096
            pack_into("<I",pointers,4*bank_index(selector),0 if absent else addr)
            vm.mem_write(addr,pack("<16h",*(bank_value(selector,i) for i in range(16))))
            value,coords=oracle(selector,dims,at,frac,rounded,depth,absent)
            expected_reads.extend((selector,*xy) for xy in coords)
            expected.append(value)
        wanted=([0]*4 if not expected else expected)+[0]
        if policy==1:
            wanted[1]=wanted[3]=0
        overrides=[-301-color,99+color,-17-color,217+color,7+color]
        if override:
            wanted=overrides
        result=[trunc(x*scale,255)&MASK for x in wanted[:4]]+[wanted[4]&MASK]
        vm.mem_write(SRC,bytes(source))
        vm.mem_write(GRID,bytes(grid))
        vm.mem_write(MAP1,bytes(4096))
        vm.mem_write(MAP2,bytes(pointers))
        vm.mem_write(CAL+0x1d4,bytes((policy,)))
        vm.mem_write(CAL+0x26a,bytes((rounded,)))
        vm.mem_write(OVERRIDE+0x140,bytes((override,)))
        vm.mem_write(OVERRIDE+0x110+10*color,pack("<5h",*overrides))
        vm.mem_write(stack,b"\x9b"*4096)
        vm.mem_write(out,b"\xa3"*4096)
        seeds=[out,SRC,scale,color]+[0x6c850000+i for i in range(4,13)]
        for r,v in zip(R,seeds,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,sp)
        vm.reg_write(arm.UC_ARM_REG_LR,ret|1)
        calls.clear()
        reads.clear()
        stores.clear()
        divs.clear()
        vm.emu_start(HOST|1,ret,count=11000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==ret and vm.reg_read(arm.UC_ARM_REG_SP)==sp
        assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
        assert vm.reg_read(R[0])==result[0]
        assert calls==list(SEQ[color]) and reads==expected_reads
        assert divs==[(wanted[j]*scale&MASK,255) for j in (3,2,1,0)]
        assert stores==[(4*j,4,result[j]) for j in (3,2,1,4,0)]
        assert bytes(vm.mem_read(out,4096))==pack("<5I",*result)+b"\xa3"*4076
        assert vm.mem_read(stack,0x600)==b"\x9b"*0x600 and vm.mem_read(sp,0x800)==b"\x9b"*0x800
        digest.update(repr((color,shape,frac,rounded,depth,policy,override,scale,masked,calls,reads,stores)).encode())
        n+=1
    return dict(image=SHA,returns=n,trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Establish the exact ShapeQsrfShd row and original named optical calls."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,HOST,MIX,stock

BLS=(0x6398a2dc,0x6398a2e6,0x6398a2f0,0x6398a300,0x6398a30a,0x6398a314,0x6398a31e)
CALLERS=((0x6398b5a0,(0x6398b608,0x6398b62c,0x6398b662,0x6398b686,0x6398b752,0x6398b77a)),
         (0x6398c468,(0x6398c50a,0x6398c532)))
E2220="docs/evidence/2220-avcam-four-channel-calibration-coefficient-interpolation.md"
REFS=("b0716cbf","baf529da")


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(image,index,refs):
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        ins,=dec.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return ins.mnemonic,ins.op_str

    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]

    for pc in BLS:
        assert op(pc)==("bl",f"#{MIX:#x}")
    incoming=[(pc,owner,"bl") for owner,sites in CALLERS for pc in sites]
    for pc,_,_ in incoming:
        assert op(pc)==("bl",f"#{HOST:#x}")
    assert op(0x6398a324)==("ldr","r0, [pc, #0xe0]")
    assert op(0x6398a328)==("add","r0, pc")
    assert ((0x6398a32c+word(0x6398a408))&0xffffffff)==0x63f269a3
    label=b"YC: ShapeQsrfShd: color invalid %x\0"
    assert image[0x63f269a3-BASE:0x63f269a3-BASE+len(label)]==label
    assert op(0x6398a2ca)==("add","r6, pc")
    offset=(0x6398a2ce+word(0x6398a404))&0xffffffff
    assert offset==0x645a21e4
    assert offset+word(0x6398a40c)==0x645a99a8
    assert offset+word(0x6398a410)==0x645acd50
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(HOST,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(HOST,)).fetchall()==[
            (372,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (HOST,)).fetchall()==incoming
        assert db.execute("select site_va from call_edge where caller_va=? and callee_va=? order by site_va",
                          (HOST,MIX)).fetchall()==[(pc,) for pc in BLS]
    checked=[]
    for ref in refs:
        commit=git("rev-parse",ref).strip()
        for name in ("leaf-functions","setting-functions"):
            raw=git("show",f"{commit}:docs/avcam-map/{name}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0)!=HOST for line in raw.splitlines())
        matches=git("grep","-in","6398a2bc",commit,"--","docs/evidence","docs/avcam-map","docs/map/sources").splitlines()
        row,=matches
        _,path,_,body=row.split(":",3)
        assert path==E2220 and "(0x6398a2b0,0x6398a2bc)" in body
        checked.append(commit)
    return dict(image=SHA,entry=hex(HOST),index_size=372,incoming=len(incoming),outgoing_interp=len(BLS),refs=checked)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
