# E2456 — Optical-grid sampling from original coefficient producers

Two stock ILCE-6400 v2.00 optical sampler rows advance from **DECOMPILED to SPEC_READY** for their measured local contracts. The fixed inventory and tag grades stay unchanged. Both entries are S9R code/prologue rows. Their native entries, index keys and authenticated body spans coincide.

| Fixed key | Indexed bytes | Verified native body | Original incoming BLs |
| --- | ---: | --- | --- |
| `0x63d1ab2c` | 244 | 93 of 93 instructions | `0x63d1ac3c` in reflection adapter, `0x63d1b0ac` in fold adapter |
| `0x63d1b01a` | 74 | 29 of 31 instructions. The two zero-step instructions are excluded by both stock callers | `0x63d1b358` and `0x63d1b398` in `0x63d1b2ce` |

At pin `65ef8e79` both exact entries have only their E7020 DECOMPILED ledger rows, at lines 1848 and 1850 of `linked-decompiled-functions-3.jsonl`. Those ledgers remain identical at optical packet baseline `80594817`. E2448 added independent bilinear arithmetic evidence and held the grade. The direction wrappers, reflection and fold adapters, normalized image caller and quadratic parent already have SPEC_READY credit and receive none here. The generator and its children remain outside this packet's grade accounting.

## Bilinear kernel and stock delivery of the grid it samples

The kernel treats both axes as signed Q16 coordinates and uses Q13 fractions from the low 13 bits. A normal cell (n=0 through 7) selects adjacent grid indices (n+1,n+2). Coordinates below the normal cells select index 1 twice, and those above them select index 9 twice. For each of the two X columns, the kernel interpolates between the Y rows using an arithmetic shift by 13. It then interpolates between those two results with the X fraction, following the original integer truncation order. A positive half bias precedes the arithmetic axis shift after multiplying by the axis scale. The sign flag selects addition or subtraction. The kernel writes the Y correction first and reads the corrected Y position for X, keeping the original X cell and fraction. Its final r0 is the corrected X word.

Each extraction verifies 576 direct kernel returns and 324 returns through each of its two original native callers. The image-derived adapter cases use normalized inputs in [0, 65536]. Signed values outside this interval are separately marked as direct arithmetic controls. Those controls cover E2448's missing negative-X initialization instructions. Every call checks the eight ordered grid halfword reads, two ordered kernel stores, surrounding bytes, preserved registers and SP, and the original return. The controls retain both native signed routes, and use readable, disjoint grids with no callbacks or modified code.

A second replay checks material delivery of generator output to the stock image caller. It takes the E2455 ordinary producer route through `0x6388562e`, continues through native grid postprocessing at `0x63885718` and `0x63885722`, and reaches the last descriptor store before `0x638858be`. The two plane pointers in the descriptor come from the parent fixture, matching the original earlier paired load at `0x638855f2`. Native publication supplies the mode, scale and shift fields used by the image caller. This adds evidence past E2455's first return boundary and differs from E2448's independently prepared consumer grids.

The runner then calls original image sampler `0x638859c0` in the same VM with that descriptor and the same untouched plane allocations. It checks all eight actual kernel read addresses against the generated cells, all final image-coordinate words against the arithmetic oracle, and unchanged descriptors and grids. It runs 96 producer-to-sampler pairs per extract across four phase queries, two signed slab surfaces, three in-frame fractional image positions, both direction signs and two staged postprocessing magnitudes. Native postprocessing changes at least one sampled coefficient in every pair. The staged bank's 9-by-9 interior is independently checked before postprocessing. The two stages are separate original invocations on shared data. The generator suffix starts with a prepared caller frame and finite increasing knot grid. This does not establish a stock camera lifecycle from acquisition to sampling or identify a packaged lens file as the origin of the slab record.

## Quadratic sampler and its sole original owner

The complete parent `0x63d1b2ce` interpolates eight signed halfword coefficients from the bank using the stock phase-key selector. It inserts the leading zero, then calls the sampler ten times at coordinates 8 through 80 in steps of eight, with spacing 10 and nine samples. It converts those results into signed 16-bit output coefficients. The second original BL supplies coordinate -1 and spacing 1 to extrapolate from the first three emitted coefficients. Both BL sites supply spacing as an immediate. The zero-square exit at `0x63d1b060` and `0x63d1b062` is therefore excluded through all verified indexed callers.

For coordinate (t), spacing (h) and count (n), the native loop subtracts (h) and advances the starting index while (t>h) and the start index is below (n-3). For the selected samples (a,b,c) and the residual coordinate (t), the numerator is:

```text
a × (t − h) × (t − 2h) − 2 × b × t × (t − 2h) + c × t × (t − h)
```

The sampler uses 32-bit intermediate arithmetic and signed division by (2h²), truncating toward zero. It reads only the selected three words. The parent uses the original packaged neutral attenuation fields, sparse staged signed halfwords in two increasing phase layouts, six queries whose integer parts span both endpoint clamps and spatial interpolation, and two output shifts. It also exercises the original parent's explicit scale-zero output control separately from its positive scale case. Each extract verifies 96 complete parent returns, 1,056 sampler returns, the ordered three-sample reads and division operands of each call, and 12 stores forming the exact 24-byte parent output. The original source storage and callee-saved registers are preserved. The runtime producer of the staged source coefficients remains open.

The first exploratory run passed a host bytearray directly to Unicorn and failed before guest execution. Subsequent guard stops identified the parent's readback of its emitted coefficients and the end of the reflection adapter. The final replay admits the measured read and exact adapter extent. These were harness corrections.

## Reproduction

Save the accompanying verifier as `replay2456.py` and the shared E2450 `index_identity.py` next to it. Run from the repository root with Python assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. The verifier checks the 16,674,456-byte ORIL stock image at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, and the relocation-safe 58,144-row SQLite logical digest `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. The verifier reads the two exact prior rows from the checkout’s `docs/avcam-map/linked-decompiled-functions-3.jsonl`. It uses no Git history or ignored fixture files. It rejects optimized Python before reading its inputs. Use a corrected index or build one from the stock image:

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2456.py" "$IMAGE_A" "$INDEX" > "$PACKET/2456-a.json"
python -B "$PACKET/replay2456.py" "$IMAGE_B" "$INDEX" > "$PACKET/2456-b.json"
cmp "$PACKET/2456-a.json" "$PACKET/2456-b.json"
```

The two byte-identical receipts have SHA-256 `dea66eea1934abd18d286622c8092a47db213427a1e5465b3bbbf1c1089ca155`.

## replay2456.py

```python
"""Reproduce the two ILCE-6400 optical samplers and their stock callers."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack, unpack_from
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from index_identity import verify_index

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
QUAD, PARENT, BILIN = 0x63d1b01a, 0x63d1b2ce, 0x63d1ab2c
REFLECT,FOLD = 0x63d1ac20,0x63d1b064
REGS = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
DATA, STACK, RET = 0x20000000, 0x21000000, 0x22000000
SP = STACK+0x800
DESC, PHASES, HOLDER, BANK, DEST = (DATA+i*0x100 for i in (0,1,2,3,9))
DIV32 = (0x635d9b28,0x635da034)
DIV64 = (0x63ac40c8,0x63ac4510)
SCALE_CODE = (0x63887e54,0x63887e6c)
SCALE_DATA = ((0x63887e6c,0x63887e78),(0x645aae60,0x645aae64),
              (0x645a5de4,0x645a5de8),(0x6431698a,0x6431698c),
              (0x64316784,0x64316786))


def signed32(n):
    return ((n+0x80000000)&0xffffffff)-0x80000000


def trunc(n,d):
    assert d>0
    return (abs(n)//d)*(-1 if n<0 else 1)


def quad(t,h,samples):
    idx=0
    while t>h and idx<len(samples)-3:
        t-=h
        idx+=1
    a,b,c=samples[idx:idx+3]
    numerator=signed32(a*(t-h)*(t-2*h)-2*b*t*(t-2*h)+c*t*(t-h))
    return trunc(numerator,2*h*h),(idx,idx+1,idx+2),numerator


def bilinear(x,y,gx,gy,scales,shifts,subtract):
    def idx(n):
        whole, frac=divmod(n,8192)
        return min(9,max(1,whole+1)),min(9,max(1,whole+2)),frac

    def mix(a,b,f):
        return a+((b-a)*f>>13)

    cols=idx(x)
    point=[x,y]
    reads=[]
    for axis,grid in ((1,gy),(0,gx)):
        x0,x1,fx=cols
        y0,y1,fy=idx(point[1])
        cells=((y0,x0),(y0,x1),(y1,x0),(y1,x1))
        reads.extend((axis,r,c) for r,c in cells)
        a,b,c,d=(grid[r][col] for r,col in cells)
        delta=mix(mix(a,c,fy),mix(b,d,fy),fx)
        shift=shifts[axis]
        delta=signed32(delta*scales[axis]+(1<<(shift-1)))>>shift
        point[axis]+= -delta if subtract else delta
    return tuple(point),reads


class Native:
    def __init__(self,image,code,data,fixtures,writes,args,stack=b""):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.code=code
        self.read=(*data, *writes, *((a,a+len(b)) for a,b in fixtures), (SP-0x200,SP+len(stack)))
        self.writes=writes
        cp={a for lo,hi in code for a in range(lo&-4096,(hi+4095)&-4096,4096)}
        dp={a for lo,hi in data for a in range(lo&-4096,(hi+4095)&-4096,4096)}
        for page in cp|dp:
            vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in cp else 0))
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(DATA,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_write(DATA,b"\xa5"*4096)
        for a,b in fixtures:
            vm.mem_write(a,bytes(b))
        vm.mem_write(SP,stack)
        self.initial=bytes(vm.mem_read(DATA,4096))
        self.init=(*args,*[0xabcd0000+i for i in range(len(args),13)])
        for r,v in zip(REGS,self.init,strict=True):
            vm.reg_write(r,v&0xffffffff)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        self.trace=[]
        self.memory=[]
        self.callbacks={}
        vm.hook_add(u.UC_HOOK_CODE,self.on_code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.on_memory)

    def on_code(self,vm,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in self.code),hex(pc)
        self.trace.append(pc)
        if pc in self.callbacks:
            self.callbacks[pc]()

    def on_memory(self,vm,kind,a,n,v,_):
        pc=self.trace[-1]
        if kind==u.UC_MEM_WRITE:
            if SP-0x200<=a<a+n<=SP:
                if pc == 0x63d1ac0c:
                    self.memory.append((pc,kind,a,n,v))
                return
            assert any(lo<=a<a+n<=hi for lo,hi in self.writes),(hex(pc),hex(a),n)
        else:
            assert any(lo<=a<a+n<=hi for lo,hi in self.read),(hex(pc),hex(a),n)
        self.memory.append((pc,kind,a,n,v))

    def run(self,entry):
        self.vm.emu_start(entry|1,RET,count=16000)
        assert self.vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert self.vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(self.vm.reg_read(r) for r in REGS[4:12])==self.init[4:12]

    def word(self,reg):
        return self.vm.reg_read(REGS[reg])

    def check_data(self,a,b):
        off=a-DATA
        assert bytes(self.vm.mem_read(DATA,4096))==self.initial[:off]+b+self.initial[off+len(b):]


def quad_case(image,keys,phase,output_scale,shift,seed):
    coeffs=[[(-1 if i%2 else 1)*(9+4*i+seed*(j+1))+j*6 for i in range(8)]
            for j in range(len(keys))]
    bank=bytearray(len(keys)*0x144)
    for j,row in enumerate(coeffs):
        for i,v in enumerate(row):
            pack_into("<h",bank,j*0x144+0x14+0x14*i,v)
    desc=bytearray(0x40)
    pack_into("<B",desc,0xc,len(keys))
    pack_into("<2I",desc,0x10,PHASES,HOLDER)
    pack_into("<H",desc,0x24,output_scale)
    pack_into("<B",desc,0x38,shift)
    pack_into("<H",desc,0x3c,phase)
    fixtures=((DESC,desc),(PHASES,bytes(keys)),(HOLDER,pack("<3I",0,0,BANK)),(BANK,bank))
    code=((QUAD,QUAD+74),(PARENT,PARENT+214),(0x63d1b0d6,0x63d1b13c),
          SCALE_CODE,DIV32,DIV64)
    run=Native(image,code,SCALE_DATA,fixtures,((DEST,DEST+24),),(DESC,DEST))
    calls=[]
    returns=[]
    divisions=[]
    def on_divide():
        if run.vm.reg_read(arm.UC_ARM_REG_LR)==0x63d1b05f:
            divisions.append((signed32(run.word(0)),run.word(1)))
    def on_call():
        a,h,p,n=(run.word(r) for r in range(4))
        site=run.vm.reg_read(arm.UC_ARM_REG_LR)-5
        raw=unpack(f"<{n}i",run.vm.mem_read(p,4*n))
        calls.append((site,signed32(a),h,raw))
        assert p==SP-0x50
    run.callbacks={QUAD:on_call,0x635d9da0:on_divide,0x63d1b35c:lambda:returns.append(signed32(run.word(0))),
                   0x63d1b39c:lambda:returns.append(signed32(run.word(0)))}
    run.run(PARENT)
    key=phase>>7
    if key<keys[0]:
        lo,hi,q=0,0,0
    elif key>=keys[-1]:
        lo=hi=len(keys)-1
        q=0
    else:
        hi=next(i for i,v in enumerate(keys) if v>key)
        lo=hi-1
        d=(keys[hi]-keys[lo])*128
        q=((phase-keys[lo]*128)*65536+d//2)//d
    samples=(0,*(a+((b-a)*q>>16) for a,b in zip(coeffs[lo],coeffs[hi],strict=True)))
    expected_runs=[quad(i*8,10,samples) for i in range(1,11)]
    oracle=[result for result,_,_ in expected_runs]
    emit=[trunc(-v*(10<<(15-shift)),i*output_scale) if output_scale else 0
          for i,v in enumerate(oracle,1)]
    assert all(-32768<=v<32768 for v in emit),emit
    extrap,indices,numerator=quad(-1,1,emit[:3])
    assert divisions==[(num,200) for _,_,num in expected_runs]+[(numerator,2)]
    selected_reads=[(a-SP+0x50,n) for pc,k,a,n,_ in run.memory
                    if k==u.UC_MEM_READ and pc in (0x63d1b03e,0x63d1b042,0x63d1b050)]
    assert selected_reads==[(4*i,4) for _,idx,_ in [*expected_runs,(extrap,indices,numerator)] for i in idx]
    expected=pack("<H11h",11,extrap,*emit)
    assert calls==[(0x63d1b358,i*8,10,samples) for i in range(1,11)]+[(0x63d1b398,-1,1,tuple(emit[:3]))]
    assert returns==[*oracle,extrap]
    assert [(a,n,v&0xffff) for _,k,a,n,v in run.memory if k==u.UC_MEM_WRITE]==[
         (DEST,2,11),*((DEST+2*(i+2),2,v&0xffff) for i,v in enumerate(emit)),(DEST+2,2,extrap&0xffff)]
    run.check_data(DEST,expected)
    return dict(phase=phase,keys=keys,shift=shift,output_scale=output_scale,fixture_seed=seed,
                sample_indices=[lo,hi,q],calls=calls,returns=returns,output=expected.hex(),
                selected_reads=selected_reads,divisions=divisions,
                trace_sha256=sha256(b"".join(pack("<I",pc) for pc in run.trace)).hexdigest()),run.trace


def bilin_case(image,entry,point,sign,seed):
    gx=[[3*x*y-13*y+3*x-51+seed for x in range(11)] for y in range(11)]
    gy=[[-x*y+11*y-(5+seed)*x+39 for x in range(11)] for y in range(11)]
    scales=(21,48)
    shifts=(4,6)
    x,y=point
    rpoint=point
    if entry==REFLECT:
        rpoint=(65536-x,65536-y)
    if entry==FOLD:
        rpoint=(abs(2*x-65536),abs(2*y-65536))
    predicted,picks=bilinear(*rpoint,gx,gy,scales,shifts,sign)
    grx,gry,scale,shift,xy=DESC,PHASES,HOLDER,BANK,DEST
    fixtures=((grx,pack("<121h",*(v for row in gx for v in row))),
              (gry,pack("<121h",*(v for row in gy for v in row))),
              (scale,pack("<2I",*scales)),(shift,pack("<2I",*shifts)),(xy,pack("<2i",x,y)))
    code=((BILIN,BILIN+244),(REFLECT,REFLECT+52),(FOLD,FOLD+114))
    run=Native(image,code,(),fixtures,((xy,xy+8),),(grx,gry,scale,shift),pack("<2I",xy,sign))
    calls=[]
    def enter():
        p,s=unpack("<2I",run.vm.mem_read(run.vm.reg_read(arm.UC_ARM_REG_SP),8))
        calls.append((unpack("<2i",run.vm.mem_read(p,8)),s,p))
        assert tuple(run.word(i) for i in range(4))==(grx,gry,scale,shift)
    run.callbacks={BILIN:enter}
    run.run(entry)
    assert len(calls)==1 and calls[0][:2]==(rpoint,sign)
    chosen=[(a,n) for pc,k,a,n,_ in run.memory if k==u.UC_MEM_READ and
            (grx<=a<grx+242 or gry<=a<gry+242)]
    assert chosen==[((gry if axis else grx)+2*(r*11+c),2) for axis,r,c in picks]
    kernel_stores=[(a,n,v&0xffffffff) for pc,k,a,n,v in run.memory
                   if k==u.UC_MEM_WRITE and BILIN<=pc<BILIN+244 and a in (calls[0][2],calls[0][2]+4)]
    if entry==BILIN:
        assert signed32(run.word(0))==predicted[0]
    result=predicted
    if entry==REFLECT:
        result=tuple(65536-v for v in result)
    if entry==FOLD:
        result=tuple((65536+(-v if raw<32768 else v))>>1 for raw,v in zip(point,result,strict=True))
    run.check_data(xy,pack("<2i",*result))
    return dict(entry=hex(entry),point=point,sign=sign,seed=seed,reads=chosen,result=result,
                trace_sha256=sha256(b"".join(pack("<I",pc) for pc in run.trace)).hexdigest()),run.trace


def run_samplers(image):
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert u.__version__=="2.1.4"
    assert unpack_from("<h",image,0x6431698a-BASE)[0]==0
    assert unpack_from("<h",image,0x64316784-BASE)[0]==0
    quad_rows=[]
    quad_pcs=set()
    for keys,phase,scale,shift,seed in product(((5,30,69),(5,30,69,100)),(2,5,21,30,59,101),(0,192),(8,10),(0,2)):
        row,trace=quad_case(image,keys,phase*128+(13 if phase in (21,59) else 0),scale,shift,seed)
        quad_rows.append(row)
        quad_pcs.update(a for a in trace if QUAD<=a<QUAD+74)
    bilin_rows=[]
    bilin_pcs=set()
    # Negative X and >1 coordinates are signed kernel-local clamp controls.
    base=(0,1,8191,8192,27001,32768,57344,65535,65536)
    for entry in (BILIN,REFLECT,FOLD):
        coords=((-8193,-1,*base,71111) if entry==BILIN else base)
        for sign,seed,x,y in product((0,1),(0,1),coords,coords):
            row,trace=bilin_case(image,entry,(x,y),sign,seed)
            bilin_rows.append(row)
            bilin_pcs.update(a for a in trace if BILIN<=a<BILIN+244)
    assert set(range(0x63d1b060,0x63d1b064,2)).isdisjoint(quad_pcs)
    assert len(quad_pcs)==29, sorted(map(hex,quad_pcs))
    assert len(bilin_pcs)==93, sorted(map(hex,bilin_pcs))
    return dict(image=SHA,quadratic=quad_rows,bilinear=bilin_rows,
                quadratic_pcs=sorted(map(hex,quad_pcs)),bilinear_pcs=sorted(map(hex,bilin_pcs)))


BRIDGE_START, BRIDGE_PUBLISH, BRIDGE_END = 0x63885606,0x63885872,0x638858be
BRIDGE_DESC,BRIDGE_KNOTS,BRIDGE_HOLDER,BRIDGE_SLABS,BRIDGE_XGRID,BRIDGE_YGRID,BRIDGE_DIM,BRIDGE_X,BRIDGE_Y=(DATA+i*0x100 for i in (0,1,2,3,9,10,11,12,13))
BRIDGE_FLAG=0x64316974
BRIDGE_GOT=0x645a21e4
IMG_CALLER=0x638859c0
BRIDGE_GEN=0x63d1b13c


def bridge_case(image,query,seed,point,sign,edge_strength):
    knots=(12,28,76,151)
    slabs=[[[((-1)**(x+y+axis+seed))*(30+3*x+11*y)+k*(y-x+axis+7)
              for y in range(9) for x in range(9)] for axis in (0,1)] for k in range(4)]
    fixtures=(
        (BRIDGE_DESC,pack("<2I",BRIDGE_XGRID,BRIDGE_YGRID)+b"\xa5"*28),
        (BRIDGE_KNOTS,bytes(knots)),(BRIDGE_HOLDER,pack("<3I",0,0,BRIDGE_SLABS)),
        (BRIDGE_SLABS,pack("<648h",*(v for slab in slabs for plane in slab for v in plane))),
        (BRIDGE_XGRID,b"\xd3"*242),(BRIDGE_YGRID,b"\xd3"*242),
        (BRIDGE_DIM,pack("<2H",640,480)),(BRIDGE_X,pack("<i",point[0])),(BRIDGE_Y,pack("<i",point[1])),
    )
    stack=bytearray(0xcc)
    p=0x30
    stack[p+1]=1
    stack[p+5]=1
    stack[p+0xc]=len(knots)
    pack_into("<I",stack,p+8,2)
    pack_into("<2I",stack,p+0x10,BRIDGE_KNOTS,BRIDGE_HOLDER)
    stack[p+0x28:p+0x2a]=b"\x01\x01"
    pack_into("<2H",stack,p+0x2a,21,48)
    stack[p+0x38:p+0x3a]=b"\x04\x06"
    pack_into("<H",stack,p+0x3c,query)
    pack_into("<H",stack,p+0x26,edge_strength)
    code=((BRIDGE_START,0x6388565c),(0x63885710,0x63885744),(BRIDGE_PUBLISH,BRIDGE_END),
          (BRIDGE_GEN,0x63d1b2ce),(0x63d1b0d6,BRIDGE_GEN),SCALE_CODE,DIV32,(0x63d1a9fe,0x63d1ab2c),
          (0x63d1ac52,0x63d1ad94),(0x63884f58,0x63884f74),(0x63d1ccb6,0x63d1ccd0),
          (0x63885518,0x63885556),(IMG_CALLER,0x63885a6c),(FOLD,FOLD+114),(REFLECT,REFLECT+52),(BILIN,BILIN+244))
    reads=(*SCALE_DATA,(BRIDGE_FLAG+3,BRIDGE_FLAG+4),(BRIDGE_FLAG+0x12,BRIDGE_FLAG+0x13),(BRIDGE_FLAG+0x1c,BRIDGE_FLAG+0x20),
           (0x638859bc,0x638859c0),(0x63885558,0x63885560),
           (0x63884f74,0x63884f78),(0x63885a6c,0x63885a74))
    writes=((BRIDGE_DESC+8,BRIDGE_DESC+36),(BRIDGE_XGRID,BRIDGE_XGRID+242),(BRIDGE_YGRID,BRIDGE_YGRID+242),(BRIDGE_X,BRIDGE_X+4),(BRIDGE_Y,BRIDGE_Y+4))
    run=Native(image,code,reads,fixtures,writes,(0,0,0,0,BRIDGE_DESC,BRIDGE_XGRID,BRIDGE_YGRID,0,0,0,BRIDGE_GOT,BRIDGE_FLAG),bytes(stack))
    cells_at_handoff={}
    def snapshot(key):
        cells_at_handoff[key]=tuple(bytes(run.vm.mem_read(a,242)) for a in (BRIDGE_XGRID,BRIDGE_YGRID))
    run.callbacks={0x63885632:lambda:snapshot("interior"),BRIDGE_PUBLISH:lambda:snapshot("postprocess")}
    run.vm.emu_start(BRIDGE_START|1,BRIDGE_END,count=16000)
    assert run.vm.reg_read(arm.UC_ARM_REG_PC)==BRIDGE_END
    assert run.vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert len(cells_at_handoff)==2
    phases=tuple(k*128 for k in knots)
    if query<phases[0]:
        lo=hi=0
        weight=0
    elif query>=phases[-1]:
        lo=hi=len(phases)-1
        weight=0
    else:
        hi=next(i for i,v in enumerate(phases) if v>query)
        lo=hi-1
        span=phases[hi]-phases[lo]
        weight=((query-phases[lo])*65536+span//2)//span
    for axis,plane in enumerate(cells_at_handoff["interior"]):
        expected_interior=bytearray(b"\xd3"*242)
        for i,(a,b) in enumerate(zip(slabs[lo][axis],slabs[hi][axis],strict=True)):
            pack_into("<h",expected_interior,0x18+2*(11*(i//9)+i%9),a+((b-a)*weight>>16))
        assert plane==expected_interior
    assert run.trace.count(BRIDGE_GEN)==run.trace.count(0x63d1aa1c)==run.trace.count(0x63d1ac52)==1
    descriptor=bytes(run.vm.mem_read(BRIDGE_DESC,36))
    assert unpack("<2I",descriptor[:8])==(BRIDGE_XGRID,BRIDGE_YGRID)
    assert descriptor[8:12]==bytes((1,1,4,6))
    assert unpack("<HHI",descriptor[20:28])==(21,48,0)
    gen_trace=sha256(b"".join(pack("<I",pc) for pc in run.trace)).hexdigest()
    before=bytes(run.vm.mem_read(DATA,4096))

    # The producer's original output descriptor and plane bytes stay at their native
    # addresses. The independent stock sampling entry receives that same descriptor.
    args=(BRIDGE_DESC,BRIDGE_DIM,BRIDGE_X,BRIDGE_Y,*[0xabcd0000+i for i in range(4,13)])
    for reg,val in zip(REGS,args,strict=True):
        run.vm.reg_write(reg,val)
    run.init=args
    run.vm.reg_write(arm.UC_ARM_REG_SP,SP)
    run.vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    run.vm.mem_write(SP,pack("<I",sign))
    run.callbacks={}
    run.trace.clear()
    run.memory.clear()
    run.run(IMG_CALLER)
    assert run.word(0)==0 and run.trace.count(BILIN)==run.trace.count(FOLD)==1
    def grid(raw):
        rows=unpack("<121h",raw)
        return tuple(rows[i:i+11] for i in range(0,121,11))
    gx,gy=(grid(raw) for raw in cells_at_handoff["postprocess"])
    normal=tuple((p<<8)//d for p,d in zip(point,(640,480),strict=True))
    folded=tuple(abs(2*v-65536) for v in normal)
    corrected,picks=bilinear(*folded,gx,gy,(21,48),(12,14),sign)
    unfolded=tuple((65536+(-v if raw<32768 else v))>>1 for raw,v in zip(normal,corrected,strict=True))
    expected=tuple((p*d)>>8 for p,d in zip(unfolded,(640,480),strict=True))
    assert [unpack("<i",run.vm.mem_read(a,4))[0] for a in (BRIDGE_X,BRIDGE_Y)]==list(expected)
    choices=[(a,w) for pc,k,a,w,_ in run.memory if k==u.UC_MEM_READ and BILIN<=pc<BILIN+244
             and (BRIDGE_XGRID<=a<BRIDGE_XGRID+242 or BRIDGE_YGRID<=a<BRIDGE_YGRID+242)]
    assert choices==[((BRIDGE_YGRID if axis else BRIDGE_XGRID)+2*(11*r+c),2) for axis,r,c in picks]
    after=bytes(run.vm.mem_read(DATA,4096))
    assert after[:BRIDGE_X-DATA]==before[:BRIDGE_X-DATA] and after[BRIDGE_X-DATA+4:BRIDGE_Y-DATA]==before[BRIDGE_X-DATA+4:BRIDGE_Y-DATA]
    assert after[BRIDGE_Y-DATA+4:]==before[BRIDGE_Y-DATA+4:]
    def sample_hash(raw):
        return sha256(b"".join(raw[(11*r+c)*2:(11*r+c)*2+2]
                               for r in range(1,10) for c in range(1,10))).hexdigest()
    return dict(query=query,seed=seed,point=point,sign=sign,edge_strength=edge_strength,expected=expected,
                choices=choices,descriptor=descriptor.hex(),generator_trace=gen_trace,
                sample_values=[(axis,r,c,(gy if axis else gx)[r][c]) for axis,r,c in picks],
                sample_changed_in_postprocessing=any(
                    (gy if axis else gx)[r][c]!=unpack("<121h",cells_at_handoff["interior"][1 if axis else 0])[11*r+c]
                    for axis,r,c in picks),
                intermediate_interior_hashes=[sample_hash(raw) for raw in cells_at_handoff["interior"]],
                postprocess_interior_hashes=[sample_hash(raw) for raw in cells_at_handoff["postprocess"]],
                final_grid_hashes=[sha256(raw).hexdigest() for raw in cells_at_handoff["postprocess"]])




OWNERS = {BILIN:(244,((0x63d1ac3c,REFLECT),(0x63d1b0ac,FOLD))),
          QUAD:(74,((0x63d1b358,PARENT),(0x63d1b398,PARENT)))}


PRIOR_LEDGER = Path("docs/avcam-map/linked-decompiled-functions-3.jsonl")


def membership(code,index,data):
    index=index.resolve()
    dec=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    evidence={}
    with PRIOR_LEDGER.open(encoding="utf-8") as file:
        ledger_rows=[json.loads(line) for line in file if line.strip()]
    with sqlite3.connect(index.as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        for key,(size,edges) in OWNERS.items():
            body=code[key-BASE:key-BASE+size]
            assert db.execute("select size,region,origins from function where va=?",(key,)).fetchall()==[(size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(key,)).fetchall()==[
                (site,caller,"bl") for site,caller in edges]
            for site,caller in edges:
                op,=dec.disasm(code[site-BASE:site-BASE+4],site)
                assert (op.mnemonic,op.op_str)==("bl",f"#{key:#x}")
            row,=(row for row in ledger_rows if int(row.get("va","0"),16)==key)
            assert row["shard"]=="9R" and row["index_size"]==size
            assert "linked_decompiled" in row["roles"]
            assert row["body_sha256"]==sha256(body).hexdigest()
            ins=list(dec.disasm(body,key))
            local={i.address for i in ins}
            assert len(local)==row["body_insns"]
            observed={int(a,16) for a in data["bilinear_pcs" if key==BILIN else "quadratic_pcs"]}
            missing=local-observed
            assert observed<=local and missing==({0x63d1b060,0x63d1b062} if key==QUAD else set())
            evidence[hex(key)]=dict(index_size=size,caller_edges=edges,prior_state="DECOMPILED",
                                    prior_ledger=PRIOR_LEDGER.as_posix(),native_local_pcs=len(local),missed=sorted(map(hex,missing)),
                                    body_sha256=sha256(body).hexdigest())
    return evidence





def main():
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    if len(sys.argv)!=3:
        raise SystemExit("Usage: python replay2456.py IMAGE INDEX")
    image=Path(sys.argv[1]).read_bytes()
    index=Path(sys.argv[2])
    digest=verify_index(index)
    data=run_samplers(image)
    data["index_sha256"]=digest
    data["membership"]=membership(image,index,data)
    data["bridge"]=[bridge_case(image,*args) for args in product(
        (11*128,22*128+7,76*128,160*128),(0,1),
        ((32*256+37,40*256+83),(319*256+51,238*256+31),(550*256+91,400*256+73)),(0,1),(0,48))]
    assert any(row["sample_changed_in_postprocessing"] for row in data["bridge"])
    print(json.dumps(data,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
```
