# E2599 — Photographic color projection and ordinate normalization

Two fixed 9R keys are eligible for scoped DECOMPILED → SPEC_READY. The correction for the projection uses its indexed key 0x63ad5e56 and its stock executable start 0x63ad5e50, a six-byte pre-prologue offset. Normalization uses 0x63ad6374 for both. The corrected index admits one row per owner. The prior exact bookings at 3f861ca7dd9e269a45c7a616f0c1197beb9af318 and 3a295297b1e25db37cad5a5d1b67983db59e9ed8 are [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED in linked-decompiled-functions-4.jsonl line 1160 and linked-decompiled-functions-3.jsonl line 1186, respectively. [E2532](2532-avcam-inverse-color-calibration-widths-segments-and-caller-stores.md) references both callees and [E2533](2533-avcam-inverse-color-projection-normalization-and-matrix.md) exercises them as part of the composed color row 0x63ad662c. Neither books either exact child. The stock wrapper witnesses already credited elsewhere are dependencies only. The initially surveyed blend rows 0x63d9049e, 0x63d904d4, 0x63d905a0, and 0x63d905c8 already have SPEC_READY and receive no new credit.

E2532 and E2533 identify the photographic calibration path. The original projection returns two unsigned 16-bit lanes. Its four pieces use the score four times the low lane minus the high lane, with piece boundaries at 0x4ff7, 0x83d7 and 0xbfff. Fixture pairs straddle all boundaries by one unit and exercise directed unsigned endpoints, clipping, signed offsets, calibrated and fallback slopes. The E2533 caller path runs the stock BL at 0x63ad5f52 and continues through its packed-word and low-halfword residue stores at 0x63ad5f5e. The complete caller at 0x63ad5f70 also exercises the original BL at 0x63ad5f9e and returns the projected pair. This contract covers positive 16-bit input lanes and the tested calibration slope domain, with at least one of the two staged selector bytes clear for the caller that selects the table alternative when both are set.

Normalization takes the unsigned ordinate from the upper halfword of a packed pair. The stock BL at 0x63d90324 returns an unsigned lane and the complete caller at 0x63d9031a packs it with the unchanged low halfword of its second argument. Native fallback uses center-relative piecewise slopes, below-center averaging and upper quadratic shaping with both control bits exercised independently. Gate pairs 00, 10 and 01 select fallback. Gate pair 11 takes the native tail into the table normalizer, exercised with direct and reciprocal values from a staged strictly descending four-knot table with positive levels. Coordinates include endpoints and ±1 around the native piece boundaries and the staged outer/interior points used in the test. The calibration values and their verified widths are given below. The two indexed alternative callers at 0x63af9c62/0x63af9cbc are provenance only.

The numerical model evaluates the E2533 equations using host integer arithmetic. The replay maps stock numerical code and its original pointer slots, stages numerical calibration records, and permits guest stores in a bounded stack frame and the eight-byte projection publication only. The traced profile checks explicit admitted instruction windows, all in-owner instruction starts and both outcomes of each explicit conditional branch. The hook-free profile repeats the oracle checks on returned registers, stack bounds, calibration immutability and the full output page, with no hooks installed. The fixture establishes the local numerical return and described photographic handoffs. It leaves calibration acquisition and unrelated runtime paths outside scope.

The stock gradient helper at `0x63d906fc` forms unsigned magnitudes, narrows
both differences to halfwords, multiplies by the unsigned halfword scale 256,
adds half the denominator, divides unsigned and narrows the quotient to a
halfword at `0x63d90728`. The projection model applies the stock signed
32-bit interpretation after the rounded multiply and after the shifted
numerator, divides toward zero, and models the final signed-word additions
before clipping. Fallback normalization uses the same slope narrowing and
signed 32-bit rounded multiply, and retains signed 32-bit narrowing of the
quadratic square. The table interpolator at `0x63d90270` forms a signed
64-bit product and quotient. All intermediates of the fixed table fixtures
fit that width.

## Verified fixture values

- Projection exercises the original publication window at `0x63ad5f48`
  and the returning caller at `0x63ad5f70`, under gate pairs 00, 10 and 01.
  The original 46 positive lane pairs include 1 and 65535 on both lanes,
  all three piece thresholds at score minus one, equal and plus one, and
  32 seeded pairs. They are crossed with calibration endpoint pairs
  (16000, 12000), (22000, 18000), (22000, 12000).
- Projection adds two fixed golden controls at both sites and in all three
  gate pairs. Lanes (50000, 50000) with endpoints (22000, 16383) return
  (41570, 16280). Lanes (65535, 65535) with endpoints (65535, 16383) return
  (65535, 65535) and exercise the wrapped signed product in the high piece.
- Fallback normalization executes the original returning caller at
  `0x63d9031a`. Its 20 original ordinate coordinates run in gate pairs
  00, 10 and 01 with centers 3110 and 3310, minimum-high values 10000 and
  16384, flags 0, 32, 64 and 96, and limits 3200, 5000 and 65535. Quadratic
  pivot 4500, divisor 2048 and bias 4200 are fixed. One added golden control
  per fallback gate pair returns 44 for ordinate 16361, center 3310,
  minimum-high 16383, flags 64 and limit 5000.
- Table normalization executes through the same caller with gate pair 11
  and a fixed four-cell table. Knots are (48000, 30000, 18000, 8000) and
  levels are (8300, 6100, 4100, 2000). Its 25 ordinates include all four
  knots and the adjacent coordinates on both sides. Each ordinate runs in
  direct and reciprocal mode. The full coordinate sets are defined in
  `color_projection_normalization.py`.

The grade is scoped to these staged calibrations, directed inputs and caller
windows. Calibration acquisition, arbitrary table profiles and the two
additional indexed normalization callers remain outside the scope.

Each extraction reproduced 840 projections and 2,933 normalizations per observation profile. The projection reached all 69 executable instruction starts and eight explicit branch outcomes. Normalization reached all 96 executable starts and twenty explicit branch outcomes.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_projection_normalization; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_projection_normalization.py` | `2a4b6896d8e3cc0b983279a88d4aa0df76606c41f76235a718841048556e9b89` |

## color_projection_normalization.py

```python
"""Replay two scoped photographic color owners through original scalar call sites."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack,pack_into,unpack_from
import json
import sqlite3
import sys
from random import Random

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index
from color_projection_model import PIVOT,DIVISOR,QUADRATIC_BIAS,piecewise_project,piecewise_normalize,table_normalize

BASE=0x635c6000
PROJECTION,NORMALIZER=0x63ad5e50,0x63ad6374
STACK,OUT,RETURN=range(0x28500000,0x28503000,4096)
SP=STACK+0x800
GATE,CFG=0x643349b8,0x64338060
SLOTS={0x645a3cb4:GATE,0x645a5c48:CFG}
ROWS={0x63ad5e56:(PROJECTION,194,0x63ad5f10),NORMALIZER:(NORMALIZER,268,0x63ad6472)}
FENCES=((PROJECTION,0x63ad5f10),(NORMALIZER,0x63ad6472),
        (0x63ad5f48,0x63ad5f5e),(0x63ad5f70,0x63ad5fa4),(0x63d9031a,0x63d9033e),
        (0x63d90206,0x63d9020c),(0x63d906fc,0x63d9072c),(0x63ad61b8,0x63ad6286),
        (0x63d8dcce,0x63d8dcd6),(0x63d8df78,0x63d8df86),(0x63d8d77a,0x63d8d788),
        (0x63d90234,0x63d90316),(0x635d9b28,0x635da034),
        (0x63ac40c8,0x63ac40fe),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510))
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))

class Replay:
    def __init__(self,image,traced):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.traced=traced
        executable={p for lo,hi in FENCES for p in range(lo&-4096,(hi+4095)&-4096,4096)}
        ro=(*SLOTS,*SLOTS.values(),GATE+0xc90)
        for p in executable|{x&-4096 for x in ro}:
            vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in executable else 0))
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,0x2000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        self.pcs=set()
        self.edges=set()
        if traced:
            vm.hook_add(u.UC_HOOK_CODE,self.observe)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.observe_write)
    def observe(self,vm,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in FENCES),hex(pc)
        self.pcs.add(pc)
        if self.previous is not None:
            self.edges.add((self.previous,pc))
        self.previous=pc
        if pc in (0x63ad5f56,0x63ad5fa2,0x63d90328):
            self.returns.append((pc,vm.reg_read(REG[0])))
    def observe_write(self,vm,access,addr,size,value,_):
        assert SP-0x300<=addr<addr+size<=SP or OUT<=addr<addr+size<=OUT+8,(hex(addr),size)
    def calibration(self,gates,max_lo,min_hi,center,flags,limit,table):
        marker=bytearray(0xc90)
        cfg=bytearray(0x500)
        marker[0],cfg[0]=gates
        marker[0xe]=flags
        pack_into("<2H",marker,0x630,max_lo,min_hi)
        pack_into("<b",marker,0xc50,center-3200)
        pack_into("<4H",marker,0xc54,limit,PIVOT,DIVISOR,QUADRATIC_BIAS)
        cfg[0x1f],cfg[6]=len(table[0]),table[2]
        pack_into(f"<{len(table[0])}H",cfg,0x48,*table[0])
        pack_into(f"<{len(table[1])}H",cfg,0x70,*table[1])
        self.vm.mem_write(GATE,bytes(marker))
        self.vm.mem_write(CFG,bytes(cfg))
        self.config=(bytes(marker),bytes(cfg))
    def run(self,start,stop,args,changed=()):
        cpu=self.vm
        saved=[0x62990000+i for i in range(13)]
        for idx,value in args.items():
            saved[idx]=value
        cpu.mem_write(STACK,b"\xb2"*4096)
        cpu.mem_write(OUT,b"\x96"*4096)
        for reg,value in zip(REG,saved):
            cpu.reg_write(reg,value)
        cpu.reg_write(a.UC_ARM_REG_SP,SP)
        cpu.reg_write(a.UC_ARM_REG_LR,RETURN|1)
        self.previous=None
        self.returns=[]
        cpu.emu_start(start|1,stop,count=5000)
        assert cpu.reg_read(a.UC_ARM_REG_PC)==stop
        assert cpu.reg_read(a.UC_ARM_REG_SP)==SP
        for i in (i for i in range(4,12) if i not in changed):
            assert cpu.reg_read(REG[i])==saved[i]
        assert bytes(cpu.mem_read(STACK,SP-0x300-STACK))==b"\xb2"*(SP-0x300-STACK)
        assert bytes(cpu.mem_read(STACK+0x800,0x800))==b"\xb2"*0x800
        for addr,data in zip((GATE,CFG),self.config):
            assert bytes(cpu.mem_read(addr,len(data)))==data
        return cpu.reg_read(REG[0])
    def projection(self,point,slopes,gates,site):
        lo,hi=point
        max_lo,min_hi=slopes
        self.calibration(gates,max_lo,min_hi,3200,0,5000,((48000,30000,8000),(8000,4000,2000),False))
        x,y=piecewise_project(lo,hi,max_lo,min_hi)
        expect=x|(y<<16)
        raw=lo|(hi<<16)
        if site==0:
            ret=self.run(0x63ad5f48,0x63ad5f5e,{4:OUT,6:raw},(5,))
            assert ret==(y-hi)&0xffffffff
            staged=pack("<IHH",expect,(y-hi)&65535,0)
            if self.traced:
                assert self.returns==[(0x63ad5f56,expect)]
        else:
            assert self.run(0x63ad5f70,RETURN,{0:raw})==expect
            staged=b"\x96"*8
            if self.traced:
                assert self.returns==[(0x63ad5fa2,expect)]
        assert bytes(self.vm.mem_read(OUT,4096))==staged+b"\x96"*4088
        return x,y
    def normalization(self,coord,gates,center,min_hi,flags,limit,table):
        self.calibration(gates,24000,min_hi,center,flags,limit,table)
        if gates==(1,1):
            value,_=table_normalize(coord,*table)
        else:
            value=piecewise_normalize(coord,center,min_hi,flags,limit)
        assert self.run(0x63d9031a,RETURN,{0:coord<<16|0x91b3,1:0x115e2492})==0x24920000|value
        assert bytes(self.vm.mem_read(OUT,4096))==b"\x96"*4096
        if self.traced:
            assert self.returns==[(0x63d90328,value)]
        return value

def inputs(image_file,index_file):
    image=Path(image_file).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    for slot,address in SLOTS.items():
        assert unpack_from("<I",image,slot-BASE)==(address,)
    identity=verify_index(index_file)
    with sqlite3.connect(Path(index_file).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,(entry,size,end) in ROWS.items():
            assert db.execute("select va,size,region,origins from function where va between ? and ?",(entry,key|1)).fetchall()==[(key,size,"code","prologue")]
        for entry,sites in ((PROJECTION,(0x63ad5f52,0x63ad5f9e)),(NORMALIZER,(0x63af9c62,0x63af9cbc,0x63d90324))):
            assert tuple(x for x, in db.execute("select site_va from call_edge where callee_va=? order by site_va",(entry,)))==sites
    return image,identity

def main():
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    image,identity=inputs(*sys.argv[1:])
    observed,control=Replay(image,True),Replay(image,False)
    dig=sha256()
    points={(1,1),(65535,65535),(65535,1),(1,65535),(33000,10000)}
    for breakpt,delta in product((0x4ff7,0x83d7,0xbfff),(-1,0,1)):
        lo=(breakpt+18000)//4
        points.add((lo,4*lo-breakpt-delta))
    random=Random(2599)
    points.update((random.randint(1,65535),random.randint(1,65535)) for _ in range(32))
    projections=0
    for args in product(sorted(points),((16000,12000),(22000,18000),(22000,12000)),((0,0),(1,0),(0,1)),range(2)):
        got=observed.projection(*args)
        assert control.projection(*args)==got
        dig.update(repr((args,got)).encode())
        projections+=1
    width_controls=(((50000,50000),(22000,16383),(41570,16280)),
                    ((65535,65535),(65535,16383),(65535,65535)))
    for (point,slopes,expected),gates,site in product(width_controls,((0,0),(1,0),(0,1)),range(2)):
        args=(point,slopes,gates,site)
        got=observed.projection(*args)
        assert control.projection(*args)==got==expected
        dig.update(repr((args,got)).encode())
        projections+=1
    normalizations=0
    coords=(0,1,1000,7999,8000,8001,16383,16384,16385,20519,20520,20521,25639,25640,25641,29999,30000,30001,48000,65535)
    table=((48000,30000,18000,8000),(8300,6100,4100,2000),False)
    for args in product(coords,((0,0),(1,0),(0,1)),(3110,3310),(10000,16384),(0,32,64,96),(3200,5000,65535),(table,)):
        got=observed.normalization(*args)
        assert control.normalization(*args)==got
        dig.update(repr((args,got)).encode())
        normalizations+=1
    for gates in ((0,0),(1,0),(0,1)):
        args=(16361,gates,3310,16383,64,5000,table)
        got=observed.normalization(*args)
        assert control.normalization(*args)==got==44
        dig.update(repr((args,got)).encode())
        normalizations+=1
    table_coords=sorted(set(coords)|{knot+delta for knot,delta in product(table[0],(-1,0,1))})
    for coord,reciprocal in product(table_coords,(False,True)):
        args=(coord,(1,1),3200,10000,0,4500,(*table[:2],reciprocal))
        got=observed.normalization(*args)
        assert control.normalization(*args)==got
        dig.update(repr((args,got)).encode())
        normalizations+=1
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    coverage={}
    for key,(entry,size,end) in ROWS.items():
        instructions=list(md.disasm(image[entry-BASE:end-BASE],entry))
        unseen={ins.address for ins in instructions}-observed.pcs
        assert not unseen,sorted(map(hex,unseen))
        branches=[ins for ins in instructions if ins.mnemonic.removesuffix(".w") in ("bls","bhi","bhs","beq","bne","ble","bge","bgt","cbnz")]
        edges={(ins.address,edge) for ins in branches for edge in
               (ins.address+ins.size,int(ins.op_str.split("#")[-1],16))}
        assert edges<=observed.edges,[(hex(x),hex(y)) for x,y in edges-observed.edges]
        coverage[hex(key)]=dict(starts=len(instructions),edges=len(edges))
    print(json.dumps(dict(image=IMAGE_SHA256,index=identity,projection_each_profile=projections,
                          normalization_each_profile=normalizations,coverage=coverage,
                          outputs_sha256=dig.hexdigest()),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
```

## color_projection_model.py

```python
"""Independent integer models for the stock photographic projection and normalization."""

PIVOT, DIVISOR, QUADRATIC_BIAS = 4500, 2048, 4200
K=2048000000

def clip(value, lo, hi):
    return max(lo, min(hi, value))


def trunc(num, den):
    sign = -1 if (num < 0) != (den < 0) else 1
    return sign*(abs(num)//abs(den))


def signed(value, width):
    return (value+(1 << (width-1))) % (1 << width) - (1 << (width-1))


def stock_gradient(numerator_delta, denominator_delta):
    """Match the unsigned halfword operands and quotient at 0x63d906fc."""
    numerator = abs(numerator_delta) & 0xffff
    denominator = abs(denominator_delta) & 0xffff
    return ((numerator * 256 + denominator // 2) // denominator) & 0xffff


def piecewise_project(lo, hi, max_lo, min_hi):
    score = 4*lo-hi
    if score <= 0x4ff7:
        x, y, gradient = 0x7428, 0x2908, 0x40
    elif score <= 0x83d7:
        x, y, gradient = 0x6428, 0x2d08, 0x66
    elif score <= 0xbfff:
        x, y, gradient = 0x5028, 0x3500, 0xae
    else:
        x, y = 0x4000, 0x4000
        gradient = stock_gradient(max_lo-0x4000, 0x4000-min_hi) if max_lo>0x4000>min_hi else 0x125
    product = signed(gradient*(x-hi)+128, 32)
    numerator = signed((y-lo+(product>>8))<<8, 32)
    offset = trunc(numerator, (gradient+64)*4)
    return clip(signed(lo+offset, 32), 0, 65535), clip(signed(hi+(offset<<2), 32), 0, 65535)


def piecewise_normalize(coord, center, min_hi, flags, limit):
    if coord > 0x5028:
        gradient = 0x71 if coord > 0x6428 else 0x4b
        output = 0x16a8+((gradient*(coord-0x6428)+128)>>8)
    else:
        if coord > 0x4000:
            den = 0x5028-0x4000
            gradient = stock_gradient(4300-center, den)
        elif min_hi < 0x4000:
            den = 0x4000-min_hi
            gradient = stock_gradient(center-2400, den)
        else:
            gradient = 0x72
        output = center+(signed(gradient*(coord-0x4000)+128, 32)>>8)
    if output < center:
        if not flags & 64:
            output = (output+center)//2
    elif output > limit and not flags & 32:
        output = trunc(signed((output-PIVOT)**2, 32), DIVISOR)+QUADRATIC_BIAS
    return clip(output, 0, 65535)


def table_normalize(coord, knots, levels, reciprocal):
    index = next((i for i in range(1,len(knots)-1) if coord > knots[i]), len(knots)-1)
    x0, x1 = knots[index-1:index+1]
    y0, y1 = levels[index-1:index+1]
    if reciprocal:
        y0, y1 = ((K+y//2)//y for y in (y0, y1))
    output = y0 + trunc((coord-x0)*(y1-y0), x1-x0) if x0 != x1 else y0
    if reciprocal:
        output = (K+max(1, output)//2)//max(1, output)
    return clip(output, 1, 65535), index
```
