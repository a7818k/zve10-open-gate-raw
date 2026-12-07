# E2612 — Packed color-coordinate limiting, radius rounding and reason publication

The stock color-coordinate path selects a candidate pair, optionally limits its distance from the current pair, and publishes two status bytes. This replay runs the complete limiter from each of its three original BL windows with prepared live-in arguments and valid disjoint records. [E2613](2613-avcam-packed-color-strategy-record-selection.md) identifies the packaged calibration table that selects these callers.

| Caller fixed key | Prepared window | Original BL | Return PC |
| --- | --- | --- | --- |
| 0x63d9639a | 0x63d963b8 | 0x63d963c0 | 0x63d963c4 |
| 0x63d963e4 | 0x63d963fa | 0x63d96404 | 0x63d96408 |
| 0x63d96420 | 0x63d9643c | 0x63d96444 | 0x63d96448 |

The pairs contain two unsigned halfwords. The first rejection computes the absolute signed low halfword of the difference between the two supplied Y coordinates. A value above 1024 returns the current pair with reason 5. The next rejections, in order, are the history field +0x150 below the calibration minimum (reason 4), history +0x244 above the configured limit (reason 2), the supplied weight above its byte limit (reason 1), and the native mode predicate (reason 3). A zero byte in the quantity limit represents 256. The fixtures include competing reasons, exact thresholds, and arguments that distinguish the prepared word at two sites from the byte loaded at the third. The names given to these local values describe their computational roles.

When admitted, route 2 uses the per-axis floor mean of the current pair and the stored pair. Route 3 uses the stored pair directly. The original magnitude calculation uses binary64, then converts to binary32 before adding binary32 0.5. The unsigned integral result narrows to a halfword. For differences 500 and 2450 the result is 2501. Performing the rounding addition in binary64 gives 2500. A narrowed magnitude less than or equal to the radius preserves the candidate. Otherwise each displacement is multiplied by the radius, interpreted as a signed 32-bit product, and biased by half the positive magnitude before signed division toward zero. The bias also wraps at 32 bits. The quotient is added to the current coordinate and narrowed to a halfword. A horizontal displacement of 65535 at radius 65534 gives X = 65533 from origin zero. Separate directed cases distinguish product wrap and bias wrap in both directions.

The result word packs X in the low halfword. The destination byte at +0x2f3 combines four low bits of route with the reason in the high nibble. A second destination stores reason at +0x34. Accepted paths additionally copy the earlier packed pair and history halfword to the metadata record. The independent model checks all ordered non-stack stores, complete fixture pages, native arguments, the rounded magnitude, both signed division operands and restored registers.

Each extract and observation profile completed 2,160 returns. The trace reached all 16 explicit branch successors and 131 of 132 local instruction starts. The unexecuted instruction at 0x63af6dca subtracts 0.5 under a negative floating-point predicate. Both coordinate differences are finite signed integers, and their magnitude is nonnegative, excluding this arm. The arithmetic owner spans [0x63af6ce8, 0x63af6e72). The corrected 436-byte indexed extent includes subsequent data and code, and its [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) ledger row records the native body SHA-256 669521689ba867bcb71698beaf11d72fb1a1306a6a75d9adcd2b2be67d3727fc. It moves once from DECOMPILED to SPEC_READY for the packed-coordinate return and stores under the stated ABI. Neither the call windows' upstream live-in production nor the Sony name or physical meaning of the coordinates is established here.

An early harness omitted the second code page of the original signed divider. The case with radius zero stopped at 0x635da000. The final replay includes the original divider continuation and reaches all three stock return PCs with observation enabled and disabled.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in coordinate_limit; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `coordinate_limit.py` | `bf504cd931fc5bcd12493265f8dc36895f7adebf22893500c39645c1d7ec6d0d` |

## coordinate_limit.py

```python
"""Reproduce the stock packed-coordinate limiter and three incoming call windows."""
from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index
from math import isqrt

BASE, OWNER, END = 0x635c6000, 0x63af6ce8, 0x63af6e72
GATE, ROUND = 0x63d95158, 0x63d96516
WINDOWS = ((0x63d963b8,0x63d963c0),(0x63d963fa,0x63d96404),(0x63d9643c,0x63d96444))
PARAM, SLOT = 0x643349b8, 0x645a3cb4
ROOT, HIST, DESC, CELLS, META, DEST, FLAGS = (0x16000000 + 0x400*i for i in range(7))
STACK = 0x16010000
SP = STACK + 0x800
REG = [getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]
PAGES = (0x63af6000,0x63d95000,0x63d96000,0x63c01000,0x63ab4000,0x63ac3000,0x635d9000,0x635da000)
WORD = 0xffffffff


@dataclass(frozen=True)
class Case:
    x: int = 200
    y: int = 300
    compare_y: int = 300
    last_x: int = 170
    last_y: int = 340
    age: int = 20
    minimum: int = 10
    pivot: int = 20
    quantity: int = 50
    quantity_limit: int = 50
    weight: int = 60
    weight_limit: int = 60
    gate: tuple = (0,0,0,0,0)
    radius: int = 25


def sqrt_bits(n):
    """Round sqrt(n) to binary64 by comparing squared integer midpoints."""
    if n == 0:
        return 0
    exponent = (n.bit_length() - 1) // 2
    scaled = n << (2 * (52 - exponent))
    mantissa = isqrt(scaled)
    cmp = 4 * scaled - (2 * mantissa + 1) ** 2
    mantissa += cmp > 0 or (cmp == 0 and mantissa % 2 == 1)
    return ((exponent + 1022) << 52) + mantissa


def integer(word, width):
    sign = 1 << (width-1)
    return ((word+sign) % (2*sign))-sign


def f32(n):
    return unpack('<f',pack('<f', n))[0]


def expected(c):
    coords = c.x | c.y<<16
    route = reason = 0
    when, flag, enabled, kind, value = c.gate
    active = (when == 26 or flag == 1 or (enabled != 0 and kind == 9)) and value != 0
    distance = None
    scale = []
    writes = [(META+0x33,1,0)]
    if abs(integer(c.y-c.compare_y,16)) > 1024:
        reason = 5
    elif c.age < c.minimum:
        reason = 4
    elif c.quantity > (c.quantity_limit or 256):
        reason = 2
    elif c.weight > c.weight_limit:
        reason = 1
    elif active:
        reason = 3
    else:
        route = 2 if c.age < c.pivot else 3
        tx,ty = ((c.x+c.last_x)//2,(c.y+c.last_y)//2) if route==2 else (c.last_x,c.last_y)
        dx,dy = tx-c.x,ty-c.y
        mag = unpack('<d',pack('<Q',sqrt_bits(dx*dx+dy*dy)))[0]
        distance = int(f32(f32(mag)+0.5)) & 65535
        if distance > c.radius:
            def limit(delta):
                n = integer(c.radius*delta,32)
                biased = integer(n+(distance//2 if n>=0 else -(distance//2)),32)
                scale.append((n & WORD,distance))
                return abs(biased)//distance * (1 if biased>=0 else -1)
            ty = (c.y+limit(dy)) & 65535
            tx = (c.x+limit(dx)) & 65535
        coords = tx | ty<<16
        writes.extend(((META+0x33,1,route),(META+0x38,4,c.last_x | c.last_y<<16),(META+0x36,2,c.age)))
    writes.extend(((DEST+0x2f3,1,route+16*reason),(META+0x34,1,reason)))
    return coords,route,reason,distance,scale,writes


class Machine:
    def __init__(self,img,trace):
        self.vm = vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.trace = trace
        self.pcs = set()
        self.edges = set()
        for page in (*PAGES,SLOT & ~4095):
            vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in PAGES else 0))
            vm.mem_write(page,img[page-BASE:page-BASE+4096])
        vm.mem_map(PARAM & ~4095,8192,u.UC_PROT_READ)
        vm.mem_map(ROOT,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(arm.UC_ARM_REG_C1_C0_2,0xf<<20)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,1<<30)
        if trace:
            vm.hook_add(u.UC_HOOK_CODE,self.code,begin=OWNER,end=END-1)
            vm.hook_add(u.UC_HOOK_CODE,self.divide,begin=ROUND,end=ROUND)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.store)

    def code(self,vm,pc,sz,_):
        self.pcs.add(pc)
        if self.previous is not None:
            self.edges.add((self.previous,pc))
        self.previous=pc
        if pc==OWNER:
            self.entered+=1
            assert tuple(vm.reg_read(r) for r in REG[:4])==self.args
            assert vm.mem_read(SP,4)==pack('<I',DESC)
            assert vm.reg_read(arm.UC_ARM_REG_LR)==self.ret|1
        if pc==0x63af6dde:
            self.distance=vm.reg_read(REG[11])

    def divide(self,vm,pc,sz,_):
        self.divisions.append((vm.reg_read(REG[0]),vm.reg_read(REG[1])))

    def store(self,vm,kind,addr,size,value,_):
        if SP-512<=addr and addr+size<=SP+4:
            return
        assert ROOT<=addr<addr+size<=ROOT+8192
        self.stores.append((addr,size,value % (1<<(8*size))))

    def run(self,c,window):
        start,site=window
        vm=self.vm
        data=bytearray(b'\x96'*8192)
        def put(addr,fmt,*args):
            pack_into('<'+fmt,data,addr-ROOT,*args)
        put(ROOT,'II',FLAGS,HIST)
        put(DESC,'I',CELLS)
        put(CELLS,'I',DEST)
        put(DESC+8,'I',META)
        put(HIST+0x14c,'HHH',c.last_x,c.last_y,c.age)
        put(HIST+0x244,'H',c.quantity)
        when,flag,enable,kind,value=c.gate
        for off,byte in ((0x17,when),(0x93,flag),(0x1e,enable),(0x162,kind)):
            put(FLAGS+off,'B',byte)
        put(HIST+0x248,'H',value)
        vm.mem_write(ROOT,bytes(data))
        vm.mem_write(PARAM+0xa30,pack('<HHBBH',c.minimum,c.pivot,c.weight_limit,c.quantity_limit,c.radius))
        stack=bytearray(b'\x75'*4096)
        stack[0x80f]=c.weight & 255
        vm.mem_write(STACK,bytes(stack))
        compare=0x9d31 | c.compare_y<<16
        pair=c.x | c.y<<16
        self.args=(pair,compare,c.weight,ROOT)
        saved=[0xb2300000+i for i in range(13)]
        saved[0],saved[4],saved[5]=pair,DESC,ROOT
        if start==0x63d9643c:
            saved[6],saved[7]=c.weight,compare
        else:
            saved[6],saved[7]=compare,c.weight
        for r,v in zip(REG,saved,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        self.entered,self.ret,self.previous,self.distance=0,site+4,None,None
        self.stores,self.divisions=[],[]
        vm.emu_start(start|1,self.ret,count=25000)
        res,route,reason,dist,divs,writes=expected(c)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==self.ret
        assert vm.reg_read(REG[0])==res,(c,hex(vm.reg_read(REG[0])),hex(res))
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and [vm.reg_read(r) for r in REG[4:12]]==saved[4:12]
        for addr,size,val in writes:
            data[addr-ROOT:addr-ROOT+size]=val.to_bytes(size,'little')
        assert vm.mem_read(ROOT,8192)==data
        assert vm.mem_read(STACK,0x600)==stack[:0x600]
        assert vm.mem_read(SP,0x800)==pack('<I',DESC)+stack[0x804:]
        if self.trace:
            assert self.entered==1 and self.distance==dist and self.stores==writes and self.divisions==divs
        return res,route,reason,dist,divs


def cases():
    c=Case()
    yield c
    for dy in (-32769,-32768,-1025,-1024,-1023,1023,1024,1025,32767,65535):
        yield replace(c,y=0,compare_y=(-dy)&65535)
    for age,num in product((9,10,19,20,21,65535),(49,50,51,255,256,257,65535)):
        for lim in (0,50,255):
            yield replace(c,age=age,quantity=num,quantity_limit=lim)
    for gate in product((25,26),(0,1,2),(0,1,255),(8,9),(0,1,65535)):
        for amt in (59,60,61):
            yield replace(c,gate=gate,weight=amt)
    # Several disqualifying fields distinguish the priority of the five early exits.
    blocked = replace(c,age=0,quantity=65535,weight=255,gate=(26,1,1,9,65535))
    yield replace(blocked,compare_y=c.y+1025)
    yield blocked
    yield replace(blocked,age=65535)
    yield replace(blocked,age=65535,quantity=0)
    yield replace(blocked,age=65535,quantity=0,weight=0)
    # The prepared word at two sites is compared at full width. The third caller
    # instead reads the low byte. Separate these when exercising ABI controls.
    for wt in (256,65536,WORD):
        yield replace(c,weight=wt,weight_limit=255)
    for x,old,radius,result in ((0,65535,32768,32768),(0,65535,32769,32768),
                                (65535,0,32769,32767),(0,65534,32769,32768),
                                (65534,0,32769,32766)):
        edge=replace(c,x=x,y=0,compare_y=0,last_x=old,last_y=0,radius=radius)
        assert expected(edge)[0]==result
        yield edge
    pairs=[((0,0),(0,0)),((0,0),(3,4)),((4,3),(0,0)),((1,2),(4,6)),
           ((500,2450),(0,0)),((65535,443),(0,0)),((0,0),(65535,0)),
           ((65535,65535),(0,0)),((62000,65535),(1,500)),((65535,1),(0,57001))]
    for ((x,y),(xx,yy)),age in product(pairs,(10,20)):
        c0=replace(c,x=x,y=y,compare_y=y,last_x=xx,last_y=yy,age=age)
        d=expected(c0)[3]
        for rad in sorted({0,1,2,3,4,5,2500,32767,32768,65534,65535,d,max(0,d-1),min(65535,d+1)}):
            yield replace(c0,radius=rad)


def main():
    image,index=map(Path,sys.argv[1:])
    data=image.read_bytes()
    assert len(data)==16674456 and sha256(data).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    assert data[SLOT-BASE:SLOT-BASE+4]==pack('<I',PARAM)
    db=sqlite3.connect(index.resolve().as_uri()+'?mode=ro',uri=True)
    assert db.execute('select size from function where va=?',(OWNER,)).fetchall()==[(436,)]
    assert db.execute('select site_va from call_edge where callee_va=? order by site_va',(OWNER,)).fetchall()==[(site,) for _,site in WINDOWS]
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    body=list(md.disasm(data[OWNER-BASE:END-BASE],OWNER))
    trace,control=Machine(data,True),Machine(data,False)
    digest=sha256()
    by_mode=Counter()
    wide = replace(Case(),x=0,y=0,compare_y=0,last_x=65535,last_y=0,radius=65534)
    assert expected(wide)[0:4] == (65533,3,0,65535)
    for c in dict.fromkeys(cases()):
        for window in WINDOWS:
            actual = replace(c,weight=c.weight & 255) if window == WINDOWS[1] else c
            v=trace.run(actual,window)
            assert control.run(actual,window)==v
            by_mode[v[1],v[2]]+=1
            digest.update(repr((c,window,v)).encode())
    expected_pcs={i.address for i in body}
    assert expected_pcs-trace.pcs=={0x63af6dca},sorted(map(hex,expected_pcs-trace.pcs))
    wanted=set()
    for ins in body:
        if ins.mnemonic.split('.')[0] in ('beq','bne','bls','blo','bhs','bhi'):
            wanted.update(((ins.address,int(ins.op_str.split('#')[-1],16)),(ins.address,ins.address+ins.size)))
    assert not wanted-trace.edges, sorted(wanted-trace.edges)
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,cases_per_profile=sum(by_mode.values()),
                          outputs_sha256=digest.hexdigest(),body_sha256=sha256(data[OWNER-BASE:END-BASE]).hexdigest(),
                          decoded=len(body),visited=len(trace.pcs),conditional_successors=len(wanted),
                          reasons={f'{route}/{reason}':n for (route,reason),n in sorted(by_mode.items())}),indent=2))
if __name__=='__main__':
    main()
```
