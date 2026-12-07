# E2130 — Photographic rectangle preparation and composition

Three original S9R Thumb routines prepare and combine six-halfword geometry records. The original photographic-record caller `0x638069b0` tests its byte at +0x500, then passes its +0xf8 subrecord to the centered rectangle builder. It composes coordinates twice, first using the caller’s two subrecords at +0x108 and +0xfc, then using that result and the rectangle previously built into private stack storage. After the second composition the caller loads output halfwords from the stack. The verified contracts cover the three exact called routines and private records. The caller’s other branches and later image use remain open.

| Entry | Indexed span | Original call |
|---|---:|---|
| `0x63cfd2b6` | 178 bytes | Centered rectangle preparation at `0x63806a04` |
| `0x63cfd368` | 202 bytes | Composition at `0x63806a30` and `0x63806a48` |
| `0x63cfd220` | 130 bytes | Six quotient calls from `0x63cfd368`. Its body returns before the next instructions at `0x63cfd236`. |

All three move from UNMAPPED to SPEC_READY in S9R. The E2126 mask and focal-ratio entries are separate. The checks also confirm the pin matches the E2002/E2009 image containing the related geometry and rectangle contracts.

## Centered rectangle

The builder reads four little-endian u32 fields from source offsets +0x20, +0x24, +0x38 and +0x3c, then four u8 fields from +0x40 through +0x43. The first zero field returns 1 without output writes. The first two words give the source extents, narrowed to u16 for output. For the next two words independently multiply by the corresponding numerator byte (+0x40 or +0x42), keep the low 32 product bits, divide unsigned by the corresponding denominator byte (+0x41 or +0x43), and narrow each quotient to u16. These give the derived extents. The offsets are half the nonnegative difference of the narrowed source and derived extents, rounded down.

Return 0 after six ordered halfword writes at offsets 0, 2, 8, 10, 4 and 6. In memory order those six lanes are source width and height, two offsets, and two derived extents. The tests distinguish wrap before the quotient, narrowing before centering, equal dimensions, clamping to zero and odd gaps.

## Composition and quotient

The two source records have the same six-u16 layout. The original checks both source extents and both derived extents for zero in each record, first left then right. A zero returns 1 and preserves the destination. Zero offsets remain valid.

For each axis define `Q(n,d)` as follows. A zero divisor returns 0. Otherwise truncate signed `d / 2` toward zero, add that offset to `n` modulo 2³², interpret the result as s32, then divide it by `d` with quotient truncation toward zero. This is the original local quotient helper. In the composition let `k = Q(100 × right_derived, left_source)`. The output source extent comes from the right record. The derived extent is the low halfword of `Q(left_derived × k, 100)`. The output offset is the low halfword of `right_offset + Q(left_offset × k, 100)`. The products supplied to the quotient helper use their low 32 bits. Success returns 0 and stores halfwords at offsets 8, 10, 4, 0, 2, 6 in that order.

The independent signed quotient fixtures cover zero divisors, positive and negative divisors and numerators, both signed endpoints and wrap of the adjusted numerator. The standalone fixture grid omits the signed overflow pair INT32_MIN divided by −1. Composition uses positive nonzero u16 extents, optional zero u16 offsets and a fixed positive divisor for the second stage.

## Reproduction

Use Capstone and Unicorn, the corrected av-cam SQLite index, and two independent local extractions of the 16,674,456-byte ILCE-6400 v2.00 ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run from the repository root. Membership defaults to merged `ffd8e757`; optionally append `ffd8e757 8e932fc4` after the index to check both histories.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each run verifies 340 complete native returns, split into 73 center cases, 73 composition cases, and 194 standalone quotient cases. The two receipts match SHA-256 `aec1b30a31a7912d00a25bcb03d2c5e45b29efc631aef55217653c8ba3da8808`. Fixtures use aligned disjoint records and a private aligned stack. Execution admits only the declared original instruction ranges, bounds each invocation to 5,000 instructions, and checks original LR, r0, preserved registers, SP, ordered output writes with their actual widths, nonliteral source reads and whole-page output canaries. Membership verifies all 20 indexed incoming BLs and four additional direct edges.

### verify.py

```python
"""Check original centered rectangle sizing and composition."""
from hashlib import sha256
import itertools
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
CENTER,COMPOSE,QUOT=0x63cfd2b6,0x63cfd368,0x63cfd220
CODES={CENTER:((CENTER,COMPOSE),(0x635d9b28,0x635d9da0)),
       COMPOSE:((COMPOSE,0x63cfd420),(QUOT,0x63cfd236),(0x635d9da0,0x635da022)),
       QUOT:((QUOT,0x63cfd236),(0x635d9da0,0x635da022))}
STACK,WORK,RET=0x10000000,0x11000000,0x12000000
SP,SRC,B,OUT=STACK+0x800,WORK+0x100,WORK+0x300,WORK+0x500
R=tuple(getattr(a,f'UC_ARM_REG_R{i}') for i in range(13))
W,H=0xffffffff,0xffff


def stock(path):
    data=Path(path).read_bytes()
    assert len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def signed(v):
    v&=W
    return v if v<0x80000000 else v-(1<<32)


def trunc(n,d):
    result=abs(n)//abs(d)
    return -result if (n<0)!=(d<0) else result


def quotient(n,d):
    n,d=signed(n),signed(d)
    return trunc(signed(n+trunc(d,2)),d)&W if d else 0


def trial(data,entry,left,right):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=CODES[entry]
    pages={p for start,end in ranges for p in range(start&~4095,(end+4095)&~4095,4096)}
    for page in sorted(pages):
        vm.mem_map(page,4096,5)
        vm.mem_write(page,data[page-BASE:page-BASE+4096])
    for page in (STACK,WORK):
        vm.mem_map(page,4096,3)
    vm.mem_map(RET,4096,5)
    guard=bytearray(bytes([0xa5])*4096)
    expected_reads=[]
    expected_writes=[]
    def stores(offsets,values):
        for offset,value in zip(offsets,values,strict=True):
            value&=H
            expected_writes.append((OUT+offset,2,value))
    def validated(records):
        for base,offsets,widths,values in records:
            for offset,size,value in zip(offsets,widths,values,strict=True):
                guard[base-WORK+offset:base-WORK+offset+size]=value.to_bytes(size,'little')
        for base,offsets,widths,values in records:
            for offset,size,value in zip(offsets,widths,values,strict=True):
                expected_reads.append((base+offset,size))
                if not value:
                    return False
        return True

    if entry==QUOT:
        regs=(left,right,0)
        result=quotient(left,right)
    elif entry==CENTER:
        regs=(SRC,OUT,0)
        result=1
        bx,by,nx,ny,px,qx,py,qy=left
        if validated([(SRC,(0x20,0x24,0x38,0x3c,0x40,0x41,0x42,0x43),(4,4,4,4,1,1,1,1),left)]):
            expected_reads.extend((SRC+i,1) for i in (0x41,0x40,0x42,0x43))
            x,y=(((nx*px)&W)//qx)&H,(((ny*py)&W)//qy)&H
            bx,by=bx&H,by&H
            stores((0,2,8,10,4,6),(bx,by,x,y,max(bx-x,0)//2,max(by-y,0)//2))
            result=0
    else:
        regs=(SRC,B,OUT)
        result=1
        for base,values in ((SRC,left),(B,right)):
            guard[base-WORK:base-WORK+12]=pack('<6H',*values)
        required=(0,2,8,10)
        if validated([(base,required,(2,)*4,[v[i//2] for i in required])
                      for base,v in ((SRC,left),(B,right))]):
            expected_reads.extend(((SRC+4,2),(B+4,2),(SRC+6,2),(B+6,2)))
            kx,ky=(quotient(right[i+4]*100,left[i]) for i in range(2))
            x,y=(quotient(left[i+4]*k,100) for i,k in enumerate((kx,ky)))
            ox,oy=(quotient(left[i+2]*k,100)+right[i+2] for i,k in enumerate((kx,ky)))
            stores((8,10,4,0,2,6),(x,y,ox,right[0],right[1],oy))
            result=0
    vm.mem_write(WORK,bytes(guard))
    saved=[0x81000000+i for i in range(8)]
    for r,value in zip(R[:12],(*regs,0,*saved),strict=True):
        vm.reg_write(r,value&W)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RET|1)
    reads,writes=[],[]
    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in ranges),hex(pc)
    def memory(_,kind,ptr,size,value,__):
        if SP-0x60<=ptr<ptr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=ptr<ptr+size<=OUT+12,(hex(ptr),size)
            writes.append((ptr,size,value & H))
        elif ptr&~4095 not in pages:
            reads.append((ptr,size))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=5000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in R[4:12]]==saved
    assert vm.reg_read(R[0])==result
    assert reads==expected_reads and writes==expected_writes,(reads,writes,expected_reads,expected_writes)
    for ptr,size,value in expected_writes:
        guard[ptr-WORK:ptr-WORK+size]=value.to_bytes(size,'little')
    assert bytes(vm.mem_read(WORK,4096))==guard
    return [result,len(reads),writes]


def main(path):
    data=stock(path)
    rows={'center':[],'compose':[],'quotient':[]}
    center=(1920,1080,1800,720,2,3,3,2)
    left=(1920,1080,21,53,1280,720)
    right=(3840,2160,31,97,2880,1620)
    for i in range(9):
        v=list(center)
        if i<8:
            v[i]=0
        rows['center'].append(trial(data,CENTER,v,None))
        p,q=list(left),list(right)
        masks=[(p,0),(p,1),(p,4),(p,5),(q,0),(q,1),(q,4),(q,5)]
        if i<8:
            target,index=masks[i]
            target[index]=0
        rows['compose'].append(trial(data,COMPOSE,p,q))
    for xx,yy in itertools.product(((1,1,1,1),(100,12,7,1),(15,12,1,1),
                                    (14,14,1,1),(120,99,2,3),(100,0x10000,1,1),
                                    (0xffffffff,0x80000002,3,2),(0xffff,0xffff,255,1)),repeat=2):
        bx,nx,px,qx=xx
        by,ny,py,qy=yy
        rows['center'].append(trial(data,CENTER,(bx,by,nx,ny,px,qx,py,qy),None))
    for p,q in itertools.product((left,right,(1,2,0,0,1,1),(2,3,17,33,1,2),
                                  (0xffff,0xfffe,0xffff,0xfffe,0xffff,0xfffe),
                                  (1,1,0xffff,0xffff,0xffff,0xffff),(800,600,5,7,799,599),
                                  (1024,768,13,19,640,480)),repeat=2):
        rows['compose'].append(trial(data,COMPOSE,p,q))
    for n,d in itertools.product((-2147483648,-2147483647,-32769,-11,-9,-3,-1,0,1,3,9,11,32769,2147483646,2147483647),
                                 (-2147483648,-101,-10,-3,-2,-1,0,1,2,3,10,101,2147483647)):
        if (n,d)==(-2147483648,-1):
            continue
        rows['quotient'].append(trial(data,QUOT,n,d))
    print(json.dumps({'image_sha256':SHA,'counts':{k:len(v) for k,v in rows.items()},
                      'cases':rows},separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Verify stock rectangle and signed quotient ownership and original call sites."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CENTER, COMPOSE, QUOT, SHA, stock

SIZES={CENTER:178,COMPOSE:202,QUOT:130}
CALLERS={CENTER:((0x63806a04,0x638069b0),),
         COMPOSE:((0x63806a30,0x638069b0),(0x63806a48,0x638069b0)),
         QUOT:tuple((int(site,16),0x638066f0) for site in
                    ('6380675c','6380676c','6380677c','6380678c','6380687c','6380689a',
                     '638068e4','638068f6','63806908','6380691a'))
              +((0x6380bed8,0x6380ba60),)
              +tuple((int(site,16),COMPOSE) for site in
                      ('63cfd3bc','63cfd3c8','63cfd3d6','63cfd3e2','63cfd3f0','63cfd402'))}
EXTRA=((0x63cfc81a,0x63cfc80c,0x638069b0),(0x63cfd310,CENTER,0x635d9b28),
       (0x63cfd324,CENTER,0x635d9b28),(0x63cfd22c,QUOT,0x635d9da0))


def main(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str
    edges=list(EXTRA)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in SIZES.items():
            assert owners.get(va,'9R')=='9R' and op(va)[0] in ('push','push.w')
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(va,)).fetchall()==[
                (size,'code','prologue')]
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                              (va,)).fetchall()==[(site,caller,'bl') for site,caller in CALLERS[va]]
            edges.extend((site,caller,va) for site,caller in CALLERS[va])
        for site,caller,target in edges:
            assert op(site)==('bl',f'#{target:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (site,caller,target)).fetchall()==[('bl',)]
    for pc,want in {
        0x638069dc:('ldrb.w','r3, [r5, #0x500]'),0x638069e4:('add.w','r0, r5, #0xf8'),
        0x63806a16:('add.w','r1, r5, #0xfc'),0x63806a2c:('add.w','r0, r5, #0x108'),
        0x63806a50:('ldrh.w','r3, [sp, #0x30]'),0x63806a56:('ldrh.w','r3, [sp, #0x32]'),
        0x63cfd224:('add.w','r3, r1, r1, lsr #31'),
        0x63cfd228:('add.w','r0, r0, r3, asr #1'),
    }.items():
        assert op(pc)==want
    for ref in refs or ('ffd8e757',):
        for va in SIZES:
            lookup=subprocess.run(['git','grep','-in',f'{va:x}',ref,'--','docs/avcam-map','docs/evidence'],
                                  capture_output=True,text=True)
            assert lookup.returncode==1 and not lookup.stdout,(ref,va,lookup.stdout,lookup.stderr)
    print(json.dumps(dict(image_sha256=SHA,shard='9R',rows={hex(k):v for k,v in SIZES.items()},
                          indexed_incoming=sum(map(len,CALLERS.values())),decoded_edges=len(edges),
                          refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
