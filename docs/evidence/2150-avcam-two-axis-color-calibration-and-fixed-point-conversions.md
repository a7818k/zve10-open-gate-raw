# E2150 — Two-axis color calibration and fixed-point helpers

The stock ILCE-6400 v2.00 ORIL has four exact S9R Thumb starts in the original color numerical path. The calibration parent calls E2145's existing Q12 normalizer twice before using the two new divisor and conversion helpers. The separate Q16 helper is called by E2145's color owner `0x63acba68`. Earlier notes cite these starts only as callers or exclusive instruction boundaries.

| Exact start | Indexed span | Selected original BL | Proposed grade |
|---|---:|---|---|
| `0x63acac20` | 288 bytes | `0x63acad8a` in `0x63acad40` | UNMAPPED → DECOMPILED |
| `0x63acab78` | 80 bytes | `0x63acac7c` and `0x63acac8a` in the parent | UNMAPPED → SPEC_READY |
| `0x63d8e63a` | 22 bytes | `0x63acac94` and `0x63acac9e` in the parent | UNMAPPED → DECOMPILED |
| `0x63d8e89c` | 38 bytes | `0x63acbcd6` in `0x63acba68` | UNMAPPED → SPEC_READY |

## Reference calculation and scalar conversions

The independent reference helper admits unsigned mode, bank and axis in r0–r2. With bank at most five and axis at most one, it reads a halfword at index `base+2×bank+axis` from the record selected by packaged slot `0x645aab0c`. Base is 8 for mode one and 96 otherwise. For the other bank and axis values its multiplier is zero and the table read is skipped. Interpret the selected halfword as signed and take the signed low halfword of `u16(r3+0x14c)−0x8c0`. Multiply the two signed values, shift right arithmetically by six, add 262,144 and clamp below at zero. The 640 original returns include both bases, out-of-range selectors, signed extremes and wrap of the signed low halfword.

The 90 Q18 calls use a nonzero unsigned divisor. The original returns `min(65535, low32(x << 18) // d)` in r0. Exceptional divisor behavior remains outside the verified numerical contract. The 100 Q16 calls distinguish the original identity path for y=0 from `low32(x × (y+65536) + 32768) >> 16` for a nonzero adjustment word. The latter uses a logical shift. Both local scalar fixtures include high-word inputs and wrap controls.

## Two-axis calibration

The parent clamps unsigned mode values above one to zero. It reads two u16 measurement lanes at `r2+4×mode` and the following halfword. The first packaged slot, `0x645a5dc4`, selects the corresponding reference pair. E2145's original helper first normalizes each input with a capped Q12 division and returns 4096 for a zero reference. The original calculates each Q18 divisor using the reference calculation above and converts the normalized result with the separate Q18 helper. The parent fixtures admit banks 0–5 and positive computed divisors. Original packaged slots resolve the numerical tables, which are zero-filled in the supplied image and populated with private data for these calls.

The original writes two converted halfwords into the publication pair at offset `4×(bank+8×mode)` selected through packaged slot `0x645a53c8`. It then copies the two raw measurements into the object-selected record at +0x28/+0x2a plus four times mode, alternating each object store with a store of the same raw value in the publication record at +0x40/+0x42 plus `4×(bank+6×mode)`. The converted values are independently classified against the two lower and upper halfwords at calibration offsets +8, +0xa, +0xc and +0xe. Return a class of 1 for strictly below the lower bound, 2 for strictly above the upper bound, and 0 otherwise, placing the second class in the high nibble. The 338 complete original returns cover all nine combinations, equality at each boundary, both mode pairs, mode fallback and zero reference fallback. The parent remains DECOMPILED because table population and exceptional divisor behavior remain open.

## Reproduction

Use Capstone, Unicorn, the corrected av-cam SQLite index and two local original extractions. Both inputs are 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts together under `PACKET` and run them from the repository root. Membership defaults to merged `ffd8e757`; pass `ffd8e757 9c9d6aac` after the index when both Git objects are available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction gives 1,168 complete original returns, split into 338 parent, 640 reference, 90 Q18 and 100 Q16 cases. Shared receipt SHA-256 is `62b29232d61e6d493b9ba5e7c06fa61142487a53351c52e0d8e0b621166f3579`. The verifier checks the original link, SP, r4–r11, exact original divider inputs, ordered output stores and surrounding canaries. Execution uses bounded original ranges, separate private records and an aligned stack. Membership authenticates 32 indexed incoming BLs, six additional calls, original slots and absent prior credit. The physical units and later color use remain open.

### verify.py

```python
"""Replay the original color calibration publication and its numerical helpers."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
PARENT,REFERENCE,Q18,Q16=0x63acac20,0x63acab78,0x63d8e63a,0x63d8e89c
DIV=0x635d9b28
REF,PUB,CAL=0x644242a8,0x644286a8,0x6442d508
SLOTS={0x645a5dc4:REF,0x645a53c8:PUB,0x645aab0c:CAL}
QUOT=((0x63d8e614,0x63d8e650),(DIV,0x635d9da0))
CODES={PARENT:((PARENT,0x63acad30),(REFERENCE,0x63acabc0),(0x63d8db2a,0x63d8db32),*QUOT),
       REFERENCE:((REFERENCE,0x63acabc0),),Q18:QUOT,
       Q16:((Q16,0x63d8e8c2),(0x63d3c1fe,0x63d3c210))}
DATA,STACK,RET=0x18000000,0x18100000,0x18200000
SP=STACK+0x800
OBJ,ROOT,MEASURE,OUT=(DATA+i for i in (0,0x20,0x300,0x400))
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(12)]
MASK=0xffffffff


def stock(path):
    data=Path(path).read_bytes()
    assert len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def s16(n):
    return ((n+32768)&65535)-32768


def coefficient(mode,bank,axis,seed,table):
    index=(8 if mode==1 else 96)+2*bank+axis
    value=s16(table[index]) if bank<=5 and axis<=1 else 0
    return max(0,0x40000+((value*s16(seed-0x8c0))>>6))


def trial(image,entry,args,tables=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=CODES[entry]
    pages={p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for page in sorted(pages|({x&~4095 for x in SLOTS} if tables else set())):
        vm.mem_map(page,4096,5 if page in pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,3)
    vm.mem_map(DATA,4096,3)
    vm.mem_map(RET,4096,5)
    vm.mem_write(DATA,b'\xa5'*4096)
    vars=list(args)
    predicted,writes=[],[]
    if tables:
        seed,table,refs,measure=tables
        for p in (REF,CAL,PUB):
            vm.mem_map(p&~4095,4096,3 if p==PUB else 1)
        vm.mem_write(REF,pack('<4H',*refs))
        vm.mem_write(CAL,pack('<108H',*table))
        vm.mem_write(PUB-8,b'\xa5'*0x100)
        vm.mem_write(ROOT+0x14c,pack('<H',seed))
    if entry==PARENT:
        m,bank=args[:2]
        m=m if m<=1 else 0
        vars[2:]=[MEASURE,OBJ]
        vm.mem_write(OBJ,pack('<I',ROOT))
        vm.mem_write(ROOT+0x1a0,pack('<I',OUT))
        vm.mem_write(MEASURE,pack('<4H',*measure))
        raw=measure[2*m:2*m+2]
        normalized=[]
        for x,d in zip(raw,refs[2*m:2*m+2],strict=True):
            if d:
                predicted.append((x<<12,d))
            normalized.append(min(65535,(x<<12)//d) if d else 4096)
        converted=[]
        for i,x in enumerate(normalized):
            d=coefficient(m,bank,i,seed,table)
            assert d>0
            n=(x<<18)&MASK
            predicted.append((n,d))
            converted.append(min(65535,n//d))
        u0,v=converted
        writes=[(PUB+4*(bank+8*m),2,u0),(PUB+4*(bank+8*m)+2,2,v),
                (OUT+0x28+4*m,2,raw[0]),(PUB+0x40+4*(bank+6*m),2,raw[0]),
                (OUT+0x2a+4*m,2,raw[1]),(PUB+0x42+4*(bank+6*m),2,raw[1])]
        lo0,lo1,hi0,hi1=table[4:8]
        def category(x,lo,hi):
            return 1 if x<lo else (2 if x>hi else 0)
        result=category(u0,lo0,hi0)+16*category(v,lo1,hi1)
    elif entry==REFERENCE:
        vars[3]=ROOT
        result=coefficient(*args[:3],seed,table)
    elif entry==Q18:
        x,d=args[:2]
        assert d>0
        n=(x<<18)&MASK
        predicted=[(n,d)]
        result=min(65535,n//d)
    else:
        x,y=args[:2]
        result=x if not y else ((x*(y+65536)+32768)&MASK)>>16
    saved=[0x82900000+i for i in range(8)]
    for reg,v in zip(R,(*vars,*saved),strict=True):
        vm.reg_write(reg,v&MASK)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RET|1)
    expected_mem=[bytearray(vm.mem_read(DATA,4096)),bytearray(vm.mem_read(PUB-8,0x100)) if tables else None]
    actual,stores=[],[]
    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in ranges),hex(pc)
        if pc==DIV:
            actual.append(tuple(vm.reg_read(reg) for reg in R[:2]))
    def store(_,kind,ptr,n,v,__):
        if SP-128<=ptr<ptr+n<=SP:
            return
        assert entry==PARENT
        stores.append((ptr,n,v&((1<<(8*n))-1)))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    vm.emu_start(entry|1,RET,count=4500)
    assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(reg) for reg in R[4:12]]==saved and vm.reg_read(R[0])==result,(entry,args,result)
    assert actual==predicted and stores==writes,(actual,predicted,stores,writes)
    for ptr,n,v in writes:
        idx,start=(0,DATA) if DATA<=ptr<DATA+4096 else (1,PUB-8)
        expected_mem[idx][ptr-start:ptr-start+n]=v.to_bytes(n,'little')
    assert bytes(vm.mem_read(DATA,4096))==expected_mem[0]
    if tables:
        assert bytes(vm.mem_read(PUB-8,0x100))==expected_mem[1]
        assert bytes(vm.mem_read(CAL,216))==pack('<108H',*table)
        assert bytes(vm.mem_read(REF,8))==pack('<4H',*refs)
    return [result,actual,stores]


def main(path):
    image=stock(path)
    assert all(image[k-BASE:k-BASE+4]==pack('<I',v) for k,v in SLOTS.items())
    rows={}
    for name,entry in (('q18',Q18),('q16',Q16)):
        factors=(1,2,7,0x8000,0xffff,0x40000,0x7fffffff,0x80000000,MASK)
        if entry==Q16:
            factors=(0,*factors)
        rows[name]=[trial(image,entry,(x,y,0,0)) for x,y in product(
            (0,1,2,4095,8191,16383,16384,65535,0x80000000,MASK),factors)]
    def table(seed):
        return (0,0,0,0,3000,5000,7000,9000,*((seed+17*i)&65535 for i in range(100)))
    rows['reference']=[trial(image,REFERENCE,(mode,bank,axis,0),(seed,table(k),(0,1,2,3),(0,)*4))
                       for mode,bank,axis,seed,k in product((0,1,2,MASK),(0,5,6,MASK),
                            (0,1,2,MASK),(0,0x8c0,0x1234,0x88c0,0xffff),(0,0x8000))]
    rows['parent']=[trial(image,PARENT,(mode,bank,0,0),(seed,table(k),refs,measure))
                    for mode,bank,seed,k,refs,measure in product((0,1,2,MASK),(0,3,5),
                         (0x8c0,0x900),(0,0x8000),((0,0x1000,0x1001,0),(1,0x1000,0x1001,0xffff)),
                         ((700,3200,6400,9600),(0,0x8000,0xfffe,0xffff),(3000,5000,7000,9000)))]
    rows['parent'].extend(trial(image,PARENT,(mode,0,0,0),
                        (0x8c0,table(0),(4096,)*4,(x,y,x,y)))
                        for mode,x,y in product((0,1),(2999,3000,7000,7001,8000),
                                                (4999,5000,9000,9001,10000)))
    assert {r[0] for r in rows['parent']}=={x+16*y for x,y in product(range(3),repeat=2)}
    print(json.dumps(dict(image_sha256=SHA,counts={k:len(v) for k,v in rows.items()},
                          case_sha256=sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest()),
                     separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Check exact calibration starts, original call sites and prior credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, DIV, PARENT, Q16, Q18, REFERENCE, SHA, SLOTS, stock

SIZES={PARENT:288,REFERENCE:80,Q18:22,Q16:38}
COUNTS={PARENT:4,REFERENCE:2,Q18:2,Q16:24}
ANCHORS={PARENT:(0x63acad8a,0x63acad40),REFERENCE:(0x63acac7c,PARENT),
         Q18:(0x63acac94,PARENT),Q16:(0x63acbcd6,0x63acba68)}
EXTRA=((0x63acac30,PARENT,0x63d8db2a),(0x63acac5e,PARENT,0x63d8e61c),
       (0x63acac6e,PARENT,0x63d8e61c),(0x63d8e63e,Q18,DIV),
       (0x63d8e648,Q18,0x63d8e614),(0x63d8e8b8,Q16,0x63d3c1fe))
PRIOR={PARENT:'2145-avcam-color-dot-product-and-two-q12-ratios.md',
       Q18:'2145-avcam-color-dot-product-and-two-q12-ratios.md',
       Q16:'2010-avcam-signed-color-coefficient-and-paired-ratios.md'}


def main(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str
    def word(va):
        return unpack_from('<I',image,va-BASE)[0]
    edges=list(EXTRA)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in SIZES.items():
            assert owners.get(va,'9R')=='9R' and op(va)[0] in ('push','push.w')
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(va,)).fetchall()==[
                (size,'code','prologue')]
            calls=db.execute('SELECT site_va,caller_va FROM call_edge WHERE callee_va=? AND kind=\'bl\' ORDER BY site_va',
                             (va,)).fetchall()
            assert len(calls)==COUNTS[va] and ANCHORS[va] in calls
            edges.extend((site,caller,va) for site,caller in calls)
        for site,caller,target in edges:
            assert op(site)==('bl',f'#{target:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (site,caller,target)).fetchall()==[('bl',)]
    for pc,want in {
        0x63acac3e:('add','r5, pc'),0x63acab7e:('add','r4, pc'),
        0x63acabac:('smulbb','r0, r2, r0'),0x63acabb0:('asrs','r0, r0, #6'),
        0x63d8e63c:('lsls','r0, r0, #0x12'),0x63d8e8ae:('lsrs','r0, r0, #0x10'),
    }.items():
        assert op(pc)==want
    got=0x63acac42+word(0x63acad30)
    assert {got+word(slot):word(got+word(slot)) for slot in (0x63acad34,0x63acad38,0x63acad3c)}==SLOTS
    assert 0x63acab82+word(0x63acabc0)+word(0x63acabc4)==0x645aab0c
    assert all(image[va-BASE:va-BASE+n]==bytes(n) for va,n in ((0x644242a8,8),(0x6442d508,216)))
    for ref in refs or ('ffd8e757',):
        for va in SIZES:
            scan=subprocess.run(['git','grep','-il',f'{va:x}',ref,'--','docs/evidence','docs/avcam-map'],
                                capture_output=True,text=True)
            allowed={f'{ref}:docs/evidence/{PRIOR[va]}'} if va in PRIOR else set()
            assert scan.returncode in (0,1) and set(scan.stdout.splitlines())<=allowed,scan.stdout
        slot=subprocess.run(['git','grep','-l','E2150',ref,'--','docs/evidence/README.md','docs/map/sources'],
                            capture_output=True,text=True)
        assert slot.returncode==1 and not slot.stdout
    print(json.dumps(dict(image_sha256=SHA,shard='9R',rows={hex(k):v for k,v in SIZES.items()},
                          indexed_incoming=sum(COUNTS.values()),decoded_edges=len(edges),refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
