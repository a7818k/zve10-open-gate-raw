# E2139 — Signed color coefficient ratios and delta mask

The pinned ILCE-6400 v2.00 ORIL image has three distinct S9R Thumb starts in the original color coefficient path. The two ratio helpers are each called four times by `0x63ac8b00`. The delta helper is called in that same function and in `0x63ac8800`. E2010 independently documents coefficient calculation in the original code reached by this path. E2131 documents a separate color publication and minimum group. The three new starts each move from UNMAPPED to SPEC_READY on the exact local numerical contracts.

| Exact start | Indexed span | Selected original BL |
|---|---:|---|
| `0x63d8def2` | 68 bytes | `0x63ac8c14` from `0x63ac8b00` |
| `0x63d8df36` | 80 bytes | `0x63ac8cbe` from `0x63ac8b00` |
| `0x63d8df86` | 96 bytes | `0x63ac8ab0` and `0x63ac8e1c` |

## Ratios

Let x, y, z, w be the register words r0–r3. Let p and q be the signed bytes at entry SP+0 and SP+4; the other bytes of those stack words are ignored. The two routines use different products and return widths.

| Entry | Denominator D | Numerator N before conversion | Bias | Arithmetic right shift | Output interval |
|---|---|---|---:|---:|---|
| `0x63d8def2` | `y×z − x×w` | `y×q − w×p` | 256 | 9 | 0–255 |
| `0x63d8df36` | `p×w − y×q` | `q×x − z×p` | 128 | 8 | −128–127 |

Interpret D as a signed low word. A zero D returns zero without division. Otherwise shift N left 16 and interpret its low word as signed. The original signed division truncates toward zero. Subtract the bias for a negative quotient and add it otherwise, keeping the low word. The arithmetic shift rounds negative values toward negative infinity. Clamp the result to the corresponding interval and return the byte zero-extended in the first routine or sign-extended in the second. The corpus uses ordinary signed register coefficients plus one wide discriminator, and tests divide operands, both quotient signs, zero divisors and output bounds. Signed divider overflow behavior outside the fixtures is outside this contract.

## Deltas

With separate aligned source records A and B and a twelve-byte output, the original reads twelve signed-byte pairs in ascending lane order. For each lane compute `B−A`, move the difference toward zero by at most the unsigned dead-zone byte, and clamp to −128–127. The original writes the resulting byte to the matching output lane. It sets bit i of returned r0 iff the absolute value of that capped lane is strictly greater than the unsigned threshold byte. This comparison follows clipping and handles −128 and +127 distinctly. The original helper loads the threshold and dead zone from +0x52d and +0x52e of the record addressed by packaged slot `0x645a3cb4`. The verifier stages only those adjacent numerical fields. It rotates signed-endpoint and small differences through every lane and independently varies both gate bytes. Their live producer and later rendering remain outside scope.

## Reproduction

Use Python with Capstone and Unicorn, the corrected image-matched av-cam SQLite index, and two independently extracted 16,674,456-byte originals at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run from the repository root. The membership default is merged `ffd8e757`; append `ffd8e757 6d743e06` after the index to verify both pinned histories.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction produces 3,024 complete native returns, split into 1,134 per ratio and 756 delta runs. The matching receipt SHA-256 is `bfb232723852dca30f8c83e02bc9d102c4299e73266050a337b9f5b04d45e4b1`. The verifier restricts execution to the declared original instructions and at most 3,200 instructions per case. It checks ordered byte reads and exact output writes, full-page work canaries, original link return, SP and r4–r11. Membership checks all ten indexed incoming BLs, six additional direct edges, signed operand loads and the exact stock configuration pointer.

### verify.py

```python
"""Replay the original signed CC coefficient calculations on private data."""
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
FIRST,SECOND,DELTA=0x63d8def2,0x63d8df36,0x63d8df86
SLOT,GATE=0x645a3cb4,0x643349b8
CLAMP=(0x63d8dee0,0x63d8def2)
DIV=(0x635d9da0,0x635da022)
CODES={FIRST:((FIRST,SECOND),CLAMP,DIV),SECOND:((SECOND,0x63d8df78),CLAMP,DIV),
       DELTA:((DELTA,0x63d8dfe6),(0x63ac87a4,0x63ac87f8),(0x63d8df78,DELTA))}
STACK,DATA,RET=0x11000000,0x12000000,0x13000000
S0,S1,OUT,SP=DATA+0x40,DATA+0x80,DATA+0xc0,STACK+0x800
R=tuple(getattr(a,f'UC_ARM_REG_R{i}') for i in range(13))
U32=0xffffffff


def stock(path):
    data=Path(path).read_bytes()
    assert len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def s32(n):
    return ((n+0x80000000)&U32)-0x80000000


def clip(value,low,high):
    return max(low,min(high,value))


def ratio(entry,args,extra):
    x,y,z,w=args
    p,q=extra
    if entry==FIRST:
        denominator=s32(y*z-x*w)
        numerator=s32((y*q-w*p)<<16)
        shift,bias,lo,hi=9,256,0,255
    else:
        denominator=s32(p*w-y*q)
        numerator=s32((q*x-z*p)<<16)
        shift,bias,lo,hi=8,128,-128,127
    if not denominator:
        return 0,None
    magnitude=abs(numerator)//abs(denominator)
    quotient=s32(-magnitude if (numerator<0)!=(denominator<0) else magnitude)
    value=s32(quotient+(-bias if quotient<0 else bias))>>shift
    return clip(value,lo,hi)&U32,(numerator,denominator)


def call(data,entry,args,extra=(),left=(),right=(),dead=0,limit=0):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=CODES[entry]
    original={p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    if entry==DELTA:
        original.add(SLOT&~4095)
    for p in sorted(original):
        vm.mem_map(p,4096,5 if any((lo&~4095)<=p<hi for lo,hi in ranges) else 1)
        vm.mem_write(p,data[p-BASE:p-BASE+4096])
    for p in (STACK,DATA):
        vm.mem_map(p,4096,3)
    vm.mem_map(RET,4096,5)
    original_data=bytearray(b'\xa5'*4096)
    vm.mem_write(STACK,b'\xa5'*4096)
    writes=[]
    reads=[]
    operands=[]
    if entry==DELTA:
        vm.mem_map(GATE&~4095,4096,1)
        vm.mem_write(GATE+0x52d,bytes((limit,dead)))
        original_data[S0-DATA:S0-DATA+12]=pack('<12b',*left)
        original_data[S1-DATA:S1-DATA+12]=pack('<12b',*right)
        expected=[]
        result=0
        for i,(x,y) in enumerate(zip(left,right,strict=True)):
            gap=y-x
            adjusted=(-1 if gap<0 else 1)*max(abs(gap)-dead,0)
            value=clip(adjusted,-128,127)
            result|=int(abs(value)>limit)<<i
            expected.append((OUT+i,1,value&255))
        expected_reads=[item for i in range(12) for item in
                        ((S1+i,1),(S0+i,1),(GATE+0x52e,1),(GATE+0x52d,1))]
        divide=None
    else:
        result,divide=ratio(entry,args,extra)
        expected=[]
        expected_reads=[]
        for i,value in enumerate(extra):
            vm.mem_write(SP+4*i,pack('<I',0x917e5600|(value&255)))
    vm.mem_write(DATA,bytes(original_data))
    saved=[0x92340000+i for i in range(8)]
    for r,v in zip(R[:12],(*args,*saved),strict=True):
        vm.reg_write(r,v&U32)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RET|1)
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        if pc==DIV[0]:
            operands.append(tuple(s32(vm.reg_read(r)) for r in R[:2]))
    def memory(_,kind,ptr,n,v,__):
        if SP-128<=ptr<ptr+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert entry==DELTA and OUT<=ptr<ptr+n<=OUT+12
            writes.append((ptr,n,v&255))
        elif ptr&~4095 not in original:
            if SP<=ptr<SP+8 and entry!=DELTA:
                assert ptr in (SP,SP+4) and n==1
                reads.append((ptr,n))
            else:
                reads.append((ptr,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=3200)
    assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in R[4:12]]==saved
    assert vm.reg_read(R[0])==result,(hex(entry),args,extra,vm.reg_read(R[0]),result)
    if entry!=DELTA:
        expected_reads=[(SP,1),(SP+4,1)] if entry==FIRST else [(SP+4,1),(SP,1)]
    assert reads==expected_reads and writes==expected,(reads,writes)
    assert operands==([divide] if divide is not None else [])
    for ptr,n,value in expected:
        original_data[ptr-DATA]=value
    assert bytes(vm.mem_read(DATA,4096))==original_data
    return [result,operands,writes]


def main(path):
    data=stock(path)
    assert data[SLOT-BASE:SLOT-BASE+4]==pack('<I',GATE)
    rows={'first':[],'second':[],'delta':[]}
    regsets=((1,2,3,4),(3,4,1,2),(1,1,0,0),(0,0,1,1),(127,-128,127,-128),
             (0,-1,0,1),(1,-1,0,1),(23,11,-17,47),(5,2,-7,-3),(0,1,1,0),
             (33,-37,73,127),(-128,127,-128,127),(4,2,6,3),(0x80000000,1,17,17))
    for entry,name in ((FIRST,'first'),(SECOND,'second')):
        for args,p,q in product(regsets,(-128,-127,-11,-1,0,1,11,126,127),(-128,-127,-11,-1,0,1,11,126,127)):
            rows[name].append(call(data,entry,args,(p,q)))
    a0=(-128,127,0,11,-11,-90,30,-127,126,63,-64,-1)
    b0=(127,-128,0,0,0,90,-30,-127,127,64,-63,0)
    for shift,dead,limit in product(range(12),(0,1,11,127,128,254,255),(0,1,9,10,11,126,127,128,255)):
        x,y=(v[shift:]+v[:shift] for v in (a0,b0))
        rows['delta'].append(call(data,DELTA,(S0,S1,OUT,0),left=x,right=y,dead=dead,limit=limit))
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
"""Verify the three original color arithmetic starts and their direct edges."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, DELTA, FIRST, GATE, SECOND, SHA, SLOT, stock

SIZES={FIRST:68,SECOND:80,DELTA:96}
CALLERS={
    FIRST:tuple((pc,0x63ac8b00) for pc in (0x63ac8c14,0x63ac8c40,0x63ac8c6e,0x63ac8c9e)),
    SECOND:tuple((pc,0x63ac8b00) for pc in (0x63ac8cbe,0x63ac8ce0,0x63ac8d04,0x63ac8d26)),
    DELTA:((0x63ac8ab0,0x63ac8800),(0x63ac8e1c,0x63ac8b00)),
}
EXTRA=((0x63d8df0e,FIRST,0x635d9da0),(0x63d8df28,FIRST,0x63d8dee0),
       (0x63d8df50,SECOND,0x635d9da0),(0x63d8df6a,SECOND,0x63d8dee0),
       (0x63d8dfa6,DELTA,0x63ac87a4),(0x63d8dfc0,DELTA,0x63ac87a4))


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
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                              (va,)).fetchall()==[(site,caller,'bl') for site,caller in CALLERS[va]]
            edges.extend((site,caller,va) for site,caller in CALLERS[va])
        for site,caller,target in edges:
            assert op(site)==('bl',f'#{target:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (site,caller,target)).fetchall()==[('bl',)]
    for pc,want in {
        0x63d8defc:('ldrsb.w','r5, [sp, #0x18]'),0x63d8df00:('ldrsb.w','r6, [sp, #0x1c]'),
        0x63d8df38:('ldrsb.w','r5, [sp, #0x1c]'),0x63d8df3c:('ldrsb.w','r4, [sp, #0x18]'),
        0x63ac87a8:('ldr','r3, [pc, #0x4c]'),0x63ac87aa:('ldr','r2, [pc, #0x50]'),
        0x63ac87ac:('add','r3, pc'),0x63ac87ae:('ldr','r2, [r3, r2]'),
        0x63ac87b0:('ldrb.w','r3, [r2, #0x52e]'),0x63ac87b4:('ldrb.w','r5, [r2, #0x52d]'),
        0x63ac8c0c:('ldrsb.w','r0, [sp, #0x3c]'),0x63d8dfdc:('cmp','r6, #0xc'),
    }.items():
        assert op(pc)==want
    assert (0x63ac87b0+word(0x63ac87f8)+word(0x63ac87fc))&0xffffffff==SLOT and word(SLOT)==GATE
    for ref in refs or ('ffd8e757',):
        for pattern,paths in [(f'{va:x}',('docs/evidence','docs/avcam-map')) for va in SIZES]+[
                ('E2139',('docs',))]:
            lookup=subprocess.run(['git','grep','-il',pattern,ref,'--',*paths],capture_output=True,text=True)
            assert lookup.returncode==1 and not lookup.stdout,(ref,pattern,lookup.stdout,lookup.stderr)
    print(json.dumps(dict(image_sha256=SHA,shard='9R',rows={hex(k):v for k,v in SIZES.items()},
                          indexed_incoming=10,decoded_edges=len(edges),refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
