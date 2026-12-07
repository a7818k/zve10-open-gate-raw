# E2141 — Color coefficient rescaling, packing and initialization

The original color path has three independently indexed S9R Thumb entries for rescaling two coefficient words, packing color lanes and initializing a local record. E2131 establishes the signed minimum used by the scaler and mentions the scaler as its caller. E2139 uses the initializer start only as the exclusive end of a separate delta helper. Neither earlier record credits these three starts. All three move from UNMAPPED to SPEC_READY.

| Exact start | Indexed span | Selected original BL |
|---|---:|---|
| `0x63d8dcf2` | 218 bytes | `0x63ac6a42` in `0x63ac699e` |
| `0x63d8ddea` | 118 bytes | `0x63ac8e44` in E2139's original caller `0x63ac8b00` |
| `0x63d8dfe6` | 40 bytes | `0x63ac8e78` in `0x63ac8e60` |

## Coefficient rescaling

Let T be the pointer read at descriptor r1+0x44. Treat six adjacent little-endian halfwords at T+0x120 through T+0x12a as x, y, z, p, q, t. The original reads them in the order x, p, y, q, z, t. The two destination coefficients are u32 words at r2+0 and r2+4. The verifier uses disjoint, aligned numerical records and a private stack.

- First factor, when y and p are both nonzero, is `min(65535, ((x × q) << 15) // (p × y))`.
- Second factor, when y and t are both nonzero, is `min(65535, ((z × q) << 15) // (t × y))`.
- A gated division or zero factor leaves that coefficient untouched. Otherwise the original stores `low32((coefficient × factor) >> 15)`, using a full unsigned product. When both stores occur the first lane is written first.

The divider takes signed register pairs, and the u16 source domain keeps both operands nonnegative and representable in signed 64 bits. The original dispatches no zero divisor. The verifier checks each native divider operand pair and both coefficient loads and stores. The observed residual r0 is the last computed factor, including a computed zero, or T+0xd2 when neither division ran. The 396 calls cover zero and independently gated denominators, a computed zero factor, sub-unity, unity and saturation, and coefficient inputs with bit 31 set.

## Color lane packing

Inputs r0 and r1 address separate fourteen-byte lanes. The object in r2 supplies an output through its first pointer and the pointee's +0x1a0 field. Descriptor r3+0x44 holds the third source pointer. For each i from 0 to 6, the original writes the two left bytes to output +0x54+2i, the byte at third source +0x48+3i to output +0x62+i, and the two right bytes to output +0x1c+2i, in that order. The third source's intervening bytes are skipped.

The original then follows object+8 and reads a u16 at +0x5c, u16 at +0x5e and u32 at +0x60. It stores these at output +0x6c, +0x6e and +0x70, respectively, shifting the first right by one with a logical shift. The last word remains in r0. Eighty-one fixtures distinguish all lane sources, element widths and exact ordered reads and writes.

## Initialization

The original clears descriptor r1's +0x3c pointee word at +0x34, then writes zero to each of 300 bytes at the destination. The object in r0 supplies source and destination from offsets +0x19c and +0x1a0 of its first pointee. The original copy then writes exactly 292 bytes from the source into the beginning of the destination, and the final original store sets destination byte +3 to 1. The trailing eight bytes remain zero. Native r0 retains the destination pointer. Forty calls vary the byte patterns and source alignment across offsets 0–7. The verifier checks clear before copy, exact byte coverage of the original copy, the final marker, full-page canaries and normal return.

## Reproduction

Use Capstone and Unicorn, the corrected first-party SQLite index, and two independent local extractions of the 16,674,456-byte ILCE-6400 v2.00 ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run from the repository root. Membership defaults to merged `ffd8e757`. Append `ffd8e757 f7b2c06e 1ab02caf 9b4a41cb` to check the integration and peers when those Git objects are available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction gives 517 complete original returns, split into 396 rescaling, 81 packing and 40 initialization cases. The receipt SHA-256 is `65cc3a47dc586eb88a2e469b8a0ad79fc934adff4f82e43bc473370b26f1d353`. Native execution is confined to the declared local code and stops at the original return link with restored SP and r4–r11. Membership authenticates seven indexed incoming calls, twelve additional decoded edges, source operands and prior credit on the pinned refs. These contracts use prepared local image data. Coefficient units, outer scheduling and physical rendering remain open.

### verify.py

```python
"""Replay three original color record operations with independent local oracles."""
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
SCALE,PACK,INIT=0x63d8dcf2,0x63d8ddea,0x63d8dfe6
DIV=0x63ac40c8
CODE={
    SCALE:((SCALE,0x63d8ddc8),(0x63d8e186,0x63d8e18c),(0x63d8dcd6,SCALE),
           (DIV,0x63ac40fe),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510),(0x635d9b28,0x635d9da0)),
    PACK:((PACK,0x63d8de5c),(0x63d8db2a,0x63d8db32),(0x63d8d396,0x63d8d3ae)),
    INIT:((INIT,0x63d8e00c),(0x63d8db2a,0x63d8db4c),(0x63ab8098,0x63ab82d8)),
}
DATA,STACK,RET=0x18000000,0x18100000,0x18200000
SP=STACK+0x800
OBJ,ROOT,META,DESC,CTL,SRC,TAB,OUT=(DATA+n for n in (0,0x20,0x200,0x280,0x300,0x400,0x600,0x900))
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(12)]


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def trial(image,entry,case):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=CODE[entry]
    pages={p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for page in sorted(pages):
        vm.mem_map(page,4096,5)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (DATA,STACK):
        vm.mem_map(page,4096,3)
    vm.mem_map(RET,4096,5)
    original=bytearray(b'\xa5'*4096)
    def stage(va,raw):
        original[va-DATA:va-DATA+len(raw)]=raw
    def word(va,value):
        stage(va,pack('<I',value))
    writes=[]
    expected=[]
    divides=[]
    predicted=[]
    expected_reads=[]
    result=None
    if entry==SCALE:
        coeff,b0,b1=case
        x,y,z,p,q,t=coeff
        word(DESC+0x44,TAB)
        stage(TAB+0xcc+0x54,pack('<6H',*coeff))
        stage(OUT,pack('<II',b0,b1))
        args=(0,DESC,OUT,0)
        expected_reads=[(DESC+0x44,4)]+[(TAB+0xcc+offset+2*i,2)
                                      for i in range(3) for offset in (0x54,0x5a)]
        result=TAB+0xcc+6
        for i,(n,d,v) in enumerate(((x,p,b0),(z,t,b1))):
            if y and d:
                pair=(n*q<<15,y*d)
                predicted.append(pair)
                scale=min(65535,pair[0]//pair[1])
                result=scale
                if scale:
                    expected.append((OUT+4*i,4,((v*scale)>>15)&0xffffffff))
                    expected_reads.append((OUT+4*i,4))
    elif entry==PACK:
        left,right,table,fields=case
        first,second,last=fields
        args=(SRC,SRC+0x20,OBJ,DESC)
        word(OBJ,ROOT)
        word(OBJ+8,META)
        word(ROOT+0x1a0,OUT)
        word(DESC+0x44,TAB)
        stage(META+0x5c,pack('<HHI',first,second,last))
        stage(SRC,left)
        stage(SRC+0x20,right)
        stage(TAB+0x48,table)
        expected_reads=[(OBJ,4),(ROOT+0x1a0,4)]
        for i in range(7):
            expected_reads.extend(((SRC+2*i,1),(SRC+2*i+1,1),(DESC+0x44,4),(TAB+0x48+3*i,1),
                                   (SRC+0x20+2*i,1),(SRC+0x20+2*i+1,1)))
        expected_reads.extend((item for off,size in ((0x5c,2),(0x5e,2),(0x60,4))
                               for item in ((OBJ+8,4),(META+off,size))))
        for i in range(7):
            expected.extend(((OUT+0x54+2*i,1,left[2*i]),(OUT+0x55+2*i,1,left[2*i+1]),
                             (OUT+0x62+i,1,table[3*i]),(OUT+0x1c+2*i,1,right[2*i]),
                             (OUT+0x1d+2*i,1,right[2*i+1])))
        expected.extend(((OUT+0x6c,2,first>>1),(OUT+0x6e,2,second),(OUT+0x70,4,last)))
        result=last
    else:
        source,offset=case
        args=(OBJ,DESC,0,0)
        word(OBJ,ROOT)
        word(ROOT+0x19c,SRC+offset)
        word(ROOT+0x1a0,OUT)
        word(DESC+0x3c,CTL)
        stage(SRC+offset,source)
        expected=[(CTL+0x34,4,0)]+[(OUT+i,1,0) for i in range(0x12c)]
        result=OUT
    vm.mem_write(DATA,bytes(original))
    saved=[0x77900000+i for i in range(8)]
    for r,v in zip(R,(*args,*saved),strict=True):
        vm.reg_write(r,v)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RET|1)
    copy_writes=[]
    reads=[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        if pc==DIV:
            r0,r1,r2,r3=(vm.reg_read(r) for r in R[:4])
            divides.append((r0+(r1<<32),r2+(r3<<32)))
    def mem(_,kind,addr,n,v,__):
        if SP-512<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=addr<addr+n<=OUT+0x12c or (entry==INIT and (addr,n)==(CTL+0x34,4)),(hex(addr),hex(vm.reg_read(a.UC_ARM_REG_PC)))
            v&=(1<<(8*n))-1
            pc=vm.reg_read(a.UC_ARM_REG_PC)
            if entry==INIT and 0x63ab8098<=pc<0x63ab82d8:
                assert len(writes)==1+0x12c
                copy_writes.append((addr,n,v))
            else:
                writes.append((addr,n,v))
        elif DATA<=addr<addr+n<=DATA+4096:
            reads.append((addr,n))
        else:
            assert addr&~4095 in pages,(hex(addr),n)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    try:
        vm.emu_start(entry|1,RET,count=5000)
    except u.UcError as error:
        raise AssertionError((hex(vm.reg_read(a.UC_ARM_REG_PC)), entry, case)) from error
    assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert vm.reg_read(R[0])==result,(hex(entry),case,vm.reg_read(R[0]),result)
    assert [vm.reg_read(r) for r in R[4:12]]==saved and divides==predicted
    if entry==INIT:
        expected.append((OUT+3,1,1))
        copied={}
        for addr,n,v in copy_writes:
            for j,b in enumerate(v.to_bytes(n,'little')):
                assert addr+j not in copied
                copied[addr+j]=b
        assert copied==dict(enumerate(case[0],OUT))
        original[CTL-DATA+0x34:CTL-DATA+0x38]=bytes(4)
        original[OUT-DATA:OUT-DATA+0x12c]=case[0]+bytes(8)
        original[OUT-DATA+3]=1
    else:
        assert reads==expected_reads,(reads,expected_reads)
        for addr,n,v in expected:
            original[addr-DATA:addr-DATA+n]=v.to_bytes(n,'little')
    assert writes==expected
    assert bytes(vm.mem_read(DATA,4096))==original
    return [result,writes,copy_writes,reads,divides]


def main(path):
    image=stock(path)
    scales=[]
    for coeff in ((0,0,0,0,0,0),(1,1,1,1,1,1),(1,1,1,1,2,2),(2,1,9,0,1,9),
                  (2,1,9,2,1,0),(2,0,9,2,1,9),(0xffff,1,0xffff,1,0xffff,1),
                  (1,0xffff,1,0xffff,1,0xffff),(17,23,31,47,59,61),
                  (0xffff,0xffff,0xffff,0xffff,0xffff,0xffff),(1,2,4,4,3,1)):
        for b0,b1 in product((0,1,127,0xffff,0x80000000,0xffffffff),repeat=2):
            scales.append(trial(image,SCALE,(coeff,b0,b1)))
    packs=[]
    for k,first,second,last in product((0,1,255),(0,1,0xffff),(0,0x8001,0xffff),(0,1,0x87654321)):
        vectors=tuple(bytes((k+(m+i)*n)&255 for i in range(size)) for m,n,size in
                      ((1,7,14),(2,11,14),(3,19,21)))
        packs.append(trial(image,PACK,(*vectors,(first,second,last))))
    inits=[trial(image,INIT,(bytes((i*13+k)&255 for i in range(0x124)),off))
           for k,off in product((0,1,0x7f,0x80,0xff),range(8))]
    results=dict(scale=scales,pack=packs,initialize=inits)
    print(json.dumps(dict(image_sha256=SHA,counts={k:len(v) for k,v in results.items()},
                          case_sha256=sha256(json.dumps(results,separators=(',',':')).encode()).hexdigest()),
                     separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Check exact indexed prologues, original direct anchors, and existing credit."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, DIV, INIT, PACK, SCALE, SHA, stock

SIZES={SCALE:218,PACK:118,INIT:40}
CALLERS={
    SCALE:((0x63ac6a42,0x63ac699e),(0x63acbc26,0x63acba68),(0x63d8ea38,0x63d8ea24)),
    PACK:((0x63ac8ace,0x63ac8800),(0x63ac8e44,0x63ac8b00)),
    INIT:((0x63ac8e78,0x63ac8e60),(0x63ac93b0,0x63ac9390)),
}
EXTRA=((0x63d8dcfa,SCALE,0x63d8e186,'bl'),(0x63d8dd50,SCALE,DIV,'bl'),
       (0x63d8dd82,SCALE,DIV,'bl'),(0x63d8dd5e,SCALE,0x63d8dcd6,'bl'),
       (0x63d8dd90,SCALE,0x63d8dcd6,'bl'),(0x63d8ddf8,PACK,0x63d8db2a,'bl'),
       (0x63d8de3c,PACK,0x63d8d39e,'bl'),(0x63d8de46,PACK,0x63d8d396,'bl'),
       (0x63d8de52,PACK,0x63d8d3a8,'bl'),(0x63d8dfea,INIT,0x63d8db32,'bl'),
       (0x63d8dff6,INIT,0x63d8db2a,'bl'),(0x63d8e002,INIT,0x63ab8098,'blx'))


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
            edges.extend((site,caller,va,'bl') for site,caller in CALLERS[va])
        for site,caller,target,kind in edges:
            assert op(site)==(kind,f'#{target:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (site,caller,target)).fetchall()==[(kind,)]
    for pc,want in {
        0x63d8e186:('ldr','r0, [r1, #0x44]'),0x63d8e188:('adds','r0, #0xcc'),
        0x63d8dd0c:('ldrh.w','r1, [r0, #0x54]'),0x63d8dd14:('ldrh.w','r2, [r0, #0x5a]'),
        0x63d8dd58:('movw','r0, #0xffff'),0x63d8dd8a:('movw','r0, #0xffff'),
        0x63d8de20:('ldrb.w','lr, [lr, #0x48]'),0x63d8de36:('cmp','r2, #7'),
        0x63d8dff2:('ldr.w','r5, [r3, #0x19c]'),
        0x63d8dffa:('mov.w','r2, #0x124'),0x63d8e008:('strb','r3, [r4, #3]'),
    }.items():
        assert op(pc)==want
    for ref in refs or ('ffd8e757',):
        for va in SIZES:
            lookup=subprocess.run(['git','grep','-il',f'{va:x}',ref,'--','docs/evidence','docs/avcam-map'],
                                  capture_output=True,text=True)
            assert lookup.returncode in (0,1)
            prior={SCALE:'2131-avcam-color-parameter-publication-and-signed-minimum.md',
                   INIT:'2139-avcam-color-ratio-and-coefficient-difference-arithmetic.md'}
            allowable={f'{ref}:docs/evidence/{prior[va]}'} if va in prior else set()
            assert set(lookup.stdout.splitlines())<=allowable,lookup.stdout
        slot=subprocess.run(['git','grep','-il','E2141',ref,'--','docs'],capture_output=True,text=True)
        assert slot.returncode==1 and not slot.stdout
    print(json.dumps(dict(image_sha256=SHA,shard='9R',rows={hex(k):v for k,v in SIZES.items()},
                          indexed_incoming=7,decoded_edges=len(edges),refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
