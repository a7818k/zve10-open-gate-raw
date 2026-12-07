# E2145 — Color dot product and two Q12 quotient operations

Three exact S9R Thumb starts in the stock ILCE-6400 v2.00 image compute local color coefficients. The first reaches original returns on its local-table route. The two Q12 routines have complete original return contracts. These starts are separate from E2010, E2131, E2139 and E2141.

| Entry | Indexed span | Selected original call | Proposed grade |
|---|---:|---|---|
| `0x63d8dbe0` | 226 bytes | `0x63acbb2e` and `0x63acbb40` in `0x63acba68` | UNMAPPED → DECOMPILED |
| `0x63d8e61c` | 30 bytes | `0x63acac5e` and `0x63acac6e` in `0x63acac20` | UNMAPPED → SPEC_READY |
| `0x63d8e650` | 16 bytes | Four BLs including `0x63acbbda` in `0x63acba68` | UNMAPPED → SPEC_READY |

## Local coefficient dot product

The original selector child at `0x63ae2ad4` resolves two packaged pointer slots. The local table is chosen when bit 0 of `0x643349b8[0]` is set and either bit 1 of `0x64338060[0]` or bit 5 of `0x64338060[3]` is set. The child then returns the pointer from object r0+0xc plus 0x4c. The verifier executes both successful gate paths with private configuration bytes and an original pointer table. Two negative controls reach the exact alternate branch instruction at `0x63ae2b0c` and stop with the outer frame still active, before the branch executes. No alternate provider body is executed.

Original r2 values 0, 1, 2 select their respective rows. Larger unsigned selectors select row 0. Let T be the admitted table pointer. For row i, read divisor field `u16(T+0x42+2i)`. Zero returns 0 before the coefficient arithmetic. Otherwise the denominator is that field shifted left 18 in a 64-bit word. Load three consecutive s32 coefficients from `T+0x10+12i`. The descriptor in r1 supplies the separate coefficient record through its +0x13c pointer slot. The original multiplies the three lanes by their respective signed halfwords at +0x14/+0x16/+0x18 and unsigned halfwords at +0x64/+0x66/+0x68.

Add the three resulting products and half the denominator. Interpret the low 64 bits as signed and divide by the denominator, truncating toward zero. The native return is zero for a negative quotient. Otherwise it is the low halfword of that quotient, zero-extended. The replay checks the original dividend and divisor, exact data reads and r0. Its signed endpoints distinguish wrapping of the biased accumulator from unbounded host arithmetic. Validated scope is the local table route, with the alternate branch intentionally open.

## Q12 quotients

Both helpers take unsigned words x and d in r0 and r1.

- `0x63d8e61c` returns 4096 when d is zero. Otherwise it divides `low32(x << 12)` by d, truncates, and caps at 65,535.
- `0x63d8e650` returns the original x unchanged when d is zero. Otherwise it divides `low32((x << 12) + (d >> 1))` by d and returns the uncapped full quotient.

The corpus distinguishes the two zero-divisor outcomes, unsigned high-bit divisors, the Q12 shift cutoff and saturation. The scope uses the original divider and the admitted arithmetic only.

## Reproduction

Use Capstone and Unicorn, the corrected first-party SQLite index and two original 16,674,456-byte stock extractions at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run both scripts from the repository root. Membership defaults to merged `ffd8e757`. Append `ffd8e757 f7b2c06e` after the index to check both histories when the integration object is available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction yields 820 original returns (600 dot products and 110 per Q12 helper) and two original alternate-provider stops. The receipt SHA-256 is `5ebfbc22d4fc014351964ac83bedc917783aac9ddff9cd5fcd8192ad57a1ec0c`. Execution is restricted to the declared local code, a private stack and staged numerical records, with at most 5,000 instructions per case. Each complete case checks its original link, restored SP and r4–r11, exact prepared-record reads and no non-stack writes. Membership authenticates nine incoming BLs and five additional exact direct edges. E2065 references the capped helper only as an exclusive boundary and E2131 does the same for the dot-product entry. Runtime coefficient sources and downstream image use remain open.

### verify.py

```python
"""Check the stock color dot product and two distinct Q12 quotient helpers."""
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
DOT,CAPPED,ROUNDED=0x63d8dbe0,0x63d8e61c,0x63d8e650
SLOTS={0x645a3cb4:0x643349b8,0x645a5c48:0x64338060}
DIV64,DIV32=0x63ac40c8,0x635d9b28
UNSIGNED=(DIV32,0x635d9da0)
CODE={DOT:((DOT,0x63d8dcb8),(0x63ae2ad4,0x63ae2b0c),(0x63ae2b10,0x63ae2b16),
           (0x63d8dcce,0x63d8dcd6),(DIV64,0x63ac40fe),(0x63ac412c,0x63ac415e),
           (0x63ac4194,0x63ac4510),UNSIGNED),
      CAPPED:((0x63d8e614,0x63d8e63a),UNSIGNED),
      ROUNDED:((ROUNDED,0x63d8e660),UNSIGNED)}
STACK,DATA,RET=0x11000000,0x12000000,0x13000000
SP=STACK+0x800
OBJ,DESC,SLOT,TAB,ROW=(DATA+i for i in (0x10,0x100,0x280,0x300,0x500))
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(12)]
U32=0xffffffff
GATES=tuple(SLOTS.values())


def stock(path):
    data=Path(path).read_bytes()
    assert len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def trial(image,entry,args,controls=None,stop=None):
    ranges=CODE[entry]
    pages={p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in sorted(pages|({0x645a3000,0x645a5000} if entry==DOT else set())):
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    vm.mem_map(STACK,4096,3)
    vm.mem_map(RET,4096,5)
    vm.mem_map(DATA,4096,1)
    reads=[]
    predicted=[]
    if entry==DOT:
        gate,selector,norms,weights,factors,lanes=controls
        for p in GATES:
            vm.mem_map(p&~4095,4096,1)
        vm.mem_write(GATES[0],bytes([0 if gate==256 else 1]))
        vm.mem_write(GATES[1],bytes([gate&255,0,0,32 if gate==0 else 0]))
        vm.mem_write(OBJ+0xc,pack('<I',TAB-0x4c))
        vm.mem_write(DESC+0x13c,pack('<I',SLOT))
        vm.mem_write(SLOT,pack('<I',ROW))
        vm.mem_write(TAB+0x10,pack('<9i',*lanes))
        vm.mem_write(TAB+0x42,pack('<3H',*norms))
        vm.mem_write(ROW+0x14,pack('<3h',*weights))
        vm.mem_write(ROW+0x64,pack('<3H',*factors))
        lane=selector if selector<=2 else 0
        denominator=norms[lane]<<18
        predicted_reads=[(GATES[0],1),(GATES[1],1)]
        if not gate:
            predicted_reads.append((GATES[1]+3,1))
        predicted_reads.extend(((OBJ+0xc,4),(DESC+0x13c,4),(SLOT,4),(TAB+0x42+2*lane,2)))
        result=0
        if denominator:
            nw=lanes[3*lane:3*lane+3]
            numerator=sum(x*y*z for x,y,z in zip(nw,weights,factors,strict=True))+denominator//2
            numerator=((numerator+(1<<63))&((1<<64)-1))-(1<<63)
            predicted=[(numerator,denominator)]
            result=((numerator//denominator)&0xffff) if numerator>=0 else 0
            j=TAB+12*lane+0x10
            predicted_reads.extend(((ROW+0x66,2),(ROW+0x16,2),(j+4,4),(ROW+0x64,2),(j,4),(j+8,4),
                                    (ROW+0x14,2),(ROW+0x68,2),(ROW+0x18,2)))
    else:
        x,b=args[:2]
        predicted_reads=[]
        numerator=(x<<12)&U32
        if not b:
            result=4096 if entry==CAPPED else x
        else:
            if entry==ROUNDED:
                numerator=(numerator+(b>>1))&U32
            predicted=[(numerator,b)]
            result=numerator//b
            if entry==CAPPED:
                result=min(65535,result)
    saved=[0x8b000000+i for i in range(8)]
    for reg,v in zip(R,(*args,*saved),strict=True):
        vm.reg_write(reg,v)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RET|1)
    actual=[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        if entry==DOT and pc==DIV64:
            r0,r1,r2,r3=(vm.reg_read(r) for r in R[:4])
            value=r0+(r1<<32)
            actual.append((value if value<1<<63 else value-(1<<64),r2+(r3<<32)))
        if entry!=DOT and pc==DIV32:
            actual.append(tuple(vm.reg_read(r) for r in R[:2]))
    def mem(_,kind,ptr,n,v,__):
        if SP-512<=ptr<ptr+n<=SP:
            return
        assert kind!=u.UC_MEM_WRITE
        if ptr&~4095==DATA or any(ptr&~4095==g&~4095 for g in GATES):
            reads.append((ptr,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    try:
        vm.emu_start(entry|1,stop or RET,count=5000)
    except u.UcError as error:
        raise AssertionError((hex(vm.reg_read(a.UC_ARM_REG_PC)),entry,args,controls)) from error
    if stop is not None:
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop and vm.reg_read(a.UC_ARM_REG_SP)==SP-32
        assert not actual
        expected_stop_reads=[(GATES[0],1)]
        if gate!=256:
            expected_stop_reads.extend(((GATES[1],1),(GATES[1]+3,1)))
        assert reads==expected_stop_reads
        return [stop,reads]
    assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in R[4:12]]==saved
    assert vm.reg_read(R[0])==result and actual==predicted,(result,actual,predicted)
    assert reads==predicted_reads,(reads,predicted_reads)
    return [result,actual,reads]


def main(path):
    image=stock(path)
    assert all(image[s-BASE:s-BASE+4]==pack('<I',v) for s,v in SLOTS.items())
    dots=[]
    lanes=(1,-3,7,100000,300001,-500000,0x7fffffff,-0x80000000,0x7fffffff)
    for gate,selector,norms,weights,factors in product(
        (0,2),(0,1,2,3,0xffffffff),((0,0,0),(1,1,1),(0,1,8191),(0xffff,2,17)),
        ((0,0,0),(7,13,23),(-17,23,31),(32767,-32768,32767),(-32768,32767,-32768)),
        ((0,0,0),(32,17,127),(0xffff,0xffff,0xffff))):
        dots.append(trial(image,DOT,(OBJ,DESC,selector,0),(gate,selector,norms,weights,factors,lanes)))
    stops=[trial(image,DOT,(OBJ,DESC,1,0),(gate,1,(1,1,1),(7,13,23),(32,17,127),lanes),
                 stop=0x63ae2b0c) for gate in (1,256)]
    rows={'dot':dots}
    for name,entry in (('capped',CAPPED),('rounded',ROUNDED)):
        rows[name]=[trial(image,entry,(x,y,0,0)) for x,y in product(
            (0,1,4095,4096,0xffff,0x7ffff,0xfffff,0x100000,0x100001,0x80000000,U32),
            (0,1,2,3,7,4096,0xffff,0x7fffffff,0x80000000,U32))]
    print(json.dumps(dict(image_sha256=SHA,counts={k:len(v) for k,v in rows.items()},alternate_provider_stops=len(stops),
                          case_sha256=sha256(json.dumps([rows,stops],separators=(',',':')).encode()).hexdigest()),
                     separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Verify the original coefficient entries and prove prior references are disjoint."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CAPPED, DIV32, DIV64, DOT, ROUNDED, SHA, SLOTS, stock

SIZES={DOT:226,CAPPED:30,ROUNDED:16}
INCOMING={DOT:((0x63acbb2e,0x63acba68),(0x63acbb40,0x63acba68),(0x63acc7fa,0x63acc580)),
          CAPPED:((0x63acac5e,0x63acac20),(0x63acac6e,0x63acac20)),
          ROUNDED:tuple((pc,0x63acba68) for pc in (0x63acbbda,0x63acbbe8,0x63acbbf6,0x63acbc04))}
EXTRA=((0x63d8dbee,DOT,0x63ae2ad4),(0x63d8dc9c,DOT,DIV64),
       (0x63d8e622,CAPPED,DIV32),(0x63d8e62c,CAPPED,0x63d8e614),
       (0x63d8e65a,ROUNDED,DIV32))
CITES={DOT:'2131-avcam-color-parameter-publication-and-signed-minimum.md',
       CAPPED:'2065-avcam-component-staging-and-gain-arithmetic.md'}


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
                              (va,)).fetchall()==[(site,caller,'bl') for site,caller in INCOMING[va]]
            edges.extend((site,caller,va) for site,caller in INCOMING[va])
        for site,caller,target in edges:
            assert op(site)==('bl',f'#{target:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (site,caller,target)).fetchall()==[('bl',)]
    for pc,want in {
        0x63d8dbe6:('cmp','r2, #2'),0x63d8dbfc:('ldrh.w','r4, [r3, #0x42]'),
        0x63d8dc0c:('ldrh.w','lr, [r1, #0x66]'),0x63d8dc14:('ldrsh.w','r4, [r1, #0x16]'),
        0x63ae2ad8:('ldr','r4, [pc, #0x3c]'),0x63ae2ade:('add','r4, pc'),
        0x63ae2b0c:('b.w','#0x63db1d52'),0x63ae2b10:('ldr','r0, [r5, #0xc]'),
        0x63ae2b12:('adds','r0, #0x4c'),0x63d8e656:('add.w','r0, r0, r1, lsr #1'),
    }.items():
        assert op(pc)==want
    got=0x63ae2ae2+word(0x63ae2b18)
    assert {slot:word(slot) for slot in (got+word(0x63ae2b1c),got+word(0x63ae2b20))}==SLOTS
    for ref in refs or ('ffd8e757',):
        for va in SIZES:
            lookup=subprocess.run(['git','grep','-il',f'{va:x}',ref,'--','docs/evidence','docs/avcam-map'],
                                  capture_output=True,text=True)
            allowed={f'{ref}:docs/evidence/{CITES[va]}'} if va in CITES else set()
            assert lookup.returncode in (0,1) and set(lookup.stdout.splitlines())<=allowed,lookup.stdout
        slot=subprocess.run(['git','grep','-il','E2145',ref,'--','docs'],capture_output=True,text=True)
        assert slot.returncode==1 and not slot.stdout
    print(json.dumps(dict(image_sha256=SHA,shard='9R',rows={hex(k):v for k,v in SIZES.items()},
                          indexed_incoming=9,decoded_edges=len(edges),refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
