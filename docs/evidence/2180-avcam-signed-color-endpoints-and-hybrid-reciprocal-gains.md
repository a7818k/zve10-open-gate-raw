# E2180 — Scalar endpoints and packed hybrid reciprocal coefficients

The E2177 color family includes a separately callable original endpoint helper and a neighboring packed hybrid operator. The corrected 58,144-entry index assigns both to S9R. E2177 credited the other packed operators. It mentioned the scalar as their child and used the hybrid start as an exclusive replay boundary. Neither mention credited the two exact entries below.

| Entry | Indexed length | Original incoming BLs | Proposed state |
|---|---:|---:|---|
| `0x63aece90` | 100 | 6, including `0x63d94c50` and `0x63d94c5c` in the E2177 endpoint operator | UNMAPPED → DECOMPILED |
| `0x63d94dea` | 74 | 2, at `0x63aec842` and `0x63aec8e6` | UNMAPPED → DECOMPILED |

The exact reciprocal child is `0x63d94d92`. There is no exact row for that start in the fixed index. The opcode at `0x63d94d94` is an interior prologue. This record takes no separate reciprocal child credit.

## Original arithmetic

The scalar receives a u16 coordinate x in r0 and an aligned 8-byte record at r1 with u16 fields y0, y1, x0 and x1 in order. The admitted domain uses a positive span d=x1−x0 and x between x0 and x1. The signed numerator n=(x−x0)×(y1−y0) and its bias fit a signed word. Bit 2 at +3 of the private record selected by the original slot controls rounding. With the bit clear, the original adds floor(d/2) to n and divides with truncation toward zero. With the bit set, the E1834 helper rounds to nearest with ties away from zero. Both paths add y0 and clamp to 1–65,535. Tests cover rising, falling and flat cases, integer endpoints and the lower clamp. The tests enter the scalar exactly rather than reaching it only through E2177's packed caller.

The hybrid takes two u16 coordinates in the low and high halves of r0, a pointer to two endpoint records in r1 and a pointer to two 12-byte reciprocal records in r2. The original path at `0x63aec842` supplies these arrays at enclosing record +0x98 and +0xf0. Each reciprocal record provides base and center as u16 values at +0 and +2 and a positive signed divisor at +4. The low lane uses the reciprocal child when its coordinate is strictly above its center. The high lane uses that child when its coordinate is strictly below its center. Otherwise, including equality, each lane independently calls the scalar endpoint helper. The reciprocal path divides `(x−center) × 8192` by the selected positive divisor, rounds ties away from zero, adds base and clamps to 1–65,535. It does not read the record word at +8 on the verified paths. The operator returns the two results packed in the original order. The corpus exercises all four route pairs, signed numerators and both saturating ends in the reciprocal path.

The verifier checks exact child and signed-divider operands, original record read ordering, r0 and restoration of SP and r4–r11 at original returns. It allowlists original code and confines audited writes to private stack. The memory-audited replay uses the E0657 Unicorn stale ITSTATE correction. A second run of each fixture without memory callbacks checks the same original register and call results. The domains are limited to contained positive spans, positive reciprocal divisors and signed-safe intermediates. Wider runtime producer behavior remains outside scope.

## Reproduction

Save the scripts together in `PACKET` and run from the repository root with Python, Capstone, Unicorn and the corrected av-cam SQLite index. Each independent ILCE-6400 2.00 stock ORIL extraction must have 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each image produces 60 scalar and 294 hybrid returns in each replay mode. The matching receipt SHA-256 is `09da1175b7d31fd25e883b2cdb6b1fa5ef32016f2eea86aaaa3203f6f0933ee1`. Membership authenticates eight indexed BLs and seven selected child BLs and defaults to merged `75337506`. Both stock inputs also passed with explicit refs `75337506 a5f9b2ab`.

### verify.py

```python
"""Run the scalar endpoint and hybrid reciprocal/endpoint color transforms."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
SCALAR,HYBRID=0x63aece90,0x63d94dea
LIN_CHILD,REC_CHILD=0x63aece90,0x63d94d92
BITS,ROUND,CLAMP=0x63d8dcce,0x63d91508,0x63d8d77a
DIV=0x635d9da0
SLOT=0x645a3cb4
STOP,STACK,RECORD,FLAG,RECIP_RECORD=range(0x100000,0x600000,0x100000)
SP=STACK+0x800
SAVED=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(4,12)]
ARGS=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(4)]
MASK=0xffffffff
LINE_CODE=((LIN_CHILD,0x63aecee0),(0x63aecee4,0x63aeceec),(BITS,BITS+8))
HYBRID_CODE=((HYBRID,0x63d94e34),(REC_CHILD,0x63d94db0),(CLAMP,0x63d8d788))
DIV_CODE=((ROUND,0x63d91538),(0x635d9b28,0x635da022))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def trunc(n,d):
    assert d>0
    return (abs(n)//d)*(-1 if n<0 else 1)


def oracle(entry,xs,rows,divisors,mode):
    calls,reads,out=[],[],[]
    for lane,(x,row) in enumerate(zip(xs,rows)):
        is_recip=False
        if entry==HYBRID:
            ybase,center,gain,unused=divisors[lane]
            at=RECIP_RECORD+12*lane
            reads.append((at+2,2))
            is_recip=x>center if lane==0 else x<center
        if is_recip:
            n=(x-center)*8192
            y0,d=ybase,gain
            reads.extend(((at,2),(at+4,4)))
            calls.append((REC_CHILD,(x,y0,center,d)))
        else:
            y0,y1,x0,x1=row
            d=x1-x0
            assert x0<=x<=x1 and d>0
            n=(x-x0)*(y1-y0)
            at=RECORD+8*lane
            reads.extend((at+off,2) for off in (4,6,2,0))
            if entry==HYBRID:
                calls.append((LIN_CHILD,(x,at)))
        assert d>0 and abs(n)+d//2<=0x7fffffff
        signed_round=bool(mode or is_recip)
        bias=-(d//2) if signed_round and n<=0 else d//2
        if signed_round:
            calls.append((ROUND,(n&MASK,d)))
        calls.append((DIV,((n+bias)&MASK,d)))
        out.append(min(65535,max(1,y0+trunc(n+bias,d))))
    return sum(value<<(16*lane) for lane,value in enumerate(out)),calls,reads


def replay(image,entry,xs,rows,divisors,mode,audit):
    ranges=LINE_CODE+DIV_CODE+(HYBRID_CODE if entry==HYBRID else ())
    pages={p&~4095 for lo,hi in ranges for p in range(lo,hi)}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in pages|{SLOT&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (STACK,RECORD,FLAG,RECIP_RECORD):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    payload=b''.join(pack('<4H',*row) for row in rows)
    recip_bytes=b''.join(pack('<HHII',*row) for row in divisors)
    vm.mem_write(RECORD,payload)
    if recip_bytes:
        vm.mem_write(RECIP_RECORD,recip_bytes)
    vm.mem_write(SLOT,pack('<I',FLAG))
    vm.mem_write(FLAG+3,bytes([mode<<2]))
    vm.reg_write(ARGS[0],sum(x<<(16*lane) for lane,x in enumerate(xs)))
    vm.reg_write(ARGS[1],RECORD)
    vm.reg_write(ARGS[2],RECIP_RECORD)
    for i,reg in enumerate(SAVED):
        vm.reg_write(reg,0xa2f60000+i)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    stops,reads,calls=[],[],[]
    points={LIN_CHILD:2,REC_CHILD:4,ROUND:2,DIV:2}

    def code(m,pc,width,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+width<=hi for lo,hi in ranges),hex(pc)
        if pc in points and pc!=entry:
            calls.append((pc,tuple(m.reg_read(reg) for reg in ARGS[:points[pc]])))

    def memory(m,access,address,width,value,unused):
        # E0657, clear stale Unicorn callback ITSTATE while preserving all other bits.
        cpsr=m.reg_read(a.UC_ARM_REG_CPSR)
        if cpsr&0x0600fc00:
            m.reg_write(a.UC_ARM_REG_CPSR,cpsr&~0x0600fc00)
        if SP-128<=address<address+width<=SP:
            return
        assert access==u.UC_MEM_READ
        if (RECORD<=address<address+width<=RECORD+len(payload) or
                RECIP_RECORD<=address<address+width<=RECIP_RECORD+len(recip_bytes)):
            reads.append((address,width))
        else:
            assert (address,width) in {
                (SLOT,4),(FLAG+3,1),(0x63aeceec,4),(0x63aecef0,4)},hex(address)

    vm.hook_add(u.UC_HOOK_CODE,code)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=1500)
    want,valid_calls,valid_reads=oracle(entry,xs,rows,divisors,mode)
    assert stops==[STOP] and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(reg) for reg in SAVED]==[0xa2f60000+i for i in range(len(SAVED))]
    assert bytes(vm.mem_read(RECORD,len(payload)))==payload
    assert vm.reg_read(ARGS[0])==want and calls==valid_calls,(calls,valid_calls)
    if audit:
        assert reads==valid_reads,(reads,valid_reads)
    return want


def main(path):
    image=stock(path)
    fixtures=(
        (((300,306,92,108),(499,450,391,409)),((450,100,16384,11),(625,400,8192,23))),
        (((5,0,90,110),(65535,65000,389,411)),((65534,100,8192,3),(2,400,8192,5))),
        (((0,65535,92,108),(500,500,392,408)),((65535,100,1,123),(1,400,2,321))),
    )
    results={hex(SCALAR):[],hex(HYBRID):[]}

    def checked(entry,xs,rows,divisors,mode):
        args=(image,entry,xs,rows,divisors,mode)
        observed=replay(*args,True)
        assert replay(*args,False)==observed
        results[hex(entry)].append(observed)

    for rows,reciprocal in fixtures:
        for row in rows:
            _,_,start,end=row
            for x in (start,start+1,(start+end)//2,end-1,end):
                for mode in (0,1):
                    checked(SCALAR,(x,),(row,),(),mode)
        for low in (92,97,99,100,101,103,108):
            for high in (392,397,399,400,401,403,408):
                for mode in (0,1):
                    checked(HYBRID,(low,high),rows,reciprocal,mode)
    print(json.dumps(dict(sha256=SHA,returns={key:len(vals) for key,vals in results.items()},
                          results=results),sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Authenticate exact S9R prologue rows and original packed-color routes."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,BITS,CLAMP,DIV,HYBRID,REC_CHILD,ROUND,SCALAR,SHA,SLOT,stock

INCOMING={
    SCALAR:((0x63d94c50,0x63d94c48),(0x63d94c5c,0x63d94c48),
            (0x63d94e06,HYBRID),(0x63d94e28,HYBRID),
            (0x63d94f9a,0x63d94f8e),(0x63d94fa6,0x63d94f8e)),
    HYBRID:((0x63aec842,0x63aec816),(0x63aec8e6,0x63aec8ba)),
}
SIZES={SCALAR:100,HYBRID:74}
INTERNAL=((0x63d94e00,REC_CHILD),(0x63d94e1c,REC_CHILD),(0x63aeceae,BITS),
          (0x63aecebc,ROUND),(0x63aececc,DIV),(0x63d94d9c,ROUND),(0x63d94da8,CLAMP))


def main(path,index,*refs):
    image=stock(path)
    dis=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn=next(dis.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,sites in INCOMING.items():
            assert owners.get(va,'9R')=='9R' and op(va)[0]=='push'
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(va,)).fetchall()==[
                (SIZES[va],'code','prologue')]
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                              (va,)).fetchall()==[(site,owner,'bl') for site,owner in sites]
            assert all(op(site)==('bl',f'#{va:#x}') for site,_ in sites)
    assert all(op(site)==('bl',f'#{va:#x}') for site,va in INTERNAL)
    assert op(0x63aec83a)==('add.w','r1, r2, #0x98')
    assert op(0x63aec840)==('adds','r2, #0xf0')
    assert op(0x63aece96)==('ldr','r3, [pc, #0x54]')
    assert op(0x63aece9c)==('add','r3, pc')
    assert op(0x63aecea2)==('ldr','r2, [pc, #0x4c]')
    assert op(0x63aeceac)==('ldrb','r0, [r3, #3]')
    assert 0x63aecea0+sum(unpack_from('<II',image,0x63aeceec-BASE))==SLOT
    refs=refs or ('75337506',)
    for ref in refs:
        for va in INCOMING:
            result=subprocess.run(['git','grep','-in',f'{va:x}',ref,'--','docs/avcam-map','docs/evidence'],
                                  text=True,capture_output=True)
            assert not result.stderr and result.returncode in (0,1)
            for hit in result.stdout.splitlines():
                assert '/2177-' in hit
                assert (va==SCALAR and ('The original calls' in hit or 'LIN_CHILD,REC_CHILD=' in hit)
                        or va==HYBRID and '(RECIP,0x63d94dea)' in hit)
    print(json.dumps(dict(image=SHA,shard='S9R',entries={hex(k):v for k,v in SIZES.items()},
                          direct_bl=sum(map(len,INCOMING.values())),child_bl=len(INTERNAL),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
