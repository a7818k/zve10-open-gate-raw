# E2177 — Packed color endpoints and reciprocal Q13 coefficients

Both original S9R entries have direct BLs from the color coefficient family adjacent to E2166 and E2175. The first stock path at `0x63aec84e` passes two endpoint records at enclosing record +0x98. A separate path at `0x63aec85a` passes reciprocal coefficient records at +0xf0. Membership authenticates these and all remaining indexed incoming calls, checks the stock rounding-mode slot where used and confirms exact index membership.

| Entry | Indexed bytes | Indexed incoming BLs | Proposed state |
|---|---:|---:|---|
| `0x63d94c48` | 32 | 3 | UNMAPPED → DECOMPILED |
| `0x63d94db0` | 58 | 2 | UNMAPPED → DECOMPILED |

Both entries take r0 as two u16 coordinates and r1 as a pointer to two adjacent numerical records. They return a packed u16 value for each lane in the original lane order. Each replay stages aligned private records. It checks original child and division arguments, original record read order, the full native packed return and restored SP and r4–r11. No separate credits are proposed for their children or callers.

## Endpoint interpolation

Each 8-byte record contains u16 fields y0, y1, x0 and x1 in that order. The original calls `0x63aece90` once for each lane. On a positive span `d = x1 − x0` with contained coordinate x, the signed intermediate n is `(x − x0) × (y1 − y0)`. Clearing bit 2 at +3 in the slot-backed rounding record adds floor(d/2) to n before dividing with truncation toward zero. Setting the bit calls the E1834 helper, which applies that bias with the sign of n for nonzero n and rounds nearest with ties away from zero. Both operations add y0 and clamp to 1–65,535. This uses a different record layout and a different lower clamp from E2166's scalar helper. Rising, falling and flat ramps, distinct low/high records and a zero-valued endpoint that clamps to one verify these differences.

## Reciprocal Q13 coefficients

Each 12-byte record contains u16 base and center followed by two signed 32-bit divisors. The original selects its +4 divisor when the low lane's coordinate is strictly above its center, or when the high lane's coordinate is strictly below its center, each independently. Equality and the other side use +8. The scalar receives the selected divisor with numerator `(x − center) × 8192`. The original E1834 divider applies signed nearest rounding with ties away from zero. The original then adds base and clamps to 1–65,535. This divides a Q13-scaled displacement by a selected divisor, in contrast with the selected multiplier in E2175. The positive-divisor fixtures discriminate first and second selection, signed ties, exact equality and lower and upper clamps.

The verified contract is limited to the positive spans or positive divisors stated above and signed-safe intermediate arithmetic. Preparation and wider runtime domains remain open. The audited replay uses the E0657 stale ITSTATE correction inside Unicorn memory callbacks and confines guest writes to private stack. Every fixture is also replayed without memory callbacks and independently yields the same register result and call arguments.

## Reproduction

Save both scripts together in `PACKET` and run from the repository root using Python, Capstone, Unicorn and the corrected 58,144-row SQLite index. Both local ILCE-6400 2.00 ORIL extractions must contain 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction yields 294 complete endpoint returns and 147 complete reciprocal returns in each replay mode. Matching receipt SHA-256 is `bbedea714227e646f34aa582ac030ac4ae6e25b641345eb6dd2103deec7997fe`. Membership defaults to merged `75337506`; both stock images also passed with explicit refs `75337506 fc8fa8cc` after the index argument.

### verify.py

```python
"""Run two original packed color coefficient transforms on positive numeric spans."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
LINE,RECIP=0x63d94c48,0x63d94db0
LIN_CHILD,REC_CHILD=0x63aece90,0x63d94d92
BITS,ROUND,CLAMP=0x63d8dcce,0x63d91508,0x63d8d77a
DIV=0x635d9da0
SLOT=0x645a3cb4
STOP,STACK,RECORD,FLAG=range(0x100000,0x500000,0x100000)
SP=STACK+0x800
SAVED=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(4,12)]
ARGS=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(4)]
MASK=0xffffffff
CODE={
    LINE:((LINE,0x63d94c68),(LIN_CHILD,0x63aecee0),(0x63aecee4,0x63aeceec),(BITS,BITS+8)),
    RECIP:((RECIP,0x63d94dea),(REC_CHILD,RECIP),(CLAMP,0x63d8d788)),
}
DIV_CODE=((ROUND,0x63d91538),(0x635d9b28,0x635da022))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def trunc(n,d):
    assert d>0
    return (abs(n)//d)*(-1 if n<0 else 1)


def oracle(entry,xs,rows,mode):
    calls,reads,out=[],[],[]
    for lane,(x,row) in enumerate(zip(xs,rows)):
        if entry==LINE:
            y0,y1,x0,x1=row
            d=x1-x0
            assert x0<=x<=x1 and d>0
            n=(x-x0)*(y1-y0)
            at=RECORD+8*lane
            reads.extend((at+off,2) for off in (4,6,2,0))
            calls.append((LIN_CHILD,(x,at)))
        else:
            y0,center,dplus,dother=row
            strict=x>center if lane==0 else x<center
            d=dplus if strict else dother
            n=(x-center)*8192
            at=RECORD+12*lane
            offsets=(2,0) if lane==0 else (0,2)
            reads.extend(((at+offsets[0],2),(at+offsets[1],2),(at+(4 if strict else 8),4)))
            calls.append((REC_CHILD,(x,y0,center,d)))
        assert d>0 and abs(n)+d//2<=0x7fffffff
        signed_round=bool(mode or entry==RECIP)
        bias=-(d//2) if signed_round and n<=0 else d//2
        if signed_round:
            calls.append((ROUND,(n&MASK,d)))
        calls.append((DIV,((n+bias)&MASK,d)))
        out.append(min(65535,max(1,y0+trunc(n+bias,d))))
    return out[0]|out[1]<<16,calls,reads


def replay(image,entry,xs,rows,mode,audit):
    ranges=CODE[entry]+DIV_CODE
    pages={p&~4095 for lo,hi in ranges for p in range(lo,hi)}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in pages|{SLOT&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (STACK,RECORD,FLAG):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    payload=b''.join(pack('<4H' if entry==LINE else '<HHII',*row) for row in rows)
    vm.mem_write(RECORD,payload)
    vm.mem_write(SLOT,pack('<I',FLAG))
    vm.mem_write(FLAG+3,bytes([mode<<2]))
    vm.reg_write(ARGS[0],xs[0]|xs[1]<<16)
    vm.reg_write(ARGS[1],RECORD)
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
        if pc in points:
            calls.append((pc,tuple(m.reg_read(reg) for reg in ARGS[:points[pc]])))

    def memory(m,access,address,width,value,unused):
        # E0657, clear stale Unicorn callback ITSTATE while preserving all other bits.
        cpsr=m.reg_read(a.UC_ARM_REG_CPSR)
        if cpsr&0x0600fc00:
            m.reg_write(a.UC_ARM_REG_CPSR,cpsr&~0x0600fc00)
        if SP-128<=address<address+width<=SP:
            return
        assert access==u.UC_MEM_READ
        if RECORD<=address<address+width<=RECORD+len(payload):
            reads.append((address,width))
        else:
            assert entry==LINE and (address,width) in {
                (SLOT,4),(FLAG+3,1),(0x63aeceec,4),(0x63aecef0,4)},hex(address)

    vm.hook_add(u.UC_HOOK_CODE,code)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=1500)
    want,valid_calls,valid_reads=oracle(entry,xs,rows,mode)
    assert stops==[STOP] and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(reg) for reg in SAVED]==[0xa2f60000+i for i in range(len(SAVED))]
    assert bytes(vm.mem_read(RECORD,len(payload)))==payload
    assert vm.reg_read(ARGS[0])==want and calls==valid_calls,(calls,valid_calls)
    if audit:
        assert reads==valid_reads,(reads,valid_reads)
    return want


def main(path):
    image=stock(path)
    fixtures={
        LINE:(((300,306,92,108),(499,450,391,409)),
              ((5,0,90,110),(65535,65000,389,411)),
              ((0,65535,92,108),(500,500,392,408))),
        RECIP:(((300,100,16384,4096),(450,400,4096,16384)),
               ((1,100,131072,4),(65534,400,2,32768)),
               ((65535,100,1,16384),(2,400,16384,16385))),
    }
    results={}
    for entry,tables in fixtures.items():
        outputs=[]
        for rows in tables:
            for low in (92,97,99,100,101,103,108):
                for high in (392,397,399,400,401,403,408):
                    for mode in ((0,1) if entry==LINE else (0,)):
                        args=(image,entry,(low,high),rows,mode)
                        observed=replay(*args,True)
                        assert replay(*args,False)==observed
                        outputs.append(observed)
        results[hex(entry)]=outputs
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
from verify import BASE,BITS,CLAMP,DIV,LINE,LIN_CHILD,RECIP,REC_CHILD,ROUND,SHA,SLOT,stock

INCOMING={LINE:((0x63aec84e,0x63aec816),(0x63aec8a2,0x63aec868),(0x63aec8f2,0x63aec8ba)),
          RECIP:((0x63aec85a,0x63aec816),(0x63aec8fe,0x63aec8ba))}
SIZES={LINE:32,RECIP:58}
INTERNAL=((0x63d94c50,LIN_CHILD),(0x63d94c5c,LIN_CHILD),
          (0x63d94dc6,REC_CHILD),(0x63d94dde,REC_CHILD),(0x63aeceae,BITS),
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
    assert op(0x63aec84c)==('adds','r1, #0x98')
    assert op(0x63aec856)==('add.w','r1, r2, #0xf0')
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
            if va==LINE:
                assert not result.stdout
            else:
                for hit in result.stdout.splitlines():
                    assert '/S9R_residue.json:' in hit and '0x63aec85a (to 0x63d94db0)' in hit
    print(json.dumps(dict(image=SHA,shard='S9R',entries={hex(k):v for k,v in SIZES.items()},
                          direct_bl=sum(map(len,INCOMING.values())),child_bl=len(INTERNAL),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
