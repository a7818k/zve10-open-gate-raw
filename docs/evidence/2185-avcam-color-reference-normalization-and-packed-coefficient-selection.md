# E2185 — Color reference normalization and packed coefficient selection

Three exact S9R entries have original calls in the E2166–E2180 packed color family. Each function is independently replayed through its native return. The proposed grades cover the admitted numerical domains.

| Entry | Indexed bytes | Original provenance | Proposed grade |
|---|---:|---|---|
| `0x63d94f72` | 28 | Eight direct BLs, including `0x63ae2c10` in the E2166 coefficient caller | UNMAPPED → DECOMPILED |
| `0x63d94f8e` | 40 | Direct BL `0x63aecffc` and two original calls to the E2180 scalar endpoint helper | UNMAPPED → DECOMPILED |
| `0x63aed084` | 148 | Direct BL `0x63af69a4`, which assembles two halfword inputs before the call | UNMAPPED → DECOMPILED |

## Reference normalization

At `0x63ae2c10`, the original caller reads two unsigned halfwords, calls the normalizer and stores its result to a halfword at destination +0x3c. The normalizer computes `q = (u32(r0) × 65535) // u32(r1)` for positive r1. A signed 64-bit divider receives the unsigned product and denominator as nonnegative widened values. The verifier checks both operand pairs and both original quotient words before the normalizer extracts and returns the low halfword. Wide direct-register fixtures distinguish the native product width, zero extension of the positive divisor, truncated division and output narrowing. Those wide fixtures do not describe the caller's halfword input widths.

## Endpoint pair and gated coordinator

The first packed operator uses r0 as two u16 coordinates and r1 as a link to the data pointer at +4. It calls E2180's scalar endpoint routine separately with two 8-byte records at offsets +0x88 and +0x90 of that data. Each record stores y0, y1, x0 and x1 as unsigned halfwords. The verifier compares both returned lanes using positive ordered spans, signed-safe products and the original bit-selected rounding. The lower bound for that scalar is one.

The second packed operator receives the same coordinate packing and link layout, but uses endpoint records at +0x98 and +0xa0 in x0, x1, y0, y1 order. Its normal route calls E2166's distinct scalar and has lower bound zero. Two original slot-backed bytes enable the alternate provider only when bit 0 of the first and bit 1 of the second are set. On that route, the original provider at `0x63aec9d4` reads byte +4 of the second record. Low-two-bit values 0 or 2 select the packed interval operator, value 1 selects the slope-only operator, and value 3 selects hybrid interval/slope processing. The latter two routes use separate Q13 slope records at +0xf0, with different strict comparisons for the low and high lanes. The replay executes the original provider and its actual E2174/E2175 callees through their genuine returns. Neither the provider nor the previously credited arithmetic children receive credit here.

Each oracle predicts the full r0 and actual ordered entry sequence. The verifier checks SP and preserved registers, confines audited writes to private stack and verifies staged records are unchanged. A second run of every fixture omits memory callbacks and produces the same output and route. Audited callback runs clear stale Unicorn ITSTATE as documented in E0657. Unstaged data provenance, other span or denominator domains and later photographic consumers remain outside the contract.

## Reproduction

Save both scripts together under `PACKET` and run from the repository root. Use Python, Capstone, Unicorn and the corrected 58,144-function SQLite index. Both independent ILCE-6400 v2.00 ORIL extracts must have 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each stock extraction produces 56 normalization, 100 endpoint pair and 600 coordinator returns in each replay mode. Matching receipt SHA-256 is `af24413db0b43e1bec5c822bb615fd791168a294c3b9ecf2bce2f9d9ede5c138`. Membership defaults to merged `75337506`. Both stock inputs also passed with explicit refs `75337506 da108d66`.

### verify.py

```python
"""Replay original packed coefficient dispatch and scalar normalization."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
RATIO,PAIR,PARENT=0x63d94f72,0x63d94f8e,0x63aed084
SCALAR,ENDPOINT=0x63aecef4,0x63aece90
ALT,LINE,HYBRID,SLOPES=0x63aec9d4,0x63d94c68,0x63d94d2c,0x63d94cf2
Q13,Q32,D32,D64=0x63d94cb8,0x63d91508,0x635d9da0,0x63ac40c8
SLOT1,SLOT2=0x645a3cb4,0x645a5c48
STOP,STACK,LINK,RECORD,F1,F2=range(0x100000,0x700000,0x100000)
SP=STACK+0x800
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(13)]
DIV=((0x635d9b28,0x635da022),(D64,0x63ac40fe),(0x63ac412c,0x63ac415e),
     (0x63ac4194,0x63ac4510))
BITS=((0x63d8dcce,0x63d8dcd6),)
SCALAR_CODE=((SCALAR,0x63aecf52),(0x63aecf56,0x63aecf5a),(Q32,0x63d91538))
CODES={
    RATIO:((RATIO,0x63d94f8a),),
    PAIR:((PAIR,0x63d94fb2),(ENDPOINT,0x63aecee0),(0x63aecee4,0x63aeceec))+SCALAR_CODE+BITS,
    PARENT:((PARENT,0x63aed10a),(ALT,0x63aeca24),(LINE,0x63d94ca4),
            (Q13,0x63d94d92),(0x63d90aa4,0x63d90b0a),(0x63d9023a,0x63d90262))+SCALAR_CODE+BITS,
}


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def join(x,y):
    return x|y<<16


def trunc(n,d):
    assert d>0
    return (abs(n)//d)*(-1 if n<0 else 1)


def interval(x,row,mode,low):
    x0,x1,y0,y1=row
    span=x1-x0
    n=(x-x0)*(y1-y0)
    assert x0<=x<=x1 and span>0 and abs(n)+span//2<=0x7fffffff
    biased=n+(-1 if mode and n<=0 else 1)*(span//2)
    y=y0+trunc(biased,span)
    return min(65535,max(low,y))


def slope(x,center,base,gain):
    n=(x-center)*gain
    assert abs(n)+4096<1<<63
    delta=trunc(n+(-4096 if n<0 else 4096),8192)
    return min(65535,max(1,base+delta))


def oracle(entry,xs,rows,gains,mode,first,second,branch):
    path=[]
    if entry==PAIR:
        return join(*(interval(x,row,mode,1) for x,row in zip(xs,rows))),[ENDPOINT,ENDPOINT]
    alternative=(first&1) and (second&2)
    if alternative:
        path.append(ALT)
        path.append((LINE,SLOPES,LINE,HYBRID)[branch])
    out=[]
    for lane,(x,row,gain) in enumerate(zip(xs,rows,gains)):
        center,base,on,other=gain
        strict=x>center if lane==0 else x<center
        do_slope=alternative and (branch==1 or branch==3 and strict)
        if do_slope:
            path.append(Q13)
            out.append(slope(x,center,base,on if strict else other))
        else:
            path.append(SCALAR)
            out.append(interval(x,row,mode,0))
    return join(*out),path


def replay(image,entry,argv,expect,route,rows=(),gains=(),flags=(0,0,0,0),audit=True):
    code=CODES[entry]+DIV
    pages={p&~4095 for lo,hi in code for p in range(lo,hi)}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in pages|{SLOT1&~4095,SLOT2&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for p in (STACK,LINK,RECORD,F1,F2):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    first,second,mode,branch=flags
    meta={LINK+4:pack('<I',RECORD),SLOT1:pack('<I',F1),SLOT2:pack('<I',F2),
          F1:bytes((first,0,0,mode<<2)),F2:bytes((second,0,0,0,branch))}
    if entry==PAIR:
        meta[RECORD+0x88]=b''.join(pack('<4H',r[2],r[3],r[0],r[1]) for r in rows)
    elif entry==PARENT:
        meta[RECORD+0x98]=b''.join(pack('<4H',*r) for r in rows)
        meta[RECORD+0xf0]=b''.join(pack('<HHII',*r) for r in gains)
    for p,data in meta.items():
        vm.mem_write(p,data)
    for i,value in enumerate(argv):
        vm.reg_write(R[i],value)
    for i,r in enumerate(R[4:12]):
        vm.reg_write(r,0x8cc60000+i)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    stops,seen,divs=[],[],[]

    def instruction(m,pc,n,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),hex(pc)
        if pc in (ALT,LINE,HYBRID,SLOPES,SCALAR,ENDPOINT,Q13):
            seen.append(pc)
        if entry==RATIO and pc in (D64,0x63d94f86):
            divs.append(tuple(m.reg_read(r) for r in R[:4 if pc==D64 else 2]))

    literals={0x63aeceec,0x63aecef0,0x63aecf5c,0x63aecf60,0x63aed10c,0x63aed110,
              0x63aed114,0x63aeca24,0x63aeca28}

    def memory(m,access,address,n,value,unused):
        # The running TB's actual predicates remain compiled in; see E0657.
        cpsr=m.reg_read(a.UC_ARM_REG_CPSR)
        if cpsr&0x0600fc00:
            m.reg_write(a.UC_ARM_REG_CPSR,cpsr&~0x0600fc00)
        if SP-256<=address<address+n<=SP:
            return
        assert access==u.UC_MEM_READ,(hex(address),hex(m.reg_read(a.UC_ARM_REG_PC)))
        assert (address in literals and n==4) or any(
            start<=address<address+n<=start+len(data) for start,data in meta.items()),hex(address)

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=2400)
    ret=vm.reg_read(R[0])
    assert stops==[STOP] and seen==route,(seen,route)
    assert ret==expect and vm.reg_read(a.UC_ARM_REG_SP)==SP,(ret,expect)
    assert [vm.reg_read(r) for r in R[4:12]]==[0x8cc60000+i for i in range(8)]
    for p,data in meta.items():
        assert bytes(vm.mem_read(p,len(data)))==data
    if entry==RATIO:
        n=argv[0]*65535
        q=n//argv[1]
        assert divs==[(n&0xffffffff,n>>32,argv[1],0),(q&0xffffffff,q>>32)]
    return ret


def main(path):
    image=stock(path)
    outputs={hex(p):[] for p in CODES}

    def verify(*args):
        result=replay(image,*args)
        assert replay(image,*args,audit=False)==result
        outputs[hex(args[0])].append(result)

    for n in (1,17,65535,65536,100001,0x80000000,0xffffffff):
        for d in (1,3,127,65535,65536,100000,0x80000000,0xffffffff):
            verify(RATIO,(n,d),n*65535//d&0xffff,[])
    for curves,gains in (
        (((92,108,100,130),(392,408,450,400)),((100,230,4096,12288),(400,450,12288,4096))),
        (((90,110,0,77),(390,410,65535,64000)),((100,65534,65536,8191),(400,1,65536,8193))),
    ):
        for x in (92,99,100,101,108):
            for y in (392,399,400,401,408):
                for mode in (0,1):
                    expect,route=oracle(PAIR,(x,y),curves,gains,mode,0,0,0)
                    verify(PAIR,(join(x,y),LINK),expect,route,curves,(),(0,0,mode,0))
                    for first,second,branch in ((0,2,3),(1,0,3),(1,2,0),
                                                 (1,2,1),(1,2,2),(1,2,3)):
                        expect,route=oracle(PARENT,(x,y),curves,gains,mode,first,second,branch)
                        verify(PARENT,(join(x,y),LINK),expect,route,curves,gains,(first,second,mode,branch))
    print(json.dumps(dict(sha256=SHA,returns={k:len(v) for k,v in outputs.items()},results=outputs),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Check exact coefficient entries, original owner edges and slot identities."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ALT,BASE,D64,ENDPOINT,HYBRID,LINE,PAIR,PARENT,RATIO,SCALAR,SHA,SLOPES,SLOT1,SLOT2,stock

SITES={
    RATIO:((0x63ad6e40,0x63ad6d2c),(0x63ad6e7e,0x63ad6d2c),(0x63ad6ec2,0x63ad6d2c),
           (0x63adc700,0x63adc21c),(0x63ae2270,0x63ae21b2),(0x63ae2c10,0x63ae2b24),
           (0x63ae2f10,0x63ae2b24),(0x63ae3072,0x63ae2b24)),
    PAIR:((0x63aecffc,0x63aecfc4),),
    PARENT:((0x63af69a4,0x63af68e4),),
}
SIZES={RATIO:28,PAIR:40,PARENT:148}
EDGES=((0x63d94f82,D64),(0x63d94f9a,ENDPOINT),(0x63d94fa6,ENDPOINT),
       (0x63aed0da,SCALAR),(0x63aed0fa,SCALAR),(0x63aed0b2,ALT),
       (0x63aeca06,HYBRID),(0x63aeca12,LINE),(0x63aeca1e,SLOPES),
       (0x63ae2bde,0x63aed118))


def main(path,index,*refs):
    image=stock(path)
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn=next(thumb.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from('<I',image,pc-BASE)[0]

    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for entry,sites in SITES.items():
            assert owners.get(entry,'9R')=='9R' and op(entry)[0]=='push'
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(entry,)).fetchall()==[
                (SIZES[entry],'code','prologue')]
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                              (entry,)).fetchall()==[(pc,caller,'bl') for pc,caller in sites]
            assert all(op(pc)==('bl',f'#{entry:#x}') for pc,_ in sites)
    assert all(op(pc)==('bl',f'#{target:#x}') for pc,target in EDGES)
    fields={0x63ae2c0a:('ldrh','r0, [r1, #0x3c]'),
            0x63ae2c0c:('ldrh.w','r1, [r3, #0x42]'),
            0x63ae2c16:('strh.w','r0, [fp, #0x3c]'),
            0x63aed090:('add','r4, pc'),
            0x63aec9d8:('add','r3, pc'),
            0x63aec9e4:('ldrb','r6, [r3, #4]')}
    assert all(op(pc)==insn for pc,insn in fields.items())
    parent_base=0x63aed094+word(0x63aed10c)
    assert parent_base+word(0x63aed110)==SLOT1
    assert parent_base+word(0x63aed114)==0x63aec9dc+word(0x63aeca24)+word(0x63aeca28)==SLOT2
    refs=refs or ('75337506',)
    for ref in refs:
        for va in SITES:
            hits=subprocess.run(['git','grep','-in',f'{va:x}',ref,'--','docs/avcam-map','docs/evidence'],
                                capture_output=True,text=True)
            assert not hits.stderr and hits.returncode in (0,1)
            for hit in hits.stdout.splitlines():
                assert (va==PAIR and '/2180-' in hit and '(0x63d94f9a,0x63d94f8e)' in hit
                        or va==PARENT and '/2166-' in hit and '(0x63aed0da,0x63aed084)' in hit)
    print(json.dumps(dict(sha256=SHA,shard='S9R',entries={hex(k):v for k,v in SIZES.items()},
                          indexed_bl=sum(map(len,SITES.values())),additional_bl=len(EDGES),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
