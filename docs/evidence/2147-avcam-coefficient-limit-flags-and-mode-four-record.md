# E2147 — Color coefficient flag updates and record initialization

Three exact S9R Thumb starts implement local color coefficient record operations. Two original callers, `0x63acb408` and `0x63acb784`, call both flag routines. The separate initializer is called from `0x63acba68`, the color owner identified in E2145. The three starts move from UNMAPPED to SPEC_READY. Existing creative-style and picture-effect tags retain their grades.

| Entry | Indexed span | Selected original BL |
|---|---:|---|
| `0x63d8e6e8` | 152 bytes | `0x63acb54a` from `0x63acb408` |
| `0x63d8e780` | 152 bytes | `0x63acb554` from `0x63acb408` |
| `0x63d8e660` | 74 bytes | `0x63acba88` from `0x63acba68` |

## Paired flag updates

The object in r0 supplies a seed word through its +8 pointee at +0x68. Its first pointee supplies the source at +0x19c and measured coefficient record at +0x1a0. Each routine preserves the existing seed bits. Both publish through the original tail branch to `0x63d8db24`, writing one word at +0x34 of the descriptor r1+0x3c pointee. That word remains in r0 on return.

The first routine reads the two u16 measurements at +0x28/+0x2a and four u16 limit fields at source +0x30/+0x32/+0x34/+0x36. The second uses measurements +0x2c/+0x2e and limits +0x38/+0x3a/+0x3c/+0x3e. Each pair of limits is upper then lower. A zero limit disables its comparison and skips that measurement read. A measurement strictly above the upper limit or strictly below the lower limit sets its bit. Equality leaves the seed bit as it was. The first routine uses bits 0 and 1, the second bits 2 and 3.

Both read the unsigned byte at source +0x27. A zero byte leaves the difference flag unmodified and skips the r2 record. Otherwise multiply it by 16 and compare the absolute differences of the u16 fields in the r2 record. The first difference uses offsets 0 and 4. If it is strictly below that bound the original sets bit 4 and skips the second pair. Otherwise it tests offsets 2 and 6 against the same strict bound and sets bit 4 on success. The verifier covers all sixteen limit enables, exact equality, already-set seed bits, difference equality and one-unit neighbors, both subtraction signs and the largest threshold byte.

## Initializer

The object in r0 supplies the source and destination pointers through +0x19c and +0x1a0 of its first pointee. The original clears the descriptor r1+0x3c pointee word at +0x34 and clears 300 destination bytes. It then copies exactly 68 source bytes to the start of the destination, and sets destination byte +3 to 4. The remaining 232 destination bytes are zero.

After the copy it clears two words at +0x1b8 and +0x1bc of the descriptor's +0x44 pointee, the first halfword of its +0x4c pointee, two more words at +0x1c0 and +0x1c4 of the +0x44 pointee, and the second halfword of the +0x4c pointee in that order. It clears byte +0x31 of the descriptor's +0x3c pointee and returns 1. Thirty-two aligned-destination cases vary the source alignment and patterns. The exact copy coverage and canaries distinguish the original copy, preceding clear and trailing field stores. E2145 cites this start only as the exclusive end of an unrelated Q12 helper.

## Reproduction

Use Capstone and Unicorn, the corrected first-party SQLite index, and two local original stock extractions. Both inputs are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Place both scripts together under `PACKET` and run from the repository root. Membership defaults to merged `ffd8e757`. Append `ffd8e757 8b737455` after the index to verify both baselines when their Git objects are available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction gives 520 complete original returns, split into 244 per flag routine and 32 for initialization. Receipt SHA-256 is `f3b52ba95014b05c81bbfffe5dc413d7d4e95e695241bcdeb9b00538a0eeb4c6`. The verifier admits only declared instruction ranges, uses disjoint private records and an aligned stack, limits each invocation to 5,000 instructions and checks restored SP and r4–r11, original return, ordered non-stack stores and whole-page canaries. The flag cases also check each prepared-record read. Membership checks thirteen indexed incoming BLs and ten additional direct edges, including both tail branches. The evidence establishes local record semantics and leaves later color rendering outside scope.

### verify.py

```python
"""Replay paired stock coefficient flag publishers and the mode-four record initializer."""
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
FIRST,SECOND,INIT=0x63d8e6e8,0x63d8e780,0x63d8e660
CODES={FIRST:((FIRST,SECOND),(0x63d8db1e,0x63d8db32)),
       SECOND:((SECOND,0x63d8e818),(0x63d8db1e,0x63d8db32)),
       INIT:((INIT,0x63d8e6aa),(0x63d8db16,0x63d8db1e),(0x63d8db2a,0x63d8db4c),
             (0x63ab8098,0x63ab82d8))}
DATA,STACK,RET=0x18000000,0x18100000,0x18200000
SP=STACK+0x800
OBJ,ROOT,META,DESC,CTL,SRC,TAB,PAIR,OUT=(DATA+n for n in (0,0x20,0x200,0x280,0x300,0x380,0x500,0x700,0xa00))
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(12)]


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def trial(image,entry,case):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=CODES[entry]
    pages={p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for page in sorted(pages):
        vm.mem_map(page,4096,5)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (DATA,STACK):
        vm.mem_map(page,4096,3)
    vm.mem_map(RET,4096,5)
    orig=bytearray(b'\xa5'*4096)
    def stage(va,raw):
        orig[va-DATA:va-DATA+len(raw)]=raw
    def word(va,v):
        stage(va,pack('<I',v))
    word(OBJ,ROOT)
    word(OBJ+8,META)
    word(ROOT+0x1a0,OUT)
    word(DESC+0x3c,CTL)
    expected,expected_reads=[],[]
    if entry==INIT:
        source,offset=case
        args=(OBJ,DESC,0,0)
        word(ROOT+0x19c,SRC+offset)
        word(DESC+0x44,TAB)
        word(DESC+0x4c,PAIR)
        stage(SRC+offset,source)
        expected.extend([(CTL+0x34,4,0),*((OUT+i,1,0) for i in range(0x12c))])
        expected.extend(((OUT+3,1,4),(TAB+0x1b8,4,0),(TAB+0x1bc,4,0),(PAIR,2,0),
                         (TAB+0x1c0,4,0),(TAB+0x1c4,4,0),(PAIR+2,2,0),(CTL+0x31,1,0)))
        result=1
    else:
        seed,limits,measures,threshold,axes=case
        args=(OBJ,DESC,PAIR,0)
        word(ROOT+0x19c,SRC)
        word(META+0x68,seed)
        level_offset,limit_offset,bit=(0x28,0x30,1) if entry==FIRST else (0x2c,0x38,4)
        stage(SRC+limit_offset,pack('<4H',*limits))
        stage(SRC+0x27,bytes([threshold]))
        stage(OUT+level_offset,pack('<2H',*measures))
        stage(PAIR,pack('<4H',*axes))
        expected_reads.extend(((OBJ+8,4),(META+0x68,4),(OBJ,4),(ROOT+0x19c,4),(OBJ,4),(ROOT+0x1a0,4)))
        result=seed
        for i,value in enumerate(measures):
            upper,lower=limits[2*i:2*i+2]
            for j,bound in enumerate((upper,lower)):
                expected_reads.append((SRC+limit_offset+4*i+2*j,2))
                if bound:
                    expected_reads.append((OUT+level_offset+2*i,2))
            if (upper and value>upper) or (lower and value<lower):
                result|=bit<<i
        expected_reads.append((SRC+0x27,1))
        if threshold:
            expected_reads.extend(((PAIR,2),(PAIR+4,2)))
            gap=threshold<<4
            if abs(axes[0]-axes[2])<gap:
                result|=0x10
            else:
                expected_reads.extend(((PAIR+2,2),(PAIR+6,2)))
                if abs(axes[1]-axes[3])<gap:
                    result|=0x10
        expected_reads.append((DESC+0x3c,4))
        expected.append((CTL+0x34,4,result))
    vm.mem_write(DATA,bytes(orig))
    saved=[0x81d00000+i for i in range(8)]
    for reg,v in zip(R,(*args,*saved),strict=True):
        vm.reg_write(reg,v)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RET|1)
    stores,copies,reads=[],[],[]
    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in ranges),hex(pc)
    def mem(_,kind,ptr,n,v,__):
        if SP-128<=ptr<ptr+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert DATA<=ptr<ptr+n<=DATA+4096
            row=(ptr,n,v&((1<<(n*8))-1))
            if entry==INIT and 0x63ab8098<=vm.reg_read(a.UC_ARM_REG_PC)<0x63ab82d8:
                assert len(stores)==1+0x12c
                copies.append(row)
            else:
                stores.append(row)
        elif DATA<=ptr<ptr+n<=DATA+4096:
            reads.append((ptr,n))
        else:
            assert ptr&~4095 in pages
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    vm.emu_start(entry|1,RET,count=5000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(reg) for reg in R[4:12]]==saved and vm.reg_read(R[0])==result
    assert stores==expected,(stores,expected)
    if entry==INIT:
        assert {i+j:b for i,n,v in copies for j,b in enumerate(v.to_bytes(n,'little'))}==dict(enumerate(source,OUT))
        assert sum(n for i,n,v in copies)==len(source)
        for stream in (stores[:301],copies,stores[301:]):
            for addr,n,v in stream:
                stage(addr,v.to_bytes(n,'little'))
    else:
        assert reads==expected_reads,(reads,expected_reads)
        stage(CTL+0x34,pack('<I',result))
    assert bytes(vm.mem_read(DATA,4096))==orig
    return [result,stores,copies,reads]


def main(path):
    data=stock(path)
    tests=[]
    levels=((102,402),(100,400),(98,398),(101,401),(99,399),(0,0),(0xffff,0xffff))
    samples=((15,16,0,0),(16,15,0,0),(16,16,0,0),(0,0,15,16),(0,0,16,15),(0,0,16,16),
             (0,0,0xffff,0xffff),(0xffff,0xffff,0,0),(4079,4080,0,0),(4080,4079,0,0),
             (4080,4080,0,0))
    for mask in range(16):
        limits=tuple(v if mask>>i&1 else 0 for i,v in enumerate((101,99,401,399)))
        for i,level in enumerate(levels):
            seed=(0x80000000,0x80000000|31)[(i+mask)&1]
            tests.append((seed,limits,level,0,(0,0,0,0)))
    tests.extend((seed,limits,(98,402),threshold,axes) for seed,limits,threshold,axes in product(
        (0,0x80000015),((0,0,0,0),(101,99,401,399)),(0,1,255),samples))
    rows={'first':[trial(data,FIRST,x) for x in tests],'second':[trial(data,SECOND,x) for x in tests],
          'initialize':[trial(data,INIT,(bytes((offset*11+k+13*i)&255 for i in range(0x44)),offset))
                        for k,offset in product((0,1,128,255),range(8))]}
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
"""Verify exact stock color entries, local helper edges and absence of prior grades."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, FIRST, INIT, SECOND, SHA, stock

SIZES={FIRST:152,SECOND:152,INIT:74}
INCOMING={FIRST:((0x63acb54a,0x63acb408),(0x63acb5c2,0x63acb408),(0x63acb94a,0x63acb784),
                 (0x63acb9f6,0x63acb784),(0x63d8e5d2,0x63d8e586),(0x63d8e604,0x63d8e586)),
          SECOND:((0x63acb554,0x63acb408),(0x63acb594,0x63acb408),(0x63acb954,0x63acb784),
                  (0x63acb998,0x63acb784),(0x63d8e5ec,0x63d8e586)),
          INIT:((0x63acba88,0x63acba68),(0x63d8e82e,0x63d8e818))}
EXTRA=((0x63d8e6f2,FIRST,0x63d8db1e,'bl'),(0x63d8e700,FIRST,0x63d8db2a,'bl'),
       (0x63d8e78a,SECOND,0x63d8db1e,'bl'),(0x63d8e798,SECOND,0x63d8db2a,'bl'),
       (0x63d8e666,INIT,0x63d8db32,'bl'),(0x63d8e672,INIT,0x63d8db2a,'bl'),
       (0x63d8e67c,INIT,0x63ab8098,'blx'),(0x63d8e6a2,INIT,0x63d8db16,'bl'))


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
                              (va,)).fetchall()==[(site,caller,'bl') for site,caller in INCOMING[va]]
            edges.extend((site,caller,va,'bl') for site,caller in INCOMING[va])
        for site,caller,target,kind in edges:
            assert op(site)==(kind,f'#{target:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (site,caller,target)).fetchall()==[(kind,)]
    for pc,want in {
        0x63d8e77c:('b.w','#0x63d8db24'),0x63d8e814:('b.w','#0x63d8db24'),
        0x63d8db20:('ldr','r0, [r3, #0x68]'),0x63d8db26:('str','r0, [r3, #0x34]'),
        0x63d8e704:('ldrh','r3, [r7, #0x30]'),0x63d8e79c:('ldrh','r3, [r7, #0x38]'),
        0x63d8e708:('ldrh','r2, [r0, #0x28]'),0x63d8e7a0:('ldrh','r2, [r0, #0x2c]'),
        0x63d8e676:('movs','r2, #0x44'),0x63d8e684:('strb','r3, [r6, #3]'),
    }.items():
        assert op(pc)==want
    for ref in refs or ('ffd8e757',):
        for va in SIZES:
            lookup=subprocess.run(['git','grep','-il',f'{va:x}',ref,'--','docs/evidence','docs/avcam-map'],
                                  capture_output=True,text=True)
            allowed={f'{ref}:docs/evidence/2145-avcam-color-dot-product-and-two-q12-ratios.md'} if va==INIT else set()
            assert lookup.returncode in (0,1) and set(lookup.stdout.splitlines())<=allowed,lookup.stdout
        slot=subprocess.run(['git','grep','-il','E2147',ref,'--','docs'],capture_output=True,text=True)
        assert slot.returncode==1 and not slot.stdout
    print(json.dumps(dict(image_sha256=SHA,shard='9R',rows={hex(k):v for k,v in SIZES.items()},
                          indexed_incoming=13,decoded_edges=len(edges)+2,refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
