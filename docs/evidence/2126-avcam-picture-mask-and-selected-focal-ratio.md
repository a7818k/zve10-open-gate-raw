# E2126 — Photographic record mask and ratio helpers

The pinned ILCE-6400 v2.00 ORIL image contains three independently callable local photographic record helpers. Each returns through its original caller link. This record proposes three S9R functions from UNMAPPED to SPEC_READY and no tag changes. E2124 uses a separate lens-label cache consumer at `0x63ce5a8e`.

| Exact Thumb start | Indexed span | Original photographic call |
|---|---:|---|
| `0x63cfd90a` | 48 bytes | `0x63cfd750` BL and `0x63cfd746` tail branch in `0x63cfd71e`. The same caller invokes `0x63cfd846` at `0x63cfd73a`, whose geometry path calls E2002's pair getter at `0x63cfd8aa`. |
| `0x63cfdcb8` | 14 bytes | `0x63805fb2` in `0x63805dfc`, the focal-record and geometry caller of E1990/E2002. Its original halfword store at `0x63805fca` publishes the return at record offset +0x502. |
| `0x63d121a6` | 26 bytes | `0x63cfdcba` in the adapter above. Two other original BLs at `0x63ce56e6` and `0x63ce5708` feed a full-word store at the caller's output offset +0x88. |

## Mask evaluation

With an aligned readable source in r0, a separate writable byte in r1, and a private stack, the original first stores zero to the byte. If the source word at +0x538 is zero, it returns the source pointer without reading the mask table. Otherwise, up to eleven source words at +0x38c are tested against eleven corresponding words at the native table address `0x6429fd1c`. Each pair uses a full-width bitwise AND, with the source word read first. The first nonzero intersection causes a second store of one to the same output byte and skips all later pairs. If every intersection is zero, only the original zero is stored. On both enabled routes r0 returns the native table address. The parent branch at `0x63cfd754` reads the output byte after the direct BL.

The packaged table span contains 44 zero bytes. The verification supplies distinct private masks at that same address, preserving the original PC-relative table-address calculation. The 192 cases include each possible first matching position, a no-match case, simultaneous adjacent matches, bit 31, and three independently staged nonzero enable words. The original runtime population and meaning of individual mask bits remain open.

## Ratio and low-halfword adapter

Treat r0 and r1 as unsigned register words. The ratio returns `r0 // 10` when r1 is zero. For every nonzero r1 it first takes the low 32 bits of `3 × r0` and returns the unsigned quotient by 20. Both divisions truncate toward zero. The separate adapter invokes the original ratio, zero-extends the low 16 bits, and returns that value. Neither routine modifies non-stack data.

The ordinary adapter caller loads its operands as a halfword at source +0x1b4 and a byte at record +0x19f. The 84 fixtures in those calling widths include both selector branches and quotient thresholds. Another 49 adapter cases deliberately supply wider register values to distinguish the narrowing. The standalone ratio's 147 cases add full-word selector tests, values around the factor-of-three wrap threshold and unsigned high-bit numerators. These arithmetic probes leave the units of the source and result, and the outer publication routine, outside the contract.

## Reproduction

Use Python, Capstone and Unicorn with the corrected av-cam SQLite index and two independent original stock extractions. Each input is 16,674,456 bytes at image base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run from the repository root. Membership defaults to merged `ffd8e757`. Pass `ffd8e757 8e932fc4` after the index to repeat the integration checks when both commits are available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Both runs produce 472 native returns, split into 192 masks, 133 adapters and 147 ratios. The matching receipt SHA-256 is `9dc5c79ecf181c969df313b0b06a76d18df4d3041446a2d38e31825cb64e8029`. Each original trial is restricted to declared executable ranges and 2,000 instructions. The checks cover exact ordered data accesses, complete destination canaries, r0, SP and preserved r4–r11. The membership script validates exact starts in the 58,144-function index, S9R attribution, six indexed incoming calls, six additional decoded edges including the tail branch, and the original operand and table addresses.

### verify.py

```python
"""Replay original photographic bitmask and scalar preparation routines."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
MASK,ADAPTER,RATIO,TABLE=0x63cfd90a,0x63cfdcb8,0x63d121a6,0x6429fd1c
GET=0x6380a10c
CODE={MASK:((MASK,0x63cfd93a),(GET,GET+6)),
      ADAPTER:((ADAPTER,0x63cfdcc2),(RATIO,0x63d121be),(0x635d9b28,0x635d9da0)),
      RATIO:((RATIO,0x63d121be),(0x635d9b28,0x635d9da0))}
STACK,WORK,RET=0x11000000,0x12000000,0x13000000
SP,SRC,OUT=STACK+0x800,WORK+0x100,WORK+0x800
R=tuple(getattr(a,f'UC_ARM_REG_R{i}') for i in range(13))
U32=0xffffffff


def stock(path):
    data=Path(path).read_bytes()
    assert len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def trial(data,entry,first,second,flag=None,left=(),right=()):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=CODE[entry]
    for page in sorted({p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,data[page-BASE:page-BASE+4096])
    for page in (STACK,WORK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    baseline=bytearray(bytes([0xa5])*4096)
    reads=[]
    stores=[]
    expected_reads=[]
    expected_stores=[]
    steps=0
    if entry==MASK:
        vm.mem_map(TABLE&~4095,4096,u.UC_PROT_READ)
        vm.mem_write(TABLE,pack('<11I',*right))
        baseline[0x48c:0x4b8]=pack('<11I',*left)
        baseline[0x638:0x63c]=pack('<I',flag)
        expect=SRC if not flag else TABLE
        expected_reads=[(SRC+0x538,4)]
        expected_stores=[(OUT,1,0)]
        if flag:
            for i,(x,y) in enumerate(zip(left,right,strict=True)):
                expected_reads.extend(((SRC+0x38c+4*i,4),(TABLE+4*i,4)))
                if x&y:
                    expected_stores.append((OUT,1,1))
                    break
    else:
        expect=(((3*first)&U32)//20) if second else first//10
        if entry==ADAPTER:
            expect&=0xffff
    vm.mem_write(WORK,bytes(baseline))
    saved=[0xa1900000+i for i in range(8)]
    for reg,val in zip(R[:12],(first,second,0,0,*saved),strict=True):
        vm.reg_write(reg,val)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,RET|1)
    def code(_,pc,size,__):
        nonlocal steps
        assert any(lo<=pc<pc+size<=hi for lo,hi in ranges),hex(pc)
        steps+=1
    def memory(_,kind,ptr,size,value,__):
        if SP-32<=ptr<ptr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert ptr==OUT and size==1
            stores.append((ptr,size,value))
        elif not any((lo&~4095)<=ptr<ptr+size<=((hi+4095)&~4095) for lo,hi in ranges):
            reads.append((ptr,size))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=2000)
    assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert vm.reg_read(R[0])==expect and [vm.reg_read(reg) for reg in R[4:12]]==saved
    assert reads==expected_reads and stores==expected_stores,(reads,expected_reads)
    if entry==MASK:
        baseline[OUT-WORK]=expected_stores[-1][2]
        assert bytes(vm.mem_read(TABLE,44))==pack('<11I',*right)
    assert bytes(vm.mem_read(WORK,4096))==baseline
    return [expect,steps,len(reads),len(stores)]


def main(path):
    image=stock(path)
    trials={'mask':[],'adapter':[],'ratio':[]}
    for flag in (0,1,2,U32):
        for slot in range(12):
            for bit in (0,1,15,31):
                right=[1<<((bit+i)%32) for i in range(11)]
                left=[v^U32 for v in right]
                for i in (slot,slot+1):
                    if i<11:
                        left[i]|=right[i]
                trials['mask'].append(trial(image,MASK,SRC,OUT,flag,left,right))
    fixture_values=(0,1,6,7,9,10,13,14,19,20,100,1023,16384,65535)
    for value in fixture_values:
        for mode in (0,1,2,127,128,255):
            trials['adapter'].append(trial(image,ADAPTER,value,mode))
    for value in (*fixture_values,65536,0x55555554,0x55555555,0x55555556,0x7fffffff,0x80000000,U32):
        for mode in (0,1,2,128,0x10000,0x80000000,U32):
            trials['ratio'].append(trial(image,RATIO,value,mode))
            if value>0xffff:
                trials['adapter'].append(trial(image,ADAPTER,value,mode))
    print(json.dumps({'image_sha256':SHA,'counts':{k:len(v) for k,v in trials.items()},
                      'cases':trials},separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Check three photographic function entries, authentic call edges and prior grades."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ADAPTER, BASE, GET, MASK, RATIO, SHA, TABLE, stock

SIZES={MASK:48,ADAPTER:14,RATIO:26}
INCOMING={
    MASK:((0x63cfd750,0x63cfd71e),),
    ADAPTER:((0x63805fb2,0x63805dfc),),
    RATIO:((0x637a9dc6,0x637a9cd4),(0x63ce56e6,0x63ce56a4),
           (0x63ce5708,0x63ce56a4),(0x63cfdcba,ADAPTER)),
}
EXTRA=((0x63cfd746,0x63cfd71e,MASK,'b.w'),(0x63cfd73a,0x63cfd71e,0x63cfd846,'bl'),
       (0x63cfd8aa,0x63cfd846,0x638065fc,'bl'),(0x63cfd91a,MASK,GET,'bl'),
       (0x63d121b0,RATIO,0x635d9b28,'bl'),(0x63d121b8,RATIO,0x635d9b28,'bl'))


def main(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        edges=list(EXTRA)
        for va,size in SIZES.items():
            assert owners.get(va,'9R')=='9R' and op(va)[0]=='push'
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(va,)).fetchall()==[
                (size,'code','prologue')]
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                              (va,)).fetchall()==[(site,caller,'bl') for site,caller in INCOMING[va]]
            edges.extend((site,caller,va,'bl') for site,caller in INCOMING[va])
        for site,caller,target,kind in edges:
            assert op(site)==(kind,f'#{target:#x}')
            if kind=='bl':
                assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                                  (site,caller,target)).fetchall()==[(kind,)]
    assert op(GET)==('ldr','r0, [pc, #4]') and op(GET+2)==('add','r0, pc')
    literal=((GET+4)&~3)+4
    assert (GET+6+unpack_from('<I',image,literal-BASE)[0])&0xffffffff==TABLE
    assert image[TABLE-BASE:TABLE-BASE+44]==bytes(44)
    for pc,want in {
        0x63805f96:('ldrh.w','r0, [r5, #0x1b4]'),0x63805f9e:('ldrb.w','r1, [r4, #0x19f]'),
        0x63805fca:('strh.w','r0, [r4, #0x502]'),0x63cfdcbe:('uxth','r0, r0'),
        0x63cfd912:('ldr.w','r3, [r0, #0x538]'),0x63cfd91e:('ldr.w','r3, [r5, #0x38c]'),
        0x63cfd922:('ldr.w','r2, [r0, r4, lsl #2]'),0x63cfd926:('tst','r2, r3'),
        0x63cfd92e:('cmp','r4, #0xb'),0x63cfd754:('ldrb','r3, [r5]'),
    }.items():
        assert op(pc)==want
    for ref in refs or ('ffd8e757',):
        for entry in SIZES:
            scan=subprocess.run(['git','grep','-in',f'{entry:x}',ref,'--','docs/evidence','docs/avcam-map'],
                                capture_output=True,text=True)
            assert scan.returncode==1 and not scan.stdout,(ref,entry,scan.stdout,scan.stderr)
    print(json.dumps(dict(image_sha256=SHA,shard='9R',rows={hex(va):n for va,n in SIZES.items()},
                          indexed_incoming=6,decoded_edges=len(edges),refs=refs or ['ffd8e757'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
