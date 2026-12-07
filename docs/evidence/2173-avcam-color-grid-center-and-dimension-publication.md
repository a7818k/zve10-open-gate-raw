# E2173 — Color-grid coordinate and dimension publication

The original E2164 color-grid caller `0x63ac716e` calls exact Thumb entry `0x63ac6f90` at `0x63ac729e`, `0x63ac7718`, `0x63ac8122` and `0x63ac814c`. The first call is the stopping point of E2164's local projection window. E2164 credits the containing caller separately and does not grade this target. The corrected index assigns the 160-byte target to S9R. This evidence proposes its own UNMAPPED → LOCATED change.

Starting at the original entry, r1+0x3c supplies a pointer to nine pairs of u16 center coordinates followed by two u16 lengths. The original copies these 20 halfwords in order to both destination records. It then publishes the width word shifted right once, the unchanged height halfword and an unchanged opaque plane word. The three latter values are read from offsets +0x5c, +0x5e and +0x60 of the view record reached through r0+8. The plane word is copied and is never dereferenced within the verified prefix.

- The first destination comes from the original pointer chain r0 → [r0] → +0x1a0. Its center pairs start at destination +0x28.
- The second destination comes from the packaged PC-relative slot at `0x645a2f0c`. Its center pairs start at destination +0.
- Each halfword is written to the first destination before the second. Following the 20 source halfwords, the original writes width and height as halfwords and the plane value as a word, again alternating the two destinations for each value.

The verifier supplies disjoint private input and output records, including the pointer in the slot-backed second destination. It tests six positive dimension pairs, including odd width words to distinguish floor halving, four destination alignments modulo 64 and four distinct center/length patterns. It checks all original source halfword reads, exact original stores and complete destination pages with surrounding canaries. The original reaches `0x63ac7006` with its native stack frame still present and r0–r2 prepared for the next call. The verifier stops before that BL executes. Formatting, later continuations and the whole-function return remain open.

## Reproduction

Save both scripts together under `PACKET` and run from the repository root. Use Python, Unicorn, Capstone and the corrected 58,144-function SQLite index. Both independent ILCE-6400 2.00 ORIL images must be 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction reaches 96 first-report call stops, with 1,920 ordered numerical source reads and 4,416 ordered destination stores. The matching receipt SHA-256 is `ee15a0e768d65f4877514aedcdcd2c8f208aaf7a8d7aeca41fd49dbb0647860e`. Membership defaults to merged `32238b37`. Both extractions also passed with explicit refs `32238b37 16de20fb` after the index argument.

### verify.py

```python
"""Replay original color grid numerical publication to its first report call."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
ENTRY,STOP,SLOT=0x63ac6f90,0x63ac7006,0x645a2f0c
OBJECT,CONFIG,VIEW,INPUT,FIELD,A,B,STACK=range(0x100000,0x900000,0x100000)
SP=STACK+0x800
CODE=((ENTRY,STOP),(0x63d8db2a,0x63d8db32),(0x63d8d396,0x63d8d3ae))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def replay(image,values,width_word,height,plane,pad):
    fixture={OBJECT:pack('<III',CONFIG,0,VIEW),
             CONFIG+0x1a0:pack('<I',A+pad),
             VIEW+0x5c:pack('<HHI',width_word,height,plane),
             INPUT+0x3c:pack('<I',FIELD),FIELD:pack('<20H',*values),
             SLOT:pack('<I',B+pad)}
    expected=[]
    for i,value in enumerate(values):
        pc=(0x63ac6fae,0x63ac6fb8) if i%2==0 else (0x63ac6fc0,0x63ac6fc6)
        if i>=18:
            pc=((0x63ac6fd0,0x63ac6fd4),(0x63ac6fd8,0x63ac6fdc))[i-18]
        expected.extend(((pc[0],A+pad+0x28+2*i,2,value),
                         (pc[1],B+pad+2*i,2,value)))
    expected.extend(((0x63ac6fe2,A+pad+0x50,2,width_word>>1),
                     (0x63ac6fe6,B+pad+0x28,2,width_word>>1),
                     (0x63ac6ff0,A+pad+0x52,2,height),
                     (0x63ac6ff4,B+pad+0x2a,2,height),
                     (0x63ac7000,A+pad+0x54,4,plane),
                     (0x63ac7002,B+pad+0x2c,4,plane)))
    payload=pack('<22HI',*values,width_word>>1,height,plane)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {pc&~4095 for lo,hi in CODE for pc in range(lo,hi)}|{SLOT & ~4095}:
        flags=u.UC_PROT_READ | (u.UC_PROT_EXEC if page != SLOT & ~4095 else 0)
        vm.mem_map(page,4096,flags)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (OBJECT,CONFIG,VIEW,INPUT,FIELD,A,B,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ | u.UC_PROT_WRITE)
    for p in (A,B):
        vm.mem_write(p,b'\xa5'*4096)
    for address,data in fixture.items():
        vm.mem_write(address,data)
    vm.reg_write(a.UC_ARM_REG_R0,OBJECT)
    vm.reg_write(a.UC_ARM_REG_R1,INPUT)
    vm.reg_write(a.UC_ARM_REG_LR,0x900001)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    stops,writes,reads=[],[],[]
    read_allow={(OBJECT,4),(OBJECT+8,4),(CONFIG+0x1a0,4),(INPUT+0x3c,4),
                (VIEW+0x5c,2),(VIEW+0x5e,2),(VIEW+0x60,4),(SLOT,4),
                (0x63ac7024,4),(0x63ac7028,4),(0x63ac702c,4)}
    read_allow|={(FIELD+i*2,2) for i in range(20)}

    def code(m,pc,n,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
        else:
            assert any(lo<=pc<pc+n<=hi for lo,hi in CODE)

    def memory(m,access,address,n,value,unused):
        pc=m.reg_read(a.UC_ARM_REG_PC)
        if access==u.UC_MEM_READ:
            assert (address,n) in read_allow,(hex(address),n)
            if FIELD<=address<FIELD+40:
                reads.append((pc,address,n))
        elif not (SP-24<=address<address+n<=SP):
            writes.append((pc,address,n,value&((1<<(n*8))-1)))
            assert writes==expected[:len(writes)]

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,0,count=900)
    assert stops==[STOP] and writes==expected
    field_sites=[0x63ac6faa,0x63ac6fbe]*9+[0x63ac6fcc,0x63ac6fd6]
    assert reads==[(pc,FIELD+2*i,2) for i,pc in enumerate(field_sites)]
    assert vm.reg_read(a.UC_ARM_REG_SP)==SP-24
    assert [vm.reg_read(r) for r in (a.UC_ARM_REG_R0,a.UC_ARM_REG_R1,a.UC_ARM_REG_R2)]==[
        3,int.from_bytes(image[0x63ac7024-BASE:0x63ac7028-BASE],'little'),B+pad]
    for page,off in ((A,pad+0x28),(B,pad)):
        assert bytes(vm.mem_read(page,4096))==b'\xa5'*off+payload+b'\xa5'*(4096-off-len(payload))
    for address,data in fixture.items():
        assert bytes(vm.mem_read(address,len(data)))==data
    return hashlib.sha256(payload).hexdigest(),len(writes)


def main(path):
    image=stock(path)
    results=[]
    for width,height in ((320,240),(384,208),(352,240),(321,239),(641,361),(1024,540)):
        for pad in (0,4,16,32):
            for seed in range(4):
                values=[(seed*11 + i*17 + 1)%(width if i%2==0 else height) for i in range(20)]
                results.append(replay(image,values,width,height,0x901000+seed*0x100,pad))
    print(json.dumps(dict(sha256=SHA,entry=hex(ENTRY),continuation=hex(STOP),stops=len(results),
                          exact_stores=sum(x[1] for x in results),results=results),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Check the original publisher entry, photo caller and private-copy slot."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,SHA,SLOT,STOP,stock

CALLER=0x63ac716e
SITES=(0x63ac729e,0x63ac7718,0x63ac8122,0x63ac814c)
LOCAL=((0x63ac6f98,0x63d8db2a),(0x63ac6fde,0x63d8d39e),
       (0x63ac6fea,0x63d8d396),(0x63ac6ff8,0x63d8d3a8),(STOP,0x635dd650))


def main(path,index,*refs):
    image=stock(path)
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i=next(thumb.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        domain=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domain.get(ENTRY,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (160,'code','prologue')]
        assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                          (ENTRY,)).fetchall()==[(pc,CALLER,'bl') for pc in SITES]
    assert op(ENTRY)[0]=='push.w'
    for pc,target in tuple((pc,ENTRY) for pc in SITES)+LOCAL:
        assert op(pc)==('bl',f'#{target:#x}')
    assert op(0x63ac6fa0)==('ldr.w','r8, [pc, #0x84]')
    assert op(0x63ac6fa4)==('add','r8, pc')
    assert op(0x63ac6fac)==('ldr','r6, [pc, #0x7c]')
    assert op(0x63ac6fb0)==('ldr.w','r6, [r8, r6]')
    assert 0x63ac6fa8+sum(unpack_from('<II',image,0x63ac7028-BASE))==SLOT
    refs=refs or ('32238b37',)
    for ref in refs:
        for pattern in ('docs/avcam-map','docs/evidence'):
            found=subprocess.run(['git','grep','-in',f'{ENTRY:x}',ref,'--',pattern],
                                 text=True,capture_output=True)
            assert not found.stderr and found.returncode in (0,1)
            expected=(1 if found.stdout else 0)
            assert expected==len(found.stdout.splitlines())
            if expected:
                assert pattern=='docs/evidence' and '/2164-' in found.stdout
                assert '(RESCALE_STOP,0x63ac6f90)' in found.stdout
    print(json.dumps(dict(sha256=SHA,shard='S9R',entry=hex(ENTRY),indexed_size=160,
                          incoming_bl=len(SITES),authenticated_original_bl=len(SITES)+len(LOCAL),
                          refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
