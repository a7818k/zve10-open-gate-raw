# E2183 — Still-image picture-strip record construction

The E1874 class `ModuleSplitDecodeCopy` has a packaged table method at slot `0x644ea200` that points to original Thumb code `0x63c6fffc`. This method calls two distinct private record constructors. The corrected SQLite index and stock instructions establish both exact S9R entries and their three incoming BLs.

| Entry | Indexed bytes | Original calls | Proposed maturity |
|---|---:|---|---|
| `0x63c6ff02` | 72 | `0x63c700e2`, `0x63c705b6` | UNMAPPED → SPEC_READY |
| `0x63c6ff4a` | 106 | `0x63c7009a` | UNMAPPED → SPEC_READY |

Both accept a writable object at r0 and an aligned link record at r1. The link holds an unsigned halfword at +0x24. The first constructor also uses the pointer at link +4 to a readable, disjoint 124-byte source. All offsets below are relative to the object unless specified otherwise.

The first constructor copies those 124 bytes to +0x3fc. It next overlays 24 bytes at +0x440 with the rectangle bytes at +0x114. It clears the three individual bytes at +0x47c through +0x47e and the words at +0x478, +0x484 and +0x488. It publishes the link halfword at +0x480.

The second constructor first copies 268 bytes from +0x380 to +0x48c. It next overlays 124 bytes from +0x278 at +0x48c and then copies 124 bytes from +0x2f4 to +0x508. It clears the three individual bytes at +0x588 through +0x58a and the words at +0x584 and +0x594. It publishes the constant word 3 at +0x590 and the link halfword at +0x58c. The remaining bytes included in the first copy retain that first copy's values wherever no later overlay or typed store applies.

The stock RAM copy at `0x63ab8098` executes in all four call locations. Both constructors return zero and restore SP and r4–r11. The verifier checks original copy order and arguments, per-byte destination write multiplicity, ordered typed stores, complete destination pages and bounded reads. Independent source/object patterns, different word-aligned placements and distinct link halfwords discriminate the layouts. The two local constructors run directly on prepared records. The containing decoder method and later image processing are outside this replay.

## Reproduction

Save both scripts under `PACKET` and run from the repository root using Python, Capstone, Unicorn and the corrected 58,144-row av-cam SQLite index. Each local ILCE-6400 2.00 stock extraction contains 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each image yields 80 native returns per constructor, 320 total native RAM copies and 55,840 destination byte writes counted with repeated writes included. Matching receipt SHA-256 is `00ed670d409f0855a40691733dbc86ebe33e45beb43d0eda009c22496e23fe22`. Membership defaults to merged `75337506`. Both stock extractions also passed membership with explicit refs `75337506 3e6236fe`.

### verify.py

```python
"""Replay two original still-picture strip-record constructors."""
from collections import Counter
import hashlib
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
SMALL,LARGE,COPY=0x63c6ff02,0x63c6ff4a,0x63ab8098
STOP,STACK,OBJECT,LINK,SOURCE=range(0x100000,0x600000,0x100000)
SP=STACK+0x800
SAVED=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(4,12)]
ARGS=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(3)]


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def replay(image,entry,dest,source,strip,pad):
    obj,src=OBJECT+pad,SOURCE+pad
    before=bytearray(dest)
    expected_writes=Counter()
    expected=bytearray(dest)

    def stage(at,data):
        expected[at:at+len(data)]=data
        expected_writes.update(range(at,at+len(data)))

    if entry==SMALL:
        stage(0x3fc,source)
        stage(0x440,before[0x114:0x12c])
        typed=((0x63c6ff2a,0x47c,1,0),(0x63c6ff2e,0x47d,1,0),(0x63c6ff32,0x47e,1,0),
               (0x63c6ff38,0x478,4,0),(0x63c6ff3c,0x484,4,0),(0x63c6ff40,0x480,2,strip),
               (0x63c6ff44,0x488,4,0))
        calls=[(obj+0x3fc,src,124)]
        ranges=((SMALL,0x63c6ff4a),(COPY,0x63ab8200))
        readable=((obj+0x114,obj+0x12c),(src,src+124))
    else:
        stage(0x48c,before[0x380:0x48c])
        stage(0x48c,before[0x278:0x2f4])
        stage(0x508,before[0x2f4:0x370])
        typed=((0x63c6ff82,0x588,1,0),(0x63c6ff88,0x589,1,0),(0x63c6ff8c,0x58a,1,0),
               (0x63c6ff92,0x584,4,0),(0x63c6ff96,0x590,4,3),(0x63c6ff9a,0x58c,2,strip),
               (0x63c6ff9e,0x594,4,0))
        calls=[(obj+0x48c,obj+0x380,268),(obj+0x48c,obj+0x278,124),(obj+0x508,obj+0x2f4,124)]
        ranges=((LARGE,0x63c6ffa4),(COPY,0x63ab8200))
        readable=((obj+0x380,obj+0x48c),(obj+0x278,obj+0x2f4),(obj+0x2f4,obj+0x370))
    for _,off,width,value in typed:
        stage(off,value.to_bytes(width,'little'))

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {p&~4095 for lo,hi in ranges for p in range(lo,hi)}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for p in (LINK,SOURCE):
        vm.mem_map(p,4096,u.UC_PROT_READ)
    for p in (STACK,OBJECT):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(OBJECT,b'\xa5'*4096)
    vm.mem_write(obj,dest)
    vm.mem_write(LINK+4,pack('<I',src))
    vm.mem_write(LINK+0x24,pack('<H',strip))
    vm.mem_write(src,source)
    vm.reg_write(ARGS[0],obj)
    vm.reg_write(ARGS[1],LINK)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    for i,reg in enumerate(SAVED):
        vm.reg_write(reg,0x74320000+i)
    actual_writes,typed_store,active_calls,stops=Counter(),[],[],[]
    typed_sites={pc for pc,*_ in typed}

    def code(m,pc,width,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+width<=hi for lo,hi in ranges),hex(pc)
        if pc==COPY:
            active_calls.append(tuple(m.reg_read(r) for r in ARGS))

    def memory(m,access,address,width,value,unused):
        if SP-192<=address<address+width<=SP:
            return
        if access==u.UC_MEM_READ:
            assert (address,width) in {(LINK+4,4),(LINK+0x24,2)} or any(
                lo<=address<address+width<=hi for lo,hi in readable),(hex(address),width)
        else:
            assert obj<=address<address+width<=obj+len(dest)
            actual_writes.update(range(address-obj,address-obj+width))
            pc=m.reg_read(a.UC_ARM_REG_PC)
            if pc in typed_sites:
                typed_store.append((pc,address-obj,width,value&((1<<(8*width))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=2000)
    assert stops==[STOP] and vm.reg_read(ARGS[0])==0 and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in SAVED]==[0x74320000+i for i in range(len(SAVED))]
    assert actual_writes==expected_writes and typed_store==list(typed) and active_calls==calls
    assert bytes(vm.mem_read(OBJECT,4096))==(
        b'\xa5'*pad+expected+b'\xa5'*(4096-pad-len(dest)))
    return hashlib.sha256(expected).hexdigest(),sum(actual_writes.values()),len(calls)


def main(path):
    image=stock(path)
    result={}
    for entry in (SMALL,LARGE):
        rows=[]
        for seed in (1,13,27,89):
            dest=hashlib.shake_256(pack('<I',seed)).digest(0x600)
            source=hashlib.shake_256(pack('<I',seed+1)).digest(124)
            for strip in (1,0x123,0x7ffe,0x8a35,0xffff):
                for pad in (0,4,8,28):
                    rows.append(replay(image,entry,dest,source,strip,pad))
        result[hex(entry)]=rows
    print(json.dumps(dict(image=SHA,returns={k:len(v) for k,v in result.items()},
                          native_copies=sum(r[2] for v in result.values() for r in v),
                          destination_byte_writes=sum(r[1] for v in result.values() for r in v),
                          results=result),sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Authenticate indexed strip constructors and the original named table slot."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,COPY,LARGE,SHA,SMALL,stock

SIZES={SMALL:72,LARGE:106}
CALLS={SMALL:((0x63c700e2,0x63c6fffc),(0x63c705b6,0x63c7050e)),
       LARGE:((0x63c7009a,0x63c6fffc),)}
COPIES={SMALL:(0x63c6ff18,),LARGE:(0x63c6ff62,0x63c6ff6e,0x63c6ff7c)}
HEADER,TABLE_SLOT,TYPE,NAME=0x644ea1d8,0x644ea200,0x6451fb04,0x63ece20a


def main(path,index,*refs):
    image=stock(path)
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn=next(thumb.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from('<I',image,pc-BASE)[0]

    assert (word(HEADER),word(HEADER+4),word(TABLE_SLOT),word(TYPE+4))==(
        0,TYPE,0x63c6fffd,NAME)
    assert image[NAME-BASE:].split(b'\0',1)[0]==b'21ModuleSplitDecodeCopy'
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,sites in CALLS.items():
            assert domains.get(entry,'9R')=='9R' and op(entry)[0]=='push'
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(entry,)).fetchall()==[
                (SIZES[entry],'code','prologue')]
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                              (entry,)).fetchall()==[(pc,caller,'bl') for pc,caller in sites]
            assert all(op(pc)==('bl',f'#{entry:#x}') for pc,_ in sites)
            assert all(op(pc)==('blx',f'#{COPY:#x}') for pc in COPIES[entry])
    refs=refs or ('75337506',)
    for ref in refs:
        for entry in CALLS:
            hit=subprocess.run(['git','grep','-in',f'{entry:x}',ref,'--','docs','research'],
                               text=True,capture_output=True)
            assert hit.returncode==1 and not hit.stdout,(ref,hit.stdout,hit.stderr)
    print(json.dumps(dict(image=SHA,shard='S9R',entries={hex(x):y for x,y in SIZES.items()},
                          incoming_bl=3,copy_blx=4,original_table_slot=hex(TABLE_SLOT),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
