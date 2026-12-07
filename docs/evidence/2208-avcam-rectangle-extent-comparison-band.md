# E2208 — Photographic rectangle extent band

The original E2086/E2092 rectangle caller at `0x63da5b6c` passes a local record in r2 from frame +0x48 and calls `0x63da7504` at `0x63da5d00`. The caller then tests r0 for zero. Four other stock BLs reach the same entry. The corrected SQLite index assigns the exact 148-byte prologue to S9R. This packet proposes one UNMAPPED → LOCATED update.

The replay begins at the original local arithmetic window `0x63da7562`, after the earlier provider. It supplies a private positive size s in r4, a byte f expressed in tenths for the fixture at r6+3 and a positive rectangle extent w at r8+8. The original reads f as u8 and w as u16. In the tested domain s and w fit u16, and f ranges from 0 through 10 so the margin stays within the base size. Private values are numerical fixtures. The production origin and units of s and f remain open.

The original calls its unsigned divider with `s × f` and 10, yielding `margin = floor(s × f / 10)`. It doubles w and accepts when both unsigned bounds are strict:

```text
s − margin < 2 × w < s + margin
```

Equality at either edge rejects the extent. The lower comparison short-circuits the upper comparison when it rejects. A zero margin yields no accepted extent. The window writes no memory and reaches original epilogue entry `0x63da758a` with r0 equal to one for accepted extents and zero otherwise. It stops before restoring the original parent frame. No provider return is replaced and no whole-entry return or later rectangle decision is claimed.

The verifier checks both original input load sites and widths, exact divider arguments and link, both comparison operands when reached, r0 and absence of any writes. The corpus includes odd and even bands, equality and neighbors at both endpoints, a zero margin and large in-domain halfword values. It uses aligned private records and actual original instructions for every admitted operation.

## Reproduction

Use Python, Capstone, Unicorn and the corrected image-matched 58,144-entry SQLite index. Both independent ILCE-6400 2.00 stock extractions contain 16,674,456 ORIL bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts under `PACKET` and run from the repository root.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Both images yield 1,563 bounded native stops, of which 599 accept the extent and 1,150 reach the upper comparison. Matching receipt SHA-256 is `21526ca668bcbc1e5bc8be74e490b53f563a76898be51dc1f6700ee400897901`. Membership authenticates all five incoming BLs and defaults to merged `75337506`. Both stock images also passed with explicit refs `75337506 50418a46`.

### verify.py

```python
"""Run original local width-band arithmetic on prepared photographic rectangles."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
ENTRY,BEGIN,STOP,DIV=0x63da7504,0x63da7562,0x63da758a,0x635d9b28
RATE,RECT,STACK=0x100000,0x200000,0x300000
SP=STACK+0x800
CODE=((BEGIN,0x63da7584),(0x63da7588,STOP),(DIV,0x635d9d7a))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def replay(image,size,fraction,width):
    assert 0<size<=65535 and 0<=fraction<=10 and 0<width<=65535
    margin=size*fraction//10
    low,high=size-margin,size+margin
    expected=int(low<2*width<high)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {pc&~4095 for lo,hi in CODE for pc in range(lo,hi)}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for p in (RATE,RECT):
        vm.mem_map(p,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(RATE+3,bytes([fraction]))
    vm.mem_write(RECT+8,pack('<H',width))
    for r,val in ((a.UC_ARM_REG_R4,size),(a.UC_ARM_REG_R6,RATE),(a.UC_ARM_REG_R8,RECT),
                  (a.UC_ARM_REG_SP,SP),(a.UC_ARM_REG_LR,0x400001)):
        vm.reg_write(r,val)
    reads,writes,stops,thresholds,divisors=[],[],[],[],[]

    def code(m,pc,n,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==DIV:
            divisors.append((m.reg_read(a.UC_ARM_REG_R0),m.reg_read(a.UC_ARM_REG_R1),
                             m.reg_read(a.UC_ARM_REG_LR)))
        if pc==0x63da7574:
            thresholds.append((m.reg_read(a.UC_ARM_REG_R2),m.reg_read(a.UC_ARM_REG_R3)))
        if pc==0x63da757a:
            thresholds.append((m.reg_read(a.UC_ARM_REG_R3),m.reg_read(a.UC_ARM_REG_R0)))

    def memory(m,access,address,size,value,unused):
        event=(m.reg_read(a.UC_ARM_REG_PC),address,size)
        (reads if access==u.UC_MEM_READ else writes).append(event)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(BEGIN|1,0,count=700)
    assert stops==[STOP] and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert reads==[(0x63da7564,RATE+3,1),(0x63da756c,RECT+8,2)] and not writes
    assert divisors==[(size*fraction,10,0x63da756d)]
    assert thresholds==[(low,2*width)]+([(2*width,high)] if 2*width>low else [])
    assert vm.reg_read(a.UC_ARM_REG_R0)==expected
    return [size,fraction,width,expected,len(thresholds)]


def main(path):
    image=stock(path)
    outputs=[]
    for size in (20,21,44,63,100,127,250,320,479,640,1023,4095,8192,65535):
        for fraction in range(11):
            tolerance=size*fraction//10
            fields={1,65535,size//2}
            for edge in (size-tolerance,size+tolerance):
                fields.update((edge//2-1,edge//2,edge//2+1,edge//2+2))
            for width in sorted(x for x in fields if 0<x<=65535):
                outputs.append(replay(image,size,fraction,width))
    print(json.dumps(dict(sha256=SHA,entry=hex(ENTRY),window=hex(BEGIN),stops=len(outputs),
                          inside=sum(x[3] for x in outputs),upper_checks=sum(x[4]-1 for x in outputs),
                          outputs=outputs),sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Authenticate the exact rectangle-width comparison owner and original calls."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,DIV,ENTRY,SHA,stock

CALLS=((0x63b0d716,0x63b0d5e0),(0x63b0d958,0x63b0d5e0),(0x63d9eb56,0x63d9ea2e),
       (0x63da5d00,0x63da5b6c),(0x63da62e8,0x63da61f8))


def main(path,index,*refs):
    image=stock(path)
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i=next(thumb.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(ENTRY,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (148,'code','prologue')]
        assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                          (ENTRY,)).fetchall()==[(pc,owner,'bl') for pc,owner in CALLS]
    assert all(op(pc)==('bl',f'#{ENTRY:#x}') for pc,_ in CALLS)
    for pc,check in {0x63da5cfe:('add','r2, sp, #0x48'),
                     0x63da5d04:('cmp','r0, #0'),
                     0x63da7564:('ldrb','r0, [r6, #3]'),
                     0x63da7568:('bl',f'#{DIV:#x}'),
                     0x63da756c:('ldrh.w','r3, [r8, #8]'),
                     0x63da7576:('bhs','#0x63da7588'),
                     0x63da757c:('ite','hs')}.items():
        assert op(pc)==check
    refs=refs or ('75337506',)
    for ref in refs:
        result=subprocess.run(['git','grep','-il',f'{ENTRY:x}',ref,'--','docs/evidence','docs/avcam-map'],
                              capture_output=True,text=True)
        assert result.returncode==1 and not result.stdout and not result.stderr
    print(json.dumps(dict(sha256=SHA,entry=hex(ENTRY),index_size=148,shard='S9R',
                          indexed_calls=len(CALLS),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
