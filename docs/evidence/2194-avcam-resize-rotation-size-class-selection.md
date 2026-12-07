# E2194 — Resize-rotate dimension selector and scalar counterpart

The original, named resize-rotate tables bind two exact S9R Thumb entries. The shared method appears at three table slots and contributes one function row. The scalar method contributes a separate row. Membership verifies the offset-to-top, typeinfo name, packaged method pointer and exact index entry for each slot. Neither entry has an indexed incoming direct BL.

| Entry | Indexed bytes | Packaged class and slot | Proposed state |
|---|---:|---|---|
| `0x63c6e4d8` | 196 | `ModuleResizeRotateNoMem` at `0x644ea088`, `ModuleResizeRotate` at `0x644ea0b0`, `ModuleResizeRotateQuick` at `0x644ea0d8` | UNMAPPED → LOCATED |
| `0x63c6f13c` | 458 | `ModuleResizeRotateScalar` at `0x644ea100` | UNMAPPED → LOCATED |

Both originals read positive u16 width and height at r1+4 and r1+6 and calculate `2 × width × height` in a word. The admitted fixtures use representable products no greater than the final ceiling. The original picks the first inclusive ceiling in ascending order.

| Ceiling | r1 selector |
|---:|---:|
| `0x00400000` | `0x1d` |
| `0x00800000` | `0x26` |
| `0x01200000` | `0x16` |
| `0x02000000` | `0x1f` |
| `0x02800000` | `0x37` |
| `0x03000000` | `0x22` |
| `0x04800000` | `0x2f` |
| `0x05400000` | `0x3a` |

BLs at `0x63c6e534` and `0x63c6f1a4` pass the chosen selector to the same original provider. Each replay stops at provider entry `0x63c6e422` with the actual link, frame and incoming r0/r2/r3 verified. The provider immediately reaches an unqualified constructor at its first BL. Its body, later processing and the full selector returns remain outside scope.

The fixtures use aligned private records and independently compare the precise halfword access sites, the visited threshold prefix and the selected r1 against the numerical oracle. The corpus includes 182 distinct dimension pairs, with exact equality for all eight thresholds, neighboring dimension values where admitted, swapped axes and ordinary still-image sizes. Four packaged class pointer fixtures repeat the same corpus. These dimensions test the local arithmetic and do not imply a camera's supported output formats.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Python, Capstone, Unicorn and the corrected 58,144-function SQLite index. Both independent ILCE-6400 v2.00 original ORIL extractions must be 16,674,456 bytes at `0x635c6000` and match SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction yields 728 genuine original provider handoffs and 1,456 checked dimension reads. The matching receipt SHA-256 is `5d06edf8ca58914c79df8d626ac72b3e7902ae4c663cd3e093f49a383213ae0a`. Membership defaults to merged `75337506`. Both original images also passed with explicit refs `75337506 9dc48fa2`.

### verify.py

```python
"""Replay the two original resize-rotate size selectors to their common callee."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
SHARED,SCALAR,STOP=0x63c6e4d8,0x63c6f13c,0x63c6e422
OBJECT,INPUT,STACK=0x100000,0x200000,0x300000
SP=STACK+0x800
LIMITS=((0x400000,0x1d),(0x800000,0x26),(0x1200000,0x16),(0x2000000,0x1f),
        (0x2800000,0x37),(0x3000000,0x22),(0x4800000,0x2f),(0x5400000,0x3a))
CLASSES=((SHARED,0x644ea078),(SHARED,0x644ea0a0),(SHARED,0x644ea0c8),(SCALAR,0x644ea0f0))
CALL={SHARED:0x63c6e534,SCALAR:0x63c6f1a4}


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def replay(image,entry,table,width,height):
    assert 0<width<=65535 and 0<height<=65535 and 0<2*width*height<=LIMITS[-1][0]
    product=2*width*height
    which,selector=next((index,tag) for index,(ceiling,tag) in enumerate(LIMITS) if product<=ceiling)
    expected_checks=([0x63c6e4e6]+list(range(0x63c6e4f0,0x63c6e52e,10)) if entry==SHARED else
                     [0x63c6f156]+list(range(0x63c6f160,0x63c6f19e,10)))
    cmp_reg=a.UC_ARM_REG_R1 if entry==SHARED else a.UC_ARM_REG_R5
    stack_space=32 if entry==SHARED else 64
    read_sites=(0x63c6e4dc,0x63c6e4de) if entry==SHARED else (0x63c6f142,0x63c6f148)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {entry&~4095,STOP&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (OBJECT,INPUT):
        vm.mem_map(page,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(OBJECT,pack('<I',table))
    vm.mem_write(INPUT+4,pack('<HH',width,height))
    for reg,value in ((a.UC_ARM_REG_R0,OBJECT),(a.UC_ARM_REG_R1,INPUT),
                      (a.UC_ARM_REG_R2,0x430300),(a.UC_ARM_REG_R3,0x12345678),
                      (a.UC_ARM_REG_SP,SP),(a.UC_ARM_REG_LR,0x500001)):
        vm.reg_write(reg,value)
    observed,reads,handoffs=[],[],[]

    def code(m,pc,n,unused):
        if pc==STOP:
            handoffs.append(pc)
            m.emu_stop()
        else:
            assert entry<=pc<pc+n<=CALL[entry]+4,hex(pc)
            if pc in expected_checks:
                assert m.reg_read(cmp_reg)==product
                observed.append(pc)

    def memory(m,access,addr,n,value,unused):
        if access==u.UC_MEM_READ:
            reads.append((m.reg_read(a.UC_ARM_REG_PC),addr,n))
            assert reads[-1] in ((read_sites[0],INPUT+4,2),(read_sites[1],INPUT+6,2))
        else:
            assert SP-stack_space<=addr<addr+n<=SP

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=128)
    assert handoffs==[STOP]
    assert reads==[(pc,INPUT+4+2*i,2) for i,pc in enumerate(read_sites)]
    assert observed==expected_checks[:which+1] and len(observed)==which+1
    assert vm.reg_read(a.UC_ARM_REG_SP)==SP-stack_space
    assert vm.reg_read(a.UC_ARM_REG_LR)==CALL[entry]+5
    assert [vm.reg_read(reg) for reg in (a.UC_ARM_REG_R0,a.UC_ARM_REG_R1,
                                        a.UC_ARM_REG_R2,a.UC_ARM_REG_R3)]==[
        OBJECT,selector,0x430300,0x12345678]
    return selector


def main(path):
    image=stock(path)
    fixtures={(640,480),(1920,1080),(6000,4000),(5472,3648),(7680,4320)}
    for width in (2048,4096,6144,8192):
        for cap,_ in LIMITS:
            height=cap//(2*width)
            for d in (-1,0,1):
                if 0<height+d and 2*width*(height+d)<=LIMITS[-1][0]:
                    fixtures|={(width,height+d),(height+d,width)}
    for cap,_ in LIMITS:
        assert any(2*w*h==cap for w,h in fixtures)
    outputs=[]
    for entry,table in CLASSES:
        for width,height in sorted(fixtures):
            outputs.append((hex(entry),hex(table),width,height,replay(image,entry,table,width,height)))
    print(json.dumps(dict(sha256=SHA,unique_dimension_pairs=len(fixtures),handoffs=len(outputs),
                          width_height_reads=2*len(outputs),outputs=outputs),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Authenticate exact selector prologues and their four named table slots."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CALL,CLASSES,SCALAR,SHA,SHARED,STOP,stock

SIZES={SHARED:196,SCALAR:458}
TYPES=((0x6451fa8c,0x63ece100,b'23ModuleResizeRotateNoMem'),
       (0x6451fa98,0x63ece11a,b'18ModuleResizeRotate'),
       (0x6451faa4,0x63ece12f,b'23ModuleResizeRotateQuick'),
       (0x6451fab0,0x63ece149,b'24ModuleResizeRotateScalar'))
OFFSETS=(0x10,0x10,0x10,0x10)


def main(path,index,*refs):
    image=stock(path)
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn=next(thumb.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from('<I',image,pc-BASE)[0]

    for (entry,table),(typeinfo,name,label),offset in zip(CLASSES,TYPES,OFFSETS):
        assert (word(table-8),word(table-4),word(typeinfo+4))==(0,typeinfo,name)
        assert image[name-BASE:name-BASE+len(label)+1]==label+b'\0'
        assert word(table+offset)==entry|1
    assert image.count((SHARED|1).to_bytes(4,'little'))==3
    assert image.count((SCALAR|1).to_bytes(4,'little'))==1
    assert op(0x63c6e42e)==('bl','#0x636c8fec')
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        own=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,size in SIZES.items():
            assert own.get(entry,'9R')=='9R'
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(entry,)).fetchall()==[
                (size,'code','prologue')]
            assert db.execute('SELECT site_va FROM call_edge WHERE callee_va=?',(entry,)).fetchall()==[]
            assert op(CALL[entry])==('bl',f'#{STOP:#x}')
            assert db.execute('SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?',
                              (CALL[entry],)).fetchall()==[(entry,STOP,'bl')]
    refs=refs or ('75337506',)
    for ref in refs:
        for va in SIZES:
            matched=subprocess.run(['git','grep','-in',f'{va:x}',ref,'--','docs/avcam-map','docs/evidence'],
                                   text=True,capture_output=True)
            assert matched.returncode==1 and not matched.stdout and not matched.stderr
    print(json.dumps(dict(sha256=SHA,shard='S9R',entries={hex(k):v for k,v in SIZES.items()},
                          class_slots=[hex(table+offset) for (_,table),offset in zip(CLASSES,OFFSETS)],
                          refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
