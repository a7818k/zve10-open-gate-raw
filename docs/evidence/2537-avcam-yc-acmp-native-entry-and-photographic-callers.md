# E2537 — Native CalcAcmp entry and both photographic caller windows

[E2530](2530-avcam-yc-acmp-mode-and-calibration-bucket-selection.md) replayed the indexed body at `0x6399f51a` with the mode and record pointer already in r1 and r2. Its 39,600 cases per profile establish ordinary mode dispatch and destination fields at that boundary. The original source address and mode are established here by executing both incoming BL windows.

The two BLs at `0x6399fb92` and `0x6399feda` enter `0x6399f514`. The two original prefix instructions copy r1 into r2 and load the complete word at source +0x88 into r1. The first caller supplies destination r5+0x2a and source SP+4. The second supplies destination SP+0xde and source SP+0xc. The corrected index has one 510-byte key at the later prologue. There are no separate rows at the native entry or the two odd aliases.

The verifier starts six bytes before each BL and checks both live pointers, the exact mode load and all three arguments at the prologue. The numerical fixtures cover six ordinary modes, four profiles and five nibble selectors. Modes 1 and 2 use the staged tuning byte and the profile-specific halfword. Modes 3, 4 and 6 take the base-bank byte and halfword. In the enabled nibble route all five packed values are distinguished. Mode 5 retains the previous two bytes. Each original caller returns 120 times per extraction per observer profile. Hook-free controls check the exact six-byte destination and neighboring bytes, the restored caller SP and the saved registers. Registers at the indexed prologue and the mode load width are checked in the observed run.

This corrects native-entry provenance and adds zero dashboard credit. The broader E2530 matrix still starts at its documented indexed boundary. Full photographic context and physical calibration values are open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in acmp_callers; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `acmp_callers.py` | `74c1e193f7c745c66ee04ea03e572e7b80d9063a0fad530b93bf12d803ab0232` |

## acmp_callers.py

```python
"""Reproduce the two photographic entry windows and the original CalcAcmp input ABI."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from itertools import product
import json
import sqlite3
import struct
import sys
import capstone
import unicorn as u
from unicorn import arm_const as a
from index_identity import verify_index, IMAGE_SHA256

BASE, ENTRY, KEY = 0x635c6000, 0x6399f514, 0x6399f51a
SITES = (0x6399fb92, 0x6399feda)
TUNE, BANK, FLAGS = 0x644248a8, 0x64422748, 0x6449131d
BASEPAGE, STACK = 0x24000000, 0x24002800
R = [getattr(a, 'UC_ARM_REG_R'+str(n)) for n in range(13)]


def replay(raw, observed):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.mem_map(BASE,(len(raw)+4095)&~4095,5)
    vm.mem_write(BASE,raw)
    vm.mem_map(BASEPAGE,4096,3)
    vm.mem_map(STACK&~4095,4096,3)
    vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
    visited, reads = [], []
    outputs, counts = sha256(), Counter()
    nibble=(0xb2,0xa6,0x3f,0x17,0x8c)

    def visit(cpu,pc,size,_):
        assert (start <= pc < site+4 or ENTRY <= pc < 0x6399f6f0),hex(pc)
        if pc in (site,ENTRY,KEY):
            want = (dest,mode,src) if pc==KEY else (dest,src)
            assert tuple(cpu.reg_read(r) for r in R[:len(want)])==want
            visited.append(pc)
    def watch(cpu,kind,addr,size,value,_):
        if cpu.reg_read(a.UC_ARM_REG_PC)==ENTRY+2:
            reads.append((addr,size))

    if observed:
        vm.hook_add(u.UC_HOOK_CODE,visit)
        vm.hook_add(u.UC_HOOK_MEM_READ,watch,begin=STACK,end=STACK+0x200)
    vm.mem_write(FLAGS,bytes([1]))
    vm.mem_write(FLAGS+0x12,bytes(nibble))
    vm.mem_write(BANK+0x3f6,bytes([0xb4]))
    vm.mem_write(BANK+0x152,struct.pack('<H',0xe0f3))
    vm.mem_write(TUNE+0x1035,bytes([0x6a]))
    for profile in range(4):
        vm.mem_write(TUNE+0x10c0+profile*2,struct.pack('<H',0x8190+11*profile))
    for which,mode,profile,selector in product(range(2), range(1,7),range(4),range(5)):
        site=SITES[which]
        start=site-6
        src=STACK+(4,12)[which]
        dest=(BASEPAGE+0x2a,STACK+0xde)[which]
        initial=bytes([0xcd])*4096
        stack=bytearray(initial)
        src_off=src-(STACK&~4095)
        stack[src_off+0x79]=1
        stack[src_off+0x7c]=selector
        stack[src_off+0xa4]=profile
        struct.pack_into('<I',stack,src_off+0x2c,0)
        struct.pack_into('<I',stack,src_off+0x88,mode)
        vm.mem_write(BASEPAGE,initial)
        vm.mem_write(STACK&~4095,bytes(stack))
        saved=[0x11220000+13*i for i in range(4,12)]
        saved[1]=BASEPAGE
        for reg,val in zip(R[4:12],saved):
            vm.reg_write(reg,val)
        for reg in R[:4]:
            vm.reg_write(reg,0xdead0000)
        vm.reg_write(a.UC_ARM_REG_SP,STACK)
        vm.reg_write(a.UC_ARM_REG_LR,0x24007001)
        visited.clear()
        reads.clear()
        vm.emu_start(start|1,site+4,count=256)
        assert vm.reg_read(a.UC_ARM_REG_PC)==site+4 and vm.reg_read(a.UC_ARM_REG_SP)==STACK
        assert [vm.reg_read(r) for r in R[4:12]]==saved
        if observed:
            assert visited==[site,ENTRY,KEY] and reads==[(src+0x88,4)]
        table_mode=mode in (1,2,5)
        expected=bytearray([0xcd]*6)
        expected[0]=0x6a if table_mode else 0xb4
        struct.pack_into('<H',expected,2,(0x8190+11*profile) if table_mode else 0xe0f3)
        if mode!=5:
            expected[4:]=bytes([nibble[selector]&15,nibble[selector]>>4])
        outer=bytearray(initial)
        if which==0:
            outer[0x2a:0x30]=expected
        else:
            stack[0x8de:0x8e4]=expected
        assert vm.mem_read(BASEPAGE,4096)==outer
        actual=vm.mem_read(STACK&~4095,4096)
        assert actual[:0x780]==stack[:0x780] and actual[0x800:]==stack[0x800:]
        outputs.update(vm.mem_read(dest,6))
        counts[hex(site)]+=1
    return {'native_returns':dict(counts),'destination_digest':outputs.hexdigest()}


def verify(image,index):
    assert __debug__ and u.__version__=='2.1.4' and capstone.__version__=='5.0.7'
    raw=Path(image).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    db=sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True)
    with db:
        assert db.execute('select va,size from function where va in (?,?,?,?)',(ENTRY,ENTRY|1,KEY,KEY|1)).fetchall()==[(KEY,510)]
        assert db.execute('select site_va from call_edge where callee_va=? order by site_va',(ENTRY,)).fetchall()==[(x,) for x in SITES]
        assert not db.execute('select 1 from call_edge where callee_va=?',(KEY,)).fetchall()
    dec=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    ops=list(dec.disasm(raw[ENTRY-BASE:KEY-BASE],ENTRY))
    assert [(op.mnemonic,op.op_str) for op in ops]==[('mov','r2, r1'),('ldr.w','r1, [r1, #0x88]')]
    observed=replay(raw,True)
    assert observed==replay(raw,False)
    return dict(image=IMAGE_SHA256,index=logical,observed=observed,hook_free_matches=True)


if __name__=='__main__':
    print(json.dumps(verify(*sys.argv[1:]),sort_keys=True,indent=2))
```
