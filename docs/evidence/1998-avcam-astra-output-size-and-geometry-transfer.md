# E1998 — Astra output size and geometry transfer

Stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-row index assigns the unique 504-byte prologue `0x63b1e5f4` to S2C. Original BL `0x63b1f02a` in `0x63b1eee6` reaches it, and the indexed original strings identify the `FC/Misc/fc_prc_controller.cpp` source and `[Astra] CalcSdevOutSize` label. The replay does not execute the reporting code.

## Ordinary geometry calculation

The native interval `[0x63b1e660,0x63b1e6c0)` receives a prepared source pointer in r4 and output pointer in r5. It clears 22 stack bytes, then assembles ten little-endian halfwords and a marker byte from the private source:

| Descriptor field order | Source offsets |
| --- | --- |
| Output width, height | +0x1c, +0x1e |
| Offsets added to the result x, y | +0x18, +0x1a |
| Reference width, height | +0x20, +0x22 |
| Rectangle width, height | +0x14, +0x16 |
| Rectangle x, y | +0x10, +0x12 |
| Marker | Source word +0x0c equals exactly four |

At the original BL `0x63b1e6bc`, the Thumb entry `0x63db2124` branches to original geometry helper `0x63b34304`. For the admitted positive dimensions, a set marker changes width w to `floor(4w/3)` and subtracts half the increase, rounded down, from x. The prepared reference width bounds the expanded rectangle, and original x is at least that displacement. Both reference dimensions are nonzero. Other marker values preserve width and x. The original `0x63db212c` then applies a separate Q10 ratio to each axis. For each axis, `g = floor(1024 × output_extent / reference_extent)`; it transforms each width, height or coordinate v by `floor((v × g + 512)/1024)`. The parent geometry helper adds the two descriptor offsets to the computed coordinates and stores the low halfwords. All tested scaling products and high results are representable in the admitted domain. The replay verifies the exact descriptor, nested helper and divide operands and six ordered output writes. Its stop precedes the next pipeline preparation.

## Separate successful result transfer

A second interval `[0x63b1e76c,0x63b1e7c0)` starts with a staged successful result (r7=0). It copies four halfwords at SP+0x44 to output+0, two source halfwords at r4+0 to output+8, and two at SP+0x4c to output+0x0c. The first two halfwords and next three words at SP+0x34 populate output+0x10 through +0x1f. The marker at SP+0x30 goes to output+0x25. The replay checks all 14 ordered stores, the unchanged intervening bytes, and r0=1 at the exclusive stop before the enclosing epilogue. The original producer of the successful working record remains outside this replay. These independent staged windows establish LOCATED for the enclosing function. No child or tag is added to the score.

## Page review

The existing S2C primary Ydet window `0xf3015000` is already DECOMPILED. The mirrored window `0xf3115000` has recognizable original window attribution and retains LOCATED in this review. The other S2C candidates lack a verified normal color or exposure parameter contract, and available S2B notes primarily classify table destinations or sensor readout blocks. This review found no three-to-ten-page cohort meeting the page promotion standard within scope. Neither verifier opens or maps a device page.

## Reproduction

Run from the repository root with pinned main `e888e0ba`. Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party index with xrefs. Set `PACKET` to the directory containing both scripts. E9105 concerns a different build's size path. The audited #405 and #411 heads carry no prior grade for this exact ILCE-6400 owner. E1966 lists it only as a caller of a separately scored leaf.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The independent stock extractions produced matching receipts for 120 geometry windows and 32 result-transfer windows. SHA-256 is `a229a32f73d0bb067b5cba7d7c0ca808db1b4187df443571248d94db6991a8eb`. The one LOCATED result adds 0.25 function maturity units (approximately 0.000129 overall percentage points).

### verify.py

```python
"""Replay two ordinary geometry windows of the original Astra size routine."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER, STAGE, STAGE_END, WRITEBACK, END=0x63b1e5f4,0x63b1e660,0x63b1e6c0,0x63b1e76c,0x63b1e7c0
TRAMP, GEOMETRY, SCALE=0x63db2124,0x63b34304,0x63db212c
ZERO, COPY, DIV=0x63ab877c,0x63ab8098,0x635d9da0
STACK, SOURCE, OUTPUT, RET=(0x10000000+i*4096 for i in range(4))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def run(image,start,stop,text,fixtures,regs,input_ranges,output_spans):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in {a&~4095 for a,_ in text}|{RET}:
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        if p!=RET:
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (STACK,SOURCE,OUTPUT):
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p!=SOURCE else 0))
        vm.mem_write(p,b"\xa5"*4096)
    for a,data in fixtures:
        vm.mem_write(a,data)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,regs.get(i,0xcafe0000+i))
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    calls,writes,reads=[],[],[]
    def execute(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in text),hex(pc)
        if pc in (TRAMP,GEOMETRY,SCALE,DIV):
            n=2 if pc==DIV else 4 if pc==SCALE else 2
            calls.append((pc,*(vm.reg_read(reg) for reg in REG[:n])))
    def access(_,kind,a,n,value,__):
        if SP-160<=a<a+n<=SP+0x50:
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=a<a+n<=hi for lo,hi in input_ranges),hex(a)
            reads.append((a,n))
        else:
            assert any(lo<=a<a+n<=hi for lo,hi in output_spans),hex(a)
            writes.append((a,n,value&((1<<(8*n))-1)))
    vm.hook_add(u.UC_HOOK_CODE,execute)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(start|1,stop,count=1200)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm,calls,reads,writes


def stage(image):
    digest=sha256()
    cases=0
    for mode,(rw,rh),(ow,oh),(w,h,x,y),(dx,dy) in product(
            (0,3,4,5,0x104),((641,481),(1023,769)),((320,240),(640,480)),
            ((100,75,20,17),(200,101,65,11),(303,220,87,100)),((0,0),(13,43))):
        source=bytearray(0x24)
        source[0xc:0x10]=pack("<I",mode)
        source[0x10:0x24]=pack("<10H",x,y,w,h,dx,dy,ow,oh,rw,rh)
        record=pack("<10HB",ow,oh,dx,dy,rw,rh,w,h,x,y,int(mode==4))+bytes(1)
        xx,ww=x,w
        divisions=[]
        if mode==4:
            ww=4*w//3
            xx=x-(ww-w)//2
            assert xx>=0 and ww<=rw
            divisions.append((DIV,4*w,3))
        divisions.extend(((DIV,1024*ow,rw),(DIV,1024*oh,rh)))
        gx,gy=(1024*ow)//rw,(1024*oh)//rh
        expected=tuple((a*b+512)//1024 for a,b in ((ww,gx),(h,gy),(xx,gx),(y,gy)))
        a,b,c,d=expected
        vm,calls,reads,writes=run(image,STAGE,STAGE_END,
            ((STAGE,STAGE_END),(ZERO,0x63ab8898),(COPY,0x63ab829c),(TRAMP,TRAMP+4),
             (GEOMETRY,0x63b343a4),(SCALE,0x63db2186),(DIV,0x635da022)),
            [(SOURCE,bytes(source))],{4:SOURCE,5:OUTPUT},
            ((SOURCE+0xc,SOURCE+0x24),(OUTPUT+4,OUTPUT+8)),((OUTPUT,OUTPUT+8),))
        assert calls==[(TRAMP,SP+0x1c,OUTPUT),(GEOMETRY,SP+0x1c,OUTPUT)]+(
            divisions[:1] if mode==4 else [])+[(SCALE,SP+0x24,SP-32+8,ow,oh)]+divisions[-2:],calls
        assert reads==[(SOURCE+offset,2) for offset in (0x1c,0x1e,0x18,0x1a,0x20,0x22,
                                                          0x14,0x16,0x10,0x12)]+[(SOURCE+0xc,4),(OUTPUT+4,2),(OUTPUT+6,2)]
        assert writes==[(OUTPUT+off,2,value&65535) for off,value in
                         ((0,a),(2,b),(6,d),(4,c),(4,c+dx),(6,d+dy))]
        assert bytes(vm.mem_read(SP+0x1c,22))==record
        assert bytes(vm.mem_read(OUTPUT,16))==pack("<4H",a,b,(c+dx)&65535,(d+dy)&65535)+b"\xa5"*8
        digest.update(record+bytes(vm.mem_read(OUTPUT,8)))
        cases+=1
    return {"windows":cases,"outcome_sha256":digest.hexdigest()}


def writeback(image):
    digest=sha256()
    for i in range(32):
        pairs=[(i*17+193*j)&65535 for j in range(10)]
        more=[0x12345678+123*i*j for j in range(1,4)]
        marker=i&1
        vm,calls,reads,writes=run(image,WRITEBACK,END,((WRITEBACK,END),),
            [(SOURCE,pack("<2H",*pairs[4:6])),(SP+0x44,pack("<6H",*pairs[:4],*pairs[6:8])),
             (SP+0x34,pack("<2H3I",*pairs[8:],*more)),(SP+0x30,bytes([marker]))],
            {4:SOURCE,5:OUTPUT,7:0},((SOURCE,SOURCE+4),),((OUTPUT,OUTPUT+0x26),))
        order=[(2*n,2,value) for n,value in enumerate(pairs[:6])]
        order += [(0x10,2,pairs[8]),(0x12,2,pairs[9])]
        order += [(0x14+4*n,4,value) for n,value in enumerate(more)]
        order += [(0xc,2,pairs[6]),(0xe,2,pairs[7]),(0x25,1,marker)]
        assert not calls and reads==[(SOURCE,2),(SOURCE+2,2)]
        assert writes==[(OUTPUT+a,n,v) for a,n,v in order]
        result=bytearray(b"\xa5"*48)
        for off,n,val in order:
            result[off:off+n]=val.to_bytes(n,"little")
        assert bytes(vm.mem_read(OUTPUT,48))==result and vm.reg_read(REG[0])==1
        digest.update(result)
    return {"windows":32,"outcome_sha256":digest.hexdigest()}


if __name__=="__main__":
    image=stock(sys.argv[1])
    print(json.dumps(dict(image_sha256=SHA,geometry=stage(image),writeback=writeback(image)),indent=2))
```

### membership.py

```python
"""Check the stock S2C geometry entry and original numerical call chain."""
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, GEOMETRY, OWNER, SCALE, SHA, TRAMP, stock

BASELINE="e888e0ba2c6518e03c553de5609eacd8c0721d2c"
SIZE=504
EDGES=((0x63b1f02a,0x63b1eee6,OWNER),(0x63b1e6bc,OWNER,TRAMP),
       (0x63b3438c,GEOMETRY,SCALE))
LABELS={0x63f72608:b"FC/Misc/fc_prc_controller.cpp",
        0x63f72cdf:b"[Astra] CalcSdevOutSize = %d, %d"}


def main():
    path,index,*ledgers=sys.argv[1:]
    image=stock(path)
    db=sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True)
    signals=avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58_144
    owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    assert owners[OWNER]=="2C"
    assert db.execute("select size,region,origins from function where va=?",(OWNER,)).fetchall()==[
        (SIZE,"code","prologue")]
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,caller,target in EDGES:
        assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,caller,target)).fetchall()==[("bl",)]
        ins,=d.disasm(image[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,int(ins.op_str[1:],0))==("bl",target)
    jump,=d.disasm(image[TRAMP-BASE:TRAMP-BASE+4],TRAMP)
    assert (jump.mnemonic,int(jump.op_str[1:],0))==("b.w",GEOMETRY)
    for va,label in LABELS.items():
        assert db.execute("select 1 from string_ref where function_va=? and string_va=?",(OWNER,va)).fetchall()==[(1,)]
        assert image[va-BASE:].split(b"\0",1)[0]==label

    terms=f"{OWNER:08x}|{OWNER}"
    exact=re.compile(fr"(?<![0-9a-f])(?:0x)?{OWNER:08x}(?![0-9a-f])|(?<![0-9]){OWNER}(?![0-9])",re.I)
    prior=subprocess.run(["git","grep","-inE",terms,BASELINE,"--","docs/evidence","docs/avcam-map"],
                         capture_output=True,text=True)
    assert prior.returncode in (0,1),prior.stderr
    context=[]
    for line in prior.stdout.splitlines():
        _,name,_,value=line.split(":",3)
        if not exact.search(value):
            continue
        if name=="docs/avcam-map/leaf-functions.jsonl":
            row=json.loads(value)
            assert int(row["va"],16)!=OWNER
            assert int(row["entry_witness"]["caller"],16)==OWNER
        else:
            raise AssertionError(line)
        context.append(name)
    for ledger in ledgers:
        assert not exact.search(Path(ledger).read_text()),ledger
    print(json.dumps(dict(image_sha256=SHA,denominator=58144,entry=hex(OWNER),indexed_size=SIZE,
        shard="2C",direct_edges=[[hex(v) for v in edge] for edge in EDGES],tail=[hex(TRAMP),hex(GEOMETRY)],
        label_addresses=[hex(va) for va in LABELS],baseline=BASELINE,prior_context=context,
        optional_ledgers=len(ledgers)),indent=2))


if __name__=="__main__":
    main()
```
