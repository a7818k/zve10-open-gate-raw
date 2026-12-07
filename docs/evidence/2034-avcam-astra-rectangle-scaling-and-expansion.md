# E2034 — Astra rectangle scaling and centered expansion

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected first-party index assigns exact instruction entry `0x63b34304` (172 indexed bytes) to S2B. Original `0x63b3c4b6` calls it directly at `0x63b3c5cc`; E1998's Astra parent calls `0x63db2124` at `0x63b1e6bc`, and that original thunk branches directly to `0x63b34304`. E1998 credits the outer S2C owner and executes this geometry child as part of an interior window. This study checks the child's complete native return and exact incoming fields, with separate denominator ownership.

Incoming r0 points to ten little-endian halfwords in this order: output width and height, x and y result offsets, reference width and height, rectangle width and height, and rectangle x and y. A byte marker follows the halfwords. Incoming r1 points to the writable eight-byte result. The marker controls horizontal expansion. For a nonzero marker the working width is `floor(4w/3)` and the working x is `x − floor((working_width − w)/2)`. For a zero marker both remain unchanged. The original code applies the same expansion for the tested nonzero markers 1, 2 and 255. This is the local marker byte, independent from the parent mode that supplies it.

For each axis, the original child computes `gain = floor(1024 × output_extent / reference_extent)`. It scales the corresponding working width, height or coordinate v by `floor((v × gain + 512)/1024)`. The first four output stores follow the order width, height, y, x. The enclosing geometry routine then adds the independent result offsets to scaled x and y and rewrites those fields in order x then y. The result layout is four u16 values in width, height, x, y order. Native r0 retains the scaled y **before** its result offset is added. This is an observed return register value. No application-level numeric return meaning is assigned.

The admitted contract uses positive reference/output extents, an ordinary bounded rectangle, aligned and disjoint private buffers, and representable arithmetic and u16 values, including final offsets. On the expansion path the widened width fits the reference width, and the input x covers the recenter displacement. Boundary fixtures include widened width equal to reference width, recentered x equal to zero, odd dimensions, and Q10 half-step rounding. Zero denominators and operation after a diagnostic are outside the complete-return domain.

Six separate guard fixtures use positive geometry and reach the original call instruction before the reporter executes. Three exceed the reference width after expansion and stop at `0x63b34348` with the stock width format and the expanded and reference widths. Three have x below the recenter displacement and stop at `0x63b3436e` with the offset format and the displacement and original x. Each stop checks the working halfwords on the native stack and a pristine result page. Static instructions after the width report clamp the working width to the reference width if the reporter returns. After the offset report they reload x as the displacement, yielding a zero working x if the reporter returns. These continuations were not executed. There is no assumed report return.

Both stock extractions reproduced 296 complete returns, six exact guard stops and 1,776 exact ordered stores. The verifier checks all ordered data reads outside the private stack, native divide and scaling call operands, source and output pages with canaries, SP, r4–r11 and r0. It executes the original divider, copy and scaling helper with no replacement returns. Only `0x63b34304` is proposed as DECOMPILED because the two guarded positive cases end before reporter execution. No S2C parent, S9R arithmetic child, command, or tag receives credit.

Membership checked merged main `14eada64`, scored topic baseline `fe028e27`, and peer heads `d6f385ec` and `47baa644`. There is no exact prior function grade for the prologue in those revisions. Earlier references include the E1998 child use and a separate index note with no function credit.

## Reproduction

Place the two scripts together under `PACKET`. From the repository root use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. Optional trailing revisions add exact credit-ledger checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64
```

Twin receipt SHA-256 is `462448ca267cb625bc754741004b0440259e66328d4cbc26ceb3bb2f52b819e6`.

### verify.py

```python
"""Replay the complete Astra geometry child on prepared photographic rectangles."""
from hashlib import sha256
from itertools import chain, product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
GEOMETRY, SCALE=0x63b34304,0x63db212c
COPY, DIV=0x63ab8098,0x635d9da0
STACK, SOURCE, OUTPUT, RET=(0x10000000+i*4096 for i in range(4))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def run(image,start,stop,text,fixtures,regs,input_ranges,output_spans,guard=False):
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
        if pc in (GEOMETRY,SCALE,DIV):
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
    if guard:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-32
    else:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in REG[4:12]]==[0xcafe0000+i for i in range(4,12)]
    assert vm.mem_read(STACK,32)==b"\xa5"*32 and vm.mem_read(SP,32)==b"\xa5"*32
    return vm,calls,reads,writes


def verify(image):
    cases=[]
    nominal=product(
            (0,1,2,255),((640,480),(641,481),(1023,769)),((320,240),(640,480),(889,553)),
            ((3,1,0,0),(101,75,20,17),(200,101,65,11),(303,220,87,100)),((0,0),(13,43)))
    boundary=((marker,(640,480),(320,240),(w,75,(4*w//3-w)//2,17),(13,43))
              for marker,w in product((0,1,2,255),(479,480)))
    for marker,(rw,rh),(ow,oh),(w,h,x,y),(dx,dy) in chain(nominal,boundary):
        expanded=4*w//3 if marker else w
        corrected_x=x-(expanded-w)//2
        assert 0<=corrected_x and expanded<=rw and x+w<=rw and y+h<=rh
        record=pack("<10HB",ow,oh,dx,dy,rw,rh,w,h,x,y,marker)+b"\xa5"
        gx,gy=1024*ow//rw,1024*oh//rh
        a,b,c,d=((value*gain+512)//1024 for value,gain in
                 ((expanded,gx),(h,gy),(corrected_x,gx),(y,gy)))
        assert max(a,b,c+dx,d+dy)<=65535
        vm,calls,reads,writes=run(image,GEOMETRY,RET,
            ((GEOMETRY,0x63b343a4),(SCALE,0x63db2186),(COPY,0x63ab829c),(DIV,0x635da022)),
            [(SOURCE,record)],{0:SOURCE,1:OUTPUT},
            ((SOURCE,SOURCE+21),(OUTPUT+4,OUTPUT+8)),((OUTPUT,OUTPUT+8),))
        assert calls==[(GEOMETRY,SOURCE,OUTPUT)]+([(DIV,4*w,3)] if marker else [])+[
            (SCALE,SOURCE+8,SP-24,ow,oh),(DIV,1024*ow,rw),(DIV,1024*oh,rh)],calls
        expected_reads=[(SOURCE+off,n) for off,n in
                        [(8,2),(10,2),(12,4),(16,4),(20,1)]+([(8,2),(12,2)] if marker else [])+
                        [(0,2),(2,2),(8,2),(10,2),(4,2)]]
        expected_reads.extend(((OUTPUT+4,2),(SOURCE+6,2),(OUTPUT+6,2)))
        assert reads==expected_reads,(reads,expected_reads)
        assert writes==[(OUTPUT+off,2,value) for off,value in
                       ((0,a),(2,b),(6,d),(4,c),(4,c+dx),(6,d+dy))]
        assert vm.reg_read(REG[0])==d
        assert vm.mem_read(SOURCE,4096)==record+b"\xa5"*(4096-len(record))
        assert vm.mem_read(OUTPUT,4096)==pack("<4H",a,b,c+dx,d+dy)+b"\xa5"*(4096-8)
        cases.append([marker,rw,rh,ow,oh,w,h,x,y,dx,dy,d,reads,writes])
    guards=[]
    for width,reference,x in ((481,640,87),(500,640,100),(601,768,100),
                              (480,640,79),(479,640,78),(300,640,10)):
        expanded=4*width//3
        reference_guard=expanded>reference
        displacement=(expanded-width)//2
        assert reference_guard or x<displacement
        record=pack("<10HB",320,240,13,43,reference,480,width,75,x,17,1)+b"\xa5"
        stop=0x63b34348 if reference_guard else 0x63b3436e
        literal=0x63b343a8 if reference_guard else 0x63b343ac
        vm,calls,reads,writes=run(image,GEOMETRY,stop,
            ((GEOMETRY,0x63b343a4),(COPY,0x63ab829c),(DIV,0x635da022)),
            [(SOURCE,record)],{0:SOURCE,1:OUTPUT},((SOURCE,SOURCE+21),(literal,literal+4)),(),guard=True)
        fmt=0x63f754f0 if reference_guard else 0x63f75530
        expected=b"[IDT]: Input Parameter rc_target.width = %lu, rc_in.width = %lu" if reference_guard else (
            b"[IDT]: Input Parameter offset = %lu, rc_target.xofs = %lu")
        assert image[fmt-BASE:fmt-BASE+len(expected)+1]==expected+b"\0"
        values=(expanded,reference) if reference_guard else (displacement,x)
        assert tuple(vm.reg_read(reg) for reg in REG[:3])==(fmt,*values)
        assert unpack("<4H",vm.mem_read(SP-24,8))==(expanded,75,x,17)
        assert calls==[(GEOMETRY,SOURCE,OUTPUT),(DIV,4*width,3)]
        assert not writes and vm.mem_read(OUTPUT,4096)==b"\xa5"*4096
        assert vm.mem_read(SOURCE,4096)==record+b"\xa5"*(4096-len(record))
        guards.append([width,reference,x,stop,fmt,values,reads])
    return {"image_sha256":SHA,"native_returns":len(cases),"guard_stops":len(guards),
            "ordered_writes":sum(len(c[-1]) for c in cases),
            "case_sha256":sha256(json.dumps([cases,guards]).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check exact S2B ownership and original Astra scaling edges."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, GEOMETRY, SHA, stock

EDGES=((0x63b3c5cc,"bl",GEOMETRY),(0x63b1e6bc,"bl",0x63db2124),
       (0x63db2124,"b.w",GEOMETRY),(0x63b3438c,"bl",0x63db212c))


def check(image,index,refs):
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners[GEOMETRY]=="2B"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(GEOMETRY,)).fetchall()==[
            (172,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(GEOMETRY,)).fetchall()==[
            (0x63b3c5cc,0x63b3c4b6,"bl")]
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,op,target in EDGES:
        instruction,=cs.disasm(image[site-BASE:site-BASE+4],site)
        assert (instruction.mnemonic,instruction.op_str)==(op,f"#{target:#x}")
    for ref in refs:
        ledger=subprocess.check_output(["git","show",ref+":docs/avcam-map/leaf-functions.jsonl"],text=True)
        assert not any(int(json.loads(line)["va"],16)==GEOMETRY for line in ledger.splitlines())
        prior=subprocess.run(["git","grep","-il","63b34304",ref,"--","docs"],text=True,capture_output=True)
        assert prior.returncode in (0,1),prior.stderr
        assert {name.split(":",1)[1] for name in prior.stdout.splitlines()} <= {
            "docs/evidence/1998-avcam-astra-output-size-and-geometry-transfer.md",
            "docs/avcam-map/shards/S1C_memory_dma.json"}
    return {"image_sha256":SHA,"domain":"2B","va":hex(GEOMETRY),"indexed_bytes":172,
            "edges":[[hex(a),op,hex(b)] for a,op,b in EDGES],"refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
