# E2219 — AED result-converter square region clipping

The original `Camera::FC::aed::ResultConverter` table slot at `0x64502230` resolves to Thumb method `0x63d9abf6`. The original RTTI behind that table identifies the class. Original BL `0x63d9ac54` reaches exact 694-byte S9R entry `0x63b03350`.

The admitted window starts at `0x63b03488`, after an earlier virtual call. Replay supplies its own prepared private frame and does not execute that earlier call. The original window reads unsigned halfword width and height from frame +0xcc/+0xce. It sends four original tuples to the square calculator at `0x63d9a8d0`. Center record bases are frame +0x8c, +0x98, +0x38 and +0x44. The binary32 x and y values are at +4/+8 in each record. Output records begin at +0x24/+0x2c/+0x34/+0x3c in the private destination. The first two calls use the staged first diameter in r8 and the latter two use the separate diameter in r10.

For the admitted finite in-frame centers with positive small photo dimensions, let x and y be the centers truncated to integers and h = floor(d/2) for positive integer diameter d. The original result agrees with radius r = min(h, x, width−1−x, y, height−1−y). It saves four unsigned halfwords (x−r, y−r, size, size), with size equal to d when r = h and 2r otherwise. This preserves odd unclipped diameters. The native store order is width, x, y, height. It returns one exactly when size exceeds h. A diameter of zero yields a quiet zero with the destination rectangle unchanged.

The window stores the third result as a word at frame +0xc and as a byte at +0xdc before invoking the fourth calculation. The fourth result is in r0 when the replay stops at `0x63b034e2`, before subsequent use. Every fixture checks the four call argument tuples, complete frame and destination canaries, all ordered non-callee-stack writes and the restored local stack pointer. The corpus exercises 640×480, 257×113 and 32×20 frames, odd/even diameters, different pairs and two byte patterns. Each extraction yields 288 verified windows and 1,152 original calls. There are 384 quiet calls, 768 output records, 492 reduced sizes and 372 true statuses.

The two E2211/E2212 entries retain their existing grades. The original square calculator is not an exact function row in the fixed denominator and receives no separate credit. This packet supports one UNMAPPED → LOCATED change for the 694-byte owner. The earlier provider, later use and whole-owner return remain open.

## Reproduction

Save the scripts together under `PACKET`. Run from the repository root using Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched 58,144-row SQLite index. Both independent ILCE-6400 v2.00 ORIL extractions contain 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to `ed4af0c6`. Both extracts also pass with `ed4af0c6 726e4bd3` after the index. Both receipts have SHA-256 `e1f4dde58b8cb7fa13950c56ff4335ebb6e71a103dfad8935995ca659b701124`.

### verify.py

```python
"""Check native four-region clipping in the ResultConverter helper."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, START, STOP, BOX = 0x63b03350, 0x63b03488, 0x63b034e2, 0x63d9a8d0
FRAME, OUT = 0x17000000, 0x17001000
SP = FRAME + 0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CENTERS = (0x8c,0x98,0x38,0x44)
DESTINATIONS = (0x24,0x2c,0x34,0x3c)


def stock(path):
    assert __debug__
    image = Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def box(x, y, diameter, width, height):
    if not diameter:
        return None,0
    x,y = int(x),int(y)
    half = diameter//2
    radius = min(half,x,width-1-x,y,height-1-y)
    size = diameter if radius==half else 2*radius
    return (x-radius,y-radius,size,size),int(size>half)


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for va in (START,BOX):
        page=va&~4095
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (FRAME,OUT):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    calls,writes=[],[]

    def instruction(cpu,pc,size,_):
        assert START<=pc<pc+size<=STOP or BOX<=pc<pc+size<=0x63d9a992,hex(pc)
        if pc==BOX:
            calls.append(tuple(cpu.reg_read(REG[i]) for i in range(4))+
                         (int.from_bytes(cpu.mem_read(SP,4),"little"),))

    def write(cpu,kind,address,size,value,_):
        if SP-20<=address<address+size<=SP:
            return
        assert SP<=address<address+size<=SP+0xdd or OUT<=address<address+size<=OUT+0x44
        writes.append((address,size,value))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    counts=dict(windows=0,boxes=0,quiet=0,clipped=0,accepted=0)
    digest=sha256()
    for (width,height),(near_d,far_d),seed,shift in product(
        ((640,480),(257,113),(32,20)),
        ((0,0),(0,7),(6,0),(1,9),(8,5),(17,16)),
        (0xa1,0x47),range(8)):
        points=((0.25,0.5),(width-1.5,height-0.5),(1.75,height/2),
                (width/2,height-2.25),(width/2,height/2),(5.75,5.5),
                (width-2.125,3.75),(3.25,height-2.75))
        centers=tuple(points[(shift+delta)%len(points)] for delta in (0,1,3,5))
        frame=bytearray([seed])*4096
        out=bytearray([seed^0xff])*4096
        pack_into("<HH",frame,0x800+0xcc,width,height)
        for off,(x,y) in zip(CENTERS,centers):
            pack_into("<ff",frame,0x800+off+4,x,y)
        vm.mem_write(FRAME,bytes(frame))
        vm.mem_write(OUT,bytes(out))
        calls.clear()
        writes.clear()
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(REG[4],OUT)
        vm.reg_write(REG[8],near_d)
        vm.reg_write(REG[10],far_d)
        vm.emu_start(START|1,STOP,count=600)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        expected_calls,expected_writes,results=[],[],[]
        for i,(point, src, dst, diameter) in enumerate(zip(
                centers,CENTERS,DESTINATIONS,(near_d,near_d,far_d,far_d))):
            expected_calls.append((SP+src,diameter,width,height,OUT+dst))
            expected_writes.append((SP,4,OUT+dst))
            if i==3:
                expected_writes.extend(((SP+0xc,4,results[-1]),(SP+0xdc,1,results[-1])))
            expected,status=box(*point,diameter,width,height)
            if expected is None:
                counts["quiet"]+=1
            else:
                pack_into("<4H",out,dst,*expected)
                expected_writes.extend((OUT+dst+2*k,2,expected[k]) for k in (2,0,1,3))
                counts["boxes"]+=1
                counts["clipped"]+=diameter!=expected[2]
                counts["accepted"]+=status
            results.append(status)
        assert calls==expected_calls
        assert writes==expected_writes,(width,height,centers,near_d,far_d,writes,expected_writes)
        pack_into("<I",frame,0x800,OUT+DESTINATIONS[-1])
        pack_into("<I",frame,0x80c,results[-2])
        frame[0x8dc]=results[-2]
        assert vm.reg_read(REG[0])==results[-1]
        assert vm.mem_read(OUT,4096)==out
        assert vm.mem_read(SP,0x100)==frame[0x800:0x900]
        counts["windows"]+=1
        digest.update(frame[0x800:0x900]+out[0x24:0x44]+bytes(results))
    return dict(image_sha256=SHA,**counts,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate the stock ResultConverter method and exact rectangle owner."""
from pathlib import Path
from struct import unpack_from
import json
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BOX, ENTRY, SHA, START, STOP, stock


def check(path,index,refs):
    image=stock(path)
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    table, typeinfo, converter = 0x64502228,0x64561384,0x63d9abf6
    assert (word(table-8),word(table-4),word(table+8))==(0,typeinfo,converter|1)
    name=b"N6Camera2FC3aed15ResultConverterE\x00"
    name_va=word(typeinfo+4)
    assert image[name_va-BASE:name_va-BASE+len(name)]==name
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    edges=((0x63d9ac54,converter,ENTRY),)+tuple((va,ENTRY,BOX)
            for va in (0x63b0349e,0x63b034b4,0x63b034c4,0x63b034de))
    instructions={site:("bl",f"#{callee:#x}") for site,_,callee in edges}
    instructions.update({
        START:("ldrh.w","r6, [sp, #0xce]"),
        START+6:("ldrh.w","r7, [sp, #0xcc]"),
        STOP:("add","r1, sp, #0x68"),
        0x63b03486:("blx","r3"),
    })
    for va,expected in instructions.items():
        insn,=dc.disasm(image[va-BASE:va-BASE+4],va,1)
        assert (insn.mnemonic,insn.op_str)==expected,(hex(va),insn.mnemonic,insn.op_str)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert len(signals["functions"])==58144 and signals["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (694,"code","prologue")]
        assert not db.execute("select va from function where va=?",(BOX,)).fetchall()
        for site,caller,callee in edges:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[
                (caller,callee,"bl")]
        assert db.execute("select site_va from call_edge where callee_va=?",(ENTRY,)).fetchall()==[(0x63d9ac54,)]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in raw.splitlines())
        actual=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence","docs/map/sources",
                               "docs/avcam-map/shards"],capture_output=True)
        assert actual.returncode==1 and not actual.stdout and not actual.stderr
    print(json.dumps(dict(image_sha256=SHA,entry=hex(ENTRY),size=694,shard="S9R",refs=refs)))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("ed4af0c6",))
```
