# E1959 — Two YC coefficient request producers

Stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E1956 in PR #398 covers the 5×3 surface at `0x6397fd3c`. The two original callers stage the following distinct records for that surface.

| Exact S9R entry | Indexed bytes | Verified native interval | Outgoing surface call | Grade |
| --- | ---: | --- | --- | --- |
| `0x6398047a` | 362 | `[0x6398051c,0x6398057c)` | `0x6398057c` | LOCATED |
| `0x639809f8` | 2,844 | `[0x63980c68,0x63980cb0)` | `0x63980cb0` | LOCATED |

Both producers use the original five-knot selector `0x6397fc54` and three-knot selector `0x6397fc90`. Their separate original literal loads resolve the same stock pointer slot `0x645a57f8`, which holds `0x644226c8`. The first axis reads five u8 knots at record+0x50. The second reads three u16 knots at +0x56. For nondecreasing knots and the tested nonnegative coordinates, each returns the last index whose knot is at most the coordinate, or zero when the coordinate is below the first knot. Ties against repeated knots select the last matching index. The oracle uses independent upper-bound search. All knot fields are zero in the packaged image. The replay includes those actual bytes and two additional private knot sets, one strictly increasing and one with ties. Both selectors execute through their own native returns. Neither selector has an exact denominator row.

The `0x6398047a` interval stages r5 as the prepared source, r7 as the small metadata record and r4 as a separate two-byte destination within an output record. The source halfwords +0x14 and +0x0e supply x and y. At live SP+0x0c the producer writes ten bytes in the order `u16 x, u16 y, u8 x_index, u8 y_index, four source bytes from +0xac`. In the same interval, a source word equal to 5 selects the metadata bytes +0x57/+0x58 for output+8/+9. Other tested words select +0x64/+0x65. The replay distinguishes 4, 5 and 6.

The `0x639809f8` interval loads the two prepared coordinates from live SP+0x2c/+0x34 and writes the same ten-byte request layout at SP+0xbc. It writes four ones after the two indices. The interval also preserves incoming r0/r1 at SP+0x80/+0x84, saves the incoming r3 and one prepared byte to local stack slots and reads the separate r5+0x64 byte into r11. These are observations about the local interval. The earlier coordinate producers and surrounding caller behavior remain outside the grade.

Both runs stop at the original surface BL with r0 pointing at the complete request. The coefficient surface itself and subsequent output use remain outside this packet. The two partial replays support LOCATED only for their containing functions and leave E1956's existing surface grade intact.

## Reproduction

Run from the repository root with pinned main `21ac1d48` in history. Use Python, Unicorn 2.1.4 and Capstone 5.0.7. Set `PACKET` to the directory containing both scripts. Membership uses the corrected 58,144-row first-party index and accepts optional local address-ledger paths after the index. The audited #398 head cites the proposed owners only as existing surface callers. It is optional for reproduction.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Both stock extractions produced identical receipts across 852 first-producer windows and 284 second-producer windows. SHA-256 is `ab91a9707a5d3407088e1ba0b3d3ac5deb9a57bc3ebc3367d99efaee094af783`. The verifier checks the exact stops, both selector inputs, read and write bounds, ordered stores, complete outgoing bytes and surrounding sentinels. Membership independently verifies six original direct BLs and both literal calculations.

### verify.py

```python
"""Replay the two original YC coefficient-surface request producers."""
from bisect import bisect_right
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SLOT, CAL = 0x645a57f8, 0x644226c8
AXES = (0x6397fc54, 0x6397fc90)
WINDOWS = ((0x6398051c,0x6398057c), (0x63980c68,0x63980cb0))
RET,STACK,A,B,OUT = (0x10000000+i*4096 for i in range(5))
SP = STACK+0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    if not __debug__:
        raise RuntimeError("Run the verifier with assertions enabled")
    image = Path(path).read_bytes()
    assert len(image)==SIZE and sha256(image).hexdigest()==SHA
    return image


def run(image, index, x, y, first, second, selector, salt, staged):
    entry,stop=WINDOWS[index]
    code=((entry,stop),(AXES[0],0x6397fc86),(AXES[1],0x6397fcc4))
    original=((0x6397fc88,0x6397fc90),(0x6397fcc4,0x6397fccc),(SLOT,SLOT+4))
    def get_original(lo,hi):
        return image[lo-BASE:hi-BASE]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    text={a&~4095 for a,_ in code}
    for page in text|{SLOT&~4095,CAL&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in text else 0))
        vm.mem_write(page,get_original(page,page+4096))
    for page in (STACK,A,B,OUT):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (STACK,OUT) else 0))
        vm.mem_write(page,b"\xa5"*4096)
    if staged:
        vm.mem_write(CAL+0x50,bytes(first))
        vm.mem_write(CAL+0x56,pack("<3H",*second))
    else:
        assert bytes(vm.mem_read(CAL+0x50,5))==bytes(first)
        assert unpack("<3H",vm.mem_read(CAL+0x56,6))==second
    for i,r in enumerate(REG):
        vm.reg_write(r,0xcafe0000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    field_bytes=bytes(((salt+37)*t)&255 for t in (17,19,23,29))
    if index==0:
        vm.reg_write(REG[4],OUT)
        vm.reg_write(REG[5],A)
        vm.reg_write(REG[7],B)
        for addr,value in [(A,pack("<I",selector)),(A+0xe,pack("<H",y)),
                           (A+0x14,pack("<H",x)),(A+0xac,field_bytes),
                           (B+0x57,b"\x80\x7f"),(B+0x64,b"\xff\x01")]:
            vm.mem_write(addr,value)
        reads_ok=((A,A+4),(A+0xe,A+0x10),(A+0x14,A+0x16),(A+0xac,A+0xb0),
                  (B+0x57,B+0x59),(B+0x64,B+0x66))
        writes_ok=((OUT+8,OUT+10),(SP+0xc,SP+0x16))
    else:
        vm.reg_write(REG[4],A)
        vm.reg_write(REG[5],B)
        vm.reg_write(REG[0],0xf1102345)
        vm.reg_write(REG[1],0x3200abcd)
        vm.mem_write(A+0x7d7,b"\xf3")
        vm.mem_write(B+0x64,b"\x81")
        vm.mem_write(SP+0x2c,pack("<I",x))
        vm.mem_write(SP+0x34,pack("<I",y))
        reads_ok=((A+0x7d7,A+0x7d8),(B+0x64,B+0x65),(SP+0x2c,SP+0x30),(SP+0x34,SP+0x38))
        writes_ok=((SP+0x20,SP+0x24),(SP+0x30,SP+0x34),(SP+0x80,SP+0x88),(SP+0xbc,SP+0xc6))
    calls,reads,writes=[],[],[]
    def instructions(machine,address,size,_):
        assert any(lo<=address<address+size<=hi for lo,hi in code),hex(address)
        if address in AXES:
            calls.append((address,vm.reg_read(REG[0])))
    def memory(machine,kind,address,size,value,_):
        if kind==u.UC_MEM_READ:
            allowed=reads_ok+original+((CAL+0x50,CAL+0x55),(CAL+0x56,CAL+0x5c))
            seen=reads
        else:
            allowed=writes_ok
            seen=writes
        assert any(lo<=address<address+size<=hi for lo,hi in allowed),(hex(address),size)
        seen.append((address,size))
    vm.hook_add(u.UC_HOOK_CODE,instructions)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,stop,count=200)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert calls==[(AXES[0],x),(AXES[1],y)]
    assert reads.count((SLOT,4))==2
    i=max(0,bisect_right(first,x)-1)
    j=max(0,bisect_right(second,y)-1)
    offset=0xc if index==0 else 0xbc
    tail=field_bytes if index==0 else b"\x01"*4
    request=pack("<HHBB",x,y,i,j)+tail
    assert vm.reg_read(REG[0])==SP+offset
    assert bytes(vm.mem_read(SP+offset,10))==request
    if index==0:
        assert writes==[(OUT+9,1),(OUT+8,1),(SP+0xc,2),(SP+0xe,2)]+[(SP+p,1) for p in range(0x10,0x16)]
        result=b"\x80\x7f" if selector==5 else b"\xff\x01"
        assert bytes(vm.mem_read(OUT,12))==b"\xa5"*8+result+b"\xa5"*2
    else:
        assert writes==[(SP+0x20,4),(SP+0x30,4),(SP+0xbc,2),(SP+0xbe,2),
                        (SP+0x80,4),(SP+0x84,4),(SP+0xc0,1)]+[(SP+p,1) for p in (0xc2,0xc3,0xc4,0xc5,0xc1)]
        assert bytes(vm.mem_read(SP+0x80,8))==pack("<2I",0xf1102345,0x3200abcd)
        assert bytes(vm.mem_read(SP+0x30,4))==pack("<I",0xf3)
        assert vm.reg_read(REG[11])==0x81
    assert bytes(vm.mem_read(SP+offset-1,12))==b"\xa5"+request+b"\xa5"
    return request


def test(image):
    assert unpack("<I",image[SLOT-BASE:SLOT-BASE+4])==(CAL,)
    result=[]
    for idx in range(2):
        digest=sha256()
        count=0
        knot_sets=(((0,0,0,0,0),(0,0,0),False),
                   ((8,16,24,32,40),(12,224,512),True),
                   ((8,8,24,24,40),(12,12,512),True))
        for first,second,staged in knot_sets:
            xs=sorted({0,255}|{x+d for x in first for d in (-1,0,1) if x+d>=0})
            ys=sorted({0,1024}|{y+d for y in second for d in (-1,0,1) if y+d>=0})
            for x,y,selector in product(xs,ys,(4,5,6) if idx==0 else (0,)):
                digest.update(run(image,idx,x,y,first,second,selector,count,staged))
                count+=1
        result.append({"staged_windows":count,"request_sha256":digest.hexdigest()})
    return {"image_sha256":SHA,"producer_windows":result}


if __name__=="__main__":
    print(json.dumps(test(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify original request producer ownership and the shared knot table."""
import json
from pathlib import Path
import re
import sqlite3
from struct import unpack
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import AXES, BASE, CAL, SHA, SLOT, stock

ROWS={0x6398047a:362,0x639809f8:2844}
BASELINE="21ac1d48ad4e272deff008008519baac4bfffb00"
EDGES=(
    (0x63980548,0x6398047a,AXES[0]),
    (0x63980552,0x6398047a,AXES[1]),
    (0x6398057c,0x6398047a,0x6397fd3c),
    (0x63980c8a,0x639809f8,AXES[0]),
    (0x63980c94,0x639809f8,AXES[1]),
    (0x63980cb0,0x639809f8,0x6397fd3c),
)
LITERALS=((AXES[0],0x6397fc88),(AXES[1],0x6397fcc4))


def main():
    image,index,*ledgers=sys.argv[1:]
    image=stock(image)
    db=sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True)
    signals=avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58_144
    owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    for addr,size in ROWS.items():
        assert owners.get(addr,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(addr,)).fetchall()==[
            (size,"code","prologue")]
        assert all(addr <= site < addr+size for site,caller,_ in EDGES if caller==addr)
    for addr in AXES:
        assert db.execute("select 1 from function where va=?",(addr,)).fetchall()==[]
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,caller,target in EDGES:
        assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,caller,target)).fetchall()==[("bl",)]
        ins,=d.disasm(image[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,int(ins.op_str[1:],0))==("bl",target)
    for addr,pool in LITERALS:
        instructions=list(d.disasm(image[addr-BASE:addr-BASE+6],addr))
        assert [(ins.mnemonic,ins.op_str) for ins in instructions]==[
            ("ldr","r3, [pc, #0x30]"),("ldr","r2, [pc, #0x34]"),("add","r3, pc")]
        assert ((addr+4)&~3)+0x30==pool and ((addr+6)&~3)+0x34==pool+4
        assert addr+8+sum(unpack("<II",image[pool-BASE:pool-BASE+8]))==SLOT
    assert unpack("<I",image[SLOT-BASE:SLOT-BASE+4])==(CAL,)

    candidates="|".join(item for va in ROWS for item in (f"{va:08x}",str(va)))
    exact=re.compile("|".join(fr"(?<![0-9a-f])(?:0x)?{va:08x}(?![0-9a-f])|(?<![0-9]){va}(?![0-9])"
                              for va in ROWS),re.I)
    prior=subprocess.run(["git","grep","-inE",candidates,BASELINE,"--","docs/evidence","docs/avcam-map"],
                         capture_output=True,text=True)
    assert prior.returncode in (0,1),prior.stderr
    assert all(not exact.search(line.split(":",3)[3]) for line in prior.stdout.splitlines())
    for path in ledgers:
        assert not exact.search(Path(path).read_text()),path
    print(json.dumps(dict(image_sha256=SHA,denominator=58144,shard="9R",
        rows={hex(va):size for va,size in ROWS.items()},baseline=BASELINE,
        verified_bl_edges=[[hex(x) for x in edge] for edge in EDGES],
        knot_slot=hex(SLOT),knot_record=hex(CAL),optional_ledgers=len(ledgers)),indent=2))


if __name__=="__main__":
    main()
```
