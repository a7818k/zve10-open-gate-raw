# E2235 — Astra geometry preparation and size selection

Direct replay verifies the original 544-byte S9R preparation routine at `0x63767ca8` on the stock ILCE-6400 v2.00 ORIL. Its SHA-256 is `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, with 16,674,456 bytes mapped at `0x635c6000`. Five exact indexed BLs call the routine. The call at `0x63b1e6ec` is part of the independently established E2231 Astra route. At that call the target width is fixed at 640 and target height comes from the outer routine's original preset switch. E2235 varies both target dimensions independently and measures both output records and the original callee's return.

## Direct record contract

The first three register arguments point to the four-halfword working rectangle, the two-halfword canvas and the independent two-halfword target. The caller passes the preparation selector and precision variant as separate 32-bit stack arguments, followed by pointers to the eight-byte aligned rectangle and sixteen-byte options record. The fourth register argument and first stack pointer are unused on the exercised selector 0, 1 and 3 paths. The two destination records and all inputs are disjoint.

The original code copies the rectangle and checks that the paired lane sums fit within the canvas. For the ordinary dimensions tested here the target width is a positive multiple of eight and both target fields pass the original range checks. The stock alignment table selects horizontal pitch two when the unsigned variant is 0 or 1 and pitch four when it is 2 or 3. Vertical pitch is always two. Within each axis, the code rounds the second lane up to the pitch and rounds the previous pair sum minus that new second lane down to the pitch for the first lane. The destination retains native lane order, horizontal first, vertical first, horizontal second, vertical second.

The capacity compared to the target is the first aligned lane on each axis for pitch two. For pitch four the horizontal capacity becomes `floor((first - 4)/2)` and the vertical calculation is unchanged. Success requires horizontal capacity at least the target width and vertical capacity strictly greater than the target height. If the capacity is below twice the target on a given axis, the original code sets that axis's marker to one and chooses target width or target height plus one respectively. Otherwise the chosen axis extent is double the target and the marker is zero. The options layout is two little-endian halfword extents, a 32-bit mode word of 0 or 2, then separate 32-bit horizontal and vertical markers. The local no-fit return is one and the routine updates only the mode word in that case. Success returns zero and produces both records. Each running test checks byte canaries, ordered writes, the original return PC, restored SP and preserved registers.

## Coverage and grade

Each stock extraction reproduces 3,456 original returns and 3,456 second-pass returns without memory callbacks. The target pairs are 16×22, 160×120, 648×428 and 912×671. The sampled ordinary records include exactly aligned and rounded second lanes, horizontal and vertical single and double threshold neighborhoods, and both alignment modes. The four success-marker combinations occur 384, 384, 576 and 576 times in order `00/01/10/11`. There are 1,536 native no-fit returns on positive rectangles that fit their canvas. The replay stays within local CPU arithmetic and record copies. Selector two takes a different preparation path whose runtime calibration is outside this replay. The sampled records are too narrow for a whole-function specification.

This evidence advances only the independently indexed S9R `0x63767ca8` row from UNMAPPED to DECOMPILED. E1966 credited the distinct `0x63cd2992` leaf and cited this routine only as a caller. E2228 and E2231 credit different original entries. The alignment and size helpers lack exact index rows and receive no separate credit.

## Reproduction

Save both Python fences as `verify.py` and `membership.py` in one directory. Run from the repository root with Python assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 (distribution 5.0.9) and the corrected 58,144-row SQLite index. Use two separate stock extractions. The membership script accepts optional prior Git revisions and otherwise checks `d58ac1d1` and `fa55eeeb`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Matching receipt SHA-256 `ed8d3d909a8bc9e729a3be15f10f0b60154bacf614adb76fd781840f63998e10`.

### verify.py

```python
"""Replay stock Astra geometry preparation in its local copy modes."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, ALIGN, SIZE, TABLE = 0x63767ca8, 0x637676c0, 0x63cd27a0, 0x63e05de0
COPY = 0x63ab8098
STACK, SOURCE, OUTPUT, RETURN = (0x10000000+i*4096 for i in range(4))
SP = STACK+0x800
RECT, CANVAS, TARGET = SOURCE, SOURCE+0x20, SOURCE+0x40
RESULT, OPTIONS = OUTPUT, OUTPUT+0x20
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,0x63767cd2),(0x63767ce6,0x63767cec),(0x63767db4,0x63767e18),
        (0x63767e24,0x63767e74),(0x63767e78,0x63767ec0),
        (ALIGN,0x6376770c),(SIZE,0x63cd27b8),(COPY,0x63ab829c))
ROM = ((0x6376770c,0x63767710),(TABLE+8,TABLE+24))


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def oracle(rect, target, variant):
    a,b,c,d = rect
    tw,th = target
    pitch = 4 if variant > 1 else 2
    c_next = (c+pitch-1)//pitch*pitch
    d_next = (d+1)//2*2
    a_next = (a+c-c_next)//pitch*pitch
    b_next = (b+d-d_next)//2*2
    bounds = (a_next if pitch==2 else (a_next-4)//2,b_next)
    align_mode = 0 if pitch==2 else 2
    if bounds[0] < tw or bounds[1] <= th:
        return 1,(None,align_mode,None,None,None),None,bounds
    flags = tuple(int(bound<2*extent) for bound,extent in zip(bounds,target))
    chosen = (tw if flags[0] else 2*tw, th+1 if flags[1] else 2*th)
    return 0,(*chosen,align_mode,*flags),(a_next,b_next,c_next,d_next),bounds


def native(image, rect, canvas, target, selector, variant, expected, memory_hooks):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {a for lo,hi in (*CODE,*ROM) for a in range(lo&~4095,(hi+4095)&~4095,4096)}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,SOURCE,OUTPUT):
        prot = u.UC_PROT_READ | (u.UC_PROT_WRITE if page!=SOURCE else 0)
        vm.mem_map(page,4096,prot)
        vm.mem_write(page,b"\xa5"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    for ptr,fmt,fields in ((RECT,"<4H",rect),(CANVAS,"<2H",canvas),(TARGET,"<2H",target)):
        vm.mem_write(ptr,pack(fmt,*fields))
    vm.mem_write(SP,pack("<5I",SOURCE+0x90,selector,variant,RESULT,OPTIONS))
    for i,reg in enumerate(R):
        vm.reg_write(reg,0xface0000+i)
    for reg,value in zip(R,(RECT,CANVAS,TARGET,SOURCE+0x80)):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    visits, writes = [], []

    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (ALIGN,SIZE,COPY,0x63767e7c):
            visits.append(pc)

    def access(_,kind,addr,size,value,__):
        if SP-0xa0<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            allowed=(*ROM,(RECT,RECT+8),(CANVAS,CANVAS+4),(TARGET,TARGET+4),
                     (SP,SP+20),(OPTIONS+4,OPTIONS+8))
            assert any(lo<=addr<addr+size<=hi for lo,hi in allowed),(hex(addr),size)
        else:
            assert RESULT<=addr<addr+size<=RESULT+8 or OPTIONS<=addr<addr+size<=OPTIONS+16
            writes.append((addr,size,value&((1<<(size*8))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    if memory_hooks:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(ENTRY|1,RETURN,count=600)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert all(vm.reg_read(R[i])==0xface0000+i for i in range(4,12))
    status,opts,out,_ = expected
    assert vm.reg_read(R[0])==status
    goal=bytearray(b"\xa5"*64)
    if status==0:
        goal[:8]=pack("<4H",*out)
        goal[32:48]=pack("<2H3I",*opts)
        assert visits==[COPY,ALIGN,SIZE,COPY,0x63767e7c]
        if memory_hooks:
            fixed=[(OPTIONS+4,4,opts[2]),(OPTIONS+2,2,opts[1]),(OPTIONS+8,4,opts[3]),
                   (OPTIONS+12,4,opts[4]),(OPTIONS,2,opts[0])]
            assert writes[:5]==fixed and writes[5:]==[
                (RESULT+i,4,int.from_bytes(goal[i:i+4],"little")) for i in (0,4)]
    else:
        goal[36:40]=pack("<I",opts[1])
        assert visits==[COPY,ALIGN,SIZE,0x63767e7c]
        if memory_hooks:
            assert writes==[(OPTIONS+4,4,opts[1])]
    actual=bytes(vm.mem_read(OUTPUT,64))
    assert actual==goal,(rect,target,variant,actual.hex(),goal.hex())
    return actual


def replay(image):
    digest=sha256()
    counts={}
    cases=0
    for variant, selector, target, x_delta, y_delta, extent in product(
            (0,1,2,3),(0,1,3),((16,22),(160,120),(648,428),(912,671)),
            (-4,0,4),(-2,0,2),((17,14),(26,23))):
        tw,th=target
        for x_multiple,y_multiple in product((1,2),repeat=2):
            # Fix the aligned first lanes at the exact decision boundaries.
            x_bound=tw*x_multiple+x_delta
            x_aligned=x_bound if variant<2 else 2*x_bound+4
            y_aligned=th*y_multiple+y_delta
            y_aligned-=y_aligned%2
            pitch=2 if variant<2 else 4
            a=x_aligned+(-extent[0])%pitch
            b=y_aligned+(-extent[1])%2
            rect=(a,b,*extent)
            canvas=(4096,2800)
            assert a+extent[0]<=canvas[0] and b+extent[1]<=canvas[1]
            expected=oracle(rect,target,variant)
            actual=native(image,rect,canvas,target,selector,variant,expected,True)
            assert native(image,rect,canvas,target,selector,variant,expected,False)==actual
            outcome="no_geometry" if expected[0] else f"{expected[1][3]}{expected[1][4]}"
            counts[outcome]=counts.get(outcome,0)+1
            digest.update(pack("<10H",*rect,*canvas,*target,selector,variant)+actual)
            cases+=1
    assert set(counts)=={"no_geometry","00","01","10","11"}
    return {"image":SHA,"cases":cases,"second_pass":cases,"outcomes":counts,
            "outcome_sha256":digest.hexdigest()}


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify exact geometric preparation owner, call edges and prior credit."""
import json
from pathlib import Path
import re
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ALIGN, BASE, ENTRY, SHA, SIZE, TABLE, stock

CALLS = ((0x63b1e4ce,0x63b1e3ac),(0x63b1e6ec,0x63b1e5f4),
         (0x63b1e8d4,0x63b1e840),(0x63b1ea5c,0x63b1e9c8),(0x63b3c704,0x63b3c4b6))
KNOWN_OBSERVATIONS = {"2228-avcam-astra-four-field-q10-geometry-scaling.md"}


def check(path,index,refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        ins,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return ins.mnemonic,ins.op_str

    for site,target in (*((pc,ENTRY) for pc,_ in CALLS),(0x63767e90,ALIGN),(0x63767eac,SIZE)):
        assert op(site)==("bl",f"#{target:#x}")
    assert op(0x63767e7c)[0]=="pop.w"
    assert 0x637676d0+unpack_from("<I",image,0x6376770c-BASE)[0]==TABLE
    assert image[TABLE+8-BASE:TABLE+24-BASE].hex()=="01000000feffffff03000000fcffffff"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58_144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (544,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                          (ENTRY,)).fetchall()==[(site,owner,"bl") for site,owner in CALLS]
        for unindexed in (ALIGN,SIZE):
            assert not db.execute("select 1 from function where va=?",(unindexed,)).fetchall()

    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            blob=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            hits=[row for row in map(json.loads,blob.splitlines()) if "63767ca8" in str(row).lower()]
            assert all(int(str(row["va"]),0)!=ENTRY for row in hits)
            # The known mention names this function only as the credit-bearing leaf's caller.
            assert [row["va"] for row in hits]==(["0x63cd2992"] if ledger=="leaf-functions" else [])
        result=subprocess.run(["git","grep","-il","63767ca8",ref,"--","docs/evidence","docs/map/sources"],
                              capture_output=True,text=True)
        assert result.returncode in (0,1) and not result.stderr
        for record in result.stdout.splitlines():
            filename=Path(record.split(":",1)[1]).name
            if filename in KNOWN_OBSERVATIONS:
                continue
            assert re.fullmatch(r"2231-avcam-[-a-z0-9]+\.md",filename),record
            document=subprocess.check_output(["git","show",record],text=True)
            assert "0x63b1e5f4" in document and "receive no new grade" in document

    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),index_size=544,shard="S9R",
                          caller_sites=[hex(site) for site,_ in CALLS],refs=refs),sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("d58ac1d1","fa55eeeb"))
```
