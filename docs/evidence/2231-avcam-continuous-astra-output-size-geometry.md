# E2231 — Continuous Astra output-size geometry

The original ILCE-6400 v2.00 `CalcSdevOutSize` routine at `0x63b1e5f4` now runs continuously from native entry to native success on prepared normal photo records. E1998 verified its scaling and publication in separate windows. This replay lets original code produce and pass the working records between the two windows. The image is 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index identifies a unique 504-byte S2C row, original caller instruction `0x63b1f02a`, and indexed `[Astra] CalcSdevOutSize` text.

## Observed normal path

The stock preset switch selects width 640 and heights 360, 480, 426 and 480 for source word +0x0c equal to 0, 1, 2 and 4 respectively. Selector 4 also activates E1998's native centered width expansion. The four E2228 Q10-scaled lanes and the two coordinate offsets feed the original preparation by BL at `0x63b1e6ec`. At entry to that callee the replay checks the real scaled bytes, input pointer, source pointer, preset pointer and fourth argument. No working record is injected at this handoff.

For the tested preparation selectors 0, 1 and 3 at source+0x2c, the original code copies all four incoming lanes to its working rectangle. It checks bounding sums against the source's first two halfwords. The stock table at `0x63e05de0` offers an alignment pitch of two or four for the horizontal lanes, selected by whether source word +0x30 exceeds one. The vertical pitch is two. For each pair of working lanes in native record order (first, second), the second lane rounds up to the pitch and the first equals their prior sum minus the new second lane, rounded down to the pitch. Final order is horizontal first, vertical first, horizontal second, vertical second. This describes actual record positions without relabeling the preparation fields from the names used in the earlier scaling window.

The size subroutine tests the first horizontal lane directly on the pitch-two path and `floor((first_horizontal - 4)/2)` on the pitch-four path. It tests the first vertical lane directly. Within successful cases the width marker indicates that the tested width is below 1280, and the returned width is 640 with the marker or 1280 without it. The height marker indicates that the tested height is below twice the preset height, and the returned height is preset+1 with the marker or twice preset without it. The four combinations occur in the fixtures. The preparation returns zero natively. The original caller then writes fourteen output fields in original order and returns one with SP and preserved registers restored. The verifier checks the aligned tuple, canvas, stock preset, selected dimensions, mode word, both threshold markers, original expansion marker and every byte between or beyond the writes.

## Limits and attribution

The replay is a private photo geometry experiment with the original report-enable bit clear. The native pointer slot at `0x645a33d4` points to a prepared read-only record whose byte +0xf7 has bit zero clear. No reporter executes and the fixture establishes no runtime source for that pointer or byte. Preparation selector two uses a different subpath with an additional runtime calibration byte and stays outside this contract. The fixtures use positive fitting geometry, sampled coordinates, two canvas profiles, supported preset selectors and all four combinations of the successful threshold markers. They do not establish a full input range contract.

E1998's `LOCATED` owner advances to `DECOMPILED` for the continuous normal-path behavior. The matched exact 544-byte preparation callee and unindexed alignment, preset and size helpers receive no new grade. E2228 retains its separate lower-level scaler credit. The aggregate `Astra` tag and its reporting behavior receive no grade change.

## Reproduction

Save both Python fences as `verify.py` and `membership.py` in the same directory and run from the repository root with Python assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7 (distribution 5.0.9). Use independently extracted stock ILCE-6400 v2.00 images and the corrected 58,144-row image-matched SQLite index. The default Git refs are `add90a8b` and `0ff369b1`. Optional trailing refs can be used for other baselines.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Each image reproduces 288 original successful native returns with memory guards, plus 288 second passes without memory callbacks. Both runs retain the executable instruction allowlist. Twin full receipt SHA-256 `4d5dcee29eaf25692614aee71bed8fd58b49df79492345acb9a57814e636d044`.

### verify.py

```python
"""Replay original Astra geometry from native entry to successful return."""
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
ENTRY, PREP, ALIGN, SIZE = 0x63b1e5f4, 0x63767ca8, 0x637676c0, 0x63cd27a0
SLOT, QUIET, TABLE = 0x645a33d4, 0x10004000, 0x63e05de0
STACK, SOURCE, OUTPUT, RETURN = (0x10000000 + i * 4096 for i in range(4))
SP = STACK + 0x800
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,0x63b1e620),(0x63b1e660,0x63b1e6fc),(0x63b1e76c,0x63b1e7c4),
        (PREP,0x63767cd2),(0x63767ce6,0x63767cec),(0x63767db4,0x63767e18),
        (0x63767e24,0x63767e58),(0x63767e5a,0x63767e74),(0x63767e7a,0x63767ec0),
        (ALIGN,0x6376770c),(SIZE,0x63cd27b8),(0x63dacb40,0x63dacb76),
        (0x63db2124,0x63db2128),(0x63b34304,0x63b343a4),(0x63db212c,0x63db2186),
        (0x63ab877c,0x63ab8898),(0x63ab8098,0x63ab829c),(0x635d9da0,0x635da022))
ROM = ((0x63b1e7c4,0x63b1e7cc),(0x6376770c,0x63767710),(TABLE+8,TABLE+24),
       (0x63dacb48,0x63dacb4d),(0x63b343a8,0x63b343ac))


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def oracle(mode, variant, rw, rh, ow, oh, x, y, w, h, dx, dy, canvas):
    marker = int(mode == 4)
    if marker:
        expanded = 4*w//3
        assert expanded <= rw and x >= (expanded-w)//2
        x -= (expanded-w)//2
        w = expanded
    gx, gy = 1024*ow//rw, 1024*oh//rh
    w, h, x, y = ((a*b+512)//1024 for a,b in ((w,gx),(h,gy),(x,gx),(y,gy)))
    x, y = x+dx, y+dy
    assert w+x <= canvas[0] and h+y <= canvas[1]
    pitch = 4 if variant > 1 else 2
    ax, ay = ((x+pitch-1)//pitch)*pitch, ((y+1)//2)*2
    aw, ah = ((w+x-ax)//pitch)*pitch, ((h+y-ay)//2)*2
    cw, ch = ((aw-4)//2 if variant > 1 else aw), ah
    preset = (360,480,426,480,480)[mode]
    assert cw >= 640 and ch >= preset+1
    fx, fy = int(cw < 1280), int(ch < 2*preset)
    output = pack("<10H3I",aw,ah,ax,ay,*canvas,640,preset,640 if fx else 1280,
                  preset+1 if fy else 2*preset,2 if variant>1 else 0,fx,fy)
    return output+b"\xa5"*5+bytes([marker]),(w,h,x,y)


def execute(image, source, expected, scaled, instrument=True):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges = (*CODE,*ROM)
    for page in {off for lo,hi in ranges for off in range(lo&~4095,(hi+4095)&~4095,4096)}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,SOURCE,OUTPUT,QUIET,SLOT&~4095):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (STACK,OUTPUT) else 0))
        vm.mem_write(page,b"\xa5"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    vm.mem_write(SOURCE,bytes(source))
    vm.mem_write(SLOT,pack("<I",QUIET))
    vm.mem_write(QUIET+0xf7,b"\xa4")  # Prepared private clear report-enable bit.
    for i,reg in enumerate(R):
        vm.reg_write(reg,0xcafe0000+i)
    vm.reg_write(R[0],SOURCE)
    vm.reg_write(R[1],OUTPUT)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    writes, events = [], []

    def code(_, pc, size, __):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (PREP,ALIGN,SIZE,0x63b1e6f0,0x63b1e76c):
            events.append((pc,vm.reg_read(R[0])))
        if pc==PREP:
            assert tuple(vm.reg_read(r) for r in R[:4])==(OUTPUT,SOURCE,SP-0x1c,SOURCE+0x24)
            assert bytes(vm.mem_read(OUTPUT,8))==pack("<4H",*scaled)

    def access(_, kind, addr, size, value, __):
        if SP-0x160<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            allowed=(*ROM,(SOURCE,SOURCE+len(source)),(OUTPUT,OUTPUT+8),
                     (SLOT,SLOT+4),(QUIET+0xf7,QUIET+0xf8))
            assert any(lo<=addr<addr+size<=hi for lo,hi in allowed),(hex(addr),size)
        else:
            assert OUTPUT<=addr<addr+size<=OUTPUT+0x26,(hex(addr),size)
            writes.append((addr-OUTPUT,size,value&((1<<(8*size))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    if instrument:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    try:
        vm.emu_start(ENTRY|1,RETURN,count=3000)
    except u.UcError as exc:
        raise AssertionError(tuple(hex(vm.reg_read(v)) for v in (arm.UC_ARM_REG_PC,R[3],R[7]))) from exc
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(R[0])==1
    assert all(vm.reg_read(R[i])==0xcafe0000+i for i in range(4,12))
    actual=bytes(vm.mem_read(OUTPUT,64))
    assert actual==expected+b"\xa5"*(64-len(expected)),(bytes(source).hex(),actual.hex(),expected.hex())
    assert [pc for pc,_ in events]==[PREP,ALIGN,SIZE,0x63b1e6f0,0x63b1e76c]
    assert events[-2][1]==events[-1][1]==0
    if instrument:
        locations=((0,2),(2,2),(6,2),(4,2),(4,2),(6,2),(0,2),(2,2),(4,2),(6,2),
                   (8,2),(10,2),(16,2),(18,2),(20,4),(24,4),(28,4),(12,2),(14,2),(37,1))
        assert [(a,n) for a,n,_ in writes]==list(locations),writes
        assert all(v==int.from_bytes(expected[a:a+n],"little") for a,n,v in writes[6:])
    return actual


def replay(image):
    digest=sha256()
    cases=0
    classes=set()
    for mode, variant, prep_mode, (rw,rh,ow,oh,x,y,w,h,dx,dy), canvas in product(
            (0,1,2,4),(0,1,2,3),(0,1,3),
            ((2400,1560,3200,2100,250,56,1092,572,15,31),
             (3000,1900,3868,2520,440,91,2120,950,27,19),
             (2300,1950,3460,2480,285,131,1215,900,22,7)),
            ((4096,3072),(4608,2800))):
        source=bytearray(0x34)
        source[:4]=pack("<2H",*canvas)
        source[0xc:0x24]=pack("<I10H",mode,x,y,w,h,dx,dy,ow,oh,rw,rh)
        source[0x24:]=pack("<4H2I",2048,1536,2048,1536,prep_mode,variant)
        expected,scaled=oracle(mode,variant,rw,rh,ow,oh,x,y,w,h,dx,dy,canvas)
        actual=execute(image,source,expected,scaled)
        assert execute(image,source,expected,scaled,False)==actual
        classes.add((int.from_bytes(actual[24:28],"little"),int.from_bytes(actual[28:32],"little")))
        digest.update(bytes(source)+actual)
        cases+=1
    return dict(image=SHA,cases=cases,second_pass=cases,gates=sorted(classes),outcome_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Verify exact stock Astra entry, original geometry call chain and prior attribution."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ALIGN, BASE, ENTRY, PREP, SHA, SIZE, SLOT, TABLE, stock

EARLIER = "1998-avcam-astra-output-size-and-geometry-transfer.md"
SCALER = "2228-avcam-astra-four-field-q10-geometry-scaling.md"


def check(path, index, refs):
    image = stock(path)
    d = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        i, = d.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for site, target in ((0x63b1f02a,ENTRY),(0x63b1e606,0x63dacb40),(0x63b1e6bc,0x63db2124),
                         (0x63b1e6ec,PREP),(0x63767e90,ALIGN),(0x63767eac,SIZE)):
        assert op(site)==("bl",f"#{target:#x}")
    assert op(0x63b1e7c2)[0]=="pop" and op(0x63767e7c)[0]=="pop.w"
    word = lambda a: unpack_from("<I",image,a-BASE)[0]
    assert 0x63b1e610 + word(0x63b1e7c4) + word(0x63b1e7c8)==SLOT
    assert 0x637676d0 + word(0x6376770c)==TABLE
    assert image[TABLE+8-BASE:TABLE+24-BASE].hex()=="01000000feffffff03000000fcffffff"
    assert image[0x63dacb48-BASE:0x63dacb4d-BASE].hex()=="030f09170f"
    assert image[0x63f72cdf-BASE:].startswith(b"[Astra] CalcSdevOutSize = %d, %d\0")

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58_144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,size,domain in ((ENTRY,504,"2C"),(PREP,544,"9R")):
            assert domains.get(entry,"9R")==domain
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",
                          (ENTRY,)).fetchall()==[(0x63b1f02a,0x63b1eee6,"bl")]
        assert db.execute("select caller_va from call_edge where site_va=? and callee_va=?",
                          (0x63b1e6ec,PREP)).fetchall()==[(ENTRY,)]
        assert db.execute("select function_va from string_ref where string_va=? and function_va=?",
                          (0x63f72cdf,ENTRY)).fetchone()
        for helper in (ALIGN,SIZE,0x63dacb40):
            assert not db.execute("select 1 from function where va=?",(helper,)).fetchall()
    for ref in refs:
        result=subprocess.check_output(["git","grep","-il","63b1e5f4",ref,"--",
                                        "docs/evidence","docs/avcam-map","docs/map/sources"],text=True)
        names={Path(line.split(":",1)[1]).name for line in result.splitlines()}
        assert EARLIER in names and names<={EARLIER,SCALER},(ref,names)
        old=subprocess.check_output(["git","show",f"{ref}:docs/evidence/{EARLIER}"],text=True)
        assert "establish LOCATED for the enclosing function" in old
        for ledger in ("leaf-functions","setting-functions"):
            blob=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,blob.splitlines()))
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),index_size=504,shard="S2C",
                          prior="LOCATED",authority=EARLIER,refs=refs),sort_keys=True))


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ("add90a8b","0ff369b1"))
```
