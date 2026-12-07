# E2229 — AED midpoint and truncated distance score

The original `Camera::FC::aed::ResultCalculator` route calls `0x63d9a716`, then `0x63b02dc0`. The latter has two original BLs to the 114-byte score method `0x63d9a6a4`, at `0x63b02e20` and `0x63b02e2a`. E2223 cited that score method as a second caller of the three-point centroid. Its separate function grade was still UNMAPPED.

## Two-point midpoint

The exact S9R entry `0x63d9873c` has one indexed incoming BL at `0x63d9a6c4`. The corrected index span is 102 bytes. The local midpoint returns at `0x63d98774`, so the verified body has 58 bytes.

The function accepts an aligned 12-byte destination in r0 and a disjoint aligned source in r1, readable through +0x3b. It constructs an original `Camera::FC::PositionBase<float>` with the stock table at `0x644fa560` and zero coordinates. For each axis it adds the two source coordinates and multiplies by binary32 0.5. The input pairs are at +0x28/+0x2c and +0x34/+0x38. Both operations round to binary32 in the admitted default floating-point state. The function overwrites the two destination coordinates, returns the destination in r0 and restores the stack and callee-saved registers.

## Score after the two providers

The score replay starts at `0x63d9a6be` with a prepared local frame. The two earlier virtual calls are outside the replay. The staged selector in r0 is compared as a full word. Zero selects the original E2223 three-point centroid at `0x63d986f2` and nonzero selects the midpoint. Both original point functions execute through return. The reference coordinates are read as unsigned halfwords from the object addressed by staged r4, at +8/+0xa.

Each axis forms its binary32 difference from the reference and squares that difference in binary32. It converts each square independently to a signed integer by truncating toward zero and adds the two integers. For the tested finite ordinary coordinate domain and representable squares and sum, that sum is the native r0 result. The point finalizer reinstalls the same stock method table before the original score epilogue. The verifier checks the complete output records, ordered reads and stores, register restore and actual continuation. The score remains LOCATED because the first two virtual providers and full-entry path are not established.

Each stock copy verified 384 full direct midpoint returns and 1,152 score tails, in equal groups with selectors 0, 1 and 0x100. The midpoint receives UNMAPPED → SPEC_READY and the score receives UNMAPPED → LOCATED. E2223, the point constructor/finalizer and the scalar square helper receive no new grade.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with assertions enabled, Capstone 5.0.7, Unicorn 2.1.4 and the corrected 58,144-row SQLite index. Both independently extracted ILCE-6400 v2.00 ORIL files have 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to merged `add90a8b`. Both extractions also pass with explicit refs `add90a8b 93cafe37` after the index. Matching receipt SHA-256 is `3b0c8443f81345321533b88b8370ceb51aebd5960be3a80c7daf5e6902ec1a37`.

### verify.py

```python
"""Replay the stock two-point midpoint and post-provider AED score."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
MID,THREE,OWNER,START=0x63d9873c,0x63d986f2,0x63d9a6a4,0x63d9a6be
CTOR,FINAL,SQUARE,SLOT,TABLE=0x63763cc8,0x63763c38,0x63d9a692,0x645a4ab0,0x644fa560
DATA,STACK,SENTINEL=0x1d100000,0x1d101000,0x1d102000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((THREE,MID),(MID,0x63d98776),(START,0x63d9a716),(CTOR,CTOR+20),(FINAL,FINAL+14),
      (SQUARE,OWNER))


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def f32(value):
    return unpack_from("<f",pack("<f",value))[0]


def bits(value):
    return unpack_from("<I",pack("<f",value))[0]


def axis(values,three):
    first=f32(values[0]+values[1])
    return f32(f32(first+values[2])/3) if three else f32(first/2)


def score(center, ref):
    delta=f32(center-ref)
    return int(f32(delta*delta))


def replay(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {lo&~4095 for lo,_ in CODE}|{SLOT&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(0 if page==SLOT&~4095 else u.UC_PROT_EXEC))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(DATA,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    calls, stores, reads = [],[],[]

    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (MID,THREE,SQUARE,CTOR,FINAL):
            calls.append((pc,cpu.reg_read(R[0]),cpu.reg_read(R[1])))

    def mem(cpu,kind,addr,size,value,_):
        if SP-16<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert (DATA+0x100<=addr<addr+size<=DATA+0x10c or SP+4<=addr<addr+size<=SP+16)
            stores.append((addr,size,value&((1<<(8*size))-1)))
        else:
            reads.append((addr,size))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    samples=((12.5,13.25,45.5),(75.125,92.75,38),(640,180.5,257.25),(1.75,1.125,1.625),
             (100.25,120.75,999),(512,2**-17,-512),(512,-512,2**-17),
             (-3.5,0.125,11.25))
    counts=Counter()
    digest=sha256()
    for xs,ys,(rx,ry),mode,seed in product(samples,samples,((0,0),(12,13),(640,480)),
                                           ("direct","two","two-wide","three"),(0x6d,0xa5)):
        owner=mode!="direct"
        three=mode=="three"
        data=bytearray([seed])*4096
        stack=bytearray([seed^0xff])*4096
        for off, x,y in zip((0x28,0x34,0x40),xs,ys):
            pack_into("<ff",data,0x20+off,x,y)
        pack_into("<HH",data,0x208,rx,ry)
        dst=SP+4 if owner else DATA+0x100
        for i in range(4,12):
            vm.reg_write(R[i],0xabe00000+i)
        vm.reg_write(R[0],({"two":1,"two-wide":0x100,"three":0}[mode]) if owner else dst)
        vm.reg_write(R[1],DATA+0x20)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,SENTINEL|1)
        if owner:
            vm.reg_write(R[4],DATA+0x200)
            vm.reg_write(R[6],DATA+0x20)
            pack_into("<4I",stack,0x810,0xabe00004,0xabe00005,0xabe00006,SENTINEL|1)
        vm.mem_write(DATA,bytes(data))
        vm.mem_write(STACK,bytes(stack))
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        calls.clear()
        stores.clear()
        reads.clear()
        vm.emu_start((START if owner else MID)|1,SENTINEL,count=140)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==SENTINEL
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP+32*owner
        assert [vm.reg_read(R[i]) for i in range(4,12)]==[0xabe00000+i for i in range(4,12)]
        cx,cy=axis(xs,three),axis(ys,three)
        value=score(cx,rx)+score(cy,ry) if owner else dst
        assert vm.reg_read(R[0])==value
        assert calls[0]==(THREE if three else MID,dst,DATA+0x20)
        assert [(pc,r0) for pc,r0,_ in calls[1:]]==[(CTOR,dst)]+(
            [(SQUARE,bits(f32(cx-rx))),(SQUARE,bits(f32(cy-ry))),(FINAL,dst)] if owner else [])
        assert stores==[(dst,4,TABLE),(dst+4,4,0),(dst+8,4,0),(dst+4,4,bits(cx)),(dst+8,4,bits(cy))]+(
            [(dst,4,TABLE)] if owner else [])
        sources=(0x34,0x28,0x40,0x2c,0x38,0x44) if three else (0x34,0x28,0x2c,0x38)
        expected_reads=[(va,4) for va in (0x63763cdc,0x63763ce0,SLOT)]+[
            (DATA+0x20+off,4) for off in sources]
        if owner:
            expected_reads += [(DATA+0x208,2),(SP+8,4),(DATA+0x20a,2),(SP+12,4)]
            expected_reads += [(va,4) for va in (0x63763c48,0x63763c4c,SLOT,SP+16,SP+20,SP+24,SP+28)]
        assert reads==expected_reads,(mode,reads,expected_reads)
        pack_into("<Iff",stack if owner else data,0x804 if owner else 0x100,TABLE,cx,cy)
        assert vm.mem_read(DATA,4096)==data and vm.mem_read(SP,0x100)==stack[0x800:0x900]
        counts[mode]+=1
        digest.update(pack("<6f2H2fI",*xs,*ys,rx,ry,cx,cy,value)+mode.encode())
    return dict(image_sha256=SHA,midpoint_returns=counts["direct"],two_point_tails=counts["two"],
                two_point_wide_selector_tails=counts["two-wide"],three_point_tails=counts["three"],
                transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the stock AED call chain and the exact midpoint and score index rows."""
from pathlib import Path
import json
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CTOR,FINAL,MID,OWNER,SHA,SLOT,SQUARE,START,TABLE,THREE,stock

OLD="docs/evidence/2223-avcam-aed-three-point-centroid-and-position-construction.md"


def check(image,index,refs):
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    def op(va):
        i,=dc.disasm(image[va-BASE:va-BASE+4],va,1)
        return i.mnemonic,i.op_str

    assert (0x63763cd0+word(0x63763cdc)+word(0x63763ce0))&0xffffffff==SLOT
    assert (0x63763c40+word(0x63763c48)+word(0x63763c4c))&0xffffffff==SLOT
    assert word(SLOT)+8==TABLE
    name=word(word(TABLE-4)+4)
    type_name=b"N6Camera2FC12PositionBaseIfEE\x00"
    assert image[name-BASE:name-BASE+len(type_name)]==type_name
    assert word(0x645021f8)==0x63b02ee5 and word(0x645021f4)==0x64561370
    name=word(0x64561374)
    label=b"N6Camera2FC3aed16ResultCalculatorE\x00"
    assert image[name-BASE:name-BASE+len(label)]==label

    edges=((0x63b02f1c,0x63b02ee4,0x63d9a716),(0x63d9a738,0x63d9a716,0x63b02dc0),
           (0x63b02e20,0x63b02dc0,OWNER),(0x63b02e2a,0x63b02dc0,OWNER),
           (0x63d9a6c4,OWNER,MID),(0x63d9a6ce,OWNER,THREE),
           (0x63d98742,MID,CTOR),(0x63d9a6e8,OWNER,SQUARE),(0x63d9a704,OWNER,SQUARE),
           (0x63d9a70c,OWNER,FINAL))
    for site,_,target in edges:
        assert op(site)==("bl",f"#{target:#x}"),hex(site)
    assert op(START)==("cbz","r0, #0x63d9a6ca")
    assert op(0x63d98774)==("pop","{r3, r4, r5, pc}")
    assert op(0x63d98776)[0]!="pop"
    assert op(0x63d9a714)==("pop","{r4, r5, r6, pc}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in ((MID,102),(OWNER,114)):
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==[(site,caller,"bl") for site,caller,target in edges if target==va]
        for site,caller,target in edges:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(caller,target,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(row)["va"]),0) not in (MID,OWNER) for row in rows.splitlines())
        for va in (MID,OWNER):
            hits=subprocess.run(["git","grep","-il",f"{va:x}",ref,"--","docs/evidence","docs/map/sources",
                                 "docs/avcam-map"],capture_output=True,text=True)
            assert hits.returncode in (0,1) and not hits.stderr
            if hits.stdout:
                assert va==OWNER and hits.stdout.splitlines()==[f"{ref}:{OLD}"]
                prose=subprocess.check_output(["git","show",f"{ref}:{OLD}"],text=True)
                assert "Only the first caller is replayed here." in prose
                assert "The unindexed constructor and E2219 parent receive no additional grade." in prose
    print(json.dumps(dict(image=SHA,shard="S9R",rows=["0x63d9873c","0x63d9a6a4"],refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("add90a8b",))
```
