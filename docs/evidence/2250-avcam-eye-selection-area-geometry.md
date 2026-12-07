# E2250 — Eye-selection rectangle, containment and distance ranking

Original RTTI identifies `Camera::FC::EyeSelectAreaImpl` at table `0x64502480`. Slots +8, +0xc and +0x10 contain the three Thumb methods below. The corrected index assigns each exact entry to S9R, with no incoming direct BL. Both consumers execute their original BLX from the receiver's +8 table slot. The receiver's vptr is privately prepared with that exact stock table. No alternate virtual target is supplied. The original local `Camera::FC::FrameBase<unsigned short>` rectangle builders and the temporary's table-restoration helper execute unchanged.

| Entry | Indexed bytes | Verified result |
| --- | ---: | --- |
| `0x63d9c7ee` | 94 | Four unsigned halfwords forming the padded rectangle |
| `0x63d9c7b2` | 60 | Inclusive rectangle membership of the observation's stored reference point |
| `0x63d9c764` | 78 | Comparison of two squared distances from the observation's stored reference point |

The area method reads x, y, width and height as u16 at observation +2, +4, +6 and +8. Padding p and q are u16 at +0x18 and +0x1a. The four stores at destination +4 through +0xa are `max(0,x−p)`, `max(0,y−q)`, the low halfword of `width+2p`, and the low halfword of `height+2q`, in that order. This preserves the original extent expansion even when origin clipping occurs. The destination's first word and all neighboring bytes remain unchanged. At direct return r0 contains the former private temporary address, a residual register observation without a claimed high-level pointer return.

The two consumers construct a local zero-initialized rectangle with the stock FrameBase method table, dispatch the area calculation and restore the temporary's table. Both read the stored reference from the observation's point-shaped subrecord at +0x1c, with x and y at its +4/+6. The containment method checks the reference against both inclusive intervals from origin to origin plus extent. The sums are widened before comparison. Zero extents can still contain the point exactly at the origin.

The ranking path calculates the rectangle but compares against the stored reference point. It does not use the rectangle center or filter the candidate points by containment. The two candidate subrecords are eight bytes apart, with x/y u16 at +4/+6 of each. For a candidate, the original distance is the low 32 bits of the sum of its two squared coordinate differences. The method compares the two results as unsigned words and returns one when the first distance is smaller or equal. For reference (0,0) and candidates (50000,0) and (50000,50000), the native distances are 2,500,000,000 and 705,032,704 modulo 2³². The original chooses the second candidate. Unbounded arithmetic or a signed comparison would choose the first. A separate case puts candidate two exactly at the padded rectangle center and candidate one at the stored reference. The original chooses candidate one. These are numerical controls on private records.

Each extraction reproduces 16 direct area returns, 552 containment returns and 1,202 ranking returns, including 432 ties. The script checks the original temporary construction, table restoration, call arguments, exact output stores, complete data-page canaries, both stack canaries outside [SP−128,SP), restored callee-saved registers and native returns. The three exact methods support UNMAPPED → SPEC_READY on the verified stock receiver and aligned private records. Other class slots, shared support routines and subsequent eye-selection behavior receive no credit.

## Reproduction

Save both scripts together under `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row SQLite index. Both independently extracted ILCE-6400 v2.00 ORIL files contain 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to merged `8acf50fd`. Both extracts also pass with explicit refs `8acf50fd b90eccb0` after the index. Matching receipt SHA-256 is `9adce8da5e1cae1687308def798668b43898e135fa6e8eb686cff5ad8fb685a7`.

### verify.py

```python
"""Verify three stock EyeSelectAreaImpl methods on private geometry records."""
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
AREA,CONTAIN,RANK=0x63d9c7ee,0x63d9c7b2,0x63d9c764
TABLE,SLOT,FRAME_TYPE=0x64502480,0x645a4370,0x644fa520
ZERO,BUILD,RESTORE,INRECT,DIST=0x63763b78,0x63763b98,0x63763b48,0x63cd17b4,0x63cd1d72
DATA,STACK,END=0x1e800000,0x1e801000,0x1e802000
SELF,MAIN,POINTS,DEST=(DATA+i for i in (0x0,0x100,0x200,0x300))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((RANK,0x63d9c7a8),(CONTAIN,0x63d9c7e4),(AREA,0x63d9c84c),(ZERO,0x63763b90),
      (BUILD,0x63763bb6),(RESTORE,0x63763b56),(INRECT,0x63cd17e4),(DIST,0x63cd1d86))
M16,M32=65535,4294967295


def stock(path):
    assert __debug__
    data=Path(path).read_bytes()
    assert len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def word(image,va):
    return unpack_from("<I",image,va-BASE)[0]


def area(fields):
    x,y,w,h,padx,pady=fields
    return max(0,x-padx),max(0,y-pady),(w+2*padx)&M16,(h+2*pady)&M16


def distance(first,second):
    return sum((a-b)**2 for a,b in zip(first,second))&M32


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    rx={lo&~4095 for lo,_ in CODE}
    for page in rx|{TABLE&~4095,SLOT&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in rx else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in DATA,STACK:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    trace,slots,writes,rank_values=[],[],[],[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (AREA,ZERO,BUILD,RESTORE,INRECT,DIST):
            trace.append((pc,tuple(cpu.reg_read(r) for r in R[:3])))
        if pc in (0x63d9c77c,0x63d9c7ca):
            slots.append(cpu.reg_read(R[3]))
        if pc in (0x63d9c788,0x63d9c794):
            rank_values.append(cpu.reg_read(R[0]))

    def access(cpu,kind,va,size,value,_):
        if kind==u.UC_MEM_WRITE:
            assert SP-128<=va<va+size<=SP or DEST+4<=va<va+size<=DEST+12
            writes.append((va,size,value&((1<<(8*size))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,access)
    samples=((0,0,0,0,0,0),(3,4,20,30,3,4),(3,4,20,30,5,1),
             (32,20,13,17,2,3),(640,480,80,40,7,3),(512,256,127,255,1,0),
             (65534,65533,65535,65534,1,2),(32768,33000,500,600,32769,33000))
    counts=Counter()
    digest=sha256()

    def run(method,fields,target,a,b,seed):
        arena=bytearray([seed])*4096
        stack=bytes([seed^0xff])*4096
        assert word(image,TABLE-8)==0
        pack_into("<I",arena,0,TABLE)
        pack_into("<4H",arena,0x102,*fields[:4])
        pack_into("<2H",arena,0x118,*fields[4:])
        pack_into("<2H",arena,0x120,*target)
        pack_into("<2H",arena,0x204,*a)
        pack_into("<2H",arena,0x20c,*b)
        vm.mem_write(DATA,bytes(arena))
        vm.mem_write(STACK,stack)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        for i,r in enumerate(R):
            vm.reg_write(r,0x2eac0000+i)
        for i,value in enumerate((SELF,MAIN,DEST if method==AREA else POINTS)):
            vm.reg_write(R[i],value)
        trace.clear()
        slots.clear()
        writes.clear()
        rank_values.clear()
        vm.emu_start(method|1,END,count=256)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(R[i]) for i in range(4,12)]==[0x2eac0000+i for i in range(4,12)]
        assert vm.mem_read(STACK,0x780)==stack[:0x780]
        assert vm.mem_read(SP,0x800)==stack[0x800:]
        rect=area(fields)
        external=[(va,size,value) for va,size,value in writes if va<STACK]
        if method==AREA:
            assert not slots
            assert [pc for pc,_ in trace]==[AREA,BUILD,RESTORE]
            assert trace[0][1]==(SELF,MAIN,DEST)
            assert external==[(DEST+4+2*i,2,value) for i,value in enumerate(rect)]
            pack_into("<4H",arena,0x304,*rect)
            expected=SP-28  # residual r0 is the private temporary address
        else:
            assert slots==[word(image,TABLE+8)]==[AREA|1] and not external
            tmp=SP-28
            assert trace[1]==(AREA,(SELF,MAIN,tmp))
            assert tuple(unpack_from("<I4H",vm.mem_read(tmp,12)))==(FRAME_TYPE,*rect)
            prior_writes=[(tmp,4,MAIN),(tmp+4,4,POINTS),(tmp+8,4,0x2eac0003)] if method==RANK else []
            assert [(addr,size,value) for addr,size,value in writes if tmp<=addr<tmp+12]==prior_writes+[
                (tmp,4,FRAME_TYPE),*((tmp+4+2*i,2,0) for i in range(4)),
                *((tmp+4+2*i,2,value) for i,value in enumerate(rect)),(tmp,4,FRAME_TYPE)]
            if method==CONTAIN:
                x,y,w,h=rect
                expected=int(x<=target[0]<=x+w and y<=target[1]<=y+h)
                assert [pc for pc,_ in trace]==[ZERO,AREA,BUILD,RESTORE,INRECT,RESTORE]
                assert trace[4][1][:2]==(tmp,MAIN+0x1c)
                counts["inside" if expected else "outside"]+=1
            else:
                d1,d2=distance(target,a),distance(target,b)
                assert rank_values==[d1,d2]
                expected=int(d1<=d2)
                assert [pc for pc,_ in trace]==[ZERO,AREA,BUILD,RESTORE,DIST,DIST,RESTORE]
                assert [args[:2] for _,args in trace[4:6]]==[(MAIN+0x1c,POINTS),(MAIN+0x1c,POINTS+8)]
                counts["tie" if d1==d2 else "first_closer" if expected else "second_closer"]+=1
                if target==(0,0) and a==(50000,0) and b==(50000,50000):
                    assert (d1,d2,expected)==(2500000000,705032704,0)
                    counts["modular_discriminators"]+=1
        assert vm.reg_read(R[0])==expected and vm.mem_read(DATA,4096)==arena,(hex(method),fields,target,a,b,rect,hex(vm.reg_read(R[0])),expected)
        digest.update(pack("<I12H4HI",method,*fields,*target,*a,*b,*rect,expected)+bytes([seed]))

    for fields,seed in product(samples,(0x52,0xfd)):
        run(AREA,fields,(0,0),(0,0),(0,0),seed)
        x,y,w,h=area(fields)
        xs={(min(M16,u)) for u in (0,max(0,x-1),x,x+w//2,x+w,x+w+1,M16)}
        ys={(min(M16,u)) for u in (0,max(0,y-1),y,y+h//2,y+h,y+h+1,M16)}
        for a,b in product(sorted(xs),sorted(ys)):
            run(CONTAIN,fields,(a,b),(0,0),(0,0),seed)
        for target in ((0,0),(320,240),(65534,65535)):
            q=(target[0]^1,target[1])
            for a,b in product((target,q,(0,0),(65535,65535),(target[0],target[1]^1)),repeat=2):
                run(RANK,fields,target,a,b,seed)
    run(RANK,samples[4],(0,0),(50000,0),(50000,50000),0x52)
    run(RANK,samples[4],(15,15),(15,15),(680,500),0x52)
    assert counts["modular_discriminators"]==1
    return dict(image_sha256=SHA,area_returns=2*len(samples),**counts,
                transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate the eye-region dispatch slots and corrected S9R entries."""
from pathlib import Path
import json
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,AREA,BUILD,CONTAIN,DIST,FRAME_TYPE,INRECT,RANK,RESTORE,SHA,SLOT,TABLE,ZERO,stock,word


def check(image,index,refs):
    def named(typeinfo,expected):
        pointer=word(image,typeinfo+4)
        assert image[pointer-BASE:pointer-BASE+len(expected)]==expected

    assert (word(image,TABLE-8),word(image,TABLE-4))==(0,0x6456145c)
    named(0x6456145c,b"N6Camera2FC17EyeSelectAreaImplE\x00")
    assert [word(image,TABLE+i) for i in (8,12,16)]==[area|1 for area in (AREA,CONTAIN,RANK)]
    for pc,a,b in ((0x63763b80,0x63763b90,0x63763b94),(0x63763ba4,0x63763bb8,0x63763bbc),
                   (0x63763b50,0x63763b58,0x63763b5c)):
        assert (pc+word(image,a)+word(image,b))&0xffffffff==SLOT
    assert word(image,SLOT)+8==FRAME_TYPE
    named(word(image,FRAME_TYPE-4),b"N6Camera2FC9FrameBaseItEE\x00")
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    edges=((0x63d9c76e,RANK,ZERO),(0x63d9c784,RANK,DIST),(0x63d9c790,RANK,DIST),
           (0x63d9c798,RANK,RESTORE),(0x63d9c7bc,CONTAIN,ZERO),(0x63d9c7d2,CONTAIN,INRECT),
           (0x63d9c7da,CONTAIN,RESTORE),(0x63d9c802,AREA,BUILD),(0x63d9c844,AREA,RESTORE))
    checks={pc:("bl",f"#{callee:#x}") for pc,_,callee in edges}
    checks.update({0x63d9c77a:("ldr","r3, [r3, #8]"),0x63d9c7c8:("ldr","r3, [r3, #8]"),
                   0x63d9c77c:("blx","r3"),0x63d9c7ca:("blx","r3"),
                   0x63d9c79c:("cmp","r6, r4"),0x63d9c7a0:("movs","r0, #0"),
                   0x63cd1d80:("mla","r0, r0, r0, r3")})
    for pc,want in checks.items():
        op,=dc.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        assert (op.mnemonic,op.op_str)==want,(hex(pc),op.mnemonic,op.op_str)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in ((AREA,94),(CONTAIN,60),(RANK,78)):
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert not db.execute("select site_va from call_edge where callee_va=?",(va,)).fetchall()
        for pc,caller,callee in edges:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (pc,)).fetchall()==[(caller,callee,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(row)["va"]),0) not in (AREA,CONTAIN,RANK)
                       for row in raw.splitlines())
        pattern="|".join(f"{entry:x}" for entry in (AREA,CONTAIN,RANK))
        hit=subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence","docs/map/sources",
                            "docs/avcam-map"],capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    print(json.dumps(dict(image=SHA,shard="S9R",table=hex(TABLE),
                          entries=[hex(v) for v in (AREA,CONTAIN,RANK)],refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("8acf50fd",))
```
