# E2048 — Panorama rounded extent, mask and two endpoint passes

The original ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. This study covers exact S9R entry `0x63d28a44` (76 indexed bytes), reached by the original BL at `0x63d2915e` in parent `0x63d29026`. E2042 grades it DECOMPILED because the original nested endpoint calls ran only with equal indices. E2037 establishes the separate extent helper, and E2044 verifies the separate adjacent-row helper. This packet upgrades only the E2042 parent.

Incoming r0 points to an aligned private object. Its metadata, row descriptor, control record and mask pointers are at +4, +8, +0xc and +0x18. r1 is the starting row index. Missing metadata or missing descriptor returns zero, preserving object extent, mask and rows. Otherwise metadata +6 supplies the u16 row count, and metadata +0xa supplies the u16 height used by the original extent helper. Descriptor +0xc points to 12-byte rows with a binary32 coordinate at +4 and u16 endpoints at +8/+0xa. Control halfwords +2 and +6 supply the endpoint span and bias.

The parent calls original `0x63d289ae` at `0x63d28a5a`. Let q be each coordinate rounded to the nearest integer with ties away from zero. The stored extent at object +0x10 is `max(0,max(q)) + height − min(0,min(q))`. When any rounded coordinate is negative, the child returns a nonzero origin. The parent returns zero with the extent write intact, and leaves both mask and rows unchanged. A small negative value that rounds to zero still takes the zero-origin branch.

On zero origin, the parent clears exactly the first extent bytes of its mask in increasing address order. It then calls original `0x63d28814` at `0x63d28a76` from the supplied starting row to count−1 and again at `0x63d28a80` from the same start to row 0. Starting at an interior row demonstrates both directions in one complete native invocation. Both calls use the same mutable row table. The parent returns 1. The original passes clip the corresponding pair endpoints around a local center and preserve the row coordinates. The independent oracle uses E2044's arithmetic: convert each binary32 coordinate to binary64, add 0.5 and truncate toward zero, sum both converted values with height−1, halve toward zero, then subtract floor(span/2). The candidate bounds and bias-adjusted endpoints determine the two ordered halfword writes for each pair.

The admitted setup has a nonempty row table and starting index from 0 to count−1, finite coordinates with representable signed extent and endpoint arithmetic, positive span, and representable u16 endpoint outputs. Private records are disjoint and aligned. Successful runs require readable parameter/row records and a valid writable mask with capacity for the computed extent. The parent does not guard those pointers. Staged arithmetic includes an empty mask extent for a one-row fixture, but no zero-row record enters the original nested passes. The ordinary bounded renderer and downstream use of the mask remain outside this contract.

Both stock extractions reproduce 403 native returns, including 379 zero-origin, 21 nonzero-origin and three missing-pointer controls. The verifier checks original nested entry order, both actual r1/r2 pairs, exact extent/mask/endpoint store order (34,317 mask bytes and 1,728 ordered endpoint halfwords), whole private pages, native result, SP, r4–r11 and d8. Original code and memory accesses stay fenced. No return or child output is substituted.

The complete local contract supports changing `0x63d28a44` from DECOMPILED to SPEC_READY. This reduces the S9R DECOMPILED counter by one and increases SPEC_READY by one, with no unmapped or denominator change. The new contribution adds approximately 0.000206 overall percentage points. Membership verifies the exact denominator row and existing E2042 grade in `08782a75` and `6008595e`. Both helper grades remain separate.

The fixture matrix includes row counts 1–4 and every legal starting index for each shape. Of 379 zero-origin successes, 351 use multiple rows and 135 start in the interior, taking both nonempty traversals. The replay also distinguishes the origin gate at −0.49 and −0.5.

## Reproduction

Save both scripts under `PACKET`. Run with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index from the repository root. The default baseline requires E2042 and is pinned to `08782a75`. Optional prior refs can be supplied after the index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The identical twin receipt SHA-256 is `9b1af71cc2d5497028e1c5a992d157f4fd57f3b6b30efc333e33cd783e8f6f32`.

### verify.py

```python
"""Execute the stock panorama mask and bidirectional row adjustment on private image rows."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY = 0x635c6000,0x63d28a44
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CODE=((0x63d2872e,0x63d28732),(0x63d28736,0x63d2873a),(0x63d28804,0x63d28a90))
STACK,HEADER,META,DESC,FLAGS,ROWS,MASK,RET=(0x19200000+i*4096 for i in range(8))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def f32(x):
    return unpack("<f",pack("<f",x))[0]


def oracle(rows,first,last,offset,span,bias):
    rows=[list(row) for row in rows]
    writes=[]
    step=1 if first<last else -1
    for i in range(first,last,step):
        j=i+step
        low,high=(i,j) if step==1 else (j,i)
        lower=max(rows[low][1]+bias,rows[high][1])
        upper=min(rows[low][2],rows[high][2]-bias)
        summed=int(f32(rows[i][0])+0.5)+int(f32(rows[j][0])+0.5)+offset-1
        half=abs(summed)//2 * (-1 if summed<0 else 1)
        center=half-span//2
        next_lower=max(center,lower)
        previous_upper=min(center+span-1,upper)
        assert 0<=next_lower<=65535 and 0<=previous_upper<=65535
        rows[low][2]=previous_upper
        rows[high][1]=next_lower
        pairs=((low,10,previous_upper),(high,8,next_lower))
        if step==-1:
            pairs=pairs[::-1]
        writes.extend((ROWS+12*row+displacement,2,value) for row,displacement,value in pairs)
    return rows,writes


def run(image,rows,first,offset,span,bias,present=3):
    assert 0<=first<len(rows)
    data={p:bytearray(b"\xa5"*4096) for p in (HEADER,META,DESC,FLAGS,ROWS,MASK)}
    pack_into("<III",data[HEADER],4,META if present&1 else 0,DESC if present&2 else 0,FLAGS)
    pack_into("<I",data[HEADER],0x18,MASK)
    pack_into("<H",data[META],6,len(rows))
    pack_into("<H",data[META],10,offset)
    pack_into("<I",data[DESC],12,ROWS)
    pack_into("<H",data[FLAGS],2,span)
    pack_into("<H",data[FLAGS],6,bias)
    for i,(base,lower,upper) in enumerate(rows):
        pack_into("<fHH",data[ROWS],12*i+4,base,lower,upper)
    expected=[]
    calls=[]
    outcome=0
    classification="missing_pointer"
    extent=None
    if present==3:
        coords=[f32(r[0]) for r in rows]
        rounded=[int(v+0.5 if v>=0 else v-0.5) for v in coords]
        extent=max([0,*rounded])+offset-min([0,*rounded])
        expected=[(HEADER+0x10,4,extent)]
        calls=[(0x63d289ae,)]
        if min([0,*rounded])==0:
            assert 0<=extent<=4096
            classification="zero_origin"
            outcome=1
            expected.extend((MASK+i,1,0) for i in range(extent))
            intervals=((first,len(rows)-1),(first,0))
            after=rows
            for start,end in intervals:
                after,writes=oracle(after,start,end,offset,span,bias)
                expected.extend(writes)
                calls.append((0x63d28814,start,end))
        else:
            classification="nonzero_origin"
    allowed={(HEADER+4,4),(HEADER+8,4),(HEADER+12,4),(HEADER+16,4),(HEADER+24,4),(META+6,2),
             (META+10,2),(DESC+12,4),(FLAGS+2,2),(FLAGS+6,2)}
    for i in range(len(rows)):
        allowed.update(((ROWS+12*i+4,4),(ROWS+12*i+8,2),(ROWS+12*i+10,2)))
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {entry&~4095 for entry,_ in CODE}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    for p,b in data.items():
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p in (HEADER,ROWS,MASK) else 0))
        vm.mem_write(p,bytes(b))
    for i,r in enumerate(REGS):
        vm.reg_write(r,(HEADER,first)[i] if i<2 else 0x98210000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0xab78cdef11223344)
    reads,writes,visited=[],[],[]

    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==0x63d289ae:
            visited.append((pc,))
        if pc==0x63d28814:
            visited.append((pc,vm.reg_read(REGS[1]),vm.reg_read(REGS[2])))
    def access(_,kind,a,n,v,__):
        if SP-88<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            writes.append((a,n,v&((1<<(n*8))-1)))
            assert len(writes)<=len(expected) and writes[-1]==expected[len(writes)-1],(writes,expected)
        else:
            assert (a,n) in allowed,(hex(a),n)
            reads.append((a,n))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(ENTRY|1,RET,count=12000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REGS[0])==outcome
    assert visited==calls
    assert [vm.reg_read(r) for r in REGS[4:12]]==[0x98210000+i for i in range(4,12)]
    assert vm.reg_read(arm.UC_ARM_REG_D8)==0xab78cdef11223344
    assert writes==expected
    for a,n,v in writes:
        data[a&~4095][a&4095:(a&4095)+n]=v.to_bytes(n,"little")
    assert all(vm.mem_read(p,4096)==b for p,b in data.items())
    assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
    return [rows,first,offset,span,bias,present,classification,extent,reads,writes,visited]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    cases=[]
    records=(
        ((23.5,4,90),(27.25,9,89),(33,7,91),(47,20,100)),
        ((-17.75,1,90),(-7.5,9,94),(-0.5,5,88),(3.5,13,98)),
        ((74.75,25,76),(17.5,15,83),(24.5,13,81),(28.5,11,73)),
    )
    zero_origin_shapes=records[:1]+records[2:]+(
        ((-0.49,9,50),(0.0,11,51),(12.5,17,77)),
        ((0.0,1,33),(0.5,2,40)),
        ((0.0,0,30),),
    )
    for shape,offset,span,bias in product(zero_origin_shapes,(9,55,95),(1,8,17),(0,1,5)):
        for start in range(len(shape)):
            cases.append(run(image,shape,start,offset,span,bias))
    for shape,offset in product((records[1],((-0.5,9,50),(0,11,51),(12.5,17,77))),(0,55,95)):
        for start in range(len(shape)):
            cases.append(run(image,shape,start,offset,8,1))
    for mask in (0,1,2):
        cases.append(run(image,records[0],1,55,8,1,mask))
    cases.append(run(image,((0,0,20),),0,0,8,0))
    return {"image_sha256":SHA,"returns":len(cases),"zero_origin":sum(c[6]=="zero_origin" for c in cases),
            "nonzero_origin":sum(c[6]=="nonzero_origin" for c in cases),
            "missing_pointer":sum(c[6]=="missing_pointer" for c in cases),
            "endpoint_writes":sum(sum(ROWS<=addr<ROWS+4096 for addr,_,_ in c[-2]) for c in cases),
            "mask_writes":sum(sum(MASK<=addr<MASK+4096 for addr,_,_ in c[-2]) for c in cases),
            "digest":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the exact S9R panorama parent and its earlier E2042 grade."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SHA, stock

EDGE=(0x63d2915e,0x63d29026)
OUTGOING=((0x63d28a5a,0x63d289ae),(0x63d28a76,0x63d28814),(0x63d28a80,0x63d28814))
REFERENCES={"2037-avcam-panorama-vertical-extent-and-four-word-records.md",
            "2042-avcam-panorama-contribution-transfers-and-mask.md",
            "2044-avcam-panorama-adjacent-row-endpoints.md"}


def check(image,index,refs):
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (76,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()==[
            (*EDGE,"bl")]
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,target in ((EDGE[0],ENTRY),*OUTGOING):
        i,=cs.disasm(image[site-BASE:site-BASE+4],site)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    for ref in refs:
        for stem in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{stem}.jsonl"],text=True)
            assert all((int(row["va"],16) if isinstance(row["va"],str) else row["va"])!=ENTRY
                       for row in map(json.loads,rows.splitlines()))
        found=subprocess.run(["git","grep","-il",f"{ENTRY:08x}",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode==0,found.stderr
        assert {Path(line.split(":",1)[1]).name for line in found.stdout.splitlines()}<=REFERENCES
        e2042=subprocess.check_output(["git","show",f"{ref}:docs/evidence/2042-avcam-panorama-contribution-transfers-and-mask.md"],text=True)
        assert "| `0x63d28a44` | 76 | `0x63d29026` at `0x63d2915e` | DECOMPILED |" in e2042
    return {"image_sha256":SHA,"domain":"9R","denominator":58144,"va":hex(ENTRY),"indexed_bytes":76,
            "incoming":[hex(a) for a in EDGE],"outgoing":[[hex(a),hex(b)] for a,b in OUTGOING],
            "prior_grade":"DECOMPILED","grade_source":"E2042","refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["08782a75"]),indent=2))
```
