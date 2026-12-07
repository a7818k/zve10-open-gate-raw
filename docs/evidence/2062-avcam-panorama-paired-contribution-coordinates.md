# E2062 — Panorama traversal first-pair preparation

The reference is the stock ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns exact entry `0x63d28b26` (1,136 bytes) to S9R. The two stock calls at `0x63d28fda` and `0x63d29014` belong to `0x63d28f96`. Both calls from the verified owner to the E2054 accumulator `0x63d28a90` are distinct original edges at `0x63d28b5e` and `0x63d28c70`.

The admitted inputs are a prepared object and two row indices in r1 and r2, with private, disjoint and aligned records. Object +4 and +8 point to metadata and the row descriptor. Object +0xc points to the parameter record, +0x20/+0x24 hold separate writable contribution arrays, and +0x2c points to the contribution table. The first original E2054 call accumulates the starting row's segments into the +0x20 array and publishes that contribution row in the table. The metadata u16 at +0xa supplies the work stride. The parameter halfword at +2 supplies the span. The original sets the iteration bound to the absolute index difference and saves half the span using an unsigned right shift.

Missing metadata or descriptor returns zero before either accumulator executes. Equal indices perform the first accumulation, then return 1 with no adjacent-row reads or second accumulation. The proof checks the original native return, restored registers and stack, table and work writes, and full memory canaries.

For unequal indices the original first pair uses the starting row and its next neighbor in the traversal direction. Each 12-byte descriptor row stores a binary32 coordinate at +4 and u16 endpoints at +8/+0xa. The parent widens each pair coordinate to binary64, adds 0.5, and truncates toward zero. It adds the work stride minus one to the two converted values and halves that sum with truncation toward zero. That midpoint is saved on the original stack before the second accumulator, along with the two converted coordinates and the retained stride, span, half span and iteration bound. With lo and hi denoting the smaller and larger row indices, the lower limit in r9 is `max(lower[lo] + bias, lower[hi])`, and the upper limit in r8 is `min(upper[lo], upper[hi] − bias)`, where bias comes from parameter +6. Both directions execute original implementations of those formulas. The second accumulator receives the selected neighbor index and the +0x24 array. The replay stops at `0x63d28c74` after it returns, before the subsequent adjustment loop. The original row table is unchanged through this boundary.

Fixtures use all index pairs in three four-row arrays, stride 0/4/8, span 1/8 and bias 0/1/5. Coordinates include finite positive and negative fractions. Segment lists include signed contributions, overlap and empty lists, with every accessed index and work/table capacity bounded. The 867 runs include 219 original returns and 648 exact first-pair stops, checking 14,544 ordered stores into the work arrays and contribution table. The comparison checks exact accumulator arguments, retained numerical operands and full private pages. The admitted fixture supplies zero in r3. Later traversal decisions, mask changes, output endpoints and rendered pixels lie outside this proof. No completed return is claimed for unequal indices.

Membership checks the exact S9R denominator row and both incoming and outgoing original BL pairs. E2054 mentions this owner as the caller of the separately credited accumulator. The exact enclosing start has no prior grade on merged `14eada64` or aggregate `6796f96d`. The new evidence supports LOCATED for this owner. No child or tag receives credit.

## Reproduction

Save both scripts in `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Optional trailing revisions add overlap checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 6796f96d
```

Both stock extractions produce receipt SHA-256 `b9a37461beb893fa995a17abb5f9c9e7ee2ff92541f14072417102a6cff7689c`.

### verify.py

```python
"""Execute the original panorama contribution accumulator on private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE,ENTRY=0x635c6000,0x63d28b26
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK,OBJ,META,HEAD,SEG,ACC,NEXT,TABLE,DESC,ROWS,FLAGS,RET=(
    0x1d000000+i*4096 for i in range(12))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
ARRAY=0x63d28a90
STOP=0x63d28c74
CODE=((ENTRY,STOP),(0x63d28f6e,0x63d28f8c),(ARRAY,ENTRY),(0x63d28736,0x63d28742),(0x63d27d48,0x63d27d52),
      (0x63d27856,0x63d2785e),(0x63d27876,0x63d27880),(0x63d27942,0x63d27946),
      (0x63d2879a,0x63d287ca),(0x63d28804,0x63d28814))
SEGMENTS=(
    ((3,0,12,0,4),),
    ((7,1,2,2,3),(2,0,6,2,2)),
    ((8,1,12,1,5),(19,0,13,0,3)),
    (),
)


def f32(value):
    return unpack("<f",pack("<f",value))[0]


def case(image,rows,start,end,stride,span,bias,present):
    assert 0<=start<len(rows)==4 and 0<=end<len(rows)
    pages={addr:bytearray(b"\xa5"*4096) for addr in
           (OBJ,META,HEAD,SEG,ACC,NEXT,TABLE,DESC,ROWS,FLAGS)}
    pack_into("<III",pages[OBJ],4,META if present&1 else 0,DESC if present&2 else 0,FLAGS)
    pack_into("<II",pages[OBJ],0x20,ACC,NEXT)
    pack_into("<I",pages[OBJ],0x2c,TABLE)
    pack_into("<H",pages[META],0xa,stride)
    pack_into("<III",pages[META],0x30,len(rows),len(rows),HEAD)
    pack_into("<I",pages[DESC],12,ROWS)
    pack_into("<H",pages[FLAGS],2,span)
    pack_into("<H",pages[FLAGS],6,bias)
    for i,(value,low,high) in enumerate(rows):
        pack_into("<fHH",pages[ROWS],12*i+4,value,low,high)
    for i,segments in enumerate(SEGMENTS):
        pack_into("<III",pages[HEAD],16*i+4,len(segments) if stride else 0,0,SEG+0x40*i)
        for j,segment in enumerate(segments):
            pack_into("<5H",pages[SEG],0x40*i+10*j,*segment)
    visits,expected=[],[]
    pair=None
    stop=RET
    if present==3:
        work=[(start,ACC)]
        if start!=end:
            stop=STOP
            step=1 if start<end else -1
            nearby=start+step
            work.append((nearby,NEXT))
            values=[int(f32(rows[i][0])+0.5) for i in (start,nearby)]
            total=sum(values)+stride-1
            middle=abs(total)//2 * (-1 if total<0 else 1)
            lo,hi=sorted((start,nearby))
            lower=max(rows[lo][1]+bias,rows[hi][1])
            upper=min(rows[lo][2],rows[hi][2]-bias)
            pair=[*values,middle,lower,upper]
        for index,buf in work:
            values=[0]*stride
            visits.append((ARRAY,OBJ,index,buf))
            expected.extend((buf+4*i,4,0) for i in range(stride))
            for left,lo,right,hi,weight in (SEGMENTS[index] if stride else ()):
                for i in range(lo,hi+1):
                    values[i]=(values[i]+(right-left)*weight)&0xffffffff
                    expected.append((buf+4*i,4,values[i]))
            expected.extend((TABLE+4*(1+stride*index+i),4,v) for i,v in enumerate(values))
    allowed={(OBJ+off,4) for off in (4,8,0xc,0x20,0x24,0x2c)}
    allowed.update(((META+0xa,2),(META+0x30,4),(META+0x34,4),(META+0x38,4),
                    (DESC+12,4),(FLAGS+2,2),(FLAGS+6,2)))
    for index,segments in enumerate(SEGMENTS):
        allowed.update(((HEAD+16*index+4,4),(HEAD+16*index+12,4)))
        allowed.update((SEG+0x40*index+10*j+off,2) for j in range(len(segments)) for off in (0,2,4,6,8))
    if stop==STOP:
        for index in (start,nearby):
            allowed.update((ROWS+12*index+off,n) for off,n in ((4,4),(8,2),(10,2)))
    allowed.update((buf+4*i,4) for buf in (ACC,NEXT) for i in range(stride))
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    mapped_code=set()
    for lo,hi in CODE:
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page not in mapped_code:
                vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
                vm.mem_write(page,image[page-BASE:page-BASE+4096])
                mapped_code.add(page)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for p,v in pages.items():
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p in (ACC,NEXT,TABLE) else 0))
        vm.mem_write(p,bytes(v))
    for i,r in enumerate(REG):
        vm.reg_write(r,(OBJ,start,end,0)[i] if i<4 else 0x92410000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0x11223344ab78cdef)
    actual,stores,reads=[],[],[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==ARRAY:
            actual.append((pc,*(vm.reg_read(r) for r in REG[:3])))
    def memory(_,kind,a,n,v,__):
        if SP-176<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            stores.append((a,n,v&0xffffffff))
            assert len(stores)<=len(expected) and stores[-1]==expected[len(stores)-1],(stores,expected)
        else:
            assert (a,n) in allowed,(hex(a),n)
            reads.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,stop,count=2600)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    assert actual==visits and stores==expected
    if stop==RET:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[0])==int(present==3)
        assert [vm.reg_read(r) for r in REG[4:12]]==[0x92410000+i for i in range(4,12)]
        assert vm.reg_read(arm.UC_ARM_REG_D8)==0x11223344ab78cdef
    else:
        frame=vm.reg_read(arm.UC_ARM_REG_SP)
        assert frame==SP-112
        states=[unpack("<i",vm.mem_read(frame+off,4))[0] for off in (0x14,0x20,0x34)]
        states.extend(unpack("<i",vm.reg_read(REG[i]).to_bytes(4,"little"))[0] for i in (9,8))
        assert states==pair,(states,pair)
        setup=[unpack("<I",vm.mem_read(frame+off,4))[0] for off in (0x2c,0x30,0x38,0x3c)]
        assert setup==[stride,span,span//2,abs(end-start)]
    for a,n,v in stores:
        pages[a&~4095][a&4095:(a&4095)+n]=v.to_bytes(n,"little")
    assert all(vm.mem_read(p,4096)==v for p,v in pages.items())
    assert all(vm.mem_read(a,32)==b"\xa5"*32 for a in (SP,STACK))
    return [rows,start,end,stride,span,bias,present,stop,pair,reads,stores,visits]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    fixtures=(
        ((23.5,4,90),(27.25,9,89),(33,7,91),(47,20,100)),
        ((-17.75,1,90),(-7.5,9,94),(-0.5,5,88),(3.5,13,98)),
        ((74.75,25,76),(17.5,15,83),(24.5,13,81),(28.5,11,73)),
    )
    records=[case(image,rows,start,end,stride,span,bias,3)
             for rows,start,end,stride,span,bias in product(fixtures,range(4),range(4),(0,4,8),(1,8),(0,1,5))]
    records.extend(case(image,fixtures[0],1,2,4,8,2,present) for present in (0,1,2))
    return {"image_sha256":SHA,"cases":len(records),"returns":sum(c[7]==RET for c in records),
            "first_pair_stops":sum(c[7]==STOP for c in records),"field_writes":sum(len(c[-2]) for c in records),
            "case_sha256":sha256(json.dumps(records).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the exact S9R panorama traversal owner and prior child-only evidence."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ARRAY, ENTRY, SHA, stock

INCOMING=((0x63d28fda,0x63d28f96),(0x63d29014,0x63d28f96))
PRIOR="2054-avcam-panorama-contribution-accumulator.md"


def check(image,index,refs):
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (1136,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(site,parent,"bl") for site,parent in INCOMING]
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,target in [(site,ENTRY) for site,_ in INCOMING]+[(0x63d28b5e,ARRAY),(0x63d28c70,ARRAY)]:
        i,=cs.disasm(image[site-BASE:site-BASE+4],site)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        matches=subprocess.run(["git","grep","-in",f"{ENTRY:08x}",ref,"--","docs"],
                               text=True,capture_output=True)
        assert matches.returncode in (0,1),matches.stderr
        for match in matches.stdout.splitlines():
            _,path,_,line=match.split(":",3)
            assert Path(path).name==PRIOR
            assert any(token in line for token in ("original panorama owner","CODE=((ENTRY,0x63d28b26)",
                                                  "INCOMING=((0x63d28b5e,0x63d28b26)")),line
    return {"image_sha256":SHA,"domain":"9R","denominator":58144,"va":hex(ENTRY),"indexed_bytes":1136,
            "incoming":[[hex(site),hex(parent)] for site,parent in INCOMING],"refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
