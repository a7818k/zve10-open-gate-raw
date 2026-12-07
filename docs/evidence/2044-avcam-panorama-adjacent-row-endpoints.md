# E2044 — Panorama adjacent-row endpoint adjustment

The reference is the original stock ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-entry index assigns exact prologue `0x63d28814` (410 bytes) to S9R. The original parent `0x63d28a44` calls it at `0x63d28a76` and `0x63d28a80`. E2042 executes those calls only with equal indices, thereby observing the child's zero-iteration path. It grades the parent separately. This study covers the child's own normal multi-row contract.

Incoming r0 points to a private header with metadata, descriptor and parameter pointers at offsets +4, +8 and +0xc. Metadata +0xa supplies an unsigned offset. Descriptor +0xc points to the 12-byte rows. Each row has a binary32 coordinate at +4 and the u16 lower and upper endpoints at +8/+0xa. The parameter record supplies unsigned span at +2 and unsigned bias at +6. Missing metadata or descriptor returns zero with no row writes. Otherwise r1 and r2 are the starting and ending row indices. The loop visits adjacent pairs successively in the indicated direction, using the updated endpoints when a row is encountered again. Equal indices skip the loop and return 1.

For a pair at adjacent indices i and j, let lo be the smaller index and hi the larger. The stock implementation converts each coordinate to binary64, adds 0.5 and truncates toward zero. It adds the two resulting integers and the metadata offset, subtracts 1, then halves with truncation toward zero. The candidate lower boundary is that half minus `floor(span/2)`.

```text
lower_limit = max(lower[lo] + bias, lower[hi])
upper_limit = min(upper[lo], upper[hi] - bias)
lower[hi]   = max(candidate_lower, lower_limit)
upper[lo]   = min(candidate_lower + span - 1, upper_limit)
```

Ascending traversal writes the lower-index row's upper endpoint first. Descending traversal writes the higher-index row's lower endpoint first. Each visited pair receives exactly those two halfword stores. The function returns 1 after processing the interval. The two direction paths use different instructions to implement the same numerical limits. The cross-row clipping and unbiased candidate can be distinguished in the fixture matrix.

The admitted setup uses finite binary32 coordinates with signed intermediate conversions and arithmetic representable, a positive span and legal nonnegative row indices, and aligned and disjoint private metadata, descriptor, parameter and row records. Input and output endpoint values fit u16. The verifier is bounded to four prepared rows and uses all endpoint pairs, including multi-step forward and reverse traversals. Negative odd sums distinguish signed truncation from floor even after a boundary clamp. It checks both upper-limit branches, restored SP, r4–r11 and d8, exact ordered endpoint writes, restricted original code and allowed field reads, and unchanged sentinels across the full private pages. Neither actual image pixels nor external configuration behavior are exercised.

Both stock extractions reproduced 879 complete native returns and 2,184 exact halfword stores. Membership validates exact original call sites and the independent S9R denominator row, with no prior exact grade in merged `14eada64`, submitted `a2c3c52c`, the local E2040–E2043 heads, or aggregate `6008595e`. Earlier mentions describe an exclusive code bound or the E2042 zero-iteration calls. Only the child receives the proposed SPEC_READY grade.

## Reproduction

Save both scripts together under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. The default uses merged `14eada64`. Optional trailing local refs add overlap checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The identical twin receipt SHA-256 is `ce58d540cd2fe8906abc525cc5f91816eedd137d6024e6c6570684e651aff251`.

### verify.py

```python
"""Execute the stock panorama row-pair endpoint transfer on private image rows."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY = 0x635c6000,0x63d28814
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CODE=((0x63d28736,0x63d2873a),(0x63d28804,0x63d28814),(ENTRY,0x63d289ae))
STACK,HEADER,META,DESC,FLAGS,ROWS,RET=(0x19200000+i*4096 for i in range(7))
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
    return writes


def run(image,rows,first,last,offset,span,bias,present=3):
    assert 0<=first<len(rows) and 0<=last<len(rows)
    data={p:bytearray(b"\xa5"*4096) for p in (HEADER,META,DESC,FLAGS,ROWS)}
    pack_into("<III",data[HEADER],4,META if present&1 else 0,DESC if present&2 else 0,FLAGS)
    pack_into("<H",data[META],10,offset)
    pack_into("<I",data[DESC],12,ROWS)
    pack_into("<H",data[FLAGS],2,span)
    pack_into("<H",data[FLAGS],6,bias)
    for i,(base,lower,upper) in enumerate(rows):
        pack_into("<fHH",data[ROWS],12*i+4,base,lower,upper)
    expected=oracle(rows,first,last,offset,span,bias) if present==3 else []
    allowed={(HEADER+4,4),(HEADER+8,4),(HEADER+12,4),(META+10,2),(DESC+12,4),
             (FLAGS+2,2),(FLAGS+6,2)}
    for i in range(min(first,last),max(first,last)+1):
        allowed.update(((ROWS+12*i+4,4),(ROWS+12*i+8,2),(ROWS+12*i+10,2)))
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {entry&~4095 for entry,_ in CODE}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    for p,b in data.items():
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p==ROWS else 0))
        vm.mem_write(p,bytes(b))
    for i,r in enumerate(REGS):
        vm.reg_write(r,(HEADER,first,last)[i] if i<3 else 0x98210000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0xab78cdef11223344)
    reads,writes,visited=[],[],[]

    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        visited.append(pc)
    def access(_,kind,a,n,v,__):
        if SP-72<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            writes.append((a,n,v&((1<<(n*8))-1)))
            assert len(writes)<=len(expected) and writes[-1]==expected[len(writes)-1],(writes,expected)
        else:
            assert (a,n) in allowed,(hex(a),n)
            reads.append((a,n))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(ENTRY|1,RET,count=2400)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REGS[0])==int(present==3)
    assert [vm.reg_read(r) for r in REGS[4:12]]==[0x98210000+i for i in range(4,12)]
    assert vm.reg_read(arm.UC_ARM_REG_D8)==0xab78cdef11223344
    assert writes==expected
    for a,n,v in writes:
        data[ROWS][a-ROWS:a-ROWS+n]=v.to_bytes(n,"little")
    assert all(vm.mem_read(p,4096)==b for p,b in data.items())
    assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
    return [rows,first,last,offset,span,bias,present,reads,writes,visited]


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
    for rows,first,last,offset,span,bias in product(records,range(4),range(4),(55,95),(1,8,17),(0,1,5)):
        cases.append(run(image,rows,first,last,offset,span,bias))
    for first,last,span,bias in product((0,1),(0,1),(96,97),(0,1,5)):
        if first!=last:
            cases.append(run(image,records[1],first,last,0,span,bias))
    for mask in (0,1,2):
        cases.append(run(image,records[0],0,3,55,8,1,mask))
    pcs={pc for case in cases for pc in case[-1]}
    assert {0x63d28890,0x63d288ce,0x63d2890c,0x63d28950,0x63d28940,0x63d28984}<=pcs
    return {"image_sha256":SHA,"returns":len(cases),"field_writes":sum(len(case[-2]) for case in cases),
            "digest":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check S9R panorama endpoint helper ownership and prior mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SHA, stock

CALLS=((0x63d28a76,0x63d28a44),(0x63d28a80,0x63d28a44))
PRIOR={
    "1983-avcam-panorama-alignment-clipping-and-parity.md",
    "1996-avcam-panorama-overlap-edge-reuse-and-q15.md",
    "2003-avcam-panorama-row-overlap-and-allowance.md",
    "2026-avcam-panorama-row-coordinator.md",
    "2037-avcam-panorama-vertical-extent-and-four-word-records.md",
    "2042-avcam-panorama-contribution-transfers-and-mask.md",
}


def check(image,index,refs):
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (410,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(site,caller,"bl") for site,caller in CALLS]
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,_ in CALLS:
        instruction,=cs.disasm(image[site-BASE:site-BASE+4],site)
        assert (instruction.mnemonic,instruction.op_str)==("bl",f"#{ENTRY:#x}")
    for ref in refs:
        for stem in ("leaf-functions","setting-functions"):
            ledger=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{stem}.jsonl"],text=True)
            assert all(int(row["va"],16)!=ENTRY if isinstance(row["va"],str) else row["va"]!=ENTRY
                       for row in map(json.loads,ledger.splitlines()))
        found=subprocess.run(["git","grep","-in",f"{ENTRY:08x}",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1),found.stderr
        for hit in found.stdout.splitlines():
            _,path,_,line=hit.split(":",3)
            assert Path(path).name in PRIOR,hit
            if Path(path).name.startswith("2037-"):
                assert line.strip()=="(0x63d28736,0x63d2873a),(0x63d28804,0x63d28814))}",hit
    return {"image_sha256":SHA,"domain":"9R","denominator":58144,"va":hex(ENTRY),"indexed_bytes":410,
            "incoming":[[hex(site),hex(caller)] for site,caller in CALLS],"refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
