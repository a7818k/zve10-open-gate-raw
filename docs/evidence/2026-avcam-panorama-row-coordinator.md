# E2026 — Panorama row assembly and overlap rejection

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-entry index assigns exact prologue `0x63d2a318` (140 bytes) to S9R. Original setup sequences at `0x638b9a30` and `0x638b9a48` resolve the same word at `0x645aa270` to table `0x644fdf08` and store table +8 into their object. Its first callable word at `0x644fdf10` is Thumb pointer `0x63d2a319`. The index contains no direct incoming BL for this entry. Replay enters that exact routine directly.

The parent stores r1 (metadata) at object +4 and r2 (row descriptor) at +8. It takes the flags pointer from object +0xc and derives the input-step pointer from metadata +0x2c. The admitted domain requires the u16 counts at metadata +6 and descriptor +0x10 to match. Descriptor +0xc points to writable 12-byte rows and +0x14 contains the u16 extent. Flag byte +0 supplies the base margin. Step records are 0x48 bytes wide with binary32 x and y increments at +0/+4. All these records and the private stack are separate and aligned.

The parent calls the original E2008 initializer, which writes row zero even when the logical count is zero. It initializes x and y to positive zero, then accumulates each lane with one binary32 addition per later row. Each row starts with endpoints `margin` and `extent − 1 − margin`. It then calls the E1996 adjacent overlap check. For each neighbor pair it computes `f32(f32(y[i] + upper[i]) − f32(y[i+1] + lower[i+1]))`. The first value below 4 returns 0 from the parent, preserving initialized rows and both written object pointers.

On acceptance the parent uses the low four bits of the u32 at flags +8 in this original order, then returns 1.

| Bit | Original child | Effect on the initialized records |
| ---: | --- | --- |
| 0 | `0x63d2a0f0` | Executes an immediate return. |
| 1 | `0x63d2a252` | E2003 pair correction using the distance from flags byte +5 and the u16 allowance at flags +2. |
| 2 | `0x63d2a1a2` | E2003 pair correction using flags byte +4 with zero allowance. |
| 3 | `0x63d2a15a` | E1996 edge-coordinate reuse. If flags byte +5 exceeds 2, copy row 2's lower endpoint to row 1 and row count−3's upper endpoint to row count−2. |

The pair correction visits ascending row pairs spaced by `(flag_byte − 1) & 0xffff`. It takes the positive excess above the allowance, halves in binary32, rounds up, then subtracts from the first row's upper endpoint and adds to the second row's lower endpoint. Passes see endpoint writes from earlier passes. The replay covers finite binary32 inputs and intermediate sums, `2 × margin < extent`, representable unsigned adjustments and u16 endpoint results, and enough storage for every input and output row. When option bit 3 is active and the flags byte +5 exceeds 2, the admitted domain requires at least three rows. The fixture counts are 0, 1, 2, 3 and 5, and pair-control bytes range from 1 through 3. Host code only initializes fixtures and checks results. All original local numerical dependencies execute unchanged.

The mathematical oracle checks which helpers run, their sequence, 13,146 ordered non-stack writes across 669 complete original returns, and whole private pages with surrounding canaries. The instruction and access fences bound every guest fetch and data access to the admitted regions and fields. The replay distinguishes 481 accepts and 188 rejects and checks integer and quarter-pixel overlap cases below, at and above 4, including rejection on the second pair after a successful first pair. It uses four extent/margin pairs and covers all 16 option masks, ignored higher bits, unequal pair distances, allowance changes and early bypasses. Native return value, SP, r4–r11 and d8 are checked. This supports SPEC_READY for the coordinator. No prior child or tag grade changes. The resulting panorama pixels and external callers remain outside the proof.

A second verifier runs the same entry with no user-installed code or memory callbacks. It directly checks all three output rows, their neighbors and the installed object pointers for two successive overlaps of 3.75, 4 and 4.25 in all combinations at three extents. With optional adjustments disabled, 12 of 27 calls accept and 15 reject. In all 27 calls the output contains the three initialized rows, including on rejection.

Membership checks exact prologue ownership, the table provenance and original outbound BL instructions. The audit finds the entry only as an earlier caller mention in E1996, E2003 and E2008, with no standalone credit in main `14eada64` or `fe028e27`.

## Reproduction

Place the three scripts together under `PACKET`. From the repository root use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Optional trailing revisions add local overlap checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
python "$PACKET/plain.py" "$ORIL_IMAGE"
python "$PACKET/plain.py" "$ORIL_REEXTRACTED_IMAGE"
```

Both stock image extractions produce receipt SHA-256 `aa0b48e236f9f11483f64a89c6696f69bb2bff68e3aa3155e0e98473c1cd144f`.

### verify.py

```python
"""Execute the stock panorama row assembly and its entire numerical helper chain."""
from hashlib import sha256
from itertools import product
import json
from math import ceil
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY = 0x635c6000, 0x63d2a318
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK,OBJ,META,DESC,FLAGS,TABLE,STEP,RET = (0x1c000000+i*4096 for i in range(8))
SP = STACK+0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((0x63d2a0f0,0x63d2a388),(0x63d29a1a,0x63d29ad6),(0x63d2872e,0x63d28732),
        (0x63d2873a,0x63d2873e),(0x63d28804,0x63d28814),(0x63d297da,0x63d297de),
        (0x63ab41cc,0x63ab4254),(0x63ac3b00,0x63ac3c40),(0x63ac3fc0,0x63ac4060),(0x63ac4088,0x63ac409a))
OPTIONAL = (0x63d2a0f0,0x63d2a252,0x63d2a1a2,0x63d2a15a)


def f32(x):
    return unpack("<f",pack("<f",x))[0]


def word(x):
    return unpack("<I",pack("<f",x))[0]


def oracle(count,extent,margin,steps,mask,flags,allowance):
    x=y=0.0
    rows=[]
    writes=[(OBJ+4,4,META),(OBJ+8,4,DESC)]
    for i in range(max(1,count)):
        if i:
            dx,dy=steps[i-1]
            x,y=f32(x+f32(dx)),f32(y+f32(dy))
        upper=extent-1-margin
        rows.append([x,y,margin,upper])
        writes.extend((TABLE+12*i+off,n,v) for off,n,v in
                      ((0,4,word(x)),(4,4,word(y)),(8,2,margin),(10,2,upper)))

    def excess(i,j):
        return f32(f32(rows[i][1]+rows[i][3])-f32(rows[j][1]+rows[j][2]))

    if any(excess(i,i+1)<4 for i in range(count-1)):
        return 0,writes,[]

    for bit,flag,deduction in ((2,flags[1],allowance),(4,flags[0],0)):
        if mask&bit:
            distance=(flag-1)&65535
            for i in range(count-distance):
                j=i+distance
                surplus=f32(excess(i,j)-deduction)
                if surplus>0:
                    adjust=ceil(f32(surplus*0.5))
                    rows[i][3]-=adjust
                    rows[j][2]+=adjust
                    assert 0<=rows[i][3]<=65535 and 0<=rows[j][2]<=65535
                    writes.extend(((TABLE+12*i+10,2,rows[i][3]),(TABLE+12*j+8,2,rows[j][2])))
    if mask&8 and flags[1]>2:
        assert count>=3
        writes.extend(((TABLE+12+8,2,rows[2][2]),(TABLE+12*(count-2)+10,2,rows[count-3][3])))
    return 1,writes,[entry for bit,entry in enumerate(OPTIONAL) if mask&(1<<bit)]


def run(image,count,extent,margin,steps,mask,flags,allowance):
    records={page:bytearray(b"\xa5"*4096) for page in (OBJ,META,DESC,FLAGS,TABLE,STEP)}
    pack_into("<I",records[OBJ],12,FLAGS)
    pack_into("<H",records[META],6,count)
    pack_into("<I",records[META],0x2c,STEP)
    pack_into("<I",records[DESC],12,TABLE)
    pack_into("<H",records[DESC],0x10,count)
    pack_into("<H",records[DESC],0x14,extent)
    pack_into("<BxHBB",records[FLAGS],0,margin,allowance,*flags)
    pack_into("<I",records[FLAGS],8,mask)
    for i,(dx,dy) in enumerate(steps):
        pack_into("<ff",records[STEP],0x48*i,dx,dy)
    result,writes,optional=oracle(count,extent,margin,steps,mask,flags,allowance)
    allowed={(OBJ+4,4),(OBJ+8,4),(OBJ+12,4),(META+6,2),(META+0x2c,4),
             (DESC+12,4),(DESC+0x10,2),(DESC+0x14,2),(FLAGS,1),(FLAGS+2,2),
             (FLAGS+4,1),(FLAGS+5,1),(FLAGS+8,4)}
    for i in range(max(count,1)):
        allowed.update((TABLE+12*i+off,n) for off,n in ((0,4),(4,4),(8,2),(10,2)))
    for i in range(len(steps)):
        allowed.update(((STEP+0x48*i,4),(STEP+0x48*i+4,4)))

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {va&~4095 for va,_ in CODE}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for page,data in records.items():
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (OBJ,TABLE) else 0))
        vm.mem_write(page,bytes(data))
    for i,r in enumerate(REG):
        vm.reg_write(r,(OBJ,META,DESC)[i] if i<3 else 0x91200000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0x11223344ab78cdef)

    actual,visits=[],[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (*OPTIONAL,0x63d29a1a,0x63d2a0f2):
            visits.append(pc)
    def access(_,kind,a,n,v,__):
        if SP-128<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            actual.append((a,n,v&((1<<(n*8))-1)))
            assert actual[-1]==writes[len(actual)-1],(actual[-1],writes[len(actual)-1])
        else:
            assert (a,n) in allowed,(hex(a),n)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(ENTRY|1,RET,count=6000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==result
    assert [vm.reg_read(r) for r in REG[4:12]]==[0x91200000+i for i in range(4,12)]
    assert vm.reg_read(arm.UC_ARM_REG_D8)==0x11223344ab78cdef
    assert visits==[0x63d29a1a,0x63d2a0f2,*optional]
    assert actual==writes
    for a,n,v in writes:
        struct_offset=a&4095
        records[a&~4095][struct_offset:struct_offset+n]=v.to_bytes(n,"little")
    assert all(vm.mem_read(page,4096)==data for page,data in records.items())
    return [count,extent,margin,steps,mask,flags,allowance,result,visits,actual]


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    return data


def verify(image):
    cases=[]
    for low,delta,count,(flag_pair,allowance) in product(range(16),(0,1,2,3),(3,5),
                (((2,2),0),((2,3),3),((3,3),7),((2,3),23))):
        # The delta makes the initial adjacent overlap exactly 3, 4, 5 or 6.
        extent,margin=96,8
        step=extent-1-2*margin-(3+delta)
        increments=tuple((i/8,step) for i in range(count-1))
        cases.append(run(image,count,extent,margin,increments,low,flag_pair,allowance))
    for n,mask in product((0,1,2),(0,1,2,4,8,15,0x80000000)):
        cases.append(run(image,n,96,8,((0.75,7.5),)*max(0,n-1),mask,(1,2),0))
    # Positive passes with overlap larger than the normal near-threshold fixtures.
    for flags,mask in product(((1,2),(2,2),(2,3),(3,3)),(0,1,2,4,8,15,0xa000000f)):
        cases.append(run(image,5,96,8,((0.75,7.5),(1,0.25),(0.25,7.5),(-1,0)),mask,flags,9))
    # Exactly representable quarter-pixel discriminators, including a later failure.
    for (extent,margin),first,second,mask in product(((32,1),(111,12),(641,47)),
            (3.75,4.0,4.25),(3.75,4.0,4.25),(0,3,12,15)):
        full=extent-1-2*margin
        increments=((0.5,full-first),(-0.25,full-second))
        cases.append(run(image,3,extent,margin,increments,mask,(2,3),7))
    return {"image_sha256":SHA,"cases":len(cases),"accepted":sum(row[-3] for row in cases),
            "rejected":sum(not row[-3] for row in cases),"field_writes":sum(len(row[-1]) for row in cases),
            "case_sha256":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify exact panorama coordinator ownership, calls and original method table."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, OPTIONAL, SHA, stock

EDGES=((0x63d2a334,0x63d29a1a),(0x63d2a33a,0x63d2a0f2),
       *zip((0x63d2a34c,0x63d2a35c,0x63d2a36c,0x63d2a37c),OPTIONAL))
ALLOWED_RECORDS={"1996-avcam-panorama-overlap-edge-reuse-and-q15.md",
                 "2003-avcam-panorama-row-overlap-and-allowance.md",
                 "2008-avcam-panorama-row-initializer.md"}


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def instruction(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (140,"code","prologue")]
        assert not db.execute("SELECT site_va FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()
    for site,target in EDGES:
        assert instruction(site)==("bl",f"#{target:#x}")
    for first,second,pc,table_setup in (
            (0x638b9a40,0x638b9a44,0x638b9a38,((0x638b9a34,"add","r3, pc"),
             (0x638b9a36,"ldr","r3, [r3, r2]"),(0x638b9a38,"adds","r3, #8"),(0x638b9a3a,"str","r3, [r0]"))),
            (0x638b9a68,0x638b9a6c,0x638b9a5a,((0x638b9a56,"add","r5, pc"),
             (0x638b9a58,"ldr","r3, [r5, r3]"),(0x638b9a5a,"adds","r3, #8"),(0x638b9a5c,"str","r3, [r4]")))):
        assert all(instruction(site)==(op,args) for site,op,args in table_setup)
        got=(word(first)+word(second)+pc)&0xffffffff
        assert got==0x645aa270
        assert word(got)==0x644fdf08 and word(word(got)+8)==ENTRY|1
    for ref in refs:
        ledger=subprocess.check_output(["git","show",ref+":docs/avcam-map/leaf-functions.jsonl"],text=True)
        assert not any(int(json.loads(line)["va"],16)==ENTRY for line in ledger.splitlines())
        result=subprocess.run(["git","grep","-il","63d2a318",ref,"--","docs"],
                              text=True,capture_output=True)
        assert result.returncode in (0,1),result.stderr
        assert all(name.split(":docs/evidence/")[-1] in ALLOWED_RECORDS for name in result.stdout.splitlines())
    return {"image_sha256":SHA,"domain":"9R","denominator":58144,"va":hex(ENTRY),"indexed_bytes":140,
            "method_slot":"0x644fdf10","outbound_calls":[[hex(a),hex(b)] for a,b in EDGES],"refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64","fe028e27"]),indent=2))
```

### plain.py

```python
"""Independently check the four-unit overlap boundary without observation callbacks."""
from itertools import product
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as arm
from verify import BASE, CODE, ENTRY, stock


def check(image):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in sorted({a & ~4095 for a, _ in CODE}):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    stack, obj, meta, desc, options, rows, steps, end = (0x12400000+4096*i for i in range(8))
    for page in (stack, obj, rows):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for page in (meta, desc, options, steps):
        vm.mem_map(page, 4096, u.UC_PROT_READ)
    vm.mem_map(end, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    outcomes = []
    for (extent, margin), gap1, gap2 in product(((32,1),(111,12),(641,47)),
                                                (3.75,4.0,4.25),(3.75,4.0,4.25)):
        # With all optional adjustments off, the two gaps decide only the return.
        upper = extent-1-margin
        y1, y2 = upper-margin-gap1, upper-margin-gap2
        vm.mem_write(meta+6, pack("<H",3))
        vm.mem_write(meta+0x2c, pack("<I",steps))
        vm.mem_write(desc+12, pack("<IH",rows,3))
        vm.mem_write(desc+0x14, pack("<H",extent))
        vm.mem_write(options, pack("<BxHBBxxI", margin,7,2,3,0))
        vm.mem_write(steps, pack("<ff",0.5,y1))
        vm.mem_write(steps+0x48, pack("<ff",-0.25,y2))
        vm.mem_write(obj, b"\xcc"*12+pack("<I",options))
        vm.mem_write(rows-4, b"\xcc"*44)
        for reg, value in ((arm.UC_ARM_REG_R0,obj),(arm.UC_ARM_REG_R1,meta),
                           (arm.UC_ARM_REG_R2,desc),(arm.UC_ARM_REG_SP,stack+2048),
                           (arm.UC_ARM_REG_LR,end|1)):
            vm.reg_write(reg,value)
        vm.emu_start(ENTRY|1,end,count=6000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==end and vm.reg_read(arm.UC_ARM_REG_SP)==stack+2048
        result=vm.reg_read(arm.UC_ARM_REG_R0)
        assert result==int(gap1>=4 and gap2>=4)
        assert vm.mem_read(obj,16)==b"\xcc"*4+pack("<III",meta,desc,options)
        expected=b"".join(pack("<ffHH",x,y,margin,upper) for x,y in ((0,0),(0.5,y1),(0.25,y1+y2)))
        assert vm.mem_read(rows-4,44)==b"\xcc"*4+expected+b"\xcc"*4
        outcomes.append(result)
    assert (len(outcomes),sum(outcomes))==(27,12)
    print("27 complete calls: 12 accepted, 15 rejected")


if __name__=="__main__":
    check(stock(Path(sys.argv[1])))
```
