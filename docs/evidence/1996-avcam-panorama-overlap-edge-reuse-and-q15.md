# E1996 — Panorama interval overlap, edge reuse and Q15 packing

The original ILCE-6400 v2.00 ORIL contains 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-entry index assigns these four exact Thumb entries to S9R. E1983 describes distinct panorama extent and row helpers. Its prior credits are separate from this packet.

| Exact entry | Indexed bytes | Direct BL sites | Grade |
| --- | ---: | --- | --- |
| `0x63d2a0f2` | 104 | `0x63d2a33a` | SPEC_READY |
| `0x63d2a15a` | 72 | `0x63d2a37c` | SPEC_READY |
| `0x63d2a41c` | 44 | `0x63d2a756`, `0x63d2a7da` | SPEC_READY |
| `0x63d2a448` | 162 | `0x63d2a7d2` | SPEC_READY |

## Adjacent intervals and edge reuse

The first two entries use the same aligned private layout. Incoming r0 points to a record with a metadata pointer at +4, a row descriptor pointer at +8 and, for edge reuse, a flag-record pointer at +0xc. The metadata halfword at +6 is the row count. The row descriptor word at +0xc points to the first 12-byte row. Each row carries a binary32 base at +4 and unsigned halfword lower and upper coordinates at +8 and +0xa.

The interval check forms `f32(base[i] + upper[i])` and `f32(base[i+1] + lower[i+1])` and subtracts the latter from the former in binary32. Return 0 on the first difference below 4.0, otherwise 1. Counts 0 and 1 require no row reads and return 1. Forty direct returns cover threshold and adjacent-pair cases with finite inputs and finite intermediate values.

The edge pass checks flag-record byte +5 as unsigned. For values up to 2, it returns the row count without writing the rows. For larger values and counts of at least three, it copies row 2's lower coordinate to row 1 and row `count−3`'s upper coordinate to row `count−2`, in that order using zero-based row indices. Its r0 return in that case is the copied upper coordinate. The sixty cases cover counts 3 through 6 on both sides of the gate. Smaller counts with the gate enabled are outside the contract.

## Q15 coordinate records

Both packers use the stock quantizer at `0x638b9d70`. It multiplies an input by 32,768 in binary32, widens that product to binary64, adds 0.5 and converts to a signed word by truncation. The contract covers nonnegative finite values with representable signed-word results. The quantizer runs natively and has no separate index row. Its binary32 scale literal is checked against the pinned image.

- The scalar packer takes a private header in r0 and a separate 12-byte input in r1. If the header pointer field at +4 is zero, return 0. Otherwise the input supplies two floats followed by two u16 values. Write the first quantized float to the published record at +0x14, the zero-extended halfwords to +0x1c and +0x20, and the second quantized float to +0x18 in that order. Return 1.
- The batch packer takes a private header in r0, a nonnegative row count in r1 and a separate 12-byte source-row array in r2. If either header pointer at +4 or +8 is zero, return 0 without output writes. Otherwise put count and the +8 pointer into offsets +0/+4 of the +4 record, then convert each source row into three words at offsets +0/+4/+8 of a 16-byte destination row. A source row has two floats `x, y` and two unsigned halfwords `lower, upper`. The three words are `q15(x)`, `q15(f32(y + lower))` and `q15(f32(f32(y + upper) + 1))`. Return 1. With both pointers present and count zero, the two header writes still occur.

The verifier checks native return at all four prologues, exact prescribed ordered writes and full private record contents, and restricts non-stack reads and original code fetches. Restored SP, r4–r12 and d8 are checked. It observes 128 native returns, comprising 40 interval checks, 60 edge passes, 8 scalar packs and 20 batch packs. Each pointer in the admitted domain is aligned and addresses a disjoint readable or writable record as appropriate. Parent composition and the pixel image outputs remain outside the proof.

## Reproduction

Use Python with Unicorn 2.1.4 and Capstone 5.0.7. Place the two scripts together under `PACKET` and supply both local original extractions and the corrected SQLite index. Run from the repository root. The local membership audit checked main and relevant peers through #411, including #405's exact leaf roster.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" e888e0ba db2a70ef
```

Both receipts have SHA-256 `99c39ecd01e41311f8d332f4dc7a809e0e44af781e73e34f2851ad8301f8cdea`.

### verify.py

```python
"""Verify four original panorama geometry functions on disjoint local records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OVERLAP,EDGE,SCALAR,BATCH=0x63d2a0f2,0x63d2a15a,0x63d2a41c,0x63d2a448
QUANT=0x638b9d70
STACK,A,B,C,D,E,RET=(0x1a000000+i*4096 for i in range(7))
SP=STACK+0x800
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
ROW=((0x63d2872e,0x63d28732),(0x63d28804,0x63d28814))
CODE={OVERLAP:((OVERLAP,0x63d2a15a),*ROW),EDGE:((EDGE,0x63d2a1a2),*ROW),
      SCALAR:((SCALAR,0x63d2a448),(QUANT,0x638b9d92)),
      BATCH:((BATCH,0x63d2a4dc),(QUANT,0x638b9d92))}


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    assert unpack_from("<f",data,0x638b9d94-BASE)==(32768.0,)
    return data


def f32(x):
    return unpack("<f",pack("<f",x))[0]


def q15(x):
    return int(f32(x*32768)+0.5)


def vm_run(image,entry,args,records,allowed_reads,expected_writes,result):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({a&~4095 for a,_ in CODE[entry]}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    writable={p for p,_,_ in expected_writes}
    for a,record in records.items():
        perms=u.UC_PROT_READ|(u.UC_PROT_WRITE if any(a<=p<a+len(record) for p in writable) else 0)
        vm.mem_map(a,4096,perms)
        vm.mem_write(a,bytes(record))
    for i,r in enumerate(R):
        vm.reg_write(r,args[i] if i<len(args) else 0x97230000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    d8=0xabcd001122334455
    vm.reg_write(arm.UC_ARM_REG_D8,d8)
    trace,writes=[],[]

    def code(_,pc,n,__):
        assert any(a<=pc<pc+n<=b for a,b in CODE[entry]),hex(pc)
        trace.append(pc)

    def access(_,kind,a,n,v,__):
        if SP-48<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            writes.append((a,n,v&((1<<(8*n))-1)))
            assert writes[-1]==expected_writes[len(writes)-1],writes
        else:
            assert (a,n) in allowed_reads,(hex(a),n)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(entry|1,RET,count=600)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in R[4:]]==[0x97230000+i for i in range(4,13)]
    assert vm.reg_read(R[0])==result and vm.reg_read(arm.UC_ARM_REG_D8)==d8
    assert writes==expected_writes
    for addr,data in records.items():
        after=bytearray(data)
        for target,n,v in writes:
            if addr<=target<addr+len(data):
                after[target-addr:target-addr+n]=v.to_bytes(n,"little")
        assert vm.mem_read(addr,len(after))==after
    return [entry,result,len(trace),writes]


def geometry(image,entry,rows,gate=0):
    parent,meta,desc,table,flags=(bytearray(b"\xa5"*n) for n in (0x20,0x20,0x20,0x80,0x20))
    pack_into("<III",parent,4,B,C,E)
    pack_into("<H",meta,6,len(rows))
    pack_into("<I",desc,12,D)
    flags[5]=gate
    for i,(base,left,right) in enumerate(rows):
        pack_into("<fHH",table,12*i+4,base,left,right)
    reads={(A+4,4),(A+8,4),(B+6,2),(C+12,4)}
    writes=[]
    if entry==OVERLAP:
        for i in range(len(rows)):
            reads.update(((D+12*i+4,4),(D+12*i+8,2),(D+12*i+10,2)))
        result=int(all(f32(f32(base+right)-f32(next_base+next_left))>=4
                       for (base,_,right),(next_base,next_left,_) in zip(rows,rows[1:])))
    else:
        reads.update(((A+12,4),(E+5,1)))
        result=len(rows)
        if gate>2:
            reads.update(((D+2*12+8,2),(D+(len(rows)-3)*12+10,2)))
            result=rows[-3][2]
            writes=[(D+12+8,2,rows[2][1]),(D+(len(rows)-2)*12+10,2,result)]
    return vm_run(image,entry,[A],{A:parent,B:meta,C:desc,D:table,E:flags},reads,writes,result)


def packed(image,entry,present,rows):
    obj,meta,inp,out=(bytearray(b"\xa5"*n) for n in (0x20,0x40,0x80,0x80))
    pack_into("<II",obj,4,B if present&1 else 0,D if present&2 else 0)
    reads={(A+4,4),(A+8,4),(0x638b9d94,4)}
    writes=[]
    result=0
    if entry==SCALAR:
        x,y,l,r=rows[0]
        pack_into("<ffHH",inp,0,x,y,l,r)
        args=[A,C]
        if present&1:
            reads.update(((C,4),(C+4,4),(C+8,2),(C+10,2)))
            writes=[(B+0x14,4,q15(x)),(B+0x1c,4,l),(B+0x20,4,r),(B+0x18,4,q15(y))]
            result=1
    else:
        args=[A,len(rows),C]
        if present==3:
            writes=[(B,4,len(rows)),(B+4,4,D)]
            result=1
        for i,(x,y,l,r) in enumerate(rows):
            p=12*i
            pack_into("<ffHH",inp,p,x,y,l,r)
            if present==3:
                reads.update(((C+p,4),(C+p+4,4),(C+p+8,2),(C+p+10,2)))
                values=(q15(x),q15(f32(y+l)),q15(f32(f32(y+r)+1)))
                writes.extend((D+16*i+4*j,4,v) for j,v in enumerate(values))
    return vm_run(image,entry,args,{A:obj,B:meta,C:inp,D:out},reads,writes,result)


def main(image):
    cases=[]
    for x1,x2,gap in product((0,0.25,8.75),(0,0.5,8),(3,4,5,7)):
        cases.append(geometry(image,OVERLAP,((x1,2,20),(x2,20-gap,29))))
    for n in (0,1):
        cases.append(geometry(image,OVERLAP,((1,4,9),)*n))
    for seq in ((0,1,2),(2,1,0)):
        cases.append(geometry(image,OVERLAP,tuple((float(i),8,13) for i in seq)))
    for n,flag,bias in product((3,4,5,6),(0,1,2,3,255),(0,11,73)):
        cases.append(geometry(image,EDGE,tuple((float(i),bias+i*2+3,bias+i*5+17) for i in range(n)),flag))
    samples=((2.25,3.125,31,53),(7.5,0.125,2,9),(0.5/32768,2.5/32768,4,11),(1996.125,2016,512,768))
    for row,present in product(samples,(0,1)):
        cases.append(packed(image,SCALAR,present,(row,)))
    for n,present in product(range(5),range(4)):
        cases.append(packed(image,BATCH,present,samples[:n]))
    tally={hex(e):sum(row[0]==e for row in cases) for e in CODE}
    print(json.dumps({"image_sha256":SHA,"returns":tally,"total":len(cases),
                      "case_sha256":sha256(json.dumps(cases).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check exact S9R panorama rows, incoming branches and known prior credits."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, OVERLAP, EDGE, SCALAR, BATCH, QUANT, stock

ROWS={OVERLAP:104,EDGE:72,SCALAR:44,BATCH:162}
EDGES={OVERLAP:((0x63d2a33a,0x63d2a318),),EDGE:((0x63d2a37c,0x63d2a318),),
       SCALAR:((0x63d2a756,0x63d2a724),(0x63d2a7da,0x63d2a76a)),
       BATCH:((0x63d2a7d2,0x63d2a76a),)}

def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def main(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,caller,"bl") for site,caller in EDGES[va]]
            for site,_ in EDGES[va]:
                i,=d.disasm(image[site-BASE:site-BASE+4],site)
                assert (i.mnemonic,int(i.op_str[1:],0))==("bl",va)
        assert db.execute("SELECT va FROM function WHERE va=?",(QUANT,)).fetchall()==[]
    for ref in refs:
        rows=[json.loads(line) for line in git("show",ref+":docs/avcam-map/leaf-functions.jsonl").splitlines()]
        assert not ({int(row["va"],16) for row in rows}&ROWS.keys())
        result=subprocess.run(["git","grep","-inE","|".join(f"{va:08x}" for va in ROWS),ref,"--","docs"],
                              text=True,capture_output=True)
        assert result.returncode==1 and not result.stdout,(ref,result.stderr,result.stdout)
    print(json.dumps({"image_sha256":SHA,"domain":"9R","denominator":58144,
                      "rows":{hex(va):size for va,size in ROWS.items()},
                      "incoming":{hex(va):[[hex(site),hex(caller)] for site,caller in edges]
                                  for va,edges in EDGES.items()},"checked_refs":refs},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["e888e0ba","db2a70ef"])
```
