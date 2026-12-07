# E1983 — Panorama extent alignment, clipping and row parity

The original ILCE-6400 v2.00 ORIL image has 16,674,456 bytes mapped at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected first-party index assigns all three entries to S9R.

| Exact entry | Indexed bytes | Direct BL site or sites | Grade |
| --- | ---: | --- | --- |
| `0x63d2aa06` | 38 | `0x638bafea`, `0x638bb01a` in E1937's sweep-end owner | SPEC_READY |
| `0x63d2a028` | 98 | `0x63d29f40` in `0x63d29dee` | SPEC_READY |
| `0x63d2a08a` | 74 | `0x63d29f46` in `0x63d29dee` | SPEC_READY |

E1937's parent replay includes the first helper in an executed code range. It credits sweep-entry owners and leaves this exact helper ungraded. The other two functions are adjacent in the original call sequence. When the preceding prepared-field halfword is nonzero, the caller sign-extends that halfword for the translation. The parity pass then uses the same row descriptor. The original producer preceding this pair remains outside replay.

## Numeric contracts

- Extent packing takes a word-aligned pointer in r0, loads u16 extents from +0 and +2 and independently rounds each upward to a multiple of 64. It narrows each result to u16 and returns the first result in r0 bits 0–15 and the second in bits 16–31. Values from 65,473 through 65,535 round to 65,536 and narrow to zero. These synthetic boundary inputs establish local narrowing and imply no supported camera sizes. Neither input field is written.
- Translation takes a word-aligned descriptor in r0 and a signed offset in r1. Descriptor +0xc contains the aligned row pointer, +0x10 the u16 row count, and +0x14 the u16 upper extent. Each 12-byte row has u16 coordinates at +8 and +0xa. The function stores `max(2, left + offset)` at +8. It stores `right + offset` at +0xa if that sum is less than `extent − 2`, or `extent − 3` otherwise. Each comparison uses the signed word sum. The two stores occur in that order. The admitted normal domain has extent at least 5, a sign-extended s16 offset, translated lower value fitting after clamping, and nonnegative translated right value. The ordinary conditional branch and local result do not imply a particular interpolation or clipping interpretation outside this record layout.
- Parity uses the same record pointer and count. For each row, it increments an odd lower coordinate and stores it. It reads the new lower coordinate before checking its difference from the upper coordinate. If that difference is even, it decrements the upper coordinate and stores it. The admitted domain uses ordered nonempty coordinate spans with both adjusted outputs representable in u16. A zero row count leaves the rows untouched in both passes. Both functions return 1.

Each entry runs from its prologue through native return with its original local callees. The verifier checks ordered memory reads and writes outside the private stack, full record canaries, r0, SP and r4–r12. The 565 direct calls cover 361 extent pairs, 189 translation cases and 15 parity cases. Translation fixtures include negative, zero and positive shifts, lower clamping, values immediately below and at the upper threshold, and multiple independently populated rows. Parity fixtures exercise all four input parity pairings. Replay keeps input and output layouts private and disjoint.

The `panoramaSRotateLeftStitchImage` tag retains LOCATED. In its original owner, the reported word is loaded from separate state after the preceding coordination path. The E1867 sibling record writeback and these three helper contracts establish neither the producer of that status nor the pixel transform at the report.

## Reproduction

Place the accompanying scripts in the `PACKET` directory. Use Python with Unicorn 2.1.4 and Capstone 5.0.7. Run membership from the repository root with the corrected SQLite index for the pinned image. Optional Git refs check prior exact address mentions. The local check covers the main `21ac1d48` and the relevant peer heads through #401.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 21ac1d48
```

The twin receipts match SHA-256 `57a989b29aeec3775860ecb4ce297295f79dea4c96bed30562830a3d7f514d41`.

### verify.py

```python
"""Verify three original panorama geometry helpers on private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ALIGN,SHIFT,PARITY=0x63d2aa06,0x63d2a028,0x63d2a08a
STACK,DESC,ROWS,RET=(0x16000000+i*4096 for i in range(4))
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE={
    ALIGN:((ALIGN,0x63d2aa2c),(0x63d2af9e,0x63d2afb0),(0x635d9b28,0x635da022)),
    SHIFT:((SHIFT,0x63d2a08a),(0x63d2a024,SHIFT),(0x63d28742,0x63d28746),(0x63d28804,0x63d28814)),
    PARITY:((PARITY,0x63d2a0ce),(0x63d28742,0x63d28746),(0x63d28804,0x63d28814)),
}


def stock(path):
    image=Path(path).read_bytes()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def machine(image,entry,desc,rows,offset,read_expected,write_expected,result):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in sorted({p for a,z in CODE[entry] for p in range(a&~4095,(z+4095)&~4095,4096)}):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,permissions in ((STACK,u.UC_PROT_READ|u.UC_PROT_WRITE),(DESC,u.UC_PROT_READ),(ROWS,u.UC_PROT_READ|u.UC_PROT_WRITE)):
        vm.mem_map(p,4096,permissions)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(DESC,bytes(desc))
    vm.mem_write(ROWS,bytes(rows))
    for n,r in enumerate(REG):
        vm.reg_write(r,(DESC,offset&0xffffffff)[n] if n<2 else 0x8cad0000+n)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes=[],[]

    def code(_,address,size,__):
        assert any(a<=address<address+size<=z for a,z in CODE[entry]),hex(address)

    def access(_,kind,address,size,value,__):
        if SP-64<=address<address+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert (address,size) in read_expected,(hex(address),size)
            reads.append((address,size))
        else:
            assert size==2 and (address,value&65535) in write_expected,(hex(address),size)
            writes.append((address,value&65535))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(entry|1,RET,count=1200)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==result
    assert [vm.reg_read(r) for r in REG[4:]]==[0x8cad0000+i for i in range(4,13)]
    expected=bytearray(rows)
    for a,v in write_expected:
        pack_into("<H",expected,a-ROWS,v)
    assert vm.mem_read(ROWS,len(rows))==expected and vm.mem_read(DESC,len(desc))==desc
    assert reads==read_expected and writes==write_expected
    return result,writes


def row_case(image,entry,extent,offset,pairs,layout):
    desc,rows=bytearray(b"\xd4"*0x30),bytearray(b"\xa5"*4096)
    pack_into("<IHHH",desc,0xc,ROWS+layout,len(pairs),0x1357,extent)
    reads,writes=[],[]
    for i,(left,right) in enumerate(pairs):
        p=layout+12*i
        pack_into("<HH",rows,p+8,left,right)
        a=ROWS+p
        reads.extend(((DESC+0x10,2),(DESC+0xc,4),(a+8,2)))
        if entry==SHIFT:
            adjusted=left+offset
            end=right+offset
            reads.extend(((a+10,2),(DESC+0x14,2),(DESC+0xc,4)))
            writes.extend(((a+8,max(2,adjusted)&65535),
                           (a+10,(extent-3 if end>=extent-2 else end)&65535)))
        else:
            if left&1:
                writes.append((a+8,(left+1)&65535))
            reads.extend(((DESC+0xc,4),(a+10,2),(a+8,2)))
            if (right-(left+(left&1)))%2==0:
                writes.append((a+10,(right-1)&65535))
    reads.append((DESC+0x10,2))
    return machine(image,entry,desc,rows,offset,reads,writes,1)


def main(image):
    values=(0,1,2,63,64,65,127,128,129,511,512,513,1920,1080,4096,65471,65472,65473,65535)
    a=[]
    for x,y in product(values,repeat=2):
        expected=((-(-x//64)*64)&65535)|(((-(-y//64)*64)&65535)<<16)
        a.append(machine(image,ALIGN,pack("<HH",x,y),bytes(128),0,[(DESC,2),(DESC+2,2)],[],expected))
    s,p=[],[]
    for extent,offset,layout in product((32,64,400),(-8,-3,0,1,2,6,9),(0,16,44)):
        for pairs in ((),((9,19),),((9,13),(10,20),(11,19),(12,20),(13,extent-4))):
            s.append(row_case(image,SHIFT,extent,offset,pairs,layout))
    for layout in (0,20,32):
        p.append(row_case(image,PARITY,32,0,(),layout))
        for left,right in ((2,9),(2,10),(3,9),(3,10)):
            p.append(row_case(image,PARITY,32,0,((left,right),(left+4,right+8)),layout))
    print(json.dumps({"image_sha256":SHA,"alignment_returns":len(a),"shift_returns":len(s),
                      "parity_returns":len(p),"observation_sha256":sha256(json.dumps([a,s,p]).encode()).hexdigest()},
                     indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check the exact panorama helper entries, their direct callers and prior mentions."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ALIGN, SHIFT, PARITY, SHA, BASE, stock

ROWS={ALIGN:38,SHIFT:98,PARITY:74}
EDGES={
    ALIGN:((0x638bafea,0x638bae10),(0x638bb01a,0x638bae10)),
    SHIFT:((0x63d29f40,0x63d29dee),),
    PARITY:((0x63d29f46,0x63d29dee),),
}
EARLIER="docs/evidence/1937-avcam-panorama-sweep-admission.md"


def check(image,index,refs):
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
    for ref in refs:
        for va in ROWS:
            result=subprocess.run(["git","grep","-in",f"{va:08x}",ref,"--","docs"],text=True,capture_output=True)
            assert result.returncode in (0,1),(ref,result.stderr)
            for line in result.stdout.splitlines():
                assert va==ALIGN and line.startswith(f"{ref}:{EARLIER}:") and "0x638BAFD0" in line,line
    print(json.dumps({"image_sha256":SHA,"shard":"9R","index_functions":58144,
                      "rows":{hex(va):size for va,size in ROWS.items()},
                      "incoming_edges":{hex(va):[[hex(site),hex(caller)] for site,caller in edges]
                                        for va,edges in EDGES.items()},"checked_refs":refs},indent=2))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["21ac1d48"])
```
