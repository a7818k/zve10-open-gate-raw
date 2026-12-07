# E2042 — Panorama contribution transfers and mask initialization

This packet uses the 16,674,456-byte ILCE-6400 v2.00 ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Exact S9R entry | Indexed bytes | Original caller and BL | Proposed grade |
| --- | ---: | --- | --- |
| `0x63d2879a` | 48 | `0x63d28a90` at `0x63d28b1a` | SPEC_READY |
| `0x63d287ca` | 74 | `0x63d29026` at `0x63d291ca` | SPEC_READY |
| `0x63d28a44` | 76 | `0x63d29026` at `0x63d2915e` | DECOMPILED |

## Indexed contribution-table transfers

Both entries take an object in r0. Object +0x2c points to a writable table and object +4 points to metadata whose u16 field at +0xa supplies stride in words. A null table returns zero without accessing the metadata or sources. With a table, both entries return 1 even if no element is stored.

The first routine copies stride words from r2 to table word index `1 + stride × index`, with the index in r1. The first observed owner accumulates a local panorama row contribution array and uses it as the input here. The second routine reads its unsigned index from the descriptor halfword at +0x10 via the pointer at object +8. It copies `max(index−1,0)` words from object +0x14's source pointer to the same calculated table position. The copied words are unchanged regardless of their high bits. The original routines write in increasing address order.

The local contract uses distinct aligned records, readable original source lengths and enough writable table capacity for the computed span. Index×stride and address calculations must fit in the private array. Widths 0, 1, 3, and 7 and indices 0 through 4 exercise the zero-length and nonempty loops, plus null and non-null tables. The check enforces ordered writes and compares complete staged records around the result. This title describes local table transfers, with application-wide meanings of every table field outside scope.

## Rounded-extent parent

The original parent at `0x63d28a44` returns zero without performing the extent calculation if its metadata or row descriptor is absent. With both present, it calls E2037's `0x63d289ae` to write the rounded vertical extent at object +0x10. A nonzero returned origin leaves that extent write intact, returns zero, and skips clearing the byte mask at the pointer in object +0x18.

On the admitted one-row, index-zero paths with origin zero, the original clears exactly the first extent bytes of the mask, runs both calls to `0x63d28814` with equal endpoints and returns 1. Those two calls still read their local context, but take zero-iteration loops. This proof includes negative fractional and half-tie coordinates, both missing-pointer cases, positive coordinates and an empty clear span. The multi-row, zero-origin adjustment loops are outside the measured contract. DECOMPILED applies to the demonstrated parent behavior. E2037 cited this parent as a caller and graded only the separate extent callee.

All calls use aligned disjoint private data and a private stack. The harness bounds original code, verifies native r0, restored SP, r4–r11 and d8, and checks unchanged neighboring bytes. It supplies no substitute call results.

## Reproduction

Place the two scripts under `PACKET` and run from the repository root. Use Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The 152 native returns per extraction cover 80 transfer calls and 72 parent calls, including nine parent successes. Both receipts have SHA-256 `496180db4000f3b39e8753a775beb95138c01bd58662fe788c486ff4aa0d22b1`. Exact rows and original calls are verified against `14eada64`, `a2c3c52c` and `0ffb8c97`. No prior function credit was found.

### verify.py

```python
"""Replay stock panorama panorama contribution table copies and guarded mask initialization."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack, pack_into, unpack
import json
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
COPY,APPEND,PARENT=0x63d2879a,0x63d287ca,0x63d28a44
RANGES={COPY:((COPY,APPEND),(0x63d28736,0x63d2873a)),
        APPEND:((APPEND,0x63d28804),(0x63d28736,0x63d2873a),(0x63d28742,0x63d28746)),
        PARENT:((PARENT,0x63d28a90),(0x63d2872e,0x63d28732),(0x63d28736,0x63d2873a),
                (0x63d28804,0x63d28a44))}
OBJ,META,DESC,ROWS,SOURCE,STACK,RET=(0x1e300000+i*4096 for i in range(7))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]


def stock(path):
    blob=Path(path).read_bytes()
    assert __debug__ and len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    return blob


def replay(blob,entry,args,records,writes,result):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {lo&~4095 for lo,_ in RANGES[entry]}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,blob[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page,data in records.items():
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (OBJ,ROWS,SOURCE) else 0))
        vm.mem_write(page,data)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,args[i] if i<len(args) else 0x67410000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0x123456789abcdef0)
    actual=[]
    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in RANGES[entry]),hex(pc)
    def memory(cpu,kind,a,n,v,_):
        if SP-128<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert any(p<=a<a+n<=p+len(data) for p,data in records.items()),(hex(a),n)
        else:
            actual.append((a,n,v&((1<<(n*8))-1)))
            assert actual[-1]==writes[len(actual)-1], (hex(entry),args,actual[-1],writes[len(actual)-1])
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=4000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:]]==[0x67410000+i for i in range(4,12)]
    assert vm.reg_read(REG[0])==result&0xffffffff
    assert vm.reg_read(arm.UC_ARM_REG_D8)==0x123456789abcdef0
    assert actual==writes
    for page,before in records.items():
        after=bytearray(before)
        for a,n,v in writes:
            if page<=a<a+n<=page+len(after):
                after[a-page:a-page+n]=v.to_bytes(n,"little")
        assert vm.mem_read(page,len(after))==after
    return [entry,args,result,actual]


def copy(blob,entry,width,index,live):
    obj=bytearray(b"\xcd"*64)
    meta=bytearray(b"\xcd"*32)
    desc=bytearray(b"\xcd"*32)
    pack_into("<II",obj,4,META,DESC)
    pack_into("<I",obj,0x14,SOURCE)
    pack_into("<I",obj,0x2c,ROWS if live else 0)
    pack_into("<H",meta,0xa,width)
    pack_into("<H",desc,0x10,index)
    words=[(0xfedba9c8+0x3861ac*i)&0xffffffff for i in range(8)]
    count=width if entry==COPY else max(0,index-1)
    start=1+width*index
    writes=[(ROWS+4*(start+i),4,value) for i,value in enumerate(words[:count])] if live else []
    args=[OBJ,index,SOURCE] if entry==COPY else [OBJ]
    return [width,index,live,*replay(blob,entry,args,{OBJ:bytes(obj),META:bytes(meta),DESC:bytes(desc),
                  SOURCE:pack("<8I",*words),ROWS:b"\xa7"*256},writes,int(live))]


def parent(blob,height,coordinates,index,have_meta,have_desc):
    obj=bytearray(b"\xcd"*64)
    meta=bytearray(b"\xcd"*32)
    desc=bytearray(b"\xcd"*32)
    pack_into("<II",obj,4,META if have_meta else 0,DESC if have_desc else 0)
    pack_into("<I",obj,0x18,SOURCE)
    pack_into("<I",obj,0xc,META)
    pack_into("<HxxH",meta,6,len(coordinates),height)
    pack_into("<I",desc,12,ROWS)
    rows=b"".join(pack("<IfHH",0xa51728cd,y,2,5) for y in coordinates)+b"\xcd"*8
    writes=[]
    result=0
    if have_meta and have_desc:
        rounded=[int(y+(0.5 if y>=0 else -0.5)) for y in coordinates]
        lo=min([0,*rounded])
        hi=max([0,*rounded])
        extent=height+hi-lo
        writes=[(OBJ+16,4,extent)]
        if lo==0:
            assert len(coordinates)==1 and index==0
            writes.extend((SOURCE+i,1,0) for i in range(extent))
            result=1
    return [height,coordinates,have_meta,have_desc,*replay(blob,PARENT,[OBJ,index],{OBJ:bytes(obj),META:bytes(meta),DESC:bytes(desc),
                  SOURCE:b"\x66"*128,ROWS:rows},writes,result)]


def main(blob):
    copies=[copy(blob,entry,w,i,l) for entry,w,i,l in product((COPY,APPEND),(0,1,3,7),range(5),(False,True))]
    parents=[parent(blob,h,ys,0,m,d) for h,ys,m,d in product((0,1,29),
             ((0,),(3.5,),(-0.49,),(-0.5,),(-3.5,4.5),(2.5,-5.5)),(False,True),(False,True))]
    assert all(row[-2] in (0,1) for row in copies+parents)
    print(json.dumps({"image_sha256":SHA,"copy_returns":len(copies),"parent_returns":len(parents),
                      "parent_successes":sum(row[-2] for row in parents),
                      "case_sha256":sha256(json.dumps(copies+parents).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check exact panorama function attribution and source call edges."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, COPY, APPEND, PARENT, SHA, stock

ENTRIES=((COPY,48,0x63d28b1a,0x63d28a90),(APPEND,74,0x63d291ca,0x63d29026),
         (PARENT,76,0x63d2915e,0x63d29026))


def verify(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(a):
        op=next(decoder.disasm(image[a-BASE:a-BASE+4],a))
        return op.mnemonic,op.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for entry,size,site,caller in ENTRIES:
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=?",(entry,)).fetchall()==[(site,caller)]
            assert insn(site)==("bl",f"#{entry:#x}")
        assert insn(0x63d28a5a)==("bl","#0x63d289ae")
        assert all(insn(site)==("bl","#0x63d28814") for site in (0x63d28a76,0x63d28a80))
    for ref in refs:
        for entry,*_ in ENTRIES:
            result=subprocess.run(["git","grep","-il",f"{entry:x}",ref,"--","docs"],capture_output=True,text=True)
            assert result.returncode in (0,1)
            found=[line.split(":",1)[1] for line in result.stdout.splitlines()]
            assert not found or (entry==PARENT and all(
                f.startswith("docs/evidence/2037-") for f in found)),found
    return {"entries":[hex(row[0]) for row in ENTRIES],"shard":"9R","refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
