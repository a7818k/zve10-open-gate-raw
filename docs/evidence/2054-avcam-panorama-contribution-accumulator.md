# E2054 — Panorama contribution accumulation by row interval

The reference is the original ILCE-6400 v2.00 ORIL image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns exact entry `0x63d28a90` (150 bytes) to S9R. The original panorama owner `0x63d28b26` calls it at `0x63d28b5e` and `0x63d28c70`. E2042 verified the table-copy child `0x63d2879a` and identified the original call from this parent at `0x63d28b1a`. This packet grades only the enclosing accumulator.

The function receives a private object in r0, an index in r1, and a writable work array in r2. Object +4 points to metadata. A null metadata pointer returns zero without reading any other object field or modifying the work array or destination. Otherwise metadata +0xa supplies the u16 work-array stride in words. The function copies three words from metadata +0x30 to its local stack record. The third copied word points to the 16-byte indexed records. Indexed record +4 is a 32-bit segment count, and +0xc points to consecutive 10-byte segments. The original loop compares its segment index as signed. The admitted count is nonnegative, and the segment array contains that many complete entries.

The original first zeros every work word. Each segment supplies five little-endian u16 values in order: left value, lower index, right value, upper index, and weight. For each index from lower to upper inclusive, the routine adds `(right − left) × weight` to that work word modulo 2³². A reversed range contributes no writes. Different ranges can overlap. The work array sees cumulative values in original segment order. These local record labels describe the arithmetic, with the units and upstream meaning of the segment values left open.

The original table-copy child receives the same object, index, and work pointer after accumulation. With object +0x2c nonnull, it copies the stride words in order into the table beginning at word index `1 + stride × index`. A null table suppresses the copy but preserves the work-array result. The accumulator returns 1 after the child in both cases. A zero stride with an empty segment list performs no array stores.

The admitted setup uses aligned and disjoint object, metadata, table, work and segment records, valid indices, nonnegative segment count and sufficient capacity for all accessed elements. Non-reversed segment ranges stay within the work stride. The cases cross metadata and table presence, index 0 through 4, tested strides 0/1/4/8, and empty, singleton, disjoint, overlapping and reversed ranges. Independent fixtures detect signed negative contributions, zero contributions and low-word wrapping. The modular arithmetic examples verify local instruction semantics and do not establish valid external image sizes.

Both stock extractions reproduced 180 native returns, 2,380 ordered non-stack reads and 840 ordered stores. The verifier runs the original initialization, address helpers and table copy without substitutions. It checks the child arguments, the return register, SP, r4–r11 and full private pages with surrounding canaries. The evidence supports SPEC_READY for the named entry in the admitted local domain. Consumers of the resulting contribution table and rendered image behavior remain outside the proof.

Membership verifies original BL sites and exact denominator ownership. Main `14eada64` and aggregate `a709aa0c` contain no prior exact grade for this entry. E2042's parent mention identifies the child call, and E2048 uses this address only as an exclusive code bound. No existing child, tag, or command grade changes.

## Reproduction

Save both scripts together under `PACKET`. From the repository root use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Optional trailing revisions check other prior local refs.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 a709aa0c
```

Twin receipt SHA-256 is `4e610b765b0b90a8844b321e460c97c6f0c87779625e423783848bccf367651d`.

### verify.py

```python
"""Execute the original panorama contribution accumulator on private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY=0x635c6000,0x63d28a90
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK,OBJ,META,HEAD,SEG,ACC,TABLE,RET=(0x19400000+i*4096 for i in range(8))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
COPY=0x63d2879a
CODE=((ENTRY,0x63d28b26),(0x63d28736,0x63d28742),(0x63d27d48,0x63d27d52),
      (0x63d27856,0x63d2785e),(0x63d27876,0x63d27880),(0x63d27942,0x63d27946),
      (COPY,0x63d287ca))


def case(image,index,stride,segments,present,table):
    assert 0<=stride<=16 and 0<=index<=4
    pages={addr:bytearray(b"\xa5"*4096) for addr in (OBJ,META,HEAD,SEG,ACC,TABLE)}
    pack_into("<I",pages[OBJ],4,META if present else 0)
    pack_into("<I",pages[OBJ],0x2c,TABLE if table else 0)
    pack_into("<H",pages[META],0xa,stride)
    pack_into("<III",pages[META],0x30,5,7,HEAD)
    for slot in range(5):
        p=16*slot
        pack_into("<III",pages[HEAD],p+4,0,0,SEG+0x100)
    pack_into("<III",pages[HEAD],16*index+4,len(segments),0,SEG)
    for j,seg in enumerate(segments):
        pack_into("<5H",pages[SEG],10*j,*seg)
    writes=[]
    expected_reads=[(OBJ+4,4)]
    coverage={}
    if present:
        expected_reads.extend(((META+0xa,2),(OBJ+4,4),(META+0x30,4),(META+0x34,4),(META+0x38,4)))
        # A difference can be negative; original MUL and ADD keep the low word.
        weights=[0]*stride
        writes.extend((ACC+4*i,4,0) for i in range(stride))
        header=HEAD+16*index
        for j,(left,low,right,high,weight) in enumerate(segments):
            assert low<stride and high<stride
            expected_reads.extend(((header+4,4),(header+12,4)))
            expected_reads.extend((SEG+10*j+off,2) for off in (2,0,4,6,8))
            contribution=(right-left)*weight
            for i in range(low,high+1):
                expected_reads.append((ACC+4*i,4))
                weights[i]=(weights[i]+contribution)&0xffffffff
                writes.append((ACC+4*i,4,weights[i]))
        expected_reads.extend(((header+4,4),(OBJ+0x2c,4)))
        if table:
            expected_reads.extend(((OBJ+4,4),(META+0xa,2)))
            expected_reads.extend((ACC+4*i,4) for i in range(stride))
            writes.extend((TABLE+4*(1+stride*index+i),4,v) for i,v in enumerate(weights))
        coverage={"end_words":weights}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in {lo&~4095 for lo,_ in CODE}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for p,v in pages.items():
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p in (ACC,TABLE) else 0))
        vm.mem_write(p,bytes(v))
    for i,r in enumerate(REG):
        vm.reg_write(r,(OBJ,index,ACC)[i] if i<3 else 0x92310000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    trace,stores,reads=[],[],[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==COPY:
            trace.append((pc,*(vm.reg_read(r) for r in REG[:3])))
    def memory(_,kind,a,n,v,__):
        if SP-56<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            stores.append((a,n,v&0xffffffff))
            assert len(stores)<=len(writes) and stores[-1]==writes[len(stores)-1],(stores,writes)
        else:
            reads.append((a,n))
            assert len(reads)<=len(expected_reads) and reads[-1]==expected_reads[len(reads)-1],(reads,expected_reads)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,RET,count=2400)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(REG[0])==int(present)
    assert [vm.reg_read(r) for r in REG[4:12]]==[0x92310000+i for i in range(4,12)]
    assert trace==([(COPY,OBJ,index,ACC)] if present else [])
    assert stores==writes and reads==expected_reads
    for a,n,v in stores:
        pages[a&~4095][a&4095:(a&4095)+n]=v.to_bytes(n,"little")
    assert all(vm.mem_read(p,4096)==v for p,v in pages.items())
    assert all(vm.mem_read(a,32)==b"\xa5"*32 for a in (SP,STACK))
    return [index,stride,segments,present,table,coverage,reads,stores]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    specs=(
        (0,()),(1,()),(4,()),(8,()),
        (1,((10,0,19,0,3),)),
        (4,((10,0,20,2,3),(19,1,12,3,2),(2,3,6,3,1))),
        (4,((32,3,5,1,87),(12,1,9,1,0),(2,0,2,3,10))),
        (8,((13,1,3,7,1),(2,3,5,5,2),(3,0,8,0,4),(2,3,8,3,1))),
        (4,((0,0,65535,3,65535),(0,1,65535,2,65535),(65535,2,0,3,65535))),
    )
    cases=[case(image,index,stride,segments,present,table)
           for index,(stride,segments),present,table in product(range(5),specs,(False,True),(False,True))]
    return {"image_sha256":SHA,"returns":len(cases),"reads":sum(len(c[-2]) for c in cases),"stores":sum(len(c[-1]) for c in cases),
            "case_sha256":sha256(json.dumps(cases).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the exact S9R contribution accumulator and prior child-only evidence."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, COPY, ENTRY, SHA, stock

INCOMING=((0x63d28b5e,0x63d28b26),(0x63d28c70,0x63d28b26))
PRIOR={
    "2042-avcam-panorama-contribution-transfers-and-mask.md",
    "2048-avcam-panorama-mask-and-row-endpoint-passes.md",
}


def check(image,index,refs):
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (150,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(site,parent,"bl") for site,parent in INCOMING]
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,target in [(site,ENTRY) for site,_ in INCOMING]+[(0x63d28b1a,COPY)]:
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
            assert Path(path).name in PRIOR
            if Path(path).name.startswith("2048-"):
                assert line.strip()=="CODE=((0x63d2872e,0x63d28732),(0x63d28736,0x63d2873a),(0x63d28804,0x63d28a90))"
            else:
                assert any(token in line for token in ("0x63d2879a","(PARENT,0x63d28a90)","COPY,48,0x63d28b1a"))
    return {"image_sha256":SHA,"domain":"9R","denominator":58144,"va":hex(ENTRY),"indexed_bytes":150,
            "incoming":[[hex(site),hex(parent)] for site,parent in INCOMING],"refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
