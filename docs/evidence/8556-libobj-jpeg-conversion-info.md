# E8556 — JPEG conversion descriptors and diagnostic selection

The stock ILCE-6400 v2.00 JPEG conversion information object holds two 28-byte descriptors. Rotation, file type and color space occupy the same relative word offsets in each. The source copy writes one descriptor at object+0xa0. The output getter returns the other from +0xbc. The firmware's diagnostic reports both and selects separate labels for conversion status and requested output size. This record moves 19 O9R tags and the O2A CAMERA tag from LOCATED to DECOMPILED. [Twenty receipts with instruction addresses](../libobj-map/jpeg-conversion-info.jsonl)

## Object identity and record transfer

At 0x009b8bac the allocation path takes its owner in r0 and a selection argument in r1. With r1 zero, 0x009b8bb8 requests 0x2dc bytes and 0x009b8bbe calls the constructor at 0x009b4aec. Its base at 0x009b4ab8 writes words 3, 0 and 0 at offsets +4, +8 and +0x0c. The constructor installs address point 0x0135b0a8 at 0x009b4b00. The relocated type information at 0x0135b0b0 identifies ObjConverterUtil::JpgCnvInfo. The store at 0x009b4b18 installs a monitor pointer at +0x2d8. At 0x009b4b80 and 0x009b4b8a, the constructor requests a 28-byte zero fill for +0xa0 and +0xbc respectively. Both original calls stopped at the Thumb veneer for memset with the correct destination, fill and length.

The import routine at 0x009b4c54 receives the object in r0 and optional record pointers. The selected source descriptor pointer is in the caller's third stack word, the output-size options pointer in the fourth. It copies 16 then 12 bytes into +0xa0 at 0x009b4cc4 and 0x009b4ccc. With size options present, 0x009b4d02 stores the leading 32-bit size at +0xd8 and the byte stores at 0x009b4d08..0x009b4d1a copy four option bytes to +0xdc..+0xdf. Five calls with distinct source and destination values returned through 0x009b4d5a. All other optional input buffers were null in these runs.

The output routine at 0x009b4d5e takes the object in r0, three output pointers in r1–r3 and further pointers on the stack. The destination descriptor output is the caller's second stack word. The stores at 0x009b4da4 and 0x009b4db0 copy all 28 bytes from +0xbc. The third stack word points to the size-options output. The routine copies the word from +0xd8 and four adjoining bytes into that output at 0x009b4db4..0x009b4dcc. Five calls returned at 0x009b4dfa with the destination descriptor and size options checked byte for byte. The fixture supplied the destination values. The code that produces them during an actual conversion remains open.

## Diagnostic contract

The Thumb diagnostic begins at 0x009b4f38 and returns on a zero second argument at 0x009b5aa4. Its final code on the enabled path is a tail call at 0x009b5aa0. A literal pool follows, up to the next indexed entry at 0x009b5ce4. The enabled prefix saves the object from r0 in r4 and passes the monitor from +0x2d8 in r0 and a format pointer in r1 to MonCtrl::ConPrintfMessage. Its first call at 0x009b4f52 stops at the undefined ARM PLT entry 0x001036dc. The following bounded runs start immediately before individual field loads. They reach that same import with the original selected format pointer. All selector fields below are 32-bit little-endian words.

| Field | Word offset | Original selector and output call | Meaning of values starting at zero |
| --- | --- | --- | --- |
| Conversion status | +0x08 | 0x009b4f98 reads through 0x009b4adc, call 0x009b4fe6 | Standby, processing, complete, error. Other values select the unknown conversion status. |
| Output image size | +0xd8 | 0x009b4ff8, call 0x009b5054 | ORG, SCN, VGA, THM, 4K2. |
| Rotation | +0xa8 / +0xc4 | 0x009b52dc / 0x009b552c, calls 0x009b5328 / 0x009b5578 | 0°, 90°, 180°, 270°. |
| File type | +0xac / +0xc8 | 0x009b532c / 0x009b557c, calls 0x009b5398 / 0x009b55e8 | JPG, MPO, RAW, MP4, AVCHD, M2PS. |
| Color space | +0xb0 / +0xcc | 0x009b539c / 0x009b55ec, calls 0x009b53e8 / 0x009b5638 | 601, 709, XV709, ADOBE. |
| Camera or media field | +0x180 | 0x009b568a, call 0x009b56b6 | CAMERA, MEDIA. |

The non-status selectors use UNKNOWN for unrecognized values. The preceding diagnostic headings distinguish the source group at 0x009b5172 from the destination group at 0x009b53f4. The corresponding record words are at +8, +0x0c and +0x10 within each descriptor. The verifier first reads seven fields from the actual transfer fixture without modifying them. It then varies each field independently over twelve inputs, poisoning the other selector fields with a distinct value to detect a wrong source record. This produced 108 fragment runs in addition to the seven transfer-fixture checks.

E2742 located the tags through code-to-string references. This verifier checks the original branch, monitor receiver and format address, including every indexed reference for each of the 20 newly graded tags. The remaining labels in the table provide context for the enumerations. Several have consumers elsewhere and receive no additional credit. The printed image-size codes establish no pixel dimensions. Actual rotation, color transformation, console output and status changes during conversion are beyond this diagnostic. [Prior tag-reference method](2742-libmpr-libobj-tag-string-xrefs.md)

## Reproduction

2026-12-02. Upstream base `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4 and SQLite 3.54.1. Both input SHA-256 checks passed. The fresh index reported 60,213 functions, 1,853 exports, 1,919 imports, 1,548 tags and 10 ABI items. Indexing produced no tracked-map changes.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/jpeg-conversion.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
for k in JpgCnvInfo 0x009b4f38 0x009b4aec E2742; do python -m tools.research.knowledge_map query "$k"; done
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8556-libobj-jpeg-conversion-info.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/jpeg-conversion-info.jsonl
```

All twenty JSONL rows reproduced. Image load base is zero. No allocations, clears or print results were synthesized. The enabled prefix stops at its first monitor call. The disabled prefix, base initializer and ten descriptor-transfer calls reached their original returns. The field checks stop at the actual monitor call and capture its arguments. The linker and allocator boundaries keep these tag contracts at DECOMPILED.

```python
import json
import os
import sqlite3
import struct
from collections import defaultdict
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, HEAP, REGS, RET_TRAP, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

image=Image(Path(os.environ["LIBOBJ"]))
db=sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri()+"?mode=ro",uri=True)
entry,sink=0x9b4f38,0x1036dc
assert db.execute("select min(vaddr) from functions where vaddr>?",(entry,)).fetchone()[0]==0x9b5ce4
assert image.plt[sink]["name"]=="_ZNK7MonCtrl16ConPrintfMessageEPKcz"
assert image.plt[sink]["name"] not in image.byname
e=Emu(image)
e.max_insns=256
e.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ | UC_PROT_EXEC)
obj=e.alloc(0x2dc,"conversion")
console=e.alloc(4,"monitor")
def reg(i):
    return e.uc.reg_read(REGS[i])
def put(addr,*values):
    e.uc.mem_write(addr,struct.pack("<"+"I"*len(values),*values))
def call(pc,args=(),stack=(),stop="return"):
    result=e.call(pc,args,stack)
    assert result[0]==stop,(hex(pc),result)
    if stop=="return":
        assert e.sp_out==STACK+STACK_SIZE-0x1000
    return e.r0
def insn(pc):
    return next(image.md.disasm(image.read(pc,4),pc,count=1))
def check_call(pc,destination):
    assert insn(pc).mnemonic in ("bl","blx") and insn(pc).op_str==f"#{destination:#x}"

# Allocation identity and the two initialized record spans.
call(0x9b8bac,(console,0),stop="plt")
assert reg(0)==0x2dc and e.uc.reg_read(UC_ARM_REG_PC)==0xfd974
check_call(0x9b8bbe,0x9b4aec)
got=(0x9b4afe+image.word(0x9b4c4c)+image.word(0x9b4c50))&0xffffffff
vtable=e.r32(got)
assert vtable==0x135b0a0
rtti=e.r32(vtable+4)
assert "JpgCnvInfo" in image.cstr(e.r32(rtti+4))
call(0x9b4ab8,(obj,))
assert [e.r32(obj+k) for k in (4,8,12)]==[3,0,0]
e.w32(obj+0x2d8,console)
for start,off in ((0x9b4b7a,0xa0),(0x9b4b84,0xbc)):
    e.uc.reg_write(REGS[4],obj)
    e.uc.reg_write(UC_ARM_REG_SP,STACK+STACK_SIZE-0x1000)
    e.stop=None
    e.uc.emu_start(start|1,RET_TRAP,count=32)
    assert e.uc.reg_read(UC_ARM_REG_PC)==0xffdb8 and image.plt[0xffdb8]["name"]=="memset"
    assert (reg(0),reg(1),reg(2))==(obj+off,0,28)
# Both the record import and export run through the original return with real buffers.
src=e.alloc(28,"source")
size_info=e.alloc(8,"output_size")
buffers=[e.alloc(n,"out"+str(n)) for n in (16,16,16,16,28,8,4,4,4,4)]
for n in (0,1,2,3,255):
    source_words=(n+8,n+9,n%4,n%6,n%4,n+15,n+16)
    dest_words=(n+20,n+21,(n+1)%4,(n+2)%6,(n+1)%4,n+24,n+25)
    put(src,*source_words)
    put(obj+0xbc,*dest_words)
    put(size_info,n,0x0d0c0b0a)
    call(0x9b4c54,(obj,0,0,0),(0,0,src,size_info,0,0,0,0,0,0))
    assert e.uc.mem_read(obj+0xa0,28)==struct.pack("<7I",*source_words)
    assert e.uc.mem_read(obj+0xbc,28)==struct.pack("<7I",*dest_words)
    assert e.uc.mem_read(obj+0xd8,8)==e.uc.mem_read(size_info,8)
    call(0x9b4d5e,(obj,*buffers[:3]),buffers[3:])
    assert e.uc.mem_read(buffers[4],28)==struct.pack("<7I",*dest_words)
    assert e.uc.mem_read(buffers[5],8)==e.uc.mem_read(size_info,8)
call(entry,(obj,0))
assert e.r0==obj and all(STACK<=addr<STACK+STACK_SIZE for _,addr,_,_ in e.writes)
call(entry,(obj,1),stop="plt")
assert e.uc.reg_read(UC_ARM_REG_PC)==sink and reg(0)==console

sizes="ORG SCN VGA THM 4K2".split()
rotation="0 90 180 270".split()
media="JPG MPO RAW MP4 AVCHD M2PS".split()
color="601 709 XV709 ADOBE".split()
status=["CNV_STATUS_"+x for x in ("STBY","PROCESSING","COMPLETE","ERR")]
# Each fragment begins at the original load or immediately before its getter.
specs=[
    (0x9b4f98,0x008,status,"CNV_STATUS_UNKNOWN",0x9b4fe6),
    (0x9b4ff8,0x0d8,sizes,"UNKNOWN",0x9b5054),
    (0x9b52dc,0x0a8,rotation,"UNKNOWN",0x9b5328),
    (0x9b532c,0x0ac,media,"UNKNOWN",0x9b5398),
    (0x9b539c,0x0b0,color,"UNKNOWN",0x9b53e8),
    (0x9b552c,0x0c4,rotation,"UNKNOWN",0x9b5578),
    (0x9b557c,0x0c8,media,"UNKNOWN",0x9b55e8),
    (0x9b55ec,0x0cc,color,"UNKNOWN",0x9b5638),
    (0x9b568a,0x180,["CAMERA","MEDIA"],"UNKNOWN",0x9b56b6)]
rows=[json.loads(line) for line in Path("docs/libobj-map/tag-xrefs.jsonl").read_text().splitlines()]
expected={r["tag"]:{(int(x[0],16),int(x[4],16)) for x in r["code_refs"]}
          for r in rows if r.get("code_refs") and {x[5] for x in r["code_refs"]}=={"0x009b4f38"}}
hits=defaultdict(set)
samples=defaultdict(int)
def observe(start,site,label):
    e.uc.reg_write(REGS[4],obj)
    e.uc.reg_write(UC_ARM_REG_SP,STACK+STACK_SIZE-0x1000)
    e.uc.reg_write(UC_ARM_REG_LR,RET_TRAP|1)
    e.stop=None
    e.count=0
    e.trace.clear()
    e.writes.clear()
    e.uc.emu_start(start|1,RET_TRAP,count=128)
    assert e.uc.reg_read(UC_ARM_REG_PC)==sink and reg(0)==console and site in e.trace
    assert all(STACK<=addr<STACK+STACK_SIZE for _,addr,_,_ in e.writes)
    pointer=reg(1)
    assert "["+label+"]" in image.cstr(pointer), (hex(start),label)
    return pointer

# Read the last transferred records as-is before varying individual enum values.
for index,val in ((1,n),(2,source_words[2]),(3,source_words[3]),(4,source_words[4]),
                  (5,dest_words[2]),(6,dest_words[3]),(7,dest_words[4])):
    start,_,choices,fallback,site=specs[index]
    observe(start,site,choices[val] if val<len(choices) else fallback)
for start,offset,choices,fallback,site in specs:
    check_call(site,sink)
    for value in (0,1,2,3,4,5,6,7,255,256,0x80000000,0xffffffff):
        # Distinct unselected words make accidental source/destination substitution visible.
        for _,other,_,_,_ in specs:
            e.w32(obj+other,0x12345678)
        e.w32(obj+offset,value)
        label=choices[value] if value<len(choices) else fallback
        pointer=observe(start,site,label)
        if label in expected:
            observed=[(pc,pointer) for pc in e.trace if (pc,pointer) in expected[label]]
            assert len(observed)==1
            hits[label].update(observed)
            samples[label]+=1
assert set(hits)==set(expected) and len(hits)==20
for label in sorted(hits):
    assert hits[label]==expected[label]
    print(json.dumps(dict(item=label,shard=next(r["domain"] for r in rows if r.get("tag")==label),grade="DECOMPILED",handler="0x009b4f38",
        uses=[f"0x{pc:08x}" for pc,_ in sorted(hits[label])],
        checked_selections=samples[label],stop="0x001036dc"),separators=(",",":")))
```
