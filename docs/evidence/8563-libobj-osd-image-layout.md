# E8563 — OSD image placement and mute input

The stock OSD caller takes an array of 32-byte layer records. It sends each layer's source dimensions, target rectangle and image address to the display-data provider in descending index order. An empty array still produces an image-size entry with count zero. A second entry handles mute. Only an argument equal to 1 sets its mute byte.

Twenty-two O9R imports advance from LOCATED to DECOMPILED on caller-side evidence. The receipt gives the mangled import, call instruction, ARM PLT address and GOT slot for each. Actual composition order, the meaning of the image address, provider storage, output pixels and display timing remain open. [Per-import receipts](../libobj-map/O9R-osd-image-layout.jsonl)

## How a layer becomes a provider call

SQLite gives adjacent unwind starts bounding three routines. Capstone Thumb decoding and Unicorn execution agree on the call sites. Addresses are ELF virtual addresses at load base zero. The regular caller occupies the interval 0x00711ec4–0x0071211c, the clear caller 0x00711758–0x00711808 and the mute caller 0x0071168c–0x00711758. Ends are exclusive. Unwind intervals can contain literal pools.

At the regular entry r0 points to the context, r1 to the records and r2 holds their unsigned count. The helper called at 0x711ed8 tests the word at context+0x28. Zero reaches the external assertion at 0xfdad0. With three distinct nonzero values the original prefix reached the standard OSD constructor at 0xfe7f4. It passed the outer stack object in r0, the words at context+0x1c and +0x24 in r1 and r2, and zero in r3.

The caller constructs the image entry at frame+4 and sends the count at 0x711f18. At 0x711f1c it computes the end pointer with a left shift by five. At 0x711f22 it decrements the index before submitting the layer. The loop steps back by 32 bytes at 0x71209e. Counts 0 through 6 selected exactly the expected sequence of indices and addresses. Zero goes straight to the publication path at 0x7120a6. The separate clear caller sets count zero at 0x7117a2 and publishes at 0x7117ac.

Each indexed setter receives the image entry in r0, index in r1 and value in r2. The geometry reads below zero-extend each halfword. Six distinct byte patterns exercised all seven transfers, including fields with the top bit set. In a separate two-layer fixture, layer 1 of source size 320 × 240 supplied a target size of 160 × 120 at (24, 16) and an opaque address word of 0x13572468.

| Layer offset | Width | Value | Load instruction | Setter call |
| ---: | ---: | --- | --- | --- |
| +0 | 2 | Target X | 0x711f4c | 0x711f50 |
| +2 | 2 | Target Y | 0x711f58 | 0x711f5c |
| +4 | 2 | Target height | 0x711f70 | 0x711f74 |
| +6 | 2 | Target width | 0x711f64 | 0x711f68 |
| +8 | 2 | Source height | 0x711f40 | 0x711f44 |
| +10 | 2 | Source width | 0x711f34 | 0x711f38 |
| +12 | 2 | Signed format code | 0x711f78 | 0x711f92 for 2 or 4 |
| +16 | 4 | Target, channel and transparency flags | 0x711f96, 0x712008, 0x712018 | 0x712004, 0x712014, 0x712090 |
| +20 | 4 | Image address word | 0x711f28 | 0x711f2c |

Formats 2 and 4 select 0 and 1 respectively at 0x711f92. Other format codes bypass this setter. At 0x712004 the target value is the low two bits of the flags. At 0x712014 the channel is bit 10. The read orientation at 0x71209a is always 1 on this path. The probe checked all 256 low-byte values and three high-bit combinations for target and channel.

Bit 0 also enables the target change check at 0x711f96. The caller compares target width, height and format against the three halfwords at context+0x3c, +0x3e and +0x40. Changing any one field reached the original notification helper at 0x711e9e from 0x711fd4. Its arguments were 1, 0x22, the layer index and the signed target width, followed on the stack by signed height and format. A high-bit fixture yielded width −2, height −32766 and format −1. The continuation at 0x711fd8 wrote exactly three halfwords back to the cache. The helper's downstream effects remain open.

For format 4 the default transparency value is flags bit 4. Setting that bit for four other format codes reached diagnostic helper 0x70fcb8 at 0x71202e. The subsequent path has a zero default. The regular caller attempts a configuration read at 0x712040. Execution stopped at the fopen PLT entry 0x100a10. An independently seeded null-result continuation selected the default at 0x712090. The fixture supplied no file and makes no claim about the configured path.

## Publication and mute

The regular caller passes the outer stack object at frame+0xac and image entry at frame+4 in r0 and r1 at 0x7120ac. The clear caller uses the same relationship. The mute caller takes its input in r1, saves it at 0x71169a and compares it with 1 at 0x7116e2. Across all 256 byte values and three additional word values, it wrote exactly one byte at frame+0x3c. The byte was 1 only for the full input word 1. At 0x7116ee the mute-data call receives the entry at frame+0x24 and the byte's address. At 0x7116f8 the outer object at frame receives that entry.

For each of the three publication sites a separately seeded zero status reached the entry destructor, and each of three nonzero statuses reached the assertion import. Normal cleanup calls the entry destructor before the outer destructor. All provider calls stop on entry. Return values for the external methods, exceptional cleanup, visual mute behavior and ordering between physical display layers remain unresolved.

## Reproduction

Measured on 2026-12-02 at upstream commit `2ed054042736695f1dce2ded0bd6491611523475` with CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4 and SQLite 3.54.1. Both input hashes matched. The ignored fresh index reported 1,919 imports and left the tracked map clean. Earlier records identify the defining provider as dataflowInfraFramework.so and its jump slots. [Provider attribution](2741-libmpr-libobj-import-providers.md) · [Slot attribution](8518-libobj-o1a-plt-slot-providers.md)

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/osd-image-layout.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["symbol"] for s in open("docs/libobj-map/O9R-osd-image-layout.jsonl")))' > "$OUT/symbols"
while read -r sym; do python -m tools.research.knowledge_map query "$sym"; done < "$OUT/symbols"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8563-libobj-osd-image-layout.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-osd-image-layout.jsonl
```

The verifier reproduced 22 rows. Each independent instruction fragment starts from a saved CPU context with explicit registers, a read-only image and a fixed instruction limit. The initial mute fixture retained Thumb conditional-execution state across fragment starts and failed on its third input. Restoring the CPU context fixed the fixture. The status check originally used an internal success instruction as its endpoint and Unicorn continued to the destructor. The check now verifies the observed destructor or assertion PLT entry. Fragments after an external call start independently. They do not model a completed provider call.

```python
import json
import os
import sqlite3
import struct
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, STACK
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

image=Image(Path(os.environ["LIBOBJ"]))
db=sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri()+"?mode=ro",uri=True)
providers={r["sym"]:r for line in Path("docs/libobj-map/plt-slot-providers.jsonl").read_text().splitlines()
           if "DataflowInfra" in line and (r:=json.loads(line))}
e=Emu(image)
e.max_insns=180
e.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
context=e.alloc(0x50,"OSD caller")
records=e.alloc(32*6,"layout records")
frame=STACK+0x20000
sp=frame-16
rows={}
initial_cpu=e.uc.context_save()

def replay(start,end,registers):
    e.uc.context_restore(initial_cpu)
    for reg in REGS:
        e.uc.reg_write(reg,0)
    for num,value in {7:frame,**registers}.items():
        e.uc.reg_write(REGS[num],value)
    e.uc.reg_write(UC_ARM_REG_SP,sp)
    e.writes.clear()
    e.trace.clear()
    e.stop=None
    e.count=0
    e.uc.emu_start(start|1,end,count=110)
    assert e.uc.reg_read(UC_ARM_REG_PC)==end and len(e.trace)<110, (hex(start),hex(end),hex(e.uc.reg_read(UC_ARM_REG_PC)),e.stop,registers)
    return e._regs()

def imported(site,part):
    ins=next(image.md.disasm(image.read(site,4),site))
    assert ins.mnemonic=="blx" and ins.op_str.startswith("#0x")
    target=int(ins.op_str[1:],16)
    slot=image.plt[target]
    name=slot["name"]
    assert part in name and providers[name]["prov"]=="dataflowInfraFramework.so"
    assert db.execute("select domain from imports where symbol=?",(name,)).fetchone()==("O9R",)
    assert int(providers[name]["r_offset"],16)==slot["got"]
    row=rows.setdefault(name,dict(symbol=name,state="DECOMPILED",evidence=["E8563"],
                                  plt=hex(target),got=hex(slot["got"]),callers=[]))
    if hex(site) not in row["callers"]:
        row["callers"].append(hex(site))
    return target,row

for start,end in ((0x71168c,0x711758),(0x711758,0x711808),(0x711ec4,0x71211c)):
    assert db.execute("select domain from functions where vaddr=?",(start,)).fetchone()==("O9R",)
    assert db.execute("select min(vaddr) from functions where vaddr>?",(start,)).fetchone()==(end,)
std,row=imported(0x711f08,"StdData_OSDC1")
for active in (0,1,0x80000000,0xffffffff):
    e.w32(context+0x28,active)
    e.w32(context+0x1c,0x11223344)
    e.w32(context+0x24,0x55667788)
    out=e.call(0x711ec4,(context,records,3))
    if active:
        assert out[:2]==("plt",std) and out[3][1:4]==[0x11223344,0x55667788,0]
    else:
        assert out[:3]==("plt",0xfdad0,"__assert_fail")
num,row=imported(0x711f18,"SetData_Image_Num")
for count in range(7):
    out=replay(0x711f12,num,{4:count})
    assert out[:2]==[frame+4,count]
    end=0x711f2c if count else 0x7120a6
    out=replay(0x711f1c,end,{4:count,5:count,6:records})
    if count:
        assert out[4]==records+32*count and out[5]==count-1
    else:
        assert not e.writes
    for previous in range(count,0,-1):
        out=replay(0x71209e,0x711f2c if previous>1 else 0x7120a6,
                   {4:records+32*previous,5:previous-1})
        assert out[4]==records+32*(previous-1) and out[5]==max(previous-2,0)

fields=(("Image_Address",20,4,0x711f22,0x711f2c),
        ("Image_SizeH",10,2,0x711f30,0x711f38),("Image_SizeV",8,2,0x711f3c,0x711f44),
        ("Image_Target_OffsetH",0,2,0x711f48,0x711f50),("Image_Target_OffsetV",2,2,0x711f54,0x711f5c),
        ("Image_Target_SizeH",6,2,0x711f60,0x711f68),("Image_Target_SizeV",4,2,0x711f6c,0x711f74))
for field,offset,width,start,site in fields:
    target,row=imported(site,field+"E")
    row.update(input_offset=offset,width=width)
    for n in range(6):
        raw=bytes((17*j+47*n+129)&255 for j in range(32))
        e.uc.mem_write(records+32*n,raw)
        out=replay(start,target,{4:records+32*(n+1),5:n+int(start==0x711f22)})
        assert out[:3]==[frame+4,n,int.from_bytes(raw[offset:offset+width],"little")] and not e.writes

# One layer of a two-layer fixture scales a 320 x 240 input to 160 x 120.
layer = struct.pack("<6Hh2xII8x", 24, 16, 120, 160, 240, 320, 4, 1, 0x13572468)
e.uc.mem_write(records + 32, layer)
for field, offset, width, start, site in fields:
    destination, _ = imported(site, field + "E")
    result = replay(start, destination, {4: records + 64, 5: 1 + int(start == 0x711f22)})
    assert result[:3] == [frame + 4, 1, int.from_bytes(layer[offset:offset+width], "little")]

sel,row=imported(0x711f92,"Image_Sel")
endptr=records+32
for fmt in (0,1,2,3,4,5,0x7fff,0x8000,0xffff):
    e.uc.mem_write(records+12,struct.pack("<H",fmt))
    out=replay(0x711f78,sel if fmt in (2,4) else 0x711f96,{4:endptr,5:3})
    if fmt in (2,4):
        assert out[:3]==[frame+4,3,int(fmt==4)]
    assert not e.writes
target,row=imported(0x712004,"Image_Out_Target")
channel,_=imported(0x712014,"Image_Channel")
for flag in (list(range(256))+[0x400,0x403,0xffffffff]):
    e.w32(records+16,flag)
    e.uc.mem_write(records+4,struct.pack("<HH",480,640))
    e.uc.mem_write(records+12,struct.pack("<H",4))
    e.uc.mem_write(context+0x3c,struct.pack("<HHH",640,480,4))
    out=replay(0x711f96,target,{4:endptr,5:3,8:context})
    assert out[:3]==[frame+4,3,flag&3] and not e.writes
    out=replay(0x712008,channel,{4:endptr,5:3})
    assert out[:3]==[frame+4,3,(flag>>10)&1] and not e.writes
# A change in any one comparison field takes the local notification path.
e.w32(records+16,1)
for cached in ((641,480,4),(640,479,4),(640,480,2)):
    e.uc.mem_write(context+0x3c,struct.pack("<HHH",*cached))
    out=replay(0x711f96,0x711e9e,{4:endptr,5:3,8:context})
    assert out[:4]==[1,0x22,3,640] and (e.r32(sp),e.r32(sp+4))==(480,4)
    out=replay(0x711fd8,target,{4:endptr,5:3,8:context})
    assert out[:3]==[frame+4,3,1] and bytes(e.uc.mem_read(context+0x3c,6))==struct.pack("<HHH",640,480,4)
    assert [a-context for _,a,n,_ in e.writes if n==2]==[0x3c,0x3e,0x40]

# Helpers take signed scalar arguments, while geometry setters take unsigned halfwords.
e.uc.mem_write(records + 4, struct.pack("<HH", 0x8002, 0xfffe))
e.uc.mem_write(records + 12, struct.pack("<H", 0xffff))
out = replay(0x711f96, 0x711e9e, {4: endptr, 5: 3, 8: context})
assert out[:4] == [1, 0x22, 3, 0xfffffffe]
assert (e.r32(sp), e.r32(sp+4)) == (0xffff8002, 0xffffffff)

trans,_=imported(0x712090,"Image_Trans_Type")
for flag in (0,0x10,0x11,0xffffffff):
    e.w32(records+16,flag)
    e.uc.mem_write(records+12,struct.pack("<H",4))
    out=replay(0x712018,0x100a10,{4:endptr})
    assert image.plt[0x100a10]["name"]=="fopen" and out[6]==int(bool(flag&0x10))
    out=replay(0x712044,trans,{0:0,5:3,6:out[6]})
    assert out[:3]==[frame+4,3,int(bool(flag&0x10))]
# Other signed format codes with bit 4 set enter the diagnostic helper before the external read.
for fmt in (2,3,5,0xffff):
    e.w32(records+16,16)
    e.uc.mem_write(records+12,struct.pack("<H",fmt))
    replay(0x712018,0x70fcb8,{4:endptr})
orientation,_=imported(0x71209a,"Image_Read_Orientation")
for n in range(6):
    assert replay(0x712094,orientation,{5:n})[:3]==[frame+4,n,1]
for start,site,name,want in (
        (0x711f0c,0x711f0e,"OsdImageSizeC1",[frame+4]),(0x711798,0x71179a,"OsdImageSizeC1",[frame+4]),
        (0x71179e,0x7117a2,"Image_Num",[frame+4,0]),
        (0x7120a6,0x7120ac,"SetEntry_OsdImageSizeInfo",[frame+0xac,frame+4]),
        (0x7117a6,0x7117ac,"SetEntry_OsdImageSizeInfo",[frame+0xac,frame+4]),
        (0x7120c6,0x7120c8,"OsdImageSizeD1",[frame+4]),(0x7120cc,0x7120d0,"StdData_OSDD1",[frame+0xac]),
        (0x7116d2,0x7116d6,"OsdMuteC1",[frame+0x24]),(0x7116f2,0x7116f8,"SetEntry_OsdMute",[frame,frame+0x24]),
        (0x711712,0x711716,"OsdMuteD1",[frame+0x24]),(0x71171a,0x71171c,"StdData_OSDD1",[frame])):
    target,_=imported(site,name)
    assert replay(start,target,{})[:len(want)]==want and not e.writes
# The caller checks publication status before destroying either stack object.
for start, success in ((0x7120b0, 0x100ef8), (0x7117b0, 0x100ef8), (0x7116fc, 0x1031b0)):
    for status in (0, 1, 0x80000000, 0xffffffff):
        replay(start, 0xfdad0 if status else success, {0: status})

mute,_=imported(0x7116ee,"OsdMute11SetData_All")
for val in (*range(256),0x101,0x80000001,0xffffffff):
    e.w32(frame+0x3c,0xa5a5a5a5)
    out=replay(0x7116da,mute,{4:val,5:0})
    assert out[:2]==[frame+0x24,frame+0x3c] and e.r32(frame+0x3c)==0xa5a5a500+int(val==1), (val,out[:2],hex(e.r32(frame+0x3c)),e.writes)
    assert len(e.writes)==1 and e.writes[0][1:]==(frame+0x3c,1,int(val==1))
for row in rows.values():
    print(json.dumps(row,separators=(",",":")))
```
