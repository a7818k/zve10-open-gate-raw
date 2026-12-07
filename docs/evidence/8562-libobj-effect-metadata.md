# E8562 — Effect metadata and the right-eye geometry record

The original effect accessor keeps four kinds of image metadata in distinct buffers. The right-eye buffer is 32 bytes. It contains a unit reference, a data offset, separate valid and target rectangles, and a compression byte. A flag controls whether the accessor publishes this optional record. When the flag is zero, the publication function returns zero before its first import. Every other byte value reaches the right-image provider with the original receiver and record pointer.

Twenty-four O9R imports advance from LOCATED to DECOMPILED for their caller-side contracts. This record establishes the bytes held by libObj.so and the arguments passed to its provider. The per-eye display mode, meaning of the unit handle and implementation of the imported methods remain open. [Per-import receipts and field observations](../libobj-map/O9R-effect-metadata.jsonl)

## Four records in the effect accessor

The constructor at 0x00e368ac installs the primary address point at 0x0136a0e0. Its relocated RTTI identifies OBJEFFECT::YcSdsAcsr. The constructor prefix reached the external AvbbcPhycMem constructor. Within the accessor, +0x34 holds the pointer used as the standard-data receiver. The other offsets below are relative to the accessor.

| Record | Entry object | Data buffer | Bytes | Copy or publish behavior |
| --- | ---: | ---: | ---: | --- |
| Image size | +0x38 | +0x124 | 60 | 0x00e36b34 copies three groups of 16 bytes and 12 more, then enters publication. |
| Y/C state | +0x88 | +0x160 | 6 | 0x00e36bb0 calls memcpy with size 6. The destination remained unchanged at the import boundary. |
| Image output timing | +0xa4 | +0x168 | 28 | 0x00e36c1c copies 16 and 12 bytes before publication. |
| Right image size | +0xd4 | +0x184 | 32 | 0x00e36c94 copies two 16-byte groups and sets the flag at +0x1bd to 1. |

The initialization path starting at 0x00e36624 clears the flag and requests fills of 60, 6, 28 and 32 bytes for these buffers. The measured caller constructs the four entry objects in table order at 0x00e368f0 through 0x00e3690e. In the destructor they appear in reverse order at 0x00e3609a through 0x00e360b2. The individual constructors and destructors receive the respective entry address in r0. Their internal storage and lifetime behavior remain open.

For reading, GetEntry takes the standard-data receiver in r0 and the embedded entry pointer in r1. GetData_All then receives the entry in r0 and the data buffer in r1. For publication, SetData_All receives that entry and data buffer, and SetEntry receives the standard-data receiver and entry. The receipt gives the distinct instruction addresses and PLT targets for all 24 calls. For all four SetEntry continuations, independently supplied status zero selected the success branch and three nonzero status values selected the logging branch. None of the fixtures returned from an external call.

The 60-byte aggregate here belongs to the provider-facing image-size record. E8561 measured a separate 28-byte message with eleven named geometry fields. Both sizes follow directly from the original callers. [Earlier image geometry](8561-libobj-image-geometry.md)

## Right-eye selection and contents

At 0x00e367a8 the reader passes the right entry to GetEntry. A nonzero result branches past the right data fetch. A zero result reaches the diagnostic path before GetData_All at 0x00e367cc. At 0x00e367d2 its continuation sets +0x1bd to 1. Separately, setting a new right record copies all 32 input bytes and writes the same flag at 0x00e36cb0. The dispatch reads the flag at 0x00e36c48. All 256 flag values were exercised. The clear case returned with its original stack and no object write. The 255 active cases stopped at SetData_All.

An independent reader passes frame+0x90 for the right entry and frame+0x118 for the result at 0x0016c8d2. Twelve diagnostic fragments read the fields below from that result. The verifier compared the value passed to the diagnostic call against the fixture bytes using the indicated width. It records a digest for each original format to identify the observation without distributing firmware text.

| Byte offset | Width | Field |
| ---: | ---: | --- |
| 0 | 4 | Unit type |
| 4 | 2 | Unit handle |
| 8 | 4 | Unit data offset |
| 12, 14 | 2 each | Valid rectangle X and Y offset |
| 16, 18 | 2 each | Valid width and height |
| 20, 22 | 2 each | Target rectangle X and Y offset |
| 24, 26 | 2 each | Target width and height |
| 28 | 1 | Compression |

Three different byte sequences yielded 36 matching field reads. Bytes 6–7 and 29–31 were copied intact by the setter. Their meaning remains open.

## Reproduction

2026-12-02. Upstream commit `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. The updater and ELF matched their expected SHA-256. The fresh index reported 1,919 imports. Indexing produced no tracked-map changes. Existing evidence identified the imported definitions in dataflowInfraFramework.so and their relocation slots. [Provider attribution](2741-libmpr-libobj-import-providers.md) · [Slot attribution](8518-libobj-o1a-plt-slot-providers.md)

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/effect-metadata.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["symbol"] for s in open("docs/libobj-map/O9R-effect-metadata.jsonl")))' > "$OUT/symbols"
while read -r sym; do python -m tools.research.knowledge_map query "$sym"; done < "$OUT/symbols"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8562-libobj-effect-metadata.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-effect-metadata.jsonl
```

All 24 rows reproduced. The verifier runs original Thumb code with a read-only image, bounded instructions and explicit fixtures. A previous attempt to chain independent constructor and getter fragments left the outer receiver null. Each independent getter now seeds the receiver required by its ABI, while the verifier separately checks the constructor's zero store at +0x34. The record-copy tests compare the whole 512-byte fixture before and after each run. Provider I/O, the exceptional destruction path, and eventual pixel output remain open.

```python
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
providers = {r["sym"]:r for line in Path("docs/libobj-map/plt-slot-providers.jsonl").read_text().splitlines()
             if "DataflowInfra" in line and (r:=json.loads(line))}
e = Emu(image)
e.max_insns = 180
e.uc.mem_protect(0, image.mapped()[0], UC_PROT_READ | UC_PROT_EXEC)
obj = e.alloc(0x200, "effect accessor")
yc = e.alloc(0x24, "standard data")
src = e.alloc(64, "input record")
frame = STACK + 0x20000
sp = frame - 32

def fragment(start, end, regs):
    for reg in REGS:
        e.uc.reg_write(reg, 0)
    for num,value in {7:frame, **regs}.items():
        e.uc.reg_write(REGS[num],value)
    e.uc.reg_write(UC_ARM_REG_SP,sp)
    e.trace.clear()
    e.writes.clear()
    e.stop=None
    e.count=0
    e.uc.emu_start(start|1,end,count=100)
    assert e.uc.reg_read(UC_ARM_REG_PC)==end and len(e.trace)<100
    return e._regs()

def call_target(site):
    instruction=next(image.md.disasm(image.read(site,4),site))
    assert instruction.mnemonic=="blx" and instruction.op_str.startswith("#0x")
    return int(instruction.op_str[1:],16)

def bounds(site):
    low,high=db.execute("select (select max(vaddr) from functions where vaddr<=?),"
                        "(select min(vaddr) from functions where vaddr>?)",(site,site)).fetchone()
    return [hex(low),hex(high)]

ctor=e.call(0xe368ac,(obj,2,3,4),(5,6,7))
assert ctor[:3]==("plt",0x101648,"_ZN12AvbbcPhycMemC1EjjNS_10CACHE_MODEEj")
assert ctor[3][10]==obj+0x38
vptr=e.r32(obj)
assert vptr==0x136a0e0
assert image.cstr(image.relative[image.relative[vptr-4]+4])=="N9OBJEFFECT9YcSdsAcsrE"
e.w32(obj+0x34,yc)
e.w32(frame+8,obj+0x184)
# Class, entry-object offset, record offset and size; wrapper start and optional record-copy start.
classes = (
    ("ImageSizeInfo",0x38,0x124,60,0xe36ae4,0xe36b34),
    ("YcStateInfo",0x88,0x160,6,0xe36b60,0xe36bb0),
    ("ImageOutTimInfo",0xa4,0x168,28,0xe36bcc,0xe36c1c),
    ("RightImageSizeInfo",0xd4,0x184,32,0xe36c40,0xe36c94))
# Material call sites in the accessor, in the same class order.
construct=(0xe368f0,0xe368fa,0xe36904,0xe3690e)
destroy=(0xe360b2,0xe360aa,0xe360a2,0xe3609a)
get_entry=(0xe3670c,0xe36740,0xe36772,0xe367a8)
get_all=(0xe36738,0xe3676a,0xe367a0,0xe367cc)
set_all=(0xe36af6,0xe36b72,0xe36bde,0xe36c58)
set_entry=(0xe36afe,0xe36b7a,0xe36be6,0xe36c60)
initial=e.call(0xe36624,(obj,0))
assert initial[:3]==("plt",0xffdbc,"memset") and initial[3][:3]==[obj+0x124,0,60]
assert [initial[3][n] for n in (8,10,11)]==[obj+0x124,obj+0x160,obj+0x168]
for start,off,size,regs in ((0xe36664,0x160,6,{10:obj+0x160,6:0}),
        (0xe3666e,0x168,28,{11:obj+0x168,6:0}),(0xe36678,0x184,32,{4:obj,6:0})):
    assert fragment(start,0xffdbc,regs)[:3]==[obj+off,0,size]
assert e.r32(frame+8)==obj+0x184
rows=[]
for i,(kind,off,rec,size,publish,copy) in enumerate(classes):
    ent,data=obj+off,obj+rec
    data_reg=(8,10,11,0)[i]
    read_args={4:obj,6:ent,data_reg:data}
    checks=(
       ("constructor",construct[i],(0xe368ec,0xe368f4,0xe368fe,0xe36908)[i],{5:obj,10:ent},[ent],"C1Ev"),
       ("destructor",destroy[i],destroy[i]-4,{4:obj},[ent],"D1Ev"),
       ("get entry",get_entry[i],(0xe36704,0xe3673c,0xe3676e,0xe367a4)[i],{4:obj,6:ent},[yc,ent],"GetEntry_"+kind),
       ("get all",get_all[i],(0xe36730,0xe36762,0xe36798,0xe367c8)[i],read_args,[ent,data],"GetData_All"),
       ("set entry",set_entry[i],set_entry[i]-4,{4:obj,5:ent},[yc,ent],"SetEntry_"+kind))
    for role,site,start,regs,want,part in checks:
        target=call_target(site)
        e.w32(obj+0x34,yc)
        out=fragment(start,target,regs)
        assert out[:len(want)]==want, (kind,role,out[:len(want)],want)
        if role=="constructor" and i==0:
            assert e.writes==[(0xe368ee,obj+0x34,4,0)]
        else:
            assert not e.writes
        row=dict(role=role,call=hex(site),index_interval=bounds(site),start=hex(start))
        rows.append((row,target,kind,part,off,rec,size))
    target=call_target(set_all[i])
    e.w8(obj+0x1bd,[1])
    out=e.call(publish,(obj,))
    assert out[:3]==("plt",target,image.plt[target]["name"]) and out[3][:2]==[ent,data]
    rows.append((dict(role="set all",call=hex(set_all[i]),index_interval=bounds(set_all[i]),
                      start=hex(publish),copy_entry=hex(copy)),target,kind,"SetData_All",off,rec,size))
    for status in (0,1,0x100,0xffffffff):
        # The second branch separates a successful SetEntry result from the logging path.
        post=set_entry[i]+4
        success=(0xe36b26,0xe36ba2,0xe36c0e,0xe36c88)[i]
        fragment(post,success if status==0 else post+4,{0:status})
        assert not e.writes
    for seed in (0,0xa5,0xfe):
        payload=bytes((seed+n*13)&255 for n in range(size))
        e.uc.mem_write(src,payload)
        before=bytearray(b"\x7d"*0x200)
        e.uc.mem_write(obj,bytes(before))
        e.w32(obj+0x34,yc)
        before[:]=e.uc.mem_read(obj,len(before))
        result=e.call(copy,(obj,src))
        if i==1:
            assert result[:3]==("plt",0x102598,"memcpy") and result[3][:3]==[data,src,6]
        else:
            assert result[:3]==("plt",target,image.plt[target]["name"]) and result[3][:2]==[ent,data]
            before[rec:rec+size]=payload
            if i==3:
                before[0x1bd]=1
        assert bytes(e.uc.mem_read(obj,len(before)))==before

# A clear right-record flag gives a real normal return; other byte values request publication.
for val in range(256):
    e.w8(obj+0x1bd,[val])
    result=e.call(0xe36c40,(obj,))
    if val==0:
        assert result==("return",) and e.r0==0 and e.sp_out==STACK+STACK_SIZE-0x1000
    else:
        assert result[:2]==("plt",0xffcf4) and result[3][:2]==[obj+0xd4,obj+0x184]
    assert all(STACK<=a and a+n<=STACK+STACK_SIZE for _,a,n,_ in e.writes)
# Independent states at the original return continuation, not responses supplied to GetEntry.
for status in (0,1,0x100,0xffffffff):
    pc=0xe367ae if status==0 else 0xe367d6
    fragment(0xe367ac,pc,{0:status})
    assert not e.writes
fragment(0xe367d0,0xe367d6,{4:obj})
assert e.writes==[(0xe367d2,obj+0x1bd,1,1)]
assert fragment(0x16c8a0,0x100b90,{})[:2]==[frame+0xf4,frame+0x90]
assert fragment(0x16c8d2,0xfce08,{})[:2]==[frame+0x90,frame+0x118]
fields = (
    ("unit type",0,4,0x16ce10,0x16ce1e),("unit handle",4,2,0x16ce34,0x16ce42),
    ("unit data offset",8,4,0x16ce58,0x16ce64),("valid x",12,2,0x16ce7a,0x16ce86),
    ("valid y",14,2,0x16ce9c,0x16cea8),("valid width",16,2,0x16cebe,0x16ceca),
    ("valid height",18,2,0x16cee0,0x16ceec),("target x",20,2,0x16cf02,0x16cf0e),
    ("target y",22,2,0x16cf24,0x16cf30),("target width",24,2,0x16cf46,0x16cf52),
    ("target height",26,2,0x16cf68,0x16cf74),("compression",28,1,0x16cf8a,0x16cf96))
field_rows=[]
for name,off,width,start,load in fields:
    for seed in (3,91,251):
        values=bytes((seed+j*17)&255 for j in range(32))
        e.uc.mem_write(frame+0x118,values)
        fragment(start,0x104694,{})
        assert load in e.trace and e.r32(sp+4)==int.from_bytes(values[off:off+width],"little")
        assert all(sp<=a and a+n<=sp+8 for _,a,n,_ in e.writes)
    digest=hashlib.sha256(image.cstr(e.r32(sp)).encode("ascii")).hexdigest()
    field_rows.append(dict(field=name,offset=off,width=width,load=hex(load),format_sha256=digest))
assert len({r["format_sha256"] for r in field_rows})==12

for row,target,kind,part,off,rec,size in rows:
    symbol=image.plt[target]["name"]
    assert kind in symbol and part in symbol
    assert db.execute("select domain from imports where symbol=?",(symbol,)).fetchone()==("O9R",)
    assert providers[symbol]["prov"]=="dataflowInfraFramework.so"
    assert int(providers[symbol]["r_offset"],16)==image.plt[target]["got"]
    row.update(symbol=symbol,state="DECOMPILED",evidence=["E8562"],plt=hex(target),
               entry_offset=off,record_offset=rec,record_size=size)
    if kind=="RightImageSizeInfo" and row["role"]=="get all":
        row["fields"]=field_rows
    print(json.dumps(row,separators=(",",":")))
```
