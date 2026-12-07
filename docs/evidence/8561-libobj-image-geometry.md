# E8561 — Image geometry in the 28-byte Y/C descriptor

The stock image pipeline has independent canvas, valid-region and target-region dimensions. The two regions also have independent offsets. A producer constructs a 28-byte record with one aspect byte and ten unsigned halfwords in the positions below. A second routine looks for the same fields inside its input and hands their values to the named setters. Each routine uses the same ordering for size and offset pairs even though the setter call order differs. The comparison establishes the shared field layout. The transport between the two routines remains open.

Twenty-two O9R imports advance from LOCATED to DECOMPILED for their calling contracts in libObj.so. The provider is `dataflowInfraFramework.so` for all 22 slots. The external descriptor's private layout, responses and image scaling remain open. E8560 established the adjacent colorimetry and luminance bytes. [Color and range evidence](8560-libobj-image-color-description.md) · [Per-import instruction receipts](../libobj-map/O9R-image-geometry.jsonl)

| Record offset | Size | Meaning |
| --- | ---: | --- |
| 0 | 1 | Aspect code |
| 1, 2 | 1 each | Colorimetry and luminance range |
| 3 | 1 | Zero in the measured producer |
| 4, 6 | 2 each | Canvas width and height |
| 8, 10 | 2 each | Valid width and height |
| 12, 14 | 2 each | Valid X and Y offset |
| 16, 18 | 2 each | Target width and height |
| 20, 22 | 2 each | Target X and Y offset |
| 24 | 4 | Zero in the measured producer |

## Producer and setter ABI

The reader occupies the indexed Thumb interval [0x00250b68, 0x002513cc). Before each getter call it puts the receiver frame+4 in r0. Register r1 is the address of an output slot. The stores before the calls clear precisely one byte for aspect or two bytes for a dimension or offset. The receipt gives the clear PC, call PC, destination offset and provider slot for each. The 55 getter fragments checked the full clear and its two neighboring sentinel bytes. Each stopped as control reached the external getter.

Five independent post-read fixtures supply values for all fields. Starting at 0x00251254, the code passes the record address in r0 to the initializer at 0x001deb30. Its stores clear the full 28 bytes. The field stores at 0x0025126a through 0x002512ca populate the record. At 0x002512d0 the MWF structure constructor receives frame+0xd0, the record at frame+0x98, length 28 and flag 1 in r0–r3. All 28 bytes matched in every fixture. The aspect byte and the halfwords retained values with their high bit set. In the example vector, a 4096 × 2160 canvas carried a valid region of 3840 × 2024 at (128, 64) and a target of 1920 × 1080 at (16, 8). These are fixture dimensions.

The second routine occupies [0x002518d8, 0x00252068). At 0x00251df0 it reads the first byte of the input object in r4. Only value 1 enters the geometry path. All other byte values skip to 0x00251e68. The setters at 0x00251e14 through 0x00251e64 read the geometry from an embedded record at input+0x18. All eleven receive frame+4 in r0 and the unsigned byte or halfword in r1. The five producer images, copied into independent input fixtures, yielded 55 matching setter arguments. Both paths converge at 0x00251e68 and pass frame+0x54 and frame+4 to SetEntry_ImageSizeInfo. The calls to individual setters and the SetEntry call stop at their PLT entries. No provider received an assumed return.

## Reproduction

2026-12-02. Upstream commit `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both input hashes matched. The fresh index reported 1,919 imports. The tracked-map status was empty. Existing provider and relocation evidence identified these slots before the caller replays. [Provider record](2741-libmpr-libobj-import-providers.md) · [PLT record](8518-libobj-o1a-plt-slot-providers.md)

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/image-geometry.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(line)["symbol"] for line in open("docs/libobj-map/O9R-image-geometry.jsonl")))' > "$OUT/symbols"
while read -r sym; do python -m tools.research.knowledge_map query "$sym"; done < "$OUT/symbols"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8561-libobj-image-geometry.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-image-geometry.jsonl
```

All 22 receipts reproduced. The verifier uses the original Thumb instructions at load base zero and read-only image pages. A fault, unexpected PLT destination or the 125-instruction limit fails the check. The nonselected comparison paths, allocator, provider storage and pixel output remain open.

```python
import json
import os
import sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, STACK
from unicorn import UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
providers = {r["sym"]:r for line in Path("docs/libobj-map/plt-slot-providers.jsonl").read_text().splitlines()
             if "Entry_ImageSizeInfo" in line and (r := json.loads(line))}
for start,end in ((0x250b68,0x2513cc),(0x2518d8,0x252068)):
    assert db.execute("select domain from functions where vaddr=?",(start,)).fetchone()==("O9R",)
    assert db.execute("select min(vaddr) from functions where vaddr>?",(start,)).fetchone()==(end,)
assert image.plt[0x1023d8]["name"]=="_ZN3MWF6StructC1EPKvii"
assert image.plt[0x1044cc]["name"]=="_ZN26C_DataflowInfra_StdData_YC22SetEntry_ImageSizeInfoEP35C_DataflowInfra_Entry_ImageSizeInfo"

# Field, offset within the record, width, getter temporary, first getter instruction, setter call.
fields = (
    ("Aspect",0,1,0x107,0x251066,0x251e64),
    ("CanvasSizeX",4,2,0x100,0x251078,0x251e14), ("CanvasSizeY",6,2,0xfe,0x251088,0x251e1c),
    ("ValidSizeX",8,2,0xfc,0x251098,0x251e34), ("ValidSizeY",10,2,0xfa,0x2510a8,0x251e3c),
    ("ValidOffsetX",12,2,0xf8,0x2510b8,0x251e24), ("ValidOffsetY",14,2,0xf6,0x2510c8,0x251e2c),
    ("TargetSizeX",16,2,0xf4,0x2510d8,0x251e54), ("TargetSizeY",18,2,0xf2,0x2510e8,0x251e5c),
    ("TargetOffsetX",20,2,0xf0,0x2510f8,0x251e44), ("TargetOffsetY",22,2,0xee,0x251108,0x251e4c))
e = Emu(image)
e.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
frame = STACK+0x20000
control = e.alloc(0x40,"record owner",fill=0xa5)
rows = []
def fragment(start, stop, regs=None):
    for reg in REGS:
        e.uc.reg_write(reg,0)
    for num,value in {7:frame,**(regs or {})}.items():
        e.uc.reg_write(REGS[num],value)
    e.uc.reg_write(UC_ARM_REG_SP,frame-0x20)
    e.writes.clear()
    e.trace.clear()
    e.stop=None
    e.count=0
    e.uc.emu_start(start|1,stop,count=125)
    assert e.uc.reg_read(UC_ARM_REG_PC)==stop and len(e.trace)<125
    return e._regs()

def import_at(pc, name):
    call=next(image.md.disasm(image.read(pc,4),pc))
    assert call.mnemonic=="blx" and call.op_str.startswith("#0x")
    target=int(call.op_str[1:],16)
    reloc=image.plt[target]
    symbol=reloc["name"]
    assert name in symbol and "C_DataflowInfra_Entry_ImageSizeInfo" in symbol
    assert db.execute("select domain from imports where symbol=?",(symbol,)).fetchone()==("O9R",)
    assert providers[symbol]["prov"]=="dataflowInfraFramework.so"
    assert int(providers[symbol]["r_offset"],16)==reloc["got"]
    return target, symbol

for flag in range(256):
    e.w8(control,[flag])
    stop=0x251df6 if flag==1 else 0x251e68
    fragment(0x251df0,stop,{4:control})
    assert not e.writes
checks = ((1,4096,2160,3840,2024,128,64,1920,1080,16,8),
          tuple(range(11)),(0,)*11,(255,)+(65535,)*10,
          (0x80,0x8000,0x7fff,0xfffd,0xfffc,0x0102,0x0201,0xf001,0x10ff,0xa55a,0x5aa5))
for case,values in enumerate(checks):
    e.uc.mem_write(frame+0x98,b"\xa5"*28)
    expected=bytearray(28)
    expected[1:3]=bytes((3,1))
    e.w8(frame+0x105,[1,3])
    for (name,off,width,temp,start,setpc),value in zip(fields,values,strict=True):
        getpc=0x251074 if name=="Aspect" else start+12
        target,symbol=import_at(getpc,"GetData_"+name+"E")
        e.uc.mem_write(frame+temp-1,b"\xa5"*(width+2))
        out=fragment(start,target)
        assert out[:2]==[frame+4,frame+temp]
        assert len(e.writes)==1 and e.writes[0][1:]==(frame+temp,width,0)
        assert bytes(e.uc.mem_read(frame+temp-1,width+2))==b"\xa5"+bytes(width)+b"\xa5"
        if case==0:
            rows.append(dict(symbol=symbol,state="DECOMPILED",evidence=["E8561"],field=name,width=width,
                packet_offset=off,output_offset=temp,call=hex(getpc),clear=hex(e.writes[0][0]),
                plt=hex(target),got=hex(image.plt[target]["got"])))
        expected[off:off+width]=value.to_bytes(width,"little")
    # Getter providers have stopped. Seed all their outputs together as independent consumer inputs.
    for (_,off,width,temp,_,_),value in zip(fields,values,strict=True):
        e.uc.mem_write(frame+temp,value.to_bytes(width,"little"))
    e.w8(frame+0x105,[1,3])
    out=fragment(0x251254,0x1023d8)
    assert out[:4]==[frame+0xd0,frame+0x98,28,1] and 0x1deb30 in e.trace
    assert bytes(e.uc.mem_read(frame+0x98,28))==expected
    assert all((frame+0x98<=a and a+n<=frame+0x98+28) or
               (frame-0x28<=a and a+n<=frame-0x20) for _,a,n,_ in e.writes)
    e.uc.mem_write(control+0x18,bytes(expected))
    for name,off,width,temp,start,setpc in fields:
        target,symbol=import_at(setpc,"SetData_"+name+"E")
        out=fragment(setpc-4,target,{4:control})
        assert out[0]==frame+4 and out[1]==int.from_bytes(expected[off:off+width],"little") and not e.writes
        if case==0:
            rows.append(dict(symbol=symbol,state="DECOMPILED",evidence=["E8561"],field=name,width=width,
                packet_offset=off,input_offset=0x18+off,call=hex(setpc),load=hex(setpc-2),
                plt=hex(target),got=hex(image.plt[target]["got"])))
assert fragment(0x251e68,0x1044cc)[:2]==[frame+0x54,frame+4] and not e.writes
for row in rows:
    print(json.dumps(row,separators=(",",":")))
```
