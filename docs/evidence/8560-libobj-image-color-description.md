# E8560 — Image colorimetry and luminance range in the still-image pipeline

The selected ILCE-6400 v2.00 ELF uses four colorimetry values and two luminance-range values in three diagnostic consumers. Two independent producer paths choose actual arguments to the Y/C descriptor setters. A reader later places the returned bytes at offsets 1 and 2 of a 28-byte message payload. This evidence establishes the metadata conventions used by these routines. Pixel-value conversion and the imported dataflow implementation remain open.

Six O9R tags and four O9R imports advance from LOCATED to DECOMPILED. E2742 located the diagnostic references. E2741 and E8518 identified the dataflow provider and relocation slots. The new receipts connect the labels, original selector branches, caller choices and field widths. [Tag cross-references](2742-libmpr-libobj-tag-string-xrefs.md) · [Provider resolution](2741-libmpr-libobj-import-providers.md) · [Slot attribution](8518-libobj-o1a-plt-slot-providers.md) · [Per-item receipts](../libobj-map/O9R-image-color-description.jsonl)

## Consumers

| Raw value | Colorimetry | Luminance range |
| ---: | --- | --- |
| 0 | 601 | 16–235 |
| 1 | 709 | 0–235 |
| 2 | XV709 | Fallback |
| 3 | Adobe | Fallback |
| Other | Fallback | Fallback |

The fallback has its own format pointer in each selector. For range 1 all three routines selected the existing Y_RANGE_0_235 tag.

| Thumb owner | Color selector, output call | Range selector, output call | Source |
| --- | --- | --- | --- |
| 0x0098bde0 | 0x0098beb2, 0x0098bef0 | 0x0098bf06, 0x0098bf60 | Message parameter keys 0x1072 and 0x1073, type 4 |
| 0x0099ebf8 | 0x0099eddc, 0x0099ee1e | 0x0099ee22, 0x0099ee48 | 32-bit descriptor words at +0x3c and +0x38 |
| 0x00df0fb0 | 0x00df1062, 0x00df1096 | 0x00df10ac, 0x00df10c8 | Message parameter keys 0x1072 and 0x1073, type 4 |

For the message consumers, r5 holds the message. GetParam receives the key in r1 and type 4 in r2. A null result skips the field. The next call takes the matched parameter in r0 and requests its unsigned-byte value. The selection fixtures start with that byte as an explicit input. No missing provider receives a return. For the word consumer, r4 points to the descriptor pointer. All three choose a format address in r1 and pass it with the original monitor receiver in r0 to MonCtrl::ConPrintfMessage. Each of the 18 tag references recorded for these six tags was reached. The six selectors were exercised 1,542 times, including out-of-range and upper-word cases.

## Producer choices

- At 0x0032cdd8 the caller loads an unsigned byte at input+0x5b. Values 4 and 14 produce colorimetry 3 (Adobe). Every other byte produces 0 (601). All 256 cases reached the SetData_Colorimetry call at 0x0032cdf8 with r0 equal to frame+0xe4 and the expected value in r1. The preceding range call at 0x0032cdd4 passes 1.
- At 0x00335346 the real getter loads the 32-bit word at mode-object+0x48. The caller also loads a byte at frame+0x97. A byte of 1 produces colorimetry 2 when the word is 15 and 1 otherwise. Every other byte produces 0. Across 1,280 fixtures the result was measured at the two original setter calls at 0x0033535e and 0x00335370. The following range selection passes 0 for word 15 and 1 otherwise at 0x0033537e or 0x00335390. Both use frame+0x78 as the receiver. The source and external meaning of the mode word are open.
- At 0x0018fafa and 0x0033bfba two more callers pass range 1, followed by colorimetry 0 at 0x0018fb04 and 0x0033bfc4. The receipt gives the GOT slot and instruction addresses for each checked import. The provider is `dataflowInfraFramework.so`. The two setters' runtime storage, return values and effects downstream of that boundary remain open.

## Reader and payload

The reader at 0x00250b68 supplies frame+0xb4 as the receiver of both getters. Immediately before each external call it clears a single byte. It passes a pointer to frame+0x106 for colorimetry at 0x00251126, and frame+0x105 for range at 0x00251136. The receiver and destination pointer occupy r0 and r1. Both runs stopped at the PLT entry after exactly one single-byte store of zero to the destination.

Independent post-read fixtures supply those two bytes explicitly. The word placed on the stack at 0x0025124c is `(colorimetry << 8) | range`. At 0x00251272 and 0x0025127a the code copies colorimetry and range to bytes 1 and 2 of the outgoing record at frame+0x98. The call at 0x002512d0 then passes the record address, size 28 and flag 1 to the MWF structure constructor. All five pairs, including 0xff and 0x80, survived both packings. The separate fragment after the constructor passes the constructed record, key 0xe001 and the original message receiver to ObjMsg::AddParam at 0x002512de. Its completion and the provider's source for the two bytes are outside the verified contract.

## Reproduction

2026-12-02. Upstream commit `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both input hashes matched. The fresh index reported 1,548 tags, 1,919 imports and 60,213 functions. The tracked-map status was empty.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/image-color.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
for tag in COLORIMETRY_601 COLORIMETRY_709 COLORIMETRY_XV709 COLORIMETRY_ADOBE Y_RANGE_16_235 Y_RANGE_0_235; do
  python -m tools.research.knowledge_map query "$tag"
done
for op in 14GetData_YRangeEPh 14SetData_YRangeEh 19GetData_ColorimetryEPh 19SetData_ColorimetryEh; do
  python -m tools.research.knowledge_map query "_ZN33C_DataflowInfra_Entry_YcStateInfo$op"
done
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8560-libobj-image-color-description.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-image-color-description.jsonl
```

All ten rows reproduced. Each fragment starts at a named Thumb instruction, uses original read-only image bytes, and must reach the specified PC within 100 instructions. PLT and unsupported paths stop. The constructor and logger receive no synthetic replies. No return or implementation grade is claimed for a provider.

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
refs = {r["tag"]: r.get("code_refs", []) for line in Path("docs/libobj-map/tag-xrefs.jsonl").read_text().splitlines()
        if (r := json.loads(line)).get("record") == "tag"}
providers = {r["sym"]:r for line in Path("docs/libobj-map/plt-slot-providers.jsonl").read_text().splitlines()
             if "Entry_YcStateInfo" in line and (r := json.loads(line))}
e = Emu(image)
e.uc.mem_protect(0, image.mapped()[0], UC_PROT_READ | UC_PROT_EXEC)
ctx = e.alloc(0x100, "context")
holder = e.alloc(8, "pointer holder")
desc = e.alloc(0x50, "descriptor")
monitor = e.alloc(4, "monitor")
e.w32(holder, desc)
e.w32(ctx+0xdc, monitor)
e.w32(ctx+0x3c, monitor)
frame = STACK + 0x20000
sp = frame - 0x18

def run(start, until, regs):
    for reg in REGS:
        e.uc.reg_write(reg, 0)
    for num,value in {7:frame, **regs}.items():
        e.uc.reg_write(REGS[num], value)
    e.uc.reg_write(UC_ARM_REG_SP, sp)
    e.stop = None
    e.trace.clear()
    e.writes.clear()
    e.count = 0
    e.uc.emu_start(start|1, until, count=100)
    assert e.uc.reg_read(UC_ARM_REG_PC) == until and len(e.trace) < 100
    return e._regs()

def owner(pc):
    start = db.execute("select max(vaddr) from functions where vaddr<=?", (pc,)).fetchone()[0]
    end = db.execute("select min(vaddr) from functions where vaddr>?", (start,)).fetchone()[0]
    return start, end

color = ("COLORIMETRY_601","COLORIMETRY_709","COLORIMETRY_XV709","COLORIMETRY_ADOBE")
yrange = ("Y_RANGE_16_235","Y_RANGE_0_235")
rows = {tag:dict(tag=tag,value=i,state="DECOMPILED",evidence=["E8560"],consumers=[])
        for labels in (color,yrange) for i,tag in enumerate(labels)}
for field, labels, key, read_offset, consumers in (
    ("color",color,0x1072,0x3c,((0x98bde0,0x98bea0,0x98beb2,0x98bef0),(0x99ebf8,0,0x99eddc,0x99ee1e),(0xdf0fb0,0xdf1050,0xdf1062,0xdf1096))),
    ("range",yrange,0x1073,0x38,((0x98bde0,0x98bef4,0x98bf06,0x98bf60),(0x99ebf8,0,0x99ee22,0x99ee48),(0xdf0fb0,0xdf109a,0xdf10ac,0xdf10c8)))):
    for entry, lookup, start, call in consumers:
        base,end = owner(start)
        assert base==entry and call<end
        if lookup:
            assert run(lookup,0x1000f0,{5:holder})[:3] == [holder,key,4]
            assert image.plt[0x1000f0]["name"] == "_ZNK3MWF6ObjMsg8GetParamEjNS_5Param4TypeE"
            assert run(start-4,0x10167c,{0:desc})[0] == desc
            assert "IhL" in image.plt[0x10167c]["name"]
            run(start-6,call+4,{0:0})
            assert not e.writes
        expected = {}
        for tag in labels:
            ref, = (r for r in refs[tag] if int(r[5],16)==entry)
            site, addr = int(ref[0],16), int(ref[4],16)
            assert "["+tag+"]" in image.cstr(addr)
            expected[tag] = (site,addr)
            rows[tag]["consumers"].append(dict(entry=hex(entry),end=hex(end),start=hex(start),
                source=hex(key) if lookup else "descriptor+"+hex(read_offset),
                label_add=hex(site),output_call=hex(call)))
        fallback = set()
        for value in list(range(256)) + ([] if lookup else [0x100,0x10000,0xffffffff]):
            e.w32(desc+read_offset, value)
            regs = ({0:value,4:ctx if entry==0x98bde0 else monitor} if lookup else {4:holder,5:ctx})
            out = run(start,0x1036dc,regs)
            assert out[0]==monitor and call in e.trace and not e.writes
            if value<len(labels):
                site,addr=expected[labels[value]]
                assert out[1]==addr and site in e.trace
            else:
                fallback.add(out[1])
        assert len(fallback)==1 and fallback.isdisjoint(v[1] for v in expected.values())
assert image.plt[0x1036dc]["name"] == "_ZNK7MonCtrl16ConPrintfMessageEPKcz"

def arg(start, target, objoff, value, regs):
    out = run(start,target,regs)
    assert out[:2]==[frame+objoff,value] and not e.writes

set_color, set_range, get_color, get_range = 0xff954,0xff77c,0x103824,0xfffbc
for value in range(256):
    e.w8(ctx+0x5b,[value])
    arg(0x32cdd8,set_color,0xe4,3 if value in (4,14) else 0,{4:ctx})
for mode in (0,14,15,16,0xffffffff):
    e.w32(desc+0x48,mode)
    for flag in range(256):
        e.w8(frame+0x97,[flag])
        out=run(0x335346,set_color,{0:desc})
        assert out[:2]==[frame+0x78,(2 if mode==15 else 1) if flag==1 else 0]
        assert out[4]==mode and all(sp-8<=a<sp for _,a,_,_ in e.writes)
    arg(0x335374,set_range,0x78,int(mode!=15),{4:mode})
arg(0x335378,set_range,0x78,0,{})
for start, offset, target, value in ((0x32cdce,0xe4,set_range,1),(0x18faf4,0xe4,set_range,1),
        (0x18fafe,0xe4,set_color,0),(0x33bfb4,0xe0,set_range,1),(0x33bfbe,0xe0,set_color,0)):
    arg(start,target,offset,value,{})

for target,start,off in ((get_color,0x251118,0x106),(get_range,0x25112a,0x105)):
    e.w8(frame+off,[0xa5])
    out=run(start,target,{5:0})
    assert out[:2]==[frame+0xb4,frame+off] and e.writes==[(start+(10 if target==get_color else 8),frame+off,1,0)]

for c,r in ((0,0),(1,1),(2,0),(3,1),(0xff,0x80)):
    e.w8(frame+0x105,[r,c,0xab])
    run(0x25122e,0x1d4704,{})
    assert e.r32(sp+4)==(c<<8)|r
    out=run(0x25125c,0x1023d8,{})
    assert out[:4]==[frame+0xd0,frame+0x98,28,1]
    assert bytes(e.uc.mem_read(frame+0x98,3))==bytes((0xab,c,r))
    assert all(frame+0x98<=a and a+n<=frame+0x98+28 for _,a,n,_ in e.writes)
assert image.plt[0x1023d8]["name"]=="_ZN3MWF6StructC1EPKvii"
assert image.plt[0x10303c]["name"]=="_ZN3MWF6ObjMsg8AddParamEjPKNS_5ParamE"
assert run(0x2512d4,0x10303c,{4:ctx})[:3]==[ctx,0xe001,frame+0xd0] and not e.writes
for row in rows.values():
    print(json.dumps(row,separators=(",",":")))
for va,kind,sites in ((set_color,"set-color",[0x18fb04,0x32cdf8,0x33535e,0x335370,0x33bfc4]),
                      (set_range,"set-range",[0x18fafa,0x32cdd4,0x33537e,0x335390,0x33bfba]),
                      (get_color,"get-color",[0x251126]),(get_range,"get-range",[0x251136])):
    reloc=image.plt[va]
    sym=reloc["name"]
    assert providers[sym]["prov"]=="dataflowInfraFramework.so" and int(providers[sym]["r_offset"],16)==reloc["got"]
    assert db.execute("select domain from imports where symbol=?",(sym,)).fetchone()==("O9R",)
    for pc in sites:
        i=next(image.md.disasm(image.read(pc,4),pc))
        assert i.mnemonic=="blx" and i.op_str==f"#{va:#x}"
    print(json.dumps(dict(symbol=sym,kind=kind,state="DECOMPILED",evidence=["E8560"],plt=hex(va),
        got=hex(reloc["got"]),provider=providers[sym]["prov"],checked_calls=[hex(pc) for pc in sites]),
        separators=(",",":")))
```
