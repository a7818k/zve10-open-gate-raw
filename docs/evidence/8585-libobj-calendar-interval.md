# E8585 — How a calendar interval becomes two message parameters

The original request builder places the start and end dates in separate records with the same field layout. The start record goes to parameter 0x1108 and the end record goes to 0x1109. The year occupies two bytes. Month, day, hour, minute and second each occupy one. A two-byte field identified as td precedes the year. Its units and interpretation remain open.

Fourteen O9R tags advance from LOCATED to DECOMPILED. E2742 located the strings. This record relates the two ordered sets of seven labels to distinct input slots, conversion calls, stores and output parameter pointers. [Field receipts](../libobj-map/O9R-calendar-interval.jsonl) · [Earlier cross-references](2742-libmpr-libobj-tag-string-xrefs.md)

| Field | Offset | Width | Start store | End store |
| --- | ---: | ---: | --- | --- |
| td | 0 | 2 | 0x007d4072 | 0x007d40b4 |
| Year | 2 | 2 | 0x007d407a | 0x007d40bc |
| Month | 4 | 1 | 0x007d4082 | 0x007d40c4 |
| Day | 5 | 1 | 0x007d408c | 0x007d40ce |
| Hour | 6 | 1 | 0x007d4096 | 0x007d40d8 |
| Minute | 7 | 1 | 0x007d40a0 | 0x007d40e2 |
| Second | 8 | 1 | 0x007d40aa | 0x007d40ec |

The Thumb body starts at 0x007d3ee0. The next indexed entry is 0x007d4234. The prologue saves the incoming count in r5 and vector pointer in r4. Frame pointer r7 equals SP after the 0x58-byte allocation. The diagnostic path has one PC-relative reference per field at 0x007d3f20 through 0x007d3f88. Their order identifies the fields. In the construction path, start and end use sequential vector slots 2–8 and 9–15. The start record is at r7+0x2c and the end at r7+0x20.

The local conversion wrapper at 0x007c1f7c calls the number reader at 0x007c1b28. The reader selects decimal or hexadecimal conversion at 0x007c1b72 or 0x007c1b7c. The verifier observed the original path to each imported converter with a distinct text address per field. Decimal passes the initial pointer. Hexadecimal passes the first digit following its prefix. Starting independently at 0x007c1f8e with the expected converted integer, the wrapper returns to its caller, which performs the corresponding halfword or byte store. The numeric provider is an explicit boundary.

Constructed dates were 2024-02-29 10:37:42 and 2026-12-02 19:08:07, with td fixtures 0 and 1. Both textual representations produced the expected 14 field stores in the original consumer, 28 checked outcomes in all. At 0x007d411e and 0x007d413c the original struct-constructor argument points to the appropriate record. At 0x007d412e and 0x007d414a, the AddParam argument pairs each key with its distinct struct object. The first imported message constructor at 0x007d3ef6, through PLT 0x000fff98, stops the entry run. The later fragments stop at their named service boundaries. Calendar validation, td semantics, message delivery and query results remain open. The normal epilogue moves r4 to r0 at 0x007d41ac and returns at 0x007d41b4. The fixtures do not establish a complete builder return.

## Reproduction

Upstream commit `2ed054042736695f1dce2ded0bd6491611523475` on 2026-12-02. Both input hash checks passed. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. The indexer reported 10 ABI items, 1,853 exports, 1,548 tags, 60,213 function entries and 1,919 imports. Indexing produced no tracked map changes. The verifier uses the image at load base zero with read-only executable load segments, constructed host fixtures and a limit of 150 instructions per fragment. During selection, the first tag-ledger scan assumed every row had code references. Some rows lack that field. Selection was repeated using only rows with a single recorded code reference in the selected function.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/calendar-interval.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["tag"] for s in open("docs/libobj-map/O9R-calendar-interval.jsonl")))' > "$OUT/tags"
while read -r tag; do python -m tools.research.knowledge_map query "$tag"; done < "$OUT/tags"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8585-libobj-calendar-interval.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-calendar-interval.jsonl
```

```python
import json
import os
import sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
entry = 0x7d3ee0
assert db.execute("select min(vaddr) from functions where vaddr>=?",(entry,)).fetchone()==(entry,)
assert db.execute("select min(vaddr) from functions where vaddr>?",(entry,)).fetchone()==(0x7d4234,)
emu = Emu(image)
emu.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ | UC_PROT_EXEC)
emu.max_insns = 150
refs = {row["tag"]:row for line in Path("docs/libobj-map/tag-xrefs.jsonl").open()
        if (row:=json.loads(line)).get("record")=="tag"}
fields = ("td","year","month","day","hour","minute","second")
pairs = ((0,2024,2,29,10,37,42),(1,2026,12,2,19,8,7))
offsets = (0,2,4,5,6,7,8)
widths = (2,2,1,1,1,1,1)
stores = ((0x7d4072,0x7d407a,0x7d4082,0x7d408c,0x7d4096,0x7d40a0,0x7d40aa),
          (0x7d40b4,0x7d40bc,0x7d40c4,0x7d40ce,0x7d40d8,0x7d40e2,0x7d40ec))
sp = STACK + STACK_SIZE - 0x1800
vector = emu.alloc(0x40,"fixture values")
strings = emu.alloc(0x100,"number text")

def insn(pc):
    return next(image.md.disasm(image.read(pc,4),pc,count=1))

def fragment(start,end,at_plt=False):
    emu.stop,emu.count,emu.trace,emu.writes = None,0,[],[]
    emu.uc.emu_start(start|1,end,count=emu.max_insns)
    assert emu.uc.reg_read(UC_ARM_REG_PC)==end and emu.count<emu.max_insns
    assert emu.stop is None or (at_plt and emu.stop[:2]==("plt",end))

for pc,name in ((0xfff98,"ObjMsgC1Ejj"),(0xfff88,"StrDecToUInt32"),(0xff13c,"StrHexToUInt32"),
                (0x1023d8,"StructC1EPKvii"),(0x10303c,"AddParamEjPK")):
    assert name in image.plt[pc]["name"] and image.plt[pc]["name"] not in image.byname
assert emu.call(entry,[16,vector])[:2]==("plt",0xfff98)
emu.uc.reg_write(UC_ARM_REG_SP,sp)
emu.uc.reg_write(REGS[7],sp)
emu.uc.reg_write(REGS[4],vector)
rows = []
for k,(prefix,base) in enumerate((("s_",0x2c),("e_",0x20))):
    for i,field in enumerate(fields):
        tag = prefix + field
        ref, = refs[tag]["code_refs"]
        pc, load, literal, owner = [int(ref[j],16) for j in (0,2,4,5)]
        assert owner==entry and pc==0x7d3f20+8*(7*k+i)
        fragment(load,pc+2)
        assert emu._regs()[0]==literal and insn(pc+2).op_str=="#0x1bb59c"
        ordinal = 2+7*k+i
        start = (0x7d406c,0x7d40ae)[k] if i==0 else stores[k][i-1]+insn(stores[k][i-1]).size
        store = stores[k][i]
        decoded = insn(store)
        width_of_store = decoded.size
        assert decoded.mnemonic.split(".")[0] == ("strh" if widths[i]==2 else "strb")
        addr = sp+base+offsets[i]
        value = pairs[k][i]
        fixture = strings + 16*(7*k+i)
        for style,convert in (("decimal",0xfff88),("hex",0xff13c)):
            s = (str(value) if style=="decimal" else hex(value)).encode("ascii")
            emu.uc.mem_write(fixture,s+b"\0")
            emu.w32(vector+4*ordinal,fixture)
            emu.uc.reg_write(UC_ARM_REG_SP,sp)
            fragment(start,convert,True)
            number = fixture+(2 if style=="hex" else 0)
            assert emu._regs()[0]==number
            assert emu.uc.reg_read(UC_ARM_REG_LR)==0x7c1f8f
            assert any(n==4 and v==(10 if style=="decimal" else 16) for _,_,n,v in emu.writes)
            # Resume the original consumer with the expected numeric conversion result.
            emu.uc.reg_write(REGS[0],value)
            fragment(0x7c1f8e,store+width_of_store)
            assert (store,addr,widths[i],value) in emu.writes and emu.uc.reg_read(UC_ARM_REG_SP)==sp
            assert int.from_bytes(emu.uc.mem_read(addr,widths[i]),"little")==value
        rows.append(dict(tag=tag,state="DECOMPILED",evidence=["E8585"],entry=hex(entry),
                         reference=hex(pc),store=hex(store),field_offset=offsets[i],
                         width=widths[i],value=value,forms=["decimal","hex"]))
    for i,value in enumerate(pairs[k]):
        assert int.from_bytes(emu.uc.mem_read(sp+base+offsets[i],widths[i]),"little")==value
    ctor = (0x7d411e,0x7d413c)[k]
    fragment((0x7d4112,0x7d4132)[k],ctor)
    assert emu._regs()[1]==sp+base and insn(ctor).op_str=="#0x1023d8"
    add = (0x7d412e,0x7d414a)[k]
    fragment(ctor+4,add)
    assert emu._regs()[:3]==[sp+0x48,0x1108+k,sp+(0x10 if k==0 else 0)]
    assert insn(add).op_str=="#0x10303c"
for row in rows:
    print(json.dumps(row,separators=(",",":")))
```
