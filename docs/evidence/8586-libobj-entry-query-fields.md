# E8586 — How an entry query represents grouping, filters and IDs

The firmware builds an entry identifier and a set of query conditions in distinct parts of the same stack frame. Both records use 0xffffffff for the all-items selection on group and content IDs. A concrete ID takes the numeric-conversion path. Ordinary filtering and highlight filtering are separate 32-bit flags. Changing the selected order also writes a separate word.

Thirteen O9R tags advance from LOCATED to DECOMPILED. E2742 located one reference to each label. The table follows the ordered label list and checks the corresponding vector slots and stores in the same routine. The receipts give the instruction address for each material store. [Field receipts](../libobj-map/O9R-entry-query-fields.jsonl) · [Earlier cross-references](2742-libmpr-libobj-tag-string-xrefs.md)

| Selection | Frame word | Observed encoding | Store PC |
| --- | --- | --- | --- |
| Identifier grouping | +0xa8 | folder grouping 0, date grouping 1 | 0x007cd42a, 0x007cd442 |
| Identifier category | +0xac | three recognized alternatives in comparison order give 0, 1, 2 | 0x007cd452, 0x007cd47a |
| Identifier group and content IDs | +0xb0, +0xb4 | all items or numeric value | 0x007cd48e, 0x007cd49a, 0x007cd4ae, 0x007cd4ba |
| Condition content type | +0x00 | hexadecimal-conversion result | 0x007cd4c6 |
| Condition sort order | +0x04 | time 1, recording 2, file 3 | 0x007cd4fe |
| Filtering enabled | +0x08 | enabled 1, disabled 0 | 0x007cd508, 0x007cd51c |
| Condition group and content IDs | +0x0c, +0x10 | all items or numeric value | 0x007cd52e, 0x007cd538, 0x007cd54a, 0x007cd554 |
| Highlight filter enabled | +0x14 | enabled 1, disabled 0 | 0x007cd564, 0x007cd578 |
| Cluster type | +0x18 | event 1, location 2, default 0 | 0x007cd59e |
| Cluster layer and group ID | +0x20, +0x24 | numeric results | 0x007cd5ac, 0x007cd5b4 |

The Thumb entry at 0x007cd13c spans an indexed interval ending at 0x007cd818. It saves the count from r0 in r5, vector pointer from r1 in r4, and establishes r7 at the base of its 0x10c-byte frame. Its normal epilogue restores the return value from r4. The first entry run stops at the undefined message constructor, PLT 0x000fff98, called at 0x007cd152. The label pointers at 0x007cd188 through 0x007cd20a occur on the path that describes the input fields. Matching their order to the separate construction path is an inference. The vector load, comparison branch, destination width, field offset and value at each checked store are observations of original instructions.

The fixtures start independently around comparison and conversion calls. They supply equality results and numeric results only at explicit boundaries. Fifteen selector outcomes include three cluster outcomes. Eight ID outcomes use the all-items selector and the concrete value 31415. The three remaining numeric fields use 513 to distinguish a word from a byte. The original resolver for text comparisons and the numeric conversion providers are outside this ELF. The checker verifies the arguments up to those boundaries and the original consumers after them. It does not claim delivery, ordering of returned entries, or a full return from this builder.

## Reproduction

Upstream commit `2ed054042736695f1dce2ded0bd6491611523475` on 2026-12-02. Both input hash checks passed. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. The indexer reported 10 ABI items, 1,853 exports, 1,548 tags, 60,213 function entries and 1,919 imports. Indexing produced no tracked map changes. The verifier uses the image at load base zero with read-only executable load segments, constructed host fixtures and a limit of 150 instructions per fragment. During selection, the first tag-ledger scan assumed every row had code references. Some rows lack that field. Selection was repeated using only rows with a single recorded code reference in the selected function.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/entry-query-fields.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["tag"] for s in open("docs/libobj-map/O9R-entry-query-fields.jsonl")))' > "$OUT/tags"
while read -r tag; do python -m tools.research.knowledge_map query "$tag"; done < "$OUT/tags"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8586-libobj-entry-query-fields.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-entry-query-fields.jsonl
```

```python
import json
import os
import sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro",uri=True)
entry = 0x7cd13c
assert db.execute("select min(vaddr) from functions where vaddr>=?",(entry,)).fetchone()==(entry,)
assert db.execute("select min(vaddr) from functions where vaddr>?",(entry,)).fetchone()==(0x7cd818,)
emu = Emu(image)
emu.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
emu.max_insns = 150
refs = {r["tag"]:r for s in Path("docs/libobj-map/tag-xrefs.jsonl").open() if (r:=json.loads(s)).get("record")=="tag"}
sp = STACK + STACK_SIZE - 0x1000
vector = emu.alloc(0x44,"query inputs")
values_base = emu.alloc(17*16,"field values")
for ordinal in range(17):
    emu.w32(vector+4*ordinal,values_base+16*ordinal)
assert emu.call(entry,[17,vector])[:2]==("plt",0xfff98)
compare = 0x10135c
assert "StrICmp" in image.plt[compare]["name"]

def insn(pc):
    return next(image.md.disasm(image.read(pc,4),pc,count=1))

def fragment(start,end,r0=None):
    if r0 is not None:
        emu.uc.reg_write(REGS[0],r0)
    emu.stop,emu.count,emu.trace,emu.writes=None,0,[],[]
    emu.uc.emu_start(start|1,end,count=emu.max_insns)
    assert emu.uc.reg_read(UC_ARM_REG_PC)==end and emu.count<emu.max_insns
    assert emu.stop is None or emu.stop[:2]==("plt",end)

# Each selector specifies its comparison instructions and the first instruction after the store.
enums = (
    ("EntryId_grpTyp", 3, 0xa8, (0x7cd424,0x7cd436), (0,1), 0x7cd446),
    ("EntryId_cateTyp",4, 0xac, (0x7cd44c,0x7cd45e,0x7cd46e), (0,1,2), 0x7cd47e),
    ("EntryCond_order",8, 4, (0x7cd4cc,0x7cd4dc,0x7cd4ec), (1,2,3), 0x7cd500),
    ("EntryCond_filtering",9, 8, (0x7cd500,0x7cd512), (1,0), 0x7cd51e),
    ("EntryCond_highlight_flt",12,0x14,(0x7cd55c,0x7cd56e), (1,0), 0x7cd57a),
    ("EntryCond_Cltr_cltrType",13,0x18,(0x7cd580,0x7cd590), (1,2), 0x7cd5a0),
)
ids = (
    ("EntryId_grpId",5,0xb0,0x7cd484,0x7cd49a),
    ("EntryId_cntId",6,0xb4,0x7cd4a4,0x7cd4ba),
    ("EntryCond_grpId",10,0x0c,0x7cd524,0x7cd538),
    ("EntryCond_cntId",11,0x10,0x7cd540,0x7cd554),
)
numeric = (
    ("EntryCond_cntTyp",7,0,0x7cd4c0,0x7cd4c6),
    ("EntryCond_Cltr_layer",15,0x20,0x7cd5a8,0x7cd5ac),
    ("EntryCond_Cltr_grpId",16,0x24,0x7cd5b0,0x7cd5b4),
)
rows = {}
emu.uc.reg_write(REGS[4],vector)
emu.uc.reg_write(REGS[7],sp)
emu.uc.reg_write(UC_ARM_REG_SP,sp)
for tag,ordinal,off,calls,values,end in enums:
    value_ptr = values_base+16*ordinal
    addr = sp+off
    preamble = {3:0x7cd41c,4:0x7cd446,8:0x7cd4c4,9:0x7cd4f8,12:0x7cd556,13:0x7cd57a}[ordinal]
    fragment(preamble,calls[0])
    assert emu._regs()[0] == value_ptr and insn(calls[0]).op_str=="#0x10135c"
    outputs = []
    for idx,value in enumerate(values):
        emu.w32(addr,0xaaaaaaaa)
        for pc,next_pc in zip(calls[:idx],calls[1:idx+1]):
            fragment(pc+4,next_pc,1)
            assert emu._regs()[0]==value_ptr and insn(next_pc).op_str=="#0x10135c"
        fragment(calls[idx]+4,end,0)
        stores = [pc for pc,a,n,v in emu.writes if (a,n,v)==(addr,4,value)]
        assert len(stores)==1 and emu.r32(addr)==value
        outputs.append([value,hex(stores[0])])
    if tag=="EntryCond_Cltr_cltrType":
        fragment(calls[-1]+4,end,1)
        assert emu.r32(addr)==0
        outputs.append([0,hex(0x7cd59e)])
    rows[tag]=(ordinal,off,outputs)
for tag,ordinal,off,cmp_pc,store in ids:
    value_ptr = values_base+16*ordinal
    end=store+insn(store).size
    fragment(cmp_pc+4,end,0)
    assert emu.r32(sp+off)==0xffffffff
    sentinel_store, = [pc for pc,addr,n,v in emu.writes if (addr,n,v)==(sp+off,4,0xffffffff)]
    # Nonmatching selector chooses the original numeric reader.
    fragment(cmp_pc+4,0x7c1f7c,1)
    assert emu._regs()[0]==value_ptr
    assert insn(store-4).op_str=="#0x7c1f7c"
    fragment(store,end,31415)
    assert emu.r32(sp+off)==31415 and (store,sp+off,4,31415) in emu.writes
    rows[tag]=(ordinal,off,[["all",hex(sentinel_store)],["numeric",hex(store)]])
for tag,ordinal,off,call,store in numeric:
    value_ptr = values_base+16*ordinal
    assert insn(call).op_str==("#0xff140" if ordinal==7 else "#0x7c1f7c")
    if ordinal!=7:
        fragment(call-2,call)
        assert emu._regs()[0]==value_ptr
    else:
        fragment(0x7cd4be,call)
        assert emu._regs()[0]==value_ptr
    fragment(call+4,store+insn(store).size,513)
    assert emu.r32(sp+off)==513 and (store,sp+off,4,513) in emu.writes
    rows[tag]=(ordinal,off,[["numeric",hex(store)]])
for tag,(ordinal,off,outputs) in sorted(rows.items()):
    ref, = refs[tag]["code_refs"]
    add,load,literal,owner=[int(ref[j],16) for j in (0,2,4,5)]
    assert owner==entry
    assert add==0x7cd188+10*(ordinal-3)
    fragment(load,add+2)
    assert emu._regs()[0]==literal and insn(add+2).op_str=="#0x1bb59c"
    print(json.dumps(dict(tag=tag,state="DECOMPILED",evidence=["E8586"],reference=hex(add),
                          frame_word=hex(off),outputs=outputs),separators=(",",":")))
```
