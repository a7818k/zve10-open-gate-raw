# E8549 — Construction of ten photographic and playback models

2026-12-02. Ten ILCE-6400 v2.00 factories construct a focus, histogram, zoom or editing model and store the caller's second argument at object+0x20. The receipt identifies each class independently from the relocated type information installed by its constructor. **Ten O2A exports advance from LOCATED to DECOMPILED.** [Per-export instruction and allocation receipts](../libobj-map/O2A-photo-model-factories.jsonl)

## Factory ABI

Each exported Thumb function saves r1 in r5, places a class-specific size in r0, and calls the ARM PLT entry for operator new(unsigned), 0x000fd974. The original factory saves the returned allocation in r4 and passes it in r0 to its local constructor. After the constructor's normal return, a word store copies r5 to [r4+0x20]. The factory returns the allocated object in r0. Incoming r0 is overwritten by the allocation size. The factory supplies no explicit second argument to the constructor. The identity and ownership of the incoming r1 value beyond the 32-bit store remain open.

All ten bodies end in a separate cleanup block that passes r4 to operator delete(void*) at PLT 0x000fef74 and calls __cxa_end_cleanup at 0x000fee50. The receipt records the normal return and both cleanup call sites separately. It establishes the cleanup instructions statically. Exception propagation and the allocator's runtime behavior were not exercised.

Each constructor passes the unadjusted object to the previously identified ModelBase constructor at 0x003fe58c. It installs its primary address point, table+8, at object+0 and its secondary address point, table+0x5c, at object+0x24. The GOT slot and type information pointers carry R_ARM_RELATIVE relocations. Looking up the type name from table+4 confirms the class for every row. E8526 analyzed the base constructor and twelve earlier factories. The ten entries below are distinct. [Prior ModelBase evidence](8526-libobj-o2a-model-factories.md)

| Export | Entry | Allocation (bytes) | Local constructor | Store of r1 at +0x20 |
| --- | --- | ---: | --- | --- |
| ModelFocusToInstance | 0x00553050 | 704 | 0x00552ffc | 0x00553064 |
| ModelFocusRevisionToInstance | 0x00554144 | 176 | 0x0055411c | 0x00554156 |
| ModelHighlightPointEditToInstance | 0x005b047c | 172 | 0x005b044c | 0x005b048e |
| ModelHistogramToInstance | 0x005b303c | 1196 | 0x005b3014 | 0x005b3050 |
| ModelPaintToInstance | 0x00668260 | 160 | 0x00668238 | 0x00668272 |
| ModelPbZoomToInstance | 0x0066c798 | 184 | 0x0066c770 | 0x0066c7aa |
| ModelRedEyeToInstance | 0x0067bfb0 | 176 | 0x0067bf88 | 0x0067bfc2 |
| ModelRetouchArtFilterToInstance | 0x006ace94 | 188 | 0x006ace6c | 0x006acea6 |
| ModelRotateToInstance | 0x006b5c5c | 200 | 0x006b5c20 | 0x006b5c6e |
| ModelTrimmingToInstance | 0x00715c3c | 176 | 0x00715c14 | 0x00715c4e |

Focus calls four additional initializers on subobjects at +0x84, +0x228, +0x294 and +0x2b4. HighlightPointEdit calls an initializer at +0xa0. Rotate calls the unsigned MWF parameter constructor at +0xc0 via PLT 0x001005b8. The other seven constructors have no additional calls after the base. The receipt gives the call PC, destination and subobject offset for each of the six calls. These subobject initializers and the behavior of the photograph-processing methods remain outside the factory contract.

## Reproduction

The updater and selected ELF paths and SHA-256 values are below. The base commit was `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33 and SQLite 3.54.1. The repository Image loader imports Unicorn 2.1.4. This probe uses only its hash, PT_LOAD, ELF symbol, relocation and Capstone interfaces. Addresses are ELF virtual addresses at load base zero. No guest calls were executed.

```sh
source .venv/bin/activate
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
UPDATER=firmware/Update_ILCE6400V200.exe
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/photo-models.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
for m in Focus FocusRevision HighlightPointEdit Histogram Paint PbZoom RedEye RetouchArtFilter Rotate Trimming; do
  python -m tools.research.knowledge_map query "Model${m}ToInstance"
done
python -m tools.research.knowledge_map query E8526
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8549-libobj-photo-model-factories.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O2A-photo-model-factories.jsonl
wc -l "$OUT/results.jsonl"
```

Both hashes passed and indexing produced no tracked changes. The first probe recognized the allocation immediate encodings used by Focus and FocusRevision but stopped at Histogram's MOVW. Decoding the 0x4ac immediate and accepting that form yielded ten complete factory bodies, 130 instructions in total, and ten verified type names. SPEC_READY requires a replay through the original return with verified outputs. The first unresolved runtime dependency for every entry is operator new at the allocation call PC and size in its receipt.

```python
import json
import os
import sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Image

image = Image(Path(os.environ["LIBOBJ"]))
image.md.detail = True
index = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
models = ("Focus", "FocusRevision", "HighlightPointEdit", "Histogram", "Paint",
          "PbZoom", "RedEye", "RetouchArtFilter", "Rotate", "Trimming")

def hx(value):
    return f"0x{value:08x}"

def literal_word(insn):
    assert insn.mnemonic == "ldr" and "[pc, #" in insn.op_str
    return image.word(((insn.address + 4) & ~3) + insn.operands[1].mem.disp)

def check(insn, mnemonic, operands):
    assert (insn.mnemonic, insn.op_str) == (mnemonic, operands), hx(insn.address)

def branch(insn):
    return insn.operands[0].imm

def inspect_model(model, evidence_id):
    classname = "Model" + model
    name = classname + "ToInstance"
    tagged, size, kind = image.byname[name]
    pc = tagged & ~1
    assert tagged & 1 and kind == "STT_FUNC"
    assert index.execute("select vaddr,size,domain from exports where symbol=?",
                         (name,)).fetchone() == (pc, size, "O2A")
    body = list(image.md.disasm(image.read(pc, size), pc))
    assert len(body) == 13 and body[-1].address + body[-1].size == pc + size
    check(body[0], "push", "{r4, r5, r7, lr}")
    assert body[1].mnemonic in ("movs", "mov.w", "movw") and body[1].op_str.startswith("r0, #")
    alloc = body[1].operands[1].imm
    check(body[2], "add", "r7, sp, #0")
    check(body[3], "mov", "r5, r1")
    check(body[5], "mov", "r4, r0")
    assert body[6].mnemonic == "bl"
    check(body[7], "str", "r5, [r4, #0x20]")
    check(body[8], "mov", "r0, r4")
    check(body[9], "pop", "{r4, r5, r7, pc}")
    check(body[10], "mov", "r0, r4")
    for pos, symbol in ((4, "_Znwj"), (11, "_ZdlPv"), (12, "__cxa_end_cleanup")):
        assert body[pos].mnemonic == "blx" and image.plt[branch(body[pos])]["name"] == symbol
    ctor = branch(body[6])
    seq = []
    for i in image.md.disasm(image.read(ctor, pc - ctor), ctor):
        seq.append(i)
        if i.mnemonic == "pop" and "pc}" in i.op_str:
            break
    assert seq[-1].mnemonic == "pop" and seq[4].mnemonic == "bl" and branch(seq[4]) == 0x3fe58c
    base_reg = seq[3].op_str.split(", ")[0]
    got_reg = seq[2].op_str.split(", ")[0]
    check(seq[3], "mov", f"{base_reg}, r0")
    check(seq[6], "add", f"{got_reg}, pc")
    resolvers = [n for n, i in enumerate(seq) if i.mnemonic == "ldr" and i.op_str == f"r3, [{got_reg}, r3]"]
    assert len(resolvers) == 1 and seq[5].op_str.startswith("r3, [pc, #")
    n = resolvers[0]
    slot = (literal_word(seq[2]) + seq[6].address + 4 + literal_word(seq[5])) & 0xffffffff
    table = image.relative[slot]
    assert table == image.word(slot)
    typeinfo = image.relative[table + 4]
    assert image.cstr(image.relative[typeinfo + 4]) == f"{len(classname)}{classname}"
    check(seq[n+1], "add.w", "r2, r3, #8")
    check(seq[n+2], "adds", "r3, #0x5c")
    check(seq[n+3], "str", f"r2, [{base_reg}]")
    check(seq[n+4], "str", f"r3, [{base_reg}, #0x24]")
    extra = []
    for j, i in enumerate(seq):
        if i.mnemonic not in ("bl", "blx") or j == 4:
            continue
        additions = [v for v in seq[:j] if v.mnemonic == "add.w" and v.op_str.startswith(f"r0, {base_reg}, #")]
        assert additions
        offset = additions[-1].operands[2].imm
        assert offset < alloc
        extra.append({"call":hx(i.address), "target":hx(branch(i)), "this_offset":hex(offset)})
    return dict(symbol=name, entry=hx(pc), end=hx(pc+size), state="DECOMPILED",
        evidence=[evidence_id], allocation_size=alloc, allocation_call=hx(body[4].address),
        ctor_call=hx(body[6].address), ctor=hx(ctor), base_ctor_call=hx(seq[4].address),
        primary_vptr_store=hx(seq[n+3].address), secondary_vptr_store=hx(seq[n+4].address),
        got_slot=hx(slot), vtable=hx(table), typeinfo=hx(typeinfo), extra_ctor_calls=extra,
        argument_store=hx(body[7].address), return_pc=hx(body[9].address),
        delete_call=hx(body[11].address), cleanup_call=hx(body[12].address))

if __name__ == "__main__":
    for model in models:
        print(json.dumps(inspect_model(model, "E8549"), separators=(",", ":")))
```
