# E8580 — Gallery viewport coordinates and saved content IDs

Both stock gallery widgets number visible cells from zero at the first displayed row. With three cells per row and four rows starting at row two, grid indices 6 through 17 map to display cells 0 through 11. The ordinary grid also converts those cells back to grid indices. When saving a selection, the two widgets differ on item zero. For group 21 and item 0, GEN_ContentsListBase stores (21, 0) and GEN_GridListContent stores (21, −3).

Seven O1C exports advance to SPEC_READY. Three viewport conversions previously held DECOMPILED and four selection setters held LOCATED. The fixtures produced 2,568 full original-code returns with zero stubbed calls. [Per-export receipts](../libobj-map/O1C-gallery-coordinates.jsonl)

## Viewport conversions

Each public method takes the widget pointer in r0 and a signed 32-bit index in r1. It adds 0x3b4 to the widget pointer and tail-calls the embedded manager. The signed result is in r0. Both implementations read the stride and visible row count as words at manager+0x15c and +0x160. The other two word offsets differ.

| Widget and direction | Thumb entry, extent in bytes | Tail branch → manager entry | Nonzero gate | First row |
| --- | --- | --- | --- | --- |
| GEN_ContentsListBase grid to display | 0x00400716, 16 | 0x00400722 → 0x003c52ee | +0x1a0 | +0x17c |
| GEN_GridListContent grid to display | 0x00400ffc, 16 | 0x00401008 → 0x00415782 | +0x1a8 | +0x188 |
| GEN_GridListContent display to grid | 0x004010b8, 16 | 0x004010c4 → 0x00415750 | +0x1a8 | +0x188 |

For grid to display, the zero-gate branches at 0x003c52f8 and 0x0041578c return −1. The signed stride checks at 0x003c5300 and 0x00415794 also return −1 for stride ≤ 0. The multiply-subtract at 0x003c5306 or 0x0041579a computes grid − firstRow × stride. The lower-bound branches at 0x003c530c and 0x004157a0 reject negative results. The signed comparisons at 0x003c5314 and 0x004157a8 reject a result ≥ rows × stride. Otherwise the relative index returns directly. These are 32-bit operations. The examples use small integers with representable products.

For display to grid the same two early checks occur at 0x00415758 and 0x00415760. The upper-bound branch at 0x0041576a rejects display ≥ rows × stride. At 0x00415770 the result is firstRow × stride + display. The firmware only checks the upper bound in this direction. With the viewport above, display −1 returns 5, while grid 5 returns −1 in the forward direction. Each conversion ran 792 times across present and absent gates, strides −1, 0, 1, 3 and 6, three row counts, three first rows and indices on both sides of the viewport. All three methods wrote only to the stack.

## Saved selection

Each setter takes the widget in r0 and a populated PrmCntInfoList pointer in r1. All four call the stock getGroup(0) and getItem(0). Each writes two 32-bit words. The listings and complete returns show the final saved item in r0. A source-level return type and caller reliance on this residual register are unknown.

| Widget and setter | Thumb entry, extent in bytes | Calls to group and item getters | Group and item store PCs | Widget offsets |
| --- | --- | --- | --- | --- |
| GEN_ContentsListBase setStartContentsID | 0x00400772, 34 | 0x0040077e, 0x0040078a | 0x00400784, 0x0040078e | +0x578, +0x57c |
| GEN_ContentsListBase setPreContentsID | 0x00400794, 34 | 0x004007a0, 0x004007ac | 0x004007a6, 0x004007b0 | +0x570, +0x574 |
| GEN_GridListContent setStartContentsID | 0x00401058, 48 | 0x00401064, 0x0040106e | 0x0040107e, 0x00401082 | +0x580, +0x584 |
| GEN_GridListContent setPreContentsID | 0x00401088, 48 | 0x00401094, 0x0040109e | 0x004010ae, 0x004010b2 | +0x578, +0x57c |

GEN_ContentsListBase writes each getter result directly. GEN_GridListContent reads both before writing either. At 0x00401072 or 0x004010a2 it tests whether the group is positive. Only on that path does an item equal to zero become 0xfffffffd at 0x0040107a or 0x004010aa. Every other tested pair is copied unchanged. The stock getters start at 0x004054cc (group) and 0x004054be (item). They index two independent word sequences starting with iterator descriptors at parameter+0x18 and +0x40. The final loads are at 0x004054d6 and 0x004054c8.

Each setter returned on 48 constructed selections. These combine four group values, four item values and cursors at words 0, 7 and 127 of separate 512-byte blocks. The verifier checks the destination, order, width and value of every write outside the stack. The previous linked replay retained the setters at LOCATED with three faulting runs per setter and recorded the conversions as five-instruction wrappers. Its receipts remain available. E8580 supplies populated parameter iterators and follows the original manager and getter code to return. [Prior replay](2749-libmpr-libobj-linked-export-replay.md) · [Earlier receipts](../libobj-map/linked-functions.jsonl) · [Class hierarchy](2748-libobj-defroot-boot-and-menu-data-abi.md)

## Reproduction and limits

Measured on 2026-12-02 from upstream commit `2ed054042736695f1dce2ded0bd6491611523475` with CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both input hash checks passed. The indexer found 1,853 exports and the tracked map was clean after indexing. Symbol sizes and Thumb entry bits come from the selected ELF. All addresses above are ELF virtual addresses with the Thumb bit cleared.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/gallery-coordinates.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["symbol"] for s in open("docs/libobj-map/O1C-gallery-coordinates.jsonl")))' > "$OUT/symbols"
while read -r sym; do python -m tools.research.knowledge_map query "$sym"; done < "$OUT/symbols"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8580-libobj-gallery-coordinates.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/replayed.jsonl"
cmp "$OUT/replayed.jsonl" docs/libobj-map/O1C-gallery-coordinates.jsonl
```

All seven rows reproduced. The longest call took 243 original instructions. The verifier binds the two PLT entries to their original Thumb definitions in the same ELF and executes their real interworking stubs. The gallery, manager fields and populated parameter objects are fixtures. The measured gate value is used only for a zero test. Its producer, selection persistence across UI events and the user-visible meaning of item −3 remain open. Converting a grid index into a catalog content ID enters different helpers at 0x003c5fd4 and 0x00416078, outside these seven entry points. No catalog provider or camera participated.

```python
import json
import os
import sqlite3
from collections import Counter
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
specs = (
    (0x400716, 16, "GEN_ContentsListBase", "convGridListNo2DispAreaNo"),
    (0x400772, 34, "GEN_ContentsListBase", "setStartContentsID"),
    (0x400794, 34, "GEN_ContentsListBase", "setPreContentsID"),
    (0x400ffc, 16, "GEN_GridListContent", "convGridListNo2DispAreaNo"),
    (0x401058, 48, "GEN_GridListContent", "setStartContentsID"),
    (0x401088, 48, "GEN_GridListContent", "setPreContentsID"),
    (0x4010b8, 16, "GEN_GridListContent", "convDispAreaNo2GridListNo"),
)
symbols = {}
for pc, size, owner, method in specs:
    suffix = "Ei" if method.startswith("conv") else "EP14PrmCntInfoList"
    symbol = f"_ZN{len(owner)}{owner}{len(method)}{method}{suffix}"
    assert db.execute("SELECT symbol,size,domain FROM exports WHERE vaddr=?", (pc,)).fetchone() == (symbol,size,"O1C")
    assert image.byname[symbol][:2] == (pc | 1, size)
    symbols[pc] = symbol

thunks = set()
bindings = {}
for pc, getter, definition in ((0xfe41c,"8getGroup",0x4054cc),(0xff93c,"7getItem",0x4054be)):
    entry = image.plt[pc]
    assert entry["name"] == "_ZN14PrmCntInfoList" + getter + "Ej"
    target, size, *_ = image.byname[entry["name"]]
    assert (target,size) == (definition | 1,14)
    bindings[entry["got"]] = target
    arm = entry.get("arm_stub",pc)
    thunks.update((pc,arm,arm+4,arm+8))

class GalleryReplay(Emu):
    def _code(self, uc, addr, width, ctx):
        if addr in thunks:
            self.trace.append(addr)
            self.count += 1
        else:
            super()._code(uc,addr,width,ctx)

emu = GalleryReplay(image)
for got, target in bindings.items():
    emu.w32(got,target)
emu.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
pristine = emu.uc.context_save()
emu.max_insns = 600
widget = emu.alloc(0x600,"gallery")
manager = widget + 0x3b4
param = emu.alloc(0x80,"content parameter")
counts, longest = Counter(), Counter()
mask = 0xffffffff

def call(pc, arg):
    emu.uc.context_restore(pristine)
    stop = emu.call(pc,[widget,arg])
    assert stop == ("return",) and emu.sp_out == STACK+STACK_SIZE-0x1000, (hex(pc),stop)
    assert emu.count < emu.max_insns
    counts[pc] += 1
    longest[pc] = max(longest[pc],emu.count)
    return [(addr,width,value) for _,addr,width,value in emu.writes if not STACK<=addr<STACK+STACK_SIZE]

for pc, gate_off, first_off, inverse in ((0x400716,0x1a0,0x17c,False),
                                          (0x400ffc,0x1a8,0x188,False),
                                          (0x4010b8,0x1a8,0x188,True)):
    for gate in (0,1,7):
        emu.w32(manager+gate_off,gate)
        for stride in (-1,0,1,3,6):
            emu.w32(manager+0x15c,stride)
            for rows in (0,1,4):
                emu.w32(manager+0x160,rows)
                for first in (0,2,9):
                    emu.w32(manager+first_off,first)
                    origin, span = first*stride, rows*stride
                    for index in sorted({-1,0,1,origin-1,origin,origin+1,origin+span-1,origin+span,span-1,span}):
                        expected = -1
                        if gate and stride>0:
                            if inverse and index<span:
                                expected = origin+index
                            if not inverse and 0<=index-origin<span:
                                expected = index-origin
                        assert not call(pc,index) and emu.r0==expected & mask, (hex(pc),index,expected,emu.r0)

# Two independent deque start iterators. Index zero selects a word inside its block.
blocks = [emu.alloc(512,label) for label in ("group words","item words")]
slots = [emu.alloc(4,label) for label in ("group block pointer","item block pointer")]
setters = ((0x400772,0x578,False),(0x400794,0x570,False),
           (0x401058,0x580,True),(0x401088,0x578,True))
for cursor in (0,7,127):
    for offset,block,slot in zip((0x18,0x40),blocks,slots):
        emu.w32(slot,block)
        for word,value in enumerate((block+4*cursor,block,block+512,slot)):
            emu.w32(param+offset+4*word,value)
    for group in (-1,0,1,21):
        for item in (-3,0,1,42):
            emu.w32(blocks[0]+4*cursor,group)
            emu.w32(blocks[1]+4*cursor,item)
            for pc,offset,normalize in setters:
                emu.uc.mem_write(widget+offset,b"\xa5"*8)
                saved = -3 if normalize and group>0 and item==0 else item
                writes = call(pc,param)
                assert writes==[(widget+offset,4,group & mask),(widget+offset+4,4,saved & mask)]
                assert (emu.r32(widget+offset),emu.r32(widget+offset+4))==(group & mask,saved & mask)
                assert (0x4054cc in emu.trace and 0x4054be in emu.trace and emu.r0 == saved & mask)
for pc,size,_,_ in specs:
    print(json.dumps(dict(symbol=symbols[pc],entry=hex(pc),size=size,state="SPEC_READY",evidence=["E8580"],
                          returns=counts[pc],maximum_instructions=longest[pc],stubbed_calls=0),separators=(",",":")))
```
