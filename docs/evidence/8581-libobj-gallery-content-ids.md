# E8581 — Converting gallery cells to group and item IDs

With seven cached items in group 5 and a three-column grid, the touch gallery returns item IDs 1 through 7 for display cells 0 through 6. The last two cells of the third row carry (5, −2) internally. Asking for either through the public output-list method appends (0, 0) and returns false. Input and output conversions are asymmetric. Asking where (5, 8) belongs still computes the first padding cell.

The gallery classes also disagree on a group-header cell. In a three-group fixture the manager returned (2, −3) for the first cell of group 2. GEN_GridListContent appended (2, 0) and returned true. GEN_ContentsListBase appended (0, 0) and returned false. Here “header” describes the extra row preceding a group's positive item numbers. Its physical appearance is unknown.

Eight O1C exports had 1,876 full original-code returns with zero stubbed calls. Six advance to SPEC_READY for the tested in-ELF paths. The ordinary grid-to-content export advances from LOCATED to DECOMPILED. Its display-to-content wrapper gains evidence at DECOMPILED. Both ordinary reverse conversions can require a client to supply a positive item count. Four additional entries stopped before the indirect client call. [Per-export receipts](../libobj-map/O1C-gallery-content-ids.jsonl)

## Inputs, outputs and entry bounds

All entries are Thumb. Addresses omit the Thumb bit. The manager resides at widget+0x3b4. Group and item occupy successive signed 32-bit words. Public input-list methods read index zero. Public output-list methods append a new pair to the supplied parameter.

| Operation | GEN_ContentsListBase entry, bytes | GEN_GridListContent entry, bytes | Register contract |
| --- | --- | --- | --- |
| Content ID to grid | 0x00400836, 32 | 0x00401132, 32 | r0 widget, r1 group, r2 item. Returns signed grid index in r0. |
| Content list to display cell | 0x00400726, 76 | 0x0040100c, 76 | r0 widget, r1 list. Returns signed cell in r0, or −1 on a null input list. |
| Grid to content ID | 0x004007c6, 18 | 0x004010c8, 18 | r0 output pair, r1 widget, r2 grid. Returns output pointer in r0. |
| Display cell to content list | 0x004007d8, 94 | 0x004010da, 88 | r0 widget, r1 cell, r2 list. Returns 1 for an accepted pair or 0 otherwise. A null list returns 0 without writes. |

The by-value entries pass group and item into 0x003c5bb4 and 0x00415de2. For a known group with first row B and stride S, item 1 selects (B + H) × S. Item n > 0 selects that index plus n − 1. H is the number of enabled extra rows, zero or one in these fixtures. Special items −3, −2 and −1 all select B × S. Item zero selects (B + H) × S. Other negative items, absent groups and disabled managers return −1. The item tests are at 0x003c5be4, 0x003c5bfc, 0x003c5c20 and 0x00415e12, 0x00415e2c, 0x00415e50. The positive-item multiply-adds are at 0x003c5c1a and 0x00415e4a. No item-count comparison occurs after this arithmetic.

The input-list wrappers call the stock PrmCntInfoList getters and dispatch twice through the actual class table. GEN_ContentsListBase reads slots +0x248 and +0x258 at 0x0040074a and 0x0040075a. GEN_GridListContent reads +0x234 and +0x244 at 0x00401030 and 0x00401040. The verifier checks the relocated slots against the original ID-to-grid and grid-to-display Thumb entries. Null-list branches are at 0x00400730 and 0x00401016. The gallery viewport rules are recorded separately. [Viewport and saved selection](8580-libobj-gallery-coordinates.md) · [Class address points](2748-libobj-defroot-boot-and-menu-data-abi.md)

## Locating a group and checking its last cell

The grid-to-content wrappers call the manager at 0x004007d0 and 0x004010d2. The manager writes the default (−1, −1) before consulting state at 0x003c5fec and 0x00416090. A zero mode word leaves that default. With a positive stride, the original code derives a row from the nonnegative grid index and rejects rows outside the half-open interval from manager+0x164 to +0x178 (touch) or +0x184 (ordinary). The lower/upper branches are at 0x003c5eb2/0x003c5eba and 0x0041600e/0x00416016.

With a table of group starting rows 2, 4 and 7, a search at 0x003c5e40 advances past starts ≤ the requested row. Comparing the returned iterator with the end gives a one-based group number. In the touch manager the vector starts at +0x194, and in the ordinary manager it starts at +0x19c. Its begin/end pointers delimit 32-bit rows. The touch manager also has mode 2, where it reads the single group directly from +0x1a4 at 0x003c5ec4. On that path a matching ID uses the first row at +0x164 (0x003c5af4) and its item count at +0x1a8 (0x003c5476).

The byte at +0x170 enables the extra group row. In mode 1 the touch predicate at 0x003c555c also considers the first group's item count. The ordinary predicate at 0x00415d2c consults the group byte flags and +0x172. The tested stock tables use flags (1, 0, 0). The manager emits item −3 for an enabled extra row at 0x003c603c/0x003c603e or 0x004160e0/0x004160e2. Otherwise it computes one-based item = grid + 1 − (B + H) × S, stores the group and provisional item, and asks for the group count. If item exceeds that count, 0x003c6064/0x003c6068 or 0x00416108/0x0041610c replaces it with −2. In the seven-item fixture, grid 12 produced (5, 7), grid 13 produced (5, −2), and grid 15 produced (−1, −1).

The public output wrappers first convert a display index to a grid index, then form a content ID on the stack. On a nonnull output they each call the original PrmCntInfoList::add exactly once. The touch wrapper accepts positive group and positive item at 0x004007fa–0x00400804. Its other paths append (0, 0) at 0x00400824. The ordinary wrapper additionally accepts a positive group with item −3 at 0x00401108–0x00401112, converting the item to zero. At 0x00401120 it appends (0, 0) for other rejected pairs. In a non-full pair of output blocks, each call writes one group word, advances the group cursor by four bytes, writes one item word and advances its cursor by four bytes. The verifier checks the order, targets, widths, values and return.

## Boundaries and reproduction

Modes, table entries, header bytes and non-full deque blocks are constructed inputs. The tested first row is 2, viewport length is four rows, and stride is three. Each class covers six modes/flag combinations, 33 grid indices, 15 display cells and six groups crossed with nine item values. The touch single-group cache gives positive item counts without a provider. The ordinary manager uses zero when no callback is installed. With a registered callback in mode 1 the boundary is 0x003c5466 (touch) or 0x0041588a (ordinary). Both grid and display entry paths stopped there with group 1 in r0, a stack result pointer in r1 and the fixture context 0x1234 in r2. No return value was supplied. The ordinary positive item count behind this callback, other concrete gallery subclasses and output-deque growth at 0x00405f7a remain open.

The earlier generic replay recorded a step budget for the grid-to-ID wrappers. A lookup by dynamic vtable symbol name also found no definition for these two class tables. The reproducible fixtures below use the relocated class address points identified by E2748 and verify their actual slots. All 1,876 counted calls reached the original return within 566 instructions. [Earlier linked replay](2749-libmpr-libobj-linked-export-replay.md) · [Earlier receipts](../libobj-map/linked-functions.jsonl)

Measured on 2026-12-02 from upstream commit `2ed054042736695f1dce2ded0bd6491611523475` with CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both hashes passed. The fresh index reported 1,853 exports and left the tracked map clean. The only interworking stubs allowed to execute are the shipped PLT entries bound to the same ELF's original getGroup, getItem and add.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/gallery-ids.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["symbol"] for s in open("docs/libobj-map/O1C-gallery-content-ids.jsonl")))' > "$OUT/symbols"
while read -r sym; do python -m tools.research.knowledge_map query "$sym"; done < "$OUT/symbols"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8581-libobj-gallery-content-ids.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O1C-gallery-content-ids.jsonl
```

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
    (0x400726,76,"convContentIDToDispAreaNo"), (0x4007c6,18,"convGridListNo2ContentID"),
    (0x4007d8,94,"convDispAreaNoToContentID"), (0x400836,32,"convContentID2GridListNo"),
    (0x40100c,76,"convContentIDToDispAreaNo"), (0x4010c8,18,"convGridListNo2ContentID"),
    (0x4010da,88,"convDispAreaNoToContentID"), (0x401132,32,"convContentID2GridListNo"),
)
symbols = {}
for pc,size,method in specs:
    name,n,domain = db.execute("select symbol,size,domain from exports where vaddr=?",(pc,)).fetchone()
    owner = "GEN_ContentsListBase" if pc<0x401000 else "GEN_GridListContent"
    assert owner in name and method in name and (n,domain)==(size,"O1C")
    assert image.byname[name][:2]==(pc|1,size)
    symbols[pc] = name
thunks = set()
bindings = {}
for addr,name,target in ((0xfe41c,"8getGroupEj",0x4054cc),(0xff93c,"7getItemEj",0x4054be),
                         (0xfdb78,"3addEjj",0x405f7e)):
    rel = image.plt[addr]
    assert rel["name"]=="_ZN14PrmCntInfoList"+name and image.byname[rel["name"]][0]==target|1
    bindings[rel["got"]] = target|1
    arm = rel.get("arm_stub",addr)
    thunks.update((addr,arm,arm+4,arm+8))
class Replay(Emu):
    def _code(self,uc,addr,n,ctx):
        if addr in thunks:
            self.trace.append(addr)
            self.count += 1
        else:
            super()._code(uc,addr,n,ctx)
emu = Replay(image)
for got,target in bindings.items():
    emu.w32(got,target)
emu.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
pristine = emu.uc.context_save()
emu.max_insns = 2200
widget = emu.alloc(0x600,"gallery")
manager = widget+0x3b4
result = emu.alloc(8,"content ID result")
table = emu.alloc(12,"group start rows")
flags = emu.alloc(3,"group flags")
param = emu.alloc(0x70,"content parameter")
blocks = [emu.alloc(512,label) for label in ("group words","item words")]
slots = [emu.alloc(4,label) for label in ("group block pointer","item block pointer")]
mask = 0xffffffff
counts, longest, boundaries = Counter(), Counter(), Counter()

def words(addr,values):
    for i,value in enumerate(values):
        emu.w32(addr+4*i,value)

def call(pc,args,boundary=None):
    emu.uc.context_restore(pristine)
    stop = emu.call(pc,args)
    if boundary:
        assert stop[:3]==("logger",boundary,"count callback"), (hex(pc),stop)
        group,pointer,context = stop[3][:3]
        assert group==1 and STACK<=pointer<STACK+STACK_SIZE and context==0x1234
        boundaries[pc] += 1
        return
    assert stop==("return",) and emu.sp_out==STACK+STACK_SIZE-0x1000 and emu.count<emu.max_insns, (hex(pc),stop)
    counts[pc] += 1
    longest[pc] = max(longest[pc],emu.count)
    return [(addr,n,value) for _,addr,n,value in emu.writes if not STACK<=addr<STACK+STACK_SIZE]

for i,(block,slot) in enumerate(zip(blocks,slots)):
    emu.w32(slot,block)
    words(param+0x18+40*i,(block+12,block,block+512,slot))
    words(param+0x28+40*i,(block+16,block,block+512,slot))
starts = (2,4,7)
words(table,starts)
emu.w8(flags,[1,0,0])

for touch in (True,False):
    id_disp,grid_id,disp_id,id_grid = [pc for pc,_,_ in specs if (pc<0x401000)==touch]
    vptr,slot_id,slot_view = (0x133e7c0,0x248,0x258) if touch else (0x133ea48,0x234,0x244)
    assert (emu.r32(vptr+slot_id),emu.r32(vptr+slot_view))==(id_grid|1,(0x400716 if touch else 0x400ffc)|1)
    emu.uc.mem_write(widget,bytes(0x600))
    emu.w32(widget,vptr)
    callback_site = 0x3c5466 if touch else 0x41588a
    callback_field,context_field = (0x18c,0x184) if touch else (0x198,0x194)
    kind_offset,vec_offset = (0x1a0,0x194) if touch else (0x1a8,0x19c)
    first_offset,end_offset = (0x17c,0x178) if touch else (0x188,0x184)
    words(manager+0x15c,(3,4,2))
    words(manager+vec_offset,(table,table+12,table+12))
    emu.w32(manager+first_offset,2)
    if touch:
        words(manager+0x1a4,(5,7))
    else:
        words(manager+0x174,(flags,flags+3,flags+3,3))
    assert not call(id_disp,[widget,0]) and emu.r0==mask
    assert not call(disp_id,[widget,0,0]) and emu.r0==0
    for mode in (0,1,2):
        emu.w32(manager+kind_offset,mode)
        cached = touch and mode==2
        end = 5 if cached else 10
        emu.w32(manager+end_offset,end)
        for header in (0,1):
            emu.w8(manager+0x170,[header])
            if not touch:
                emu.w8(manager+0x172,[1])
            def header_rows(group):
                return int(bool(header and mode==1 and (touch or group!=1)))
            for group in (0,1,2,3,4,5):
                base = 2 if cached and group==5 else -1
                if mode and not cached and 1<=group<=3:
                    base = starts[group-1]
                for item in (-4,-3,-2,-1,0,1,4,7,9):
                    grid = -1
                    if base>=0 and item>=-3:
                        grid = 3*(base+(0 if item<0 else header_rows(group))) + max(0,item-1)
                    assert not call(id_grid,[widget,group,item]) and emu.r0==grid & mask,(touch,mode,group,item,grid,emu.r0)
                    emu.w32(blocks[0]+12,group)
                    emu.w32(blocks[1]+12,item)
                    visible = grid-6 if 6<=grid<18 else -1
                    assert not call(id_disp,[widget,param]) and emu.r0==visible & mask
            def decode(grid):
                row = grid//3
                if not mode or not 2<=row<end:
                    return (-1,-1)
                group = 5 if cached else sum(start<=row for start in starts)
                base = 2 if cached else starts[group-1]
                shift = header_rows(group)
                if row < base+shift:
                    return (group,-3)
                ordinal = grid+1-3*(base+shift)
                return (group,ordinal if ordinal<=(7 if cached else 0) else -2)
            for grid in range(0,33):
                expected = decode(grid)
                emu.uc.mem_write(result,b"\xa5"*8)
                writes = call(grid_id,[result,widget,grid])
                assert emu.r0==result and (emu.r32(result),emu.r32(result+4))==tuple(x&mask for x in expected),(touch,mode,header,grid,expected,emu.r32(result),emu.r32(result+4))
                assert writes[:2]==[(result,4,mask),(result+4,4,mask)]
                assert all(n==4 and a in (result,result+4) for a,n,v in writes)
            for cell in range(15):
                group,item = decode(cell+6 if cell<12 else -1)
                valid = group>0 and (item>0 or (not touch and item==-3))
                pair = (group,max(item,0)) if valid else (0,0)
                for i,block in enumerate(blocks):
                    emu.w32(param+0x28+i*40,block+16)
                    emu.w32(block+16,0xa5a5a5a5)
                writes = call(disp_id,[widget,cell,param])
                assert emu.r0==int(valid) and 0x405f7e in emu.trace
                assert writes==[(blocks[0]+16,4,pair[0]),(param+0x28,4,blocks[0]+20),
                                (blocks[1]+16,4,pair[1]),(param+0x50,4,blocks[1]+20)]
    # Stop before a client callback can execute. No callback implementation is supplied.
    emu.w32(manager+kind_offset,1)
    emu.w8(manager+0x170,[0])
    emu.w32(manager+context_field,0x1234)
    emu.w32(manager+callback_field,0xdead0001)
    emu.stops[callback_site]="count callback"
    call(grid_id,[result,widget,6],callback_site)
    call(disp_id,[widget,0,param],callback_site)
    del emu.stops[callback_site]

for pc,size,_ in specs:
    grade = "DECOMPILED" if pc in (0x4010c8,0x4010da) else "SPEC_READY"
    print(json.dumps(dict(symbol=symbols[pc],entry=hex(pc),size=size,state=grade,evidence=["E8581"],
                          returns=counts[pc],maximum_instructions=longest[pc],callback_stops=boundaries[pc],
                          stubbed_calls=0),separators=(",",":")))
```
