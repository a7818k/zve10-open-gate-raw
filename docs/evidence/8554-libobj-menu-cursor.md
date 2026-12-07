# E8554 — Menu cursor movement, parent lookup and greyed selection

On the stock ILCE-6400 v2.00, a registered greyed item can receive the menu cursor. Moving to it changes its attribute from 4 (greyed) to 5 (greyed and selected). Moving away restores 4. The grey state and the cursor position are distinct. These observations concern navigation and leave the effect of executing the item open.

The same three writes occur when moving by child index or by item ID. The firmware first deselects the previous child, writes the new cursor index on the parent, and selects the target child. This held with both supported item-state stores. Across eight public exports, 257 bounded Unicorn calls returned with their expected output values or side effects and zero stubbed calls. All eight move from DECOMPILED to SPEC_READY. [Per-export receipts](../libobj-map/O1C-menu-cursor.jsonl)

## Inputs, fields and return values

All eight functions are Thumb code. The receipt gives the exact ELF entry, symbol and byte size for each. The object is in r0. An item has a children pointer at +0, an unsigned child count byte at +4 and a 32-bit ID at +8. Children have stride 0x28. When the menu's pointer at +0x0c is nonzero, item ID `k` selects three bytes at `pointer + 3*k`. Otherwise the map at menu+0x14 selects a pointer to a three-byte record by ID. The bytes are the cursor index, attribute and registration flag, in order. E2748 traced the registration writes at 0x0040d79e and 0x0040d842. The original decision at 0x0040c372/0x0040c37c loads that third byte and tests equality with 1 at 0x0040c37e..0x0040c384. A registered child must also have attribute greater than 1 at 0x0040c55e..0x0040c560 to accept a direct move. Fixtures with flags 0, 2 and 255 blocked the move. [Prior menu reconstruction](2748-libobj-defroot-boot-and-menu-data-abi.md)

| Export and entry | Calling contract and observation |
| --- | --- |
| getSuperItemById, 0x0040ce06 | r1 is a signed ID, r2 points to a parent-pointer output. Negative IDs and misses return 0 and preserve the output. For a hit, the lookup follows the mapped word at node+0x14, reads the parent at record+4 (0x0040ce4a/0x0040ce4c) and stores it at 0x0040ce54. A valid parent returns 1. A stored null parent writes zero and returns 0. |
| cursorMoveToById, 0x0040ce62 | r1 is the ID. At 0x0040ce6e it calls the preceding public lookup. It searches that parent's child IDs at 0x0040c3d6/0x0040c3d8, checks registration on a match at 0x0040c3e2, and passes the child index to 0x0040c9dc at 0x0040ce86. Verified missing-parent, null-parent, same-position, blocked and successful moves. |
| cursorMoveTo, 0x0040ca42 | r1 is the parent, r2 a valid child index. A missing parent, unchanged cursor or nonselectable target returns 0 without a menu write. A completed move returns 1 at 0x0040ca36. Its three operations occur at 0x0040ca14, 0x0040ca1e and 0x0040ca32. In the array the status and cursor stores are at 0x0040c716 and 0x0040c944. In the map-backed record they are at 0x0040c70c and 0x0040c93c. All four stores are one byte wide. |
| getIndexCursor, 0x0040ca66 | r1 is the item. 0x0040c998 or 0x0040c9a0 returns the unsigned cursor byte in r0. Tests included 0, 1 and 255. A null item or missing ID in the state map returns −1 at 0x0040c9a4. |
| isItemGreyout, 0x0040c50e and 0x0040c528 | The direct form takes an item in r1. The indexed form takes a parent in r1 and child index in r2, computes the child at 0x0040c540 and calls the direct form. The unsigned difference test at 0x0040c518..0x0040c520 returns 1 exactly for attributes 4 and 5. A null item or parent returns 0. |
| setGreyOut, 0x0040c802 and 0x0040c83a | The direct form takes the item in r1 and flag in r2. The indexed form takes a parent in r1, child index in r2 and flag in r3. At 0x0040c82a it computes the child. Both reach 0x0040c7b0. Setting the flag maps 2→4 and 3→5. Clearing it maps 4→2 and 5→3. All other tested attributes (0 through 6) retain their values when no case matches. The setter contract covers its observable write. No return value is claimed. |

E2748 already measured menu operations using a three-child fixture. Its procedure-linkage policy left the call from cursorMoveToById to getSuperItemById unresolved. E2749 independently kept all eight exports at DECOMPILED with its 1,920-step budget. The verifier below permits only the two jump slots that resolve to these original menu methods. In the longest run, moving by ID using the map-backed state took 3,444 instructions. [Earlier linked export results](2749-libmpr-libobj-linked-export-replay.md)

## Reproduction and limits

2026-12-02. Upstream commit `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. The local Sony Windows updater was download 00016147. Both hash checks passed. The indexer produced 1,853 exports and 60,213 function entries in an ignored directory. The clean-tree status command below produced no output.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/menu-cursor.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
for k in cursorMoveToById getSuperItemById cursorMoveTo getIndexCursor setGreyOut isItemGreyout gen-menu-data-abi; do
  python -m tools.research.knowledge_map query "$k"
done
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8554-libobj-menu-cursor.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O1C-menu-cursor.jsonl
```

All eight rows reproduced. The verifier uses the existing E2748 image loader and tree builder with the load base at zero. It checks each original return, stack restoration, each promised r0 value, and the complete ordered sequence of writes outside the stack. The in-image getSuperItemById and isItemGreyout definitions are the only permitted linkage calls. A PLT stop, fault or instruction-budget stop fails a case. The menus, registration flags, parent mappings and two valid child indices are fixtures. Building these menus through the firmware allocator and exclusive interface, applying the chosen item, and rendering it remain outside the replay. The broader menu-binding ABI retains its previous grade. No function aggregate receives credit.

```python
import json
import os
import sqlite3
from collections import Counter
from pathlib import Path
from tools.research.libobj_abi_replay import Image, Emu, build_map, HEAP, STACK, STACK_SIZE, VT_CVMD
from unicorn import UC_PROT_READ, UC_PROT_EXEC

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
grey, grey_i, set_grey, set_grey_i = 0x40c50e,0x40c528,0x40c802,0x40c83a
move, cursor, parent, move_id = 0x40ca42,0x40ca66,0x40ce06,0x40ce62
methods = {grey:(26,"isItemGreyout"),grey_i:(40,"isItemGreyout"),set_grey:(12,"setGreyOut"),
           set_grey_i:(12,"setGreyOut"),move:(36,"cursorMoveTo"),cursor:(12,"getIndexCursor"),
           parent:(92,"getSuperItemById"),move_id:(52,"cursorMoveToById")}
symbols = {}
for pc,(length,method) in methods.items():
    symbol,size,domain = db.execute("select symbol,size,domain from exports where vaddr=?", (pc,)).fetchone()
    assert method in symbol and "CmnViewMenuData" in symbol and (size,domain)==(length,"O1C")
    assert image.byname[symbol][:2]==(pc|1,length)
    symbols[pc]=symbol

# Permit only the two stock procedure linkage entries used by these public exports.
allowed = set()
for pc,callee in ((0x101a50,grey),(0x1026ac,parent)):
    entry=image.plt[pc]
    assert entry["name"]==symbols[callee]
    arm=entry.get("arm_stub",pc)
    allowed.update((pc,arm,arm+4,arm+8))
class MenuReplay(Emu):
    def _code(self,uc,addr,size,context):
        if addr in allowed:
            self.trace.append(addr)
            self.count+=1
        else:
            super()._code(uc,addr,size,context)
e=MenuReplay(image)
e.max_insns=6000
for pc,callee in ((0x101a50,grey),(0x1026ac,parent)):
    e.w32(image.plt[pc]["got"],image.byname[symbols[callee]][0])
e.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ | UC_PROT_EXEC)
totals={pc:Counter() for pc in symbols}
longest={pc:0 for pc in symbols}
def call(pc,args,result,changes=(),via=()):
    assert e.call(pc,args)==("return",), (hex(pc),e.stop)
    assert e.sp_out==STACK+STACK_SIZE-0x1000
    if result is not None:
        assert e.r0==result, (hex(pc),args,e.r0,result)
    observed=[(addr,width,value) for _,addr,width,value in e.writes if not STACK<=addr<STACK+STACK_SIZE]
    assert observed==list(changes), (hex(pc),observed,changes)
    for addr,width,val in changes:
        assert int.from_bytes(e.uc.mem_read(addr,width),"little")==val
    assert all(site in e.trace for site in via)
    totals[pc][backing]+=1
    longest[pc]=max(longest[pc],e.count)

def fixture(mode):
    global backing,obj,root,child,rec,super_rec,out
    backing=mode
    e.heap_top=HEAP
    e.labels.clear()
    obj=e.alloc(0x50,"menu")
    root=e.alloc(0x28,"root")
    child=e.alloc(2*0x28,"children")
    e.w32(obj,VT_CVMD)
    e.w32(obj+4,root)
    e.w32(root,child)
    e.w8(root+4,[2])
    for ptr,key in ((root,1),(child,10),(child+0x28,11)):
        e.w32(ptr+8,key)
    if mode=="array":
        base=e.alloc(12*3,"states")
        e.w32(obj+12,base)
        rec={key:base+3*key for key in (1,10,11)}
        build_map(e,obj+0x14,[],"empty")
    else:
        rec={key:e.alloc(3,"state"+str(key)) for key in (1,10,11)}
        build_map(e,obj+0x14,sorted(rec.items()),"state_nodes")
    e.w8(rec[1],[0,2,1])
    e.w8(rec[10],[0,3,1])
    e.w8(rec[11],[0,2,1])
    super_rec=e.alloc(8,"parent_record")
    e.w32(super_rec+4,root)
    build_map(e,obj+0x2c,[(10,super_rec),(11,super_rec)],"parent_nodes")
    out=e.alloc(4,"output",fill=0xa5)

for mode in ("array","map"):
    fixture(mode)
    for iid in (10,11):
        call(parent,[obj,iid,out],1,[(out,4,root)])
    for iid in (0,12,0xffffffff):
        call(parent,[obj,iid,out],0)
        call(move_id,[obj,iid],0,via=[parent])
    e.w32(super_rec+4,0)
    call(parent,[obj,11,out],0,[(out,4,0)])
    call(move_id,[obj,11],0,via=[parent])
    fixture(mode)
    for attr in range(7):
        for flag in (0,1):
            after=({2:4,3:5} if flag else {4:2,5:3}).get(attr,attr)
            changes=[(rec[11]+1,1,after)] if after!=attr else []
            for fn,args in ((set_grey,[obj,child+0x28,flag]),(set_grey_i,[obj,root,1,flag])):
                e.w8(rec[11]+1,[attr])
                call(fn,args,None,changes)
                call(grey,[obj,child+0x28],int(after in (4,5)))
                call(grey_i,[obj,root,1],int(after in (4,5)),via=[grey])
    fixture(mode)
    for value in (0,1,255):
        e.w8(rec[1],[value])
        call(cursor,[obj,root],value)
    call(cursor,[obj,0],0xffffffff)
    for fn,arg in ((move,1),(move_id,11)):
        for attr,enabled,success in ((0,1,False),(1,1,False),(2,1,True),(4,1,True)):
            fixture(mode)
            e.w8(rec[11]+1,[attr,enabled])
            args=[obj,root,arg] if fn==move else [obj,arg]
            expected=[(rec[10]+1,1,2),(rec[1],1,1),(rec[11]+1,1,attr+1)] if success else []
            call(fn,args,int(success),expected,via=([parent,0x40c3c0] if fn==move_id else []))
            call(cursor,[obj,root],int(success))
            if success:
                call(fn,args,0)
                back=[obj,root,0] if fn==move else [obj,10]
                call(fn,back,1,[(rec[11]+1,1,attr),(rec[1],1,0),(rec[10]+1,1,3)])
    for enabled in (0,2,255):
        fixture(mode)
        e.w8(rec[11]+2,[enabled])
        call(move,[obj,root,1],0)
    call(grey,[obj,0],0)
    call(grey_i,[obj,0,1],0)
    call(move,[obj,0,1],0)
    if mode=="map":
        e.w32(root+8,99)
        call(cursor,[obj,root],0xffffffff)
for pc in sorted(symbols):
    print(json.dumps(dict(item=symbols[pc],entry=f"0x{pc:08x}",size=methods[pc][0],
        grade="SPEC_READY",stubbed_calls=0,returns=dict(totals[pc]),max_instructions=longest[pc]),separators=(",",":")))
```
