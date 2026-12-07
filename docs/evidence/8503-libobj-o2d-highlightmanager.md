# E8503 - O2D HighlightManager: eleven LOCATED exports decoded and replayed

2026-11-30. Offline analysis of the FW 2.00 updater `libObj.so` (ILCE-6400). No camera, USB or network access.

Image: `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, 20,860,436 bytes, ELF32 LE ARM `ET_DYN`, load base 0 (map addresses are file addresses).

Shard `O2D_renderer_display.json`. Scope: the eleven `HighlightManager` exports still `LOCATED`; each body was read in full from the bytes and each is promoted to `DECOMPILED`. No other shard, item, address, size or name is changed.

## Method

`libobj.py disasm`/`refs` for the bodies and call sites; `readelf -sW`/`-rW` for the vtable and its `R_ARM_RELATIVE`/`R_ARM_ABS32` slots; byte reads at the literal words. Replay reuses `tools/research/libobj_abi_replay.py` (`Image`/`Emu`, original bytes, page 0 and load base 0) with one addition: a PLT entry that names a symbol defined in `libObj.so` is bound to that definition's `st_value` (eager self-binding, the E2749 rule); external imports still stop. A `HighlightManager` object and the two tables were constructed in the heap at `0x20000000`; `this->vtable` is the real address point `0x0133fca0`, so virtual dispatch ran the real slots. The harness is throwaway (`_tmp/`, not cited).

## Class layout read from the bytes

Debug printers inside the object name the fields (`<<Display HighlightInfo>>` at `0x00f252f1`, `curLayer:%02d gourpID:%10d layoutID:%10u mode:%d` at `0x00f2530b`, `posNum:%d curPos:%d` at `0x00f25340`, `<<Display LayerInfo>>` at `0x00f2539a`, `Layer:%02d gourpID:%10d layoutID:%10u mode:%d %s` at `0x00f253b0`; reached from `0x00409d6c`, `0x00409e58`, `0x00409ee8`).

`HighlightManager` (`this`, ctor `0x004097c4` zeroes `+0x08..+0x20`):

| offset | size | meaning | touched by |
| --- | --- | --- | --- |
| `+0x00` | 4 | vtable address point `0x0133fca0` | all |
| `+0x08` | 4 | highlight-info table base, 150 records of `0x2c` | `getHighlightInfoTable`, `setDefaultHighligt`, `setHighlightPos`, `updateHighlightInfo` |
| `+0x0c` | 4 | info count (debug `posNum`), guard `<= 0x95` | read/written by `getHighlightInfoTable`, read by `setDefaultHighligt`, `updateHighlightPos` |
| `+0x10` | 4 | current info index (debug `curPos`), `-1` = none | read/written by `setDefaultHighligt`, `updateHighlightInfo`, `setHighlightPos`, `updateHighlightPos` |
| `+0x14` | 4 | owner/`ModelDisplay` pointer; its vtable slots `+0xa0`/`+0xac` are called | `updateTarget`, `notifyCloseLayout` |
| `+0x18` | 4 | layer table base, `0x20` per layer | all layer readers |
| `+0x1c` | 4 | current layer (debug `curLayer`) | read/written by `updateTarget`, `notifyCloseLayout`, `setHighlightLayout` |
| `+0x20` | 4 | layer count | read by `notifyCloseLayout`; callers `0x00409a30`/`0x0040a294` |
| `+0x24` | 4 | group-id array `u32[count]` | only read by callers `0x00409a30`/`0x0040a294`; the ctor does not set it |

Layer record (`0x20`, stride `index << 5`; init helper `0x00409794` writes `+0x00=0x0d5abf77`, `+0x04=0x35cc4d2e`, `+0x08=0x02e78155`, `+0x0c=-1`, `+0x10=0`, byte `+0x14=0`, `+0x18=0`, bytes `+0x1c=0`, `+0x1d=0`):

| offset | size | meaning |
| --- | --- | --- |
| `+0x00` | 4 | groupID; `0x0d5abf77` is invalid |
| `+0x04` | 4 | layoutID; `0x35cc4d2e` is invalid |
| `+0x08` | 4 | widgetID; `0x02e78155` is invalid |
| `+0x0c` | 4 | widget sub-id (first `highlightInfoSearch` key pair member) |
| `+0x10` | 4 | mode (debug `mode:%d`) |
| `+0x14` | 1 | self-draw flag |
| `+0x18` | 4 | state: 0 none, 1 current, 2 closing, 3 other |
| `+0x1c` | 1 | disabled flag |

Highlight-info record (`0x2c`; init helper `0x00409780` writes `+0x00=0x02e78155`, `+0x04=0xffffffff`):

| offset | size | meaning |
| --- | --- | --- |
| `+0x00` | 4 | widgetID (`highlightInfoSearch` key 1) |
| `+0x04` | 4 | sub-id (`highlightInfoSearch` key 2) |
| `+0x08` | 16 | four floats, position; helper `0x00409728` reads `+0x08`/`+0x0c` |

`_ZTV16HighlightManager` = `0x0133fc98` (68 bytes); address point `0x0133fca0`:

| slot | target | role |
| --- | --- | --- |
| `+0x00` | `0x004096b8` | destructor |
| `+0x04` | `0x00409706` | deleting destructor |
| `+0x08` | `0x0040a008` | `eventHandler(Event*)` |
| `+0x0c` | `0x004096b2` | empty |
| `+0x10` | `0x004096f4` | `suspend()` |
| `+0x14` | `0x004096fa` | `resume()` |
| `+0x18` | `0x0040a194` | is-info-current (unnamed) |
| `+0x1c` | `0x00409ab8` | valid-widget wrapper (unnamed) |
| `+0x20` | `__cxa_pure_virtual` | pure virtual |
| `+0x24` | `0x004096dc` | empty |
| `+0x28` | `0x004096e2` | empty |
| `+0x2c` | `0x004096e8` | empty |
| `+0x30` | `0x004096ee` | empty |
| `+0x34` | `0x00409700` | `playDirectionBeep(int, HighlightKeyDirection)` |
| `+0x38` | `0x0040a1d8` | `setDefaultHighligt(int)` |

Helpers: `0x00409768` (two default `ux::core::Vector2`), `0x00409780` (info init), `0x00409794` (layer init), `0x00409a04` (layer valid = `[0] != 0x0d5abf77 && [4] != 0x35cc4d2e`), `0x00409728` (position ×1.5, VFP), `0x0041b7ee` (blog: `memset`/`setBlogData`), `0x003ce6a0`/`0x003ce6ac`/`0x003ce818`/`0x003ce82c` (list iterator/advance/destroy). The unnamed slot `0x00409ab8` is `entry[index].+0x1c != 0 ? 0 : isWidgetValid(index)`; slot `0x0040a194` is `[0x1c]==index && entry[index].+0x1d==0` then refresh/search, returning `0x0c != 0`.

## Contracts

**`updateTarget(int)` `0x004098ae`..`0x004099e8`, 314 B.** `r0=this`, `r1=index`. Calls `vtable[0x1c](index)` (0x00409ab8 → `isWidgetValid`). If 0: `index == [0x1c]` → owner `[0x14]` vtable `+0xac`(0); else return. If non-zero: `e = [0x18] + index*0x20`; `WidgetLayouter::getWidget(e[0], e[4], e[8], &err)` (PLT `0x00100794`, call `0x004098e8`); `err` at `r7+0x24`. `err != 0` → blog `0x0041b7ee(0xffffff80, 2, 0x277, 4, {index, e[8], e[0xc], err})` (`0x00409918`). `w == 0` → `index == [0x1c]` ? owner `+0xac`(0) : return. Else `w->vtable[0x17c]()`; if 0 return. `0x00409768` builds a 16-byte Vector2 pair; `w->vtable[0x184](e[0xc], &pair)`; if byte `pair+0x20 != 0`: `index == [0x1c]` → `e[0x18]=1`, owner `+0xa0`(`pair[0x10]`,`pair[0x14]`,`pair[0x18]`, stack `pair[0x1c]`), owner `+0xac`(err); else `e[0x18]=3`, `w->vtable[0x18c](e[0xc], 3)`, `e[0x14]=1`. If the byte is 0 and `index == [0x1c]`: owner `+0xa0`(same four words), owner `+0xac`(1). Reads `[0x00],[0x14],[0x18],[0x1c]`; writes layer `+0x14,+0x18`.

**`setDefaultHighlightPos(int)` `0x004099e8`..`0x00409a04`, 28 B.** `vtable[0x38](index)` (`0x004099f4`, real `0x0040a1d8`), then tail `B.W` to the `updateTarget` PLT (`0x00409ffe`). No direct field access.

**`isWidgetValid(int)` `0x00409a94`..`0x00409ab8`, 36 B.** `0x00409a04(this,index)`; if invalid return 0; else return `entry[8] != 0x02e78155` (literal at `0x00409ab4`). Reads `[0x18]` and the record only; no writes.

**`clearSelfDrawTarget(int)` `0x00409ad2`..`0x00409b42`, 112 B.** If `isWidgetValid(index)` (PLT `0x00101338`, `0x00409adc`) and `entry.+0x14 != 0`: `getWidget(e[0],e[4],e[8],&err)`; `err != 0` → blog `(0xffffff80,2,0x170,4,{index,e[8],e[0xc],err})` (`0x00409b18`); `w == 0` skip; else `w->vtable[0x18c](e[0xc], e[0x18])` (`0x00409b2c`). Tail (`0x00409b2e`): if `e[0x18]==0` then `e[0x14]=0`. Reads `[0x18]`; writes `+0x14` only.

**`updateHighlightPos(int, HighlightKeyDirection)` `0x00409b42`..`0x00409ca4`, 354 B.** If `vtable[0x18](index)` (0x0040a194) is 0, return; `dir > 9` return. `r3 = 1<<dir`: mask `0x55` (dirs 0,2,4,6) → `vtable[0x20](e[0x10], dir)` (slot is `__cxa_pure_virtual`, so this path dispatches to the pure-virtual trap); `-1` returns; else `e[0x18]=0`, `clearSelfDrawTarget(index)`, `[0x10]=result`, `e[8]=info[0]`, `e[0xc]=info[4]`, `updateTarget(index)`, then `vtable[0x34](index,dir)`. Mask `0x100` (dir 8) and `0x200` (dir 9): if `[0x10]==-1` return; `getWidget`; err → blog `(0xffffff80,2,0x239,4,...)` for dir 8 / `(...,0x24e,...)` for dir 9; `w==0` return; `w->vtable[0x188](info[[0x10]*0x2c + 4], 1)`; then `vtable[0x34]`. Other dirs no-op. Reads `[0x00],[0x08],[0x10],[0x18]`; writes layer `+0x18`, `+0x08`, `+0x0c`, `[0x10]`.

**`getHighlightInfoTable(int)` `0x0040a030`..`0x0040a194`, 356 B.** Re-initialises all 150 info records (`0x00409780`, loop `0x0040a044`..`0x0040a054`, bound `0x19c8`). If `0x00409a04(this,index)` is 0, return 0 (`0x0040a180`). Else `WidgetLayouter::getWidgetList(e[0], e[4], &iterator)` (PLT `0x001036e8`); list error → blog `(0xffffff80,3,0x198,4,{index,e[0],e[4],err})` and destroy iterator. Sets `[0x0c]=0`; walks the list: node widget null → blog `(0xffffff80,4,0x1a9,1,{index})`; else `Widget::getMode()` (PLT `0x000ff688`), `w->vtable[0x17c]()`, `w->vtable[0x180]()` count, and per widget `w->vtable[0x184](j, &info[8])`, filling `info[0]=node word`, `info[4]=j`, `info[8..]` position, incrementing `[0x0c]`; `[0x0c] > 0x95` → blog `(0xffffff80,4,0x1c2,1,{index})` and stop. Reads/writes `[0x08],[0x0c],[0x18]`; writes the info table.

**`setDefaultHighligt(int)` `0x0040a1d8`..`0x0040a294`, 188 B.** `getHighlightInfoTable(index)` (PLT `0x000fd5b0`); `[0x10]=-1`. If `[0x0c]!=0`: `Vector2(0,0)`, `[0x10]=0`, and for `i=0..count-1` computes `0x00409728(&v, info[i]+8)` and `getDistance(0,v)` (PLT `0x00101520`), keeping the smallest at `[0x10]`. Then `e=[0x18]+index*0x20`: if `[0x10]!=-1`, `e[8]=info[k][0]`, `e[0xc]=info[k][4]`; else `e[8]=0x02e78155`, `e[0xc]=-1` (literal `0x0040a290`). Reads/writes `[0x08],[0x0c],[0x10],[0x18]`; writes layer `+0x08,+0x0c`.

**`updateHighlightInfo(int)` `0x0040a324`..`0x0040a372`, 78 B.** `e=[0x18]+index*0x20`; save `e[8],e[0xc]`, `e[0x18]=0`; `clearSelfDrawTarget(index)` (PLT `0x000ffab8`); `getHighlightInfoTable(index)` (PLT `0x000fd5b0`); `[0x10]=highlightInfoSearch(a,b)` (PLT `0x000fd8c0`); if `-1`, `vtable[0x38](index)`; tail `updateTarget(index)`. Reads/writes `[0x08],[0x10],[0x18]`.

**`setHighlightPos(int, unsigned, unsigned)` `0x0040a372`..`0x0040a3c4`, 82 B.** `getHighlightInfoTable(index)`; `hi=highlightInfoSearch(a,b)`; if `hi != -1`: `e[0x18]=0`, `clearSelfDrawTarget(index)`, `[0x10]=hi`, `e[8]=a`, `e[0xc]=b`; tail `updateTarget(index)`. Reads/writes `[0x08],[0x10],[0x18]`.

**`notifyCloseLayout(int)` `0x0040a3c4`..`0x0040a466`, 162 B.** `0x00409794([0x18]+index*0x20)` re-initialises the layer. If `[0x1c]==index`, owner `+0xac`(0). Then `i=[0x20]-1` down to 0: first `i` with `0x00409a04` valid → if `i==[0x1c]` return; `[0x1c]=i`; if `e[0x18]==3` then `e[0x18]=2` and `clearSelfDrawTarget(i)`; else `getHighlightInfoTable(i)`, `highlightInfoSearch(e[8],e[0xc])`, and if `-1` `vtable[0x38]([0x1c])`; then `vtable[0x28]([0x1c])`, tail `updateTarget([0x1c])`. If no valid layer, `[0x1c]=0`. Reads/writes `[0x14],[0x18],[0x1c],[0x20]`; writes the layer and state.

**`setHighlightLayout(int, unsigned, unsigned, int)` `0x0040a466`..`0x0040a530`, 202 B.** `r1=index, r2=a, r3=b`, mode on the stack. First blog `0x0041b7ee(0,0,0x5d,4,{index,a,b,mode})` (`0x0040a486`). If `mode==1` tail `notifyCloseLayout(index)`. If `e[0]==a && e[4]==b` return; if `ecur[0]==a && ecur[4]==b` return (`ecur=[0x18]+[0x1c]*0x20`). If `[0x1c] < index`: `ecur[0x18] = ecur.+0x14 ? 3 : 0`, `clearSelfDrawTarget([0x1c])`, blog `(0,1,0x7c,2,{index,old})`, `[0x1c]=index`; else `e[0x18]=0`, `clearSelfDrawTarget(index)`. Then `e[0]=a`, `e[4]=b`, `e[0x10]=mode`; `vtable[0x38](index)`; `updateTarget(index)`; `vtable[0x24](index)`. Reads/writes `[0x18],[0x1c]`; writes the layer.

Callers: the singleton at `0x013ef27c` is read by `0x00409804`, `0x00409828`, `0x0040984c`, `0x00409a6c` (→ `0x00409a30`, sets `+0x1d=1` then `updateTarget(i)` for every group-id match) and `0x0040a2fc` (→ `0x0040a294`, clears `+0x1d`, refreshes and calls `vtable[0x38]`/`updateTarget`).

## Replay

Constructed `this` (vtable `0x0133fca0`, layer table of three records initialised by `0x00409794`, info table of 150 records), 19 runs, 19 as expected:

| function | runs | result |
| --- | --- | --- |
| `isWidgetValid` | 3 | 18/30/18 instructions, `r0 = 0 / 1 / 0` (invalid, valid, group sentinel) |
| `clearSelfDrawTarget` | 2 | 34 insns, 1 write `layer+0x14=0`; state 5: 33 insns, 0 writes |
| `updateTarget` | 2 | no-widget: 43 insns, return; widget path: 167 insns to the real `WidgetLayouter::getWidget` (`0x005ca856`), stop reading `0x12000008` at `0x5c7738` |
| `setDefaultHighlightPos` | 1 | 2054 insns, 303 heap writes, 3 self-bound PLT dispatches |
| `updateHighlightPos` | 2 | dir 5 and dir 10: 22 insns, return |
| `getHighlightInfoTable` | 2 | invalid layer: 1977 insns, 300 writes, `r0=0`; valid layer: 2130 insns, same unconstructed-layouter stop |
| `setDefaultHighligt` | 1 | 2000 insns, 303 writes |
| `updateHighlightInfo` | 1 | 4096 insns, 606 writes, 7 self-bound dispatches |
| `setHighlightPos` | 1 | 2049 insns, 300 writes, 4 dispatches |
| `notifyCloseLayout` | 1 | 89 insns, 10 writes, `[0x1c] 1 -> 0` |
| `setHighlightLayout` | 3 | entry: 15 insns to the declared `0x0041b7ee` blog stop (`r0=0,r1=0,r2=0x5d,r3=4`); continuation `0x0040a48a` mode 1: 96 insns through `notifyCloseLayout` to return, `[0x1c]=0`; mode 0 with equal layer: 13 insns early return, 0 writes |

Limitations. The installed Unicorn rejects `vmov.f32 s15, #5.000000e-01` at `0x00409728`, so the info-count>0 position/distance path of `setDefaultHighligt` was not executed; its contract is from the bytes. `getWidget`/`getWidgetList` need the application's layouter singleton, so their internals stop in the constructed state. The pure-virtual slot `+0x20` (dirs 0,2,4,6) was read, not executed. `DECOMPILED` therefore rests on the complete body reads; the replays corroborate the exercised paths and do not earn `SPEC_READY`.

## Map movement

Eleven exports and the matching function rows move `LOCATED` -> `DECOMPILED`: `updateTarget`, `setDefaultHighlightPos`, `isWidgetValid`, `clearSelfDrawTarget`, `updateHighlightPos`, `getHighlightInfoTable`, `setDefaultHighligt`, `updateHighlightInfo`, `setHighlightPos`, `notifyCloseLayout`, `setHighlightLayout`. Shard `O2D` functions `located 19 -> 8`, `decompiled 11 -> 22`, total 35 and unmapped 0 unchanged. Ledger `docs/libobj-map/o2d-highlight.jsonl` carries one row per address.
