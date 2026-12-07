# E8534 - libObj.so O1B `WidgetLayouter::open*`/`switch*` layout-request wrappers

Date: 2026-12-01. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or
network access; no firmware code was executed. This record raises, in shard O1B
(`docs/libobj-map/shards/O1B_ux_viewbase_input.json`) only:

- 8 exports `LOCATED -> DECOMPILED`: `WidgetLayouter::openFirst` 0x005ca2b8 (64 B),
  `openLast` 0x005ca2f8 (66 B), `openBefore` 0x005ca33a (78 B), `openAfter` 0x005ca388 (78 B),
  `switchFirst` 0x005ca584 (110 B), `switchLast` 0x005ca5f2 (110 B), `switchBefore` 0x005ca660 (110 B)
  and `switchAfter` 0x005ca6ce (112 B).

Nothing is raised above `DECOMPILED`: no original byte was executed, so no `SPEC_READY` is claimed. The
shard's `functions` block, its other exports (including `moveFirst`/`moveLast`/`moveBefore`/`moveAfter`,
`close`, `closeAll`, `getWidget`, the `getWidgetList`/`getLayoutStatus` pair, `registerTemplateAnimation`,
`registerWidgetClassInfo`, `registerAnimationClassInfo`, `createAnimationPartsConverter`,
`sys_initialize`/`sys_finalize`), its tags, `abi_items` and imports are untouched, and no `vaddr`, `size`
or name was edited. The `readelf -sW` sizes of the eight symbols (64/66/78/78/110/110/110/112, st_value
odd = Thumb) equal the shard sizes exactly, so the shard was not corrected.

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

The hash is the map's `image_sha256`; every address here is a file address (load base 0). Method: the
loop's `loop/tools/libobj.py` `disasm`/`refs`/`dossier` commands (capstone 5, Thumb-2) over the exact
bodies plus the unnamed helpers they enter, word reads of `.rodata`/`.data`/`.bss` and a byte scan of the
image for the `ux::wgtlay::` log strings. Ghidra's C output was not used.

## 1. The shared shape

All eight bodies are the same three steps, in this order:

1. `bl 0x005ca2a0` - a 24-byte getter that reads the `.bss` cell 0x013ef5f4 through a GOT-relative
   offset (`ldr r3,[pc,#0xc]; ldr r2,[pc,#0x10]; add r3,pc; ldr r3,[r3,r2]; ldr r0,[r3]`). The cell is
   written only by `WidgetLayouter::sys_initialize` 0x005cb700 (`ldr r2,[0x013ef5f8]` refcount; when
   zero: `malloc 0xe0` 0x000feea8, ctor 0x005cabc4 which builds sub-objects at +0x44/+0x88/+0xcc and
   zeroes +0xd4/+0xd8/+0xdc, store into 0x013ef5f4) and cleared by `sys_finalize` 0x005cb80c. The same
   getter has 25 call sites in this block and 54 library-wide - the fifteen named `WidgetLayouter` members
   below plus ten others, four of them in the unnamed 0x005ca3d6 (the `refs` list also stops at
   0x005ca866, so 0x005ca88e/0x005ca8be/0x005ca8ea/0x005ca928/0x005ca962/0x005ca992 are not shown here) (`refs 0x005ca2a0`: 0x005ca2c8, 0x005ca308, 0x005ca34e, 0x005ca39c,
   0x005ca3f2, 0x005ca45c, 0x005ca4c8, 0x005ca534, 0x005ca5a0, 0x005ca60e, 0x005ca67c, 0x005ca6ea,
   0x005ca74a, 0x005ca772, 0x005ca7a0, 0x005ca7cc, 0x005ca808, 0x005ca844, 0x005ca866), so it is the
   library's manager singleton accessor, not an argument of the request.
2. A call into one of two unnamed manager bodies, with the request's arguments laid out on the stack:
   `openFirst`/`openLast`/`openBefore`/`openAfter` call **0x005c753c** (208 B, own log strings name it
   `ux::wgtlay::LayoutGroupManager::open()`), `switchFirst`/`switchLast`/`switchBefore`/`switchAfter`
   call **0x005c73a8** (404 B, `LayoutGroupManager::switchLayout()`). `refs` shows 0x005c753c is entered
   only from the four open wrappers (0x005ca2de/0x005ca320/0x005ca368/0x005ca3b6) and 0x005c73a8 only
   from the four switch wrappers plus the unnamed 0x005ca3d6.
3. One (open) or two (switch) calls to the 44-byte result-report site **0x005c7d10**, then
   `mov r0,<status>` and return.

### The manager call and its arguments

`0x005c753c(manager, op, ux::core::ID, factory, p5..p9)` and
`0x005c73a8(manager, op, ux::core::ID, factory, p5..p11)`. In both, the first body step is
`blx <factory>` (the declared `LayoutGroupConverter* (*)()`), i.e. the factory is called with
`r0..r3` left as (manager, op, ID, factory) - the declared signature takes no argument, so those
registers are dead. On the returned `LayoutGroupConverter`: virtual **+0x8** yields the
`LayoutGroupID` (printed by both `open()` 0x00f9bc0d and `switchLayout()` 0x00f9ba48), and virtual
**+0xc**(u32) yields the object handed to `openLayout`. The converter is then destroyed
(`0x005c68fc`, then `free` 0x000feea8's PLT 0x0010236c).

| wrapper | manager body | op | manager `p5` | `p6` | `p7` | `p8` | `p9` |
| --- | --- | ---: | --- | --- | --- | --- | --- |
| `openFirst` 0x005ca2b8 | 0x005c753c | 0 | arg2 layoutId | arg3 trigger | arg4 parts list | 0 | 0 |
| `openLast` 0x005ca2f8 | 0x005c753c | 1 | same | same | same | 0 | 0 |
| `openBefore` 0x005ca33a | 0x005c753c | 3 | arg2 layoutId | arg5 trigger | arg6 parts list | arg3 refGroup | arg4 refLayout |
| `openAfter` 0x005ca388 | 0x005c753c | 2 | arg2 layoutId | arg5 trigger | arg6 parts list | arg3 refGroup | arg4 refLayout |

For the switch family the seven stack words are `p5`=arg2 openingLayoutId, `p6`=arg3 closingGroupId,
`p7`=arg4 closingLayoutId, `p8`=arg5 openingTrigger, `p9`=arg6 openingPartsList,
`p10`=arg7 closingTrigger, `p11`=arg8 closingPartsList (`stm.w sp,{r4,fp}; str.w sl,[sp,#8];
str r3,[sp,#0x10]; str.w r8,[sp,#0xc]; str.w sb,[sp,#0x14]; str r3,[sp,#0x18]` at 0x005ca5aa).

Inside `open()` the words are used as: `p5` as the layout id (log 0x00f9bc0d prints it as
`LayoutID`, and it is the id `openLayout` verifies against the converter), `p6` as the animation trigger
id of `startAnimation`, `p7` as the animation parts list, `p8`/`p9` as the two extra arguments of `move`.
Inside `switchLayout()` the same words are used as: `p5` opening layout id, `p6`/`p7` the closing
group/layout pair (compared with the new pair for the `same layout assigned` early-out 0x00f9bb1e, and
passed to `move` and to `closeLayout`), `p8`/`p9` opening trigger/parts, `p10`/`p11` closing
trigger/parts.

### The op codes

`op` is forwarded unchanged to `LayoutGroupManager::move` 0x005c6eb0 -> `LayoutGroup::move` 0x005c628c ->
`Layout` virtual **+0x2c**. Observed values: 0 in `openFirst`/`switchFirst`, 1 in
`openLast`/`switchLast`, 2 in `openAfter`/`switchAfter`, 3 in `openBefore`/`switchBefore` - i.e. the
enum order is first, last, after, before.

### The manager bodies

`open()` 0x005c753c, in order: converter group/layout resolution and free (above); `Log::write`
0x00103638 at level 0x10000000 with 0x00f9bc0d; **`openLayout` 0x005c7230** - `LayoutGroup` lookup by
group id through 0x005c6b50 (a 0x5c7714/0x5c6af6 map probe), creates the 0x58-byte `LayoutGroup`
(`malloc` + ctor 0x005c6054) when absent, and rejects a converter whose virtual +0xc does not return the
requested layout id (`LayoutConveter and uxc is not match.` 0x00f9b7f1, status 3); **`createLayout`
0x005c70a4** (log 0x00f9b78d / 0x00f9b712) -> `LayoutGroup::create` 0x005c6394, which resolves the
layout in the group's map at group+0x14 (0x005c6126) and calls `Layout` virtual **+0x18** with the
request's `ux::core::ID`; **`move` 0x005c6eb0** (log 0x00f9b576) -> `LayoutGroup::move` 0x005c628c ->
`Layout` virtual **+0x2c**(op, ID, `p8`, `p9`), and on failure the rollback `closeLayout` 0x005c6f14 plus
`open(): failed to move.` 0x00f9bce2; **`startAnimation` 0x005c6e40** -> `LayoutGroup::startAnimation`
0x005c623c, skipped when the trigger word equals the sentinel **0xfca88c1f** (literal at 0x005c6ea8);
finally `status == 0x25 -> 0x27`. Nothing is mapped yet for the `Layout`/`LayoutGroup` slots themselves;
this record claims only which slot index receives which word.

`switchLayout()` 0x005c73a8, in order: converter resolution and free; two `Log::write` records
(0x00f9ba48 opening, 0x00f9bab3 closing); the `same layout assigned` early-out (0x00f9bb1e, report site
0x005c7d10(3,6,0xf1,...), return 3) when new group/layout equal the closing pair; `openLayout`
0x005c7230 (`switchLayout(): failed to openLayout.` 0x00f9bb95); `LayoutGroup::switchLayout` via
0x005c7040 -> 0x005c6340 with (new group, the ID, new layout, closing group, closing layout), which
resolves the new layout in group+0x14 through 0x005c6126 and calls `Layout` virtual **+0x20**(ID,
closing group, closing layout) (`switchLayout(): unknown layout ID detected.` 0x00f9afca); `move`
0x005c6eb0 with (op, ID, new group/layout, closing pair) - on failure it closes the *closing* pair
(0x005c6f14) and returns 0x26, while a failed 0x005c7040 closes the *new* layout (0x005c6f14, status
from `LayoutGroup::switchLayout`); `startAnimation` 0x005c6e40 on the new layout; then `closeLayout` of
the closing pair 0x005c6f7c -> 0x005c6f14 (log 0x00f9b5d2/0x00f9b635) and the status rules: with
`startAnimation` = 0x25 a following 0x28 becomes 0x29 and a 0 becomes 0x27, otherwise a non-zero close
status other than 0x28 replaces the animation status.

### The result-report site 0x005c7d10

44 bytes: `orr r0,r0,#0x29000000; orr.w r0,r0,r1,lsl #16` (r1 = the literal 9 in every one of the eight
wrappers, i.e. a source-file index), then `bl 0x006414fc` with (composed id, line number, layoutId,
trigger) and four zero stack words. 0x006414fc ORs 0x20000000 into the id and tail-branches to the
dispatcher 0x00641464, which calls the handler pointer in `.data` 0x01381ff8, else the fallback in
`.bss` 0x013ef80c, with eight arguments. The line numbers are the only per-wrapper difference of the
report: 0xa8/0xaf (open first/last), 0xb6/0xbd (open before/after), 0xe7+0xe8/0xef+0xf0/0xf7+0xf8/
0xff+0x100 (switch first/last/before/after). The same 9/line convention is used by the manager bodies
(0x21, 0x28, 0x75, 0x88, 0xf1, 0xce, 0xf5, 0x102, 0x15a), so it is a site-tagged diagnostic/result
record, not a branch.

## 2. Per-body reading

| Export | Addr | s | Frame | op | Report lines | Returns |
| --- | --- | ---: | --- | ---: | --- | --- |
| `openFirst` | 0x005ca2b8 | 64 | 0x18, {r4-r8,lr} | 0 | 0xa8 | manager status |
| `openLast` | 0x005ca2f8 | 66 | 0x18, {r4-r8,lr} | 1 | 0xaf | manager status |
| `openBefore` | 0x005ca33a | 78 | 0x1c, {r4-r8,sb,lr} | 3 | 0xb6 | manager status |
| `openAfter` | 0x005ca388 | 78 | 0x1c, {r4-r8,sb,lr} | 2 | 0xbd | manager status |
| `switchFirst` | 0x005ca584 | 110 | 0x24, {r4-r8,sb,sl,fp,lr} | 0 | 0xe7, 0xe8 | manager status |
| `switchLast` | 0x005ca5f2 | 110 | 0x24, same | 1 | 0xef, 0xf0 | manager status |
| `switchBefore` | 0x005ca660 | 110 | 0x24, same | 3 | 0xf7, 0xf8 | manager status |
| `switchAfter` | 0x005ca6ce | 112 | 0x24, same | 2 | 0xff, 0x100 | manager status |

Every body ends with `mov r0,<status>` + `add.w r7,r7,#4; mov sp,r7; pop.w {...pc}` (the `+4` is the
`add r7,sp,#0x18`/`#0x20` cancel), and every one restores `sp` from `r7` instead of the frame size, which
is why `switchAfter` is 2 bytes longer (`mov.w r2,#0x100`). The 112/110 difference is instruction
encoding, not a different contract.

`movs r1,#0` in `openFirst`/`openLast` vs `#3`/`#2` in `openBefore`/`openAfter`, `#0`/`#1`/`#3`/`#2` in
the switch family - that immediate is the only structural difference between the bodies, plus the frame
size (the 4 extra arguments of the before/after and switch forms) and the report lines.

## Confirmed / not claimed

Confirmed by reading: all eight bodies to their last instruction (including each literal pool use), the
getter 0x005ca2a0 and the two `.bss` cells it touches (0x013ef5f4/0x013ef5f8) with
`sys_initialize`/`sys_finalize` as their only writers, both manager bodies 0x005c753c/0x005c73a8 in
full, the helper chain they enter (0x005c7230, 0x005c70a4, 0x005c7040, 0x005c6eb0, 0x005c6e40,
0x005c6f14, 0x005c6f7c, plus 0x005c6b50, 0x005c6394, 0x005c628c, 0x005c6340), the converter virtual slots
+0x8/+0xc, the `Layout` virtual slots +0x18/+0x20/+0x2c, the 0xfca88c1f trigger sentinel, the exact stack word
order of each wrapper, and the report site 0x005c7d10 -> 0x006414fc -> 0x00641464.

Not claimed: the real meaning of the `ux::core::ID` first argument (it is forwarded unchanged to
`Layout` virtual +0x18 through `LayoutGroup::create` 0x005c6394 on the open path and to +0x20 through
0x005c6340 on the switch path), the meanings of the status codes 0x25,
0x26, 0x27, 0x29, the `Layout`/`LayoutGroup` virtual slots other than the three listed, whether the
report dispatcher logs, counts or aborts, the semantics of the 4th/5th arguments of the before/after
forms beyond "forwarded to `move`"; who calls the eight exports *is* known: each carries an
R_ARM_JUMP_SLOT (`openFirst` 0x0136c13c, `openLast` 0x0136bc4c, `openBefore` 0x0136bf94, `openAfter`
0x0136a9f8, `switchFirst` 0x0136b13c, `switchLast` 0x0136a9a4, `switchBefore` 0x0136aab0, `switchAfter`
0x0136b634) and each has exactly one internal caller through its PLT stub (0x003ce5c6, 0x003ce51a in
fn 0x003ce4d0, 0x003ce44a, 0x003ce354 in fn 0x003ce2e4, 0x003cdf26, 0x003cddb4, 0x003cdc42,
0x003cdad0 in fn 0x003cda44), so the shim at 0x003cd9xx..0x003ce628 is the in-library consumer. No original byte was
executed, so nothing here is `SPEC_READY`.

## Ledger

8 rows, one per promoted export, in `docs/libobj-map/O1B-widgetlayouter-open.jsonl`. The shard's
`functions` block is untouched (exports are not function rows) and no `vaddr`, `size`, name or total was
edited.
