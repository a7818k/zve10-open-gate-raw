# E8535 - libObj.so shard O1B: WidgetLayouter move, close and widget/animation getters

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of fourteen exported Thumb-2
  methods of `ux::wgtlay::WidgetLayouter` in the FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF
  shared object, load base 0 (map addresses are virtual addresses; every ELF
  `st_value` below is odd, i.e. Thumb, and one less than the map/`readelf`-even
  address). No camera, USB, `/dev/mem`, SD, emulator or original-byte execution
  was performed.
- **Status:** fourteen export items are `LOCATED -> DECOMPILED`. Every body was
  read to its last byte, including the helpers each one enters, and the log and
  trace literals were re-read from the image bytes at the addresses below.
  Nothing is `SPEC_READY`: no original byte was executed here, so the contracts
  rest on the reads alone.
- **Related:** E8528 (`ViewBase::getWidget` 0x003ec398 calls this shard's
  `WidgetLayouter::getWidget` body 0x005ca856 through PLT 0x00100794, slot
  `0x0136b640`); E8520 (the `0xfca88c1f` "none" state word and the lifecycle of
  the same shard); E8529 (the sibling O1B `ViewBase` read; shares neither body
  nor literal with these fourteen).

## 1. Input and exact extents

| # | Item (shard O1B export) | Address | `st_size` | Kind |
| --: | --- | --- | ---: | --- |
| 1 | `_ZN2ux6wgtlay14WidgetLayouter9moveFirstENS_4core2IDEjj` | `0x005ca73e` | 40 | plain forwarder |
| 2 | `_ZN2ux6wgtlay14WidgetLayouter8moveLastENS_4core2IDEjj` | `0x005ca766` | 42 | plain forwarder |
| 3 | `_ZN2ux6wgtlay14WidgetLayouter10moveBeforeENS_4core2IDEjjjj` | `0x005ca790` | 44 | plain forwarder |
| 4 | `_ZN2ux6wgtlay14WidgetLayouter9moveAfterENS_4core2IDEjjjj` | `0x005ca7bc` | 44 | plain forwarder |
| 5 | `_ZN2ux6wgtlay14WidgetLayouter5closeEjjjPNS_4core16TDoubleEndedListINS0_23AnimationPartsConverterENS2_13TLinkAccessorIS4_EEEE` | `0x005ca7e8` | 80 | log + call + trace |
| 6 | `_ZN2ux6wgtlay14WidgetLayouter8closeAllENS_4core2IDEjPNS2_16TDoubleEndedListINS0_23AnimationPartsConverterENS2_13TLinkAccessorIS5_EEEE` | `0x005ca838` | 30 | tail wrapper |
| 7 | `_ZN2ux6wgtlay14WidgetLayouter9getWidgetEjjjRNS0_9ErrorCodeE` | `0x005ca856` | 40 | tail wrapper |
| 8 | `_ZN2ux6wgtlay14WidgetLayouter21startAnimationTriggerEjjjPNS_4core16TDoubleEndedListINS0_23AnimationPartsConverterENS2_13TLinkAccessorIS4_EEEE` | `0x005ca8da` | 62 | call + trace |
| 9 | `_ZN2ux6wgtlay14WidgetLayouter20stopAnimationTriggerEjjjNS0_8StopTypeE` | `0x005ca918` | 58 | call + trace |
| 10 | `_ZN2ux6wgtlay14WidgetLayouter12getAnimationEjjjRNS0_9ErrorCodeE` | `0x005ca952` | 40 | tail wrapper |
| 11 | `_ZN2ux6wgtlay14WidgetLayouter19getWidgetList_debugEjjRNS_4core16TDoubleEndedListINS0_10WidgetInfoENS2_13TLinkAccessorIS4_EEEE` | `0x005cae9c` | 68 | list clear + tail call |
| 12 | `_ZN2ux6wgtlay14WidgetLayouter13getWidgetListEjjRNS_4core16TDoubleEndedListINS0_10WidgetInfoENS2_13TLinkAccessorIS4_EEEE` | `0x005caee0` | 68 | list clear + tail call |
| 13 | `_ZN2ux6wgtlay14WidgetLayouter21getLayoutStatus_debugENS_4core2IDERNS2_16TDoubleEndedListINS0_12LayoutStatusENS2_13TLinkAccessorIS5_EEEE` | `0x005caf24` | 56 | list clear + tail call |
| 14 | `_ZN2ux6wgtlay14WidgetLayouter15getLayoutStatusENS_4core2IDERNS2_16TDoubleEndedListINS0_12LayoutStatusENS2_13TLinkAccessorIS5_EEEE` | `0x005caf5c` | 56 | list clear + tail call |

The fourteen rows total 728 bytes (`0x005ca73e..0x005ca97a`,
`0x005cae9c..0x005caf94`). The shard `functions` block is not touched: these
are `.dynsym` export items, `functions.total` stays 407, `unmapped` 0,
`located` 213, `decompiled` 75, `spec_ready` 119. A new per-address ledger with
one row per promotion is written to `docs/libobj-map/O1B-widgetlayouter-move.jsonl`.

Every one of these is a **static-style** method: none reads its first register
as `this`. The move family and the getters overwrite `r0` with the manager
returned by the accessor and then pass their own demangled parameters in the
next register/stack slots; `close`, `closeAll` and the two `getLayoutStatus`
forms pass `r0` (the group id or `ux::core::ID`) through as the manager's second
argument. This was confirmed by following each register into the callee's
prologue (e.g. `close` -> `0x005c6f7c` uses `r1` as the group object, `r2` as
the layout id, `r3` against the sentinel and `sp0` as the parts list).

## 2. Shared machinery confirmed from the bytes

- **Singleton accessor** `0x005ca2a0` (24 B, Thumb, unnamed, no ELF symbol):
  literals `[0x005ca2b0] = 0x0000da0078`, `[0x005ca2b4] = 0x00009204`;
  `r3 = 0xda0078 + ((pc+4)&~3) = 0x0136a320`, then `ldr r3,[r3,#0x9204]` reads
  the `.got` slot `0x01373524`; its in-place `R_ARM_RELATIVE` addend is the
  `.bss` word `0x013ef5f4` (file word at the slot is `0x13ef5f4` after the
  `0x8000` file/VA shift of the RW segment, `readelf -r` shows
  `01373524 R_ARM_RELATIVE`), and the body returns `*(0x013ef5f4)`. The cell is
  created by `WidgetLayouter::sys_initialize` `0x005cb700` (`new`/`malloc(0xe0)`
  -> ctor `0x005cabc4`, stored at `*0x013ef5f4`, refcount at
  `0x013ef5f8`) and released by `sys_finalize` `0x005cb80c` (refcount to 0 ->
  dtor `0x005cb7bc` + `free` + `*0x013ef5f4 = 0`). Every one of the fourteen
  bodies loads the same cell through the same accessor.
- **Group lookup** `0x005c6b50` (hash `0x005c7714`, find `0x005c6af6`, release
  `0x005c76c8`; returns the `LayoutGroup` object or 0).
- **Layout lookup** `0x005c6126` on `group + 0x14` (same hash/release pair,
  find `0x005c60cc`; returns the `Layout` object or 0).
- **Trace emitter** `0x005c7d10`: `id = 0x29000000 | (kind << 16) | status`,
  then six arguments to `0x006414fc` (which reaches `0x00641464`), the two
  payload words in `r1`/`r2` and four zero stack words. The kernel logger is
  `ux::core::Log::write` at PLT `0x00103638`.
- **TDoubleEndedList helpers:** nodes carry next at `+0x14` (`0x003ce6b4` adds
  0x14) and prev at `+0x10` (`0x003ce6c8` adds 0x10), the header is
  `{head +0, tail +4}`. `0x003ce82c`/`0x003ce6d0` walk the list, unlink each node
  and call the per-node deleter (the wrapper supplies `0x003cd77c` for
  `WidgetInfo`, `0x003cd76c` for `LayoutStatus`, both loaded through the GOT);
  `0x003ce6a0`/`0x003ce68c` then zero both header words. `0x003ce698` reads the
  head, `0x003ce6bc` the next node, `0x005c69fe` unlinks a node and `0x005c5108`
  appends a node at the tail.
- **Sentinel:** `0x00fca88c1f` (literal at `0x005c6fd4`, little-endian bytes
  `1f 8c a8 fc`) is the module-wide "none" word (the same value E8528 uses as
  its state filler). It is treated here as an in-image literal compared against
  the widget id, without inventing a symbol for it.

## 3. Bodies

### 3.1 Move family (`0x005ca73e`, `0x005ca766`, `0x005ca790`, `0x005ca7bc`)

All four are `accessor -> 0x005c6eb0(manager, mode, id, layoutGroupID,
layoutID, extra1, extra2)`:

| Method | `mode` | `id` | `layoutGroupID` | `layoutID` | `extra1` | `extra2` |
| --- | ---: | --- | --- | --- | --- | --- |
| `moveFirst` | 0 | `r0` (demangled `ID`) | `r1` | `r2` | 0 | 0 |
| `moveLast` | 1 | `r0` | `r1` | `r2` | 0 | 0 |
| `moveBefore` | 3 | `r0` | `r1` | `r2` | `r3` | caller `sp0` |
| `moveAfter` | 2 | `r0` | `r1` | `r2` | `r3` | caller `sp0` |

`moveFirst`/`moveLast` zero both extras on the stack (`str r3,[sp,#4]`,
`str r3,[sp,#8]` with `r3 = 0`). `moveBefore`/`moveAfter` pass their incoming 4th argument (`r3`, stored at
0x005ca7a4) and their incoming 5th argument (the caller's `sp0` word, loaded
0x005ca7aa..0x005ca7ae) as the two extras, so the forwarders really do pass the
4th/5th arguments through.

`0x005c6eb0` (100 B) calls `0x005c6b50(manager, layoutGroupID)`. On a null group
it logs the level-`0x40000000` literal `0x00f9b576`
`ux::wgtlay::LayoutGroupManager::move(): invalid layout_group_id found. <%lu> <UX_LOG_ERROR>`
(with `layoutGroupID`), emits the trace `(2, 6, 0x15a, layoutGroupID, layoutID)`
and returns 2. Otherwise it tail-branches to `0x005c628c(group, id, ...)`, which
looks the layout up with `0x005c6126(group+0x14, layoutID)`; on a miss it logs
`0x00f9af13` (level `0x20000000`)
`ux::wgtlay::LayoutGroup::move(): unknown layout ID detected. <%lu> <UX_LOG_WARNING>`,
emits `(3, 5, 0xf5, group->[0x10], layoutID)` and returns 3; on a hit it calls
the layout vtable slot **`+0x2c`** with `(mode, id, extra1, extra2)` and returns
the callee's value.

### 3.2 `close` (`0x005ca7e8`, 80 B) and `closeAll` (`0x005ca838`, 30 B)

`close(layoutGroupID, layoutID, widgetID, parts*)` first logs at level
`0x10000000` the literal `0x00f9c334`
`ux::wgtlay::LayoutGroupManager::close(): closing LayoutGroupID = %lu, LayoutID = %lu <UX_LOG_DEBUG>`,
then calls `0x005c6f7c(manager, layoutGroupID, layoutID, widgetID, parts)` and
always emits the trace `(9, 0x11e, layoutID, widgetID)` before returning its
result.

`0x005c6f7c` (92 B) compares `widgetID` with the literal at `0x005c6fd4`
(`0x00fca88c1f`). On equality it tail-branches to `0x005c6f14(manager, group,
layout)` (`closeLayout`), which logs the level-`0x40000000` `0x00f9b5d2`
`ux::wgtlay::LayoutGroupManager::closeLayout(): invalid layout_group_id found. ...`
(trace `(2, 6, 0xa8)`) when the group is missing, else calls
`0x005c66cc(group, layoutID)` (`removeLayout`). `removeLayout` looks the layout
up on `group+0x14`, logs `0x00f9b181` (trace `(3, 5, 0x8c)`) on a miss, calls the
layout vtable slot **`+0x24`**, logs `0x00f9b1dd` (trace `(3, 5, 0x93)`)
`LayoutGroup::removeLayout(): failed to close layout.` when that returns 0, and
otherwise erases the map node (`0x005c6658`), destroys the layout (`0x005c5f5c`)
and `free`s it (PLT `0x0010236c`); a failed `closeLayout` logs `0x00f9b635`
(trace `(3, 6, 0xaf)`). For a widget id other than the sentinel `0x005c6f7c`
calls `0x005c6e40(manager, group, layout, widgetID, parts, 1)`; a 0 result
skips `closeLayout` and returns 0, a `0x25` result adds 3 and returns `0x28`
after `closeLayout`, any other non-zero result still calls `closeLayout` and
returns that value.

`closeAll(id, arg, parts*)` loads the manager and tail-branches to
`0x005c69cc(manager, id, arg, parts)` (8 B of own code, 30 B with the frame).
`0x005c69cc` walks the group hash with `0x005c6960` (begin) / `0x005c698a`
(advance); for each group it calls `0x005c6676(group, id, arg, parts)`, which
walks the group's layout list (`0x005c5f7e` first, `0x005c5fa8` next) and calls
each layout's vtable slot **`+0x28`** with `(id, arg, parts)`; a non-zero result
erases the list node (`0x005c6658`), destroys it (`0x005c5f5c`) and `free`s it.
No log or trace is emitted.

### 3.3 `getWidget` (`0x005ca856`, 40 B)

Tail wrapper: `accessor -> 0x005c6c7c(manager, layoutGroupID, layoutID,
widgetID, ErrorCode*)` with the `ErrorCode*` as the stack word. `0x005c6c7c`
looks the group up and stores `*ErrorCode = 2` on the miss path. On a miss it logs the
level-`0x10000000` literal `0x00f9b381`
`ux::wgtlay::LayoutGroupManager::getWidget(): invalid layout_group_id found. <%lu> <UX_LOG_DEBUG>`
(trace `(2, 6, 0x1c3, layoutGroupID, layoutGroupID)`) and returns 0. On a hit it
writes `*ErrorCode = 0` and tail-branches to `0x005c64e4(group, layoutID,
widgetID, ErrorCode*); that looks the layout up on `group+0x14`, and on a miss
logs `0x00f9b0fe` (level `0x10000000`)
`invalid layout_id %lu. <UX_LOG_DEBUG>`, sets `*ErrorCode = 3`, emits
`(3, 5, 0x51, group->[0x10], layoutID)` and returns 0. On a hit it calls the
layout vtable slot **`+0x38`** with `(widgetID, ErrorCode*)`. The index extent
`0x005ca856..0x005ca87e` (40 B) ends before the two sibling forms
`0x005ca87e`/`0x005ca8ae` (they enter `0x005c6bbc`/`0x005c6cdc`), which are not
part of this shard and are not graded here.

### 3.4 `startAnimationTrigger` (`0x005ca8da`, 62 B) and `stopAnimationTrigger` (`0x005ca918`, 58 B)

`startAnimationTrigger(layoutGroupID, layoutID, widgetID, parts*)` calls
`0x005c6e40(manager, layoutGroupID, layoutID, widgetID, parts, 0)` and always
emits the trace `(9, 0x157, layoutID, widgetID)`; it returns the helper result.

`0x005c6e40` (112 B) returns 0 immediately when `widgetID == 0xfca88c1f` (the
literal at `0x005c6ea8`). Otherwise it looks the group up and, on a miss, logs
`0x00f9b510` (level `0x40000000`)
`ux::wgtlay::LayoutGroupManager::startAnimation(): invalid layout_group_id found. ...`
(trace `(2, 6, 0x16d, layoutID, widgetID)`) and returns 2; on a hit it
tail-branches to `0x005c623c(group, layoutID, widgetID, parts, 0)`, which looks
the layout up on `group+0x14`, logs `0x00f9aeb5` (level `0x20000000`)
`ux::wgtlay::LayoutGroup::startAnimation(): unknown layout ID detected. ...`
(trace `(3, 5, 0x102, layoutID, widgetID)`) and returns 3 on a miss, or
calls the layout vtable slot **`+0x50`** with `(widgetID, parts, 0)`.

`stopAnimationTrigger(layoutGroupID, layoutID, widgetID, StopType)` calls
`0x005c6df0(manager, layoutGroupID, layoutID, widgetID, StopType)` and always
emits the trace `(9, 0x15e, layoutID, widgetID)`. `0x005c6df0` (80 B) looks the
group up; on a miss it logs `0x00f9b4ab` (level `0x40000000`)
`ux::wgtlay::LayoutGroupManager::stopAnimation(): invalid layout_group_id found. ...`
(trace `(2, 6, 0x17a, layoutID, widgetID)`) and returns 2; on a hit it
tail-branches to `0x005c61f0(group, layoutID, widgetID, StopType)`, which looks
the layout up on `group+0x14`, logs `0x00f9ae58` (level `0x20000000`)
`ux::wgtlay::LayoutGroup::stopAnimation(): unknown layout ID detected. ...`
(trace `(3, 5, 0x10f, layoutID, widgetID)`) and returns 3 on a miss, or
calls the layout vtable slot **`+0x54`** with `(widgetID, StopType)`.

### 3.5 `getAnimation` (`0x005ca952`, 40 B)

Tail wrapper: `accessor -> 0x005c6d88(manager, layoutGroupID, layoutID,
widgetID, ErrorCode*)`. `0x005c6d88` presets `*ErrorCode = 0x22`, looks the group
up, logs `0x00f9b447` (level `0x40000000`)
`ux::wgtlay::LayoutGroupManager::getAnimation(): invalid layout_group_id found. ...`
with the trace `(2, 6, 0x189, groupID, layoutID)` and returns 0 on a miss; on a
hit it tail-branches to `0x005c6198(group, layoutID, widgetID, ErrorCode*)`,
which repeats `*ErrorCode = 0x22`, looks the layout up, logs `0x00f9adfc`
(level `0x20000000`)
`ux::wgtlay::LayoutGroup::getAnimation(): unknown layout ID detected. ...`
(trace `(3, 5, 0x11e, layoutID, widgetID)`, and the miss also overwrites `*ErrorCode`
with 3 at 0x005c61c8) and returns 0 on a miss, or
calls the layout vtable slot **`+0x58`** with `(widgetID, ErrorCode*)`.

### 3.6 `getWidgetList_debug` (`0x005cae9c`, 68 B) and `getWidgetList` (`0x005caee0`, 68 B)

Both bodies are identical except the constant: they clear the caller's
`TDoubleEndedList<WidgetInfo>` with `0x003ce82c(list, 0x003cd77c)` (the deleter
comes from the GOT), reset the header with `0x003ce6a0(list)`, and then call
`0x005c6d38(manager, layoutGroupID, layoutID, list, debug)` with `debug = 1`
for `_debug` (`movs r3,#1`) and `debug = 0` for the non-debug form. Both return
the helper's value; they do not emit a trace themselves.

`0x005c6d38` (80 B) looks the group up, logs `0x00f9b3e2` (level `0x40000000`)
`ux::wgtlay::LayoutGroupManager::getWidgetList(): invalid layout_group_id found. ...`
(trace `(2, 6, 0x196, groupID, layoutID)`) and returns 2 on a miss; otherwise it
tail-branches to `0x005c653c(group, layoutID, list, debug)`, which looks the
layout up on `group+0x14`, logs `0x00f9b124` (level `0x20000000`)
`ux::wgtlay::LayoutGroup::getWidgetList(): unknown layout_id detected. ...`
(trace `(3, 5, 0x33, group->[0x10], layoutID)`) and returns 3 on a miss, or
calls the layout vtable slot **`+0x30`** with `(list, debug)`.

### 3.7 `getLayoutStatus_debug` (`0x005caf24`, 56 B) and `getLayoutStatus` (`0x005caf5c`, 56 B)

Both clear the caller's `TDoubleEndedList<LayoutStatus>` with
`0x003ce6d0(list, 0x003cd76c)` (deleter from the GOT), reset the header with
`0x003ce68c(list)`, load the singleton and tail-branch to
`0x005c6a5c(manager, id, list, debug)` with `debug = 1` / `0` (the id is
`r0` of the wrapper, `ux::core::ID`).

`0x005c6a5c` (134 B) walks the group hash (`0x005c6960` / `0x005c698a`) and for
every group calls `0x005c5fea(group, id, list, debug)`, which walks the
group's layout list (`0x005c5f7e` / `0x005c5fa8`) and calls each layout's vtable
slot **`+0x34`** with `(id, list, debug)`; a non-zero return stops that group's
walk. After the groups it resolves the id with `UXEngine::wgtsys()` (PLT
`0x000fedf0`) and `WidgetSystem::getLayer(id)` (PLT `0x00103dac`); if a layer
exists, `0x005ef228(layer)` returns a widget (layer `+0x18` -> `0x007ae99e` ->
`0x005fd95c` -> virtual `+8`), and for each widget of the `Widget::getNextSibling`
chain (PLT `0x000ff4d4`) it walks the caller's list from the head (`0x003ce698`
/ `0x003ce6bc`) and for the node whose `+8` equals the widget unlinks it
(`0x005c69fe`) and re-appends it (`0x005c5108`). It returns 0.

## 4. What is not established

No byte was executed, so nothing is `SPEC_READY`. In particular: the concrete
`LayoutGroup`/`Layout` classes whose vtable slots `+0x24/+0x28/+0x2c/+0x30/+0x34/
+0x38/+0x50/+0x54/+0x58` are dispatched (their vtables are data tables this
record does not enumerate), the meaning of the `mode` values 0/1/2/3 in slot
`+0x2c`, and the `arg`/`parts` payload semantics in `closeAll` and the two
animation triggers. The `0xfca88c1f` literal is cited only as an in-image word.
