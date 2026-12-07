# E8533 - libObj.so shard O1B: the twenty `LayoutableWidgetBase` notify/attach/update bodies

Date: 2026-12-01. Offline static analysis of the packaged ILCE-6400 2.00 updater image
`/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared object,
load base 0 (map addresses are file addresses, every export `st_value` odd = Thumb). No camera,
USB, network or emulator operation was performed and no original byte was executed.

## What this record raises

In shard O1B (`docs/libobj-map/shards/O1B_ux_viewbase_input.json`) exactly twenty exports move
`LOCATED -> DECOMPILED`, each with `evidence: ["E8533"]`:

`notifyToManage` 0x004123e0 (24 B), `setRGBA8888byResID` 0x004124d2 (42 B),
`checkRGBA8888byResID` 0x004124fc (18 B), `setDefWidgetMode` 0x0041250e (34 B),
`callBindUpdate` 0x004125ac (94 B), `getChildWidget` 0x0041260a (46 B),
`onLayoutChanged` 0x00412638 (48 B), `widgetUpdate` 0x00412668 (24 B),
`attachEventId(int)` 0x00412680 (38 B), `attachEventId(char const*,int,int)` 0x004126a6 (50 B),
`AttachInfoEvent` 0x004127c8 (38 B), `getModelInfo` 0x004128c0 (76 B),
`setSelfDispState` 0x004129ae (42 B), `registResourceID` 0x00412a2a (68 B),
`setDispState` 0x00412ad2 (48 B), `activeWidgetUpdateAll` 0x00412d84 (276 B),
`checkAndHandleDirtyEvent` 0x0041309c (56 B), `sendLocalEventToSelf` 0x00413684 (60 B),
`sendInitialEvent` 0x004136c0 (96 B), `onWidgetEvent` 0x004138a0 (100 B).

Nothing rises above `DECOMPILED`. The shard's `functions` block is not touched (it is the
indexer's: `total 407, unmapped 0`), no `vaddr`, `size`, name or total changes, and the `ViewBase`
bodies 0x003ebaea..0x003edffc (open PR #1068) and the `LayoutableWidgetBase` destructor
`~LayoutableWidgetBase()` 0x004130f8 (D2 0x004130f9) plus constructor `LayoutableWidgetBase()`
0x00413280 (C2 0x00413281) (E8520) are left alone.

## Method and the data this rests on

Bodies: `loop/tools/libobj.py disasm`, capstone 5 Thumb-2, every instruction of every body plus the
literal pools listed below. Virtual slots: the `.data.rel.ro` words of the
`LayoutableWidgetBase` vtable whose base `0x01340368` / address point `0x01340370` were established
in E8520; their contents are `R_ARM_ABS32`/`R_ARM_RELATIVE` relocations, so slot names come from
`.rel.dyn` r_info symbol indices, not from guessing. Every slot quoted below is a place address
(`0x01340370 + slot`). Ghidra's C was used only as a reading aid and never cited.

| slot | place | target | slot | place | target |
| --- | --- | --- | --- | --- | --- |
| 0xa0 | 0x01340410 | `onWidgetEvent` 0x004138a1 | 0x134 | 0x013404a4 | `registResourceID` 0x00412a2b |
| 0xa4 | 0x01340414 | `onLayoutChanged` 0x00412639 | 0x138 | 0x013404a8 | empty stub 0x004123bd |
| 0xa8 | 0x01340418 | `checkAndHandleDirtyEvent` 0x0041309d | 0x13c | 0x013404ac | `activeWidgetUpdateAll` 0x00412d85 |
| 0xb0 | 0x01340420 | `getWidgetType` 0x004123ad | 0x140 | 0x013404b0 | `activeWidgetUpdate` 0x004123c3 |
| 0xf8 | 0x01340468 | `widgetUpdate` 0x00412669 | 0x144 | 0x013404b4 | 0x00412917 (mode from disp state) |
| 0x104 | 0x01340474 | `getUpdateDispState` 0x004123b5 | 0x148 | 0x013404b8 | `userLayoutChanged` 0x004123c9 |
| 0x108 | 0x01340478 | `setDefWidgetMode` 0x0041250f | 0x14c | 0x013404bc | `callBindUpdate` 0x004125ad |
| 0x110 | 0x01340480 | `getBindType(unsigned char)` 0x00412421 | 0x150 | 0x013404c0 | 0x004123cf (r0 passthrough stub) |
| 0x128 | 0x01340498 | `onNodeBindUpdate(ID const&,uint,ParamList*)` 0x0041244d | 0x154 | 0x013404c4 | `notifyToManage` 0x004123e1 |
| 0x130 | 0x013404a0 | `updateManage` 0x004123f9 | 0x158 | 0x013404c8 | `getManage` 0x00412559 |
| 0x16c | 0x013404dc | `checkRGBA8888byResID` 0x004124fd | 0x15c | 0x013404cc | `getChildWidget` 0x0041260b |
| 0x164 | 0x013404d4 | `setRGBA8888byResID` 0x004124d3 | 0x178 | 0x013404e8 | `userIsActiveWidgetUpdateRecursive` 0x00412469 |
| 0x50 | 0x013403c0 | `AppWidgetBase::getUserWidgetType` | - | 0x01340514 | data word 0x01340620: past this class's vtable |

Field and constant map used by the notes: `std::list<Widget*>` at `this+0x144` (head
`*(this+0x144)` via 0x003fed78, next via 0x003fed86, payload at node+8); `std::map<unsigned long,
Event*>` at `this+0x188` (begin 0x00412bdc, end 0x00412bb8, `++` 0x004129f2 = `_Rb_tree_increment`,
`!=` 0x004129d8, deref 0x004129e8 = node+0x10, insert wrapper 0x00413510 over 0x00413412);
`EventFilter*` at `this+0x160`; 12-byte-record `std::vector` inside the filter with begin/end at
`this+0x168`/`this+0x16c` (push_back 0x00409668/0x00409696, stride 0xc at 0x00409680);
`char` flags `this+0x15c` (disp) and `this+0x15d` (self disp); `WidgetMode` word `this+0x180`;
RGBA counter `this+0x184`; current-`Event*` `this+0x174`; dirty word `this+0x19c`; send-list map
`this+0x1a0` with flag `this+0x1b8`; demangled-name cache at `this+0x1b9..0x1c8`. Event ids seen:
`0x11014002` (literal 0x00413900, `onWidgetEvent`) and `0x11014004` (literals 0x00412e88 and
0x0041371c, `activeWidgetUpdateAll` lookup key and `sendInitialEvent` event id). The backup id
`0x01071740` (literal 0x00412e84) lazy-loads the signed byte at `.data 0x01381a70` via
`BackupManager::Bkup_Read` (0x00412d9c, 0x00412fc6); only the value 1 enables
`AppWidgetBase::WriteWgtBlogDataHex32x4` tracing (tags 0x1dc / 0x1e7).

## Per-item result

| export | slot | behaviour (addresses are the citation) |
| --- | --- | --- |
| `notifyToManage` | 0x154 | `getManage()` via vptr+0x158 (0x004123e6); if non-null (0x004123ec) call manager vptr+0x130 = `updateManage()` (0x004123f0) |
| `setRGBA8888byResID` | 0x164 | old `[+0x184]` saved (0x004124de), `checkRGBA8888byResID` via vptr+0x16c (0x004124e2); on success `[+0x184]++` (0x004124ec) and a 0->1 transition notifies 0x003cbcd8 -> `LkmGpxIF` singleton 0x013eecd8 -> 0x003d9a1c(inst,1) (0x003cbcea, `[inst+0xc]++`) |
| `checkRGBA8888byResID` | 0x16c | `bl 0x005ea4e0` (0x00412502) = singleton 0x013ef660 -> 0x0079f4fa; result normalised to 0/1 (0x00412506..0x0041250a) |
| `setDefWidgetMode` | 0x108 | store `[this+0x180]` (0x00412512); `Widget::getMode()` (0x00412518); `!= 3` -> `Widget::setMode` 0x00103eb8 (0x0041252a) |
| `callBindUpdate` | 0x14c | parent chain test 0x50 == 2 (0x004125c2) and 0x110(parent,0) == 1 (0x004125d2); then parent vptr+0x128 = `onNodeBindUpdate(getID(), arg1, arg2)` (0x004125f2); ParamList destroyed+freed (0x004125f8/0x00412602) |
| `getChildWidget` | 0x15c | first child (0x00412610), `ID::operator==` (0x00412622), next sibling (0x0041262a), match or 0 (0x00412634) |
| `onLayoutChanged` | 0xa4 | `getWidgetType()==3` (0x00412648); status 1 -> `userLayoutChanged` (0x00412658); then 0x003feea0 forwards status to `getWidgetType()==2` children (0x003feeca) |
| `widgetUpdate` | 0xf8 | empty own slot 0x138 (0x00412674) then 0x003feeda = `widgetUpdate()` on every `getWidgetType()==2` child (0x003fef00) |
| `attachEventId(int)` | - | `getWidgetType()==3` (0x00412690) and `[+0x160]` (0x00412694) -> `EventFilter::attachEventId(int)` 0x00104650 (0x004126a0) |
| `attachEventId(char*,int,int)` | - | same guard (0x004126bc/0x004126c4) -> `EventFilter::attachEventId(char const*,int,int)` 0x000febd0 (0x004126d0) |
| `AttachInfoEvent` | - | 0x00402ec4 resolves the name (0x004127d8, `'@M'`/`'@V'` -> `IdGenerator::Get` plus 0x12000000 / 0x13000000); the 12-byte record `{resolved, arg4, arg3}` is pushed into the `this+0x168` vector (0x004127e2, 0x004127ea; inside 0x00409696 the stores are 0x004096a2 r3 = arg4 at [sp+8] then 0x004096a4 r2 = arg3 at [sp+0xc]) |
| `getModelInfo` | - | 0x0041c644(name,arg2,arg3,arg4) (0x004128da); non-zero -> 1 (0x004128fe); else `ViewManager::getModelInfo(*pViewManager, IdGenerator::Get(name), ...)` 0x000ff9c4 (0x004128fa) where the `pViewManager` GOT slot is 0x0136ecf0 (`.got+0x49d0`, R_ARM_GLOB_DAT; `ldr r3,[r4,#0x49d0]` at 0x004128e4 with r4 = `.got` 0x0136a320 from `add r4,pc` at 0x004128d8); arg4 is the first stack word (0x004128ca) |
| `setSelfDispState` | - | compare `getSelfDispState()` (0x004129b6); store `[+0x15d]` (0x004129c2); vptr+0x144 (0x004129ca -> 0x00412917 sets the widget mode) and vptr+0x150 (0x004129d4) |
| `registResourceID` | 0x134 | `getWidgetType()==3` (0x00412a38); walk `this+0x144` (0x00412a40/0x00412a62) and recurse into `getWidgetType()==2` children via child vptr+0x134 (0x00412a5e) |
| `setDispState` | - | compare `getDispState()` (0x00412ada); store `[+0x15c]` (0x00412ae4); 0x00412abe (0x00412ae8, -> 0x00412a6e child activation); vptr+0x144 / vptr+0x150 (0x00412af4/0x00412afe) |
| `activeWidgetUpdateAll` | 0x13c | lazy flag 0x01381a70 (0x00412d92..0x00412d9e); find key 0x11014004 (0x00412da2..0x00412dae) vs end 0x00412bb8 (0x00412dc4); hit -> `[+0x174]=iter->second` + tag 0x1dc (0x00412dd4, 0x00412dfe); miss -> walk `this+0x188` with tag 0x1e7 (0x00412e10..0x00412e64); both call 0x00412850 (0x00412e04/0x00412e5a) and end with `[+0x174]=0` (0x00412e78) |
| `checkAndHandleDirtyEvent` | 0xa8 | `userIsActiveWidgetUpdateRecursive()` (0x004130a8) -> 0x00412b02 pushes the same call on every child (0x00412b16); `[+0x19c]==0` stops (0x00412b58); otherwise `getUpdateDispState()` (0x004130c4) -> 0x00412fc0 frees the `this+0x188` events (0x0041305e) |
| `sendLocalEventToSelf` | - | pair `{id, Event*}` (0x00413690/0x00413694) copied (0x00413698/0x004136a4) and inserted into `this+0x188` (0x004136ac -> 0x004136b4 -> 0x00413510, which calls 0x00413412 and returns its first argument, `mov r0,r4` at 0x0041351a) |
| `sendInitialEvent` | - | `new(0x10)` + `Event(0x11014004,0,0)` (0x004136ce/0x004136da, id literal 0x0041371c) inserted into `this+0x188` (0x00413706) |
| `onWidgetEvent` | 0xa0 | `[+0x174]=event` (0x004138aa); id 0x11014002 (0x004138b4) with `getParameter(0x1d,1)`/0x003490e6 test -> vptr+0xf8 `widgetUpdate()` (0x004138fa); else `getWidgetType()==3` -> 0x0041351e (0x004138de); clear (0x004138e4) and tail 0x004137ac, which drains `[+0x1b8]`/`this+0x1a0` into type-4 Events posted by `EventManager::push` (`blx 0x00100d60` at 0x0041384a; 0x00413846 is the `g_pEvtMgr` GOT load) |

## Confirmed / not claimed

Confirmed: all twenty bodies and their literal pools, the slot each virtual occupies, every callee
address above, the field offsets, the two event ids and the backup id, and the three `getWidgetType()`
comparisons (2 = child that is recursed into, 3 = the widget itself acts).

Not claimed: the enum behind `getWidgetType()`'s 2/3, the meaning of `[this+0x19c]` beyond "zero
stops the dirty handler", the purpose of the anonymous helpers 0x00412850/0x00412917/0x00412a6e/
0x00412b02/0x00412b58/0x00412bf6/0x00412d1e/0x00412d78/0x00412fc0/0x00413510/0x0041351e/0x004137ac/
0x00402ec4/0x0041c644 beyond what their instruction streams show, and any run-time behaviour. No
byte was executed, so nothing here is `SPEC_READY`.

## Ledger

Twenty rows, one per promoted export, in `docs/libobj-map/O1B-layoutwidget.jsonl`, each carrying
`"state":"DECOMPILED"`, `"evidence":["E8533"]` and `"claim":"C8533"`.
