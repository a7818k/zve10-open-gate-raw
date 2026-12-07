# E8537 - libObj.so shard O1B: the ux/ViewBase/InputService event-dispatch and widget-lifecycle ABI, and three `InputService` exports

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses), every export `st_value` odd (Thumb).
  No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** one ABI item (`ux-viewbase-abi`) and three export items move `LOCATED -> DECOMPILED`:
  `InputService::UpdateInputTable()` `0x003d3930`, `InputService::getInputEventStatus(ParamList*, ParamList const*)`
  `0x003d56bc` and `InputService::getInputEventStatus(ParamList*, ParamList const*, int)` `0x003d545c`.
  **No `SPEC_READY` is claimed: no byte of the image was executed here.** The ABI grade is earned by
  the recovered dispatch tables and by bodies already read in E8501/E8511/E8512/E8520/E8527/E8528/E8529,
  re-checked in disassembly for this record; the three exports are read to their last byte below.
- **Related:** E8501 (ViewBase model bridge), E8511 (InputService control exports, `pushFilterEvent`
  `0x003d1678`, `startTimer_MSS_UI` `0x003cfe50`, `stopTimer_MSS_UI` `0x003cfcfc`),
  E8512 (InputService callbacks), E8520 (ViewBase/LayoutableWidgetBase/Widget constructors and
  destructors), E8527 (ViewBase lifecycle and view-open bodies), E8528 (ViewBase layout/timer/info-event
  bodies), E8529 (func-event transforms, caution facade, `setKeyInh` neighbours), E2746 (`.plt`/`.got`
  symbols of this image), E2749 (`linked-functions.jsonl` rows of the three exports, still `LOCATED`),
  E2741 (import providers).
- **E8537 covers only the four items named here.** No other shard item, tag, import or function row
  cites it.

## 1. Input

| Item (shard O1B) | Address | Size | State |
| --- | --- | ---: | --- |
| ABI `ux-viewbase-abi` (`ux / ViewBase / InputService event dispatch and widget lifecycle`) | `0x0133cb50` (primary table) | - | `LOCATED -> DECOMPILED` |
| `InputService::UpdateInputTable()` | `0x003d3930` | 12 B | `LOCATED -> DECOMPILED` |
| `InputService::getInputEventStatus(ParamList*, ParamList const*)` | `0x003d56bc` | 26 B | `LOCATED -> DECOMPILED` |
| `InputService::getInputEventStatus(ParamList*, ParamList const*, int)` | `0x003d545c` | 608 B | `LOCATED -> DECOMPILED` |

Method: `loop/tools/libobj.py disasm/dossier/refs` (capstone 5, Thumb-2) and direct reads of
`.rel.dyn`, `.data.rel.ro`, `.data` and `.bss`; the Ghidra C of `0x003d545c` was used as a reading
aid only and every statement below is also in the disassembly. Sections used: `.plt`
`0x000fcb3c..0x00104904`, `.text` `0x00104910..0x00e39c80`, `.data.rel.ro` `0x012fdb00`,
`.got` `0x0136a320..0x01373d80`, `.data` `0x01373d80..0x013ec858`, `.bss` `0x013ec858..0x0142afe0`.

## 2. `ViewBase` primary vtable `0x0133cb50` (recovered, not guessed)

`ViewBase::ViewBase(ViewManager*)` `0x003edbac` takes the address from the GOT: at `0x003edbce`
`r3 = *(0x013700f8) = 0x0133cb48`, then `0x003edbd0 adds r2,r3,#8`, `0x003edbd6 str r2,[this]` and
`0x003edbd4 adds r3,#0xd8`, `0x003edbd8 str r3,[this+0x28]`. So the primary address point is
`0x0133cb48 + 8 = 0x0133cb50` and the secondary one `0x0133cb48 + 0xd8 = 0x0133cc20` (offset-to-top
word `0xffffffd8` at `0x0133cc18`, `_ZTI8ViewBase` at `0x0133cc1c`). Every slot word in the file is
zero; the table below is read from the `R_ARM_ABS32` entries of `.rel.dyn` at each slot (the
relocation's symbol `st_value` is given, masked Thumb bit removed). This is the same table E8527 used
for eight slots; the complete slot map is recorded here once.

| Slot | Relocation symbol (`.dynsym` `st_value`) or in-place relative addend | Target | Size | Role |
| ---: | --- | --- | ---: | --- |
| `+0x00` | `_ZN8ViewBase5EntryEv` `0x003ebfbf` | `0x003ebfbe` | 30 | `Entry()` |
| `+0x04` | `_ZN8ViewBase4ExitEv` `0x003ebef3` | `0x003ebef2` | 30 | `Exit()` |
| `+0x08` | `_ZN8ViewBase4MainEPiS0_` `0x003eddc5` | `0x003eddc4` | 152 | `Main(int*, int*)` |
| `+0x0c` | `_ZN8ViewBase11ConstructorEPi` `0x003ec099` | `0x003ec098` | 48 | `Constructor(int*)` |
| `+0x10` | `_ZN8ViewBase10DestructorEv` `0x003ec105` | `0x003ec104` | 24 | `Destructor()` |
| `+0x14` | `_ZN8ViewBase6ActionEi` `0x003ebf69` | `0x003ebf68` | 36 | `Action(int)` |
| `+0x18` | `_ZN8ViewBase9CompletedEv` `0x003ee463` | `0x003ee462` | 12 | `Completed()` |
| `+0x1c` | relative `0x00348afd` | `0x00348afc` | 8 | `return 0` stub |
| `+0x20` | relative `0x003edab5` | `0x003edab4` | 212 | `~ViewBase()` complete |
| `+0x24` | relative `0x003edb91` | `0x003edb90` | - | `~ViewBase()` deleting |
| `+0x28` | `_ZN8ViewBase6onLoadEv` `0x003ec2c7` | `0x003ec2c6` | 210 | `onLoad()` |
| `+0x2c` | `_ZN8ViewBase8onUnloadEv` `0x003ebb09` | `0x003ebb08` | 66 | `onUnload()` |
| `+0x30` | `_ZN8ViewBase9setConfigEP11AppConfigIF` `0x003ebbcf` | `0x003ebbce` | 102 | `setConfig(AppConfigIF*)` |
| `+0x34` | `__cxa_pure_virtual` | - | - | pure |
| `+0x38` | `_ZN8ViewBase15onLayoutChangedEN3AFW18ChangeLayoutStatusE` `0x003ed511` | `0x003ed510` | 44 | `onLayoutChanged(AFW::ChangeLayoutStatus)` |
| `+0x3c` | `_ZN8ViewBase25onGetLayoutInfoAtOpenViewE...` `0x003ec67d` | `0x003ec67c` | 312 | `onGetLayoutInfoAtOpenView` |
| `+0x40` | `_ZN8ViewBase26onGetLayoutInfoAtCloseViewE...` `0x003ebdc9` | `0x003ebdc8` | 244 | `onGetLayoutInfoAtCloseView` |
| `+0x44` | `_ZN4View20GetEventDispatchModeEv` `0x00840d41` | `0x00840d40` | 16 | `return 0` |
| `+0x48` | `_ZN8ViewBase19IsEventNameExcludedEP5Event` `0x003ed9ff` | `0x003ed9fe` | 96 | `IsEventNameExcluded(Event*)` |
| `+0x4c` | `_ZN8ViewBase23transformByTriggerTableEm` `0x003ebc51` | `0x003ebc50` | 72 | `transformByTriggerTable(ulong)` |
| `+0x50` | `_ZN8ViewBase20transformToFuncEventEm` `0x003ebbb3` | `0x003ebbb2` | 28 | `transformToFuncEvent(ulong)` |
| `+0x54` | `_ZN8ViewBase20transformToFuncEventEmR9ParamList` `0x003ebb95` | `0x003ebb94` | 30 | `transformToFuncEvent(ulong, ParamList&)` |
| `+0x58` | `_ZN8ViewBase35transformByTriggerTableForFuncEventEm` `0x003ebc99` | `0x003ebc98` | 52 | `transformByTriggerTableForFuncEvent(ulong)` |
| `+0x5c` | `_ZN8ViewBase26isNeedTransformToFuncEventEv` `0x003ebb81` | `0x003ebb80` | 20 | `isNeedTransformToFuncEvent()` |
| `+0x60` | `_ZN8ViewBase16getFuncEventModeEv` `0x003ebaeb` | `0x003ebaea` | 14 | `getFuncEventMode()` |
| `+0x64` | `_ZN8ViewBase18writeLogInputEventEmRK5Event` `0x003ebccd` | `0x003ebccc` | 76 | `writeLogInputEvent(ulong, Event const&)` |
| `+0x68` | relative `0x003ebabd` | `0x003ebabc` | 8 | `return 0` stub |
| `+0x6c` | `__cxa_pure_virtual` | - | - | pure |
| `+0x70` | relative `0x003ebb4d` | `0x003ebb4c` | - | resets `+0xa0..+0xb0` |
| `+0x74` | `_ZN8ViewBase12layoutChangeEv` `0x003ecf45` | `0x003ecf44` | 260 | `layoutChange()` |
| `+0x78`, `+0x7c`, `+0x80` | `__cxa_pure_virtual` | - | - | pure |
| `+0x84` | relative `0x003ebac5` | `0x003ebac4` | 8 | `return 0` stub |
| `+0x88`, `+0x8c`, `+0x90`, `+0x94`, `+0x98` | `__cxa_pure_virtual` | - | - | pure hooks (Entry/Exit/Main/Action/tail) |
| `+0x9c` | relative `0x003ebacd` | `0x003ebacc` | 8 | `void` stub |
| `+0xa0` | `__cxa_pure_virtual` | - | - | pure (onLoad hook) |
| `+0xa4` | relative `0x003ebad3` | `0x003ebad2` | 8 | `return 1` stub |
| `+0xa8` | `__cxa_pure_virtual` | - | - | pure (onLoad hook) |
| `+0xac` | relative `0x003ebadb` | `0x003ebada` | 8 | `return 1` stub |
| `+0xb0`..`+0xbc` | `__cxa_pure_virtual` | - | - | pure hooks (onUnload/Constructor/Destructor/layout test) |
| `+0xc0` | `_ZN8ViewBase24UserGetBootFailCautionIdEv` `0x003ebaf9` | `0x003ebaf8` | 16 | `UserGetBootFailCautionId()` |
| `+0xc4` | relative `0x003ebae3` | `0x003ebae2` | 8 | `return 0` stub (func-event mode) |

The six in-place stubs read back as: `0x003ebabc` and `0x003ebac4` return 0, `0x003ebacc` is an
empty `void`, `0x003ebad2` and `0x003ebada` return 1, `0x003ebae2` returns 0.

`refs` shows each of `Entry`, `Exit`, `Main`, `Action`, `Completed`, `Constructor`, `Destructor`,
`transformByTriggerTable` and `transformByTriggerTableForFuncEvent` has exactly **one** reference in
`libObj.so`: its own slot. Therefore the order in which the framework invokes the lifecycle slots is
**not** a property of `libObj.so` code (the caller is the view framework outside this library); what
is established here is the slot assignment and the per-slot body contract in section 3.

## 3. Lifecycle contract of the six slots (bodies read)

- `Constructor(int*)` `0x003ec098`: `0x003ec056` sets `[this+0xe4] = 1` and unregisters the two u16
  caution handles `+0xe6`/`+0xe8` through virtual `+0x6c` and the `.bss 0x013ef1e0` wrappers
  `0x003ff058`/`0x003ff07c`; then virtual `+0xb4(this, arg)` and `0x003cb828(this+0x28,
  (viewId<<12)+0x13000000, 0xfffff000)` (the `EventFilter` at `+0x28` receives the view's id mask).
- `Entry()` `0x003ebfbe`: calls `0x003ebfb2`, which is `this->vfn[0x74]()` (i.e. `layoutChange()`
  runs when the view is entered), then virtual `+0x88(this)`, then tail-branches into `0x003ebee0`
  (an empty return). No event is pushed.
- `Main(int* a, int* b)` `0x003eddc4`: if `Event::getId() == 0x11012001` and parameter `0x21`
  (`Event::getParameter(0x21,1)`, value at `+0x10`) equals `View::getView()`, it first calls
  `0x003f6768`; then always calls the dispatcher `0x003edc7c(this, a, b)`; if that returns 1 it calls
  virtual `+0x90(this, a, b)` and logs `blogEventSequence(1, View::getView(), 0, *(int*)(this+4),
  *a, *b, this+0x14)`; it ends by tail-branching to `0x003ebf38` (stores `*a` into `[this+0xd8]` when
  `*a != -10` and the `+0xbc` hook's out-word is not `0x0a80fc4b`).
- `Action(int)` `0x003ebf68`: `0x003ebf5c` stub, virtual `+0x94(this, int)`, tail `0x003ebf62`.
- `Exit()` `0x003ebef2`: `0x003ebee6` stub, virtual `+0x8c(this)`, tail `0x003ebeec`.
- `Destructor()` `0x003ec104`: virtual `+0xb8(this)`, then the unnamed `0x003ec0c8`, which
  unregisters the caution handles with the constants `0xffff`/`0`.
- `Completed()` `0x003ee462` (12 B, slot `+0x18`): tail-branch into `0x003ee380`, which returns
  immediately unless byte `[this+0x11c]` is set, and otherwise walks the `std::list` at `+0x104`
  (`0x003ed7d2`/`0x003ed7f4` begin/end, `0x003ed3a2` node payload, `0x003ed37e`/`0x003ed38e`
  increment with erase), builds one `Event(id, 4, 0)` per node (`0x000fce20`), adds parameter `0x19`
  from the node's `+4` record when present (`0x00365780`/`0x00372b1e`/`0x001001ec` + `Event::addParameter`
  `0x000feb0c`), and pushes it through `View::pushEvent` (`0x000fcbf8`); at the end it clears
  `[this+0x11c]` and destroys the list (`0x003eda98`).

Hook slots the derived views implement: `+0x88` Entry, `+0x8c` Exit, `+0x90` Main, `+0x94` Action,
`+0xa0/+0xa4/+0xa8` onLoad, `+0xb0` onUnload, `+0xb4` Constructor, `+0xb8` Destructor, `+0xbc`
layoutChange/onLoad test, `+0xc4` getFuncEventMode. `onLoad` `0x003ec2c6` splits on
`*(int*)(this+4) == -10`, calls the `+0xa0/+0xa4/+0xa8` hooks, `0x003ec048` (via `+0x9c`) and
`0x003ec2b8` (via `+0xc0`), then `setCautionTrigger(UserGetBootFailCautionId(), true)` and
`blogEventSequence` types 4/5 with the low/high halves of `getViewBootElement()`. `onUnload`
`0x003ebb08` fills a `-1` out-word through the pure `+0xb0` hook and logs
`blogEventSequence(1, View::getView(), 6, -10, -10, -1, local)`. `layoutChange` `0x003ecf44` calls
`View::beginLayoutChanging` (`0x000fe314`), the `+0xbc` test (`0x003ebf10`, out `0x0a80fc4b` =
early out), the `0x003ec7ca`/`0x003ec828` mapping of the two six-entry `LayoutInfo` arrays, and
`View::endLayoutChanging(2 or 3)` (`0x00101728`), then virtual `+0x70` resets `+0xa0..+0xb0`.

## 4. Event dispatch inside `Main` (confirmed ids)

`ViewBase::Main(int*, int*)` `0x003eddc4` first compares the event id with `0x11012001` (literal at
`0x003ede58`, `0x003edde4`): when it matches and parameter `0x21`/type 1 is present and its
`0x003490e6` value equals `View::getView()` (`0x003eddf4..0x003eddfa`), it calls
`0x003f6768`; then it calls the dispatcher `0x003edc7c` with `(this, arg1, arg2)` at `0x003ede06`.

`0x003edc7c` (328 B) dispatches on `Event::getId()` of `[this+0x14]`:

- `0x11012007` (`0x003edda8`): calls `0x003ed654`, which walks the `+0x100` prepare container
  (`0x003ed3b6`/`0x003ed3ee`/`0x003ed40c`/`0x003ed348`/`0x003ed3ce`) and calls `0x003ed600` on each
  record key.
- `0x1100400b` (`0x003eddac`) with parameter `0x1a`/type 5 absent: when the `.bss` counter
  `0x013ef0b4` is non-zero it decrements it, calls `0x003e6024` and adds parameter `0x1a` = 1
  (`operator new(0x14)` + `0x00345638` + `Event::addParameter` `0x000feb0c`) - the model-ready
  release E8501 named.
- `0x11014001` (`0x003eddb0`) with parameter `0x1d`/type 1 present and `0x003490e6` equal to 1
  (`0x003edcda..0x003edcf4`): calls the 104-byte helper `0x003ec240`, which reads `this+0xec`,
  bails when it is zero or when `SvcCautionIF::IsCautionInvalid()` (`0x000fe61c`) is non-zero, calls
  `0x003ff168(this+0xe6, this+0xe8)`, rewrites the id with `0x003ebc34`, builds `Event(id,4,0)`
  (`0x000fce20`) and pushes it with `View::pushEvent` (`0x000fcbf8`), then clears `this+0xec`; the
  export `ViewBase::attachCautionCloseEvent` `0x003ec2a8` is the next body, not this helper.
- any id with `(id & 0xff000000) == 0x12000000` or `(id & 0xff00f000) == 0x17007000`
  (`0x003edcfe..0x003edd12`, masks `0xff00f000`/`0x17007000` at `0x003eddb4`/`0x003eddb8`) that is
  not excluded (see `IsEventNameExcluded` below): `0x003dd260` builds the local container from the
  event, `0x004094f8(this+0xf0, event, container)` decides whether the `UpdateInfoFilter` matches,
  and for each registered record (`0x003ed7a2`/`0x003ed7ac` begin/end, `0x003ed360` node payload,
  `0x003ed350`/`0x003ed36a` increment) the code builds `Event(record->key, 4, 0)`
  (`0x000fce20`) and pushes it with `View::pushEvent` (`0x000fcbf8`); the container is destroyed at
  `0x003dd688`.
- always at the end: `0x003cad00(this+0x28, Event::getId())` feeds the `EventFilter` subobject.

`IsEventNameExcluded` `0x003ed9fe` (slot `+0x48`) returns false for any id whose top byte is not
`0x12` (`0x003eda0e..0x003eda18`), for an id that differs from `0x003ed31a(this)` and when parameter
`0x19`/type 7 is absent; otherwise it returns whether `0x003ed9d2(parameter value, 0x003ed324(this))`
is non-zero (`0x003eda24..0x003eda50`).

`View::GetEventDispatchMode` (slot `+0x44`, `0x00840d40`) is a 2-instruction `return 0`; the base
class dispatches in mode 0.

## 5. func-event transform chain

- `isNeedTransformToFuncEvent()` `0x003ebb80` = `mode = this->vfn[0xc4]()` then the InputService helper
  `0x003d01d0(mode)`, which resolves `S` (section 6) and calls `S->vfn[0x54](S, mode)`.
- `transformToFuncEvent(ulong id, ParamList& ctx)` `0x003ebb94`: `mode = this->vfn[0xc4]()`, then
  `0x003d0334(id, mode, &ctx)`, which calls `S->vfn[0x58](S, id, mode, &ctx)`.
- `transformToFuncEvent(ulong id)` `0x003ebbb2`: `mode = this->vfn[0xc4]()`, then `0x003d037c(id, mode)`,
  which builds a temporary `ParamList(0)` (`0x001022c4`, dtor `0x00101c0c`, cleanup
  `0x003d03d2`/`0x000fee50`) and calls the same `S->vfn[0x58](S, id, mode, &tmp)`.
  Both return the literal `0x11012004` when the guard `0x003d02b8` reports non-zero (the `.bss`
  `0x013eeec4`/`0x013eee98` lock/trace state).
- `transformByTriggerTable(ulong id)` `0x003ebc50`: `View::getTriggerTable()` (`0x000fe6d8`); when
  it is null, returns the literal `0x11082005`; otherwise mode = `this->vfn[0xc4]()`,
  `0x003d0174(id, mode)` looks the id up in the trigger table at `.bss 0x013eed3c` (enabled byte),
  `0x013eedc4` (entry count) and `0x013eee60` (array of `{count, pairs{int id, int value}}`), then
  `triggerTable(value)` and `0x003ebc34(View::getView(), value)`.
- `transformByTriggerTableForFuncEvent(ulong id)` `0x003ebc98`: the same without the mode step
  (`triggerTable(id)` then `0x003ebc34`), also `0x11082005` when no table.
- `0x003ebc34..0x003ebc50` rewrites a view-local id: an id `< 0x1000` becomes
  `0x13000000 | (view << 12) | id` (E8529).

## 6. The `InputService` event-status object `S`

Four bodies resolve the same chain: `P = *(void**)&InputService::m_pMyInstance` (GOT slot at
`0x003d5528`), `W = *(void**)(P+8)`, `Q = *(void**)(W+0x10)`, `S = *(void**)(Q+4)` through the
one-word getter `0x003fd9d4`. `S` is used only through three virtual slots:

| Slot | Used by | Contract |
| ---: | --- | --- |
| `+0x54` | `0x003d01d0` (predicate) | `int isNeedTransform(mode)` |
| `+0x58` | `0x003d0334`, `0x003d037c` (transforms) | `code transform(id, mode, ParamList*)` |
| `+0x5c` | `0x003d545c` (status query, section 7.3) | `int fill(ctx_out, id, mode)` |

The 2-argument `getInputEventStatus` computes the mode through `0x003f2aec`, which takes the global
container at `.bss 0x013ef0c0` (`*(0x013ef0c0)`) and walks it backwards (`0x008447b4`: count at `[obj]`, entries of `0x10` bytes at
`[obj+0x24]`, `+4` non-null selects) returning the last selected entry's `vfn[0x60]()`; it returns 0
for an empty stack. `InputService::getCurrentDualFuncMode()` `0x003d0240` is the same 12-byte tail
into `0x003f2aec`.

## 7. The three exports

### 7.1 `InputService::UpdateInputTable()` `0x003d3930` (12 B)

`push {r7,lr}; add r7,sp,0; pop.w {r7,lr}; b.w 0x003d3784` - a pure tail branch, no arguments, no
return value written (`r0` is whatever `0x003d3784` leaves). `0x003d3784` (428 B) rebuilds the
`InputService` -> `InfraInput` registration table:

- `r8 = &0x013eed54` (installed count), `[r7+8] = *r8`; `r6 = &0x013eed14` (installed array),
  `[r7+0xc] = *r6`; `[r7+4] = *(0x013eed1c)` (source array); `fp = &0x013eedf0` (source count).
- `operator new[](0x14 * n)` (`0x00102a5c`) with `n = *0x013eedf0`; the n records are zeroed by
  `0x003ceef4` (`+0,+4,+8` words, `+0xc,+0xd,+0xe` bytes, `+0x10` word); `*0x013eed14 = new`,
  `*0x013eed54 = 0`.
- for each source record `i` (`0x003d37e8`): if its `+0x10` word is non-zero the word is called and a
  zero result skips the record; otherwise (or on a non-zero result) the record is appended at
  `0x003d38e2` with the field remap `new+4 <- src+0`, `new+8 <- src+8`, `new+0xe <- src+0xc`,
  `new+0x10 <- src+4`; `new+0` and the latches `+0xc/+0xd` stay 0.
- the old installed array (`[r7+0xc]`, `[r7+8]` records) is matched against the new one with
  `0x003cef0a`, which compares `+4`, `+8`, `+0x10` and the byte `+0xe`; a match copies the old
  20 bytes over the new record, carrying the `+0xc/+0xd` registration latches. Old records with no
  match are unregistered with `r0 = *(0x013eee44)` (the `InfraInput` singleton):
  `InfraInput::RmEventKeyList` (PLT `0x000fe8d4`) takes `r1,r2,r3` from the record
  (`ldm r4,{r1,r2,r3}` = `+0,+4,+8`), and when `+0xc` is set `InfraInput::RmCallback`
  (PLT `0x001034b0`) takes `r1 = record+0`.
- the old array is freed with `operator delete[]` (`0x00100b74`) and the build proceeds over the new
  records (`0x003d3890`): when `+0xc` is 0, `InfraInput::SetCallback(*(0x013eee44), &record,
  record+0x10)` (PLT `0x000fea1c`) and its result is latched in `+0xc`; when `+0xc` is set and
  `+0xd` is 0, `InfraInput::SetEventKeyList(*(0x013eee44), record+0, record+4, record+8)`
  (PLT `0x00104408`, `ldm r4,{r1,r2,r3}` = `+0,+4,+8`) with the result latched in `+0xd`.
- it ends by tail-branching into `0x003d36f4`, which, when the byte `*0x013eed58` is set and the
  calling thread equals `*(0x013eed5c)` (`osal_thread_id` `0x001004b8`), initialises the container at
  `.bss 0x013eee48` (`0x003cb1c6` -> `0x003cb18c`), zeroes `*0x013eee88`, then walks the `std::map`
  at `.bss 0x013eedc8`
  (the same status cache as 7.3: `0x003d07a4`/`0x003d07c6`/`0x003d0454`/`0x003d0464`/`0x003d046e`),
  deletes every value (`ParamList::~ParamList` `0x00101c0c` + `operator delete` `0x000fef74`) and
  clears the map (`0x003d36e6` -> `0x003d36ac`). An input-table change therefore drops the memoized
  event-status lists.
- globals: `0x013eed14` (installed array), `0x013eed54` (installed count), `0x013eed1c` (source
  array), `0x013eedf0` (source count), `0x013eee44` (`InfraInput` singleton pointer, also used by
  `SetKeyRepeat`/`SetKeyRepeatReset`), `0x013eed58`/`0x013eee48`/`0x013eee88` (notify state) and
  `0x013eedc8` (status cache).
- callers: none in `libObj.so` (no branch, PLT site or relocated word); the sibling `0x003d393c`
  (called from `0x003d39e8`) tears the same tables down and the framework outside calls the export.

### 7.2 `InputService::getInputEventStatus(ParamList*, ParamList const*)` `0x003d56bc` (26 B)

`r4 = out`, `r5 = in`; `bl 0x003f2aec` -> mode; then `r2 = mode`, `r0 = out`, `r1 = in`, and
`b.w 0x001032f4` - Thumb stub of the `.rel.plt` slot `2099` (`rel` `0x000fbd30`, GOT `0x0136c3f8`,
`R_ARM_JUMP_SLOT` to `0x003d545d`)
for `_ZN12InputService19getInputEventStatusEP9ParamListPKS0_i` whose definition is `0x003d545d`. So the
overload is `getInputEventStatus(out, in, getCurrentDualFuncMode())` and the call is preemptible (it
goes through the library's own PLT, not a direct branch). No other `libObj.so` code calls either
address; the two exports are the public entry points of the external framework.

### 7.3 `InputService::getInputEventStatus(ParamList*, ParamList const*, int)` `0x003d545c` (608 B)

Inputs: `r8 = ParamList* out`, `r6 = ParamList const* in`, `sb = int mode` (the third argument is the
generation/mode). Literal pool: `0x17005003` at `0x003d56a4`, `0x17005008` at `0x003d56a8`.

1. `key = 0x3490ee(in, 0x17005003)`; `keyValue = 0x3490e6(key)` (reads the `ParamBase` value at
   `+0x10`; `0x3490ee` is `ParamList::get(const unsigned long, unsigned long)` through the PLT
   `0x0010460c`, symbol `_ZNK9ParamList3getEmm`, definition `0x00841ea5`).
2. Memo lookup: the cache is the `std::map` at `.bss 0x013eedc8` and the generation word is `.data
   0x01381788` (initial file word `0xffffffff`). If `*0x01381788 == mode`, `0x003d0e5a(map,
   &keyValue)` finds the entry; if found, `ParamList::operator=(out, entry->list)`
   (`0x008413fc`) and **return 1**.
3. Otherwise the cache is dropped: every node's `+4` `ParamList*` is destroyed
   (`0x00101c0c` + `0x000fef74`) through `0x003d07a4`/`0x003d07c6`/`0x003d0454`/`0x003d0464`/
   `0x003d046e`, the map is cleared (`0x003d36e6` -> `0x003d36ac`) and `*0x01381788 = mode`.
4. If the query list had no key, `r0 = 0` and the function jumps to the cache write (7).
5. `S = 0x3fd9d4(*(void**)(*(void**)(m_pMyInstance+8) + 0x10))` (section 6); a local container is
   built by `0x003cabb8` (iterated with `std::_Rb_tree_increment` `0x000fd364` inside `0x003d048c`);
   `S->vfn[0x5c](S, &local, keyValue, mode)`.
   - result 0: `result = 0x003d50b8(out, in)` and go to (7). `0x003d50b8` (932 B) returns 0 when the
     query list lacks `0x17005003` (`0x003d50ea`), defaults `0x1700500c` to 2 and otherwise rebuilds
     the caller list from `PrmNumber` wrappers (`0x00345604`) with `ParamList::add` (`0x00101940`).
   - result non-zero: iterate the local map (`0x003d081c` begin, `0x003cab12` end, `0x003ca990`
     compare, `0x003d0482` payload, `0x003d048c` increment) and, per entry key `k`:
     `A = ParamList(0)`, `B = ParamList(0)`, `B.add(0x17005003, PrmNumber(k))`, `0x003d50b8(A, B)`;
     skip when that returns 0, when `A` has no `0x17005008`, or when the accepted status is 2,
     when `s` equals the accepted status, 5 with accepted != 1, or 6 with accepted != 0; accept when
     `s` is 1 or 2, when `s == 5` and the accepted status is 1, or `s == 6` and the accepted status
     is 0:
     `ParamList::operator=(out, A)` and accepted = `s`. The function returns 1 when a candidate was
     accepted, else 0.
6. (not reached on a cache hit)
7. Cache write: a heap copy of `out` is made with `operator new(0x14)` (`0x000fd974`) +
   `ParamList::ParamList(ParamList const&)` (`0x00841294`), keyed by `keyValue` through `0x003d04a0`/
   `0x003d04ae` and inserted into the map `0x013eedc8` by `0x003d436c` -> `0x003d426e`. Then
   `0x003cb018` destroys the local map and the function returns the result of (5).

Landing pads `0x003d567c..0x003d56a0` destroy the two temporary `ParamList`s (`0x00101c0c`), the local
map (`0x003cb018`) and free the heap copy before `__cxa_end_cleanup` (`0x000fee50`).

## 8. InputService callback/timer dispatch and widget lifecycle (linked, not re-graded)

- `pushFilterEvent(Event*)` `0x003d1678` (124 B): takes the lock at `[this+0xc]`
  (`osal_wai_sem_tmo` `0x00102a94`, `0x003d0bcc`), hands the event to the function pointer
  `*0x013eed70` when it is set, else to `0x003d1562`; when `0x003d04e0(lock)` is non-zero it
  returns through `0x003e7768(this)` and `osal_sig_sem` (`0x001039a0`), otherwise it pushes the
  assembled event with `0x003d093a` -> `0x003e775a` (`UtilityBase::pushEvent`) and releases with
  `0x003d0bfa`.
- `startTimer_MSS_UI` `0x003cfe50` (284 B) / `stopTimer_MSS_UI` `0x003cfcfc` (204 B): the
  `.bss 0x01381774` refcount opens/closes the two timer objects at `.bss 0x013eedf4`/`0x013eedf8`
  (`0x003ceb8c`/`0x003cebcc`), the 1000 ms period and the generation word `0x013eee90`
  (increment, `-1 -> 0`), with the clear of `0x013eee1c`/`0x013eee28` in the stop path (E8511).
- `forceReleaseTp()` `0x003d01fc` returns `0x3f6cd0()` unconditionally; the 68-byte row also holds
  the timeout helper `0x003d0208` (returns `*(u8*)0x013eee64 * 10000` when `*(u8*)0x01381784 == 0`,
  else 0), which the brief grouped under `forceReleaseTp`.
- Widget lifecycle (E8520): `LayoutableWidgetBase` installs vptr `0x01340370` (vtable group
  `0x01340368`, `EventFilter` at `+0x160`, `UpdateInfoFilter` at `+0x164`, map `+0x188`, list
  `+0x1a0`), `ux::wgtsys::Widget` installs vptr `0x0134a1a8` (group `0x0134a1a0`) with two
  `ux::gfxeng::Node` subobjects at `+0x30`/`+0xb0`; the destroy order is the reverse of the
  construction order in both classes (E8520 sections 3-4).

## 9. Grade, counts, open questions

- `ux-viewbase-abi`: `LOCATED -> DECOMPILED` with E8537. The vtable is recovered slot by slot, the
  six lifecycle bodies and their hook slots are read, the event ids of `Main`'s dispatcher are known,
  the func-event chain and the `S` interface are read, and the two InputService tables/caches are
  read to their last byte.
- The three exports: `LOCATED -> DECOMPILED`.
- **No function count changes**: this slice adds no ledger, moves no `functions` total and leaves
  `docs/libobj-map/linked-functions.jsonl` untouched (`located 213 / decompiled 75 / spec_ready 119`,
  total 407, unmapped 0). All four promotions are export/ABI items.
- **Not `SPEC_READY`**: no byte was executed here; there is no Unicorn receipt for the dispatch.
- Open: the framework that calls the six lifecycle slots in the order Constructor/Entry/Main/Action/
  Exit/Destructor is outside `libObj.so` (each body has only its vtable reference), so the order
  itself is not proven from this image; the concrete `S` class and the `InfraInput` argument roles of
  `RmEventKeyList`/`SetEventKeyList` (the three argument registers are recorded, their names are not)
  stay open; `0x003d50b8`'s non-zero return value is not identified; and the two `InfraInput`
  callback consumer libraries are outside the DT_NEEDED closure of E2746's provider set.
