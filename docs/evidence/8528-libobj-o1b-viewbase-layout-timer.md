# E8528 - libObj.so shard O1B: ViewBase layout, timer and info-event methods

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of fourteen exported Thumb-2
  methods of `ViewBase` in the FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF
  shared object, load base 0 (map addresses are virtual addresses; every ELF
  `st_value` below is odd, i.e. Thumb). No camera, USB, `/dev/mem`, SD, emulator
  or original-byte execution was performed.
- **Status:** fourteen export items are `LOCATED -> DECOMPILED`. Every body was
  read to its last byte, including its literal pool and landing pad, and the two
  large layout bodies were cross-checked with the project's `libobj.py decompile`
  reading aid (its C only as a reading aid, never cited alone). Nothing is
  `SPEC_READY`: no original byte was executed here.
- **Related:** E8520 (the `ViewBase` / `LayoutableWidgetBase` / `Widget` lifecycle
  of the same shard; it establishes the primary vtable base `0x0133cb48`, the
  address point `0x0133cb50`, the secondary `EventFilter` vtable `0x0133cc20`,
  the `+0x100` model-prepare container and the `0xfca88c1f` state words - this
  record confirms those and does not re-grade them); E8501 (the nine `ViewBase`
  model-bridge exports; its `+0x7c` manager field and `+0x100` records are not
  touched by any of these fourteen); E8503 (the `HighlightManager` layer record
  that names the same `0x0d5abf77` / `0x35cc4d2e` sentinels); E2745
  (`internal-leaf-functions.jsonl`, the `SPEC_READY` contracts of the helpers
  0x3ebc34 / 0x3ebd18 / 0x3ebd9c / 0x3ebdbe / 0x37d5b0 used here); E2743
  (`leaf-functions.jsonl`, `ViewBase::clearLayouts` 0x003ec5c4).

## 1. Input and exact extents

| Item (shard O1B export) | Address | ELF `st_size` | Bytes read (code, landing pad, literals) |
| --- | --- | ---: | --- |
| `_ZN8ViewBase26onGetLayoutInfoAtCloseViewEPiS0_P10LayoutInfoPP23AbstractAnimationHandle` | `0x003ebdc8` | 244 | `0x003ebdc8..0x003ebea4` code, `0x003ebea6..0x003ebeb0` landing pad, `0x003ebeb2` nop, literals `0x003ebeb4..0x003ebeb8` |
| `_ZN8ViewBase18getViewBootElementEv` | `0x003ebfe6` | 70 | `0x003ebfe6..0x003ec02a` code, `0x003ec02a..0x003ec02c` (last `pop.w` ends at `0x003ec02c`) |
| `_ZN8ViewBase11ConstructorEPi` | `0x003ec098` | 48 | `0x003ec098..0x003ec0c8` (unconditional tail branch at `0x003ec0c4`); the index row is 108 B and also holds the separate unnamed body `0x003ec0c8..0x003ec104` |
| `_ZN8ViewBase10DestructorEv` | `0x003ec104` | 24 | `0x003ec104..0x003ec11c` (tail branch to the unnamed `0x003ec0c8`) |
| `_ZN8ViewBase9getWidgetEj` | `0x003ec398` | 72 | `0x003ec398..0x003ec3dc` code, literal `0x003ec3dc` |
| `_ZN8ViewBase13timerScheduleEP10TimerEventmj` | `0x003ec448` | 72 | `0x003ec448..0x003ec484` code, `0x003ec486..0x003ec48e` landing pad |
| `_ZN8ViewBase22timerScheduleRepeatingEP10TimerEventmj` | `0x003ec490` | 72 | `0x003ec490..0x003ec4cc` code, `0x003ec4ce..0x003ec4d6` landing pad |
| `_ZN8ViewBase11timerCancelEP10TimerEvent` | `0x003ec4d8` | 14 | `0x003ec4d8..0x003ec4e6` |
| `_ZN8ViewBase25onGetLayoutInfoAtOpenViewEPiS0_P10LayoutInfoPP23AbstractAnimationHandle` | `0x003ec67c` | 312 | `0x003ec67c..0x003ec792` code, `0x003ec794..0x003ec7a8` landing pad, `0x003ec7aa` nop, literals `0x003ec7ac..0x003ec7b0` |
| `_ZN8ViewBase12layoutChangeEv` | `0x003ecf44` | 260 | `0x003ecf44..0x003ed042` code, `0x003ed042` nop, literal `0x003ed044` |
| `_ZN8ViewBase15AttachInfoEventEPKcmim` | `0x003ed25e` | 52 | `0x003ed25e..0x003ed292` |
| `_ZN8ViewBase15DetachInfoEventEPKcmim` | `0x003ed292` | 52 | `0x003ed292..0x003ed2c6`; the index row is 136 B and also holds the separate unnamed bodies `0x003ed2c6` and `0x003ed2f0` |
| `_ZN8ViewBase15setNoBatchEventEPKcmi` | `0x003ed32e` | 26 | `0x003ed32e..0x003ed348` |
| `_ZN8ViewBase15onLayoutChangedEN3AFW18ChangeLayoutStatusE` | `0x003ed510` | 44 | `0x003ed510..0x003ed53c` |

The `functions` block of the shard is not touched: these are `.dynsym` export
items, `functions.total` stays 407 and `functions.unmapped` stays 0. A new
per-address ledger is added for the fourteen promotions
(`docs/libobj-map/O1B-viewbase-layout-timer.jsonl`), but no function count moves.

## 2. Vtable slots confirmed

The `ViewBase` primary vtable is the `R_ARM_RELATIVE`/`R_ARM_ABS32` data table
based at `0x0133cb48`, address point `0x0133cb50` (E8520). The `.data.rel.ro`
file offset is `vaddr - 0x8000` from `0x012fd6c0` on; file words are mixed:
exported slots are `R_ARM_ABS32` with the symbol value (so `+1` is Thumb) and
non-exported slots are zero in the file with the Thumb pointer in the
`R_ARM_RELATIVE` addend. Every `ABS32` value below is the executable's odd
`.dynsym` `st_value`: bit 0 is the Thumb bit and is already set (e.g.
`0x003ec2c7`), the loader stores exactly that word in the slot, and `BLX`/`BX`
clears bit 0 when control is transferred to the halfword-aligned body. Every
`RELATIVE` addend is likewise the odd Thumb address stored by the loader.

| Slot | Word address | Relocation / value | Target |
| --- | --- | --- | --- |
| `+0x00` | `0x0133cb50` | ABS32 `0x003ebfbf` | `ViewBase::Entry()` |
| `+0x04` | `0x0133cb54` | ABS32 `0x003ebef3` | `ViewBase::Exit()` |
| `+0x08` | `0x0133cb58` | ABS32 `0x003eddc5` | `ViewBase::Main(int*, int*)` |
| `+0x0c` | `0x0133cb5c` | ABS32 `0x003ec099` | `ViewBase::Constructor(int*)` |
| `+0x10` | `0x0133cb60` | ABS32 `0x003ec105` | `ViewBase::Destructor()` |
| `+0x14` | `0x0133cb64` | ABS32 `0x003ebf69` | `ViewBase::Action(int)` |
| `+0x18` | `0x0133cb68` | ABS32 `0x003ee463` | `ViewBase::Completed()` |
| `+0x1c` | `0x0133cb6c` | RELATIVE `0x00348afd` | unnamed |
| `+0x20` | `0x0133cb70` | RELATIVE `0x003edab5` | `D1`, body `0x003edab4` (E8520) |
| `+0x24` | `0x0133cb74` | RELATIVE `0x003edb91` | `D0`, body `0x003edb90` (E8520) |
| `+0x28` | `0x0133cb78` | ABS32 `0x003ec2c7` | `ViewBase::onLoad()` |
| `+0x2c` | `0x0133cb7c` | ABS32 `0x003ebb09` | `ViewBase::onUnload()` |
| `+0x30` | `0x0133cb80` | ABS32 `0x003ebbcf` | `ViewBase::setConfig(AppConfigIF*)` |
| `+0x34` | `0x0133cb84` | ABS32 `__cxa_pure_virtual` | - |
| `+0x38` | `0x0133cb88` | ABS32 `0x003ed511` | `ViewBase::onLayoutChanged(AFW::ChangeLayoutStatus)` |
| `+0x3c` | `0x0133cb8c` | ABS32 `0x003ec67d` | `ViewBase::onGetLayoutInfoAtOpenView(...)` |
| `+0x40` | `0x0133cb90` | ABS32 `0x003ebdc9` | `ViewBase::onGetLayoutInfoAtCloseView(...)` |
| `+0x70` | `0x0133cbc0` | RELATIVE `0x003ebb4d` | body `0x003ebb4c` (resets the layout-state words) |
| `+0x74` | `0x0133cbc4` | ABS32 `0x003ecf45` | `ViewBase::layoutChange()` |
| `+0x84` | `0x0133cbd4` | RELATIVE `0x003ebac5` | stub returning 0 |
| `+0x9c` | `0x0133cbec` | RELATIVE `0x003ebacd` | stub returning 0 |
| `+0xa4` | `0x0133cbf4` | RELATIVE `0x003ebad3` | stub returning 0 |
| `+0xac` | `0x0133cbfc` | RELATIVE `0x003ebadb` | stub returning 0 |
| `+0xc0` | `0x0133cc10` | ABS32 `0x003ebaf9` | `ViewBase::UserGetBootFailCautionId()` |
| `+0xc4` | `0x0133cc14` | RELATIVE `0x003ebae3` | stub returning 0 |

Slots `+0x6c`, `+0x78`, `+0x7c`, `+0x80`, `+0x88`, `+0x8c`, `+0x90`, `+0x94`,
`+0x98`, `+0xa0`, `+0xa8`, `+0xb0`, `+0xb4`, `+0xb8`, `+0xbc` are
`__cxa_pure_virtual` in this base vtable; the bodies here call them as hooks and
the concrete overrides live in derived views. The secondary vtable is based at
`0x0133cc18` (offset-to-top `0xffffffd8`), RTTI `0x0133cc1c` -> `0x0133cc28`
`_ZTI8ViewBase`, and its two slots are `0x0133cc20 = 0x003edb89` (`D1` thunk
`sub.w r0,r0,#0x28; b.w 0x003edab4`) and `0x0133cc24 = 0x003edba5` (`D0` thunk
`sub.w r0,r0,#0x28; b.w 0x003edb90`).

The brief's hints for two slots are corrected: `onLayoutChanged` is
`0x0133cb88` (not `0x0133cb34`, which is inside a different table) and
`layoutChange` is `0x0133cbc4` (not `0x0133cb50`, which is the address point of
slot `+0x00`).

**Index-extent corrections (two rows merge more than the export).**
`0x003ec098` is 48 B (`..0x003ec0c8`) in `.dynsym`, but the function index row is
108 B (`0x003ec098..0x003ec104`) and merges the separate unnamed body
`0x003ec0c8..0x003ec104` (the caution-handle unregister half, section 4).
`0x003ed292` is 52 B (`..0x003ed2c6`), but its index row is 136 B
(`0x003ed292..0x003ed31a`) and merges two separate unnamed bodies at
`0x003ed2c6` (42 B, `0x003ed2c6..0x003ed2f0`) and `0x003ed2f0` (42 B,
`0x003ed2f0..0x003ed31a`); 52 + 42 + 42 = the 136 B row. They are pre-resolved
Attach and Detach variants (section 9). Neither merged body is promoted here.

## 3. `ViewBase::onGetLayoutInfoAtCloseView` - `0x003ebdc8`

Full body `0x003ebdc8..0x003ebea4`, landing pad `0x003ebea6`, literal pool
`0x003ebeb4 = 0xfca88c1f`, `0x003ebeb8 = 0x35cc4d2e`.

```
0x003ebdce  r7 = sp+8; sp frame 0x30
0x003ebddc  sl = [r7,#0x48]        ; 5th argument = AbstractAnimationHandle** (six entries)
0x003ebde0  bl 0x413af6            ; construct the container object at r7+0x1c (calls 0x413ae8, 0x413948)
0x003ebdea..0x003ebdf4  six words [r7+4..r7+0x18] = 0xfca88c1f   ; 6 x int
0x003ebdf6  ContainerHelper::Clear(r7+0x1c)                       ; container at LayoutInfo+0x18
0x003ebe02  r3 = [vptr+0x78]; blx r3(this, arg1, arg2)             ; hook, returns r6
0x003ebe08  r0 = 0x3ebd58(this)    ; returns [this+0xd8] (ctor initialises it to -10)
0x003ebe10  [sp] = r7+0x1c         ; 5th argument = &container
0x003ebe18  r5 = [vptr+0x80]
0x003ebe22  blx r5(this, r6, [this+0xd8], r7+4, r7+0x1c)          ; hook, 6-int out + container
0x003ebe24..0x003ebe92  loop i = 0,4,..,0x14 (six entries):
   0x003ebe32  0x3ebd18(&LayoutInfo[i], [this+0x74], [this+0x78], layoutId)  ; see below
   0x003ebe36  if [this+0x80+i] == 0x35cc4d2e -> next
   0x003ebe44  [sp] = local[i]
   0x003ebe4a  r1,r2,r3 = *(LayoutInfo*)r8
   0x003ebe52  0x3ebd9c(handle[i], r1, r2, r3, local[i])           ; set handle +4/+8/+0xc/+0x10
   0x003ebe5c  0x3dbe1c(handle[i], 1)                              ; handle+0x1c = 1
   0x003ebe66  if local[i] == 0x35cc4d2e -> next
   0x003ebe6e  0x3f7038(handle[i])                                 ; lazily create handle+0x20
   0x003ebe76  r0 = 0x3ebdbe(handle[i])                            ; = [handle+0x20]
   0x003ebe7a  r1 = [LayoutInfo+8]; r2 = r0; r0 = r7+0x1c; bl 0x413a5c(container, r1, r2)
0x003ebe98  0x413c02(container)    ; destroy container
0x003ebea6  landing pad: destroy container, __cxa_end_cleanup
```

Precisely, the first call in each iteration is `0x3ebd18(r8, [this+0x74],
[this+0x78], [this+0x80+i])`, which writes the caller's 12-byte `LayoutInfo`
record for entry `i` as `{ [this+0x74], [this+0x78], [this+0x80+i] }`;
`r8` advances by `0xc` each iteration (`0x003ebe8e`) and `r6`/`r5` by 4. The
loop therefore consumes the six layout ids at `this+0x80..+0x97` and the six
`AbstractAnimationHandle*` at `sl[0..5]`. `0x3ebd18` is the E2745 `SPEC_READY`
3-word setter; `0x3ebd9c` is the E2745 5-argument setter that writes
`[handle+4]=r1`, `[handle+8]=r2`, `[handle+0xc]=r3`, `[handle+0x10]=[sp]`;
`0x3ebdbe` is the `[handle+0x20]` getter. `0x413af6` constructs the container
object at `r7+0x1c` (`0x413ae8`, `0x413948`), `0x413a5c(container, key, list)`
walks the container entries and, for each entry whose word 0 equals `key`, calls
`0x413a2e(list, entry[1])` (returning 1 when at least one matched), and
`0x413c02` is the container destructor (`ContainerHelper::Clear` + `0x413bf4`).

The `LayoutInfo` record is 12 bytes; the six-record caller array addressed by
argument 3 is overwritten with this object's current fields. The sixth
`this+0x80` word is at `+0x94`, so the six-record array ends at `+0x98`.

## 4. `ViewBase::Constructor(int*)` - `0x003ec098`, `Destructor()` - `0x003ec104`

`Constructor(int* arg)`:

```
0x003ec0a0  bl 0x3ec056           ; [this+0xe4]=1, then unregister the two u16 handles (below)
0x003ec0a4  r3 = [vptr+0xb4]; blx r3(this, arg)   ; virtual constructor hook (pure in ViewBase)
0x003ec0b0  r0 = View::getView()
0x003ec0b6  r1 = r0 << 12; r1 += 0x13000000
0x003ec0b8  r0 = this+0x28        ; the EventFilter base subobject
0x003ec0c4  b.w 0x3cb828(r0=this+0x28, r1)
```

`0x3cb828` loads mask `0xfffff000` (literal `0x003cb838`) and calls `0x3cb7d2`
when `value & 0x00000fff == 0`; with `value = viewId<<12 + 0x13000000` that test
is always true, so `0x3cb7d2(this+0x28, value)` runs and stores through the
EventFilter (`0x3ca9ca`/`0x3ca9d4`). `View::getView()` is the PLT slot
`0x0136aa80` -> body `0x00840d8c` = `return [View+0x18]` (the view id). So the
constructor registers the packed `(viewId<<12)|0x13000000` key on the
`EventFilter` subobject at `+0x28`.

The private helper `0x003ec056` (66 B, called only from this constructor) sets
`[this+0xe4] = 1`; if `[this+0xe6] != 0xffff` it calls
`[vptr+0x6c](this)` and `0x3ff058(storedValue, hookResult)`; if `[this+0xe8] != 0` it
calls `[vptr+0x6c](this)` and `0x3ff07c(storedValue, hookResult)`. `0x3ff058`
and `0x3ff07c` are 36-byte wrappers on the `.bss` pointer `0x013ef1e0` that call
virtual slots `+0x08` and `+0x0c` of `*(0x013ef1e0)` with `(value,
hookResult)` (the same `SvcCaution` singleton E8514 records for slots `+0x28` /
`+0x2c`). `ViewBase::setCautionMode` `0x003ec11c` and the sibling
`0x003ec142` write `[this+0xe6]`/`[this+0xe8]` and use the same two wrappers.

`Destructor()`:

```
0x003ec10a  r3 = [vptr+0xb8]; blx r3(this)   ; virtual destructor hook (pure in ViewBase)
0x003ec118  b.w 0x3ec0c8
```

The unnamed body `0x3ec0c8..0x3ec104` is the tail the destructor branches to:
if `[this+0xe6] != 0xffff`, `[vptr+0x6c](this)` then
`0x3ff058(0xffff, hookResult)`; if `[this+0xe8] != 0`, `[vptr+0x6c](this)` then
`0x3ff07c(0, hookResult)`. It does not clear `[this+0xe4]` and it passes the
constants `0xffff` / `0` rather than the stored u16 values; the register-side
`0x3ec056` passes the stored `[this+0xe8]` value for the second handle. This
helper is reached only by the Destructor's backwards `b.w` (the index row merge
is described in section 2).

## 5. `ViewBase::getWidget(unsigned int)` - `0x003ec398`

```
0x003ec3a6  sb = this+0x18; r5 = this; r4 = 0
loop:
0x003ec3ac  r1 = [r5+0x80]
0x003ec3b0  r3 = 0x35cc4d2e (literal 0x003ec3dc)
0x003ec3b4  if r1 == 0x35cc4d2e: return r4      ; stops at the first invalid slot
0x003ec3b6  r2 = requested widget id (arg1)
0x003ec3ba  r3 = &stack error code
0x003ec3bc  blx 0x100794  ; ux::wgtlay::WidgetLayouter::getWidget([this+0x74], r1, r2, r3)
0x003ec3c0  if result == 0: next
0x003ec3c2  if r4 != 0: return 0                ; two different widgets -> ambiguous
0x003ec3c4  r4 = result
next: r5 += 4; if r5 != this+0x18: loop
return r4
```

`0x100794` is the PLT stub whose `.rel.plt` slot `0x0136b640` binds
`_ZN2ux6wgtlay14WidgetLayouter9getWidgetEjjjRNS0_9ErrorCodeE` to the in-image
definition `0x005ca856`. The call reads the group id `[this+0x74]`, the layout
id `[this+0x80+i]`, the requested widget id and a stack `ErrorCode`. The function
therefore returns the single widget found under the six layout ids, 0 when none
matches and 0 as soon as a second match is found; it never reads past the first
`0x35cc4d2e` sentinel. `0x35cc4d2e` is the sentinel E8503 also records as the
invalid layout id.

## 6. Timers - `0x003ec448`, `0x003ec490`, `0x003ec4d8`

`timerSchedule(TimerEvent* t, unsigned long key, unsigned int delay)`:

```
0x003ec454  r0 = View::getView()
0x003ec458  r1 = key; bl 0x3ebc34                 ; event id: key, or view<<12|key|0x13000000
0x003ec460  r0 = 0x10; blx 0xfd974 operator new
0x003ec46e  Event::Event(ev, id, 4, 0)            ; PLT 0xfce20, type 4
0x003ec476  TimerEvent::set(t, ev)                ; PLT 0xfe2a8 -> body 0x00843350
0x003ec482  tail TimerEvent::schedule(t, delay)   ; PLT 0x100d84 -> body 0x00843384
0x003ec486  landing pad: operator delete(ev); __cxa_end_cleanup
```

`timerScheduleRepeating` is byte-for-byte the same shape and differs only in the
final tail call: `TimerEvent::scheduleRepeating` via PLT `0x1015a4` -> body
`0x008433d8`. Both allocate the Event with `operator new(0x10)` (PLT `0x000fd974`)
and construct it with `Event::Event(unsigned long, unsigned char, unsigned char)`
(id, 4, 0). The `TimerEvent` pointer is the first argument, the key the second and
the delay the third. `0x3ebc34` (E2745 `SPEC_READY`) packs the key:
`if (key & 0xfffff000) return key; else return (viewId<<12) + key + 0x13000000`.

`timerCancel(TimerEvent* t)` is `t = r1; tail TimerEvent::cancel(t)` (PLT
`0x000fd064` -> body `0x0084342c`); `this` is not used.

## 7. `ViewBase::layoutChange()` - `0x003ecf44`

Frame `push {r4,r5,r7,lr}` + `sub sp,#0xc8`, `r7 = sp+8`. Two 6-entry arrays of
12-byte `LayoutInfo` are initialised by `0x003ebd40` (which calls `0x003ebd24` ->
`0x003ebd18(rec, 0x0d5abf77, 0, 0x35cc4d2e)`, literals `0x003ebd38`/`0x003ebd3c`):
array `B` at `r7+0x00..0x47` and array `A` at `r7+0x48..0x8f`. Two 6-word int
arrays follow at `r7+0x90..0xa7` (`Q`) and `r7+0xa8..0xbf` (`P`).

```
0x003ecf70  0x37d5b0(this)                 ; r0 = [this+4] (View base 0x3fdc70 initialises it to -10)
0x003ecf78  0x3ebf10(this, [this+4])       ; see below
0x003ecf7c  if result != 0: skip the whole layout pass
0x003ecf82  r5 = View::beginLayoutChanging()     ; PLT 0xfe314
0x003ecf86  if r5 == -1: skip
0x003ecf96  0x3ec7ca(this, A, B)
0x003ecfa6  0x3ec828(this, P, A, B)        ; P[i] = 1-based index of A[i].word2 in B, else -1
0x003ecfb6  0x3ec828(this, Q, B, A)        ; Q[i] = 1-based index of B[i].word2 in A, else -1
0x003ecfba  if ((u32)[this+0xac] - 1) > 1:
0x003ecfca      0x3ec8c0(this, P)          ; 1 when P contains a decrease (not non-decreasing)
0x003ecfce      if result != 0:
0x003ecfd2          [this+0xac] = 1
0x003ecfd8          [this+0xb0] = 2
0x003ecfdc          [this+0xa0] = [this+0xa4] = 0xfca88c1f   ; literal 0x003ed044
0x003ecfe6  if ((u32)[this+0xac] - 1) < 2:
0x003ed01e      0x3ecc68(this, r5, A, B, P, Q)
0x003ed006  else 0x3ece4c(this, r5, A, B, P, Q)
0x003ed022  r1 = (result != 0) ? 2 : 3
0x003ed02e  View::endLayoutChanging(r1)    ; PLT 0x101728
0x003ed032  [vptr+0x70](this)              ; 0x3ebb4c: resets +0xa0/+0xa4 = 0xfca88c1f,
                                           ; +0xa8 = 0, +0xac = 0, +0xb0 = 2, clears +0xcc, +0xc4 = 0
```

`0x3ec7ca` clears the six ids at `this+0x80..+0x97` through
`ViewBase::clearLayouts` (six `0x35cc4d2e`), snapshots the old six ids into a
local `int[6]`, calls `0x3ec654` (clearLayouts + the `[vptr+0xbc]` reset through
`0x3ebd58`), and writes `A[i] = { [this+0x74], [this+0x78], [this+0x80+i] }` and
`B[i] = { [this+0x74], [this+0x78], snapshot[i] }`. `0x3ec8c0` returns 1 as soon
as a non-negative `P[i]` is smaller than the previous one (a decrease).
`0x3ecc68` (292 B) and `0x3ece4c` (248 B) are the two state-dependent layout
application helpers; their only callers are the two branches at
`0x003ed006`/`0x003ed01e` of this body.

`0x3ebf10(this, value)` is 40 B: `out` on the stack, calls
`[vptr+0xbc](this, value, &out)` and returns 1 iff `out == 0x0a80fc4b` (literal
`0x003ebf34`), else 0. The literal is recorded verbatim; its meaning is not
established by these bytes. The `[this+4]` passed in `r1` comes from the
E2745 `SPEC_READY` getter `0x37d5b0` = `[r0+4]`.

## 8. `ViewBase::onLayoutChanged(AFW::ChangeLayoutStatus)` - `0x003ed510`

```
0x003ed510  if status != 1: 0x3ed47c(this)
0x003ed520  r0 = [vptr+0x6c](this)               ; pure-in-ViewBase hook
0x003ed52a  0x3fae5c(r0, status)                 ; forwards (r0, status) to [.bss 0x013ef198]->
                                                 ;   0x3daa94 when non-null, else does nothing
0x003ed538  [vptr+0x98](this, status)            ; pure-in-ViewBase hook
```

`0x3ed47c` (148 B, only caller is this body) returns immediately when
`[this+0x74] == 0x0d5abf77` (literal `0x003ed500`), otherwise it walks the six
layout ids at `this+0x80..+0x97`, breaking at the first `0x35cc4d2e` (literal
`0x003ed504`), and for each calls
`ux::wgtlay::WidgetLayouter::getWidgetList([this+0x74], id, list)` (PLT
`0x001036e8`) over a stack `std::list` (breaking when it returns non-zero) and
then visits each node through its virtual slot `+0xb4` with `View::getView()` as
the argument; it starts with `0x003ce6a0`/`0x003ce6ac` and ends with
`0x003ce82c`. `0x3fae5c` (68 B)
loads the `.bss` pointer `0x013ef198`; when non-null it tail-calls
`0x003daa94(obj, slot6cResult, status)`, otherwise it returns without action
(the neighbouring getter `0x003fae38` returns the literal string `"invalid"`
`0x00f24bf7` in the null case).

## 9. Info events and no-batch event

All three take `(char const* name, unsigned long seed)` or
`(char const* name, unsigned long seed, int value)` and resolve the name with
`0x00402ec4(name, seed)` (the name -> id helper E8501 already records at this
address; it builds a `std::string`, calls the singleton factory `0x00402600`
and returns the id). `this+0xf0` is the `UpdateInfoFilter` subobject
(`_ZTI16UpdateInfoFilter`, E8520) whose member list is at `+0xf4`.

`AttachInfoEvent(name, seed, int value, unsigned long eventKey)`:

```
0x003ed26e  id = 0x402ec4(name, seed)
0x003ed276  eventId = 0x3ebc34(View::getView(), eventKey)
0x003ed28e  tail 0x409696(this+0xf0, id, value, eventId)
```

`0x409696` calls `0x409668` after storing a 12-byte record
`{ r1 = id, r2 at +0xc, r3 = eventId, then r2 = value }` in the order
`{id, eventId, value}`; `0x409668` is a `push_back` on the list at
`filter+4` (`this+0xf0`, list at `+0xf4`). So the record is
`{nameId, eventId, value}`.

`DetachInfoEvent(name, seed, int value, unsigned long eventKey)` is the mirror:
same id/eventId computation, then `tail 0x40938c(this+0xf0, id, value, eventId)`.
`0x40938c` (100 B) iterates `this+0xf4`, and erases each node whose three words
equal `(id, eventId, value)` (`cmp` at `0x004093aa`/`0x004093b2`/`0x004093b8`,
erase through `0x0040932c`); non-matching nodes are advanced with
`0x00409048`.

`setNoBatchEvent(name, seed, int value)`:

```
0x003ed33a  id = 0x402ec4(name, seed)
0x003ed33e  [this+0xe0] = value
0x003ed342  [this+0xdc] = id
```

No null checks, no virtual call.

The two unnamed bodies merged into the `DetachInfoEvent` index row are the
pre-resolved variants of the same operations: `0x003ed2c6..0x003ed2f0` calls
`0x3ebc34(View::getView(), r3)` and `tail 0x409696(this+0xf0, r1, r2, eventId)`
(Attach without `0x402ec4`), and `0x003ed2f0..0x003ed31a` is the same with
`tail 0x40938c` (Detach without `0x402ec4`).

## 10. `ViewBase::onGetLayoutInfoAtOpenView` - `0x003ec67c`

Full body `0x003ec67c..0x003ec792`, landing pad `0x003ec794` (destroys the
Event then the container), literal pool `0x003ec7ac = 0xfca88c1f`,
`0x003ec7b0 = 0x35cc4d2e`. It is the same six-entry pattern as the close variant
with three differences:

```
0x003ec690  r6 = [r7,#0x58]     ; 5th argument = AbstractAnimationHandle**
0x003ec692  build container at r7+0x28; six words r7+0..0x14 = 0xfca88c1f
0x003ec6b6  [vptr+0x78](this, arg1, arg2) -> r8
0x003ec6bc  [this+0xd8]
0x003ec6d2  [vptr+0x7c](this, r8, [this+0xd8], r7, r7+0x28)   ; different slot from Close
0x003ec6e0  sl = [vptr+0x84](this, r7+0x34)                    ; extra hook, 4-byte out
0x003ec6e6  0x3ec654(this)                                     ; clearLayouts + reset
loop i = 0..5 (0x003ec6ee..0x003ec780):
  ... same 0x3ebd18 / sentinel / 0x3ebd9c / 0x3dbe1c / 0x3f7038 / 0x3ebdbe / 0x413a5c chain ...
  0x003ec718  0x3dbe1c(handle[i], 0)                           ; 0 for open, 1 for close
  0x003ec73e  if sl != 0:
  0x003ec74a     eventId = 0x3ebc34(View::getView(), [r7+0x34])
  0x003ec75a     Event::Event(&event, eventId, 4, 0)           ; PLT 0xfce20
  0x003ec766     [handle[i]->vptr+0x20](handle[i], 3, &event)
  0x003ec770     Event::~Event(&event)                          ; PLT 0x103864
0x003ec782  0x413c02(container)
```

So the open path calls the `+0x7c` hook (close uses `+0x80`), additionally calls
`+0x84` into a 4-byte out, marks each valid `AbstractAnimationHandle` with the
value 0 instead of 1, and when the `+0x84` result is non-null sends one
`Event(type 4)` per valid layout through the handle's virtual slot `+0x20` with
selector 3. The event id is `0x3ebc34(viewId, [r7+0x34])` where `[r7+0x34]` is
the word written by the `+0x84` hook. The close path has no such event send.

## 11. `ViewBase::getViewBootElement()` - `0x003ebfe6`

```
0x003ebff2  p = Event::getParameter([this+0x14], 6, 1)   ; PLT 0x101d48 -> body 0x003cef88
0x003ebffa  if p == 0: return 0
0x003ebffe  viewId = View::getView()
0x003ec006  v = 0x3490e6(p)                              ; = [p+0x10]
0x003ec00c  if viewId != v: return 0
0x003ec014  p = Event::getParameter([this+0x14], 0x1a, 1)
0x003ec01a  if p == 0: return 0
0x003ec020  return 0x3490e6(p)                           ; = [p+0x10]
```

`[this+0x14]` is read as an `Event*` and passed to `Event::getParameter`;
`[this+0x18]` is the view id returned by `View::getView()` (`0x00840d8c`).
`Event::getParameter`
is the 14-byte body `0x003cef88` that loads `[event+0xc]` (the `ParamList`) and
tail-calls `ParamList::get(id, type)`. `0x3490e6` is the 8-byte body that returns
`[param+0x10]`. The method therefore returns parameter `0x1a` only when
parameter `6` exists, its value equals the current view id, and parameter `0x1a`
also exists; otherwise it returns 0.

## 12. Shared helpers (not map items here)

| Address | Shape |
| --- | --- |
| `0x003ebc34` | pack `(viewId<<12) + key + 0x13000000` when `key < 0x1000`, else `key` (E2745 `SPEC_READY`) |
| `0x003ebd18` | 3-word setter `[r0]=r1; [r0+4]=r2; [r0+8]=r3` (E2745 `SPEC_READY`) |
| `0x003ebd9c` | 5-argument setter `[r0+4]=r1; [r0+8]=r2; [r0+0xc]=r3; [r0+0x10]=[sp]` (E2745 `SPEC_READY`) |
| `0x003ebdbe` | getter `[r0+0x20]` (E2745 `SPEC_READY`) |
| `0x003ebd58` | getter `[r0+0xd8]`; companion setter `0x003ebd4e` |
| `0x003ec5c4` | `ViewBase::clearLayouts(unsigned int*)`: six words `0x35cc4d2e` (E2743) |
| `0x003ec654` | clearLayouts(`+0x80`) then `[vptr+0xbc](this, [this+0xd8], +0x80)` |
| `0x003ec7ca` | snapshot/rewrite of the six layout ids into two `LayoutInfo[6]` arrays |
| `0x003ec828` | 6-entry id -> 1-based index map (`-1` when absent or sentinel) |
| `0x003ec8c0` | 1 when a 6-int array contains a decrease, else 0 |
| `0x003ebf10` | calls `[vptr+0xbc](this, r1, &out)`, returns `out == 0x0a80fc4b` |
| `0x003ebb4c` | resets `+0xa0/+0xa4 = 0xfca88c1f`, `+0xa8 = 0`, `+0xac = 0`, `+0xb0 = 2`, clears `+0xcc`, `+0xc4 = 0` |
| `0x003ff058` / `0x003ff07c` | wrappers on `.bss 0x013ef1e0` calling its virtual slots `+0x08` / `+0x0c` |
| `0x00402ec4` | name -> id resolver used by Attach/Detach/setNoBatch (E8501) |
| `0x00409696` | append `{id, eventId, value}` to the list at `this+0xf4` (calls `0x00409668`) |
| `0x0040938c` | erase matching `{id, eventId, value}` from the list at `this+0xf4` |

## 13. Shard effect

`docs/libobj-map/shards/O1B_ux_viewbase_input.json`: the fourteen export entries
above move `LOCATED -> DECOMPILED` with `evidence: ["E8528"]`; no `vaddr`,
`size`, `symbol`, `cpp_class`, `functions` field or `abi_items` entry changes.
The shard `functions` block stays `total 407, unmapped 0, located 213,
decompiled 75, spec_ready 119` (these are exports, not function rows). The new
ledger `docs/libobj-map/O1B-viewbase-layout-timer.jsonl` has one row per address
(`state: DECOMPILED`, `evidence: ["E8528"]`) but no function count moves because
nothing leaves `UNMAPPED`. Nothing is `SPEC_READY`: no byte was executed.

## 14. Open questions

- `0x0a80fc4b` (the `layoutChange` early-out comparison value), `0xfca88c1f`
  (the six layout-state words), `0x0d5abf77` / `0x35cc4d2e` (the invalid ids)
  and `0x13000000` (the event-key base) are recorded verbatim; what consumes them
  is not established here.
- The six layout ids at `this+0x80..+0x97`, the group id at `+0x74` and the
  second id at `+0x78` are named only by their use as
  `WidgetLayouter::getWidget(groupId, layoutId, widgetId, ErrorCode*)` and as
  the three words of `LayoutInfo`; their semantic names stay open.
- The two `+0x70`/`+0x84` state helpers (`0x3ecc68` / `0x3ece4c`) are read only
  at their entry and call sites; their full state machine is outside this slice.
- The concrete overrides of the pure slots `+0x6c`, `+0x78`, `+0x7c`, `+0x80`,
  `+0x84`, `+0x98`, `+0xb4`, `+0xb8`, `+0xbc` are in derived-view translation
  units, not in this base class.
- The `UpdateInfoFilter` list semantics (`+0xf4`) beyond "append/erase a 12-byte
  `{nameId, eventId, value}` record" are not established.
