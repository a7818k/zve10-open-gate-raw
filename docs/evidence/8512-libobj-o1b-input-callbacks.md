# E8512 - libObj.so shard O1B: twelve `InputService` callback exports and `setPrevKeymode` decoded

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only decode of twelve exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses), every export `st_value` odd (Thumb).
  No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the twelve shard items are `LOCATED -> DECOMPILED`. Every body was read
  instruction by instruction to its last byte, including the 16-bit/32-bit literal pools that
  carry the `.got` offsets, and the helpers named below were read far enough to give the
  twelve contracts their meaning. Nothing is `SPEC_READY`: no byte was executed here.
- **Related:** E2749 (`linked-functions.jsonl` rows for these twelve, all `LOCATED` with the
  replay blocker recorded; `InputService::callback_tp_raw` `0x003cfc24` and the helpers
  `0x003cf828` / `0x003d00b8` were graded there and are reused here as context only);
  E8501 (the same shard's `ViewBase` bridge, the template for this tier); E2746 (PLT/GOT
  table of this image); E2742 (`[INPUTSERVICE]` / `[INFRAINPUT]` tag xrefs).

## 1. Input

Sizes are the shard's `.dynsym` `st_size`, which are **not** changed by this record. Only two of
the twelve have their own `.ARM.exidx` row (`0x003d1938`, `0x003d1b4c`); `0x003d22ec`'s row runs
to `0x003d2b7c` (2192 B) and covers the unnamed entries after it, and there is no exidx entry at
`0x003d2954`, `0x003d2aa0`, `0x003d2cb4`, `0x003d2d06`, `0x003d2e10`, `0x003d2e20` or
`0x003d3284`. The graded extent of each item is its own `st_size` (code plus its literal pool).

| Item (shard O1B) | Address | Size | Extent read (every byte decoded) |
| --- | --- | --- | --- |
| `InputService::callback_lens_dial_signed_speed_individual(int, _InfraInputEvent*)` | `0x003d1938` | 532 B | `0x003d1938..0x003d1b33`, pool `0x003d1b34..0x003d1b4b` |
| `InputService::callback_lens_dial_signed_speed(int, _InfraInputEvent*)` | `0x003d1b4c` | 424 B | `0x003d1b4c..0x003d1cd7`, pool `0x003d1cd8..0x003d1cf3` |
| `InputService::callback_dial_signed_speed(int, _InfraInputEvent*)` | `0x003d1cf4` | 256 B | `0x003d1cf4..0x003d1de9`, pool `0x003d1dec..0x003d1df3` |
| `InputService::callback_mode_dial(int, _InfraInputEvent*)` | `0x003d21ec` | 44 B | `0x003d21ec..0x003d2213`, pool `0x003d2214..0x003d2217` |
| `InputService::callback_convert_cap(int, _InfraInputEvent*)` | `0x003d22ec` | 264 B | `0x003d22ec..0x003d23e3`, pool `0x003d23e4..0x003d23f3` |
| `InputService::callback_um_zoom(int, _InfraInputEvent*)` | `0x003d2954` | 160 B | `0x003d2954..0x003d29eb`, pool `0x003d29ec..0x003d29f3` |
| `InputService::callback_panel(int, _InfraInputEvent*)` | `0x003d2aa0` | 220 B | `0x003d2aa0..0x003d2b51`, pool `0x003d2b58..0x003d2b7b` |
| `InputService::callback_direct_not_user_operation_and_not_reload_mss(int, _InfraInputEvent*)` | `0x003d2cb4` | 14 B | `0x003d2cb4..0x003d2cc1` |
| `InputService::callback_direct(int, _InfraInputEvent*)` | `0x003d2d06` | 18 B | `0x003d2d06..0x003d2d17` |
| `InputService::callback_convert(int, _InfraInputEvent*)` | `0x003d2e10` | 16 B | `0x003d2e10..0x003d2e1f` |
| `InputService::callback_tp(int, _InfraInputEvent*)` | `0x003d2e20` | 388 B | `0x003d2e20..0x003d2f6d`, pool `0x003d2f70..0x003d2fa3` |
| `InputService::setPrevKeymode(int, int, int)` | `0x003d3284` | 44 B | `0x003d3284..0x003d32a5`, pool `0x003d32a8..0x003d32af` |

Supporting rows (none is a map item; the callee name is given with the address the disassembly
calls and the PLT provider recorded by E2746):

| Address | What the bytes do |
| --- | --- |
| `0x00345604` | 0x14-byte `ParamBase`-derived int parameter: `ParamBase::ParamBase(type 0)` (`0x00102e3c`) then allocates and stores the int; the object every callback below wraps into `Event::addParameter` |
| `0x00e38c80` / `0x00e38f14` | `__aeabi_idiv` (quotient in `r0`) / `__aeabi_idivmod` (quotient `r0`, remainder `r1`), two unsymbolised entries inside the unnamed `0x00e38a04..0x00e39560` row |
| `0x001007b0` | PLT -> `InputService::reloadTimer_MSS_UI()` (`0x003cff6c`, DECOMPILED under E2749) |
| `0x001033a4` | PLT -> `snd_InfraInputEvent_to_InputServant` (`0x003cf6dc`, DECOMPILED under E2749): if `ScalarAppfwIF::IsViewModeDiadem()` is 0 it copies the 20-byte event into a 0x18-byte OSAL message and sends it |
| `0x00100d6c` | PLT -> `InputService::createEvent(unsigned long code, unsigned char type)` (`0x003cf94a`, 40 B, not graded here) |
| `0x000feb0c` / `0x000fe7c4` / `0x000fe7c0` | PLT -> `Event::addParameter(unsigned long, ParamBase*)` and `InputService::pushFilterEvent(Event*)` (`0x003d1678`), Thumb stub and ARM stub of the same entry |
| `0x00103864` / `0x000fef74` / `0x000fef70` | PLT -> `Event::~Event()` and `operator delete` in the failure path |
| `0x003d1ff0` | the 508-byte mode-dial worker behind `callback_mode_dial` (section 4) |
| `0x003d00b8` / `0x003d0110` | two 88/76-byte "re-arm a 20000 ms service timer" helpers behind `callback_convert_cap` (section 5); `0x003d00b8` was graded under E2749 |
| `0x003d2218` | unnamed sibling of `callback_convert_cap` (212 B) that writes the other bytes of the same `0x013eed40` block (section 5) |
| `0x003d2b7c` / `0x003d2d18` | the two 312/248-byte workers behind the three `callback_direct`/`callback_convert` thunks (sections 7) |
| `0x003cf828` | 88-byte int -> class mapper (E2749 context, not graded here): `-1 -> 5`, `-2 -> 6`, `0x80000002 -> 8`, `0x80000001 -> 3`, `1 -> 2`, `2 -> 7`, `3 -> 9`, `0 -> 1`, else `0` |
| `0x003e775a` | `UtilityBase::pushEvent(Event*)`, tail-calls `AbstractUtilityManager::pushEvent` |
| `0x00350ab8` | 0x18-byte `ParamBase`-derived byte-buffer parameter: base ctor with type `6`, `malloc(size)`, `memcpy(src, size)`, size at `+0x14` |
| `0x003d3230` / `0x003d3254` / `0x003d326a` / `0x003d3220` / `0x003d0fa0` / `0x003d05b8` | the static-list insert used by `setPrevKeymode` (section 9) |
| `0x00102a94` / `0x0010399c` / `0x001039a0` | PLT -> `osal_wai_sem_tmo` / `osal_sig_sem`; provider `libosal_uipc.so`, whose own `osal_wai_sem_tmo` starts at `0x002e68` (Thumb, `st_value` `0x2e69`) and is read as context in section 10 |
| `0x0010155c` | PLT -> `osal_snd_sync_direct`, provider `libosal_uipc.so` `0x004134`: requires a non-null buffer whose first word (byte size) is `> 0x10`, sends the request and fills the caller's buffer |

## 2. The shared shape

`_InfraInputEvent` is a 20-byte record: `snd_InfraInputEvent_to_InputServant` copies exactly
`0x14` bytes of it (`0x003cf6fe..0x003cf70a`), and `0x003d1ff0` copies `0x14` bytes into a
static buffer (`0x003d2016..0x003d2022`). Fields read by the twelve items, by offset:

```
+0x00  int  event code base        (what every callback adds its delta to)
+0x04  int  never read by these twelve
+0x08  int  value / delta / direction     (the dispatch key of almost every callback)
+0x0c  int  second value (the "speed" of the dial family, logged by 0x003d2d18)
+0x10  int  third value (always forwarded as parameter 0x20)
+0x14  int  a flag read by the convert / um-zoom family only (0 selects one code, non-zero another)
```

The handlers are registered, not called: no direct branch, no relocated pointer in `.text`,
`.data` or `.data.rel.ro` reaches any of the twelve addresses, so their invocation order and
arguments come from the InfraInput callback table and are not established here.

Three idioms recur: (a) `[this+...]`-free statics reached through `.got` slots whose
`R_ARM_RELATIVE` value is the variable (E2746); (b) one `Event` per callback with
`createEvent(code, type)`, `addParameter` and `pushFilterEvent`; (c) on any failed
`operator new` the event is destroyed and deleted and nothing is pushed.

## 3. The dial-speed family: three exports

**`0x003d1938 callback_lens_dial_signed_speed_individual(int, _InfraInputEvent* e)` (532 B)**

```
0x003d1946  ldr r3,[e,#8] ; cmp r3,#0 ; beq 0x003d1b28      ; delta 0 or missing -> return
0x003d1950  InputService::reloadTimer_MSS_UI()
0x003d1956  snd_InfraInputEvent_to_InputServant(e)
0x003d195c  [r7+0] = e->[0] ; [r7+4] = e->[0xc] ; r6 = e->[8]
0x003d1968  ux::core::msec_now() -> now                     ; r1 = now
0x003d1974  r4 = &acc (0x013eee8c)  r2 = &limit16 (0x0138176e)  r0 = &window (0x01381770)
0x003d1984  r3 = &last (0x013eeecc)
```

*Positive branch (`r6 > 0`, `0x003d198a`)*: clamp `acc` to `>= 0` (`cmp ip,#0` / `movlt ip,#0`);
if `now >= *window(160) + last` then `last = now` and `acc = 0`, else `last = now`; then
`sl = delta + acc`; if `sl < *(s16*)0x0138176e (=20)` then `acc = sl` and return; otherwise
`q = sl / 20` (`0x00e38c80`) and `acc = sl % 20` (`0x00e38f14`); if `q > 0` fire with code
`e->[0] + 10`.

*Negative branch (`r6 <= 0`, `0x003d19ea`, so delta 0 also lands here)*: clamp `acc` to `<= 0`;
same 160 ms window check; `delta = -delta`; `mag = delta - acc`; if `mag < 20` then
`acc = -mag` and return; otherwise `q = mag / 20`, `mag %= 20`, `acc = -mag`; if `q > 0` fire
with code `e->[0] + 11` and `e->[0xc]` negated.

Event parameters, always the same four (each a fresh 0x14-byte `ParamBase` int):

| id | positive branch | negative branch |
| --- | --- | --- |
| `0x1b` | `e->[8]` | `-e->[8]` |
| `0x1c` | `max(e->[0xc], 0)` (`bic r1, r3, r3, asr #31` at `0x003d1a80`) | `max(-e->[0xc], 0)` |
| `0x20` | `e->[0x10]` | `e->[0x10]` |
| `0x22` | `q = (delta + acc) / 20` | `q = (-delta - acc) / 20` |

So this is an accumulator that emits one event per full 20-unit step and keeps the remainder;
the remainder and the timestamp are the only state, `0x013eee8c` being read and written by this
body alone. The event is dropped in three cases: `e->[8] == 0` (`0x003d194c`), an accumulator
below the 20-unit step (`0x003d19dc` / `0x003d1a38`), and a step count that is not positive
(`0x003d19d8` / `0x003d1a46`).

**`0x003d1b4c callback_lens_dial_signed_speed(int, _InfraInputEvent* e)` (424 B)**

Same preamble (`reloadTimer_MSS_UI`, forward, `msec_now`) but the state is a rate limiter, not
an accumulator:

```
+0x00 r3 = &window(0x01381770, value 160)   r0 = &threshold(0x01381778, value 3)
      r2 = &last(0x013eeecc)               r3 = &counter(0x013eee14, int 0)
0x003d1b94  sl = *window ; ip = *last ; if now >= sl + *last  -> 0x003d1bb4 (last = now)
0x003d1ba4  else  last = now ; c = *counter
0x003d1ba6  if c < 0 -> c = 1
0x003d1baa  else if c < 3 -> c += 1        (c >= 3 keeps c)
0x003d1bb4  last = now ; c = 1             (the "window expired" path)
0x003d1bba  if c < *threshold(3) -> return                ; the event is dropped
0x003d1bc4  c = 3 - *decrement(0x01381780, value 2) = 1   ; fire
0x003d1bcc  code = e->[0] + 10
```

The negative branch (`e->[8] <= 0`, `0x003d1bd4`) mirrors it with `c` decremented while it is
above `-3` (the negated `3` from `0x01381778` at `0x003d1bea`) and reset to `-1` on the expired
window (`0x003d1bf8`), the `2` constant negated at `0x003d1c0a`, and code `e->[0] + 11`. Both branches
pass `-e->[8]` and `max(±e->[0xc], 0)` and `e->[0x10]` as parameters `0x1b`, `0x1c`, `0x20`
(three parameters, not four). Since the counter starts at 0 in `.bss` and the "expired window"
path sets it to 1, three events inside one 160 ms window are needed before the first event is
emitted, and each emission resets the counter to 1.

**`0x003d1cf4 callback_dial_signed_speed(int, _InfraInputEvent* e)` (256 B)**

The ungated variant: `reloadTimer_MSS_UI`, forward, then `code = e->[0] + 10` when
`e->[8] > 0`, otherwise `code = e->[0] + 11` with `e->[8]` and `e->[0xc]` negated
(`0x003d1d1e..0x003d1d26`). It reads no static at all; the three parameters `0x1b`
(`|delta|`), `0x1c` (`max(speed, 0)`) and `0x20` (`e->[0x10]`) are built exactly as above and
the push is a tail call after the frame is popped (`0x003d1da4..0x003d1da8`).

## 4. `0x003d21ec callback_mode_dial(int a, _InfraInputEvent* e)` (44 B)

```
0x003d21f4  r0 = 0x01070360 (literal) ; r1 = -1
0x003d21fa  osal_wai_sem_tmo(0x01070360, -1)
0x003d21fe  r0 = a ; r1 = e ; r2 = 0
0x003d2204  bl 0x003d1ff0                       ; the mode-dial worker
0x003d2208  osal_sig_sem(0x01070360)            ; tail call after the pop
```

The whole export is "take the static semaphore, run the worker with a zero third argument,
release it". The worker `0x003d1ff0..0x003d21ec` (508 B, unnamed, read in full) does:
it returns when `e == 0`; calls `reloadTimer_MSS_UI()`, forwards the event, copies 20 bytes of
the event into `*(0x013eed24)`; if the byte at `0x013eed4c` is non-zero it sets the byte at
`0x013eee98` to 1 and returns; otherwise it only continues for `e->[8] == 0x0a` or `0x15`
(`0x003d2038..0x003d203e`) and only when `0x003d0208()` returns a non-zero 64-bit pair; that
path takes the lock at `0x013eed68`, sends an op-3 request on the object at `0x013eee68`
(`0x003ceb8c`), copies the event into `*(0x013eee2c)`, sends an op-2 request with the
`0x003d0208()` pair (`0x003cebcc`), and then builds one `Event(e->[0], 4)` with parameters
`0x1b = e->[8]`, `0x1c = e->[0xc]`, `0x20 = e->[0x10]`, calls `Event::setDest(0)`
(`0x003cef80`) when the third argument is non-zero, and tail-calls `pushFilterEvent`.
`callback_mode_dial` passes 0, so it never calls `setDest`.

## 5. `0x003d22ec callback_convert_cap(int, _InfraInputEvent* e)` (dynsym 264 B)

```
0x003d22f6  InputService::reloadTimer_MSS_UI()
0x003d22fa  r5 = e->[0] ; r0 = e->[8] ; sb = InputService::changeTactStatus(e->[8])
0x003d230a  osal_wai_sem_tmo(0x01070360, -1)
0x003d2312  snd_InfraInputEvent_to_InputServant(e)
0x003d2316  sb == 1 -> 0x003d2336 : 0x003d00b8() ; code = e->[0] + 1
0x003d231c  sb == 2 -> 0x003d2322 : *(byte*)(0x013eed40 + 2) = 1 ;
                                     code = e->[0] + (e->[0x14] ? 4 : 2)
            otherwise -> 0x003d23da (release and return, no event)
0x003d233c  Event = createEvent(code, 4) ; parameter 0x20 = e->[0x10] ; pushFilterEvent
0x003d2386  if sb == 1 and *(byte*)(0x013eed40 + 1) != 0:
0x003d2394      *(byte*)(0x013eed40 + 1) = 0
0x003d239c      Event = createEvent(*(u32*)(0x013eed40 + 4), 4)
0x003d23ae      parameter 0x20 = *(u32*)(0x013eed40 + 8) ; pushFilterEvent
0x003d23da  osal_sig_sem(0x01070360)
```

So the static block at `.bss 0x013eed40` is a one-slot pending-event record: `+0` and `+2` are
flags, `+1` is "a pending event is armed", `+4` its code and `+8` its parameter. The sibling
`0x003d2218` (212 B, unnamed, read in full) writes the same block from the other side: on
`changeTactStatus == 2` it clears `+3` and re-arms it when `+2` or `+0` is set, otherwise it
fires `e->[0] + (e->[0x14] ? 4 : 2)` directly; on `== 1` it clears `+3`/`+0` when `+3` was set,
otherwise it stores `code = e->[0] + 1` at `+4`, `e->[0x10]` at `+8` and calls `0x003d0110`;
on any other value it fires the same direct event.

`0x003d00b8` (88 B) and `0x003d0110` (76 B) both take the other static semaphore
constant, `0x0107035f` (pool word `0x003d0100` in `0x003d00b8`, `0x003d0150` in `0x003d0110`),
send an op-3 then an op-2 request with argument `0x4e20` (20000) at the object held at
`0x013eeda8` / `0x013eed18`, and `0x003d00b8` then sets `.bss 0x013eed40+0 = 1` and `+2 = 0`.
The sibling `0x003d2218` uses `0x01070360`, like the two callbacks. Which service these two
objects belong to is not established (section 10).

## 6. `0x003d2954 callback_um_zoom` (160 B) and `0x003d2aa0 callback_panel` (220 B)

**`0x003d2954 callback_um_zoom(int, _InfraInputEvent* e)`**

```
0x003d2964  snd_InfraInputEvent_to_InputServant(e)
0x003d2968  r8 = e->[0] ; sb = e->[8] ; r6 = e->[0x10] ; r3 = e->[0x14]
0x003d2974  sb == 0 -> code = e->[0]
0x003d297a  sb == 1 -> code = e->[0] + (e->[0x14] ? 3 : 1)
0x003d2990  else    -> code = e->[0x14] ? e->[0] + 4 : e->[0] + sb
0x003d29a4  Event = createEvent(code, 4) ; parameter 0x1f = e->[0x10] ; pushFilterEvent
```

The tail at `0x003d29d4` is a `b.w 0x000fe7c0` after the pop, and the failure path destroys
and deletes the event. The `.ARM.exidx` row continues past `0x003d29f4` with an unnamed entry
that calls `InputService::changeSlideZoomStatus` / `changeSlideZoomSpeed` and emits the same
shape of event with code `e->[0] + {1,2,4,5}`; it is not a shard item and is not graded here.

**`0x003d2aa0 callback_panel(int, _InfraInputEvent* e)`**

```
0x003d2ab8  if (*(u32*)0x013eeec0 & 1) == 0:                 ; __cxa_guard_acquire/release
0x003d2aca      *(u32*)0x013eed74 = e->[0xc]                 ; one-time default
0x003d2ad8  snd_InfraInputEvent_to_InputServant(e)
0x003d2adc  InputService::reloadTimer_MSS_UI()
0x003d2ae6  tbb [pc, e->[8]] for e->[8] in 0..5, table bytes 03 09 10 17 34 1e
            (>5 returns through 0x003d2b52):
              case 0 -> set 0x013eed74 = 0     case 1 -> = 1     case 2 -> = 2
              case 3 -> = 3     case 4 -> return without an event     case 5 -> = 5
0x003d2b34  r1 = e->[0] + e->[8] ; Event = createEvent(r1, 4)
0x003d2b4e  b.w pushFilterEvent                              ; no parameters
```

The setters are "store the case value unless it is already stored" (`cmp r2,#n` / `beq` at
`0x003d2af6`, `0x003d2b02`, `0x003d2b10`, `0x003d2b1e`, `0x003d2b2c`). `0x013eed74` is thus a
latched "current panel" int, first seeded from `e->[0xc]`.

## 7. The three thunks and their two workers

| Export | Body |
| --- | --- |
| `0x003d2cb4 callback_direct_not_user_operation_and_not_reload_mss` (14 B) | `r2 = 0`, pop, `b.w 0x003d2b7c` |
| `0x003d2d06 callback_direct` (18 B) | `r2 = 0`, `bl 0x003d2b7c`, pop, `b.w reloadTimer_MSS_UI` |
| `0x003d2e10 callback_convert` (16 B) | `bl 0x003d2d18`, pop, `b.w reloadTimer_MSS_UI` |

The whole difference between the first two is the trailing timer reload; both pass the same
`(this, e, 0)` to the worker.

**`0x003d2b7c(this, e, int flag)` (312 B, unnamed)**: forwards the event; when `flag == 0` it
takes the handle stored at `.bss 0x013eede4`, probes the object at `0x013eedac` with
`0x003d1358` / `0x003d0886` / `0x003d04c6`, and returns without an event when that probe
reports non-zero; otherwise it creates `Event(e->[0], 4)`, calls `Event::setDest(0)` when
`flag != 0`, adds `0x1b = e->[8]`, `0x1c = e->[0xc]`, `0x20 = e->[0x10]` and
`pushFilterEvent`s it, destroying and deleting the event on any allocation failure.

**`0x003d2d18(this, e)` (248 B, unnamed)**: `changeTactStatus(e->[8])`; formats
`"IS c=%x p=%x"` from `e->[0xc]`, `e->[8]` into a 0x20-byte buffer and logs it through
`0x003cee70` only when the probe on the object at `0x013eeef8` (`0x003cace2` / `0x003cab12` /
`0x003ca990`) is non-zero; then `0x003cee04()`, `0x003cf7b8()`, forwards the event, and emits
`Event(e->[0] + (class == 1 ? 1 : class == 2 ? (e->[0x14] == 0 ? 2 : 4) : 0), 4)` with
parameter `0x20 = e->[0x10]` for `class == 1` or `class == 2`, else nothing (the `+1` / `+2` /
`+4` split is at `0x003d2d9e..0x003d2dae`).

## 8. `0x003d2e20 callback_tp(int, _InfraInputEvent* e)` (388 B)

```
0x003d2e2e  snd_InfraInputEvent_to_InputServant(e)
0x003d2e36  if (*(u32*)0x013eee24) == 1 and e->[0] == 0x11013001:      ; normalisation
0x003d2e4a      e->[8] == 0x80000002 or 2  -> return (drop)
0x003d2e64      e->[8] == 1               -> e->[8] = 2
0x003d2e6a      e->[8] == 0x80000001      -> e->[8] = 0x80000002
0x003d2e6c  zero a 0x20-byte frame, store size 0x20 in [frame+0]
0x003d2e82  osal_snd_sync_direct(0x00910042, frame)      ; fill the frame, take 8 bytes at +0x18
0x003d2e8a  (sl,fp) = *(u64*)(frame+0x18)                 ; a 64-bit timestamp
0x003d2e86  r8 = 1 when e->[8] is 0 or 1, or when e->[8] == 0x80000001 and
            (sl,fp) > *(u64*)0x013eed60 + 1000000 (or (sl,fp) < that stored
            value, i.e. the clock went backwards), else r8 = 0
0x003d2eda  Event = createEvent(0x11013008, 1)
0x003d2ee2      when the byte at .data 0x0138178c is non-zero -> Event::setDest(3)
0x003d2ef0      parameter 0x17 = 0x00350ab8(this, e, 0x18)   ; a 24-byte copy of the event
0x003d2f10      UtilityBase::pushEvent(Event)
0x003d2f14  Event = createEvent(0x11013008, 0)
0x003d2f22      r8 != 0 -> pushFilterEvent and *(u64*)0x013eed60 = (sl,fp)
0x003d2f38      r8 == 0 -> UtilityBase::pushEvent
0x003d2f3e  class = 0x003cf828(e->[8]) ; class 1 -> createEvent(0x17005005, 4)
                                        class 2 -> createEvent(0x17005004, 4)
0x003d2f60      pushFilterEvent, else nothing
```

So `callback_tp` sends one 32-byte synchronous request/reply to the message id `0x00910042` and
uses the 64-bit reply at frame `+0x18` as "now"; a one-second window on `.bss 0x013eed60`
decides whether the *second* event goes through `pushFilterEvent` (and updates the stamp) or
straight to `UtilityBase::pushEvent`, while the first event always goes through
`UtilityBase::pushEvent` with the whole event as a byte-buffer parameter and the last block maps
the raw code through `0x003cf828`. `0x003cf828` and `callback_tp_raw` are E2749's rows; only the
mapping table is quoted here.

## 9. `0x003d3284 setPrevKeymode(int a, int b, int c)` (44 B)

```
0x003d3284  push ; sp -= 0x10
0x003d328a  r3 = .got base (add r3, pc) ; r2 = 0x868c -> slot 0x013729ac
0x003d328c  [r7+0xc] = c ; [r7+8] = b ; [r7+4] = a          ; {a,b,c} = 12 bytes
0x003d3298  r0 = *slot = 0x013eede8 (the std::list head)
0x003d329a  bl 0x003d326a(list = 0x013eede8, src = r7+4)
0x003d32a4  pop and return (void)
```

`0x003d326a` (mid-row entry of `0x003d3254`) calls `0x003d05b8(list)`, which stores the list
head word (`head.next`, i.e. `list.begin()`) through `0x003d05b0`, then `0x003d3254(list,
position, src)`: `0x003d3230` allocates one node with `0x003d3220` = `operator new(0x14)` (with
`std::__throw_bad_alloc` above `0x3fffffff / 0x14`), copies the three ints to `node + 8` with
`0x003d0fa0`, and the tail `std::_List_node_base::_M_hook(position)` links the node **before**
`begin`, i.e. `push_front`. Node layout is therefore `{next at +0, prev at +4, a at +8, b at
+0xc, c at +0x10}`, 20 bytes, and the list at `.bss 0x013eede8` is the same head that
`InputService::getPrevKeymode` (`0x003d0f34`) and `getInversePrevKeymode` (`0x003d05ec`) read;
those two getters, their `0x003d1108` and `0x003d652c` companions and the control API beside them
are not graded here.

## 10. Open questions

- **The semaphore argument.** `callback_mode_dial`, `callback_convert_cap`, `0x003d00b8` and
  `0x003d0110` pass the link-time constant `0x01070360` or `0x0107035f` straight to
  `osal_wai_sem_tmo` / `osal_sig_sem`, with no load and no `add rX, pc`. In this image those two
  values are addresses inside the `.rodata` string `"[SendDeliverToConverter] areaSize:%x"`.
  The provider (`libosal_uipc.so`, Thumb, `osal_wai_sem_tmo` at `0x002e68`) starts by rejecting
  `timeout + 1 > 0x1b7741`, tests bit 15 of the first argument and, when the bit is clear,
  forwards the full 32-bit value to its internal static-wait routine; the other InputService
  paths instead load a handle from `.bss 0x013eed68` / `0x013eede4` / `0x013eede8`. **What the
  constant denotes, and whether these four sites share a lock with those handle-based paths, is
  not established.**
- **`.bss 0x013eed40`.** `+0`, `+1`, `+2`, `+3`, `+4` (code) and `+8` (parameter) are read or
  written here, but the producer of `+0` and the consumer of `+3` outside `0x003d2218` are not
  identified; the meaning of the two flags is only known as "gates".
- **The timer-like service.** `0x003ceb8c` (op word 3 at `+0x10`) and `0x003cebcc` (op word 2)
  both build a 0x30-byte frame and send it with `osal_snd_sync_direct`; `0x003d0110` and
  `0x003d00b8` use them on the objects at `0x013eeda8` / `0x013eed18` with argument `0x4e20`.
  The service and its message id are not established.
- **Dispatch.** None of the twelve is reached by a direct branch or by a relocated pointer, so
  the exported `InfraInput::SetCallback(int*, void (*)(int, _InfraInputEvent*))` at
  `0x00860908` (E2746 table, O9R item) is the plausible route: its second argument has exactly
  this signature. Who registers which of the twelve, the int the first parameter receives and
  the invocation order are not established here.
- **Nothing is `SPEC_READY`.** No original byte of these twelve was executed by this record;
  E2749 already recorded why its linked replay stops (SVC / fault / `tbb` / step budget) and the
  `decompiled_blocker` it left in `linked-functions.jsonl` is untouched.

## 11. Map effect

Shard `O1B_ux_viewbase_input.json`: twelve `exports` entries `LOCATED -> DECOMPILED` with
evidence `E8512`. No `vaddr`, `size`, symbol, `abi_items` state or `functions` count changes:
the promotions are export items, and `ux-viewbase-abi` stays `LOCATED`.
