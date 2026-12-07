# E8529 - libObj.so shard O1B: ViewBase event-transform forwarders and caution setters

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of eight exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses), every export `st_value` odd
  (Thumb). No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** eight export items are `LOCATED -> DECOMPILED`. Every body was read to its
  last byte, together with every literal pool word it loads and every helper it
  tail-branches into. `libobj.py decompile` was used once as a reading aid for
  `0x003d0334` and its C was confirmed against the disassembly; no C is cited.
  Nothing is `SPEC_READY`: no original byte was executed here.
- **Related:** E8520 (the `ViewBase` ctor/dtor pair; it records that `0x003ec02c` zeroes
  `+0xe4/+0xe6/+0xe8/+0xec` in the constructor and that the vptr is `0x0133cb50` with the
  secondary table `0x0133cc20`); E8511 (already graded `ViewBase::setCautionMode` /
  `setCautionMedia` / `addCautionMedia`, which write `+0xe6`/`+0xe8` and share the same
  `SvcCautionIF` chain); E8514 (it identifies the `.bss` singleton `0x013ef1e0` as a
  `SvcCaution` object, vptr `0x0133e6e0`, typeinfo `10SvcCaution`); E2749 (the
  `linked-functions.jsonl` rows these addresses already have, left at `LOCATED`); E2746
  (PLT/GOT table of this image). None of those is contradicted here.

## 1. Input and the exact extents

| Item (shard O1B) | Address | ELF `st_size` | Bytes read |
| --- | --- | ---: | --- |
| `_ZN8ViewBase26isNeedTransformToFuncEventEv` | `0x003ebb80` | 20 | `0x003ebb80..0x003ebb94` |
| `_ZN8ViewBase20transformToFuncEventEmR9ParamList` | `0x003ebb94` | 30 | `0x003ebb94..0x003ebbb2` |
| `_ZN8ViewBase20transformToFuncEventEm` | `0x003ebbb2` | 28 | `0x003ebbb2..0x003ebbce` |
| `_ZN8ViewBase17setCautionTriggerEtb` | `0x003ec1a6` | 70 | `0x003ec1a6..0x003ec1ec` |
| `_ZN8ViewBase17setCautionTriggerEttb` | `0x003ec1ec` | 18 | `0x003ec1ec..0x003ec1fe` |
| `_ZN8ViewBase16setCautionFactorEtb` | `0x003ec1fe` | 16 | `0x003ec1fe..0x003ec20e` |
| `_ZN8ViewBase13enableCautionEtb` | `0x003ec230` | 16 | `0x003ec230..0x003ec240` |
| `_ZN8ViewBase23attachCautionCloseEventEm` | `0x003ec2a8` | 16 | `0x003ec2a8..0x003ec2b8` |

The index's extent for the last item (`..0x003ec2c6`) is the linear sweep running past
`0x003ec2b8` into the next, unrelated body (`0x003ec2b8` reads its own `vfn[0xc0]`); the ELF
`st_size` 16 is the function. None of the eight bodies ends in a literal pool: all literals
they use belong to the helpers listed in section 2.

The `functions` block of the shard is not touched (`total 407, unmapped 0`): these eight
addresses are export rows, and their `linked-functions.jsonl` rows stay `LOCATED` as in
E8520/E8522. The per-function rows live in
`docs/libobj-map/O1B-viewbase-caution-funcevent.jsonl`.

## 2. The two shared primitives the eight bodies use

### 2.1 `0x003fd9d4` - a one-word getter (`0x003fd9d4..0x003fd9fe`)

`push {r7,lr}; add r7,sp,#0; ldr r0,[r0,#4]; pop {r7,pc}` = returns `arg->[4]`. It is a
single-instruction body followed by other sibling getters (`[+8]`, `[+0xc]`), so it is read
only as "field `+4` of the object passed in".

### 2.2 The event-status object reached from `InputService::m_pMyInstance`

All three transform forwarders end in a call on one object; the chain is identical in both
helpers and is (from `0x003d01dc..0x003d01e4`, `0x003d034c..0x003d0354`,
`0x003d0396..0x003d039e`):

```
P = *(void**)0x013eee9c          ; InputService::m_pMyInstance (dynsym OBJECT, 4 B, .bss)
W = *(void**)(P + 8)
Q = *(void**)(W + 0x10)
S = 0x003fd9d4(Q) = *(void**)(Q + 4)
... S->vfn[0x54](ctx)  or  S->vfn[0x58](arg1, ctx, arg2)
```

The GOT slot for `m_pMyInstance` is read through the PIC base idiom
(`ldr r3,[pc,#..]; ldr r2,[pc,#..]; add r3,pc; ldr r3,[r3,r2]`). `S` is never null-checked.

### 2.3 `0x003d02b8` - the guard the two `transformToFuncEvent` overloads run first

`0x003d02b8..0x003d0334` (124 B, literals `0x003d031c..0x003d0330`):

1. `if (arg != *(uint32_t*)0x013eeec4) return 0;` - `0x013eeec4` is the `.bss` word that
   `InputService::activate(bool, unsigned int, unsigned long)` `0x003d4574` stores its third
   argument into (`str r6,[r3]` at `0x003d45a0`); `0x003d4e34` compares the same word with
   its own first argument. So the guard fires only when the value being transformed equals
   the currently activated input handle.
2. On equality it takes the mutex/flag pair `0x01070360` with
   `osal_wai_sem_tmo(0x01070360, -1)` (`0x00102a94`) and `osal_sig_sem(0x01070360)`
   (`0x001039a0`), re-reads the byte `0x013eed4c`, and only when that byte is non-zero emits
   `setBlogData(11, &arg, 0x13023001 | (*(uint8_t*)0x013eee98 ? 2 : 0))` (`0x000ffedc`) and
   sets `*(uint8_t*)0x013eee98 = 1`; that path returns 1. Every other path returns 0.

So the guard is a lock-protected, opt-in (`0x013eed4c`) one-shot trace that reports whether
the transformed value is the active input handle.

## 3. The three transform forwarders

They only read `this->vptr` and call `vfn[0xc4]`; none of them touches the helper bodies.

### 3.1 `ViewBase::isNeedTransformToFuncEvent()` - `0x003ebb80` (20 B)

```
ctx = (**(code**)(*(int*)this + 0xc4))();   ; 0x003ebb8a
return 0x003d01d0(ctx);                     ; tail, 0x003ebb90
```
`0x003d01d0..0x003d01fc` (44 B, literals `0x003d01f4..0x003d01fc`): resolves `S` as in 2.2
and returns `S->vfn[0x54](ctx)`. No test of its own, no logging, no branch.

### 3.2 `ViewBase::transformToFuncEvent(unsigned long, ParamList&)` - `0x003ebb94` (30 B)

```
ctx = (**(code**)(*(int*)this + 0xc4))();
return 0x003d0334(id, ctx, &params);        ; tail, 0x003ebbae
```
`0x003d0334..0x003d037c` (72 B, literals `0x003d0370 = 0x11012004`, `0x003d0374/0x003d0378`
PIC base and `m_pMyInstance` slot):

```
if (0x003d02b8(id) != 0) return 0x11012004;
return S->vfn[0x58](id, ctx, &params);
```

### 3.3 `ViewBase::transformToFuncEvent(unsigned long)` - `0x003ebbb2` (28 B)

```
ctx = (**(code**)(*(int*)this + 0xc4))();
return 0x003d037c(id, ctx);                 ; tail, 0x003ebbca
```
`0x003d037c..0x003d03e8` (108 B; literals `0x003d03dc = 0x11012004`, `0x003d03e0/0x003d03e4`;
cleanup entry `0x003d03d2`: `ParamList::~ParamList()` `0x00101c0c` + `__cxa_end_cleanup`
`0x000fee50`):

```
if (0x003d02b8(id) != 0) return 0x11012004;
ParamList tmp(0);                           ; ParamList::ParamList(unsigned int) 0x001022c4
r = S->vfn[0x58](id, ctx, &tmp);
tmp.~ParamList();                           ; 0x00101c0c
return r;
```

So the no-argument overload is exactly the `ParamList&` overload with an empty `ParamList`
constructed on the stack with capacity/value 0. `0x11012004` is returned verbatim as the
`unsigned long` result whenever the 2.3 guard fires.

## 4. ViewBase caution state (offsets used by these bodies)

From E8520's constructor (`0x003ec02c` zeroes all four) and the already graded siblings
(E8511): `+0xe4` = caution-enabled byte, `+0xe6` = `unsigned short` mode
(`setCautionMode`), `+0xe8` = `unsigned short` media mask (`setCautionMedia` /
`addCautionMedia`), `+0xec` = pending close-event id (`attachCautionCloseEvent`). In these
eight bodies `+0xe4` is only read; `+0xe6`/`+0xe8` are only read; `+0xec` is written by
`attachCautionCloseEvent` and cleared by the helper it branches to.

## 5. The `SvcCautionIF` -> `SvcCaution` dispatch used by the five caution bodies

Every caution body is a thin wrapper: `SvcCautionIF` statics load the `.bss` pointer
`0x013ef1e0` (`ldr r0,[slot]; ldr r2,[r0]; ldr rN,[r2,#slot]`), i.e. call `vfn[slot]` on a
`SvcCaution` object.

| Wrapper | Address | Forwards to |
| --- | --- | --- |
| `SvcCautionIF::SetTrigger(unsigned short, unsigned short, bool)` | `0x003ff0a0` (40 B) | `vfn[0x10]` = `0x003ff2ee`, args `(a, b, c)` |
| local helper (not exported) | `0x003ff0c8` (56 B) | `vfn[0x14]` = `0x003ff5d4`, args `(a, b, c, d, stack e)` |
| `SvcCautionIF::SetFactor(unsigned short, bool)` | `0x003ff100` (36 B) | `vfn[0x18]` = `0x003ff2d4`, args `(a, b)` |
| local helper (not exported) | `0x003ff124` (36 B) | `vfn[0x1c]` = `0x003ff5bc`, args `(a, b)` |
| local helper (not exported) | `0x003ff168` (40 B) | `vfn[0x20]` = `0x003ff370`, args `(a, b, c)` |

The singleton is created by `0x003ff4f8` -> `operator new(0x184c)` + ctor `0x003ff448`,
stored by `0x003ff024` and read by `0x003ff00c`. `0x003ff448` stores
`[obj] = 0x0133e6d8 + 8 = 0x0133e6e0`, `[obj+4] = 0x0133e734`, `[obj+0xc] = 0x0133e74c`; the
group word at `0x0133e6dc` is `0x0133e758`, whose `+4` word is `0x00f250c1` = `10SvcCaution`.
The slot contents of the `0x0133e6d8` group were read with their `R_ARM_RELATIVE`
relocations: `+0x08 0x003ff7e2`, `+0x0c 0x003ff7b2`, `+0x10 0x003ff2ee`, `+0x14 0x003ff5d4`,
`+0x18 0x003ff2d4`, `+0x1c 0x003ff5bc`, `+0x20 0x003ff370`, `+0x24 0x003ff282`,
`+0x28 0x003ff354`, `+0x2c 0x003ff308`, `+0x30 0x003ff362`; the last three are exactly the
`IsAppFactorOn` / `GetHitCaution` / `IsCautionHit` slots of E8514, which is what fixes the
slot numbering.

What the four concrete slots do (each starts with `obj+0xc`, the caution core subobject):

- `0x003ff2ee` (`vfn[0x10]`): `if (0x003f3330(obj+0xc, a, b, c)) obj->vfn[0x3c](obj);`
  - apply the trigger to the subobject, then run a notify pass only when the call reports a
  change.
- `0x003ff5d4` (`vfn[0x14]`, 228 B): when `media == 0xffff` it just calls
  `0x003f3330(obj+0xc, d, e1, e2)`, commits with `0x003f397a`, reads the current trigger with
  `0x003f2ea4(obj+0xc, 1)` and, when it differs from the media argument, calls
  `0x003f32a2`. Otherwise it saves the two words with `0x003f2f6a`/`0x003f2f76`, ORs the low
  byte of the subobject's word with the mode byte, applies the trigger with `0x003f3330`,
  commits, compares/repairs with `0x003f2ea4`/`0x003f32a2` and restores with
  `0x003f3010`/`0x003f2db0`/`0x003f397a`. Both paths end in a tail branch to `0x003ff534`.
- `0x003ff5bc` (`vfn[0x1c]`): `0x003f2dd2(obj+0xc, a, b); return 0x003ff534(obj);` - enable
  and re-evaluate, no vtable-visible result.
- `0x003ff370` (`vfn[0x20]`): `return 0x003f3f5c(obj+0xc, a, b, c);` - a pure query, its
  arguments pass through untouched.

## 6. The five caution bodies

### 6.1 `setCautionTrigger(unsigned short, bool)` - `0x003ec1a6` (70 B)

```
if (this->byte[0xe4] != 0)
    return SvcCautionIF::SetTrigger(trigger, 1, flag);   ; r0=trigger, r1=1, r2=flag
if (trigger == 0xffff) return;
return 0x003ff0c8(this->u16[0xe6], this->u16[0xe8], trigger, 1, flag);
```
The first branch tail-branches to the PLT stub `0x00100dec` (`SvcCautionIF::SetTrigger(ttb)`,
body `0x003ff0a0`), the second calls the local five-argument helper `0x003ff0c8` in-line
(`bl`) after a `sub sp,#0xc` frame; it stores the bool at `[sp]` and passes mode at `r0`,
media at `r1`, trigger at `r2`, the constant 1 at `r3`.

### 6.2 `setCautionTrigger(unsigned short, unsigned short, bool)` - `0x003ec1ec` (18 B)

Drops `this` (`mov r0,r1; mov r1,r2; mov r2,r3`) and tail-branches to
`SvcCautionIF::SetTrigger(ttb)` PLT `0x00100dec`. No state of `this` is read.

### 6.3 `setCautionFactor(unsigned short, bool)` - `0x003ec1fe` (16 B)

Drops `this` and tail-branches to `SvcCautionIF::SetFactor(tb)` PLT `0x00102c68`
(body `0x003ff100`, `SvcCaution vfn[0x18]` = `0x003ff2d4`). No state of `this` is read.

### 6.4 `enableCaution(unsigned short, bool)` - `0x003ec230` (16 B)

Drops `this` and tail-branches to the local helper `0x003ff124`, i.e.
`SvcCaution vfn[0x1c](a, b)` = `0x003ff5bc` (`0x003f2dd2(obj+0xc,a,b)` then
`0x003ff534(obj)`). It does not use the exported `SvcCautionIF` surface at all.

### 6.5 `attachCautionCloseEvent(unsigned long)` - `0x003ec2a8` (16 B)

```
this->u32[0xec] = id;
return 0x003ec240();          ; tail, same this
```
`0x003ec240..0x003ec2a8` (104 B; it is not a shard export, so it stays ungraded here and is
recorded only as the callee):

```
if (this->u32[0xec] == 0) return;
if (SvcCautionIF::IsCautionInvalid()) return;            ; PLT 0x000fe61c (body 0x003ff1b0)
if (SvcCaution vfn[0x20](1, this->u16[0xe6], this->u16[0xe8]) != 0) return;  ; 0x003ff168
ev  = new(0x10) Event(0x003ebc34(View::getView(), this->u32[0xec]), 4, 0);
View::pushEvent(ev);                                     ; PLT 0x000fcbf8
this->u32[0xec] = 0;
```
- `SvcCautionIF::IsCautionInvalid()` is dispatched through PLT `0x000fe61c`; `r0` is then
  `adds #1`, so the query in the next step always receives the literal 1 as its first
  argument (the only path that reaches it is `r0 == 0`).
- `0x003ebc34..0x003ebc50` is the id-relocation helper:
  `if (id & 0xfffff000) return id; return 0x13000000 + (view << 12) + id;` - a view-local
  event id (`id < 0x1000`) becomes `0x13000000 | (view << 12) | id`.
- `Event::Event(unsigned long, unsigned char, unsigned char)` is PLT `0x000fce20`, called
  with `(convertedId, 4, 0)`, and `View::pushEvent(Event*)` is PLT `0x000fcbf8`.
- The exception path at `0x003ec29a` deletes the half-built Event (`operator delete`
  `0x000fef74`) and runs `__cxa_end_cleanup` `0x000fee50`.

## 7. What is not claimed

- No byte of any of these bodies was executed, emulated or replayed; nothing is raised above
  `DECOMPILED`.
- The meaning of `ViewBase vfn[0xc4]` (the context argument all three transform forwarders
  pass on) and of `ViewBase vfn[0x54]/[0x58]` on the far side are not named here: the
  forwarders only read and forward them. The current data-pointer index records
  `0x003ebb94`/`0x003ebbb2`/`0x003ebb80` as pointers at `0x0133cba4`, `0x0133cba0` and
  `0x0133cbac`, inside the `ViewBase` table documented by E8520 (vptr `0x0133cb50`,
  secondary `0x0133cc20`); no slot name is inferred from that.
- The exact field names behind `0x003f2dd2`, `0x003f2f6a`, `0x003f2f76`, `0x003f3010`,
  `0x003f2db0`, `0x003f32a2`, `0x003f3330`, `0x003f397a`, `0x003f2ea4`, `0x003f3f5c` and
  `0x003ff534` (the caution core subobject at `obj+0xc`) are not established; only which
  arguments they receive is.
- `0x003ec240` (the close-event poll) is a callee, not one of the eight items; its state is
  unchanged.
