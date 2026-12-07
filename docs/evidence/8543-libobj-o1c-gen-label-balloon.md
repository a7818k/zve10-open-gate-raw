# E8543 - libObj.so shard O1C: GEN_IconBalloon balloon/label bodies and GEN_PanoramaSweepPosition lifetime (7 items) decoded

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Read-only static decode of seven exported Thumb-2 bodies of
  `libObj.so` from the packaged ILCE-6400 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF32 ARM
  little-endian `ET_DYN`, load base 0 (map addresses are file addresses), every export
  `st_value` odd (Thumb). No camera, USB, `/dev/mem`, SD or emulator run was involved.
- **Status:** the seven shard O1C export items below move `LOCATED -> DECOMPILED`. Every body
  was read instruction by instruction to its last byte, including the literal pools at the end
  of the destructors/constructors, the relocated pointers it loads, the vtable head it stores and every
  call target. Nothing is `SPEC_READY` here: no byte of these bodies was executed.
- **Effect on the map:** `docs/libobj-map/shards/O1C_gen_widgets_menus.json` export states
  `located 201 -> 194` / `decompiled 154 -> 161` (total 472 unchanged), the export items'
  `evidence` lists gain `E8543`, and the per-function rows are in
  `docs/libobj-map/O1C-gen-label-balloon.jsonl` (7 rows, all `DECOMPILED`). No tag, ABI or
  import entry is touched.
- **Related:** E8521 (the `GEN_Icon` C1/D1 and the `GeneralWidgetBase` chain, which fixes the
  vtable identities reused here), E2748 (the `gen-menu-data-abi` item and the class table),
  E2743 (the leaf contracts that already hold `getBalloonPointWorldPos` 0x003c79d8,
  `setDirection` 0x003c7a34, `getDirection` 0x003c7a3e, `setIconMargin` 0x003c7a48,
  `setActiveArea` 0x003c7b44 and `getProgress` 0x003c8648 as `SPEC_READY`).

## 1. Input

| Item (shard O1C) | Address | Size | Symbol |
| --- | --- | ---: | --- |
| `GEN_IconBalloon::setSize(float,float)` | `0x003c7812` | 12 B | `_ZN15GEN_IconBalloon7setSizeEff` |
| `GEN_IconBalloon::~GEN_IconBalloon()` | `0x003c7820` | 52 B | `_ZN15GEN_IconBalloonD1Ev` |
| `GEN_IconBalloon::GEN_IconBalloon()` | `0x003c7b70` | 240 B | `_ZN15GEN_IconBalloonC1Ev` |
| `GEN_IconBalloon::setBalloonPointWorldPos(ux::core::Vector2)` | `0x003c7ef0` | 206 B | `_ZN15GEN_IconBalloon23setBalloonPointWorldPosEN2ux4core7Vector2E` |
| `GEN_IconBalloon::setImage(unsigned int,bool)` | `0x003c81d6` | 126 B | `_ZN15GEN_IconBalloon8setImageEjb` |
| `GEN_PanoramaSweepPosition::~GEN_PanoramaSweepPosition()` | `0x003c82c4` | 124 B | `_ZN25GEN_PanoramaSweepPositionD1Ev` |
| `GEN_PanoramaSweepPosition::GEN_PanoramaSweepPosition()` | `0x003c835c` | 180 B | `_ZN25GEN_PanoramaSweepPositionC1Ev` |

Method: `loop/tools/libobj.py disasm/dossier/refs` (capstone 5.0.7, Thumb-2) over the exact
`st_size` extents, plus 4-byte reads of `.data.rel.ro` and plain scans of the image for the
literal words the pools hold. The GOT-base idiom `ldr rX,[pc,#lit]; …; add rX, pc; ldr rY,[rX,rZ]`
reproduces the `.got` base `0x0136a320` in every body below; the relocated pointers resolved in this
record are the vtable headers `0x0133a5d0` (`GEN_IconBalloon`), `0x0133a818`
(`GEN_PanoramaSweepPosition`), `0x01340f28` (`GeneralWidgetBase`) and `0x0133a760`
(`Widget`/`WidgetNode`), plus the `GEN_IconBalloon` address-point slot `0x0133a6e0`
(`+0x108`). PLT slots are those the disassembler
already names from `.rel.plt`; an unnamed `bl` target is written as a bare address.

## 2. Class facts fixed before the bodies

| Fact | Value | Witness |
| --- | --- | --- |
| `GEN_IconBalloon` vtable head `V` | `0x0133a5d0`, `[V] = 0`, `[V+4] = 0x0133a750` `"15GEN_IconBalloon"` | E8521; `.data.rel.ro` read; `refs 0x003c7820` -> pointer at `0x0133a5d8` |
| `GEN_IconBalloon` address point `V+8` | `0x0133a5d8` (slot 0 = `D1` `0x003c7820`) | `refs` on `0x003c7820` and `0x003c7b70`'s store |
| `GEN_IconBalloon` slot `+0x108` | `0x0133a6e0`, pointer value `0x003e16cf` = `GEN_Icon::getImage()` `0x003e16ce` | `refs 0x003e16ce` -> pointer at `0x0133a6e0` |
| `GEN_PanoramaSweepPosition` vtable head `V` | `0x0133a818`, `[V] = 0`, `[V+4] = 0x0133a928` `"25GEN_PanoramaSweepPosition"` | E2748 table; `refs 0x003c82c4` -> pointer at `0x0133a820` |
| `GEN_PanoramaSweepPosition` address point `V+8` | `0x0133a820` (slot 0 = `D1` `0x003c82c4`) | `refs` |
| `GeneralWidgetBase` vtable (base of both) | `0x01340f28` | E8521; vtable header used by `0x41cd84`/`0x41cd50` |
| `GeneralWidgetBase` C1 / D1 | `0x0041cd84` / `0x0041cd50` | E8521 call table (`0x41cd84 -> 0x3fed20`, `0x41cd50 -> 0x3fe8a4`) |
| `GEN_Icon` C1 / D1 | `0x003e1a8c` / `0x003e19fc` (PLT `0x000ff59c`) | E8521 |
| `WidgetNode` C1 / destructor | `0x00101d1c` / `0x003c82a0` (calls `ux::wgtsys::Widget::~Widget` `0x000ffd90`, vtable header `0x0133a760`) | disassembly of `0x3c82a0`; E8521 uses `0x3c82a0` as the `WidgetNode` teardown |

Object extent written by the two constructors: `GEN_IconBalloon` C1 writes through
`+0x26e` (u16 zero at `0x3c7bf8`) so the class is at least `0x270` bytes, with the `GEN_Icon`
base ending at `+0x220` (E8521); `GEN_PanoramaSweepPosition` C1 writes through `+0x900`
(u16 zero at `0x3c83ae`) so it is at least `0x904` bytes, with the `WidgetNode` subobject at
`+0x15c` and three `GEN_Icon` subobjects at `0x298`, `0x4b8`, `0x6d8` (0x220 apart).

**Note on E8521 (not edited; outside this slice).** E8521 §9 fixes the `GEN_Icon` base at
`+0x220` from this same `GEN_IconBalloon` C1 `0x003c7b70` (first own `ActionHandler` at
`+0x220`), but the ctor body writes through `+0x26e` (u16 zero at `0x3c7bf8`), so the derived
object is at least `0x270` B. That `+0x220` is the `GEN_Icon` base extent, not the
`GEN_IconBalloon` object size: the `_ZN8GEN_IconC1Ev` dynsym is 188 B while
`_ZN15GEN_IconBalloonC1Ev` is 240 B (`0x3c7b70..0x3c7c60`).

## 3. Bodies

### 3.1 `GEN_IconBalloon::setSize(float,float)` 0x003c7812 (12 B)

`push {r7,lr}` `add r7,sp,#0` `pop.w {r7,lr}` at `0x3c7812..0x3c7818`, then
`b.w 0x000fffd4` at `0x3c781a`. `0x000fffd4` is a `.plt` slot (the disassembler names it
`GEN_Icon::setSize(float,float)`), so this is a pure interposable tail thunk: `r0`/`s0`/`s1`
are forwarded unchanged and nothing is read or written in the object here. `refs 0x003c7812`
finds the class's own vtable word at `0x0133a604` (address point `0x0133a5d8` + `0x2c`), so
this body is what the `GEN_IconBalloon` table installs at that slot while the real
`GEN_Icon::setSize` stays behind the PLT.

### 3.2 `GEN_IconBalloon::~GEN_IconBalloon()` 0x003c7820 (52 B, non-deleting D1)

| Site | Effect |
| --- | --- |
| `0x3c7824/0x3c7828/0x3c782a/0x3c782c/0x3c782e/0x3c7830` | `vptr <- vtable header 0x0133a5d0 + 8` = `0x0133a5d8` (the class vtable address point), stored to `[this]` |
| `0x3c7832` | `blx .plt 0x001019b0` `AppWidgetBase::deleteOwnList()` (no argument setup: `r0` is still `this`) |
| `0x3c7838` | `bl 0x003e19fc` `GEN_Icon::~GEN_Icon()` (direct `bl`, not the PLT) |
| `0x3c783c` | `mov r0,r4` then `pop {r3,r4,r7,pc}` — returns `this` |

No `operator delete` is called, so this is a `D1` (complete-object, non-deleting) destructor
and the class has no `D0` in this body. The cold landing pad at `0x3c7840` repeats
`GEN_Icon::~GEN_Icon()` `0x3e19fc` and then `__cxa_end_cleanup` `0x000fee50`; the bytes
`0x3c784a..0x3c7854` (two words and padding) are the body's PC-relative literal pool, not
code, and `0x3c7854` is where the next function (`D2` wrapper: `blx .plt 0x000fd5d4` then
return) begins.

### 3.3 `GEN_IconBalloon::GEN_IconBalloon()` 0x003c7b70 (240 B)

Order of operations, with the exact call sites:

| Site | Effect |
| --- | --- |
| `0x3c7b7a` | `bl 0x003e1a8c` `GEN_Icon::GEN_Icon()` — the whole base chain of E8521 runs here |
| `0x3c7b86..0x3c7b8a` | `vptr <- vtable header 0x0133a5d0 + 8` = `0x0133a5d8`, stored to `[this]` |
| `0x3c7b8c`, `0x3c7b94`, `0x3c7b9c` | `blx .plt 0x00100b04` `ux::wgtsys::WidgetBase::ActionHandler::ActionHandler()` with `r0 = this+0x220`, `+0x228`, `+0x230` |
| `0x3c7ba8` | `blx .plt 0x00102a78` `ux::core::Vector2::Vector2(0,0)` with `r0 = this+0x238`, `r1 = r2 = 0` |
| `0x3c7bb0..0x3c7bc4` | u16 zero to `+0x240`, `+0x242`, `+0x244`, `+0x246`; u32 zero to `+0x248` |
| `0x3c7bc8/0x3c7bd6/0x3c7be2` | `r6 <- [GOT-slot Vector2::ZERO]`, its two floats copied to `this+0x24c` |
| `0x3c7be8/0x3c7bec` | u32 zero to `+0x254`, `+0x258` |
| `0x3c7bf0/0x3c7bfc` | the same `Vector2::ZERO` copied to `this+0x260` |
| `0x3c7c00/0x3c7c02` | u16 `5` to `+0x268` |
| `0x3c7bce/0x3c7bd2/0x3c7bda` | bytes zero to `+0x25c`, `+0x25d`, `+0x25e` |
| `0x3c7bde/0x3c7bf4/0x3c7bf8` | u16 zero to `+0x26a`, `+0x26c`, `+0x26e` |
| `0x3c7c06/0x3c7c10` | `ux::gfxeng::GraphicsEngine::sys_getInstance()` `0x000fcc98` twice, around `getFramebufferWidth()` `0x001031f8` and `getFramebufferHeight()` `0x00102920` |
| `0x3c7c1e..0x3c7c36` | both results `vcvt.f32.u32`, width in `r3`, height on the stack, `r1/r2` = `Vector2::ZERO` |
| `0x3c7c36` | `blx .plt 0x00101c30` `GEN_IconBalloon::setActiveArea(ux::core::Vector2,float,float)` (definition `0x003c7b44`, `SPEC_READY` in E2743) |
| `0x3c7c3c` | `blx .plt 0x000fdda0` `AppWidgetBase::createOwnList()` |
| `0x3c7c3a..0x3c7c48` | returns `this`; cold path `0x3c7c4a` = `GEN_Icon::~GEN_Icon()` + `__cxa_end_cleanup` |

The tail `0x3c7c54..0x3c7c60` (three words) is the PC-relative literal pool of the body (the
`.got` base delta, the delta to the GOT slot `0x0136cd24` that holds the class vtable, and the
delta to the `ux::core::Vector2::ZERO` slot), not code, and `0x3c7c60` starts the next
function. Field order in the object is
`+0x220/+0x228/+0x230` three `ActionHandler`s, `+0x238` balloon point, `+0x240..+0x246` four
u16 margins, `+0x248` `BlnDirection`, `+0x24c` and `+0x260` two `Vector2`s, `+0x254/+0x258`
two words, `+0x25c/+0x25d/+0x25e` three flags, `+0x268` a u16 constant 5, `+0x26a/+0x26c/+0x26e`
three u16 counters.

### 3.4 `GEN_IconBalloon::setBalloonPointWorldPos(ux::core::Vector2)` 0x003c7ef0 (206 B)

1. `0x3c7efa..0x3c7f06`: the by-value argument (`r1` = x, `r2` = y) is spilled and then
   written to `this+0x238` / `this+0x23c` (`stm`) — the same field the C1 initialises and
   `getBalloonPointWorldPos` `0x003c79d8` reads.
2. `0x3c7f0a..0x3c7f0e`: two u16 stack locals (`[r7+0x16]`, `[r7+0x14]`) cleared.
3. `0x3c7f10`: `blx .plt 0x00100af8` `ResourceManager::sys_getInstance()`; its result is
   overwritten and unused, only the singleton side effect remains.
4. `0x3c7f14..0x3c7f1c`: virtual call through the object's vtable slot `+0x108`
   (`[vptr+0x108]` = `0x0133a6e0` = `GEN_Icon::getImage()`), so `r0` = the current image id.
5. `0x3c7f1e..0x3c7f26`: `blx .plt 0x000fd224` `ResourceManager::getImageSize(id,&w,&h)`
   with `r1 = &[r7+0x16]`, `r2 = &[r7+0x14]`.
6. `0x3c7f2a..0x3c7f3e`: return when either dimension is 0, or when
   `ux::wgtsys::Widget::getMode()` (`0x000ff688`) returns 3 (the same "skip layout" guard the
   rest of the family uses).
7. `0x3c7f40..0x3c7f58`: `r8 <- 0x003c79ec(this, (float)w)`; that helper returns
   `(float)(u16[this+0x244] + u16[this+0x240]) + arg`.
   `0x3c7f58..0x3c7f6e`: `r6 <- 0x003c7a10(this, (float)h)`; same shape with
   `u16[this+0x246] + u16[this+0x242]`.
8. `0x3c7f6e..0x3c7f90`: `0x003c7a6e(&vec@sp+0xc, this, (float)w, (float)h)` builds the local
   `Vector2`.
9. `0x3c7f94..0x3c7fa2`: `0x003c7c88(&vec, this, vec.x, vec.y)` with `r8` and `r6` as stack
   words 0 and 1; the 98-byte body of `0x3c7c88` clamps the x component into
   `[this+0x24c, this+0x24c + this+0x254]` (it adds the two stack floats to the stored x,
   wraps it back by the span when it exceeds the upper bound, then lowers it with
   `it mi / vstrmi` against `this+0x24c`).
10. `0x3c7fa6..0x3c7fb0`: `0x003c7ea6(this, vec.x, vec.y, r8)` with `r6` as stack word 0;
    that helper builds a temporary `ux::core::ID` (empty ctor wrapper `0x003c7a60` ->
    `ux::core::ID::ID()` `0x001029a0`), tags it (`0x003c7e5c`, `0x003c7e86`), passes it to
    `0x003c7e96` and finally `0x003c7864`, and its own last call is `0x003c7864` with `this`.
11. `0x3c7fb4`: epilogue/return; nothing after it, so the 206 B extent is exact.

The C++ prototype takes `ux::core::Vector2` **by value in `r1:r2`**, so the demangled signature
is consistent with the code, but the meaning of `r8`/`r6` (two `(float)` sums fed as the last
argument and a stack word of the two unnamed helpers) is not reconstructed here.

### 3.5 `GEN_IconBalloon::setImage(unsigned int,bool)` 0x003c81d6 (126 B)

| Site | Effect |
| --- | --- |
| `0x3c81e2/0x3c81e8/0x3c81ea` | `if (u8[this+0x25c] != 0) return;` — the whole body is skipped (the flag the C1 clears) |
| `0x3c81ec..0x3c81fa` | two u16 stack locals cleared, then `blx .plt 0x000fd224` `ResourceManager::getImageSize(newId,&w,&h)` |
| `0x3c81fe..0x3c8206` | virtual slot `+0x108` = `GEN_Icon::getImage()` `0x003e16ce`, `r0` = current id |
| `0x3c8208/0x3c820a` | `if (current == newId)` skip the setter |
| `0x3c8210` and `0x3c821a` | helper `0x003c7e14(this, 0)` runs on **both** paths (clear/notify before the change) |
| `0x3c8224` | `blx .plt 0x001011f4` `GEN_Icon::setImage(newId, flag)` — only on the differing path |
| `0x3c8228..0x3c8246` | dimensions converted with `vcvt.f32.u32` and passed to `0x003c8138(this,(float)w,(float)h)`, the balloon re-layout helper (`0x3c8138..0x3c81d6`, 158 B, which itself calls `0x3c79ec`, `0x3c7a10`, `0x3c7a6e`, `0x3c7c88`, `0x3c7ea6`, `0x3c7e14` and `0x3c80c0`) |
| `0x3c824a..0x3c8250` | epilogue; the 126 B extent ends at `0x3c8254` |

`0x003c7e14(this,0)` is the 40-byte body at `0x3c7e14..0x3c7e3c` that builds a zero `ID`
(`0x3c7a60`), tags it (`0x3c7e04`) and hands it to `0x003c78e0(this, id)`, whose guarded
static path calls `ux::core::ID::genIDForSystem()` `0x000fdb30` behind `__cxa_guard_acquire`
`0x000ff0e4` (GOT `0x013eecb8`/`0x013eecbc`); the body has no other effect on the object.

### 3.6 `GEN_PanoramaSweepPosition::~GEN_PanoramaSweepPosition()` 0x003c82c4 (124 B, D1)

| Site | Effect |
| --- | --- |
| `0x3c82c8..0x3c82dc` | `vptr <- vtable header 0x0133a818 + 8` = `0x0133a820` |
| `0x3c82de` | `blx .plt 0x001019b0` `AppWidgetBase::deleteOwnList()` (`r0` = `this`) |
| `0x3c82e2` | `GEN_Icon::~GEN_Icon()` via `.plt 0x000ff59c` on `this+0x6d8` |
| `0x3c82e8` | same on `this+0x4b8` |
| `0x3c82ee` | same on `this+0x298` |
| `0x3c82f6` | `bl 0x003c82a0` (`WidgetNode` destructor: `blx .plt 0x000ffd90` `ux::wgtsys::Widget::~Widget()`, vtable header `0x0133a760`) on `this+0x15c` |
| `0x3c82fe` | `bl 0x0041cd50` `GeneralWidgetBase::~GeneralWidgetBase()` (its vtable header `0x01340f28` is the `GeneralWidgetBase` table) |
| `0x3c8304` | returns `this`; no `operator delete`, so no `D0` |

The three `GEN_Icon` subobjects are destroyed in descending address order, i.e. reverse
construction order, and the `WidgetNode` at `+0x15c` (the parent of the `+0x4b8`/`+0x6d8`
icons, see 3.7) is destroyed after them. Cold landing pad `0x3c8308..0x3c8332` repeats the
same five calls in the same order and ends in `__cxa_end_cleanup` `0x000fee50`; the bytes from
`0x3c8338` are the literal pool.

### 3.7 `GEN_PanoramaSweepPosition::GEN_PanoramaSweepPosition()` 0x003c835c (180 B)

| Site | Effect |
| --- | --- |
| `0x3c8366` | `bl 0x0041cd84` `GeneralWidgetBase::GeneralWidgetBase()` (E8521: enters `AppWidgetBase` `0x3fed20`) — first, before the vptr store |
| `0x3c836a..0x3c8378` | `vptr <- vtable header 0x0133a818 + 8` = `0x0133a820`, stored to `[this]` |
| `0x3c837a` | `blx .plt 0x00101d1c` `ux::wgtsys::WidgetNode::WidgetNode()` on `this+0x15c` |
| `0x3c8384` | `blx .plt 0x00100888` `GEN_Icon::GEN_Icon()` on `this+0x298` |
| `0x3c838e` | same on `this+0x4b8` |
| `0x3c8398` | same on `this+0x6d8` |
| `0x3c839c..0x3c83ae` | u32 zero at `+0x8f8`, u16 zero at `+0x8fc`, `+0x8fe`, `+0x900` |
| `0x3c83b2` | `blx .plt 0x00102efc` `ux::wgtsys::Widget::setParent(ux::wgtsys::WidgetBase&)`: `this+0x298` parented to `this` |
| `0x3c83bc` | `this+0x15c` parented to `this` |
| `0x3c83c4` | `this+0x4b8` parented to `this+0x15c` |
| `0x3c83cc` | `this+0x6d8` parented to `this+0x15c` |
| `0x3c83d2` | `blx .plt 0x000fdda0` `AppWidgetBase::createOwnList()` |
| `0x3c83d6/0x3c83d8` | returns `this` |

The cold landing pad `0x3c83dc..0x3c8402` unwinds in reverse: `GEN_Icon::~GEN_Icon()`
(`.plt 0x000ff59c`) on `+0x6d8`, `+0x4b8`, `+0x298`, then `0x003c82a0` on `+0x15c`, then
`0x0041cd50`, then `__cxa_end_cleanup`; the pool bytes start at `0x3c8408`.

Note that `+0x298` is parented to the object itself while the two further icons are parented
to the `WidgetNode` at `+0x15c`, so the object is a `Widget` with one direct icon child and a
node holding two icons — the layout its `initPanoramaSweepPosition` `0x003c84b6` (already
`DECOMPILED`) fills in.

## 4. What is not claimed

No byte of these bodies was executed (no Unicorn replay, no contract engine), so all seven
stay at `DECOMPILED`. The semantic names of the fields `+0x240..+0x26e`,
`+0x8f8..+0x900`, of the two unnamed helpers `0x003c79ec`/`0x003c7a10` (two margin sums),
of `0x003c7a6e`, `0x003c7c88`, `0x003c7ea6`, `0x003c7e14`, `0x003c80c0` and `0x003c8138`
are described only by their arithmetic and call sites. The behaviour of
`GEN_IconBalloon::setSize` beyond its tail branch, the runtime effect of the `setActiveArea`
call with the framebuffer size, and the `Widget::getMode() == 3` guard's meaning are open.
