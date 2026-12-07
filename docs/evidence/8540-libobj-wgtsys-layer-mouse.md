# E8540 - libObj.so shard O1B: the Layer facade pair and the three WidgetSystem mouse posters

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of six exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses), every export `st_value` odd
  (Thumb). No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** six export items are `LOCATED -> DECOMPILED`, each with `E8540` in its
  evidence list. Every body was read to its last byte, together with the helpers it enters
  (`0x005fdb80`, `0x005fdb88`, `0x005fdd98`, `0x005fde50`, `0x005fde18`, `0x005fde28`,
  `0x005fde3a`, `0x005ef198`, `0x005ef1b4`, `0x005ef1c2`, `0x005ef1de`, `0x005ef27c`,
  `0x005ef304`, `0x005fda58`, `0x0063dc5a`, `0x0063db60`, `0x003c8b7a`, `0x003cc74a`,
  `0x005f2116`, `0x005f20e8`, `0x005f275c`, `0x005f2788`, `0x005f27e4`, `0x005f10ec`,
  `0x005f1f88`, `0x005f1ecc`, `0x005f1dc0`, `0x005ec308`, `0x005ecbb0`, `0x005ecc28`,
  `0x005ecd22`, `0x005ecd40`, `0x005dd4a4`, `0x005efa0c`, `0x005fe2b4`, `0x00601340`).
  Nothing is `SPEC_READY`: no original byte was executed here.
- **Measurement:** the shard O1B `exports` entries move `LOCATED -> DECOMPILED`. The shard
  `functions` summary block is the shard indexer's and does not move (exports are not
  function rows), exactly as in E8511/E8520/E8527. Ledger
  `docs/libobj-map/O1B-wgtsys-layer-mouse.jsonl`, 6 rows.
- **Related:** E8520 (the `ux::wgtsys` Widget/LayoutableWidgetBase lifecycle and the
  `.bss` `ux::core::ID` object 0x013ef6dc that the Layer ctor compares against), E8511
  (`InputService` control exports, the other O1B item family), E2746 (PLT/GOT of this
  image: DT_PLTGOT 0x0136a320 used for every literal-pool slot below). None is
  contradicted.

## 1. Input and the exact extents

| Item (shard O1B) | Symbol | Address | ELF `st_size` | Bytes read |
| --- | --- | ---: | ---: | --- |
| `Layer::setActive` | `_ZN2ux6wgtsys5Layer9setActiveEb` | `0x005ef1a6` | 14 | `0x005ef1a6..0x005ef1b4` |
| `Layer::setClear` | `_ZN2ux6wgtsys5Layer8setClearEb` | `0x005ef1d0` | 14 | `0x005ef1d0..0x005ef1de` |
| `WidgetSystem::createLayer` | `_ZN2ux6wgtsys12WidgetSystem11createLayerERKNS_4core2IDE` | `0x005f0fc0` | 26 | `0x005f0fc0..0x005f0fda` |
| `WidgetSystem::postMouseMove` | `_ZN2ux6wgtsys12WidgetSystem13postMouseMoveEhssNS_4core8MsecTimeE` | `0x005f2150` | 144 | `0x005f2150..0x005f21e0` |
| `WidgetSystem::postMousePress` | `_ZN2ux6wgtsys12WidgetSystem14postMousePressEhhNS_4core8MsecTimeE` | `0x005f21e0` | 104 | `0x005f21e0..0x005f2248` |
| `WidgetSystem::postMouseRelease` | `_ZN2ux6wgtsys12WidgetSystem16postMouseReleaseEhhNS_4core8MsecTimeE` | `0x005f2248` | 104 | `0x005f2248..0x005f22b0` |

The shard's `size` fields (14 / 14 / 26 / 144 / 104 / 104) already equal the ELF sizes and
are unchanged. The "42 / 28 / 52 byte" extents in the task brief are the *two-symbol spans*
of the index (0x005ef1a6..0x005ef1d0, 0x005ef1d0..0x005ef1ec, 0x005f0fc0..0x005f0ff4); the
extra bytes are three separate unnamed functions, decoded here as section 2 and 3.

## 2. The Layer facade, its vtable and its two siblings

`ux::wgtsys::Layer` is a 0x3c-byte handle. Its primary vtable **address point is
0x0134a308** (offset-to-top 0 at 0x0134a300, RTTI 0x0134a2f0; the typeinfo is
`__si_class_type_info` whose name string is 0x00fa5d74 `N2ux6wgtsys5LayerE`
(`ux::wgtsys::Layer`) and whose base typeinfo is 0x0134b408 `ux::wgtsys::LayerBase`). The
ctor loads the table through GOT slot 0x013707cc (value 0x0134a300) and adds 8.

| Slot | Address | Target | Body |
| --- | --- | --- | --- |
| `+0x00` | `0x0134a308` | `0x005ef198` | `impl = [this+0x34]; impl->vptr[2](impl)` |
| `+0x04` | `0x0134a30c` | `0x005ef1a6` | **`setActive`** (section 3) |
| `+0x08` | `0x0134a310` | `0x005ef1de` | `impl = [this+0x34]`; `0x005fdd98`: `return (*(u8*)(impl+4) >> 1) & 1` |
| `+0x0c` | `0x0134a314` | `0x005ef1d0` | **`setClear`** (section 3) |
| `+0x10` | `0x0134a318` | `0x005ef1c2` | `impl = [this+0x34]`; `0x005fdb80`: `return impl+0x1c` |
| `+0x14` | `0x0134a31c` | `0x005ef1b4` | `impl = [this+0x34]`; `0x005fdb88`: `memcpy(impl+0x1c, src, 4)` (PLT 0x00102598), then `0x005ec308()` |
| `+0x18` | `0x0134a320` | `0x00601164` | LayerBase-side stub |
| `+0x1c` | `0x0134a324` | `0x005ef304` | `Layer` destructor (`[this+0x38]` released via 0x005c22dc + free, `0x00601264` LayerBase dtor) |
| `+0x20` | `0x0134a328` | `0x005ef360` | same as `+0x1c`, returns `this` |

`impl+0x1c` is a 4-byte `stella::Color`: the ScreenBase ctor obtains it with
`stella::CColor::CColor` (PLT 0x0010409c) and stores it through `0x005fdb88`.

`Layer::Layer` `0x005ef27c` (the `createLayer` target) first runs the LayerBase ctor
`0x00601340`: it installs the LayerBase vtable 0x0134b3e0 (RTTI 0x0134b408), writes the
`ux::core::ID` argument to `this+4`, builds the members at `+8` (`0x005f2b08`) and `+0x18`
(`0x005fd9b0`, then `0x007aeb08(this+0x18, 1)`), and **registers the Layer in the
WidgetSystem singleton**, `[0x013ef718] + 0x484` (list body at `+0x494`, push helper
`0x00601314` -> `0x006012a4`). It then compares `this+4` with the two `ux::core::ID`
objects through `ux::core::ID::operator==` (PLT 0x000fda00): the `.bss` zero ID
0x013ef708 (GOT slot 0x0136feb4; 0x0132a8d0 is a different zero ID not referenced here)
and the `.bss` ID 0x013ef6dc (E8520's `Widget::setLayerID` object). On a match it takes the implementation from
`0x005ecd22(engine, &id)`; otherwise from `0x005ecd40(engine, &id)`. Both then continue at
0x005ef2b8: `[this+0x34] = impl`, `[this+0x38] = malloc(0x13c)` + ctor `0x005ed77c` +
`0x00606b70`, `0x005fd954(this+0x18, [this+0x38])`, return `this`.

The implementation object is a `ux::gfxeng::ScreenBase` derivative in both branches:

- `0x005ecd40` looks the ID up in the engine registry (`0x005eca40(engine+0x3c, id)`, logs
  `0x00103638` + `0x00641420` on a hit), then `malloc(0xdc)` + ctor `0x005efa0c` =
  **`ux::gfxeng::Screen`** (typeinfo 0x0134a330, name 0x00fa5e06 `N2ux6gfxeng6ScreenE`,
  base 0x0134b278 `ux::gfxeng::ScreenBase` 0x00fa6ad0; vtable address point **0x0134a348**,
  GOT slot 0x013702ac).
- `0x005ecd22` = "find an existing one and keep it only if `vfn[+0x10]()` is 0"
  (`0x005ecc28` registry probe at `engine+0x3c`). For `Screen` slot `+0x10` is
  `0x005fdb40`, which returns 0, so a found screen is accepted unchanged.
- The Layer3D sibling `0x005f0fda` uses `0x005ecbb0`, which builds a 0x40-byte
  **`ux::gfxeng::Screen3D`** (`malloc(0x40)` + ctor `0x005dd4a4`; typeinfo 0x013488fc,
  name 0x00fa4aa6 `N2ux6gfxeng8Screen3DE`, base 0x0134b278; vtable address point
  **0x01348880**, GOT slot 0x0137022c).
- Both ctors call the `ScreenBase` ctor `0x005fe2b4` first (vtable 0x0134b258, typeinfo
  0x0134b278; it zeroes the flag byte `+4`, the four `s16` at `+0xc..+0x12`, stores the ID
  at `+8`, copies 8 bytes to `+0x14`, inits `+0x1c` via `0x007b3b64`, sets
  `*(u8*)+4 |= 2` through `0x005fde50(this, 1)`, and sets the color at `+0x1c` through
  `0x005fdb88`), then overwrite the vptr with their own table.

`0x005ec308` (called by `setClear`, `setActive` and `setColor`) is the engine draw request:
`e = GraphicsEngine::sys_getInstance()` (PLT 0x000fcc98), `0x0078d348(e+0x74)`,
`0x007b1672()`, `*(u8*)(e+0x224) = 1`.

## 3. `setActive` and `setClear`

`Layer::setActive(bool)` `0x005ef1a6` (14 B) is
`impl = *(void**)(this+0x34); (*(void(**)(void*, int))(*impl + 0xc))(impl, flag);` and
returns. The callee is virtual, so the contract is per implementation class:

- `ux::gfxeng::Screen` slot `+0x0c` = `0x005ef800`: `0x005ec308()` (`Screen` table
  0x0134a348), `ux::gfxeng::Element::setVisible(bool)` (PLT 0x000ff02c) on `this+0x20`,
  then tail `0x007aeb08(this+0xa0, flag)`.
- `ux::gfxeng::Screen3D` slot `+0x0c` = `0x005dd448`: `0x005ec308()`, then tail
  `0x007aeb08(this+0x20, flag)`.

`Layer::setClear(bool)` `0x005ef1d0` (14 B) is a direct (non-virtual) call:
`0x005fde50(*(void**)(this+0x34), flag)` = `0x005fde3a` -> `0x005fde18`
(`*(u8*)(impl+4) |= 1<<1`) or `0x005fde28` (`&= ~(1<<1)`), then `0x005ec308()`.
The sibling function at `0x005ef1de` (14 B, unnamed, inside the indexer's 28-byte extent)
is the matching reader `0x005fdd98`; siblings `0x005ef1b4` / `0x005ef1c2` (14 B each,
inside the 42-byte extent) are the color setter/getter of section 2. They are not part of
`setActive` / `setClear`.

## 4. `WidgetSystem::createLayer(ux::core::ID const&)`

`0x005f0fc0` (26 B), the whole body:

```
p = malloc(0x3c);                      ; PLT 0x000feea8
if (p) 0x005ef27c(p, *(u32*)r1);       ; the ID reference is dereferenced once
return p;                              ; NULL if malloc failed, no other test
```

It never reads the `WidgetSystem` instance in `r0`: the registration side effect lives in
the LayerBase ctor (layer list `[0x013ef718]+0x484`). The sibling at `0x005f0fda` (26 B,
unnamed) is the Layer3D creator (`malloc(0x3c)` + `0x005fda58`, same shape).

## 5. The mouse posters and the event queue

All three posters are the same shape with a different kind word:

`postMouseMove(u8 idx, s16 x, s16 y, MsecTime t)` `0x005f2150` (144 B):

```
rec = this + 0x14 * idx;                       ; mla
if (ldrsh(rec+0x4ac) == x && ldrsh(rec+0x4ae) == y) return;   ; 0x005f2176 -> epilogue
rec->4ac = x; rec->4ae = y;                    ; strh
ev = 0x0063dc5a(*(void**)0x013ef724, 0x20);    ; pool pointer via pc literal 0x013ef724
ev->10 = 0;                                    ; kind = move
if (*(u64*)t == 0) t = ux::core::msec_now();   ; PLT 0x00102b5c, sret
ev->8 = t (8 bytes);                           ; 0x003cc74a
ev->14 = idx (byte); ev->16 = x (s16); ev->18 = y (s16);
0x005f2124(ev);
```

`postMousePress(u8 a, u8 b, MsecTime t)` `0x005f21e0` (104 B) and
`postMouseRelease(u8 a, u8 b, MsecTime t)` `0x005f2248` (104 B) are identical except
`ev->10 = 1` / `ev->10 = 2`, they store no coordinates, and they write
`ev->14 = a`, `ev->15 = b` as bytes. `MsecTime` is an 8-byte class passed by invisible
reference (non-trivial copy), so the poster receives a pointer; the same
"0 means now, otherwise copy 8 bytes" logic is used by all three.

Event record (0x20 bytes from the fixed-block pool):

| Offset | Content |
| ---: | --- |
| `+0x00` / `+0x04` | doubly-linked list links, written by the queue push |
| `+0x08` | 8-byte `ux::core::MsecTime` |
| `+0x10` | kind word: 0 move, 1 press, 2 release |
| `+0x14` | pointer index (byte) |
| `+0x15` | button number (byte, press/release only) |
| `+0x16` | `s16` x (move only) |
| `+0x18` | `s16` y (move only) |
| `+0x1c` | unused |

Named helpers:

- `0x0063dc5a` is **not** an event factory: it is the fixed-block pool allocator
  (`pool = *(void**)0x013ef724`, also used by the helper `0x005f0f2c`). Header
  `{u16 blockSize@+0, u16 @+2, u16 max@+4, u16 live@+6, free-list@+8}`: returns 0 when the
  request exceeds `blockSize`; otherwise pops the free list (`0x0063dc4e` -> `0x0063dc32`),
  or bumps `live` and `malloc(blockSize)` (PLT 0x000feea4). `0x0063db60` is the matching
  free: blocks go back to the free list while `live > max`, else to `free` (PLT 0x00102368).
- `0x003c8b7a` = `ldm r0, {r0, r1}` (reads the 8-byte value through a pointer);
  `0x003cc74a` = `ldrd r2,r3,[r1]; strd r2,r3,[r0]` (8-byte copy).
- `0x005f2124` is **not** the dispatch/hit path: it is the queue append.
  `0x005f2116` -> `0x005f20e8(list, ev)` links the event at the head of the global
  doubly-linked list at `0x013ef6f4` (node links `+0`/`+4`), then
  `++*(u32*)0x013ef6f0` (pending counter).
- Consumers: `0x005f275c` pops one event (`0x005f2712`) and decrements the counter;
  `0x005f2788` pops one, stamps `this+8 = msec_now()` (`r8 = r0` is the WidgetSystem, so
  the event keeps the time the poster gave it), dispatches with `0x005f10ec` and
  frees it; `0x005f27e4` drains the queue, applying the per-index button masks, then
  resets the pointer records and releases two handles at `this+0x518`/`this+0x51c`.
- `0x005f10ec` is the real dispatcher: it indexes the 8-byte *member-function-pointer*
  table at **0x0134a480** with `ev+0x10` and calls `this` -> kind 0 `0x005f1f88`,
  kind 1 `0x005f1ecc`, kind 2 `0x005f1dc0` (entries are `{0x005f1f89, 0}`, `{0x005f1ecd, 0}`,
  `{0x005f1dc1, 0}`, so no adjustor).

## 6. WidgetSystem field offsets proved here

| Offset | Meaning | Proof |
| ---: | --- | --- |
| `+0x484` | Layer container (list body at `+0x494`) | LayerBase ctor `0x00601340` reads `*[0x013ef718]` (= `WidgetSystem::sys_getInstance()`, body `0x005f0da8` -> GOT 0x01371514 -> 0x013ef718), adds 0x484 and calls `0x00601314` -> `0x006012a4` with `r1 = +0x494` |
| `+0x4a8` | pointer record 0, stride **0x14**, **4 entries** (`0x4a8..0x4f7`) | reset loop `0x005f285a..0x005f2874` (`r6` 1..4, `r3 += 0x14`, four `strh 0x7fff`) |
| `+0x4a8` / `+0x4aa` | `s16` last move x / y | move handler `0x005f1f88` stores `ev+0x16`/`ev+0x18` there after `mla 0x14*ev+0x14` |
| `+0x4ac` / `+0x4ae` | `s16` dedup position | `postMouseMove` compares then writes them |
| `+0x4b0` | `u32` button bitmask | press path `rec->4b0 |= 1 << ev+0x15`; release `&= ~(1 << ev+0x15)` |
| `+0x4b4` / `+0x4b8` | widget pointers used by the move handler | `0x005f1fb6`/`0x005f1fbc`, validated with `0x0060688c` |

## 7. Corrections to the working brief and dead ends

- The brief's "the real Layer bodies are 0x005fdb80, 0x005fdb88, 0x005fdd98, 0x005fde50,
  0x005fda58" holds only for `setClear` (`0x005fde50`) and the unnamed sibling at
  `0x005ef1de` (`0x005fdd98`). `0x005fdb80`/`0x005fdb88` are the color getter/setter at
  `0x005ef1c2`/`0x005ef1b4`, and `0x005fda58` is the **Layer3D constructor** behind
  `0x005f0fda`, not a `Layer` body. `setActive` calls none of them; its callee is the
  virtual `+0x0c` of the implementation object (`0x005ef800` for `Screen`, `0x005dd448`
  for `Screen3D`).
- The 42/28/52-byte extents in the brief are two-symbol index extents; the ELF `st_size`
  values (14/14/26) are what the shard already records, so no size changed.
- `0x005f2124` is the queue append, not the dispatch; the dispatch is `0x005f10ec` over the
  table at `0x0134a480`.
- `0x0063dc5a` is a fixed-block pool allocator, not an `Event` constructor; the 0x20-byte
  record it returns has no constructor and no reference count.
- Left open: which concrete class the engine registry at `engine+0x3c` returns in practice
  (the `0x005ecc28` probe is class-agnostic); the semantic name of `ScreenBase+4` bit 1
  (only its set/clear/test behaviour and its `0x005ec308` draw request are established);
  and the fact that `MsecTime` is passed by invisible reference, which the ELF mangling
  (`...NS_4core8MsecTimeE`) does not express.

## 8. Replay

None. No byte of these bodies was executed, so no item is raised above `DECOMPILED`.
