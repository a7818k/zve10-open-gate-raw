# E8538 - libObj.so O1B `ux::wgtsys::Widget` core exports (widget/vtable half)

Date: 2026-12-01. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or
network access; no firmware code was executed. This record raises, in shard O1B
(`docs/libobj-map/shards/O1B_ux_viewbase_input.json`) only:

- 22 exports `LOCATED -> DECOMPILED`, every body read to its last byte:
  `isHit` 0x005ed0f8 (218 B), `calcLocalFlickSpeed` 0x005ed1d4 (148 B), `calcLocalMousePos` 0x005ed268
  (96 B), `calcLocalDragOffset` 0x005ed2c8 (152 B), `calcWorldPos` 0x005ed360 (84 B), `calcLocalPos`
  0x005ed3b4 (128 B), `setLocalPos` 0x005ed4d4 (14 B), `setFilterColor` 0x005ed50c (14 B),
  `setLocalScale` 0x005ed528 (14 B), `setLayerID` 0x005ed584 (92 B), `setParent` 0x005ed7fa (44 B),
  `setMode` 0x005ed9a0 (12 B), `setSize` 0x005edaa0 (52 B), `resetDesc` 0x005edb30 (50 B),
  `reset` 0x005edb94 (84 B), `initNode` 0x005edbe8 (20 B), `initSprite` 0x005edbfc (22 B),
  `calcWorldClipArea` 0x005edc38 (74 B), `setPassiveRegion` 0x005edc82 (54 B), `calcParentDragOffset`
  0x005edcb8 (200 B), `findDropReceiveWidget` 0x005edd80 (160 B), `drop` 0x005ede20 (118 B).

Nothing is raised above `DECOMPILED`: no original byte was executed, so no `SPEC_READY` is claimed (the
code needs VFP and virtual dispatch, which the project's replay harness cannot complete cleanly for any
of the 22 - the existing `linked-functions.jsonl` rows show `clean-runs 0 of 4` or `1 of 4`). The
`ux::wgtsys::Layer` and `ux::wgtsys::WidgetSystem` exports next door (0x005ef1a6, 0x005ef1d0,
0x005f0fc0, 0x005f2150, 0x005f21e0, 0x005f2248), the other O1B exports, the O1B tags, imports and ABI
items are untouched. Recorded `vaddr`, `size`, symbol names and the shard's `functions` block are
unchanged (the dashboard rewrites the counts); the sizes above are the `.dynsym` st sizes and agree
with the shard (218/148/96/152/84/128/14/14/14/92/44/12/52/50/84/20/22/74/54/200/160/118).

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

The hash is the map's `image_sha256`; addresses are file addresses (load base 0). Method: the loop's
`loop/tools/libobj.py` `disasm`/`dossier`/`refs` (capstone 5, Thumb-2) over the exact bodies below,
`readelf -rW/-sW/-lW` on the same file, and word reads of `.data.rel.ro`/`.got`/`.rodata`/`.text`.
File offset of a vaddr `>= 0x012fd6c0` is `vaddr - 0x8000`, otherwise `vaddr`. Ghidra's C output was
not used.

The `Widget` primary vtable lives at vptr **0x0133a4b8** (typeinfo word at 0x0133a4b4 = 0x0133a5c0,
offset-to-top 0 at 0x0133a4b0). Its file words are zero for every `R_ARM_ABS32` slot, so the slot
table was recovered from `.rel.dyn` at the same offsets (as E8520 did for `ViewBase`); the slot
addresses below are vptr-relative:

| slot | target | symbol |
| --- | --- | --- |
| +0x00/+0x04 | 0x003c5d59 / 0x003c5d8d | dtor pair (RELATIVE) |
| +0x08 | 0x0060661a | `WidgetBase::isWidget3D() const` |
| +0x0c | 0x005ed584 | `Widget::setLayerID(ID const&)` |
| +0x10/+0x14 | 0x005ed876/0x005ed898 | `getFirstChildWidgetBase` / `getLastChildWidgetBase` |
| +0x18 | 0x005ed544 | `Widget::setMode(WidgetMode)` (the `ENS0_` mangling) |
| +0x1c/+0x20 | 0x005ed4e2/0x005ed4d4 | `getLocalPos` / `setLocalPos` |
| +0x24/+0x28 | 0x005ed4b8/0x005ed4c6 | `getWidth` / `getHeight` |
| +0x2c | 0x005edaa0 | `Widget::setSize(float,float)` |
| +0x30/+0x34 | 0x005ed536/0x005ed528 | `getLocalScale` / `setLocalScale` |
| +0x38/+0x3c | 0x005ed51a/0x005ed50c | `getFilterColor` / `setFilterColor` |
| +0x40/+0x44 | 0x005ed4fe/0x005ed4f0 | `getFilterAlpha` / `setFilterAlpha` |
| +0x48 | 0x005edb94 | `Widget::reset(bool)` |
| +0x4c | 0x005edc38 | `Widget::calcWorldClipArea(float&,float&,float&,float&)` |
| +0x50 | 0x003fe860 | `AppWidgetBase::getUserWidgetType()` |
| +0x54 | 0x005ed3b4 | `Widget::calcLocalPos(Vector2 const&)` |
| +0x58 | 0x005ed360 | `Widget::calcWorldPos(Vector2 const&)` |
| +0x5c | 0x005ed268 | `Widget::calcLocalMousePos(unsigned char)` |
| +0x60 | 0x005ed2c8 | `Widget::calcLocalDragOffset(MouseEvent const&,bool)` |
| +0x64 | 0x005ed1d4 | `Widget::calcLocalFlickSpeed(MouseEvent const&)` |
| +0x68..+0x84 | 0x00606640..0x00606ba4 | `WidgetBase::onMouseEvent`/`Hook`/`onKeyEvent`/`onUserEvent`/`onReset`/`onTimer`/`onAnimate`/`onDrawNotice` |
| +0x88 | 0x005ed0ea | `Widget::onDump(libra::Dictionary&)` |
| +0x8c | 0x00606676 | `WidgetBase::sys_isHit(Vector2 const&)` (base returns 1) |
| +0x90 | 0x005ed0f8 | `Widget::isHit(Vector2 const&)` |
| +0x94 | 0x005ed0c4 | `Widget::setHitMargin(short,short,short,short)` |
| +0x98 | 0x005ed0e4 | `Widget::onDrop(DropInfo const&)` |
| +0x9c | 0x005ed0f0 | `Widget::sys_isDropReceiveWidget(DropInfo const&)` |

Slot offsets used by the bodies below are exactly these words; the same layout repeats in 11 derived
vtables whose `Widget` subobject starts at vptr+0x00 and whose own slots begin before it.

## 1. Object layout reached by these bodies

`this` = `ux::wgtsys::Widget*`:

- `+0x00` vptr = 0x0133a4b8; `+0x04` an intrusive tree node whose **widget-relative** `+0x10` word
  (node-relative `+0x0c`) holds `parent | 2 tag bits` (`0x007aea6a` = flags&3, `0x007aea76` = parent).
  The node is not 12 B and is not `this`: `0x007aebe4` takes `this+4` as an object and loads a vptr
  from its first word, so the node base has its own header of at least 16 B.
- `+0x20` byte flags: bit0 forced by the descriptor setter 0x005edaf4, **bit1 = passive region**
  (written by `setPassiveRegion`, read by 0x005edc2a); `+0x21` byte = `WidgetMode` (written by the
  real `setMode` 0x005ed544).
- `+0x30` first `ux::gfxeng::Element` subobject: `+0x1c` local position (setLocalPos target),
  `+0x24` local scale (setLocalScale target), `+0x2c` cached world position, `+0x34` cached scale
  (both refreshed through element `vptr+0x50`), `+0x3c` filter colour (setFilterColor target),
  `+0x4c` input-active flag region, `+0x58`/`+0x5c` width/height, `+0x60`/`+0x64`/`+0x68`/`+0x6c`
  cached clip rect x/y/w/h.
- `+0xb0` second `ux::gfxeng::Element` subobject (same layout), with a child/parent slot at
  `+0xb0+0x20 = 0xd0` (`0x005efa04` is `adds r0,#0x20; bx lr`).
- `+0x130`,`+0x132`,`+0x134`,`+0x136` four `int16` hit margins left/top/right/bottom (written by
  `setHitMargin`; `isHit` reads 0x130 with `ldrsh` and the other three with `ldrh`+`sxth`).

## 2. Helpers used (name by address)

| helper | behaviour proven here |
| --- | --- |
| 0x005f0426 | `(elem, &x,&y,&w,&h)`: call elem `vptr+0x50`, then copy `elem+0x60/+0x64/+0x68/+0x6c` |
| 0x00601718 | `(elem)`: call elem `vptr+0x50`, return `elem+0x2c` (cached world position) |
| 0x006016fe | `(elem)`: call elem `vptr+0x50`, return `elem+0x34` (cached scale) |
| 0x006015a6 | `(elem)`: parent via 0x007aea76, kept only if `parent->vptr[0]() & 0x40000000 == 0` |
| 0x00606810 | `(widget)`: `getParent(getParent(widget+4)) != 0` |
| 0x00601bdc | `(elem,color)`: `0x005ee47c(elem, elem+0x3c, color)` (dword compare 0x005edfd6 + memcpy) then dirty |
| 0x00601c60 | `(elem,vec)`: `0x005ee3fc(elem, elem+0x24, vec)` (8-byte compare 0x005edfe6) then dirty |
| 0x00601c40 | local `Element::setLocalPos` body: element+0x1c through 0x005ee3fc |
| 0x005f07fa | `Element::setSize(elem,w,h)`: 0x005ee57c on elem+0x58/+0x5c then dirty 0x0060174a |
| 0x005f0416 / 0x005f041e | `ldr r0,[r0,#0x58]` / `ldr r0,[r0,#0x5c]` |
| 0x005f063c | `(elem,bool)`: toggle elem+0x4c via 0x005dcb4c/0x005dbedc, dirty 0x0060174a + 0x007aeaf8 |
| 0x005f03e2 | `b.w 0x006017f0` (so 0x5f03e2 = Element/Object reparent) |
| 0x006017f0 | `(child,parent)`: 0x0079035c -> 0x007aec64 (src/Tree.cpp), then dirty |
| 0x007aebe4 | tree link `(node,parentNode)` (src/Tree.cpp; asserts its arg != 0) |
| 0x007aef60 | tree commit `(desc,node,bool)` (src/Tree.cpp, `assert : %s(%d)` line 0x19d) |
| 0x00604656 | `(base=system+0x20, id, &dx,&dy)`: two int16 at `base+id*0x40+0x4c/+0x4e` |
| 0x00604610 | `(base, id, useDelta, &dx,&dy)`: see `calcLocalDragOffset` form below |
| 0x005f1b44 | `(system, x, y, skipWidget)`: hit-test; caches the floats at 0x013ef71c/0x013ef720, `skip` at 0x013ef6ec, then 0x005f1b18 + 0x601192/0x5f1120/0x60684e |
| 0x005edc2a | `isPassiveRegion()` = `(u8[this+0x20] >> 1) & 1` (SPEC_READY, E2745) |
| 0x00102a78 | `ux::core::Vector2::Vector2(float,float)` (PLT) |
| 0x00102e68 | PLT for `Widget::resetDesc` (thin `bx pc` at 0x0102e68, ARM stub 0x0102e6c, `.rel.plt` i=2007, GOT 0x0136c288) |
| 0x000fdfd8 | `WidgetBase::setMouseCapture(unsigned char,bool)` (PLT) |
| 0x000fda00 | `ux::core::ID::operator==(ID) const` (PLT) |
| 0x00103dac | `WidgetSystem::getLayer(ux::core::ID const&) const` (PLT) |
| 0x000ff2ec | `ux::gfxeng::Element::setLocalPos(Vector2 const&)` (PLT) |
| 0x013ef718 | `.bss` global holding the `WidgetSystem*` (dereferenced twice) |

## 3. Per-function result

1. **`isHit`** 0x005ed0f8 (slot +0x90). Reads the four-float clip rect through 0x005f0426 on
   `this+0x30`, rejects when width or height `<= 0`, then tests
   `x0 = cx - s16[+0x130]`, `y0 = cy - s16[+0x132]`,
   `x1 = cx + w + s16[+0x134]`, `y1 = cy + h + s16[+0x136]`
   with `p.x >= x0 && p.x < x1 && p.y >= y0 && p.y < y1` (lower bounds inclusive, upper bounds
   exclusive) and finally tail-calls `vptr+0x8c` = `WidgetBase::sys_isHit` (0x00606676, returns 1).
2. **`calcLocalFlickSpeed`** 0x005ed1d4 (slot +0x64, sret Vector2). `id = event[0]`;
   0x00604656 gives `(dx,dy)`; result = `(dx / s.x, dy / s.y)` with `s = *(Vector2*)0x6016fe(this+0x30)`;
   a zero scale axis produces `0.0f` (both fallbacks are the literal 0x5ed25c = 0x00000000).
3. **`calcLocalMousePos`** 0x005ed268 (slot +0x5c, sret). `temp = Vector2((float)s16[system+id*0x14+0x4a8],
   (float)s16[system+id*0x14+0x4aa])`, then tail `calcLocalPos(temp)` through the saved slot word.
4. **`calcLocalDragOffset`** 0x005ed2c8 (slot +0x60, sret). 0x00604610 with the event bool: if the
   bool is set and `(u16[system+id*0x40+0x32] & 0x2000)` then
   `dx = u16[+0x34] - u16[base+(id+1)*0x40+0x00]`, `dy = u16[+0x36] - u16[base+(id+1)*0x40+0x02]`;
   else `dx = u16[+0x34] - u16[+0x3c]`, `dy = u16[+0x36] - u16[+0x3e]`
   (offsets are `base+id*0x40`; every read is `ldrh`, and 0x00604610 stores each
   difference with `strh`, so the deltas reach the division as **int16** via `ldrsh`). Then the same
   division by the cached scale with 0.0f fallback (literal 0x5ed354).
5. **`calcWorldPos`** 0x005ed360 (slot +0x58, sret). `p = *(Vector2*)0x601718(this+0x30)`,
   `s = *(Vector2*)0x6016fe(this+0x30)`, result = `(p.x + in.x*s.x, p.y + in.y*s.y)`.
6. **`calcLocalPos`** 0x005ed3b4 (slot +0x54, sret). `(in - p) / s` per axis with a **zero**
   fallback (literal 0x5ed430 = 0x00000000, shared by both axes).
7. **`setLocalPos`** 0x005ed4d4 (slot +0x20). `adds r0,#0x30` then `b.w` PLT 0x000ff2ec
   (`Element::setLocalPos`).
8. **`setFilterColor`** 0x005ed50c (slot +0x3c). `adds r0,#0x30` then 0x00601bdc; stores 4 bytes at
   `element+0x3c` (widget+0x6c), only element #1.
9. **`setLocalScale`** 0x005ed528 (slot +0x34). `adds r0,#0x30` then 0x00601c60; stores 8 bytes at
   `element+0x24` (widget+0x54).
10. **`setLayerID`** 0x005ed584 (slot +0x0c). `L = WidgetSystem->getLayer(id)` (no null check),
    0x007aebe4(this+4, L+0x18), 0x006017f0(this+0x30, L+0x54) via 0x005efa04(L+0x34); then
    `id == *(ux::core::ID*)0x013ef6dc` -> tail `vptr+0x48` = `reset(false)`.
11. **`setParent`** 0x005ed7fa (no slot). `if (!parent->vptr[+8]())` - the shared +8 slot is
    `WidgetBase::isWidget3D` - link `(this+4, parent+4)` and reparent
    `(this+0x30, parent+0x30)`; a 3D parent is silently refused.
12. **`setMode`** 0x005ed9a0 (12 B, forwarder, not the table target). `this->vptr[+0x18](mode)`;
    the +0x18 word resolves to the *second* dynsym entry of the same demangled name,
    `_ZN2ux6wgtsys6Widget7setModeENS0_10WidgetModeE` at 0x005ed544 (64 B), which writes the mode byte
    at `this+0x21`. The two manglings are distinct symbols (ENS1_ vs ENS0_).
13. **`setSize`** 0x005edaa0 (slot +0x2c). Deltas `dw = elem2[+0x58]-elem1[+0x58]`,
    `dh = elem2[+0x5c]-elem1[+0x5c]` (computed with 0x005ed9f0/0x005eda22), then
    `Element::setSize(this+0x30,w,h)` and `Element::setSize(this+0xb0, elem1.w+dw, elem1.h+dh)`;
    element #2 keeps its old size delta to element #1.
14. **`resetDesc`** 0x005edb30 (no slot). Guard 0x005ed852(this) = 0x007aead2(this+4) (tree node
    predicate); then a 24-byte descriptor setter at sp+4 built by 0x005edaf4(node, flag, 1)
    (vptr 0x0134a258+8, `+0x10` byte: bit0=1, bit1=flag, bit2=1), committed with
    0x007aef60(desc, node, 1), destroyed by 0x005ed480.
15. **`reset`** 0x005edb94 (slot +0x48). Calls `blx` `vptr+0x78` = `WidgetBase::onReset(bool)` (a call,
    not a tail call); if `WidgetSystem->[+0x520] != 0` it sweeps `setMouseCapture(i,false)` for i=1..4
    and tail-branches `resetDesc(flag)`; if the flag is 0 it tail-branches 0x005edb62, the same routine
    with the setter's bit2 cleared.
16. **`initNode`** 0x005edbe8 (no slot). Tail 0x005f03e2(node, this+0xb0) = 0x006017f0(child=node,
    parent=this+0xb0) -> 0x0079035c -> 0x007aec64 (src/Tree.cpp). The node is parented under the
    secondary element.
17. **`initSprite`** 0x005edbfc (no slot). Tail 0x00606212(sprite, rectNum, this+0xb0):
    0x0060611c init, `Sprite::setCurRectNum` (PLT 0x00101e04), `sprite+0x50 = 0`, then
    0x006017f0(sprite, 0x005efa04(this+0xb0) = this+0xd0).
18. **`calcWorldClipArea`** 0x005edc38 (slot +0x4c). If `isPassiveRegion()` (0x005edc2a) it writes
    0.0f to all four outputs and returns 0; otherwise 0x005f0426(this+0x30, ...) and returns 1.
19. **`setPassiveRegion`** 0x005edc82 (no slot). Sets/clears bit1 of `this+0x20`, then
    0x005f063c(this+0x30, !enable) and 0x005f063c(this+0xb0, !enable).
20. **`calcParentDragOffset`** 0x005edcb8 (no slot). Same 0x00604610 delta (int16), but if
    0x00606810(this) is non-zero it divides by `*(Vector2*)0x6016fe(0x6015a6(this+0x30))` (the first
    non-0x40000000 ancestor's scale) with 0.0f fallback 0x5edd74; otherwise (`cbz r0`) it returns raw
    `(float)dx, (float)dy`. 0x00606810 returns 1 only when three successive 0x7aea76 parent hops from
    `this+4` are all non-null (depth >= 3), not "grandparent present".
21. **`findDropReceiveWidget`** 0x005edd80 (no slot). `world = this->vptr+0x58(point)`;
    `W = 0x005f1b44(system, world.x, world.y, this)`; skip if `W->vptr[+8]()` (isWidget3D);
    `loc = W->vptr+0x54(world)`; 20-byte DropInfo `{this@0, loc@4, int@0xc, void*@0x10}`;
    `W->vptr+0x9c(&info)` ? W : 0.
22. **`drop`** 0x005ede20 (no slot). `world = this->vptr+0x58(point)`,
    `loc = target->vptr+0x54(world)`, DropInfo `{this@0, loc@4, int@0xc, void*@0x10}` (the pointer is
    the 5th stack argument at `[r7+0x40]`), then `target->vptr+0x9c(&info)` and, if accepted,
    `target->vptr+0x98` = `onDrop(&info)`, returning 1; otherwise 0.

## 4. Counts and open questions

`O1B` shard `functions`: the stored summary block stays `407 / 0 / 213 / 75 / 119` (the dashboard
does not rewrite it, just as E8527 recorded for the same shard); the movement is in the shard's
`exports` array (22 entries `LOCATED -> DECOMPILED`) and in `docs/libobj-map/libobj_progress.json`,
whose `metrics.exports.states` move `DECOMPILED 682 -> 704` and `LOCATED 818 -> 796`. Ledger:
`docs/libobj-map/O1B-wgtsys-widget.jsonl`. No byte was executed, so nothing rises above `DECOMPILED`.

Open: (a) the `.bss` ID at 0x013ef6dc compared in `setLayerID` is only known as "the value stored
there" - it is the ID the `Widget` constructor (E8520, 0x005ed624) also uses, but whether it is
`WidgetSystem`'s default layer or a `Layer::NONE` sentinel is not proven; (b) the meaning of
`WidgetSystem+0x520` that gates the mouse-capture sweep in `reset` is unnamed; (c) the exact
`DropInfo` field names (+0x0/+0x4/+0xc/+0x10) are inferred from the two producers, not from a
consumer; (d) `setHitMargin`'s margins are proven to be the four int16 at +0x130..+0x137 but their
semantics as UI padding vs. hit slop is only implied by `isHit`.
