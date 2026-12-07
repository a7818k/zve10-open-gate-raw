# E8544 - libObj.so shard O1C: eight `GEN_Label` text/blink bodies read in full

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Read-only static decode of eight exported Thumb-2 bodies of
  `libObj.so` from the packaged ILCE-6400 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF32 ARM
  little-endian `ET_DYN`, load base 0 (map addresses are file addresses), every export
  `st_value` odd (Thumb). No camera, USB, `/dev/mem`, SD or emulator run was involved.
- **Status:** the eight shard O1C export items below move `LOCATED -> DECOMPILED`. Each body
  was read instruction by instruction to its last byte, including the literal pool at the end
  of `stopBlink`, the GOT slot it loads, the vtable slot it dispatches, and every call target.
  Nothing is `SPEC_READY` here: no byte of these bodies was executed.
- **Effect on the map:** `docs/libobj-map/shards/O1C_gen_widgets_menus.json` `functions`
  `located 194 -> 186` / `decompiled 161 -> 169` (total 472 unchanged), the export items'
  `evidence` lists gain `E8544`, and the per-function rows are in
  `docs/libobj-map/O1C-gen-label-balloon.jsonl` (8 appended rows, all `DECOMPILED`; the seven
  E8543 rows above them are untouched). No tag, ABI or import entry is touched.
- **Related:** E8521 fixes the `GEN_Label` constructor/initialiser
  (`0x003c8db8` / `0x003c8ba8`), the vtable head `0x0133ab30` / address point `0x0133ab38`
  and the field map (`+0x15c` halfword, `+0x160` `ID`, `+0x16c` `MultiLineTextSprite`,
  `+0x2b4..+0x2c8` six words initialised to `0xffffffff`, `+0x2d5` byte, `+0x2d8` pointer,
  `+0x378` word). E2743/E2749 cover the already graded sibling exports.

## 1. Input

| Fact | Value |
| --- | --- |
| image | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so` |
| SHA-256 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| class vtable | head `0x0133ab30` (offset-to-top 0), typeinfo reloc `0x0133ab34 -> 0x0133ab20`, address point `0x0133ab38` = `GEN_Label` (`st_value` of every body below is odd) |

The vtable words were resolved from the on-disk zero placeholders through the ELF
relocations: `R_ARM_ABS32` at `0x0133ab38` = `_ZN9GEN_LabelD1Ev`, slot `+0x44`
(`0x0133ab7c`) = `_ZN2ux6wgtsys6Widget14setFilterAlphaEh`, slot `+0x104`
(`0x0133ac3c`) = `_ZN9GEN_Label13setTextDirectEPKc`, `+0x114` = `setFontSize`, `+0x118` =
`setFontStyle`, `+0x120` = `setHorizontalAlign`, `+0x124` = `setDirectionType`, `+0x14c` =
`setVariantInfo`, `+0x154` = `stopBlink`, `+0x160` = `changeClipSize`. Three of the eight
(`setVariantInfo` `0x0133ac84`, `stopBlink` `0x0133ac8c`, `changeClipSize` `0x0133ac98`)
also appear in a second relocated table at `0x0133ab38 + 0x520 + slot` (`0x0133b1a4`,
`0x0133b1ac`, `0x0133b1b8`); that table starts at `0x0133b0f8` (= `GEN_Label` slot `+0xa0`)
and mixes inherited `GEN_Label` methods with `GEN_Balloon` overrides
(`GEN_Balloon::setText` `0x0133b164`, `GEN_Balloon::setFont` `0x0133b168`), so the second
pointer is the same body in the `GEN_Balloon`-specific table, not a second definition. The
other five have a single pointer because `GEN_Balloon` overrides those slots
(`0x0133b168/0x0133b16c/0x0133b170/0x0133b178/0x0133b17c`).

## 2. Bodies

### 2.1 `GEN_Label::stopBlink()` 0x003c8770 (68 B; code to 0x3c87ac, 8-byte literal pool)

| Site | Effect |
| --- | --- |
| `0x3c8770` | `push {r3,r4,r5,r6,r7,lr}`; `0x3c8772` `r6 = this + 0x160`; `0x3c8778` `r4 = this` |
| `0x3c8776`/`0x3c877a` | `ldr r3,[pc,#0x34]` and `ldr r2,[pc,#0x34]` read the literal words at `0x003c87ac = 0x00fa1b9e` and `0x003c87b0 = 0x00006320`; `0x3c877e` `add r3, pc`; `0x3c8782` `ldr r5,[r3,r2]` gives the relocated GOT pointer `0x01370640` = `_ZN2ux4core2ID4ZEROE` (`R_ARM_ABS32`; `dossier` reports `got 0x00000000 ux::core::ID::ZERO`) |
| `0x3c8784` | `ldr r1,[r5]` = the word value of `ux::core::ID::ZERO`; `0x3c8786` `blx .plt 0x000fddf8` `ux::core::ID::operator!=(ux::core::ID) const` with `r0 = &this->id@+0x160`; `0x3c878a` `cbz r0` skips the clear when the stored id is already zero |
| `0x3c8790` | `blx .plt 0x000ff46c` `ux::wgtsys::WidgetBase::removeTimer(ux::core::ID const&)` with `r0 = this`, `r1 = this+0x160` |
| `0x3c8794`/`0x3c8796` | `ldr r3,[r5]`; `str.w r3,[r4,#0x160]` — copies the `ID::ZERO` word back over the timer id |
| `0x3c879a..0x3c87a2` | `r3 = [this]` (vptr), `r0 = this`, `r1 = 0xff`, `r3 = [r3,#0x44]`, `blx r3` = virtual slot `+0x44` = `ux::wgtsys::Widget::setFilterAlpha(unsigned char)` restored to `0xff` |
| `0x3c87a4`/`0x3c87a6` | `movs r3,#0`; `strh.w r3,[r4,#0x15c]` — the blink-state halfword cleared |
| `0x3c87aa` | `pop {r3,r4,r5,r6,r7,pc}`; `0x3c87ac..0x3c87b4` the two literal words above |

So `stopBlink` is: if a blink timer id is stored, remove the timer and reset the id to
`ID::ZERO`, then restore `setFilterAlpha(0xff)` and clear the `+0x15c` halfword. It does not
touch `+0x2d5` or the text sprite.

### 2.2 `GEN_Label::changeClipSize(float,float)` 0x003c87b4 (40 B)

| Site | Effect |
| --- | --- |
| `0x3c87b4` | `push.w {r4,r5,r6,r7,r8,lr}`; `r4 = this`, `r6 = r1` (w), `r5 = r2` (h) |
| `0x3c87be`/`0x3c87c4` | `str.w r1,[r4,#0x164]` and `str.w r2,[r4,#0x168]` — the two floats kept on the label |
| `0x3c87c8` | `blx .plt 0x000fe4b4` `ux::wgtsys::Widget::setSize(float,float)` with `r0 = this` |
| `0x3c87cc..0x3c87d4` | `r0 = this+0x16c` (the `MultiLineTextSprite` of E8521), `r1 = r6`, `r2 = r5`, `pop.w` — the frame is torn down |
| `0x3c87d8` | `b.w 0x005ffba6` — a tail branch (no `bl`, no return) into the middle of the unnamed 252-byte function `0x005ffb86..0x005ffc82`; there `0x5ffbaa`/`0x5ffbc2` compare `[sprite+0xcc]`/`[sprite+0xd0]` with the two new floats, `0x5ffbd0`/`0x5ffbd4` store them, `0x5ffbe0` calls `0x5ff9b4(sprite+0x84, 4, 1)`, `0x5ffbe6` calls `0x5ff23c`, and `0x5ffbf0` tail-branches `0x5ff5d4`; when the pair is unchanged it pops at `0x5ffbf4` |

The body is exactly: store the requested clip size in `+0x164`/`+0x168`, forward it to
`Widget::setSize`, then hand the same pair to the text sprite's float-pair branch. There is
no dirty-byte write here.

### 2.3 `GEN_Label::setVariantInfo(VariantInfoArray)` 0x003c88ec (62 B)

| Site | Effect |
| --- | --- |
| `0x3c88ec` | `ldr r3,[r0,#0x2d8]`; `push.w {r4,r5,r6,r7,r8,lr}`; `r4 = this`, `r5 = r1` (the by-value argument arrives as a pointer to the caller's copy in AAPCS); `0x3c88fa` `cbnz r3` skips the lazy allocation |
| `0x3c88fc` | `movs r0,#0x10`; `blx .plt 0x000feea8` `malloc(16)` |
| `0x3c8902..0x3c890a` | `r6 = r0`; `cbz r0` skips the constructor when malloc failed; `0x3c8906` `bl 0x007a5940`, the unnamed 36-byte constructor (calls `0x007a5930`, zeroes word `+8`, increments the counter at GOT `0x013f7094`); `0x3c890a` `str.w r6,[r4,#0x2d8]` |
| `0x3c890e..0x3c8914` | `r1 = [this+0x2d8]`, `r0 = r5`; `bl 0x003c4aa0`, the unnamed 528-byte helper (it works on a source in `r0` through `r0+4` via `0x3c49f8`/`0x3c49e0`/`0x3c4916` and a destination in `r1`, and returns the destination in `r0` at `0x3c4c54`) |
| `0x3c8918..0x3c891a` | `mov r1,r0`; `str.w r0,[r4,#0x2d8]` — the helper's return replaces the stored pointer |
| `0x3c891e..0x3c8926` | `r0 = this+0x16c`; `pop.w`; `b.w 0x0060034a`, the unnamed 162-byte `TextSprite` helper immediately before `TextSprite::setFont` `0x006003ed`: its entry `0x600350` `ldr r5,[r0,#0xa0]`, `0x600356` `cmp r5,r1`, `0x60035a` `str r1,[r0,#0xa0]` when different, so the sprite receives the same array pointer at `sprite+0xa0`; the helper is also reached from `GEN_Label::setText` `0x003c97ac` |

`+0x2d8` is the heap-owned `VariantInfoArray` pointer E8521 says the D1 releases through
`0x003c4950`/`free`; this body lazily allocates a 16-byte one, assigns the by-value argument
into it and publishes that pointer to the text sprite.

### 2.4 `GEN_Label::setTextDirect(char const*)` 0x003c8946 (50 B)

| Site | Effect |
| --- | --- |
| `0x3c894a..0x3c8954` | `r5 = this+0x16c`, `r6 = s`; `blx .plt 0x000fd134` `ux::gfxeng::TextSprite::setString(char const*)` |
| `0x3c8958`/`0x3c895a` | `movs r3,#1`; `strb.w r3,[r4,#0x2d5]` — the label dirty/rebuild byte set unconditionally, before the null check |
| `0x3c895e` | `cbz r6` returns for `s == 0` |
| `0x3c8960`/`0x3c8962` | `ldrb r3,[r6]`; `cbnz r3` skips the two extra calls for a non-empty string |
| `0x3c8966`/`0x3c896c` | empty string: `blx .plt 0x000fe7b4` `TextSprite::drawText()` then `blx .plt 0x000fcfc8` `TextSprite::freezeDrawText()` |
| `0x3c8970`/`0x3c8972` | `movs r3,#0`; `str.w r3,[r4,#0x378]` — reached for every non-null `s` (both branches converge here) |
| `0x3c8976` | `pop {r3,r4,r5,r6,r7,pc}` |

### 2.5 The four font setters (38 B each, identical shape)

| Export | VA | Word stored | Guard / re-submit |
| --- | --- | --- | --- |
| `setDirectionType(unsigned int)` | `0x003c898e` | `this+0x2c4` (`0x3c899a`) | `cmp.w r1,#-1` + `beq 0x3c89b2` return; `movs r2,#6`; `r0 = this+0x16c`; `r1 = this+0x2b4`; `blx .plt 0x00104570`; `strb #1,[this+0x2d5]` (`0x3c89ae`) |
| `setHorizontalAlign(unsigned int)` | `0x003c89b4` | `this+0x2c0` (`0x3c89c0`) | same, return `0x3c89d8`, dirty at `0x3c89d4` |
| `setFontStyle(unsigned int)` | `0x003c89da` | `this+0x2bc` (`0x3c89e6`) | same, return `0x3c89fe`, dirty at `0x3c89fa` |
| `setFontSize(unsigned int)` | `0x003c8a00` | `this+0x2b8` (`0x3c8a0c`) | same, return `0x3c8a24`, dirty at `0x3c8a20` |

`0x00104570` is an ARM-state PLT stub (`e28fc612`/`e28cca68`/`e5bcf45c`) whose
`R_ARM_JUMP_SLOT` GOT word `0x0136c9d4` is `_ZN2ux6gfxeng10TextSprite7setFontEPjh`
(`st_value` `0x006003ed`): the sprite pointer is `this+0x16c`, the word array is the block
`this+0x2b4`, and the count is 6 (the six words E8521 says the initialiser `0x3c8ba8` fills
with `0xffffffff`). Each setter ignores the sentinel `0xffffffff` (no change), overwrites
its one word of the block and re-submits the whole block, then sets the shared dirty byte
`+0x2d5`. These four `blx` and then `pop` — they do **not** tail-branch. The same shape is
used by the sibling `GEN_Label::setFont(unsigned int)` `0x003c8a26` (word `+0x2b4`),
`GEN_Label::setTruncation(bool)` `0x003c8fe2` (also at the `0x00104570` slot, `refs`), and
the GEN_Balloon table's `0x0133b168..0x0133b17c` entries; only `changeClipSize` tails.

## 3. What is not claimed

No byte of these bodies was executed (no Unicorn replay, no contract engine), so all eight
stay at `DECOMPILED`. The semantic meaning of the `+0x15c` halfword (blink state), of the
sixth word `+0x2c8` of the font block (not written by any body read here), of the unnamed
helpers `0x003c4aa0` (VariantInfoArray copy/assign, 528 B), `0x007a5940` (36 B constructor),
`0x0060034a` (162 B sprite setter) and `0x005ffba6` (float-pair branch of
`0x005ffb86..0x005ffc82`) is described only by the observed stores and call sites. The
`Widget::setFilterAlpha(0xff)` in `stopBlink` is named from the relocated slot
`0x0133ab7c`; the effect of the alpha reset on the framebuffer is not observed.
