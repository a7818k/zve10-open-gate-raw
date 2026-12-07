# E8521 - libObj.so shard O1C: the GEN_ widget constructors/destructors (8 items) decoded

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of eight exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF32 ARM
  little-endian shared object, load base 0 (map addresses are file addresses), every export
  `st_value` odd (Thumb). No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the eight O1C exports below are `LOCATED -> DECOMPILED`. Every body was read
  instruction by instruction to its last byte, including the literal pools, the GOT slots it
  loads, the vtable it stores and the base-class constructors/destructors it calls. Nothing is
  `SPEC_READY`: no byte of these bodies was executed here.
- **Related:** E2748 (the ABI item `gen-menu-data-abi`, which stays `DECOMPILED` with
  `E2748:O1C:menu-gen`); E2746 (the PLT/GOT and init tables of this image); E2749/E2751 (the
  `linked-functions.jsonl` rows that already carried these addresses as `LOCATED`).

## 1. Input

| Item (shard O1C) | Address | Size | Symbol |
| --- | --- | ---: | --- |
| `GEN_GridList::GEN_GridList()` | `0x3ea610` | 536 B | `_ZN12GEN_GridListC1Ev` |
| `GEN_GridList::~GEN_GridList()` | `0x3eb30c` | 116 B | `_ZN12GEN_GridListD1Ev` |
| `GEN_Label::GEN_Label()` | `0x3c8db8` | 220 B | `_ZN9GEN_LabelC1Ev` |
| `GEN_Label::~GEN_Label()` | `0x3c97e8` | 120 B | `_ZN9GEN_LabelD1Ev` |
| `GEN_Icon::GEN_Icon()` | `0x3e1a8c` | 188 B | `_ZN8GEN_IconC1Ev` |
| `GEN_Icon::~GEN_Icon()` | `0x3e19fc` | 56 B | `_ZN8GEN_IconD1Ev` |
| `GEN_CacheInsBase::GEN_CacheInsBase()` | `0x419c40` | 80 B | `_ZN16GEN_CacheInsBaseC1Ev` |
| `GEN_CacheInsBase::~GEN_CacheInsBase()` | `0x419b90` | 136 B | `_ZN16GEN_CacheInsBaseD1Ev` |

Method: `loop/tools/libobj.py disasm/dossier/refs` (capstone 5.0.7, Thumb-2) over the exact
extents, plus `struct` reads of the literal pools, `.data.rel.ro`, `.got` and the relocation
tables. Two PC-relative rules were used and checked: a 16/32-bit `ldr rX,[pc,#imm]` literal
reads `Align(addr+4,4)+imm`, while the GOT-base idiom `ldr rX,[pc,#lit]; …; add rX, pc` reads
`addr+4` un-aligned; that rule reproduces the `.got` base `0x0136a320` exactly in every body
below. `.got` is VA `0x0136a320`/file `0x01362320`, `.data.rel.ro` VA `0x012fdb00`/file
`0x012f5b00`. Every PLT stub named below was resolved through its own `.rel.plt` slot.

## 2. Class hierarchy

All four classes sit below `AppWidgetBase`, which itself derives from the imported
`AbstractAppWidgetBase`:

```
AbstractAppWidgetBase            (imported; C2 PLT 0x0ffaa0, D2 PLT 0x0ff400)
└─ AppWidgetBase                  vtable 0x133e560  typeinfo 0x133e670 "13AppWidgetBase"
   └─ GeneralWidgetBase           vtable 0x1340f28  typeinfo 0x1340f1c "17GeneralWidgetBase"
      ├─ GEN_AbstractLabel        vtable 0x133aa08  typeinfo 0x133a9fc "17GEN_AbstractLabel"
      │  └─ GEN_Label             vtable 0x133ab30  typeinfo 0x133ab20 "9GEN_Label"
      ├─ GEN_AbstractIcon         vtable 0x133bc78  typeinfo 0x133bc6c "16GEN_AbstractIcon"
      │  └─ GEN_Icon              vtable 0x133bda0  typeinfo 0x133bd90 "8GEN_Icon"
      ├─ GEN_AbstractList         vtable 0x133c548  typeinfo 0x133c690 "16GEN_AbstractList"
      │  └─ GEN_GridList          vtable 0x133c900  typeinfo 0x133cb20 "12GEN_GridList"
      └─ GEN_CacheInsBase         vtable 0x1340b40  typeinfo 0x1340b30 "16GEN_CacheInsBase"
```

Typeinfo names are the strings at `[typeinfo+4]` (`0x00f230fa`, `0x00f25720`, …); every
vtable stores its own typeinfo at `[vtable+4]`. Constructor/destructor chain, exact call sites:

| Class | C1 (call site) | C2 (call site) | D1 (call site) | D2 |
| --- | --- | --- | --- | --- |
| `AppWidgetBase` | `0x3fed20` (`blx 0xffaa0`, `+0x13c` ActionHandler) | `0x3fecc8` (calls local `0x842434`) | `0x3fe8a4` (`blx 0xff400`) | `0x3fe8c8` |
| `GeneralWidgetBase` | `0x41cd84` -> `0x3fed20` at `0x41cd8c` | `0x41cda8` -> `0x3fecc8` | `0x41cd50` -> `0x3fe8a4` at `0x41cd62` | `0x41cd74` |
| `GEN_AbstractLabel` | `0x3c8b84` -> `0x41cd84` at `0x3c8b8c` | `0x3fb7ac` -> `0x41cda8` | `0x3fb7d0` -> `0x41cd50` at `0x3fb7e2` | `0x3fb7f4` |
| `GEN_Label` | `0x3c8db8` -> `0x3c8b84` at `0x3c8dc4` | `0x3c8cdc` -> `0x3fb7ac` at `0x3c8ce8` | `0x3c97e8` -> `0x3fb7d0` at `0x3c9828` | `0x3c9860` |
| `GEN_AbstractIcon` | `0x3e1a44` -> `0x41cd84` at `0x3e1a4c` | `0x3e1a68` -> `0x41cda8` | `0x3fdaf8` -> `0x41cd50` at `0x3fdb0a` | `0x3fdb1c` |
| `GEN_Icon` | `0x3e1a8c` -> `0x3e1a44` at `0x3e1a94` | `0x3e1b48` -> `0x3e1a68` at `0x3e1b50` | `0x3e19fc` -> `0x3fdaf8` at `0x3e1a18` | `0x3e1a34` |
| `GEN_AbstractList` | `0x3e8ad4` -> `0x41cd84` at `0x3e8adc` | none (its vtable is referenced only by `0x3e8ad4` and `0x3e7778`) | `0x3e7778` -> `0x41cd50` at `0x3e778a` | `0x3e779c` |
| `GEN_GridList` | `0x3ea610` -> `0x3e8ad4` at `0x3ea61c` | none | `0x3eb30c` -> `0x3e7778` at `0x3eb35c` | `0x3eb380` |
| `GEN_CacheInsBase` | `0x419c40` -> `0x41cd84` at `0x419c48` | none | `0x419b90` -> `0x41cd50` at `0x419bfc` | `0x419c18` |

`GEN_Label`, `GEN_Icon` and `GEN_GridList` therefore construct their abstract intermediate and
`GEN_CacheInsBase` constructs `GeneralWidgetBase` directly; every step then enters
`AppWidgetBase` and ends in the imported `AbstractAppWidgetBase::AbstractAppWidgetBase()`
(PLT `0x0ffaa0`, `.rel.plt` slot `0x136b228`).

## 3. Vtables and slots

For each class, `V` is the vtable symbol stored through its GOT slot, the constructor writes
`[this] = V+8`, and `V+8` is the address point:

| Class | `V` (GOT slot) | `[V]` offset-to-top | `[V+4]` typeinfo | slot 0 (`D1`) | slot 1 (`D2`) |
| --- | --- | --- | --- | --- | --- |
| `GEN_Label` | `0x133ab30` (`0x136d9ac`) | 0 | `0x133ab20` | `R_ARM_ABS32 _ZN9GEN_LabelD1Ev` (file 0) | `0x3c9861` |
| `GEN_Icon` | `0x133bda0` (`0x136f69c`) | 0 | `0x133bd90` | `R_ARM_ABS32 _ZN8GEN_IconD1Ev` (file 0) | `0x3e1a35` |
| `GEN_GridList` | `0x133c900` (`0x1371be0`) | 0 | `0x133cb20` | `R_ARM_ABS32 _ZN12GEN_GridListD1Ev` (file 0) | `0x3eb381` |
| `GEN_CacheInsBase` | `0x1340b40` (`0x1373ca4`) | 0 | `0x1340b30` | `R_ARM_ABS32 _ZN16GEN_CacheInsBaseD1Ev` (file 0) | `0x419c19` |

Here and in section 2 `vtable` means the head `V` (offset-to-top at `[V]`, typeinfo at `[V+4]`),
not the address point `V+8` written into the object. The four slot arrays end at `0x133ac98`
(89 slots, padding word `0x133ac9c`), `0x133bf18` (93 slots, padding word `0x133bf1c`),
`0x133cb1c` (134 slots; the `GEN_GridList` typeinfo object `0x133cb20` abuts the array) and
`0x1340c74` (76 slots; the next vtable head is `0x1340c78`).

The inherited slots are symbol-relocated too (file value 0, resolved at load): slot 2 (`+0x10`)
`ux::wgtsys::WidgetBase::isWidget3D`, `+0x14` `Widget::setLayerID`, `+0x18`
`getFirstChildWidgetBase`, `+0x1c` `getLastChildWidgetBase`, `+0x20` `setMode`, `+0x24`
`getLocalPos`, `+0x28` `setLocalPos`, `+0x2c` `getWidth`, `+0x30` `getHeight`, `+0x34`
`setSize` (`GEN_Label::setSize` and `GEN_Icon::setSize` override it, `GEN_GridList` and
`GEN_CacheInsBase` keep `Widget::setSize`), then `getLocalScale`/`setLocalScale`,
`getFilterColor`/`setFilterColor`, `getFilterAlpha`/`setFilterAlpha`, `reset`, `calcWorldClipArea`,
`AppWidgetBase::getUserWidgetType`, the `onMouseEvent`/`onKeyEvent`/`onUserEvent`/`onReset`/
`onTimer`/`onAnimate`/`onDrawNotice`/`onDump`/`isHit`/`onDrop` block and the `AppWidgetBase`
setters `setViewId`/`getItemID`/`setItemID`/`isFocus`/`setFocus`/`isSelect`/`setSelect`/
`notifySetArenaID`/`canUseCustomArena`/`widgetUserTest`/`__onDumpElementProperty`/
`registerOwnListItem`/`beepPlay`. The common prefix is exactly the 65 slots of the
`AppWidgetBase` table `0x133e560` (last slot `AppWidgetBase::beepPlay`); each class then
appends its own block: `GEN_Label` `setTextDirect`/`getText`/`setText`/`setFont`/`setFontSize`/
`setFontStyle`/`setHorizontalAlign`/`setDirectionType`/`setVerticalAlign`/`setLineGap`/
`setAutoLine`/`setLineBreakType`/`setTruncation`/`setScroll`/`setVariantInfo`/`startBlink`/
`stopBlink`/`changeClipSize`; `GEN_Icon` `setImage`/`getImage`/`setScalingFlag`/
`setContentMargin`/`setPosOffset`/`setImageFilter`/`setRotate`/`setInvalidImage`/
`setFlickerImage`/`startBlink`/`stopBlink`/`startFlicker`/`stopFlicker`; `GEN_GridList` the
`setListItemFactoryMethod`/`startItemRequest`/`getListItem`/`setScrollArea*`/`setListItemNum`/
`restartItemRequest`/`unsetListItem`/`reqScrollTo`/`setDragHold*`/`setDragable`/`getCache*`/
`getItemPos`/`isSeparatorLine` block; `GEN_CacheInsBase` the `setPlayReqEvent`/`reqPlayThumb`/
`setGetCacheInstance*`/`getCacheInsData`/`getOutCacheInstance`/`setCacheConfigParam` block
(`GEN_Label` and `GEN_Icon` are back-to-back in the table, `GEN_GridList` and
`GEN_CacheInsBase` are not). Slot 1 of the three abstract intermediates is not claimed here;
their vtables hold `__cxa_pure_virtual` in slot 0 (pure destructor), so `0x3fb7d0`, `0x3fdaf8`
and `0x3e7778` are reached by direct `bl` from the derived bodies, never by virtual dispatch.

## 4. `GEN_Label` - `0x3c8db8` / `0x3c97e8`

Constructor (`0x3c8db8`, code ends `0x3c8e5c`, literal pool `0x3c8e84..0x3c8e94`): base C1
`0x3c8b84` at `0x3c8dc4`; `[this] = 0x133ab38` at `0x3c8dd4`; `ux::core::ID::ID` (`0x1029a0`)
at `+0x160`; `ux::gfxeng::MultiLineTextSprite::MultiLineTextSprite` (`0x1033e0`) at `+0x16c`;
`alcor::LayoutAttributeWriter::LayoutAttributeWriter` (`0x0fd29c`) at `+0x2a8`;
`+0x2cc` byte 0, `+0x2d0` word 0, `+0x2d4/+0x2d5/+0x2d6` bytes 0, `+0x2dc` = `0xffffffff`;
`ux::gfxeng::Sprite::Sprite` (`0x0fe554`) at `+0x2e0`; `ID::ID` at `+0x374`; then the initialiser
`0x3c8ba8(this)` at `0x3c8e1e`; then `BackupManager::Bkup_Read` (`0x0fef48`) of record
`0x01070cc7` at `0x3c8e26` and, only when the read byte is non-zero, `Widget::initSprite(this,
this+0x2e0, 5)` (`0x1029ec`, `0x3c8e34`) followed by five `setRectColor(+0x2e0, i,
CColor(stella::Color::ZERO))` calls (`0x10409c`/`0x100a78`, `0x3c8e3a..0x3c8e52`). The
exception path `0x3c8e60..0x3c8e7e` destroys `+0x2e0`, `+0x2a8`, `+0x16c` and the base.

Initialiser `0x3c8ba8` (0x134 B, unnamed, called only from this constructor and `GEN_Label`
setters): `+0x37c` = `0x0f`, `+0x380` = `0x1e`, `+0x384` = 2, `+0x388` = `0x14` (defaults
overwritten from `BackupManager` records `0x01071b9e`, `0x01071ba0`, `0x01071b9f` - bytes,
only when non-zero - and `0x01071c4e` - halfword - at `0x3c8bd8..0x3c8c28`); `+0x38c`,
`+0x390`, `+0x394` = 0; `Widget::initNode` (`0x0fe53c`) on `+0x16c`;
`LayoutAttributeWriter::setVerticalAlign(1)` (`0x0fceac`) and `setLineBreakType(0)`
(`0x102700`) on `+0x2a8`; `0x3c8ad0(+0x2a8)` and `0x600398(+0x16c)`; `+0x2b4..+0x2c8` =
`0xffffffff` (six words), `+0x2d8` = 0, `+0x370` = 0, `+0x378` = 0, `+0x15c` halfword 0,
`+0x160` = `ID::ZERO`, `+0x374` = `ID::ZERO`, `+0x164`/`+0x168` = 0; finally
`ux::gfxeng::TextSprite::setString` (`0x0fd134`) on `+0x16c`.

Destructor (`0x3c97e8`, code ends `0x3c982e`): `[this] = 0x133ab38` at `0x3c97fc`; if
`[this+0x2d8]` is non-null it is released by `0x3c4950` (tail branch to `0x7a598c`) and then
`free` (`0x10236c`) at `0x3c9804/0x3c980c`; `Sprite::~Sprite` (`0x0fd3a0`) on `+0x2e0`;
`LayoutAttributeWriter::~LayoutAttributeWriter` (`0x103cd4`) on `+0x2a8`;
`MultiLineTextSprite::~MultiLineTextSprite` (`0x0fea6c`) on `+0x16c`; base D1 `0x3fb7d0` at
`0x3c9828`; the exception path `0x3c9830..0x3c9852` repeats those four calls. D2 is
`0x3c9860` (`push; blx PLT 0x103f48 = _ZN9GEN_LabelD1Ev; return this`); C2 is `0x3c8cdc`,
the C1 body with `0x3fb7ac` in place of `0x3c8b84` and the vtable store at `0x3c8cf8`.

## 5. `GEN_Icon` - `0x3e1a8c` / `0x3e19fc`

Constructor (`0x3e1a8c`, code ends `0x3e1b26`, pool `0x3e1b3c..0x3e1b48`): base C1 `0x3e1a44`
at `0x3e1a94`; `[this] = 0x133bda8` at `0x3e1aa6`; `Sprite::Sprite` (`0x0fe554`) at `+0x15c`;
`+0x20c` = `+0x210` = `0xffffffff`; `+0x1f0..+0x1f6` halfwords 0; `+0x1f8`, `+0x1fc` = 0;
bytes `+0x200..+0x20a` = 0; `+0x214` halfword 0; `+0x21c` = 0; `+0x218` = `ID::ZERO`;
`Widget::initSprite(this, this+0x15c, 9)` (`0x1029ec`) at `0x3e1b18`; `0x5fece4(+0x15c, 1)`
at `0x3e1b20`. Exception path `0x3e1b28..0x3e1b36` destroys `+0x15c` and the base.

Destructor (`0x3e19fc`, code ends `0x3e1a1e`): `[this] = 0x133bda8`; `Sprite::~Sprite` on
`+0x15c`; base D1 `0x3fdaf8` at `0x3e1a18`; cleanup `0x3e1a20..0x3e1a26`. D2 `0x3e1a34`
(`blx PLT 0x0ff59c = _ZN8GEN_IconD1Ev`); C2 `0x3e1b48` -> `0x3e1a68` and the vtable store at
`0x3e1b62`.

## 6. `GEN_GridList` - `0x3ea610` / `0x3eb30c`

Constructor (`0x3ea610`, code ends `0x3ea7e0`, pool `0x3ea7f8..0x3ea828`): base C1 `0x3e8ad4`
at `0x3ea61c`; `[this] = 0x133c908` at `0x3ea62c`; three
`WidgetBase::ActionHandler::ActionHandler` (`0x100b04`) at `+0x17c`, `+0x184`, `+0x18c`
(`0x3ea62e..0x3ea63e`); `+0x194` = 0; `+0x198` = the value of `ux::core::ID::ZERO`; `+0x19c`
= 0; `+0x1a0/+0x1a4` and `+0x1a8/+0x1ac` = `ux::core::Vector2::ZERO`; `+0x1b0..+0x1bc` = 0;
`+0x1c0/+0x1c1/+0x1c2` bytes 0; `+0x1c4` = 0; `+0x1c8` = `0x3db851ec` (0.09f); `+0x1cc`,
`+0x1d0` = 0; `+0x1d4` byte 0; `ux::wgtsys::WidgetNode::WidgetNode` (`0x101d1c`) at `+0x1d8`;
`+0x314` byte 0, `+0x318` = 1, `+0x31c` = 1, `+0x320` = 0; `Vector2::Vector2(0,0)`
(`0x102a78`) at `+0x324`; `+0x32c` = 1, `+0x330` = 0, `+0x334` = 1, `+0x338` byte 1, `+0x33c`
= 0, `+0x340` = -1, `+0x344` = `+0x348` = `0x80000001`, `+0x34c` = 0, `+0x358`, `+0x35c` = 0,
`+0x360/+0x364` = `0x3e4ccccd` (0.2f), `+0x368` byte 1, `+0x369` byte 0, `+0x36a` byte 1,
`+0x36c/+0x370` and `+0x374/+0x378` = `Vector2::ZERO`, `+0x37c..+0x383` bytes 0, `+0x384`
byte 1, `+0x388` = -1, `+0x38c/+0x390/+0x394` = 0; `0x3e8aca(this+0x3a0)` zeroes
`+0x3a0/+0x3a4` at `0x3ea760`; `0x3ea604(this+0x350)` zeroes `+0x350/+0x354` at `0x3ea770`;
`+0x3a8` = `0x3f000000` (0.5f) at `0x3ea76c`;
`Widget::setParent(this+0x1d8, this)` (`0x102efc`) at `0x3ea778`; `+0x398` = 7 and `+0x39c` =
`0x3d8f5c29` (0.07f) at `0x3ea6f8/0x3ea7b2`; then three `BackupManager::Bkup_Read` calls:
record `0x01070436` -> `+0x390`, record `0x01070435` -> `+0x394` (each stored only on a
successful read) and record `0x010704fa`, whose byte replaces `+0x39c` with `byte/100.0f`
(`vcvt`/`vdiv` by `0x42c80000` = 100.0f at `0x3ea7c2..0x3ea7d4`). Exception path
`0x3ea7e4..0x3ea7f2` destroys `+0x1d8` (`0x3c82a0`) and the base (`0x3e7778`).

Destructor (`0x3eb30c`, code ends `0x3eb362`, pool `0x3eb378..0x3eb380`): `[this] = 0x133c908`
at `0x3eb31c`; the loop at `0x3eb334` calls `0x3eb25e(this+0x350)`, which unlinks and returns a
list node; while a node is returned, the object at `[node+8]` gets a virtual slot-0 call through
the helper `0x3ea828` (`ldr r3,[r0]; ldr r3,[r3]; blx r3`), then `free([node+8])` and
`free(node)`; then `[this+0x38c]` is freed when non-null, `[this+0x314]` is cleared,
`0x3c82a0(this+0x1d8)` destroys the `WidgetNode` and base D1 `0x3e7778` runs at `0x3eb35c`
(cleanup `0x3eb364..0x3eb374`). D2 is `0x3eb380` (`blx PLT 0x0fe384 = _ZN12GEN_GridListD1Ev`).

Base `GEN_AbstractList` C1 `0x3e8ad4` (0x4c B): calls `0x41cd84` at `0x3e8adc`, stores
`[this] = 0x133c550`, then builds four `ActionHandler`s at `+0x15c`, `+0x164`, `+0x16c`,
`+0x174`; its D1 `0x3e7778` stores the same vtable and calls `0x41cd50`, D2 `0x3e779c`.

## 7. `GEN_CacheInsBase` - `0x419c40` / `0x419b90`

Constructor (`0x419c40`, code ends `0x419c80`, pool `0x419c84..0x419c90`): base C1 `0x41cd84`
at `0x419c48`; `[this] = 0x1340b48` at `0x419c56`; `+0x15c` = `0x11012004` (an event id);
`+0x160`, `+0x164`, `+0x168`, `+0x16c`, `+0x170`, `+0x174`, `+0x178`, `+0x17c` = 0. No member
subobject is constructed; the exception-free tail at `0x419c80` is the only exit.

Destructor (`0x419b90`, code ends `0x419c02`): `[this] = 0x1340b48` at `0x419ba0`; the four
pointer members are released in this order with the slot zeroed after each:
`+0x16c`, `+0x170`, `+0x174` through their own vtable slot `+0x8` (`ldr r3,[r0]; ldr
r3,[r3,#8]; blx r3`), `+0x17c` with `operator delete` (`0x0fef74 = _ZdlPv`) directly, and
`+0x178` again through vtable `+0x8`; then base D1 `0x41cd50` at `0x419bfc` (cleanup
`0x419c04..0x419c0a`). D2 is `0x419c18` (`blx PLT 0x10252c = _ZN16GEN_CacheInsBaseD1Ev`).

## 8. No deleting destructor (D0) for these four classes

All four D2 bodies are exactly `push {r3,r4,r7,lr}; mov r4,r0; blx PLT(<own> D1Ev); mov r0,r4;
pop {r3,r4,r7,pc}` - `0x3c9860` through `0x103f48` (slot `0x136c7e0`), `0x3e1a34` through
`0x0ff59c` (`0x136b098`), `0x3eb380` through `0x0fe384` (`0x136aadc`), `0x419c18` through
`0x10252c` (`0x136bfa4`). They call the complete-object destructor and return without freeing
`this`, and no other body in the image calls one of those four D1 PLT slots together with
`_ZdlPv` (the only other callers are the derived-class destructors/constructors and the bulk
destroyers `0x3ee8c4`/`0x3eeb94`). The deleting-destructor idiom does exist in this image - it
is `call D1; blx 0x0fef74` (822 bodies, e.g. `0x5ec004` for `ux::gfxeng::ResourceUpdater`) -
but it is **not emitted for these four classes**, whose vtable slot 1 therefore holds the D2
wrapper. The same D2-in-slot-1 shape is used by the derived widgets `GEN_Balloon`
(`0x3d6780` -> PLT `0x104870`) and `GEN_IconBalloon` (`0x3c7854` -> PLT `0x0fd5d4`).

## 9. Sizes

The first field of each class's first derived constructor gives the exact `sizeof`:

| Class | Size | Derived constructor that proves it | Its vtable / typeinfo |
| --- | ---: | --- | --- |
| `GEN_Label` | `0x398` | `GEN_Balloon` C1 `0x3d6a8c` -> `0x3c8db8` at `0x3d6a96`, first own `ActionHandler` at `+0x398` | `0x133b050` / `0x133b1c0` "11GEN_Balloon" |
| `GEN_Icon` | `0x220` | `GEN_IconBalloon` C1 `0x3c7b70` -> `0x3e1a8c` at `0x3c7b7a`, `ActionHandler`s at `+0x220/+0x228/+0x230` | `0x133a5d0` / `0x133a750` "15GEN_IconBalloon" |
| `GEN_GridList` | `0x3ac` | `GEN_ContentsListBase` C1 `0x400d00` -> `0x3ea610` at `0x400d08` and `GEN_GridListContent` C1 `0x40133c` -> `0x3ea610` at `0x401344`, both `ActionHandler` at `+0x3ac` | `0x133e7b8` "20GEN_ContentsListBase", `0x133ea40` "19GEN_GridListContent" |
| `GEN_CacheInsBase` | `0x180` | `GEN_PanelZoom` C1 `0x3f5d14` -> `0x419c40` at `0x3f5d20`, first own member at `+0x180` | `0x133cf80` "13GEN_PanelZoom" |

Field layout summary: `+0x00` vptr; `AppWidgetBase` `+0x13c` `ActionHandler`, `+0x144`,
`+0x14c/+0x150/+0x154/+0x158` (its C1 `0x3fed20`: `+0x158` = `0x02e78155`, `+0x154` = 0x80);
`GeneralWidgetBase` adds no field (`0x41cd84` only re-points the vptr).

## 10. Shard effect

`docs/libobj-map/shards/O1C_gen_widgets_menus.json`: the eight entries listed in section 1 move
`LOCATED -> DECOMPILED` with `evidence: ["E8521"]`. No `vaddr`, `size`, name, the ABI item
`gen-menu-data-abi` (stays `DECOMPILED`, `E2748:O1C:menu-gen`) or any other item is touched; the
shard has no `functions` block, so no function count moves. The per-item rows - the eight
exports plus every base-chain body read above - are in `docs/libobj-map/O1C-gen-lifecycle.jsonl`.

## 11. Open questions

- The `.bss`/`.data` singletons behind the member helpers (`0x3c8ad0` + `0x600398`,
  `0x5fece4`, `0x3eb25e`'s list owner) and the concrete classes of the four `GEN_CacheInsBase`
  pointer members (`+0x16c`, `+0x170`, `+0x174`, `+0x178`, all polymorphic and released through
  vtable `+0x8`, `+0x17c` through `_ZdlPv`) were not traced.
- The meaning of the `GEN_CacheInsBase` field `+0x15c = 0x11012004`, of the `GEN_GridList`
  sentinels `0x80000001` (`+0x344/+0x348`) and of the `BackupManager` records
  `0x01070cc7`, `0x01071b9e/9f/0` and `0x01071c4e`, `0x01070435/36/fa` is not established.
- Who deletes these widgets, and whether slot 1 (a D2 that does not free) is ever invoked by a
  `delete` expression, is not established; no `D0` body exists for them.
- No byte was executed, so none of the eight can move past `DECOMPILED` without a linked
  Unicorn replay of the E2749 kind.
