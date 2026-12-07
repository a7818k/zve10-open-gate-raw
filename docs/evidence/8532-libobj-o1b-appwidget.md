# E8532 - libObj.so shard O1B: the AppWidgetBase widget/list/event bodies

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of seven exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses), every export `st_value` odd
  (Thumb). No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** seven export items move `LOCATED -> DECOMPILED`. Every body was read to its
  last byte, including literal pools and landing pads, and cross-checked with the
  project's `libobj.py decompile` reading aid for `0x003fe860` (its C was confirmed against
  the disassembly, never cited alone). Nothing is `SPEC_READY`: no original byte was
  executed here.
- **Related:** E8520 (the `AppWidgetBase` constructor/destructor, `LayoutableWidgetBase`
  and `ViewBase` lifecycle; it establishes the vtable base `0x0133e560`, address point
  `0x0133e568`, RTTI `0x0133e670` and the `D1`/`D0` slots, not re-graded here); E8511 and
  E8512 (the O1B `InputService` bodies; their `Event(id, 4, 0)` and `0x11012xxx`/`0x11013xxx`
  code families are consistent with §5 below); E2749 (the `linked-functions.jsonl` rows
  these addresses already have, left at `LOCATED`). Nothing here contradicts them.

## 1. Input and the exact extents

| Item (shard O1B) | Address | ELF `st_size` | Bytes read |
| --- | --- | ---: | --- |
| `_ZN13AppWidgetBase17getUserWidgetTypeEv` | `0x003fe860` | 14 | `0x003fe860..0x003fe86e` |
| `_ZN13AppWidgetBase23__onDumpElementPropertyERN2ux4core16TDoubleEndedListINS_21PropertyListContainerENS1_13TLinkAccessorIS3_EEEE` | `0x003fe87a` | 14 | `0x003fe87a..0x003fe888` |
| `_ZN13AppWidgetBase13createOwnListEv` | `0x003fe97c` | 14 | `0x003fe97c..0x003fe98a`, 2 B padding `0x003fe98a..0x003fe98c` (`movs r0,r0`) |
| `_ZN13AppWidgetBase9pushEventEmP9ParamList` | `0x003fe98c` | 132 | code `0x003fe98c..0x003fe9f8`, landing pad `0x003fe9f8..0x003fea02`, literals `0x003fea04..0x003fea10` |
| `_ZN13AppWidgetBase23WriteWgtBlogDataHex32x4Easiiii` | `0x003feb9c` | 96 | `0x003feb9c..0x003febfc` (no literal pool) |
| `_ZN13AppWidgetBase10setArenaIDEh` | `0x003fedea` | 94 | `0x003fedea..0x003fee48` (no literal pool) |
| `_ZN13AppWidgetBase15pushOwnListItemEPS_` | `0x003fef92` | 38 | `0x003fef92..0x003fefb8` (no literal pool) |

The two `.dynsym` sizes that the index extends past one byte (`0x003fe861`, `0x003fe87b`,
`0x003fe97d`, `0x003fe98d`, `0x003feb9d`, `0x003fedeb`, `0x003fef93`) are the Thumb-tagged
`st_value`s of exactly these seven symbols; the shard `vaddr`/`size` fields are unchanged.

**Addressing note (used for every `.data.rel.ro`/`.got` citation below).** `.text`,
`.plt`, `.init` and `.fini` have `sh_offset == sh_addr`, but `.data.rel.ro`, `.got` and
`.data` do not: `.data.rel.ro` is `Addr 0x012fdb00 / Off 0x012f5b00`, `.got`
`Addr 0x0136a320 / Off 0x01362320`, `.data` `Addr 0x01373d80 / Off 0x0136bd80`, i.e. the
file offset is the load address minus `0x8000`. Reading those sections at the load address
yields neighbouring bytes; every vtable/GOT word below was read at `Addr - 0x8000` and its
`R_ARM_ABS32`/`R_ARM_RELATIVE` relocation applied.

## 2. The `AppWidgetBase` vtable and the slots these bodies use

`_ZTV13AppWidgetBase` is not exported, but the vtable is fixed by E8520's constructor
`0x003fecc8`, which loads GOT slot `0x013737c0` (`.rel.dyn` `R_ARM_RELATIVE`, addend
`0x0133e560`; stores at `0x003fecdc`/`0x003fece0`) and writes base `+8` as the vptr.
That vtable is: offset-to-top `0` at `0x0133e560`, typeinfo `0x0133e670` at `0x0133e564`
(name `0x00f24dab` "13AppWidgetBase", base `_ZTI21AbstractAppWidgetBase`), address point
`0x0133e568`. Entries were resolved through the `.rel.dyn` `R_ARM_ABS32`/`R_ARM_RELATIVE`
relocations (the file words of relocated slots are link-time addends and are not used raw).

| Slot | Word address | Content | Meaning |
| --- | --- | --- | --- |
| `+0x00` | `0x0133e568` | `0x003fe8a5` | `D1` (E8520) |
| `+0x04` | `0x0133e56c` | `0x003fe8c9` | `D0` (E8520) |
| `+0x50` | `0x0133e5b8` | `0x003fe861` | `getUserWidgetType` (this item) |
| `+0xb0` | `0x0133e618` | `__cxa_pure_virtual` (`R_ARM_ABS32`, `SHN_UNDEF`, `st_value` 0) | abstract placeholder, **overridden by concrete classes** |
| `+0xb4` | `0x0133e61c` | `0x003fee91` | `setViewId(int)` (writes `this+0x14c`, `0x003fee94`) |
| `+0xd0` | `0x0133e638` | `0x003fe853` | `notifySetArenaID(uchar)`, empty body `0x003fe852..0x003fe858` |
| `+0xd4` | `0x0133e63c` | `0x003fe859` | `canUseCustomArena()`, body `movs r0,#1` (`0x003fe85a`) |
| `+0xd8` | `0x0133e640` | `0x003fe86f` | `widgetUserTest(Event*)`, empty |
| `+0xdc` | `0x0133e644` | `0x003fedcb` | `widgetUserTest(ParamList const*)` |
| `+0xe0` | `0x0133e648` | `0x003fe875` | `widgetUserTestCustom(ParamList const*)`, empty |
| `+0xec` | `0x0133e654` | `0x003fe87b` | `__onDumpElementProperty` (this item) |
| `+0xf0` | `0x0133e658` | `0x003fe889` | `__onDumpElementPropertyCustom`, empty stub `0x003fe888..0x003fe88e` |
| `+0xf4` | `0x0133e65c` | `0x003fe80b` | `registerOwnListItem`, empty stub `0x003fe80a..0x003fe810` |
| `+0xf8` | `0x0133e660` | `0x003fe81d` | unnamed empty stub `0x003fe81c..0x003fe822` |
| `+0xfc` | `0x0133e664` | `0x003fe811` | unnamed empty stub `0x003fe810..0x003fe816` |
| `+0x100` | `0x0133e668` | `0x003fe88f` | `beepPlay(int)` |

The empty stubs are the five identical bodies `push {r7,lr}; add r7,sp,#0; pop {r7,pc}` at
`0x003fe80a`, `0x003fe810`, `0x003fe816`, `0x003fe81c` and `0x003fe83e`, and the empty
virtuals `0x003fe84c`/`0x003fe852`; `getItemID` (`0x003fe822`, `ldr.w r0,[r0,#0x150]`) and
`setItemID` (`0x003fe82c`) sit between them. A derived vtable that reproduces this layout is
`0x0133a4b0` (offset-to-top `0`, typeinfo `0x0133a5c0`, name `0x00f22aec`
"20ContentListManagerTp", address point `0x0133a4b8`): it keeps
`getUserWidgetType` at `+0x50` (site `0x0133a508`) and the empty hooks at `+0xec..+0xfc`,
but installs `0x0041cd3d` at `+0xb0` (site `0x0133a568`), whose body is
`push {r7,lr}; movs r0,#1; add r7,sp,#0; pop {r7,pc}` — i.e. a concrete class answers the
`+0xb0` virtual with the user widget type `1`. The word at `0x0133e618` is *not* a raw
zero: `.rel.dyn` holds an `R_ARM_ABS32` there against `__cxa_pure_virtual`
(`SHN_UNDEF`, `st_value` 0), so the base class slot resolves to the libc++abi trap, and a
concrete class must override it before the §3 body can be called on an object of that class.

`R_ARM_ABS32` pointer sites for these seven bodies were taken from the image's relocation
tables, not from the existing index: `getUserWidgetType` at `0x0133e5b8` (and in derived
vtables, first at `0x0133a508`), `__onDumpElementProperty` at `0x0133e654` (derived
`0x0133a5a4`). None of the other five is a vtable entry, but they are **not** dead code:
all five are reached in-image through their own PLT stubs, which the `refs` index does not
resolve (it records the stub address, not the bound symbol). Each stub is an
`R_ARM_JUMP_SLOT` veneer whose `.rel.plt` entry names the function; the counts below are
the `bl`/`blx` sites in `.text` that target the stub (project index and an independent
chunked Capstone sweep agree):

| Body | PLT stub | `.rel.plt` slot | Sites | Examples |
| --- | --- | ---: | --- | --- |
| `createOwnList` | `0x000fdda0` | `0x0136a8f8` | 31 | `0x003c7c3c` (`GEN_IconBalloon::GEN_IconBalloon()`), `0x003ccad0` (`GEN_BarScroll`), `0x003e105a` (`GEN_Calendar`) |
| `pushEvent` | `0x0010335c` | `0x0136c418` | 7 | `0x003c54d8`, `0x003d8084`, `0x003eff1c`, `0x004106a4`, `0x004172fe`, `0x0041747c`, `0x0041772a` |
| `WriteWgtBlogDataHex32x4` | `0x000ff0cc` | `0x0136af14` | 15 | `0x003c5432` (first), `0x003d7650`, `0x004036f2` (`GEN_CacheInsImg::initializeImageData()`), `0x00412dfe` (`LayoutableWidgetBase::activeWidgetUpdateAll`) |
| `setArenaID` | `0x000ff254` | `0x0136af8c` | 6 | `0x003eb0b8`, `0x003d9782`, `0x003e9156`, `0x0041480e`, `0x0041a4a0` (`GEN_FlexItemMove::createListItem()`), plus the self re-entry `0x003fee36` |
| `pushOwnListItem` | `0x00104234` | `0x0136c8d0` | 26 | `0x003c8282` (first), `0x003c828c`, `0x003cc674`, `0x003d77f4`, `0x0041681e` |

So the five are live dispatcher/allocation helpers called by the `GEN_*` widget constructors
and by framework code; what they do is the thin action decoded in §5..§9.

## 3. `AppWidgetBase::getUserWidgetType()` - `0x003fe860`

```
0x003fe860  ldr r3,[r0]          ; r3 = vptr
0x003fe862  push {r7,lr}
0x003fe864  add r7,sp,#0
0x003fe866  ldr.w r3,[r3,#0xb0]  ; slot +0xb0
0x003fe86a  blx r3               ; tail dispatch, r0 = this, r1.. untouched
0x003fe86c  pop {r7,pc}          ; returns the callee's r0
```

No constant, no literal pool, no other callee. `+0xb0` resolves to `__cxa_pure_virtual` in
AppWidgetBase's own vtable (`R_ARM_ABS32` at `0x0133e618` against the undefined symbol) and
is overridden by concrete classes (§2), so on a concrete object the body returns the class's
user widget type; the same slot is the one tested in §8. The derived stub `0x0041cd3c`
returns `1`, which is one of the two values §8 accepts.

## 4. `AppWidgetBase::__onDumpElementProperty(...)` - `0x003fe87a`

```
0x003fe87a  ldr r3,[r0]
0x003fe87c  push {r7,lr}
0x003fe87e  add r7,sp,#0
0x003fe880  ldr.w r3,[r3,#0xf0]
0x003fe884  blx r3
0x003fe886  pop {r7,pc}
```

A pure forwarder: `this` in `r0` and the `TDoubleEndedList<PropertyListContainer, ...>`
reference in `r1` pass through unchanged to slot `+0xf0`, which is
`__onDumpElementPropertyCustom` `0x003fe888` in this build (`0x003fe888` is the empty
6-byte stub `push {r7,lr}; add r7,sp,#0; pop {r7,pc}`), so the non-custom entry point has no
effect of its own. The body is itself slot `+0xec`.

## 5. `AppWidgetBase::pushEvent(unsigned long, ParamList*)` - `0x003fe98c`

```
0x003fe98c  push.w {r4,r5,r6,r7,r8,lr}
0x003fe990  mov r4,r2             ; paramList
0x003fe992  ldr r2,[pc,#0x70]     ; literal 0x11012004 at 0x003fea04
0x003fe994  add r7,sp,#0
0x003fe996  ldr r5,[pc,#0x70]     ; literal 0x00f6b97e at 0x003fea08 (GOT-base delta)
0x003fe998  mov r6,r0             ; r6 = this
0x003fe99a  cmp r1,r2             ; type == 0x11012004 ?
0x003fe99c  mov r3,r1
0x003fe99e  add r5,pc             ; r5 = 0x0136a320 (.got base)
0x003fe9a0  beq 0x003fe9de
0x003fe9a2  ldr.w r1,[r6,#0x14c]  ; view id (written by setViewId 0x003fee94)
0x003fe9a8  mov.w r0,#0x13000000
0x003fe9ac  bl 0x0034e00c         ; encoder (see below)
0x003fe9b2  movs r0,#0x10
0x003fe9b4  blx 0x000fd974        ; operator new(0x10)
0x003fe9c0  blx 0x000fce20        ; Event::Event(id, 4, 0)
0x003fe9c8  blx 0x000ffde4        ; Event::setParamList(paramList)
0x003fe9cc  ldr r3,[pc,#0x3c]     ; literal 0x00006d24 at 0x003fea0c
0x003fe9d2  ldr r3,[r5,r3]        ; .got 0x01371044 = g_pEvtMgr (R_ARM_GLOB_DAT)
0x003fe9d4  ldr r0,[r3]           ; *g_pEvtMgr
0x003fe9d6  pop.w {r4,r5,r6,r7,r8,lr}
0x003fe9da  b.w 0x00100d5c        ; EventManager::push(event, true)
```

The encoder is the unnamed 26-byte leaf `0x0034e00c..0x0034e026`
(`mov r3,r0; bic r0,r2,#0xfe0; bic r0,r0,#0x1f; cbnz r0,...; lsls r1,r1,#0xc;
adds r2,r2,r1; adds r2,r2,r3`), i.e. `id < 0x1000 ? 0x13000000 + (viewId<<12) + id : id`;
the two `bic`s (`bic r0,r2,#0xfe0` then `bic r0,r0,#0x1f`) clear `0xfff` and leave
`r2 & 0xfffff000`, so the shift applies only while the high bits are clear. Arguments to
`Event::Event(unsigned long, unsigned char, unsigned char)` are
`(encoded id, 4, 0)` — the same `Event(code, 4, 0)` shape E8501 and E8511 record. The body
is reached by the seven `bl`/`blx` sites through PLT stub `0x0010335c` (`.rel.plt` slot
`0x0136c418`, §2), e.g. `0x003c54d8`.

The sentinel path is the branch target `0x003fe9de`: `cbz r4,0x003fe9f2` (null paramList →
`r0 = r4 = 0`), otherwise `ParamList::~ParamList()` `0x00101c0c` at `0x003fe9e2`,
`operator delete(void*)` `0x000fef74` at `0x003fe9e8`, `movs r0,#0` at `0x003fe9ec` and
return. So `0x11012004` is a "do not post" type: the parameter list is consumed and `0` is
returned. `0x11012004` is sited only in this function's pool here (literal `0x003fea04`);
as a plain 4-byte value it occurs 32 times in the file, and its siblings `0x11012000`
(E8520's `ViewBase` ctor argument) and `0x11013001` (E8512) belong to the same `0x1101xxxx`
event-code family. The exception landing pad `0x003fe9f8..0x003fea02` deletes the fresh
`Event` (`0x000fef74`) and calls `__cxa_end_cleanup` `0x000fee50`. The three pool words are
`0x003fea04 = 0x11012004`, `0x003fea08 = 0x00f6b97e`, `0x003fea0c = 0x00006d24`.

## 6. `AppWidgetBase::WriteWgtBlogDataHex32x4(char, short, int, int, int, int)` - `0x003feb9c`

Arguments: `r0 = this`, `r1 = char`, `r2 = short`, `r3 = int#1`, stack `[sp+0] = int#2`,
`[sp+4] = int#3`, `[sp+8] = int#4`. The prologue (`push {r4,r5,r7,lr}`, `sub sp,#0x18`)
puts the frame at `r7 = sp-0x28`, so the three stack words are read at `r7+0x28/+0x2c/+0x30`
(`0x003feba4`, `0x003feba6`, `0x003feba2`) into `r5`/`r4`/`r0`. The record is the 20 bytes at
`r7+4`:

| Bytes | Content | Store site |
| --- | --- | --- |
| `+0` | the `char` argument | `0x003feba8` |
| `+1` | `0xff` | `0x003febae` (constant `movs r1,#0xff` at `0x003febaa`) |
| `+2..+3` | big-endian `short` (`+2` = `>>8`, `+3` = low) | `0x003febb6`, `0x003febac` |
| `+4..+7` | big-endian `int#1` (`>>24, >>16, >>8, low`) | `0x003febba`, `0x003febc0`, `0x003febe8`, `0x003febb2` |
| `+8..+11` | big-endian `int#2` | `0x003febc6`, `0x003febca`, `0x003febce`, `0x003febea` |
| `+12..+15` | big-endian `int#3` | `0x003febd2`, `0x003febd6`, `0x003febda`, `0x003febec` |
| `+16..+19` | big-endian `int#4` | `0x003febde`, `0x003febe2`, `0x003febe4`, `0x003febee` |

Then `r1 = r7+4` (`0x003febb8`), `r0 = 5` (`0x003febe6`) and
`blx 0x000ffedc` (`0x003febf0`) = `setBlogData`, the PLT stub whose `.rel.plt` slot
`0x0136b37c` binds the exported `setBlogData` `0x00847e68`. That provider indexes a
per-id length table at `0x01002e38` (`add r3,pc` at `0x00847e7a`), rejects ids `> 0xe`
(`cmp r0,#0xe` at `0x00847e68`), and table entry `5` is `20`, exactly the record the caller
built. Frame teardown `0x003febf4..0x003febfa`. No `this` use beyond the ABI slot: the body
never reads `[r0]`. It is called from 15 `bl`/`blx` sites through PLT stub `0x000ff0cc`
(`.rel.plt` slot `0x0136af14`, §2), e.g. `0x003d7650` and
`0x004036f2` (`GEN_CacheInsImg::initializeImageData()`).

## 7. `AppWidgetBase::createOwnList()` - `0x003fe97c`

```
0x003fe97c  ldr r3,[r0]
0x003fe97e  push {r7,lr}
0x003fe980  add r7,sp,#0
0x003fe982  ldr.w r3,[r3,#0xf4]
0x003fe986  blx r3
0x003fe988  pop {r7,pc}
```

Slot `+0xf4` is `registerOwnListItem` `0x003fe80a`, an empty stub in this build, so the
call has no effect; `0x003fe98a..0x003fe98c` is alignment padding (`movs r0,r0`), which is
why the ELF size is 14 while the index row ends at `0x003fe98c`. The function is **not** a
vtable slot, but it is called in-image: 31 `bl`/`blx` sites target its PLT stub
`0x000fdda0` (`.rel.plt` slot `0x0136a8f8`, §2), the first at `0x003c7c3c` in
`GEN_IconBalloon::GEN_IconBalloon()`, further ones in `GEN_BarScroll` (`0x003ccad0`),
`GEN_Calendar` (`0x003e105a`), `GEN_IconLoop`, `GEN_EditBox`, `GEN_FlexItemMove` and the
other `GEN_*` constructors — its effective action is only the empty `+0xf4` hook.

## 8. `AppWidgetBase::setArenaID(unsigned char)` - `0x003fedea`

```
0x003fedea  push {r3,r4,r5,r6,r7,lr}
0x003fedee  ldr r3,[r0]           ; vptr
0x003fedf2  strb.w r1,[r4,#0x154] ; arena id field (getArenaID 0x003feaa2 reads it)
0x003fedf6  mov r5,r1
0x003fedf8  ldr.w r3,[r3,#0xd0]   ; slot +0xd0 = notifySetArenaID 0x003fe852 (empty)
0x003fedfc  blx r3                ; (this, id)
0x003fedfe  add.w r0,r4,#0x144    ; list object = this+0x144
0x003fee02  bl 0x003fed78         ; node = *(this+0x144)   (head)
0x003fee06  b 0x003fee40          ; loop test
0x003fee08  ldr r6,[r4,#8]        ; w = node->widget
0x003fee0c  ldr r3,[r6] / ldr.w r3,[r3,#0xb0] / blx r3   ; w->vptr[0xb0]()
0x003fee14  cmp r0,#1 / beq 0x003fee26
0x003fee18  ldr r3,[r6] / ldr.w r3,[r3,#0xb0] / blx r3   ; called a second time
0x003fee22  cmp r0,#2 / bne 0x003fee3a
0x003fee26  ldr r3,[r6] / ldr.w r3,[r3,#0xd4] / blx r3   ; w->vptr[0xd4](), canUseCustomArena
0x003fee30  cbz r0,0x003fee3a
0x003fee32  mov r0,r6 / mov r1,r5
0x003fee36  blx 0x000ff254        ; AppWidgetBase::setArenaID(w, id)  (self, via .rel.plt)
0x003fee3a  mov r0,r4 / bl 0x003fed86   ; node = *node   (next)
0x003fee40  mov r4,r0 / cmp r0,#0 / bne 0x003fee08
0x003fee46  pop {r3,r4,r5,r6,r7,pc}
```

List helpers, all without a `.dynsym` name: `0x003fed78` = `return *p` (head),
`0x003fed86` = `bl 0x003fed80; ldr r0,[r0]` (`0x003fed80` is a no-op `push/add/pop`), so it
returns `*node`, the next pointer. Nodes are 12 bytes with the widget at `+8` (§9), so the
walk touches `node+0` (next) and `node+8` (widget) only.

The recursive call goes through PLT stub `0x000ff254`; that stub's `.rel.plt` entry at
`0x0136af8c` names `_ZN13AppWidgetBase10setArenaIDEh` itself (own definition, GLOBAL FUNC,
default visibility), so the call is the interposable form of a direct self-call: every
child is re-entered on the same non-virtual `AppWidgetBase::setArenaID` body, which is why
the walk recurses into each child's own `this+0x144` list. The two accepted widget types are
`1` and `2` from the `+0xb0` virtual of §3; `+0xd4` is `canUseCustomArena` `0x003fe858`
(`movs r0,#1`), so the test passes for this base implementation. Besides the self re-entry
`0x003fee36`, the same stub is called from five other sites — `0x003d9782`, `0x003e9156`,
`0x003eb0b8`, `0x0041480e` and `0x0041a4a0`
(`GEN_FlexItemMove::createListItem()`) — six `bl`/`blx` sites in all (§2).

## 9. `AppWidgetBase::pushOwnListItem(AppWidgetBase*)` - `0x003fef92`

```
0x003fef92  ldr r3,[r0]
0x003fef98  ldr.w r3,[r3,#0xfc]   ; slot +0xfc = 0x003fe810 (empty stub)
0x003fefa0  blx r3
0x003fefa2  movs r0,#0xc
0x003fefa4  blx 0x000feea8        ; malloc(0xc)
0x003fefaa  str r5,[r0,#8]        ; node->widget = item
0x003fefac  add.w r0,r4,#0x144    ; list object
0x003fefb0  pop.w {r4,r5,r7,lr}
0x003fefb4  b.w 0x003fef64        ; append(list, node)
```

`0x003fef64..0x003fef90` is the intrusive append (`list = this+0x144`):

```
0x003fef6a  mov r0,r1 / mov r5,r1
0x003fef6e  bl 0x003fed80         ; no-op
0x003fef74  str r3(=0),[r0]       ; node->next = 0
0x003fef78  bl 0x003fef10         ; returns node+4 (the previous/back link)
0x003fef7c  ldr r3,[r4,#4]        ; list->tail
0x003fef7e  str r3,[r0]           ; node->prev = old tail
0x003fef80  ldr r0,[r4,#4] / cbz r0,0x003fef8c
0x003fef84  bl 0x003fed80
0x003fef88  str r5,[r0]           ; old tail->next = node
0x003fef8c  str r5,[r4]           ; else list->head = node
0x003fef8e  str r5,[r4,#4]        ; list->tail = node
```

So the node layout is `{next +0, prev +4, widget +8}` (the same fields §8 reads), the list
object is `{head +0, tail +4}` at `this+0x144` and insertion is at the tail. The
`+0xfc` virtual is empty here (`0x003fe810..0x003fe816`), so the base has no hook effect.
The function is not a vtable slot, but it is called in-image: 26 `bl`/`blx` sites target its
PLT stub `0x00104234` (`.rel.plt` slot `0x0136c8d0`, §2), the first at `0x003c8282` (two
calls in that one function, the second at `0x003c828c`), then `0x003cc674`, `0x003d77f4`,
`0x0041681e` and the rest, i.e. the `GEN_*` widget constructors and
`GEN_FlexItemMove::createListItem()` are the item producers that fill the list.

## 10. Shard effect

`docs/libobj-map/shards/O1B_ux_viewbase_input.json`: the seven export entries above move
`LOCATED -> DECOMPILED` with `evidence: ["E8532"]`. No `vaddr`, `size`, `symbol`,
`cpp_class`, no other export and no `abi_items` entry is touched; `ux-viewbase-abi` stays
`LOCATED`. The shard's `functions` block is the indexer's and is left byte-identical
(`total 407, unmapped 0, located 213, decompiled 75, spec_ready 119`); these are export
items and `functions.unmapped` is already 0, so no function count moves.
`docs/libobj-map/O1B-appwidget.jsonl` carries one row per address (7 rows) with the facts
above, `evidence: ["E8532"]` and `claim: "C8532"`. `linked-functions.jsonl` keeps its
E2749 rows at `LOCATED`, exactly as E8501 and E8520 left theirs. Nothing is `SPEC_READY`
because no byte was executed.

## 11. Open questions

- The meaning of the sentinel event type `0x11012004` (literal `0x003fea04`) is not
  established by this body: it is the only value that suppresses the post and consumes the
  `ParamList`. The related `0x11012000` (E8520) and `0x11013001` (E8512) constants suggest a
  code family, but no producer/consumer of `0x11012004` is read here.
- Which concrete classes override slot `+0xb0`, and with which values, is open beyond the
  one sample §2 reads (`ContentListManagerTp`'s vtable `0x0133a4b0` installs `0x0041cd3d`,
  returning `1`).
- `createOwnList` and `pushOwnListItem` reach empty `+0xf4`/`+0xfc` hooks in this build, so
  their effective action is the allocation/append only; both are nevertheless live (31 and
  26 PLT-stub call sites, §2), and whether a derived vtable fills those hooks is not
  established.
- The list at `this+0x144` is read by `0x003fed78`/`0x003fed86`/`0x003fef10` and filled by
  the 26 `pushOwnListItem` call sites of §9; the E2749 `deleteOwnList` row `0x003fef44`
  walks the same list and is not re-graded here.
