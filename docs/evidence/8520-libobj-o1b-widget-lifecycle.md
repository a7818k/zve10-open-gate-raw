# E8520 - libObj.so shard O1B: the ViewBase / LayoutableWidgetBase / Widget lifecycle bodies

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of six exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses), every export `st_value` odd
  (Thumb). No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** six export items are `LOCATED -> DECOMPILED`. Every body was read to its last
  byte and cross-checked with the project's `libobj.py decompile` reading aid (its C was
  confirmed against the disassembly, never cited alone). Nothing is `SPEC_READY`: no
  original byte was executed here.
- **Related:** E8501 (the already graded `ViewBase` model bridge; it establishes the
  meanings of the `+0x100` container and the `.bss` counter `0x013ef0b4`, not re-graded
  here); E2749 (the `linked-functions.jsonl` rows these addresses already have, left at
  `LOCATED`); E2746 (PLT/GOT table of this image). E8501 is not contradicted.

## 1. Input and the exact extents

| Item (shard O1B) | Address | ELF `st_size` | Bytes read (code, landing pad, literal pool) |
| --- | --- | ---: | --- |
| `_ZN8ViewBaseC2EP11ViewManager` | `0x003edbac` | 208 | `0x003edbac..0x003edc3e` code, `0x003edc42..0x003edc68` landing pad, literals `0x003edc6c..0x003edc7c` |
| `_ZN8ViewBaseD2Ev` | `0x003edab4` | 212 | `0x003edab4..0x003edb4e` code, `0x003edb50..0x003edb7c` landing pad, literals `0x003edb80..0x003edb88` |
| `_ZN20LayoutableWidgetBaseC2Ev` | `0x00413280` | 184 | `0x00413280..0x00413302` code, `0x00413306..0x00413328` landing pad, literals `0x0041332c..0x00413338` |
| `_ZN20LayoutableWidgetBaseD2Ev` | `0x004130f8` | 208 | `0x004130f8..0x00413198` code, `0x0041319a..0x004131ba` landing pad, literals `0x004131c0..0x004131c8` |
| `_ZN2ux6wgtsys6WidgetC1Ev` | `0x005ed624` | 172 | `0x005ed624..0x005ed6c0` code, literals `0x005ed6c4..0x005ed6d0` |
| `_ZN2ux6wgtsys6WidgetD2Ev` | `0x005ed5e0` | 52 | `0x005ed5e0..0x005ed608` code, literals `0x005ed60c..0x005ed614` |

The `functions` block of the shard is not touched: it is `total 407, unmapped 0`, these six
are `.dynsym` export items, and no `functions.unmapped -> another state` movement happens.
Consequently no new function ledger is required and none is added (`linked-functions.jsonl`
already carries these six rows as `LOCATED` from E2749).

**Correction to the brief for `Widget::Widget()`.** The index merges `0x005ed624..0x005ed77c`
into one function row (344 B), but the disassembly shows two complete constructor bodies:

- `0x005ed624..0x005ed6c0` (`pop.w` at `0x005ed6c0`, literals to `0x005ed6d0`) is the
  exported `_ZN2ux6wgtsys6WidgetC1Ev`; its ELF `st_size` 172 ends exactly at `0x005ed6d0`.
- `0x005ed6d0..0x005ed77c` (its own `push.w` prologue at `0x005ed6d0`, `pop.w` at
  `0x005ed76c`, literals to `0x005ed77c`) is a second body, the `C2` variant. It is called
  from `AbstractAppWidgetBase`'s `C2` `0x00842434` at `0x0084243c` and from `0x003e4e58`,
  and it differs in one call: it calls `WidgetBase`'s `C2` `0x00606744` at `0x005ed6dc`,
  whereas the exported `C1` calls `0x006066cc` at `0x005ed630`. The ELF size word is
  therefore not short; the 344-byte index extent is two functions, and only the first 172
  bytes are this item.

## 2. Vtables, RTTI and every vptr store

All addresses below are `.data.rel.ro` file words (load base 0). A vtable base is the word
loaded through the GOT; the address point is base `+8`; the two words at base `+0`/`+4` are
offset-to-top and the RTTI pointer. `D1` denotes the complete-object destructor slot and
`D0` the deleting-destructor slot; the shard exports only the `D2/C2` bodies.

| Class | GOT slot (place) | GOT value (vtable base) | Address point | RTTI object / name | D1 slot | D0 slot |
| --- | --- | --- | --- | --- | --- | --- |
| `ViewBase` primary | `0x013700f8` | `0x0133cb48` | `0x0133cb50` | `0x0133cc28` `_ZTI8ViewBase`, name `0x00f2441c` "8ViewBase" | `0x0133cb70` = `0x003edab5` | `0x0133cb74` = `0x003edb91` |
| `ViewBase` secondary (`this+0x28`) | - | `0x0133cc18` (offset-to-top `0xffffffd8` = -`0x28`) | `0x0133cc20` | `0x0133cc1c` -> `_ZTI8ViewBase` | `0x0133cc20` = `0x003edb89` | `0x0133cc24` = `0x003edba5` |
| `LayoutableWidgetBase` | `0x0136e900` | `0x01340368` | `0x01340370` | `0x01340500` `_ZTI20LayoutableWidgetBase`, name `0x00f25508` "20LayoutableWidgetBase" | `0x01340370` = `0x004130f9` | `0x01340374` = `0x004131c9` |
| `ux::wgtsys::Widget` | `0x01370ce4` | `0x0134a1a0` | `0x0134a1a8` | `0x0134a194` `_ZTIN2ux6wgtsys6WidgetE`, name `0x00fa5bb2` "N2ux6wgtsys6WidgetE" | `0x0134a1a8` = `0x005ed5e1` | `0x0134a1ac` = `0x005ed615` |
| `EventFilter` (base of `ViewBase` at `+0x28`; also the heap object at `LayoutableWidgetBase+0x160`) | - | `0x0133acb8` | `0x0133acc0` | `0x0133acc8`, name `0x00f231ea` "11EventFilter" | `0x0133acc0` = `0x003cb239` | `0x0133acc4` = `0x003cb279` |
| `UpdateInfoFilter` (`ViewBase+0xf0`, `LayoutableWidgetBase+0x164`) | - | `0x0133fc70` | `0x0133fc78` | `0x0133fc80`, name `0x00f252d6` "16UpdateInfoFilter" | `0x0133fc78` = `0x0040917d` | `0x0133fc7c` = `0x004091a1` |
| `AppWidgetBase` (base of `LayoutableWidgetBase`) | - | `0x0133e560` | `0x0133e568` | `0x0133e670`, name `0x00f24dab` "13AppWidgetBase", base `_ZTI21AbstractAppWidgetBase` | `0x0133e568` = `0x003fe8a5` | `0x0133e56c` = `0x003fe8c9` |
| `ux::wgtsys::WidgetBase` (base of `Widget`) | - | `0x0134b808` | `0x0134b810` | `0x0134b800`, name `0x00fa6fd2` "N2ux6wgtsys10WidgetBaseE" | `0x0134b810` = `0x00606b11` | `0x0134b814` = `0x00606b61` |
| `ux::gfxeng::Node` (`Widget+0x30`, `Widget+0xb0`) | - | `0x0134a3c8` | `0x0134a3d0` | `0x0134a430`, name `0x00fa5e45` "N2ux6gfxeng4NodeE" | `0x0134a3d0` = `0x0078cf4d` | `0x0134a3d4` = `0x005f0389` |

`_ZTI8ViewBase` (`0x0133cc28`) is a `__vmi_class_type_info` with `base_count = 2` and base
records `{_ZTI4View, 0x02}` (offset 0, public) and `{0x0133acc8 (EventFilter), 0x2802}`
(offset `0x28`, public). `_ZTI20LayoutableWidgetBase` (`0x01340500`) is a
`__si_class_type_info` whose single base is `0x0133e670` (`AppWidgetBase`), and
`_ZTIN2ux6wgtsys6WidgetE` (`0x0134a194`) is a `__si_class_type_info` whose base is
`0x0134b800` (`WidgetBase`). The `ViewBase` secondary vtable belongs to that `EventFilter`
subobject and its two slots are the non-virtual thunks below.

**Vptr stores made by the six bodies**

| Body | Store | Value |
| --- | --- | --- |
| `ViewBase` ctor | `str r2,[r4]` at `0x003edbd6` | `0x0133cb50` (`GOT 0x013700f8` value `0x0133cb48` + 8) |
| `ViewBase` ctor | `str r3,[r4,#0x28]` at `0x003edbd8` | `0x0133cc20` (same GOT value + `0xd8`) |
| `ViewBase` dtor | `str r2,[r0]` at `0x003edaca` | `0x0133cb50` |
| `ViewBase` dtor | `str r3,[r0,#0x28]` at `0x003edacc` | `0x0133cc20` |
| `LayoutableWidgetBase` ctor | `str r3,[r4]` at `0x0041329e` | `0x01340370` (`GOT 0x0136e900` value `0x01340368` + 8) |
| `LayoutableWidgetBase` dtor | `str r3,[r0]` at `0x0041310a` | `0x01340370` |
| `Widget` ctor | `str r3,[r5],#0x30` at `0x005ed644` | `0x0134a1a8` (`GOT 0x01370ce4` value `0x0134a1a0` + 8), `r5` becomes `this+0x30` |
| `Widget` dtor | `str r3,[r0],#0xb0` at `0x005ed5f0` | `0x0134a1a8`, `r0` becomes `this+0xb0` |

Subobject constructors called by the six bodies write their own vptrs: `0x003cb1d4`
(`EventFilter`) `str r3,[r4],#4` at `0x003cb1ea` writes `0x0133acc0`; `0x004090dc`
(`UpdateInfoFilter`) `str r3,[r0],#4` at `0x004090ec` writes `0x0133fc78`; `0x005f087c`
(`ux::gfxeng::Node`) `str r3,[r5],#0x4c` at `0x005f0892` writes `0x0134a3d0`; the
`AppWidgetBase` base constructor `0x003fecc8` writes `0x0133e568` at `0x003fece0` and the
`WidgetBase` base constructors `0x006066cc`/`0x00606744` write `0x0134b810` at
`0x006066e4`/`0x0060675e`. The `ViewBase` ctor overwrites the fresh `EventFilter` vptr at
`+0x28` with the `ViewBase` secondary vtable, which is the normal base-to-derived store.

## 3. `ViewBase::ViewBase(ViewManager*)` - `0x003edbac`

```
0x003edbb4  ldr r5,[pc,#0xbc]   ; literal 0x00f7c75c at 0x003edc74
0x003edbba  blx 0x001004f4      ; PLT -> _ZN4ViewC2EP11ViewManager, defined 0x00840e18 (r0=this, r1=manager)
0x003edbc0  add r5,pc           ; r5 = 0x0136a320
0x003edbc2  bl  0x003cb1d4      ; EventFilter::EventFilter(this+0x28), writes 0x0133acc0
0x003edbc6  ldr r3,[pc,#0xb0]   ; literal 0x00005dd8 at 0x003edc78
0x003edbce  ldr r3,[r5,r3]      ; GOT 0x013700f8 -> 0x0133cb48
0x003edbd0  add r2,r3,#8        ; 0x0133cb50 (primary address point)
0x003edbd4  adds r3,#0xd8       ; 0x0133cc20 (secondary address point)
0x003edbd6  str r2,[r4]         ; [this]       = 0x0133cb50
0x003edbd8  str r3,[r4,#0x28]   ; [this+0x28]  = 0x0133cc20
0x003edbda  bl  0x003ebebc      ; ctor of the member at +0xa0 (its ContainerHelper is at +0xcc)
0x003edbe4  bl  0x004090dc      ; UpdateInfoFilter ctor at +0xf0, writes 0x0133fc78
0x003edbee  bl  0x003ed80e      ; ctor of the 0x18-byte list at +0x104 (0x003ed80e -> 0x003c9972 -> 0x003c9954)
0x003edbf2  ldr r3,[pc,#0x78]   ; literal 0x0d5abf77 at 0x003edc6c
0x003edbf8  str r3,[r4,#0x74]   ; [this+0x74] = 0x0d5abf77
0x003edbf6  ldr r1,[pc,#0x78]   ; literal 0x11012000 at 0x003edc70
0x003edbfa  movs r3,#0
0x003edbfc  str r3,[r4,#0x78]   ; [this+0x78] = 0
0x003edbfe  bl  0x003cb828      ; 0x003cb828(this+0x28, 0x11012000); body 0x003cb802 with r2=0xfffff000 (literal 0x003cb838)
                                ;   does bics r2,r1,r2 and calls 0x003cb7d2 only when r2 == 0
0x003edc02  mvn r3,#9
0x003edc08  str r3,[r4,#0xd8]   ; [this+0xd8] = 0xfffffff6 (-10)
0x003edc0c  add r1,r4,#0x80     ; r0 = this
0x003edc10  blx 0x00102b10      ; PLT -> _ZN8ViewBase12clearLayoutsEPj, defined 0x003ec5c4
0x003edc16  bl  0x003ebb4c      ; initialises +0xa0/+0xa4 = 0xfca88c1f (literal 0x003ebb7c), +0xa8 = +0xac = 0,
                                ;   +0xb0 = 2, ContainerHelper::Clear(this+0xcc) via PLT 0x00102034, [this+0xc4] = 0
0x003edc1a  movs r0,#0xc
0x003edc1c  blx 0x000fd974      ; PLT -> _Znwj, operator new(unsigned int) = 0x0c
0x003edc20  mov sb,r0         ; sb = the 12-byte block
0x003edc22  bl  0x003ed77a      ; zero the 12-byte container (0x003ed77a -> 0x003ed76c -> 0x003ed75e: [0]=[4]=[8]=0)
0x003edc26  mov.w r3,#-1
0x003edc2a  str.w sb,[r4,#0x100]  ; [this+0x100] = the new 3-word container
0x003edc2e  str r3,[r4,#0x64]   ; [this+0x64] = -1
0x003edc30  mov r0,r4
0x003edc32  bl  0x003ec02c      ; [this+0xe4] = 0, [this+0xe6] = 0xffff, [this+0xe8] = 0, [this+0xec] = 0
0x003edc36  movs r3,#0
0x003edc38  mov r0,r4
0x003edc3a  strb.w r3,[r4,#0x11c]; [this+0x11c] = 0
0x003edc3e  pop.w {r3,r4,r5,r6,r7,r8,sb,pc}
```

The landing pad `0x003edc42..0x003edc68` destroys `+0x104` (`0x003edaa4`), `+0xf0`
(`0x0040917c`), `+0xa0` (`0x003ebece`), `+0x28` (`0x003cb238`), then `View::~View` (`PLT
0x000fcc88`, defined `0x00840d10`) and `__cxa_end_cleanup` (`PLT 0x000fee50`). The four
literals are `0x0d5abf77`, `0x11012000`, `0x00f7c75c`, `0x00005dd8`; the two magic numbers
are stored/received verbatim - their semantics are not established by these bytes.

The `+0x100` container and its 12-byte records are E8501's model-prepare bookkeeping (record
`{int key +0, byte treeComp +4, byte armed +5, vector<int>* ids +8}`); this record only
re-confirms the constructor (`new 0xc`, zeroed) and the destructor path, and does not
re-grade E8501.

## 4. `ViewBase::~ViewBase()` - `0x003edab4`, and its `D0`

```
0x003edac2  ldr r3,[r3,r2]      ; GOT 0x013700f8 -> 0x0133cb48
0x003edac4  add r2,r3,#8
0x003edac8  adds r3,#0xd8
0x003edaca  str r2,[r0]         ; [this] = 0x0133cb50
0x003edacc  str r3,[r0,#0x28]   ; [this+0x28] = 0x0133cc20
0x003edace  ldr r0,[r0,#0x100]
0x003edad2  bl  0x003ed3b6      ; begin iterator over the +0x100 container
0x003edaf8  ldr r0,[r5,#0x100]
0x003edafc  bl  0x003ed3ee      ; end iterator
0x003edb06  bl  0x003ed40c      ; iterator != end
0x003edada  bl  0x003ed348      ; dereference (record pointer)
0x003edae4  bl  0x003ed85e      ; destroy record+8 through 0x00345c22 then operator delete(void*)
0x003edaec  blx 0x000fef74      ; PLT -> _ZdlPv, operator delete(record)
0x003edaf4  bl  0x003ed3ce      ; ++iterator
0x003edb0e  ldr r4,[r5,#0x100]
0x003edb16  bl  0x003ed850      ; container destructor (0x003ed83a)
0x003edb1c  blx 0x000fef74      ; operator delete(container)
0x003edb24  bl  0x003edaa4      ; member +0x104 destructor
0x003edb2c  bl  0x0040917c      ; UpdateInfoFilter::~UpdateInfoFilter(+0xf0), vptr 0x0133fc78
0x003edb34  bl  0x003ebece      ; member +0xa0 destructor -> 0x00413c02(this+0x2c): ContainerHelper::Clear + 0x00413bf4
0x003edb3c  bl  0x003cb238      ; EventFilter::~EventFilter(+0x28), vptr 0x0133acc0
0x003edb42  blx 0x000fcc88      ; PLT -> _ZN4ViewD2Ev, defined 0x00840d10
0x003edb4e  pop {r4,r5,r7,pc}
```

Teardown order is the reverse of construction: container `+0x100` (contents then the
3-word block), `+0x104`, `+0xf0`, `+0xa0`, `+0x28`, then the `View` base. The landing pad
`0x003edb50..0x003edb7c` is the same sequence without the `+0x100` part (it is the cleanup
for the member destructors). The literals at `0x003edb80`/`0x003edb84` are `0x00f7c860`
and `0x00005dd8`.

`D0` sibling, not an export and not in the shard: `0x003edb90..0x003edba4` (20 B):
`push {r3,r4,r7,lr}; mov r4,r0; bl 0x003edab4; mov r0,r4; blx 0x000fef74
(operator delete(void*)); mov r0,r4; pop {r3,r4,r7,pc}`. The non-virtual thunks are
`0x003edb88` (`sub.w r0,r0,#0x28; b.w 0x003edab4`, installed at vtable `0x0133cc20`) and
`0x003edba4` (`sub.w r0,r0,#0x28; b.w 0x003edb90`, installed at `0x0133cc24`). The primary
vtable installs the same `D2` body for `D1` (`0x0133cb70 = 0x003edab5`); there is no
separate `D1` body in this image.

## 5. `LayoutableWidgetBase::LayoutableWidgetBase()` - `0x00413280`

Base-constructor chain (all verified by direct `bl`):

```
0x00413284  movs r1,#2
0x0041328c  bl 0x003fecc8   ; AppWidgetBase C2 (vtable 0x0133e568), called with (this, 2)
0x003fecd0    bl 0x00842434 ;   AbstractAppWidgetBase C2
0x0084243c      bl 0x005ed6d0 ;   Widget C2 (the body after this export)
0x005ed6dc        bl 0x00606744 ;  WidgetBase C2 (vtable 0x0134b810)
```

Body:

```
0x00413288  ldr r5,[pc,#0xa0]   ; literal 0x00f5708a at 0x0041332c -> r5 = 0x0136a320
0x00413290  ldr r3,[pc,#0x9c]   ; literal 0x000045e0 at 0x00413330
0x0041329a  ldr r3,[r5,r3]      ; GOT 0x0136e900 -> 0x01340368
0x0041329c  adds r3,#8
0x0041329e  str r3,[r4]         ; [this] = 0x01340370
0x004132a0  movs r3,#1
0x004132a2  strb.w r3,[r4,#0x15c]; [this+0x15c] = 1
0x004132a6  strb.w r3,[r4,#0x15d]; [this+0x15d] = 1
0x004132aa  bl 0x004090dc      ; UpdateInfoFilter ctor at +0x164, vptr 0x0133fc78
0x004132b0  mov.w sl,#0
0x004132b4  str.w sl,[r4,#0x174]; [this+0x174] = 0
0x004132c4  str.w sl,[r4,#0x184]; [this+0x184] = 0
0x004132c2  ldr r3,[r5,r3]      ; GOT -> ux::core::ID::ZERO (0x013ef7c4, .bss)
0x004132c8  ldr r3,[r3]         ; the 4-byte ZERO word
0x004132ca  str.w r3,[r4,#0x178]; [this+0x178] = ZERO
0x004132ce  str.w r3,[r4,#0x17c]; [this+0x17c] = ZERO (the same word twice, 8 bytes)
0x004132d2  movs r3,#2
0x004132d4  str.w r3,[r4,#0x180]; [this+0x180] = 2
0x004132d8  bl 0x00412c7e      ; ctor of the map/RB-tree at +0x188 (0x00412c7e -> 0x00412c52)
0x004132de  bl 0x003ed80e      ; ctor of the 0x18-byte list at +0x1a0
0x004132e2  add.w r0,r4,#0x1b8
0x004132e6  adds r0,#1         ; r0 = this+0x1b9
0x004132e8  mov r1,sl          ; 0
0x004132ea  movs r2,#0x10
0x004132ec  blx 0x000ffdbc     ; memset(this+0x1b9, 0, 0x10)
0x004132f0  movs r0,#0x34
0x004132f2  blx 0x000fd974     ; PLT -> _Znwj, operator new(0x34)
0x004132f8  bl 0x003cb1d4      ; EventFilter ctor, vptr 0x0133acc0
0x004132fc  str.w r5,[r4,#0x160]; [this+0x160] = the EventFilter object
0x00413300  mov r0,r4
0x00413302  pop.w {r4,r5,r6,r7,r8,sb,sl,pc}
```

The landing pad `0x00413306..0x00413328` calls `operator delete(void*)` on the
`EventFilter` allocation (`0x00413308`) and the `+0x1a0`, `+0x188`, `+0x164` destructors
and the `AppWidgetBase` destructor `0x003fe8a4`, then `__cxa_end_cleanup`.

Field offsets proven here: `+0x160` (`EventFilter*`, 0x34 bytes), `+0x164`
(`UpdateInfoFilter`), `+0x174`, `+0x178`/`+0x17c` (two `ux::core::ID::ZERO` words),
`+0x180` = 2, `+0x184` (pointer released in the destructor), `+0x188` (map/RB-tree),
`+0x1a0` (list), `+0x1b9..+0x1c8` (16 zero bytes), `+0x15c`/`+0x15d` (two bytes = 1).

## 6. `LayoutableWidgetBase::~LayoutableWidgetBase()` - `0x004130f8`, and its `D0`

```
0x00413106  ldr r3,[r3,r2]      ; GOT 0x0136e900 -> 0x01340368
0x00413108  adds r3,#8
0x0041310a  str r3,[r0]         ; [this] = 0x01340370
0x0041310e  str.w r3,[r0,#0x174]; [this+0x174] = 0
0x00413112  ldr.w r0,[r0,#0x160]
0x00413118  ldr r3,[r0]
0x0041311a  ldr r3,[r3,#4]      ; virtual slot +4 = D0
0x0041311c  blx r3             ; EventFilter::~EventFilter D0 = 0x003cb279 (body 0x003cb278)
0x00413120  str.w r3,[r5,#0x160]; [this+0x160] = 0
0x00413124  ldr.w r3,[r5,#0x184]
0x0041312a  bl 0x003cbcf4       ; global-singleton release; it overwrites r0 with the global it tests and ignores the argument
0x00413130  str.w r3,[r5,#0x184]; [this+0x184] = 0
0x00413134  add.w r6,r5,#0x188
0x0041313a  bl 0x00412bdc       ; map begin
0x00413142  bl 0x00412bb8       ; map end
0x0041314c  bl 0x004129e8       ; node +0x10 (then ldr r4,[r0,#4] -> node+0x14)
0x00413150  ldr r4,[r0,#4]      ; Event* at map node +0x14
0x00413156  blx 0x00103864     ; PLT -> _ZN5EventD1Ev, defined 0x00841042 (42 B, refcount drop + ParamList/Event free)
0x0041315c  blx 0x000fef74     ; operator delete(Event)
0x00413164  bl 0x004129f2       ; std::_Rb_tree_increment via PLT 0x0010274c
0x00413178  bl 0x003edaa4       ; member +0x1a0 destructor
0x0041317e  bl 0x004130ea       ; map/RB-tree destructor of +0x188
0x00413186  bl 0x0040917c       ; UpdateInfoFilter::~UpdateInfoFilter(+0x164)
0x0041318c  bl 0x003fe8a4       ; AppWidgetBase::~AppWidgetBase(this)
0x00413198  pop {r4,r5,r6,r7,pc}
```

Teardown order: `+0x174`, `+0x160` (through its own virtual deleting destructor), `+0x184`,
the `+0x188` map contents (`Event::~Event` + `operator delete` per element), `+0x1a0`,
`+0x188`, `+0x164`, then the `AppWidgetBase` base. The landing pad
`0x0041319a..0x004131ba` repeats the member calls without the `+0x160`/`+0x184` steps. The
two literals at `0x004131c0`/`0x004131c4` are `0x00f5721c` and `0x000045e0`; the second is
the `GOT` offset that yields `0x01340368`.

`D0` sibling, not an export: `0x004131c8..0x004131d8` (16 B): `push {r3,r4,r7,lr}; mov
r4,r0; bl 0x004130f8; mov r0,r4; pop {r3,r4,r7,pc}`. It does **not** call `operator
delete`; the `LayoutableWidgetBase` vtable's second slot (`0x01340374`) is this body.

## 7. `ux::wgtsys::Widget::Widget()` - `0x005ed624`

```
0x005ed62a  ldr.w r8,[pc,#0x98] ; literal 0x00d7cce6 at 0x005ed6c4 -> r8 = 0x0136a320
0x005ed630  bl 0x006066cc      ; WidgetBase C1: [this] = 0x0134b810, RTTI N2ux6wgtsys10WidgetBaseE
0x005ed63e  ldr.w r3,[r8,r3]    ; GOT 0x01370ce4 -> 0x0134a1a0
0x005ed642  adds r3,#8
0x005ed644  str r3,[r5],#0x30   ; [this] = 0x0134a1a8, r5 = this+0x30
0x005ed64a  bl 0x005f087c      ; ux::gfxeng::Node ctor at +0x30, vptr 0x0134a3d0
0x005ed650  bl 0x005f087c      ; ux::gfxeng::Node ctor at +0xb0
0x005ed654  movs r3,#0
0x005ed658  strh.w r3,[r4,#0x130]; u16 +0x130 = 0
0x005ed65c  strh.w r3,[r4,#0x132]; u16 +0x132 = 0
0x005ed662  strh.w r3,[r4,#0x134]; u16 +0x134 = 0
0x005ed666  strh.w r3,[r4,#0x136]; u16 +0x136 = 0
0x005ed66a  str.w r3,[r4,#0x138] ; u32 +0x138 = 0
0x005ed66e  bl 0x005f063c      ; (this+0x30, 1)
0x005ed678  bl 0x005f083a      ; (this+0x30, 0, 0)
0x005ed682  bl 0x005f07fa      ; (this+0x30, 0, 0)
0x005ed68a  bl 0x005f03e2      ; (this+0xb0, this+0x30)
0x005ed692  bl 0x005f063c      ; (this+0xb0, 1)
0x005ed69c  bl 0x005f083a      ; (this+0xb0, 0, 0)
0x005ed6a6  bl 0x005f07fa      ; (this+0xb0, 0, 0)
0x005ed6ae  bl 0x005f05f2      ; (this+0xb0, 1)
0x005ed6b2  ldr r3,[pc,#0x18]   ; literal 0x000082a8 at 0x005ed6cc
0x005ed6b6  ldr.w r1,[r8,r3]    ; GOT 0x013725c8 -> 0x013ef6dc (.bss, zero-initialised ID object)
0x005ed6ba  blx 0x0010293c     ; PLT -> Widget::setLayerID(ID const&), defined 0x005ed584
0x005ed6c0  pop.w {r4,r5,r6,r7,r8,pc}
```

Field offsets proven: the base `WidgetBase` occupies the first words; `+0x30` and `+0xb0`
are two `ux::gfxeng::Node` subobjects (0x4c-byte head), `+0x130..+0x138` are the five zeroed
words. The only call through the PLT into the library's own default-visibility code is
`setLayerID`, whose body reads the `ux::core::ID` at `0x013ef6dc` (a `.bss` object with no
initialiser in the file) and compares it through `ux::core::ID::operator==` (PLT
`0x000fda00`). The literals of this body are at `0x005ed6c4..0x005ed6d0`; the next body
starts at `0x005ed6d0` (see section 1).

## 8. `ux::wgtsys::Widget::~Widget()` - `0x005ed5e0`, and its `D0`

```
0x005ed5e4  ldr r3,[pc,#0x24]
0x005ed5ec  ldr r3,[r3,r2]      ; GOT 0x01370ce4 -> 0x0134a1a0
0x005ed5ee  adds r3,#8
0x005ed5f0  str r3,[r0],#0xb0   ; [this] = 0x0134a1a8, r0 = this+0xb0
0x005ed5f4  bl 0x005f03b0      ; ux::gfxeng::Node::~Node(this+0xb0), vptr 0x0134a3d0
0x005ed5fc  bl 0x005f03b0      ; ux::gfxeng::Node::~Node(this+0x30)
0x005ed602  bl 0x00606b10      ; WidgetBase::~WidgetBase(this), vptr 0x0134b810
0x005ed608  pop {r3,r4,r7,pc}
```

Member teardown order: `+0xb0`, `+0x30`, then the `WidgetBase` base (reverse of
construction). The literals at `0x005ed60c`/`0x005ed610` are `0x00d7cce6`/`0x000069c4`;
`+8` of the loaded GOT value is the address point.

`D0` sibling, not an export: `0x005ed614..0x005ed624` (16 B): `push {r3,r4,r7,lr}; mov
r4,r0; bl 0x005ed5e0; mov r0,r4; pop {r3,r4,r7,pc}`. Like
`LayoutableWidgetBase`'s, it does **not** call `operator delete`; it is the vtable slot
`0x0134a1ac`.

## 9. Allocation calls in the six bodies

Only two allocation sites exist, and both are the unsized libc++/libstdc++ entry points in
the PLT, with the size in `r0`:

| Site | PLT | Symbol | Argument | Object |
| --- | --- | --- | ---: | --- |
| `0x003edc1c` (`ViewBase` ctor) | `0x000fd974` | `_Znwj` `operator new(unsigned int)` | `0x0c` | the 3-word model-prepare container at `+0x100` |
| `0x004132f2` (`LayoutableWidgetBase` ctor) | `0x000fd974` | `_Znwj` `operator new(unsigned int)` | `0x34` | the `EventFilter` at `+0x160` |

The matching `operator delete` is the unsized `_ZdlPv` through PLT `0x000fef74`:
`ViewBase` dtor `0x003edaec` (per record) and `0x003edb1c` (the 3-word container),
`ViewBase` `D0` `0x003edb9c`, `LayoutableWidgetBase` dtor `0x0041315c` (each `Event` in the
`+0x188` map) and exception path `0x00413308` (the `EventFilter`), and
`LayoutableWidgetBase` `D0` does not call it. No sized `operator delete(void*, unsigned
int)` (`_ZdlPvj`) and no `operator new[]`/`delete[]` appear in these bodies.

## 10. Shard effect

`docs/libobj-map/shards/O1B_ux_viewbase_input.json`: the six export entries above move
`LOCATED -> DECOMPILED` with `evidence: ["E8520"]`. No `vaddr`, `size`, `symbol`,
`cpp_class`, `functions` field or the `ux-viewbase-abi` item (stays `LOCATED`) is changed.
Because `functions.unmapped` is already 0 and these are export items, no function count
moves and no new `docs/libobj-map/*.jsonl` ledger is required or added;
`linked-functions.jsonl` keeps its six E2749 rows at `LOCATED`, exactly as E8501 left its
nine. Nothing is `SPEC_READY` because no byte was executed.

## 11. Open questions

- The two magic words stored by the `ViewBase` ctor (`[this+0x74] = 0x0d5abf77`, the
  `0x11012000` argument to `0x003cb828`) and the `0xfca88c1f` written to
  `+0xa0`/`+0xa4` by `0x003ebb4c` are recorded verbatim; what consumes them is not read
  here.
- The two `D0` bodies of `LayoutableWidgetBase` and `Widget` free nothing
  (`operator delete` is absent), while `ViewBase`'s `D0` does. Which allocator/factory
  destroys the first two through vtable slot +4 is outside these six bodies.
- The `EventFilter`, `UpdateInfoFilter`, `AppWidgetBase`, `WidgetBase` and `Node` bodies
  are cited only as the constructor/destructor chain and as the owners of the recorded
  vtable stores; they are not map items here.
- No caller of `Widget::Widget() C1` inside libObj.so uses it as a virtual thunk; all
  recorded calls are direct `bl` from derived constructors.
