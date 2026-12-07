# E8536 - libObj.so shard O1B: WidgetLayouter registration, the layout/animation converter paths

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of nine exported Thumb-2
  methods of `ux::wgtlay` in the FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF
  shared object, load base 0 (map addresses are file addresses; `st_value` is
  odd for every function below, i.e. Thumb). No camera, USB, `/dev/mem`, SD,
  emulator or original-byte execution was performed.
- **Status:** nine export items are `LOCATED -> DECOMPILED`. Every body was read
  to its last byte, including its literal pool, and every helper the nine enter
  was read far enough to name what the body does. Nothing is `SPEC_READY`: no
  original byte was executed here.
- **Related:** E2749 (the constructors/destructors of the same two classes,
  `AnimationPartsConverter::AnimationPartsConverter(unsigned)` 0x005c44f4,
  `~AnimationPartsConverter` 0x005c44c0, `LayoutConverter::LayoutConverter()`
  0x005c8f90, `~LayoutConverter` 0x005c8fb8 and `WidgetLayouter::sys_finalize`
  0x005cb80c); E2743 (the eight-byte `LayoutConverter` getter trampolines
  0x005c8e60..0x005c8f10, `getSint8EtRa` .. `getLayoutMasterWidgetID`'s
  neighbours, and `AnimationClassInfo::setConverterFactoryMethod`
  0x005c4198); E2745 (`internal-leaf-functions.jsonl`, rows 0x005ca24e,
  0x005ca9c4, 0x005cab3c). This record neither re-grades nor contradicts them.

## 1. Input and exact extents

| Item (shard O1B export) | Address | ELF `st_size` | Bytes read |
| --- | --- | ---: | --- |
| `WidgetLayouter::registerTemplateAnimation` | `0x005cada8` | 188 | `0x005cada8..0x005cae58` code, literals `0x005cae58..0x005cae64` |
| `WidgetLayouter::registerWidgetClassInfo` | `0x005cb28c` | 136 | `0x005cb28c..0x005cb30a` code, `0x005cb30a` nop, literals `0x005cb30c..0x005cb314` |
| `WidgetLayouter::registerAnimationClassInfo` | `0x005cb63c` | 140 | `0x005cb63c..0x005cb6be` code, `0x005cb6be` nop, literals `0x005cb6c0..0x005cb6c8`; the row the loop briefed as 196 B (`0x005cb63c..0x005cb700`) additionally holds the separate anonymous body `0x005cb6c8..0x005cb700` (see 4.2) |
| `WidgetLayouter::sys_initialize` | `0x005cb700` | 68 | `0x005cb700..0x005cb736` code, literals `0x005cb738..0x005cb744` |
| `WidgetLayouter::createAnimationPartsConverter` | `0x005cb43e` | 24 | `0x005cb43e..0x005cb456` |
| `LayoutConverter::getWidget` | `0x005c8f20` | 46 | `0x005c8f20..0x005c8f4e` |
| `LayoutConverter::getLayoutMasterWidgetID` | `0x005c8f4e` | 38 | `0x005c8f4e..0x005c8f74` |
| `AnimationPartsConverter::destruct` | `0x005c4538` | 24 | `0x005c4538..0x005c4550` |
| `AnimationPartsConverter::init` | `0x005c4550` | 26 | `0x005c4550..0x005c456a`, plus the `0x005c456a` `movs r0,r0` padding (the loop briefed 28 B) |

The shard `functions` block is untouched: these are `.dynsym` export items, so
`functions.total` stays 407, `unmapped 0`, `located 213`, `decompiled 75`,
`spec_ready 119`. The export list itself moves `LOCATED 132 -> 123` and
`DECOMPILED 158 -> 167`. A per-address ledger
(`docs/libobj-map/O1B-widgetlayouter-register.jsonl`) carries the nine rows; no
function count moves.

## 2. Shared helpers read on the way

All addresses are the odd `.dynsym` `st_value`; the Thumb bit is already set.

| Helper | What it is |
| --- | --- |
| `0x005ca2a0` | `WidgetLayouter::getInstance()`: `ldr r3,[r3,r2]` from the `.got` entry for `.bss 0x013ef5f4`, then `ldr r0,[r3]` - the singleton pointer that `sys_initialize` writes |
| `0x005cab54` / `0x005cac0e` / `0x005cac08` | list accessors: `[head]` (head), `[node]` (next), and a pass-through `r0` thunk used as the "next-link" accessor |
| `0x005ca24e` | `[node+8] == r1`: `subs r3,r0,r1; rsbs r0,r3,#0; adc r0,r0,r3` = 1 only when equal |
| `0x005ca9c4` | node constructor: `[p]=0, [p+4]=0, [p+8]=factory`, i.e. a 12-byte `{next, prev, factory_method}` node |
| `0x005cad78` | list append: `0x5cac08`/`0x5cac9e` link accessors, `[head+4]` keeps the tail, no second duplicate check |
| `0x005c7734` | `ldr r0,[r0,#8]` - the 32-bit class-id of a `WidgetClassInfo`/`AnimationClassInfo` |
| `0x005cb0aa` / `0x005cb456` | bucket lookup: bucket index `id & 0xf`, `map + (id&0xf)*4`, then walk the bucket list comparing `[node+8]` via `0x5c7734` + `cmp` (`0x005cb0d6` / `0x005cb482`) and `0x5c773c`; `0x5cafaa` is only the animation bucket's non-empty test (`0x005cb3ba` / `0x005cb472`) |
| `0x005cb266` / `0x005cb616` | insert: re-check the bucket, then `0x005cb246` / `0x005cb5f6` push, `[map+0x40]++`, return 1 (0 when a duplicate appeared meanwhile) |
| `0x005cab48` / `0x005cab5c` | `ldr r3,[r0]; ldr r3,[r3]; blx r3` - call the record's `vptr[0]` (its destructor) |
| `0x005c7d10` | diagnostic report: packs `0x29000000 | code | layer<<16`, zeroes four spare argument words and tail-branches `0x006414fc` -> `0x00641464`, which forwards the record plus `(line, arg, arg)` to the handler registered at `.data 0x01381ff8` (fallback `.bss 0x013ef80c`) |
| `0x005c41a0` | converter creation: `factory = [info+0x10]`; if non-null `obj = factory()`; if `obj != 0` call `obj->vptr[+0x18](obj)`; return `obj` |
| `0x005c347e` | `ldr r3,[r0]; ldr r3,[r3]; blx r3` - call `p->vptr[0]` |
| `0x005c441c` / `0x005c43fe` / `0x005c43d2` | reset the 16-slot property table at `+0xc`: for each slot walk its list, take each payload, zero the link and run the deleter `0x005c775e` on it; then `[this+0x4c]=0` |
| `0x005c775e` | deleter used as the empty-table marker: `if (p) { p->vptr[0](); free(p); }` |

## 3. The registration bodies

### 3.1 `registerTemplateAnimation` 0x005cada8

`factory_method` null is the first exit (`Log::write(0x40000000, ...)` then
`0x5c7d10(0xc, 9, 0x16c, factory, factory)`, return 12). Otherwise the body walks
the `TDoubleEndedList` at `getInstance()+0xcc` (`head = [[+0xcc]]`, `next = [n]`,
compare `[n+8]` with the factory). A match logs and returns 12 with line 0x176;
the end of the list `malloc(0xc)`s a node, initialises it through `0x5ca9c4`
and appends it through `0x5cad78`, returning 0. Alloc failure reports 0x2a at
line 0x17f and returns 0x2a. The three strings, exactly (`.rodata`):

- `0x00f9c3fa` `ux::wgtlay::WidgetLayouter::registerTemplateAnimation(): factory_method is null. <UX_LOG_ERROR>`
- `0x00f9c45a` `ux::wgtlay::WidgetLayouter::registerTemplateAnimation(): factory_method is already registered. <UX_LOG_ERROR>`
- `0x00f9c4c8` `ux::wgtlay::WidgetLayouter::registerTemplateAnimation(): failed to create AnimationGroupInfo. <UX_LOG_ERROR>`

The unnamed 164-byte body `0x005cad04..0x005cada8` (outside this slice) is the
matching `unregisterTemplateAnimation`: it reads the same list at `+0xcc`
through the same accessors, unlinks with `0x5caca6`, runs `0x5ca9e6`, frees the
node and logs `0x00f9c398`
`...unregisterTemplateAnimation(): factory_method is null. <UX_LOG_ERROR>`.
That confirms the `+0xcc` container is the template-animation group list and
that a node holds the factory at `+8`.

### 3.2 `registerWidgetClassInfo` 0x005cb28c and `registerAnimationClassInfo` 0x005cb63c

Both are the same shape over two different 16-bucket hash tables of the
singleton: widget classes at `+0x44` (count word `[this+0x84]`), animation
classes at `+0x88` (count word `[this+0xc8]`). The key is `[record+8]`, the
bucket `key & 0xf`.

- null record: log, `0x5c7d10(code, 9, line, record, record)`, return the null
  record. Widget: code 0x2c, line 0x64, string `0x00f9c609`
  `ux::wgtlay::WidgetLayouter::registerWidgetClassInfo(): widget_class_info is null. <UX_LOG_ERROR>`.
  Animation: code 0x2b, line 0x1c2, string `0x00f9c7b9`
  `ux::wgtlay::WidgetLayouter::registerAnimationClassInfo(): animation_class_info is null. <UX_LOG_ERROR>`.
- duplicate: log (`0x00f9c66a`
  `...registerWidgetClassInfo(): widget_class_info is already registered. <UX_LOG_ERROR>`,
  line 0x6b; `0x00f9c820`
  `...registerAnimationClassInfo(): animation_class_info is already registered. <UX_LOG_ERROR>`,
  line 0x1c9), report the same code, then **destroy and free the record the
  caller passed in** (`0x005cab48`/`0x005cab5c` = its `vptr[0]`, then `free`) and
  return 0.
- otherwise tail-branch into the insert, which returns 1 on success and 0 if a
  duplicate slipped in between the check and the insert.

### 3.3 `sys_initialize` 0x005cb700

`++` a reference count at `.bss 0x013ef5f8`, or on the 0 -> 1 transition
`malloc(0xe0)`, run the constructor `0x005cabc4` (which calls `0x5c6936` and then
resets the `+0x44`/`+0x88` tables through `0x5cab78`/`0x5cab88`/`0x5caba6`/
`0x5cabb6`, the `+0xcc` list head/tail through `0x5cab3c`, and clears the byte
`+0xd4` and the words `+0xd8`/`+0xdc`), store the result at `.bss 0x013ef5f4`
**unconditionally** - a failed `malloc` therefore leaves the singleton null and
is not logged - and tail-branch to the anonymous registrar `0x005cb6c8`.

### 3.4 The anonymous registrar `0x005cb6c8` (inside the 196 B extent)

`malloc(0x14)`; `AnimationClassInfo::AnimationClassInfo(unsigned)` through PLT
`0x00100398`; `AnimationClassInfo::setConverterFactoryMethod` through PLT
`0x000fd400` with the function pointer it loads from the table addressed by the
literal at `0x005cb6fc`; then tail-branch to
`WidgetLayouter::registerAnimationClassInfo` through PLT `0x00103780`. It is the
static class registration `sys_initialize` performs once; the shipped
`libObj.so` never calls it from anywhere else (no `refs` row), and the linear
index folds it into the 140-byte export row, which is why the brief's 196 B and
the ELF `st_size` 140 differ.

## 4. The converter paths

### 4.1 `createAnimationPartsConverter` 0x005cb43e

`c = 0x5cb420(classId)`: the animation-class registry at `getInstance()+0x88` is
searched for `classId` (`0x5cb3f8` builds the key, `0x5cb39e` walks the bucket)
and, on a hit, `0x5c41a0` calls the stored factory `[info+0x10]` and then the new
object's virtual slot `+0x18`, which the class table resolves to
`AnimationPartsConverter::init` 0x005c4550. When `c != 0` the second argument is
stored at `[c+0x5c]` through the setter `0x5c4528`. Returns `c` (0 when the class
is not registered or the factory fails). The getter for the same field is
`0x5c4530`.

### 4.2 `AnimationPartsConverter::init` 0x005c4550 and `destruct` 0x005c4538

`init()` resets the 16-slot property table at `this+0xc` (each slot's list is
walked, every payload destroyed with the `0x005c775e` deleter, `[this+0x4c]=0`)
and then dispatches `vptr[+0x10](this, 0)`. `init` is itself the class's vtable
slot `+0x18` (R_ARM_ABS32 at `0x013472d8` -> `0x005c4551`), and `+0x10` is
`__cxa_pure_virtual` in the base table (R_ARM_ABS32 at `0x013472d0`), so the
dispatch is meant to reach a concrete subclass override - which is also why
`0x5c41a0` can call `+0x18` on any factory product.

`destruct(p)` is the custom deleter: `p->vptr[0]()` (the D2 body 0x005c44c0)
then `free(p)`; a null `p` returns immediately and a non-null `p` is not
cleared.

Class table (`R_ARM_RELATIVE`/`R_ARM_ABS32` data at `0x013472b8`, address point
`0x013472c0`, `.data.rel.ro` file word = address - 0x8000): slot +0
`0x005c44c0` `~AnimationPartsConverter` (`D2`), +4 `0x005c44e4` its deleting
sibling, +8 `0x005c9a3c` (`movs r0,#0; pop` - returns 0), +0xc `0x005c9a34`
(returns 1), +0x10 `__cxa_pure_virtual`, +0x18 `0x005c4550` `init`.

### 4.3 `LayoutConverter::getWidget` 0x005c8f20 and `getLayoutMasterWidgetID` 0x005c8f4e

`getWidget(unsigned id)` is a pure forwarder: `a = vptr[+8](this)`,
`b = vptr[+0xc](this)`, then
`ux::wgtlay::WidgetLayouter::getWidget(a, b, id, &ErrorCode)` through PLT
`0x00100794` (`.rel.plt` slot 0x0136b640; body `0x005ca856`, which is itself a
singleton façade that calls `0x5c6c7c(getInstance(), a, b, id, &err)`). The
`ErrorCode` is a 12-byte stack local at `sp+4` and is dropped; the widget
pointer is returned as is.

`getLayoutMasterWidgetID(unsigned id, unsigned& out)` asks only `vptr[+0xc]`,
then reports `0x5c7d10(0x8, 4, 0x9a, virtual_result, id)` and returns 8: an
unsupported path that never reads or writes `out`.

The `LayoutConverter` table at `0x01347860` (address point `0x01347868`,
`_ZTIN2ux6wgtlay15LayoutConverterE` at `0x01347864`) has `__cxa_pure_virtual` in
every slot from `+0` to at least `+0x24`, so both classes are abstract
interfaces whose concrete subclasses provide `+8`, `+0xc` and `AnimationParts`
`+0x10`.

## 5. Open questions

- `registerAnimationClassInfo`'s ELF `st_size` is 140 and the next function
  begins at `0x005cb6c8`; the 196-byte extent in the brief therefore includes
  one unnamed static registrar. That registrar is not in `.dynsym` and cannot be
  re-graded as an export.
- `sys_initialize` stores the `malloc` result without a null check and without
  logging, so a null singleton after a failed allocation is unobservable from
  inside the library.
- The literal at `0x005cb6fc` used by `0x005cb6c8` to fetch the factory method
  could not be tied to a named symbol: the pointer inside that data table is
  older than the relocation pass, and the value is not `.dynsym`-visible.
- `getLayoutMasterWidgetID` returns a constant 8 (error 8, layer 4, line 0x9a)
  for every input; whether a later firmware implements it is out of this slice.
