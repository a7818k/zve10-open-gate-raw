# E8507 - libObj.so shard O2A: the model request/readiness path and the DefStruct name mappers

- **Date:** 2026-11-30
- **Scope:** offline, read-only static decode. Image
  `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`), SHA-256
  `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared object,
  load base 0 (map addresses are file addresses; `vaddr - 0x8000` = file offset for
  `vaddr >= 0x012fd6c0`). No camera, USB, SD or emulator operation; no bytes were executed.
- **Status:** twelve of the thirteen listed exports are `LOCATED` and move to `DECOMPILED`
  (each body read to its last byte). The thirteenth, `View::setModelRequest(bool)`
  `0x00840d94`, is already `SPEC_READY` (E2743) and is only confirmed from its 8 bytes; its
  state is untouched. The unnamed DefStruct mapper run `0x008b1ae0..0x008b1d9c` is decoded
  (it is **twelve** small mappers, not two) and reported here; it is not a map item, so no
  state changes for it.
- **Related:** E2743 (the `setModelRequest` leaf contract), E2746 (PLT/GOT table; 708 of
  libObj.so's 2,547 slots fall on its own preemptible exports), E2748 (the
  `ViewManager::getModelInfo` -> `0x849590` -> `0x8411ba` -> `ModelBase` slot `+0x2c` chain),
  E8501 (`ViewBase` model bridge), E8502 (the O2E precedent for this file shape).

## 1. Exports raised `LOCATED -> DECOMPILED`

| Export | Address / size | Extent read | Body |
| --- | --- | --- | --- |
| `View::hasModelControl()` | `0x00840d9c` / 18 B | `0x00840d9c..0x00840dae` | `r0 = [this+0x24]`, `r1 = [this+0x18]`, tail `b.w 0x00840d64` |
| `View::compareModelStatus(int)` | `0x00840dae` / 18 B | `0x00840dae..0x00840dc0` | `r0 = [this+0x24]`, `r2 = [this+0x18]`, tail `b.w 0x008448d8` (arg kept in `r1`) |
| `View::requestModel(int)` | `0x00840dc0` / 18 B | `0x00840dc0..0x00840dd2` | `r0 = [this+0x24]`, `r2 = [this+0x18]`, tail `b.w 0x00844800` |
| `View::getModelInfo(int, int, ParamList*, ParamList const*)` | `0x00840dda` / 14 B | `0x00840dda..0x00840de8` | `r0 = [this+0x24]`, tail `b.w 0x000ff9c4` |
| `ViewManager::getModelInfo(int, int, ParamList*, ParamList const*)` | `0x008448f4` / 14 B | `0x008448f4..0x00844902` | `r0 = [this+0x18]`, tail `b.w 0x00849590` |
| `ViewBase::WriteViewBlogDataGetModelInfo(char const*, short, int, int, int, int) const` | `0x003ed144` / 72 B | `0x003ed144..0x003ed18c` | `View::getView()` (`0x000fe26c`), `sxth`, tail `b.w 0x00404e6e` (section 3) |
| `viewManagerIf::getModelInfo(char const*, int, ParamList*, ParamList const*)` | `0x003f2a10` / 92 B | `0x003f2a10..0x003f2a6c` | section 2 |
| `viewManagerIf::requestModelExecute(char const*, unsigned long, ParamList*)` | `0x003f2aa8` / 68 B | `0x003f2aa8..0x003f2aec` | section 2 |
| `LkmBase::requestModelExecute(char const*, unsigned long, ParamList*)` | `0x003e5134` / 14 B | `0x003e5134..0x003e5142` | `r0 = [this+8]`, tail `b.w 0x00418fec` (section 2) |
| `AbstractUtilityManager::createRequestModelExecuteEvent(int, unsigned long, ParamList*)` | `0x008430ac` / 108 B | `0x008430ac..0x00843118` | section 2 |
| `ModelTree::getInstance()` | `0x00846e7c` / 88 B | `0x00846e7c..0x00846eba` (`pop` at `0x00846eba`; row ends `0x00846ed4`) | section 4 |
| `ModelIdSoTable::getInstance()` | `0x00840f74` / 88 B | `0x00840f74..0x00840fb4` (`pop` at `0x00840fb2`; row ends `0x00840fcc`) | section 4 |

`View::setModelRequest(bool)` `0x00840d94..0x00840d9c` is exactly `push {r7,lr}; add r7,sp,#0;
strb r1,[r0,#0x1c]; pop {r7,pc}`: E2743's contract is confirmed and its `SPEC_READY` is left
alone.

## 2. The request path

**The shared comparison `0x00840d64`** (12 B, `0x00840d64..0x00840d74`):

```
0x00840d64  ldr  r0,[r0,#0x5c]        ; the manager's field +0x5c
0x00840d68  subs r3,r1,r0             ; view [+0x18] - manager [+0x5c]
0x00840d6a  rsbs r0,r3,#0
0x00840d6e  adc.w r0,r0,r3            ; r0 = (r3 == 0)  -> 1 iff r1 == [manager+0x5c]
```

It is the `==` boolean idiom (`0 - x` sets C only for `x == 0`), so
`View::hasModelControl() = (view_id == manager->field_0x5c)`, where `manager = [View+0x24]`
and `view_id = [View+0x18]`. `libobj.py refs 0x00840d64` returns **one** caller, the tail
branch of `View::hasModelControl` `0x00840daa`. The brief's grouping of this helper with
`compareModelStatus` and `requestModel` is not what the bytes show: the other two have their
own code, and `compareModelStatus` never compares `+0x5c` at all (§2.2).

**§2.1 `View::requestModel(int)` -> `0x00844800` (row `0x00844800..0x0084485c`)**

```
0x00844800  ldr r3,[r0,#0x5c]         ; manager field +0x5c
0x00844806  cmp r3,r2                 ; r2 = the view id from View::requestModel
0x0084480e  bne 0x00844848            ; mismatch -> movs r0,#0; return 0
0x00844810  new(0x10); Event(0x11004002, 2, 0)            ; ctor 0x00840fec via PLT 0x000fce20
0x00844824  new(0x14); 0x00345604 (value = r6 = the int argument)
0x00844836  Event::addParameter(0x18, that PrmNumber)      ; -> ParamList::add
0x0084483e  0x008447f0(event)  ->  [manager+0x10]->EventManager::push(event, true)
0x00844842  movs r0,#1; return 1
```

The Event code literal is the relocated pool word at `0x00844858` = `0x11004002`; the
parameter id is `0x18`; the push helper `0x008447f0` loads the manager's event manager from
`+0x10` and tail-calls `EventManager::push(Event*, bool)` (PLT `0x00100d5c`, defined
`0x00842598`).

**§2.2 `View::compareModelStatus(int)` -> `0x008448d8` (28 B, `0x008448d8..0x008448f4`)**

```
0x008448dc  ldr r0,[r0,#0x18]         ; the ModelManager behind the ViewManager
0x008448e0  bl  0x00848298            ; (manager, int group) -> 0/1
0x008448e4  mov r1,r5 (view id); movs r0,#0xa; mov r2,r4 (result)
0x008448ec  bl  0x0084716a            ; blog record
0x008448f0  mov r0,r4; return result
```

`0x00848298`: `r3 = [manager+0x1c][group]` (a table of int lists), then walks every id in
that list and returns 1 if `[manager+0x14][id]` is non-zero, 0 when the list ends at `-1`.
So `compareModelStatus(group)` answers "does any model registered in group `group` have a
non-zero status word", and `0x0084716a(0xa, view id, result)` writes a 7-byte record
`{0x0a, id >> 8, id & 0xff, result[3..0] big-endian}` into a stack buffer (`memset` PLT `0x000ffdbc`,
tag byte by `0x00847130`, `setBlogData` PLT `0x000ffedc` with id 2). The `+0x5c` field is
neither read nor written on this path.

**§2.3 `View::getModelInfo` -> PLT -> `ViewManager::getModelInfo` -> `0x00849590`**

`0x00840dda` tail-branches to PLT `0x000ff9c4`, whose symbol is
`_ZN11ViewManager12getModelInfoEiiP9ParamListPKS0_` and whose ELF definition is
`0x008448f5` in this same image (`abi-tables.json` entry 942; section 5). `0x008448f4`
loads `[this+0x18]` (the ModelManager) and tail-branches to `0x00849590`, which is E2748's
chain, re-read here: lookup by id in the map at `+0x88` (`0x0084903e`), kind test
`kind - 0x10001 <=u 0x5fffe` (limit word `0x0005fffe` at `0x008495c4`), then `0x008411ba`,
which calls `[entry+0x1c]->vptr[+0x2c](model, r1, r2, r3)` and returns `!result` for 0/1
(`rsbs/it lo/movlo`, `0x008495b4..0x008495ba`). `r1..r3` are passed through untouched from
`ViewManager::getModelInfo`, i.e. the second `int` argument is the info id forwarded to
`ModelBase` slot `+0x2c` (`0x003fdcf8`; E2748).

**§2.4 `createRequestModelExecuteEvent` and the parameter ids**

```
0x008430b0  new(0x10); ldr r1,[pc,#0x54] -> pool word at 0x00843114 = 0x11004003
0x008430c0  movs r2,#2; movs r3,#0; Event::Event(0x11004003, 2, 0)
0x008430ca  cbz r5 (the ParamList*); else Event::setParamList(r5)        ; PLT 0x000ffde4
0x008430d4  new(0x14); 0x00345604 (value = r6 = the int model id)
0x008430e8  Event::addParameter(7, it)
0x008430ec  new(0x14); 0x00345604 (value = r8 = the unsigned long argument)
0x00843100  Event::addParameter(8, it)
0x00843104  return the Event*
```

- Event code **`0x11004003`**, type byte **2**, third byte **0** (`Event::Event` at
  `0x00840fec`: code at `+4`, type at `+8`, byte at `+9`, `ParamList` at `+0xc`;
  `addParameter` at `0x0034793c` = `ParamList::add(id, param)` on `[event+0xc]`).
- Parameters **7** (the `int` model id) and **8** (the resolved `unsigned long`).
- The wrapper `0x00345604` (`0x00345604..0x0034561c`) is `PrmNumber`:
  `ParamBase::ParamBase(1)` (`0x00102e3c`), the value stored at `+0x10`, and the vptr set to
  the `R_ARM_RELATIVE` pool word at `0x0034561c` = `0x00f05648` (RTTI at `0x00f05688`,
  name string `0x00f056a8` = `9PrmNumber`; slots `0x00345620`, `0x00345564`, `0x00345594`).
  Its `clone` at `0x00345620` allocates `0x14` and copies `+0x10`.

**§2.5 the three callers of the factory, and the sibling ids**

| Caller | Manager source | Ids passed |
| --- | --- | --- |
| `viewManagerIf::requestModelExecute` `0x003f2aa8` | `*[.bss 0x013ef0c4]` through GOT slot `0x13709dc` (`R_ARM_RELATIVE`) | `id = IdGenerator::Get(name)` (`0x00101b2c`), value `0x00402ec4(name, a2)` |
| `LkmBase::requestModelExecute` `0x003e5134` -> `0x00418fec` | `[this+4]` (`0x00418ff4`); the event is pushed with `UtilityBase::pushEvent` | same two calls (`0x00419000`, `0x0041900a`) |
| `ViewBase::requestModelExecute` `0x003ec4e6` (E8501) | `[this+0x7c]` | same two calls |

`viewManagerIf::requestModelExecute` then tail-branches to the unnamed helper
`0x003f2a6c` (`0x003f2a6c..0x003f2aa8`), which allocates a `0x14` `PrmNumber` with the value
**0** and calls `Event::addParameter(6, it)`, then pushes through
`[.bss 0x013ef0c0]->[+0x10]` (`0x008447f0`). Parameter **6** is added by the View layer too:
`View::requestApplicationExecute` `0x00840de8` (`0x00840df8..0x00840e06`) adds
`addParameter(6, PrmNumber([view+0x18]))`, i.e. the originating view id, and pushes through
`[view+0x24]`'s event manager. So id 6 = requester view id (0 from the view-less interface
path), 7 = model id, 8 = the resolved name value, `0x18` = the value of the direct
`ViewManager::requestModel` event.

**§2.6 `viewManagerIf::getModelInfo(char const*, int, ParamList*, ParamList const*)`**

No `this`: the mangled name is a static-member-shaped `viewManagerIf` call, and the body uses
`r0` as the name (`mov r0,r2` clears `r2`, i.e. `r2` is the `ParamList*`, `r3` the const
one). `ParamList::clear()` (`0x000fed8c`) on the out list, `0x0041c644(name, info, out, in)`
returns 1 on a registry hit, otherwise `manager = *[.bss 0x013ef0c0]` (GOT slot `0x136ec90`),
`id = IdGenerator::Get(name)` and the tail call `ViewManager::getModelInfo(manager, id, info,
out, in)` through PLT `0x000ff9c8` (defined `0x008448f5`). The same name/int/out/in order is
used by `LayoutableWidgetBase::getModelInfo` `0x004128c0` (`0x004128d8`, `0x004128fa`).

**§2.7 `ViewBase::WriteViewBlogDataGetModelInfo` `0x003ed144`**

`View::getView()` (`PLT 0x000fe26c`), `sxth` of the returned view id, the four stacked ints
re-stored at `[r7,#0x28..0x34]`, then tail `b.w 0x00404e6e`, a 14-byte thunk
(`push {r4,r7,lr}; ldr r4,[r7,#0x18]; pop {r4,r7,lr}; b.w 0x00404cc8`). `0x00404cc8`
(`0x00404cc8..0x00404d14`) returns 1 for a NULL name, else fills a 0x1c-byte stack record
through `0x00404c08`: byte `+0` = 1, byte `+1` = 0, halfword `+2` = the `sxth` view id
(`0x00404ce0`), and a 24-byte block copied from `[r7+0x20]` to the record's `+4..+0x1c`
(`0x00404cf4..0x00404cfc`): halfword `+4` = `IdGenerator::Get(name)` truncated to 16 bits
(`0x00404cf8`), halfword `+6` = the 16-bit `short` argument (`0x00404ce2`), word `+8` = the `int`
argument (`0x00404ce8`), then the four stacked ints (`0x00404ce4..0x00404cf2`).
`0x00404c6c` then calls `setBlogData(0xc, record)`. The sibling at `0x00404c7c` is identical
with byte `+0` = 2. So the export writes the `getModelInfo` query into blog channel `0xc`
as record type 1.

## 3. `ModelTree::getInstance` and `ModelIdSoTable::getInstance`

Both are the same compiler idiom: a function-local static with an 8-byte guard word, a
`__cxa_guard_acquire`/`__cxa_guard_release` pair, a constructor call, and `__aeabi_atexit`.

| Export | Guard | Object | Constructor (vptr, RTTI) | atexit destructor |
| --- | --- | --- | --- | --- |
| `ModelTree::getInstance` `0x00846e7c` | `0x01424ebc` (`tst #1` at `0x00846e8a`) | `0x014250b4` (`0x00846e98`) | `0x00846c10`: vptr `0x013556c8`, `[obj+4] = 0`, typeinfo `0x013556a8` name `9ModelTree` | `0x00846bc0` (vtable slot 0 of `0x013556c8`); `__aeabi_atexit(obj, dtor, __dso_handle 0x01373d80)` at `0x00846eb2` |
| `ModelIdSoTable::getInstance` `0x00840f74` | `0x01424d5c` (`tst #1` at `0x00840f82`) | `0x01424d60` (`0x00840f90`) | `0x00840f50` (calls `0x00840f2c` first): vptr `0x01355530`, typeinfo `0x01355538` name `14ModelIdSoTable` | `0x00840eac` (vtable slot 0 of `0x01355530`); `__aeabi_atexit` at `0x00840faa` |

Both return the object address (`ldr r0,[pc,...]; add r0,pc; pop`), and both `__cxa_guard_*`
calls go through PLT (`0x000ff0e4`, `0x001046f8`). Neither constructs anything else, and
neither is on the request path: the request events use `EventManager::push`.

## 4. The DefStruct name mappers at `0x008b1ae0..0x008b1d9c`

The body is **not** one function: it is twelve separate small functions emitted back to back
with their literal pools interleaved. All twelve are called from one consumer,
`0x008b1d9c..0x008b2098` (its first string is `GetStillRecInfo :` at `0x0102af3b`), which
prints a still-record dump: `[rec+0]` camera mode, `[rec+4]` JPG quality, `[rec+8]` a bool
(`0x008aae14`), `[rec+0xc]` file format, `[rec+0x10]` crop type, `[rec+0x14]` dimension type,
and by camera mode `[rec+0x18]/[rec+0x1c]` still size/aspect (mode 0), panorama
direction/size (1), dual-rec size/movie aspect (3) or PBCAP size (5).

### 4.1 CAMERA_MODE `0x008b1ae0` - `tbb` table at `0x008b1aec`

`cmp r1,#5; bhi default; tbb [pc,r1]` with PC `0x008b1aec` and the six byte entries
`15 06 09 0c 0f 12` (offsets ×2 from `0x008b1aec`):

| value | target | string |
| ---: | --- | --- |
| 0 | `0x008b1b16` | `DefStruct::CAMERA_MODE_STILL` (`0x0102a9cd`, space padded to 31 chars) |
| 1 | `0x008b1af8` | `DefStruct::CAMERA_MODE_PANORAMA` (`0x0102a9ed`) |
| 2 | `0x008b1afe` | `DefStruct::CAMERA_MODE_BIGIMAGE` (`0x0102aa0d`) |
| 3 | `0x008b1b04` | `DefStruct::CAMERA_MODE_MOVIE` (`0x0102aa2d`) |
| 4 | `0x008b1b0a` | `DefStruct::CAMERA_MODE_GOLFSHOT` (`0x0102aa4d`) |
| 5 | `0x008b1b10` | `DefStruct::CAMERA_MODE_PBCAP` (`0x0102aa6d`) |
| >5 | `0x008b1af2` | `*** UNKNOWN ***` (`0x0102db31`) |

So `CAMERA_MODE_PBCAP` is value **5**; the default for anything above 5 is the shared
`*** UNKNOWN ***` string, not a `DefStruct::` name. Note value 0 is STILL and 1 is PANORAMA
(the table order is not the string order).

### 4.2 The other eleven mappers in the same extent

| Entry | Kind | Mapping (value -> string) |
| --- | --- | --- |
| `0x008b1b38` JPG quality | compares 0/1/2 | 0 `JPG_QUALITY_STD` `0x0102aa8d`, 1 `JPG_QUALITY_FINE` `0x0102aaab`, 2 `JPG_QUALITY_EXFINE` `0x0102aac9`, else `*** UNKNOWN ***` |
| `0x008b1b70` FILE_FORMAT | `tbb` at `0x008b1b7c`, same six bytes `15 06 09 0c 0f 12` | 0 `FILE_FORMAT_JPG` `0x0102aae7`, 1 `FILE_FORMAT_JPG_RAW` `0x0102ab06`, 2 `FILE_FORMAT_RAW` `0x0102ab25`, 3 `FILE_FORMAT_S3` `0x0102ab44`, 4 `FILE_FORMAT_S3_SMV` `0x0102ab63`, 5 `FILE_FORMAT_3D` `0x0102ab82`, else `*** UNKNOWN ***` |
| `0x008b1bc8` CROP_TYPE | `r1 == 1` | 1 `CROP_TYPE_APSC` `0x0102abbb`, else `CROP_TYPE_NONE` `0x0102aba1` |
| `0x008b1be4` DIMENSION_TYPE | `r1 == 1` | 1 `DIMENSION_TYPE_3D` `0x0102abf2`, else `DIMENSION_TYPE_2D` `0x0102abd5` |
| `0x008b1c00` STILL_SIZE | 0/1/2/3 | 0 `STILL_SIZE_L` `0x0102ac0f`, 1 `STILL_SIZE_M` `0x0102ac29`, 2 `STILL_SIZE_S` `0x0102ac43`, 3 `STILL_SIZE_VGA` `0x0102ac5d`, else L |
| `0x008b1c38` STILL_ASPECT | `tbb` at `0x008b1c44`, bytes `12 06 09 0c 0f` | 0 `STILL_ASPECT_3_2` `0x0102ac77`, 1 `STILL_ASPECT_4_3` `0x0102ac94`, 2 `STILL_ASPECT_16_9` `0x0102acb1`, 3 `STILL_ASPECT_1_1` `0x0102acce`, 4 `STILL_ASPECT_17_9` `0x0102aceb`, else `*** UNKNOWN ***` |
| `0x008b1c88` PANORAMA_DIRECTION | `r1 == 1` | 1 `PANORAMA_DIRECTION_HORIZONTAL` `0x0102ad31`, else `..._VERTICAL` `0x0102ad08` |
| `0x008b1ca4` PANORAMA_SIZE | 0/1/2/3 | 0 `PANORAMA_SIZE_WIDE` `0x0102ad5a`, 1 `PANORAMA_SIZE_STD` `0x0102ad7a`, 2 `PANORAMA_SIZE_16_9` `0x0102ad9a`, 3 `PANORAMA_SIZE_360DEG` `0x0102adba`, else WIDE |
| `0x008b1cdc` DUALREC_SIZE | 0/1/2/3 | 0 `DUALREC_SIZE_L` `0x0102adda`, 1 `DUALREC_SIZE_M` `0x0102adf6`, 2 `DUALREC_SIZE_S` `0x0102ae12`, 3 `DUALREC_SIZE_VGA` `0x0102ae2e`, else L |
| `0x008b1d14` MOVIE_ASPECT | `tbb` at `0x008b1d20`, bytes `12 06 09 0c 0f 00` | 0 `MOVIE_ASPECT_4_3` `0x0102ae4a`, 1 `MOVIE_ASPECT_16_9` `0x0102ae67`, 2 `MOVIE_ASPECT_3_2` `0x0102ae84`, 3 `MOVIE_ASPECT_1_1` `0x0102aea1`, 4 `MOVIE_ASPECT_17_9` `0x0102aebe`, else `*** UNKNOWN ***` |
| `0x008b1d64` PBCAP_SIZE | 0/1/2 | 0 `PBCAP_SIZE_1920_1080` `0x0102aedb`, 1 `PBCAP_SIZE_640_360` `0x0102aefb`, 2 `PBCAP_SIZE_640_480` `0x0102af1b`, else `*** UNKNOWN ***` |

Every entry is `push {r7,lr}; add r7,sp,#0; ldr r0,[pc,#imm]; add r0,pc; pop {r7,pc}` per
target; the `add r0,pc` uses the instruction address + 4 (the strings were resolved from the
thumb literal + PC pair, not from a decompiler). The last mapper's code ends at `0x008b1d89`
(`pop {r7,pc}` at `0x008b1d88`); the next index row starts at `0x008b1d9c`.

## 5. Corrections to earlier records

1. **E8501 §6 is contradicted by the ELF.** E8501 says the `ViewBase::getModelInfo` delegate
   `View::getModelInfo` "is outside `libObj.so`" and that E2748's `ViewManager::getModelInfo`
   chain is "a candidate continuation, not a link established here". The PLT slot
   `0x00100e0c` used by `ViewBase::getModelInfo` (`_ZN4View12getModelInfoEiiP9ParamListPKS0_`)
   is `defined: true` with definition `0x00840ddb` (i.e. `0x00840dda`) in libObj.so itself,
   and the slot `0x000ff9c4` it then branches to
   (`_ZN11ViewManager12getModelInfoEiiP9ParamListPKS0_`) is likewise `defined: true` with
   definition `0x008448f5` (`abi-tables.json` PLT entries 942 and the
   `_ZN4View12getModelInfo...` entry; E2746 already notes 708 such self-slots). So `ViewBase::getModelInfo -> View::getModelInfo 0x00840dda ->
   ViewManager::getModelInfo 0x008448f4 -> 0x00849590 -> 0x008411ba -> model vtable +0x2c`
   is a chain whose every step is in this image; only the runtime binding of the two
   preemptible slots (the process global scope) stays unestablished. The same holds for
   `AbstractUtilityManager::createRequestModelExecuteEvent` (`PLT 0x00101764`, defined
   `0x008430ad`), which E8501 calls "imported": it is libObj.so's own code reached through
   its PLT.
2. **The `0x00840d64` helper has one caller.** Only `View::hasModelControl` tail-branches to
   it. `ViewManager::requestModel` `0x00844800` has an inline copy of the same `[manager+0x5c]
   == view id` test, and `compareModelStatus` does not test `+0x5c` at all.
3. **The mode-name run is twelve mappers**, not a camera-mode mapper plus a JPG one; §4 lists
   all twelve, and the CAMERA_MODE `tbb` byte table is `15 06 09 0c 0f 12` at `0x008b1aec`.
4. E2748 §2.5 is reproduced exactly by these bytes: `View::getModelInfo 0x00840dda`
   `[this+0x24]` -> PLT, `ViewManager::getModelInfo 0x008448f4` `[this+0x18]` -> `0x00849590`,
   kind window `kind - 0x10001 <=u 0x5fffe`, `entry+0x1c`/`vptr+0x2c`, result inverted. No
   statement of E2748 was found that these bytes contradict.

## 6. Not established

- Which object really sits in `View+0x24`, `ViewManager+0x18` and `ViewBase+0x7c` at run time:
  only the field offsets, the called names and the self-PLT definitions are established.
- Whether a live process binds the self-PLT slots locally: E2746 says the binding mode is
  not established, and other libraries reference `View::hasModelControl` (the string is in
  `viewUnified2/3/4/5/6/8.so`), so preemption is possible.
- The bloggers' consumer side: `setBlogData(2, ...)` and `setBlogData(0xc, ...)` (PLT
  `0x000ffedc`, `0x000ffed8`) are not decoded here, and the constants 2/0xc are not named.
- What `[ModelManager+0x14]`/`[ModelManager+0x1c]` are initialised from; `compareModelStatus`
  only shows the read pattern.
- The meaning of the `unsigned long` produced by `0x00402ec4(name, arg)` (E8501 calls it a
  relocation-aware name resolution); only its use as event parameter 8 is shown here.

## 7. Shard effect

`docs/libobj-map/shards/O2A_model_camera_media.json`: the twelve exports of section 1 move
`LOCATED -> DECOMPILED` with `evidence: ["E8507"]`; the `functions` block moves
`located: 163 -> 151`, `decompiled: 21 -> 33` (all 188 O2A function rows are these exports).
`docs/libobj-map/O2A-model-request.jsonl` records one row per promoted export. The O2A
`model-camera-state` ABI item is not graded or cited here. No `vaddr`, `size`, symbol name,
`total` or `unmapped` value is changed.
