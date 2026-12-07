# E8526 - libObj.so shard O2A: the twelve `Model*ToInstance` export factories and their constructors

- **Date:** 2026-12-01
- **Scope:** offline, read-only static decode. Image
  `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`), 20,860,436 bytes, SHA-256
  `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared object, load base 0
  (map addresses are file addresses; `offset = vaddr - 0x8000` for `vaddr >= 0x012fd6c0`, otherwise
  `offset = vaddr`, which is the second `PT_LOAD`). No camera, USB, SD or emulator operation; no bytes
  were executed.
- **Claim:** C8526.
- **Status:** the twelve O2A exports listed in section 1 move `LOCATED -> DECOMPILED` (each body read to
  its last byte), together with the twelve constructors they call and the base-class constructors those
  call (section 3). Nothing is raised above `DECOMPILED`: no original byte was replayed.
- **Related:** E2748 (model framework `FSM <- Model <- ModelBase`, `ModelManager` status counters),
  E8506 (shard O2A `ModelManager` status cluster), E8507 (shard O2A request path), E8502 (the same
  factory shape in shard O2E, `ModelSpeakerToInstance` / `ModelAudioLevelMeterToInstance`).

## 1. The twelve factories (each body read in full)

All twelve are the single-argument instance getter `/export` the shard's `exports` list names; all are
Thumb. File ranges are the index rows; the index length equals the shard's `size` field in every row
except `Model3dPbToInstance`, whose index ends after the trailing `movs r0,r0` at `0x003aa97a` (index
36, shard `size` 34).

Every body is the same compiler shape, verified instruction by instruction:

```
push  {r4,r5,r7,lr}                 b0 b5
movs  r0,#<size>                    <imm> 20        (ModelBrowser: mov.w r0,#0x154 = 4f f4 aa 70)
add   r7,sp,#0                      00 af
mov   r5,r1                         0d 46
blx   operator new(unsigned int)    .. .. .. ..     -> 0x000fd974
mov   r4,r0                         04 46
bl    <class C1 constructor>        ff f7 .. ..     -> the address in the "ctor" column
str   r5,[r4,#0x20]                 25 62
mov   r0,r4                         20 46
pop   {r4,r5,r7,pc}                 b0 bd
; cold path: mov r0,r4 / blx operator delete(0x000fef74) / blx __cxa_end_cleanup(0x000fee50)
```

As an example, `ModelBeepToInstance` `0x003b9ca8..0x003b9cca` is the byte string
`b0 b5 84 20 00 af 0d 46 43 f5 60 ee 04 46 ff f7 e3 ff 25 62 20 46 b0 bd` followed by
`20 46 45 f5 58 e9 45 f5 c4 e8`. The `str r5,[r4,#0x20]` halfword is `25 62` in eleven of the twelve
bodies (ModelBrowseLineout stores through `r0`, see below).

| Export | Factory range / bytes | Size literal (bytes) | Ctor | Vtable block / primary vptr | Secondary vptr `[this+0x24]` | Typeinfo | Class-name string @ address |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `Model3dPbToInstance` | `0x003aa958..0x003aa97c` / 36 | `0xcc` (`cc 20`) | `0x003aa930` | `0x1339598` / `0x13395a0` | `0x13395f4` | `0x133958c` | `9Model3dPb` @ `0x00f1c872` |
| `ModelAccyInfoToInstance` | `0x003ae284..0x003ae2a6` / 34 | `0x8c` (`8c 20`) | `0x003ae25c` | `0x1339610` / `0x1339618` | `0x133966c` | `0x1339600` | `13ModelAccyInfo` @ `0x00f1cffa` |
| `ModelAutoPowerOffToInstance` | `0x003b28ac..0x003b28ce` / 34 | `0x98` (`98 20`) | `0x003b2884` | `0x13399c0` / `0x13399c8` | `0x1339a1c` | `0x1339a28` | `17ModelAutoPowerOff` @ `0x00f1d73b` |
| `ModelAxisCalibrationToInstance` | `0x003b41f4..0x003b4216` / 34 | `0xa8` (`a8 20`) | `0x003b41b0` | `0x1339a38` / `0x1339a40` | `0x1339a94` | `0x1339aa0` | `20ModelAxisCalibration` @ `0x00f1e1b9` |
| `ModelBeepToInstance` | `0x003b9ca8..0x003b9cca` / 34 | `0x84` (`84 20`) | `0x003b9c80` | `0x1339c80` / `0x1339c88` | `0x1339cdc` | `0x1339c70` | `9ModelBeep` @ `0x00f1e517` |
| `ModelBigImagePbToInstance` | `0x0041f19c..0x0041f1be` / 34 | `0xe4` (`e4 20`) | `0x0041f16c` | `0x13412b0` / `0x13412b8` | `0x134130c` | `0x1341318` | `15ModelBigImagePb` @ `0x00f259f0` |
| `ModelBootToInstance` | `0x00422c68..0x00422c8a` / 34 | `0x84` (`84 20`) | `0x00422c40` | `0x1341330` / `0x1341338` | `0x134138c` | `0x1341324` | `9ModelBoot` @ `0x00f25b18` |
| `ModelBootEEToInstance` | `0x0042319c..0x004231be` / 34 | `0x84` (`84 20`) | `0x00423174` | `0x1341398` / `0x13413a0` | `0x13413f4` | `0x1341400` | `11ModelBootEE` @ `0x00f25ed2` |
| `ModelBootEE3DToInstance` | `0x00423960..0x00423982` / 34 | `0x84` (`84 20`) | `0x00423938` | `0x1341418` / `0x1341420` | `0x1341474` | `0x134140c` | `13ModelBootEE3D` @ `0x00f26534` |
| `ModelBrowseLineoutToInstance` | `0x00423c38..0x00423c66` / 46 | `0x98` (`98 20`) | `0x00423bf4` | primary vptr `0x134149c` (head `0x1341494`, typeinfo `0x1341480`); `0x1341510` at `[this+0x14]`; `0x1341564` at `[this+0x38]` | - | `0x1341480` | `18ModelBrowseLineout` @ `0x00f2654c` |
| `ModelBrowseRepairToInstance` | `0x00424908..0x0042492a` / 34 | `0xb8` (`b8 20`) | `0x004244fc` | `0x1341648` / `0x1341650` | `0x13416a4` | `0x13416b0` | `17ModelBrowseRepair` @ `0x00f26a4f` |
| `ModelBrowserToInstance` | `0x00429b5c..0x00429b80` / 36 | `0x154` (`4f f4 aa 70`) | `0x00429b2c` | `0x13416c8` / `0x13416d0` | `0x1341724` | `0x13416bc` | `12ModelBrowser` @ `0x00f2a428` |

RTTI is read from the stored pointer: vtable block `[0]` = offset-to-top (0 in every row above), `[4]` =
typeinfo, address point = block+8, and typeinfo `[4]` = the length-prefixed name string. The three
ModelBrowseLineout address points (`0x134149c`, `0x1341510`, `0x1341564`) all carry typeinfo
`0x1341480` (name `18ModelBrowseLineout`); their `[vptr-8]` words are 0, `0xffffffec` and `0xffffffc8`.

**`ModelBrowseLineoutToInstance` is the only body that does not store at `[r4+0x20]`.** Its body after
the constructor is `24 b1 23 68 53 f8 0c 0c 20 18 00 e0 20 46 05 62`:
`cbz r4,+4` / `ldr r3,[r4]` / `ldr.w r0,[r3,#-0xc]` / `add r0,r0,r4` / `b +2` / `mov r0,r4` /
`str r5,[r0,#0x20]`. The word at `[primary vptr - 0xc]` is `[0x1341490] = 0x14`, so the argument is stored
at `this+0x14+0x20 = this+0x34`, i.e. at `ModelBase+0x20` of the base subobject that starts at
`this+0x14` (section 3). On a null allocation the `cbz` leaves `r0 = r4 = 0` and the store targets
`0x00000020`: there is no null guard, the same as E8502's `ModelAudioLevelMeterToInstance`. The other
eleven stores are unconditional (`str r5,[r4,#0x20]` immediately after the `bl`), so they also fault on
a null allocation.

## 2. The constructors (each body read in full)

Every ctor is `push {r4,r5,r7,lr}`; `bl 0x003fe58c`; load its own vtable from a `GOT` slot reached by the
`add r4,pc; ldr r3,[r4,r3]` idiom; `add.w r2,r3,#8; adds r3,#0x5c; str r2,[this]; str r3,[this+0x24]`;
`pop`. The `bl` reuses whatever `r1` `operator new` left behind, so **the ctor does not receive the
factory argument**; the argument reaches the object only through the factory's store at `+0x20`.

| Ctor | Body / extra work beyond the base ctor and the two vptrs |
| --- | --- |
| `0x003aa930` Model3dPb | `0x003aa930..0x003aa958`, GOT slot `0x01370100` -> vtable `0x1339598`
| `0x003ae25c` ModelAccyInfo | `0x003ae25c..0x003ae284`, GOT slot `0x01372370` -> vtable `0x1339610`
| `0x003b2884` ModelAutoPowerOff | `0x003b2884..0x003b28ac`, GOT slot `0x0136ebb0` -> vtable `0x13399c0`
| `0x003b41b0` ModelAxisCalibration | `0x003b41b0..0x003b41f4`, GOT slot `0x013716d0` -> vtable `0x1339a38`; also `0x003b4194(this+0x90)` (`strb 0,[r0]`, `strb 0,[r0+1]`, `str 0,[r0+4]`) and `0x003b41a2(this+0x98)` (`str 0,[r0]`, `str 0,[r0+4]`, `str 0,[r0+8]`) |
| `0x003b9c80` ModelBeep | `0x003b9c80..0x003b9ca8`, GOT slot `0x01371d48` -> vtable `0x1339c80`
| `0x0041f16c` ModelBigImagePb | `0x0041f16c..0x0041f19c`, GOT slot `0x01371694` -> vtable `0x13412b0`; also `0x00349080(this+0xd8)` |
| `0x00422c40` ModelBoot | `0x00422c40..0x00422c68`, GOT slot `0x0136effc` -> vtable `0x1341330`
| `0x00423174` ModelBootEE | `0x00423174..0x0042319c`, GOT slot `0x01371fb8` -> vtable `0x1341398`
| `0x00423938` ModelBootEE3D | `0x00423938..0x00423960`, GOT slot `0x013718e0` -> vtable `0x1341418`
| `0x00423bf4` ModelBrowseLineout | `0x00423bf4..0x00423c38`, see below |
| `0x004244fc` ModelBrowseRepair | `0x004244fc..0x0042452c`, GOT slot `0x01371c74` -> vtable `0x1341648`; also `0x004244ec(this+0xa4)` |
| `0x00429b2c` ModelBrowser | `0x00429b2c..0x00429b5c`, GOT slot `0x013714b4` -> vtable `0x13416c8`; also `0x0034908c(this+0xe8)` |

**`ModelBrowseLineout::C1` `0x00423bf4`** is the one ctor with a base subobject at a non-zero offset:
`add.w r0,r0,#0x14` then `bl 0x003fe58c`, so `ModelBase` is constructed at `this+0x14`. It then calls the
vptr-copy helper `0x003b4e32` with `r1 = [GOT 0x1370de0] + 4 = 0x1341634`; that helper copies the three
words at `0x1341634/0x1341638/0x134163c` (`0x134157c`, `0x13415d4`, `0x1341628` — the
`13ModelPbCommon` address points, typeinfo `0x00f05ee0`) and sets `+4 = -1`, `+8 = 0`, `+0xc = -1` on
the destination instance in `r0`. The ctor then loads `[GOT 0x136d9fc] = 0x1341490` and stores `0x134149c` at
`this+0`, `0x1341510` at `this+0x14` and `0x1341564` at `this+0x38`. Its typeinfo `0x1341480` (name
`18ModelBrowseLineout`) carries the base typeinfo `0x00f05ee0` (`13ModelPbCommon`) and the base offset
`0x14` at `[0x1341490]` — the same word the factory reads at `[vptr-0xc]`.

## 3. The base-class constructor chain

`0x003fe58c` is `ModelBase::ModelBase` (it writes vtable `0x133e4f8`, typeinfo `0x133e4d8` name
`9ModelBase`), and it is the first call of every one of the twelve ctors. Its body
`0x003fe58c..0x003fe62c`:

```
0x003fe598  bl 0x003fdc98            ; Model::Model -- 0x3fdc98 writes vtable 0x133e470,
                                     ;   typeinfo 0x133e45c name 5Model (via GOT 0x133e470)
0x003fe5a0  bl 0x003cb1d4            ; EventFilter-like ctor on this+0x24 (writes vtable from GOT 0x133acb8)
0x003fe5b8  bl 0x00365780            ; member ctor on this+0x68
0x003fe5be  ldr r1,[pc,#0x60]        ; pool word at 0x003fe620 = 0x11004000 (the only 32-bit literal
0x003fe5c0  bl 0x003cb828            ;   the base ctor passes anywhere: 0x3cb828(this+0x24, 0x11004000),
                                     ;   0x3cb828 -> 0x3cb802 sets a flag word at [this+0x24+4])
0x003fe5ca  bl 0x003fdce8            ; [this+0x18] = -1  (r1 = 0xffffffff at 0x003fe5c6)
0x003fe5d4  bl 0x003fdcf0            ; [this+0x1c] = -1  (r1 = 0xffffffff at 0x003fe5d0)
0x003fe5da  bl 0x003fde40            ; [this+0x5c] = 0
0x003fe5e0  bl 0x003fdf44
0x003fe5e4..0x003fe5fe               ; [this+0x64]=0, [this+0x80]=0, [this+0x81]=0, [this+0x65]=0,
                                     ; [this+0x66]=0, [this+0x67]=1
```

`0x003fdc98` (`Model::Model`) calls `0x003fdc70` at `0x003fdca0`; `0x003fdc70` is `FSM::FSM` (it writes
vtable `0x133e4a8`, typeinfo `0x133e468` name `3FSM`, and `[this+4] = -10`, `[this+0xc] = -10`,
`[this+0x10] = 0`). So the chain is

```
Model<X>::C1 -> ModelBase::C1 0x003fe58c -> Model::C1 0x003fdc98 -> FSM::C1 0x003fdc70
```

for all twelve classes, which reproduces E2748's `FSM <- Model <- ModelBase` order from the constructor
calls themselves.

## 4. What the caller argument stored at `+0x20` is: the `ModelManager*`

Four `ModelBase` accessors read `[this+0x20]` and forward it as the `this` of a `ModelManager` call
(`r1`, the status/group id, is passed through untouched):

| Accessor | Body | Tail call |
| --- | --- | --- |
| `0x003fde5c` | `push {r7,lr}; add r7,sp,#0; ldr r0,[r0,#0x20]; pop.w {r7,lr}; b.w ...` | `ModelManager::acquireStatus(int)` (PLT `0x000fea38`, definition `0x0084890a`) |
| `0x003fdeb0` | same, `ldr r0,[r0,#0x20]` at `0x003fdeb4` | `ModelManager::releaseStatus(int)` (PLT `0x00103808`, definition `0x008488e0`) |
| `0x003fdf04` | same, `ldr r0,[r0,#0x20]` at `0x003fdf08` | `ModelManager::checkStatus(int)` (PLT `0x001014c8`, definition `0x008482be`) |
| `0x003fdf12` | same, `ldr r0,[r0,#0x20]` at `0x003fdf16` | `0x008482d0(r0, r1)`, the mode-dependent status compare (reads `[r0+0xa4]`) |

So the factory argument is the **`ModelManager` instance pointer** through which the model acquires,
releases and tests its status counters, and it is stored into the `ModelBase` subobject's `+0x20`
(`this+0x20` for eleven classes, `this+0x34` for `ModelBrowseLineout`).

## 5. The per-class identity literal: the `ModelIdSoTable` key, not a ctor literal

The brief's hypothesis mentions a "group id literal" in the ctor. The ctor bytes do not contain one:
the only 32-bit literal the shared base ctor passes on is the event/flag id `0x11004000` (section 3), the
same for all twelve, and the two other constants are the `-1` field sentinels. What is per class is the
registration key of the `ModelIdSoTable` initialiser `0x00340710` (the function that also registers
`appFw.so`/`@M001`): for each class it calls `IdGenerator::Get("<key>")` and
`IdSoTable::add(id, "<name>.so", "<factory>")`:

| Class | Key string @ address | Id key load / `IdSoTable::add` | Module name @ address |
| --- | --- | --- | --- |
| Model3dPb | `@M07D` @ `0x00f0407e` | `0x00341448` / `0x0034145e` | `model3dPb.so` @ `0x00f04084` |
| ModelAccyInfo | `@M10E` @ `0x00f04f8f` | `0x003426c2` / `0x003426d8` | `modelAccyInfo.so` @ `0x00f04f95` |
| ModelAutoPowerOff | `@M058` @ `0x00f03dc0` | `0x003410ba` / `0x003410d0` | `modelAutoPowerOff.so` @ `0x00f03dc6` |
| ModelAxisCalibration | `@M0CB` @ `0x00f045e2` | `0x00341fa2` / `0x00341fb8` | `modelAxisCalibration.so` @ `0x00f045e8` |
| ModelBeep | `@M005` @ `0x00f0334f` | `0x00340796` / `0x003407a8` | `modelBeep.so` @ `0x00f03355` |
| ModelBigImagePb | `@M094` @ `0x00f0427e` | `0x00341648` / `0x0034165e` | `modelBigImagePb.so` @ `0x00f04284` |
| ModelBoot | `@M020` @ `0x00f037f3` | `0x00340b80` / `0x00340b96` | `modelBoot.so` @ `0x00f037f9` |
| ModelBootEE | `@M05C` @ `0x00f03e59` | `0x00341122` / `0x00341138` | `modelBootEE.so` @ `0x00f03e5f` |
| ModelBootEE3D | `@M0C9` @ `0x00f045ad` | `0x00341f62` / `0x00341f78` | `modelBootEE3D.so` @ `0x00f045b3` |
| ModelBrowseLineout | `@M0FE` @ `0x00f04d91` | `0x00342508` / `0x0034251e` | `modelBrowseLineout.so` @ `0x00f04d97` |
| ModelBrowseRepair | `@M06C` @ `0x00f03f7c` | `0x003412b2` / `0x003412c8` | `modelBrowseRepair.so` @ `0x00f03f82` |
| ModelBrowser | `@M010` @ `0x00f034fb` | `0x003408a4` / `0x003408bc` | `modelBrowser.so` @ `0x00f03501` |

The integer id passed to `IdSoTable::add` is the return value of the exported
`IdGenerator::Get(char const*)` (`0x00101b2c`), not a literal, and the
factory is looked up by name from the registered module, so the factory's `r1` is chosen by the consumer
that resolved `"Model<Name>ToInstance"`; libObj.so contains no direct `bl` to any of the twelve
(`libobj.py refs` reports none), consistent with the registration-by-name table.

The class's own `* INIT` function that follows the `ModelBeep` factory is a logging helper, not a registration: for
`ModelBeep` it is `0x003b9cd4`, which logs the string `modelBeep INIT` (`0x00f1e656`) through `0x003fe304`
and then calls `0x003fe464(this, 0xd, 0x21b, "ActionModelInitialize" 0x00f1e53e)`; `0xd` and `0x21b` are
the two record fields of that logging call (the same shape as `UserInitialize` at `0x003b99ba`, which
passes `5` and `0x60`), not a group id.

## 6. Not established

- Runtime behaviour: which consumer resolves and calls each factory, what it passes as the `ModelManager*`,
  and whether a live process binds the self-PLT slots locally (E2746).
- The semantics of the four accessors' `r1` argument beyond "forwarded to `ModelManager`": E8506/E8507
  decode the `ModelManager` status arrays, so `r1` is the status id, but this record does not re-derive the
  id space.
- What `0x003fe464`/`0x0037b388`/`0x003fe2ea` do with the `(0xd, 0x21b)` fields, and the meaning of the
  `0x11004000` flag set through `0x003cb828`.
- The member-initialisers `0x00349080`, `0x004244ec`, `0x0034908c` called on `this+0xd8`/`this+0xa4`/
  `this+0xe8` were not read; only the fact and the target of those calls is reported.

## 7. Shard effect

`docs/libobj-map/shards/O2A_model_camera_media.json`: the twelve exports of section 1 move
`LOCATED -> DECOMPILED` with `evidence: ["E8526"]`; the `functions` block moves
`located: 148 -> 136`, `decompiled: 36 -> 48`, `total: 188`, `unmapped: 0` and `spec_ready: 4`
unchanged. `docs/libobj-map/O2A-model-factories.jsonl` records one row per function read here (the twelve
factories, the twelve ctors, `0x003fe58c`/`0x003fdc98`/`0x003fdc70`, the four `+0x20` accessors and the
three helpers `0x003b4194`/`0x003b41a2`/`0x003b4e32`). No `vaddr`, `size`, symbol name or `total` value is
changed, and the `model-camera-state` ABI item is not graded here.
