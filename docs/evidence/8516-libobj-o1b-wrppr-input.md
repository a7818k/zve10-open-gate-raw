# E8516 - libObj.so shard O1B: the `WRPPR_INPUT` InputWrapper plugin decoded

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of eight Thumb-2 bodies, three data tables and
  three key-list records of `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared object,
  load base 0 (map addresses are file addresses), every entry odd (Thumb). No camera, USB, `/dev/mem`,
  SD or emulator operation was performed.
- **Status:** shard O1B tag `WRPPR_INPUT` (15 occurrences, sample `0x00faec89`) moves
  `LOCATED -> DECOMPILED`. All eight bodies are read instruction by instruction to their last byte,
  including every literal pool, plus the `.data.rel.ro` callback table, the three `InfraInputKeyList`
  records and the two `.bss` singletons plus the id block. Nothing is `SPEC_READY`: no byte of these
  bodies was executed here.
- **Related:** E2742 (the tag-string xref pass that graded the tag `LOCATED` and recorded its seven
  code references); E8511 (the other `InputService` half of shard O1B, same image); E2746 (PLT/GOT and
  init tables of this image, which give every `.plt` stub its symbol); E2749 (the
  `linked-functions.jsonl` rows of this image).

## 1. Input

Tag `WRPPR_INPUT`, 15 strings, sample `0x00faec89`, all inside `.rodata`
`0x00faec89..0x00faee5c` (the last one ends at `0x00faee5c`; the untagged class-name literal below
follows at `0x00faee5e` and the next record at `0x00faeea3`).
Every one is loaded by exactly one pc-relative `add rX, pc` in the eight bodies below (E2742's
`tag-xrefs.jsonl` row 1430 records the seven code references it resolved; the eight remaining strings
are loaded by bodies it attributed to the same rows):

| String | Loaded at | Body |
| --- | --- | --- |
| `0x00faec89` `[WRPPR_INPUT] callback_tact` | `0x00660664` | `0x00660658` |
| `0x00faeca5` `[WRPPR_INPUT]%s` | `0x006606b2` | `0x0066069c` |
| `0x00faecb5` `[WRPPR_INPUT] callback_tp` | `0x00660722` | `0x00660714` |
| `0x00faeccf` `[WRPPR_INPUT] initialize in` | `0x006607ac` | `0x006607a0` |
| `0x00faeceb` `[WRPPR_INPUT] initialize out` | `0x006607d2` | `0x006607a0` |
| `0x00faed08` `[WRPPR_INPUT] finalize in` | `0x006607f6` | `0x006607f0` |
| `0x00faed22` `[WRPPR_INPUT] InfraTp::ReleaseInstance` | `0x00660818` | `0x006607f0` |
| `0x00faed49` `[WRPPR_INPUT] InfraInput::ReleaseInstance()` | `0x00660836` | `0x006607f0` |
| `0x00faed75` `[WRPPR_INPUT] finalize out` | `0x0066084a` | `0x006607f0` |
| `0x00faed90` `[WRPPR_INPUT] toActivate in` | `0x00660878` | `0x00660870` |
| `0x00faedac` `[WRPPR_INPUT] toActivate out` | `0x006608e2` | `0x00660870` |
| `0x00faedc9` `[WRPPR_INPUT] toInactive in` | `0x00660916` | `0x00660908` |
| `0x00faede5` `[WRPPR_INPUT] InputConfig(Rm) from table start` | `0x00660926` | `0x00660908` |
| `0x00faee14` `[WRPPR_INPUT] InputConfig(Rm) from table end` | `0x0066096e` | `0x00660908` |
| `0x00faee41` `[WRPPR_INPUT] toInactive out` | `0x0066098c` | `0x00660908` |

One more string of the same cluster is **not** tagged `[WRPPR_INPUT]` but names the class:
`0x00faee5e` `static void InputWrapper::callback_tp_raw(int32_t, InfraInputEvent*)`, loaded at
`0x006606a6` by `0x0066069c` and pushed as the stack argument of its `[WRPPR_INPUT]%s` log call
(`str r3, [sp]` at `0x006606a8`). It is the only `InputWrapper` string in the whole image (the string
index has exactly this one row), so it is the only static evidence for the class name.

Method: `loop/tools/libobj.py disasm/dossier/refs` (capstone 5, Thumb-2) over the exact bodies, then
`struct` reads of the literal pools, `.got`, `.data.rel.ro` and `.data`, the `.rel.dyn` relocation
table (R_ARM_RELATIVE addends are stored in place, so a data pointer is visible as an odd word) and
the `.ARM.exidx` table decoded as PREL31 pairs. A pc-relative `add rX, pc` in a 16-bit Thumb
instruction reads PC = address + 4 and a 16-bit `ldr rX, [pc, #imm]` reads PC = (address + 4) & ~3;
with those two rules every literal below resolves to the named string, GOT slot or table, and the
`.got` base `0x0136a320` comes out exactly. Sections used: `.plt` `0x000fcb3c..0x00104904`,
`.text` `0x00104910..0x00e39c80`, `.rodata` `0x00e39c88..0x0118ed8a`, `.ARM.extab`
`0x0118ed8c..0x01280fd0`, `.ARM.exidx` `0x01280fd0..0x012f56c0`, `.data.rel.ro`
`0x012fdb00..0x0136a198`, `.got` `0x0136a320..0x01373d80`, `.data` `0x01373d80..0x013ec854`,
`.bss` `0x013ec858..0x0142afe0`.

## 2. The eight bodies and their exact extents

`.ARM.exidx` gives six rows here. `finalize` and `toInactive` share the row of the body before them,
so they have no unwind entry of their own:

| Body | `.ARM.exidx` row | Code (bytes) | Pad | Literal pool | Last byte of the row |
| --- | --- | --- | --- | --- | --- |
| `callback_tact` `0x00660658` | `0x00660658..0x0066069c` (68 B) | `0x00660658..0x00660696` (62) | `0x00660696` nop (2) | `0x00660698..0x0066069c` (1 word) | `0x0066069c` |
| `callback_tp_raw` `0x0066069c` | `0x0066069c..0x00660714` (120 B) | `0x0066069c..0x00660708` (108) | none | `0x00660708..0x00660714` (3 words) | `0x00660714` |
| `callback_tp` `0x00660714` | `0x00660714..0x006607a0` (140 B) | `0x00660714..0x00660786` (114) | `0x00660786` nop (2) | `0x00660788..0x006607a0` (6 words) | `0x006607a0` |
| `initialize` `0x006607a0` | `0x006607a0..0x00660870` (208 B) | `0x006607a0..0x006607dc` (60) | none | `0x006607dc..0x006607f0` (5 words) | `0x00660870` |
| `finalize` `0x006607f0` | same row as `initialize` | `0x006607f0..0x00660854` (100) | none | `0x00660854..0x00660870` (7 words) | `0x00660870` |
| `toActivate` `0x00660870` | `0x00660870..0x006609bc` (332 B) | `0x00660870..0x006608ec` (124) | none | `0x006608ec..0x00660908` (7 words) | `0x006609bc` |
| `toInactive` `0x00660908` | same row as `toActivate` | `0x00660908..0x00660996` (142) | `0x00660996` nop (2) | `0x00660998..0x006609bc` (9 words) | `0x006609bc` |
| `toggle` `0x006609bc` | `0x006609bc..0x00660a30` (116 B) | `0x006609bc..0x006609e4` (40) | none | `0x006609e4..0x006609ec` (2 words) | `0x00660a30` |

`finalize` has **no** entry in `.ARM.exidx` and **no** caller or relocated pointer anywhere in the
image (the `.rel.dyn`-aware word scan finds no `0x006607f0`/`0x006607f1`), so it is dead code in this
build. Correction to the earlier `LOCATED` note: the body starts at `0x006607f0`, not `0x006607ee` -
`0x006607ee` is the last two bytes of `initialize`'s final literal word `0x0094e515` and decodes as
`lsls r4, r2, #2`, while `0x006607f0` is `ldr r3, [pc, #0x60]`, the same prologue shape as the other
six bodies. The same address scan finds exactly three relocated code pointers into this group - the
three callbacks, in the table of section 5 - so `initialize` (only caller `0x00667c22`) is the only
entry point reached by a direct `bl` and `toggle` the only one reached twice (section 6).

### Literal-pool words, resolved

| Pool | Words |
| --- | --- |
| `0x00660698` | `0x0094e621` -> `0x00faec89` |
| `0x00660708` | `0x000f69b6` (Event id), `0x0094e7b4` -> `0x00faee5e`, `0x0094e5ef` -> `0x00faeca5` |
| `0x00660788` | `0x11013001`, `0x11013004`, `0x80000001`, `0x11013003`, `0x11013002`, `0x0094e58f` -> `0x00faecb5` |
| `0x006607dc` | `0x0094e51f` -> `0x00faeccf`; `0x00d09b62` (`.got` base, `+0x006607be` = `0x0136a320`); `0x00008a98` (slot `0x0136a320+0x8a98` = `0x01372db8`, holds `0x013efb18`); `0x00003934` (slot `0x0136dc54`, holds `0x013efb24`); `0x0094e515` -> `0x00faeceb` |
| `0x00660854` | `0x0094e50e` -> `0x00faed08`; `0x00d09b16` (`.got` base at `0x0066080a`); `0x00008a98` (`0x01372db8` -> `0x013efb18`); `0x0094e506` -> `0x00faed22`; `0x00003934` (`0x0136dc54` -> `0x013efb24`); `0x0094e50f` -> `0x00faed49`; `0x0094e527` -> `0x00faed75` |
| `0x006608ec` | `0x0094e514` -> `0x00faed90`; `0x00d09a8e` (`.got` base at `0x00660892`); `0x00007fe4` (slot `0x01372304` -> `0x013efb1c`); `0x00cec93e` (`0x0134d1d8` at `0x0066089a`); `0x00003934` (`0x0136dc54` -> `0x013efb24`); `0x00004c50` (slot `0x0136ef70` -> `0x013efb14`); `0x0094e4c6` -> `0x00faedac` |
| `0x00660998` | `0x0094e4af` -> `0x00faedc9`; `0x00cec8a4` (`0x0134d1d8` at `0x00660934`); `0x0094e4bb` -> `0x00faede5`; `0x00d099e8` (`.got` base at `0x00660938`); `0x00003934` (`0x0136dc54` -> `0x013efb24`); `0x00007fe4` (`0x01372304` -> `0x013efb1c`); `0x0094e4a2` -> `0x00faee14`; `0x00004c50` (`0x0136ef70` -> `0x013efb14`); `0x0094e4b1` -> `0x00faee41` |
| `0x006609e4` | `0x00d0995c` (`.got` base at `0x006609c4`); `0x00004c50` (`0x0136ef70` -> `0x013efb14`) |

The four GOT slots were read from the file and all carry R_ARM_RELATIVE entries: `0x01372db8` ->
`0x013efb18`, `0x01372304` -> `0x013efb1c`, `0x0136dc54` -> `0x013efb24`, `0x0136ef70` ->
`0x013efb14`. Those four `.bss` words are referenced by no other body in the image (the index has
exactly the loads listed here plus the slot pointers), so the quartet is this plugin's private state:
`0x013efb14` = one-byte "installed" flag, `0x013efb18` = `InfraTp*`, `0x013efb1c` = pointer to the
`malloc(0xc)` id block, `0x013efb24` = `InfraInput*`.

## 3. `initialize` and `finalize`

`initialize` (`0x006607a0`, 60 B of code): logs `initialize in` (`testmode_debugPrint(4, 0xa, 0,
"..." )` through PLT `0x000fe3c4`), then
`*(InfraTp**)0x013efb18 = InfraTp::GetInstance()` (PLT `0x00103b38`, store at `0x006607be`) and
`*(InfraInput**)0x013efb24 = InfraInput::GetInstance()` (PLT `0x00100a68`, store at `0x006607cc`),
then tail-calls `testmode_debugPrint(4, 0xa, 0, "[WRPPR_INPUT] initialize out")` through the
interworking word `0x000fe3c0` (`bx pc; nop`, the same Thumb-to-ARM entry E8511 describes). It caches
both singletons and tests nothing: no null check on either, no already-initialised check.

`finalize` (`0x006607f0`, 100 B): logs `finalize in`; if `*(void**)0x013efb18` is non-null it calls
`InfraTp::ReleaseInstance()` (PLT `0x00102e5c`), logs `InfraTp::ReleaseInstance`, and zeroes the slot
(`movs r3, #0` / `str r3, [r5]` at `0x00660820`); then the same for `0x013efb24` with
`InfraInput::ReleaseInstance()` (PLT `0x00102554`) and the log line `InfraInput::ReleaseInstance()`;
then logs `finalize out` and returns through `0x000fe3c0`. It does not touch `0x013efb14` or
`0x013efb1c`.

## 4. `toActivate` / `toInactive`: what the plugin registers

Both walk the same fixed, relocated 12-byte-entry table at `.data.rel.ro` `0x0134d1d8`
(three iterations: `cmp r5, #0xc` / `bne`, `r5 = 0, 4, 8`; entry pointer advanced by `ldr r3, [r6],
#0xc`):

| Entry | `+0` key list | `+4` callback (Thumb) | `+8` count |
| --- | --- | --- | --- |
| `0x0134d1d8` | `0x013820e4` | `0x00660659` = `callback_tact` | `1` |
| `0x0134d1e4` | `0x013820d8` | `0x00660715` = `callback_tp` | `1` |
| `0x0134d1f0` | `0x013820f0` | `0x0066069d` = `callback_tp_raw` | `1` |

All nine words carry R_ARM_RELATIVE relocations (`.rel.dyn` type 23), so they are load-time pointers.
`toActivate` (`0x00660870`, 124 B):

1. logs `toActivate in`;
2. `malloc(0xc)` (`0x000feea8`) and stores the result in `*(void**)0x013efb1c` (`0x0066089c`); the
   result is not tested;
3. three times: `InfraInput::SetCallback(*(InfraInput**)0x013efb24, &block[i], table[i].cb)` (PLT
   `0x000fea1c`, `r1 = block + r5` with `r5 = 0, 4, 8`) and then
   `InfraInput::SetEventKeyList(instance, block[i], table[i].keyList, table[i].count)` (PLT
   `0x00104408`, `r1 = *(block+r5)` read back *after* `SetCallback`, `r2 = *(r6-8)` = key list,
   `r3 = *(r6)` = count);
4. `*(u8*)0x013efb14 = 1` (`0x006608dc`) and logs `toActivate out`.

So the `malloc(0xc)` block is not the key list: it is a **three-int array of the callback ids that
`SetCallback` writes back**, one per entry. The key lists are the three fixed records of section 5.
`toInactive` (`0x00660908`, 142 B) is the mirror, and it walks the table with the same 12-byte stride:

1. logs `toInactive in` and `InputConfig(Rm) from table start`;
2. three times: `InfraInput::RmEventKeyList(instance, block[i], table[i].keyList, table[i].count)`
   (PLT `0x000fe8d4`) and then `InfraInput::RmCallback(instance, block[i])` (PLT `0x001034b0`);
3. logs `InputConfig(Rm) from table end`, `free(*(void**)0x013efb1c)` (PLT `0x0010236c`), zeroes
   `0x013efb1c` (`0x0066097e`), `*(u8*)0x013efb14 = 0` (`0x00660988`) and logs `toInactive out`.

Neither body tests the `InfraInput` pointer, the `malloc` result, nor the installed flag, so calling
either twice leaks or double-frees the id block; the flag is only honoured by `toggle`.

`toggle` (`0x006609bc`, 40 B) is the idempotent gate the app uses:

```
r3 = &*(u8*)0x013efb14;                       // 0x006609c6
if (on) { if (*flag) return;  toActivate(); } // r0 != 0
else    { if (!*flag) return; toInactive(); } // r0 == 0
```

Both exits are tail branches (`0x006609d2` -> `0x00660870`, `0x006609de` -> `0x00660908`); it returns
nothing. The remaining `0x006609ec..0x00660a30` of its `.ARM.exidx` row holds ten small leaf bodies
that no `WRPPR_INPUT` path reaches: seven empty `push {r7, lr}; add r7, sp, #0; pop {r7, pc}` stubs at
`0x006609ec/0x006609f2/0x006609f8/0x006609fe/0x00660a04/0x00660a0a/0x00660a10`, then the constant
returns `1` (`0x00660a16`), `-1` (`0x00660a1e`, `mov.w r0, #-1`) and `0` (`0x00660a28`).

## 5. The three key lists and the callbacks

The three `_InfraInputKeyList` records are contiguous 12-byte records in `.data` (`0x013820d8`,
`0x013820e4`, `0x013820f0`), no relocations, terminated by `0xffffffff` at `0x013820fc`:

| Record | `key_code` `+0` | `event_code` `+4` | `status` `+8` | used by |
| --- | --- | --- | --- | --- |
| `0x013820d8` | `0x06000001` | `0x000f69b5` | `0x7ffffffe` | `callback_tp` |
| `0x013820e4` | `0x000001f0` | `0x001ed36a` | `0x7ffffffe` | `callback_tact` |
| `0x013820f0` | `0x06000081` | `0x000f69b6` | `0x7ffffffe` | `callback_tp_raw` |

The field names and the 12-byte stride are not guessed: `InfraInput::SetEventKeyList(int,
InfraInputKeyList*, int)` is defined in **this** image at `0x008615b8` (1,968 B, exported as
`_ZN10InfraInput15SetEventKeyListEiP18_InfraInputKeyListi`), and its copy loop is explicit -
source pointer advanced by `0xc` (`adds r6, #0xc` at `0x00861910`), destination by `0x44`
(`adds r5, #0x44`, `mul r8, r8, r6` with `#0x44` at `0x00861694`), three source words copied with
`ldm.w r6, {r0, r1, r2}` / `stm.w r8, {r0, r1, r2}` (`0x00861700`..`0x0086170a`) - and its own log
text names them: `[INFRAINPUT] key_code = 0x%08X = %10d` (`0x0100cb63`, printed from the copied word
`+0`), `[INFRAINPUT] event_code = 0x%08X = %10d` (`0x0100cb8d`, word `+4`) and
`[INFRAINPUT] status = 0x%08X = %10d` (`0x0100cbb7`, word `+8`), under the header
`[INFRAINPUT] InfraInputKeyList event {` (`0x0100cb3b`) and
`bool InfraInput::SetEventKeyList(int, InfraInputKeyList*, int)` (`0x0100c3a6`). `SetCallback(int*,
void (*)(int, _InfraInputEvent*))` is likewise in this image at `0x00860908`: it writes `-1` into
`*out` first (`0x0086092a`), returns 0 and leaves `-1` when its slot allocation fails
(`0x00860930`/`0x0086095a`), otherwise stores the callback at `slot+0x1c`, zero at `slot+0x20` and
returns the id it read from `this+0xa0` (`0x00860920`, `0x0086093a`) - which is exactly the value the
plugin then feeds to `SetEventKeyList` and later to `RmEventKeyList`/`RmCallback`.

The three callbacks share one input record layout, proven by the stores at `0x0034e22c`: `_InfraInputEvent` has a 32-bit word at
`+0`, two signed 16-bit fields at `+4` and `+6` (`ldrsh.w r2, [r4, #4]` / `ldrsh.w r1, [r4, #6]`) and
a 32-bit state word at `+8`. All three begin with the same sentinel test -
`v = event[+8]; if ((u32)(v + 0x80000000 + 2) <= 1) return;`, i.e. `v == 0x7ffffffe` or
`v == 0x7fffffff` (the key list `status` default and the internal record's sibling `0x7fffffff`
written at `0x0086172a`) means "no key state" and the callback emits nothing - and all three log
through `testmode_debugPrint(4, 0xa, 0, ...)`.

- **`callback_tact`** (`0x00660658`, 62 B): `id = event[+0]`, `+1` when `v == 0`, `+2` when
  `v == 1`, unchanged otherwise; then `EventManager` push of `createEvent(id, 4)` and nothing else -
  no parameter. The Event id is therefore taken from the input record itself, and the key list's
  `event_code` `0x001ed36a` is only the id InfraInput matches the key against.
- **`callback_tp_raw`** (`0x0066069c`, 108 B): only acts when `v == 1` (`cmp r2, #1`, `bne` to the
  epilogue at `0x006606c2`); builds `createEvent(0x000f69b6, 4)` - the fixed id `0x000f69b6`, which
  is also this callback's key-list `event_code` - adds `Event::addParameter(9, p)` with `p` a
  0x18-byte parameter object built by `0x0034e22c(new, event[+6], event[+4])`, and pushes.
- **`callback_tp`** (`0x00660714`, 114 B): maps `v` to the Event id
  `0 -> 0x11013003`, `1 -> 0x11013002`, `0x80000001 -> 0x11013004`, any other non-sentinel value ->
  `0x11013001` (pool `0x00660788`; the compare is `ldr r0, [pc, #0x4c]` = `0x80000001`, `ite eq`),
  builds `createEvent(id, 1)`, adds `Event::addParameter(9, p)` from the same `0x0034e22c(new,
  event[+6], event[+4])`, and pushes.

Callees, each named with its address: `0x000fe3c4` `testmode_debugPrint` (PLT; the tail variant is the
ARM interworking word `0x000fe3c0`), `0x000fd974` `operator new(unsigned int)`, `0x000fce20`
`Event::Event(unsigned long, unsigned char, unsigned char)`, `0x000fef74` `operator delete(void*)`,
`0x000fee50` `__cxa_end_cleanup`, `0x000feb0c` `Event::addParameter(unsigned long, ParamBase*)`,
`0x000feea8` `malloc`, `0x0010236c` `free`, `0x00103b38` `InfraTp::GetInstance()`, `0x00100a68`
`InfraInput::GetInstance()`, `0x00102e5c` `InfraTp::ReleaseInstance()`, `0x00102554`
`InfraInput::ReleaseInstance()`, `0x000fea1c` `InfraInput::SetCallback(int*, void (*)(int,
_InfraInputEvent*))`, `0x00104408` `InfraInput::SetEventKeyList(int, _InfraInputKeyList*, int)`,
`0x000fe8d4` `InfraInput::RmEventKeyList(int, _InfraInputKeyList*, int)`, `0x001034b0`
`InfraInput::RmCallback(int)`, `0x00100d5c` `EventManager::push(Event*, bool)`; and the three
in-image helpers `0x006639f4` (`Event* createEvent(unsigned long id, unsigned char param)`: `new
0x10`, `Event::Event(id, param, 1)`, returns the object; cleanup tail `0x00663a12`..`0x00663a18`),
`0x006639d0` (`void pushEvent(Event*)`: loads the imported global `g_pEvtMgr` through GOT slot
`0x01371044` (R_ARM_GLOB_DAT to `g_pEvtMgr`, defined in another library) and tail-calls
`EventManager::push(*(void**)&g_pEvtMgr, event, true)`), and `0x0034e22c`
(`Param* makeParam(int a, int b)`: `new 0x18` by the caller, `ParamBase::ParamBase(3)` (PLT
`0x00102e3c`), `[+0x10] = a`, `[+0x14] = b`, class word `0x00f066f8` from the pool word at
`0x0034e248`). The class word is a 4-word table in `.rodata`
(`0x00f066f8` = `0x0034e24d` -> `0x0034e24c`, a 26-byte `new` + `0x0034e22c` copy;
`0x00f066fc` = `0x0034e169` -> `0x0034e168`, 24 B; `0x00f06700` = `0x0034e181` -> `0x0034e180`,
20 B, calls `0x0034e168` then `operator delete`; `0x00f06704` = 0) stored by exactly the two
constructors `0x0034e17c` and `0x0034e248`, so the parameter is a two-value object with parameter id
3.

## 6. Who drives the plugin

- `initialize` has one caller, `0x00667c22` in the 160-byte body `0x00667c1c` (`bl` at function
  entry, before font and resource registration). That body has no direct caller either: its Thumb
  pointer sits at `.data.rel.ro` `0x0134dd7c` (`0x00667c1d`, R_ARM_RELATIVE) inside the
  null-terminated code-pointer array `0x0134dd28..0x0134dd88` (25 entries), whose header word
  `0x0134dd20` is loaded through GOT slot `0x01372d78` by `0x006676a0` and `0x00667bd0`; those two
  build an iterator over it (`begin = 0x0134dd28`, `adds r3, #8`). So the plugin's `initialize` runs
  from that module table, not from an exported entry point.
- `toggle` has two callers, both inside the event handler `0x006633e4..0x006639ac` (`Event::getId()`
  at `0x006633f6`, compare chain over literals `0x11004005` and `0x11004005 + 2` read at
  `0x0066341c`/`0x00663422`): `0x0066345e` calls it with `r0 = 1` right after the `0x11004005`
  branch target `0x0066345a`, and `0x0066358e` calls it with `r0 = 0` on the `0x11004007` path
  (`0x00663586`). Both neighbours also toggle `0x006610fc` and `0x006680c0` with the same argument:
  those are the `[WRPPR_UIPC]` sub-plugin (`0x006610fc`, installed flag `0x013efb3a`) and the
  `[WRPPR_UPM]` sub-plugin (`0x006680c0`, installed flag `0x013efbac`), so `WRPPR_INPUT` is one of
  three wrapper sub-plugins switched together by the application.
- `toActivate`/`toInactive` have exactly that one tail caller each (the `toggle` branches), and the
  three callbacks have no caller at all: they are reached only through the addresses in
  `0x0134d1d8`, which `toActivate` hands to `InfraInput`.

**The tag's plugin contract**, stated from the bytes: `WRPPR_INPUT` is the `InputWrapper` plugin of
the wrapper framework - a stateless-to-the-outside singleton group with an `initialize`/`finalize`
pair that caches and releases the `InfraTp`/`InfraInput` singletons, an idempotent `toggle(bool)` gate
over a one-byte installed flag, and a `toActivate`/`toInactive` pair that installs or removes exactly
three `InfraInput` callbacks with one single-key `InfraInputKeyList` each (`key_code`
`0x06000001`/`0x000001f0`/`0x06000081`, in record order `0x013820d8`/`0x013820e4`/`0x013820f0`). Its whole output is app `Event`s posted through
`EventManager::push`: the tact callback forwards `event[+0]` (+1/+2 by key state, type 4, no
parameter), the tp callback maps key state `0`/`1`/`0x80000001` to Event ids `0x11013003`/`0x11013002`/
`0x11013004` (else `0x11013001`, type 1) and the tp-raw callback fires only on key state `1` with the
fixed Event id `0x000f69b6` (type 4); tp and tp_raw carry the two signed 16-bit event fields as
parameter 9, an id-3 parameter object. Nothing in the group opens a device, sends a queue message or
reads a file: it is pure event plumbing between `InfraInput` and the app `EventManager`.

## 7. Shard effect

`docs/libobj-map/shards/O1B_ux_viewbase_input.json`: the single entry
`{"tag": "WRPPR_INPUT", "occurrences": 15, "sample_vaddr": "0x00faec89"}` moves
`LOCATED -> DECOMPILED` and its `evidence` list gains `E8516` (keeping `E2742`). No `vaddr`, `size`,
name, `occurrences`, `sample_vaddr`, the `functions` block or any other item is touched: the eight
bodies are internal `libObj.so` rows that the shard does not list, so no function state, no function
count and no ledger row changes (tags only). Nothing is `SPEC_READY`: no byte of these bodies was
executed here.

## 8. Open questions

- `finalize` (`0x006607f0`) has no caller and no pointer word, so nothing shows whether the wrapper
  framework ever calls a finalize entry for this plugin; the module table at `0x0134dd28` holds single
  pointers, not pairs. The ten leaf stubs of the `toggle` row (`0x006609ec..0x00660a30`) are not dead
  data: each has a relocated pointer in `.data.rel.ro` (`0x0134d208..0x0134d254`), but no `WRPPR_INPUT`
  path reaches them, so what calls them is outside this plugin.
- The meaning of the two 16-bit `_InfraInputEvent` fields at `+4`/`+6` and of the key-state values
  `0`/`1`/`0x80000001` is not established here: the fields are forwarded verbatim as parameter 9 and
  the sentinels `0x7ffffffe`/`0x7fffffff` come from `InfraInput`'s own record defaults
  (`0x013820d8..0x013820f4`, written at `0x0086172a`), but no code in `libObj.so` documents which
  physical key produces which value.
- Why the table order is `tact, tp, tp_raw` while the key-list array order is `tp, tact, tp_raw` is
  not visible in the bytes; both orders are recorded above.
- Nothing establishes who calls the driver bodies `0x00667c1c` and `0x006633e4` from outside
  `libObj.so`; inside the object they are reached only through the `.data.rel.ro` array
  `0x0134dd28` and through the app's event dispatch respectively.
- No byte was executed, so none of these bodies can move past `DECOMPILED` without a linked Unicorn
  replay of the E2749 kind (the `InfraInput` callees need the singleton and its task/queue).
