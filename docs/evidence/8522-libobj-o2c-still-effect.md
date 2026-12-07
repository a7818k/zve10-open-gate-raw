# E8522 - libObj.so O2C still/effect exports: the twelve `LOCATED` wrappers and factories

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of twelve exported Thumb-2 bodies of `libObj.so`,
  FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared object,
  load base 0 (map addresses are file addresses). No camera, USB or network access; no firmware code
  was executed.
- **Status:** in shard O2C (`docs/libobj-map/shards/O2C_effect_decoder_still.json`) twelve exports move
  `LOCATED -> DECOMPILED`, each with `E8522` in its evidence list; the shard's `functions` block moves
  `located 12 -> 0`, `decompiled 7 -> 19` (total 21 unchanged; the other two rows,
  `InfraStillPool_RegisterCommand` 0x00df58b8 and `InfraStillPool_UnregisterCommand` 0x00df58c0, are
  the shard's pre-existing `SPEC_READY` pair from E2743 and are not touched here). Ledger:
  `docs/libobj-map/O2C-still-effect.jsonl`, 12 rows.
- **Nothing in this slice is raised to `SPEC_READY`:** no original byte was executed here, so no replay
  contract exists and nothing is raised above `DECOMPILED`.
- **Out of scope and untouched:** the seven O2C exports already `DECOMPILED`
  (`ObjStillRecorder_Exit`/`_RegisterCommand`/`_UnregisterCommand`, `UtilStillSize::CheckStillSize`,
  `InfraStillPool_Exit`, `ObjEffect_RegisterCommand`/`_UnregisterCommand`), the two O2C `UNMAPPED`
  tags, every other O2C tag and every other shard.
- **Related:** E2749/E2751 (the linked export tiers that made these `DECOMPILED`-eligible without
  decoding them), E2746 (PLT/GOT of this image), E8502 (the same factory/`ToInstance`/`Destroy`
  shapes in shard O2E), E8505 (`StillPool`, the tag cluster next to `InfraStillPool_Init`).

## 1. Input and method

| Item | Value |
| --- | --- |
| Image | `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`), 20,860,436 B |
| SHA-256 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| Architecture | ARMv7 Thumb-2, load base 0, `p_vaddr == p_offset` for the first `PT_LOAD` |

Every body was disassembled with `loop/tools/libobj.py disasm <va>` (capstone 5), read instruction by
instruction to the last byte of its `.ARM.exidx` row, and cross-checked against the raw bytes in the
file. No Ghidra project exists on this server (the pinned Java runtime exits 1), so nothing below
comes from decompiled C.

Data were read with `struct` from the file: for `vaddr < 0x012fd6c0` the file offset equals the
address, otherwise `offset = vaddr - 0x8000` (second `PT_LOAD`, starts at vaddr `0x012fd6c0`).
`.got` is `0x0136a320..0x01373d80`, `.data` `0x01373d80..0x013ec854`, `.bss`
`0x013ec858..0x0142afe0`.

### Vtable resolution used below

For every class in this record the constructor loads one `.got` word whose value is the **vtable
group** and stores `group + N` at the primary object (the ARM/Itanium "vtable group": vbase offsets
first, then offset-to-top, typeinfo, functions). Facts taken from that layout and used below:

| Fact | How it was read |
| --- | --- |
| primary vptr | `group + N` as stored by the constructor at `[obj]` |
| offset-to-top | word at `primvptr - 8` (0 for these single-chain classes) |
| typeinfo | word at `primvptr - 4`; the class name string is `*(u32*)(typeinfo + 4)` |
| deleting destructor (slot 1) | word at `primvptr + 4` (odd = Thumb) |
| virtual-base offsets | words before the header, read as `*(s32*)(primvptr - k)` |

The `_Destroy` exports call `[vptr + 4]`, so the slot-1 targets below are exactly what those two
bodies dispatch to; each was read in full and is the usual `D2(); operator delete(this); return this`.

## 2. Factories and their constructors

All `_Create` bodies have the same shape: `operator new` (0x000fd974) with a constant size, one
constructor call, then the status word is written through the second argument (`r1`) and the new
pointer is returned in `r0`. The status expression differs between the two families (see the table).
The exception edges are the in-row cold blocks `blx operator delete; blx __cxa_end_cleanup`
(0x000fef74 / 0x000fee50).

| Export | Addr / size | Alloc | Constructor | Class evidence | vtable group / primvptr | slot 1 (deleting dtor) |
| --- | --- | ---: | --- | --- | --- | --- |
| `ObjStillRecorder_Create` | 0x009915ac / 38 B | 0x20c | 0x00993c18 | `MWF::ObjActiveBase::ObjActiveBase(8, "ObjStillRecorder" 0x00f0e526, 0x2f)` at 0x00993c2a; RTTI 0x0135abf8 name `16ObjStillRecorder` @0x01068f16 | 0x0135ae60 / 0x0135ae68 | 0x00992e3c |
| `ObjStillRecorder_Destroy` | 0x009915d2 / 14 B | - | - | `if (this) vptr[1](this)` at 0x009915d6..0x009915dc | as above | 0x00992e3c |
| `ObjEffect_Create` | 0x00e2a418 / 76 B | 0x130 | 0x00e306cc when `r0 != 0`, else 0x00e30798 | `ObjActiveBaseAvbbc::ObjActiveBaseAvbbc(8, "ObjEffect" 0x00f06a8e, 0x35)` at 0x00e306dc / 0x00e307a8; RTTI 0x01369f00 name `N9OBJEFFECT9ObjEffectE` @0x0118b892 | 0x01369f10 / 0x01369f18 | 0x00e2c874 |
| `ObjEffect_Destroy` | 0x00e2a464 / 14 B | - | - | `if (this) vptr[1](this)` at 0x00e2a468..0x00e2a46e | as above | 0x00e2c874 |
| `InfraStillPool_Init` | 0x00df59f4 / 68 B | 0x68 | 0x00df58c8 | plain (non-virtual) object: the constructor writes `0` at `[obj]`, `[obj+4]`, `[obj+8]`, so it has **no vtable** | - | - |

Bodies:

- `ObjStillRecorder_Destroy` 0x009915d2: `cbz r0, ret; ldr r3,[r0]; ldr r3,[r3,#4]; blx r3`, then the
  row's cold block. Slot 1 = 0x00992e3c: `push {r3,r4,r7,lr}; mov r4,r0; bl 0x00992d04;
  mov r0,r4; blx operator delete 0x000fef74; mov r0,r4; pop`. 0x00992d04 is slot 0 of the same table.
- `ObjEffect_Destroy` 0x00e2a464: the same five instructions; slot 1 = 0x00e2c874:
  `bl 0x00e2c67c; blx operator delete; mov r0,r4; pop`, and 0x00e2c67c is slot 0.
  The bytes at 0x00e2a472..0x00e2a488 belong to the *next* two rows (`0x00e2a472` a tail branch to
  `MWF::ObjBase::SetEventSender`, `0x00e2a47e` a slot-`[vptr+8]` thunk), not to this export.
- `ObjStillRecorder_Create` 0x009915ac: `new(0x20c)`, `bl 0x00993c18`, then `movs r3,#0; str r3,[r5]`
  (the caller's status word is cleared unconditionally) and `mov r0,r4; pop`. Unlike the O2E audio
  factories (E8502) and `ObjEffect_Create` there is no `rsbs/it/movlo` null test.
- `ObjEffect_Create` 0x00e2a418: `mov r8,r0`, `new(0x130)`; if `r0 != 0` it re-loads `r1 = r8` and calls
  0x00e306cc, otherwise 0x00e30798. Then
  `rsbs.w r3,r4,#1; it lo; movlo r3,#0; str r3,[r6]` — the word written through `r1` is 1 when
  `operator new` returned 0 (and also 0 for the impossible value 1), otherwise 0; `r4` is returned.
  The two constructors are near-identical: both call
  `ObjActiveBaseAvbbc(this, 8, "ObjEffect", 0x35)`, store group+8 at `[obj]` and zero the member
  block from +0x70 to +0xa0/+0x110/+0x128; the 228-byte variant 0x00e30798 additionally clears
  +0x114, +0x118, +0x11c, +0x120, +0x124 and +0x128 (24 bytes = the size difference with the
  204-byte 0x00e306cc).
- `InfraStillPool_Init` 0x00df59f4: `ldr r3,[pc,#0x34]; add r3,pc` gives the `.bss` guard
  0x0142aee0; a non-zero value jumps straight to the `pop`. Otherwise, in order:
  0x00de4f64 (module `MonCtrl` set: `MprCtrl::GetMonFlt` + three `operator new`/0x00def9cc pairs,
  printing `[InfraStillPool][ERR]` 0x011750e8 / `InfraStillPool` 0x011750fc),
  0x00de50f0 (`MonCmdAdd(..., "Infra StillPool Command" 0x0117510b, ...)` / `MonFlgAdd` /
  `MonCmdDel` / `MonFlgDel` on two `.bss` handles), 0x00df3388 (44 B: stores the results of
  0x00de5160 and 0x00de5148 into 0x0142aed8/0x0142aedc), 0x00de60bc (104 B: refreshes the cached
  handles it can, tests `MprCtrl::IsSoftwareTagSupport` and tail-branches to 0x00de604c), then
  `new(0x68)`, `bl 0x00df58c8`, and `str r4,[r3]` into 0x0142aee0. The constructor 0x00df58c8 sets
  `byte [obj+0x34] = MprCtrl::IsStillPlayOnMemorySupport()` (0x00100548), zeroes its handles, and
  allocates a 0x1c-byte child; so the singleton is a plain 0x68-byte struct, and the guard word *is*
  the stored singleton pointer (init is skipped once it is non-zero).

## 3. `Model*ToInstance` wrappers

Each body allocates the model, constructs it, and stores the caller's second argument (`r1`) into a
fixed field `+0x20` of the object — either the object itself or a virtual base reached through the
vtable's vbase-offset word (the same construct as E8502's `ModelAudioLevelMeterToInstance`).

| Export | Addr / size | Alloc | Constructor | RTTI (group) | virtual base | store | returns |
| --- | --- | ---: | --- | --- | --- | --- | --- |
| `ModelBeautyEffectToInstance` | 0x003b879c / 46 B | 0xd8 | 0x003b8748 | group 0x1339ab8, primvptr 0x1339ac4, `17ModelBeautyEffect` (typeinfo 0x01339aac) | `*(primvptr-0xc)` = **0x54**, vbase vptr = group+0x80 = 0x1339b38 | `[0x54+0x20]` = obj+0x74 | the vbase pointer (`obj+0x54`), or `r4` when null |
| `ModelEffectSlowPbToInstance` | 0x0054a338 / 48 B | 0x8d0 | 0x0054a2b8 | group 0x13455a0, primvptr 0x13455b0, `17ModelEffectSlowPb` (typeinfo 0x013458d8), VTT 0x13456d0 | `*(primvptr-0x10)` = **0x84c** (the second vbase offset at `primvptr-0xc` is 0x83c), vbase vptrs group+0x7c = obj+0x83c and group+0xd4 = obj+0x84c | `[0x84c+0x20]` = obj+0x86c | the vbase pointer (`obj+0x84c`), or `r4` when null |
| `ModelStillIntervalRecToInstance` | 0x006cb6c8 / 34 B | 0xf0 | 0x006cb690 | group 0x134fd60, primvptr 0x134fd68, `21ModelStillIntervalRec` (typeinfo 0x0134fd54) | none (no `ldr [vptr,-k]` in the body); second vptr group+0x5c = 0x134fdbc at obj+0x24 | `[obj+0x20]` | obj |
| `ModelStillRecToInstance` | 0x006f79ec / 36 B | 0x12ac | 0x006f77e0 | group 0x134fdf0, primvptr 0x134fdf8, `13ModelStillRec` (typeinfo 0x0134fde0) | none; second vptr group+0x5c = 0x134fe4c at obj+0x24 | `[obj+0x20]` | obj |

Details that the offsets above rest on:

- `ModelBeautyEffectToInstance` 0x003b879c: `movs r0,#0xd8; mov r5,r1; blx operator new;
  bl 0x003b8748; cbz r4,...; ldr r3,[r4]; ldr r0,[r3,#-0xc]; adds r0,r4,r0; str r5,[r0,#0x20];
  pop {r4,r5,r7,pc}`. The word read at `[primvptr-0xc]` is 0x54 (read from 0x01339ab8), and the
  constructor itself stores the vbase vptr `group+0x80` at `[obj+0x54]`, so the two reads agree. The
  first register argument is dead: `movs r0,#0xd8` overwrites it before any use.
- `ModelEffectSlowPbToInstance` 0x0054a338: `mov.w r0,#0x8d0; ... blx operator new; bl 0x0054a2b8;
  cbz r4,...; ldr r3,[r4]; ldr r0,[r3,#-0x10]; adds r0,r4,r0; str r5,[r0,#0x20]`. The table at
  0x13455a0 reads `84c 83c 0 013458d8 054a1c1 ...`: the two vbase offsets precede the header, the
  header is at `+8/+0xc`, slot 0 is 0x0054a1c0, and the constructor's vptr stores are
  `[obj]=group+0x10`, `[obj+0x83c]=group+0x7c`, `[obj+0x84c]=group+0xd4`, `[obj+0x870]=group+0x128`.
  `model_effect_slow_pb` therefore stores the instance in the *second* of its two virtual bases.
- `ModelStillIntervalRecToInstance` 0x006cb6c8 and `ModelStillRecToInstance` 0x006f79ec have no null
  test before `str r5,[r4,#0x20]`; they return `r4` in `r0`. 0x006f77e0 (524 B) is the large
  constructor (58 calls: 0x003fe58c, 0x006f7518/0x006f73e2/0x006f740c/0x006f7436 on the +0x88/+0xa0/
  0xac/+0xb8 sub-objects, 0x004d2088 at +0xc4, then 0x00701282.. and the 0x006f7... series); the
  vptr stores are `[obj]=group+8` and `[obj+0x24]=group+0x5c`.

The meaning of the `+0x20` word (the "instance"/owner handle the caller passes in `r1`) is not
established here: no caller of these exports exists inside `libObj.so` (they are exported ABI), so it
is described only as the stored field.

## 4. `UtilStillSize::GetStillTargetSize` 0x0099923c (36 B)

The exported body is a pure re-marshalling thunk into the unnamed `UtilStillSize` worker
**0x00d68294** (520 B, 0x00d68294..0x00d6849c), which was read in full as well:

| Step | Instruction / address |
| --- | --- |
| frame | `push {r4,r7,lr}; sub sp,#0x1c; add r7,sp,#0x10` (r7 = entry_sp-0x18) |
| capture | `mov r4,r2` (RectSize word 0); `str r3,[sp]` (RectSize word 1); `ldr r3,[r7,#0x18]` = incoming stack word 0; `ldrb r2,[r7,#0x1c]` = low byte of incoming stack word 1; `str r1,[r7,#4]` |
| outgoing | `str r2,[sp,#8]`, `movs r2,#0`, `str r3,[sp,#4]`, `mov r3,r4`, `bl 0x00d68294` |
| return | `add.w r7,r7,#0xc; mov sp,r7; pop {r4,r7,pc}` (the worker's `r0` is returned) |

So the worker is entered with `r0` = the export's `this` (unused inside), `r1` = the export's bool,
`r2` = 0, `r3` = RectSize word 0, stack word 0 = RectSize word 1, word 1 = the third argument,
word 2 = the low byte of the fourth argument, word 5 = the bool again. The worker:

1. builds a local `MonCtrl("UtilStillSize")` 0x0114ba0c on the stack (ctor 0x000ff2e0, dtor
   0x001023e4 on every exit) and pre-loads five locals: stillEditType 2, stillSize 2, stillAspect 2
   (`movs r3,#2` stored at `+0x34/+0x30/+0x2c`), cropType 0 (`+0x28`) and scnOption
   `2 + 0xfd = 0xff` (`+0x24`);
2. reads its own `r3` as the *target-size* out pointer, stack words 0 and 1 as the *thumbnail* and
   *screen* out pointers, and stack word 2 as a debug-print bool (`ldrb`);
3. requires all three pointers non-null (`cbz`/`beq` chain at 0x00d682cc..0x00d682d8) and
   `MprCtrl::GetStillSizeTable()` 0x00100a38 non-null, otherwise prints
   `[ERROR] GetStillTargetSize() Error!! [line:%d]` 0x0114baf1 with line 0xcc or 0xda and returns 0;
4. zeroes the three outs, calls 0x00d68104 (400 B) with the still-size table and pointers to its five
   locals; when that returns 0 it calls the SelfRec variant 0x00d67f28 (476 B) instead, printing
   `## SelfRec : true ##` 0x0114bb20 / `## SelfRec : false ##` 0x0114bb38;
5. optionally prints `- stillEditType/- stillSize/- stillAspect/- cropType/- scnOption : [%x]`
   (0x0114bb50/0x0114bb68/0x0114bb80/0x010664ed/0x0114bb98);
6. calls `MprCtrl::GetStillDataInfo(...)` 0x000fdc98 and, when it returns a non-negative value, writes
   the first three words of the returned `MprCtrlStill::StillDataInfo` to the three out pointers and
   returns 1; a negative result prints the same `[ERROR]` line with line 0x11b and returns 0;
7. with the debug flag set it finally prints `# Ret #` 0x0114bbb0 and `- tgtSize/- thmSize/- scnSize :
   [%x]` (0x0114bbb9/0x0114bbcb/0x0114bbdd).

**Open question (recorded, not explained):** the exported prototype's `RectSize` is passed by value in
`r2`/`r3`, and the wrapper does forward `RectSize` word 0 in `r3` and word 1 in stack word 0 — but the
worker treats `r3` and stack words 0/1 as the three `int*` out pointers. The worker's other call site
0x009a3b80 (inside 0x009a3734) passes three stack pointers at `r7+0xa4/0xa0/0xa8` and `r3 = r7+0xa8`,
which matches the worker's use but not the export's marshalling. Either the export is a compatibility
trampoline whose callers pass two pointers where the public prototype has `RectSize`, or the
demangled prototype does not describe this build. Nothing in `libObj.so` calls the export (it is
exported ABI only), so the exact C-level contract of the pair is left open; the instruction-level
behaviour above is what the bytes do.

## 5. `CameraStillDate_init` 0x001ef504 (16 B)

`push {r7,lr}; add r7,sp,#0; bl 0x001ef494; pop.w {r7,lr}; b.w 0x001ef340` — an ensure-once call
followed by a tail branch. Returns whatever 0x001ef340 returns (0 on both paths).

- 0x001ef494 (112 B) is the guarded static initialisation of the `.bss` object 0x013ec954: guard
  word/byte 0x013ec950 (`tst r3,#1`, `__cxa_guard_acquire` 0x000ff0e4, `__cxa_guard_release`
  0x001046f8, `__cxa_guard_abort` 0x00101094), constructor **0x001ef48c** and `__aeabi_atexit`
  0x00104764 with destructor 0x001ef338 and dso handle 0x01373d80. 0x001ef48c is a two-instruction
  empty function (`push {r7,lr}; add r7,sp,#0; pop {r7,pc}`), so the object carries no state at
  construction; the guarded call exists only to register 0x001ef338 at exit.
- 0x001ef340 (88 B) is the one-shot thread start: it loads the `.got` word that points at
  0x013ec95c, `ldr r2,[r2]` and returns with `r0 = 0` if that word is non-zero. Otherwise it builds
  the 5-word description `{name = "StlDateEvtLoop" 0x00e97a65, 0, entry = 0x001ef3e0,
  argument = r0 (the static object 0x013ec954), u16 stack = 0x12c}` on the stack, calls
  `osal_create_waitable_thread` 0x0010073c, stores the handle at `[r4+4]` (0x013ec958) and calls
  `osal_set_cpu(0x12c, 0xf)` 0x0010081c, then returns 0.
- 0x001ef3e0 (172 B) is the loop body the thread runs: it sets the `*(0x013ec95c)` "running" word to
  1 and then loops on `osal_rcv_msg_tmo` 0x001041d0 over the queue handle at 0x01375a68.

## 6. `ObjStillRecorder_Init` 0x00991590 (16 B)

`push {r7,lr}; add r7,sp,#0; bl 0x0099953c; bl 0x00996630; movs r0,#0; pop {r7,pc}` — always
returns 0.

- 0x0099953c (376 B) builds the module's monitor objects: `MprCtrl::GetMonFlt` 0x00103fd4, then five
  `operator new` + `MonCtrl::MonCtrl(char const*, bool)` 0x000ff2e0 pairs over the
  `ObjStillRecorder` name strings (`[ObjStillRecorder][ERR]` 0x0106b0f6, `ObjStillRecorder`
  0x00f0e526, `[ObjStillRecorder][TIME]` 0x0106b10c, `[ObjStillRecorder][PARAM]` 0x0106b123),
  and the pair `MWF::EventSender` 0x00103eac / `MWF::EventReceiver` 0x00100984 wired with
  `MWF::EventSender::SetEventReceiver` 0x000ff900.
- 0x00996630 (44 B) calls the two accessors 0x00999830 and 0x00999818 and stores their results into
  `.bss` 0x014257bc and 0x014257b8 respectively. Both accessors live in the 0x00999818 row (five
  24-byte `ldr r3,[pc]; ldr r2,[pc]; add r3,pc; ldr r3,[r3,r2]; ldr r0,[r3]; pop` getters at
  0x00999818, 0x00999830, 0x00999848, 0x00999860, 0x00999878, which the constructor 0x00993c18 also
  uses for `+0xd4..+0xe0`), i.e. they read the module's cached `.bss` handles.

## 7. Confirmed / not claimed

**Confirmed by the bytes (all twelve bodies read in full):** the object sizes, constructors, class
names/RTTI, vtable groups and `primvptr`/slot arithmetic; the `+0x20` instance-field offsets (with the
virtual-base arithmetic for the two model classes that have one); the deleting-destructor targets of
the two `_Destroy` exports and their `D2 + operator delete` bodies; the guard/singleton words of the
two `_Init` exports; the `[ERROR]`/debug strings and the `MonCtrl`/`MprCtrl` call sequence of the
`UtilStillSize` worker; and `CameraStillDate_init`'s static object, thread description and entry.

**Not claimed:** any run-time behaviour (nothing was executed, so no `SPEC_READY`); the meaning of the
`+0x20` instance field, of the `_Init` guards' payloads beyond their storage, and of the `UtilStillSize`
five local enum values selected by 0x00d68104/0x00d67f28 (their bodies were only scanned for their
call lists, not read in full); the C-level prototype mismatch described in section 4; and why
`ObjEffect_Create`'s first argument selects a constructor that does not consume it.

## 8. Ledger

`docs/libobj-map/O2C-still-effect.jsonl` — 12 rows (`0x001ef504`, `0x003b879c`, `0x0054a338`,
`0x006cb6c8`, `0x006f79ec`, `0x0099923c`, `0x00991590`, `0x009915ac`, `0x009915d2`, `0x00df59f4`,
`0x00e2a418`, `0x00e2a464`), each `{"state":"DECOMPILED","evidence":["E8522"]}`. The shard's
`functions` block moves `located 12 -> 0` and `decompiled 7 -> 19`; its `total` stays 21
(`0` unmapped + `0` located + `19` decompiled + `2` pre-existing `SPEC_READY`) and every `vaddr`,
`size` and tag field is unchanged.
