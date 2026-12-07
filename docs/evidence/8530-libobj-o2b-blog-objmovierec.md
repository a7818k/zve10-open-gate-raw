# E8530 - libObj.so O2B movie `Model*ToInstance` wrappers, `blogEventSequence` and `ObjMovieRecorder` entry points

Date: 2026-12-01. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or
network access; no firmware code was executed. This record raises, in shard O2B
(`docs/libobj-map/shards/O2B_movie_encoder_mpracsr.json`) only:

- 8 exports `LOCATED -> DECOMPILED`: `ModelDemoMoviePbToInstance` 0x00527c6c (34 B),
  `ModelMediaDemoMovieToInstance` 0x005d9e24 (34 B), `ModelMovieRecManualSubToInstance` 0x00639b78 (36 B),
  `blogEventSequence(BlogViewOrModel,int,BlogEventSequenceType,int,int,int)` 0x00847f5c (68 B),
  `blogEventSequence(...,Event*)` 0x00847fa0 (134 B), `blogEventSequence(...,int)` 0x00848026 (84 B, the
  `Typeiiii` overload), `ObjMovieRecorder_Destroy` 0x008f8b7a (14 B) and `ObjMovieRecorder_Init` 0x008f8b88 (16 B).

Nothing is raised above `DECOMPILED`: no original byte was executed, so no `SPEC_READY` is claimed. The
other six O2B exports (`ModelMovieRecToInstance`, `GRM_fbrmSetScreenPreference`, `ObjMovieRecorder_Create`,
`_Exit`, `_RegisterCommand`, `_UnregisterCommand`), every O2B tag (including `InfMovieEncoder` and
`MprAcsr`), the O2B `abi_items` entry and the O2B imports are untouched. Recorded `vaddr`, `size`,
`occurrences`, `sample_vaddr`, names and totals are unchanged; the exported symbol sizes read from
`.dynsym` agree with the shard (34/34/36, 68/134/84, 14/16), so the 36 B and 86 B in this slice's brief are
not the ELF sizes and were not used.

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

The hash is the map's `image_sha256`; addresses are file addresses (load base 0). Method: the loop's
`loop/tools/libobj.py` `disasm`/`refs`/`dossier` commands (capstone 5, Thumb-2) over the exact bodies
below, plus word reads of `.got`, `.data`, `.data.rel.ro`, `.rodata` and `.bss`. File offset of a vaddr
`>= 0x012fd6c0` is `vaddr - 0x8000`, otherwise `vaddr` (segment table). Ghidra's C output was not used.

## 1. The three `Model*ToInstance` wrappers

All three are the same 34/36-byte factory body. `s` is the shard size, `alloc` the `operator new` constant,
`V` the vtable group header (`[V]` = offset-to-top, `[V+4]` = the class typeinfo `R`), `pri` the entry point
stored at `this+0` (`V+8`) and `sec` the one stored at `this+0x24`.

| Export | Addr | s | alloc | Constructor | V | pri | sec | R | class name |
| --- | --- | ---: | ---: | --- | --- | --- | --- | --- | --- |
| `ModelDemoMoviePbToInstance` | 0x00527c6c | 34 | 0xa4 | 0x00527c18 | 0x01344428 | 0x01344430 | 0x01344484 | 0x01344418 | `16ModelDemoMoviePb` |
| `ModelMediaDemoMovieToInstance` | 0x005d9e24 | 34 | 0xa4 | 0x005d9df8 | 0x01348218 | 0x01348220 | 0x013483d8 | 0x013483e0 | `19ModelMediaDemoMovie` |
| `ModelMovieRecManualSubToInstance` | 0x00639b78 | 36 | 0x108 | 0x00639b14 | 0x0134c1a8 | 0x0134c1b0 | 0x0134c204 | 0x0134c210 | `22ModelMovieRecManualSub` |

Wrapper body, identical in all three (exception landing pad included):

```
push {r4, r5, r7, lr}
add  r7, sp, #0
movs r0, #<alloc>        ; mov.w r0, #0x108 in ModelMovieRecManualSubToInstance
mov  r5, r1
blx  operator new(unsigned int) 0x000fd974
mov  r4, r0
bl   <constructor>
str  r5, [r4, #0x20]
mov  r0, r4
pop  {r4, r5, r7, pc}
<landing pad> mov r0, r4 ; blx operator delete 0x000fef74 ; blx __cxa_end_cleanup 0x000fee50
```

The first argument (`r0`) is overwritten by the size constant before the call, so it is dead. The second
argument (`r1`) is stored at object `+0x20` and the new object is returned; there is no null guard (the
constructor's `this[0] = vptr` would fault on a null `operator new` result first). The three bodies end at
0x00527c8e, 0x005d9e46 and 0x00639b9c, which match their `.dynsym` sizes.

Constructors and class data:

- `0x00527c18` (ModelDemoMoviePb, 0x00527c18..0x00527c40): calls the `ModelBase` constructor 0x003fe58c
  (E8517), loads group 0x01344428 from a `.got` slot (literals 0x00527c38 = 0x00e426f6, 0x00527c3c =
  0x00002e1c), stores `V+8` at `this+0` and `V+0x5c` at `this+0x24`. `[pri-4]` = 0x01344418, whose `+4`
  is the class-name pointer 0x00f7d6c8 and whose `+8` is the base typeinfo 0x0133e4d8 (`9ModelBase`).
  The class adds no member initialisation and no own virtual function (its primary slot 0 is still
  `ModelBase`'s 0x003fde95).
- `0x005d9df8` (ModelMediaDemoMovie, 0x005d9df8..0x005d9e24): calls the base constructor 0x005d13f0, which
  is the `14ModelMediaBase` constructor (group 0x00f0d130, RTTI `R` 0x00f0d490 with base 0x0133e4d8, member
  at `this+0x88` built by 0x001a784a): 0x005d13f0 runs 0x003fe58c, stores `0x00f0d138`/`0x00f0d2f0` and then
  0x001a784a(`this+0x88`). The two vptrs stored by 0x005d9df8 are `0x01348220` and `0x013483d8`; the
  secondary group header is 0x013483d0 (`[+0]` = 0xffffffdc, `[+4]` = `R` 0x013483e0), so this hierarchy
  uses the long secondary offset `V+0x1c0` instead of `V+0x5c`. The class-name and base-name pointers
  are 0x00fa3fac (`19ModelMediaDemoMovie`) and 0x00f0d49c (`14ModelMediaBase`).
- `0x00639b14` (ModelMovieRecManualSub, 0x00639b14..0x00639b78): calls 0x003fe58c, stores
  `0x0134c1b0`/`0x0134c204` (group 0x0134c1a8, RTTI 0x0134c210, base 0x0133e4d8), then constructs
  members at `this+0x8c` (0x006399c8), `+0xb0` (0x00639a9a), `+0xc8` (0x006399f2), `+0xd4` (0x00639a1c),
  `+0xe0` (0x00639a46) and `+0xec` (0x004d2088) inside a 0x108-byte object. Its landing pad 0x00639b64
  runs 0x003fe524 (the `ModelBase` destructor, which re-stores group 0x0133e4f8 + 8) before
  `__cxa_end_cleanup`, i.e. a member constructor that throws is unwound through the base destructor.

`.dynsym` gives no `.rel.plt` slot for any of the three, and no word of a mapped section (outside the ELF
symbol table) holds their addresses, so nothing inside `libObj.so` calls them: the consumers are outside
this image.

## 2. `blogEventSequence` (three overloads, one record writer, one sender)

`0x00847f28` (52 B, 0x00847f28..0x00847f5c, internal leaf row of the O9R ledger) is the record writer.

```
uint8_t *rec, int16_t a (r1), int16_t b (r2), int16_t c (r3),
int16_t d (r7+0x14), int16_t e (r7+0x18), int16_t f (r7+0x1c)
rec+0x00 = BE16(b)   rec+0x02 = BE16(a)   rec+0x04 = BE16(c)
rec+0x06 = BE16(d)   rec+0x08 = BE16(e)   rec+0x0a = BE16(f)
```

Each field is written as `strb hi, [r0, n]; strb lo, [r0, n+1]` (`asr`/`asrs` by 8); the shifts are
arithmetic but `strb` keeps the low byte, so the six halfwords are stored big-endian. `rec` is 12 bytes.

`0x00847f5c` - `blogEventSequence(BlogViewOrModel view, int a, BlogEventSequenceType type, int b, int c, int d)`
(68 B, 0x00847f5c..0x00847fa0, 6 arguments; `c` at `sp0+0x18`, `d` at `sp0+0x1c`):

```
push.w {r4,r5,r6,r7,r8,lr} ; sub sp, #0x28 ; add r7, sp, #0x10
r6=view(r0) r5=a(r1) r4=type(r2) r8=b(r3)
memset(r7+4, 0, 0x12)                       ; blx 0x000ffdbc
0x00847f28(r7+4, view, a, type, b, c, d)    ; stack args str.w r8,[sp]; [sp+4]=c; [sp+8]=d
setBlogData(4, r7+4)                        ; blx .plt 0x000ffedc = 0x00847e68
```

`0x00847fa0` - same 6 arguments plus `Event *ev` at `sp0+0x20` (134 B, 0x00847fa0..0x00848026):

```
ev != 0: r4 = Event::getId()       (blx .plt 0x000fd2e8)
         r5 = Event::getDest()     (blx .plt 0x000fe80c = 0x0084247c, ldrb r0,[r0,#8])
         r6 = 0x00842484(ev)       (bl 0x00842484, ldrb r0,[r0,#9]; the sibling 8-byte getter)
ev == 0: r4 = 0, r5 = 0, r6 = 5
memset(r7+0xc, 0, 0x12); 0x00847f28(r7+0xc, view, a, type, b, c, d)
rec+0x0c = BE32(event id)  rec+0x10 = event[+8]  rec+0x11 = event[+9]
setBlogData(4, r7+0xc)
```

`0x00848026` - `blogEventSequence(BlogViewOrModel view, int a, BlogEventSequenceType type, int b, int c, int d, int e)`
(the `Typeiiii` overload; 84 B per `.dynsym`/shard, body to the `pop` at 0x00848076 and a 2-byte
`movs r0,r0` pad, `.ARM.exidx` row end 0x0084807c):

```
memset(r7+4, 0, 0x12); 0x00847f28(r7+4, view, a, type, b, c, d)
rec+0x0c = BE32(e)          ; lsrs/asrs by 0x18/0x10/8, strb at r7+0x10..r7+0x13
setBlogData(4, r7+4)
```

So the 18-byte type-4 record is

| offset | bytes | content |
| --- | ---: | --- |
| +0x00 | 2 | BE16 of the 2nd declared parameter (`int a`) |
| +0x02 | 2 | BE16 of the 1st declared parameter (`BlogViewOrModel view`) |
| +0x04 | 2 | BE16 of the 3rd declared parameter (`BlogEventSequenceType type`) |
| +0x06 | 2 | BE16 of the 4th declared parameter (`int b`) |
| +0x08 | 2 | BE16 of the 5th declared parameter (`int c`) |
| +0x0a | 2 | BE16 of the 6th declared parameter (`int d`) |
| +0x0c | 4 | BE32: `Event::getId()` (`Event*` overload) or the 7th `int` (`Typeiiii`); absent in the 6-argument overload |
| +0x10 | 1 | `Event[+8]` (`Event::getDest()`); zero when `ev == 0` |
| +0x11 | 1 | `Event[+9]`; 5 when `ev == 0` |

The first overload fills only the first 12 bytes, the other two all 18 (all three `memset` 18 bytes first).

`setBlogData` 0x00847e68 (192 B, the O9R export already `DECOMPILED` in E2749) takes `(type, data)`:
a `type > 0xe` or a null `data` returns immediately; the record length is the 32-bit word
`0x01002e38[type]` = `{0, 0xe, 7, 0xc, 0x12, 0x14, 0x14, 6, 0x15, 0x10, 0x1c, 0xc, 0x1c, 0x10, 8, 1}` for
types 0..15 (type 0 is 0, so it returns), so the three overloads above use length 0x12. It allocates
`len+0x20` bytes with `osal_valloc_msg_wait(queue 0x008f013a, &msg, len+0x20, 0)`, writes type 2 at `msg+0`,
id 0x0083 at `msg+2`, `type` at `msg+4`, `len` at `msg+8`, zeroes the 8 bytes at `msg+0x10` (0x00847b88),
stores the destination queue id at `msg-4` (0x00847b7c is a 4-instruction thunk,
`push; add r7; str r1,[r0,#-4]; pop`, r1 = 0x008f013a), `memcpy(msg+0x18, data, len)`, and sends with `osal_snd_msg(0x008f013a, msg)`; if that
returns non-zero it builds the 0x20-byte fallback (`type 0x0f` at `msg+0`, id 0x0083 at `msg+2`, `type` at
`msg+4`, 0 at `msg+8`) and uses `osal_snd_sync_msg(0x008f0313, msg)` + `osal_free_msg`. So all three
`blogEventSequence` overloads post one 18-byte type-4 record with message id 0x0083 to the osal queue
0x008f013a, falling back to a synchronous 0x008f0313 message.

Call routing: the three overloads carry `.rel.plt` rows in `docs/libobj-map/plt-slot-providers.jsonl` -
i=2258 slot 0x0136c674 (`Typeiii`), i=1671 slot 0x0136bd48 (`...,Event*`), i=1243 slot 0x0136b698
(`Typeiiii`), all `defined:true, prov:libObj.so` - so in-library consumers reach them through the PLT; the
map index records no direct `bl` call site. The 6-argument overload and the `Event*` overload are the ones
E8519 cited from `DefRootView`'s `IsReadyExec`.

## 3. `ObjMovieRecorder_Destroy` and `ObjMovieRecorder_Init`

`ObjMovieRecorder_Destroy` 0x008f8b7a (14 B, 0x008f8b7a..0x008f8b88):

```
push {r7, lr} ; add r7, sp, #0
cbz  r0, 0x008f8b86
ldr  r3, [r0]        ; vptr
ldr  r3, [r3, #4]    ; vtable slot +4
blx  r3
pop  {r7, pc}
```

It is the null-guarded virtual deleting destructor call `if (p) (*(void(**)(void*))(*(u32*)p + 4))(p)` and
it does not clear the caller's pointer. `ObjMovieRecorder_Create` 0x008f8b54 allocates 0xd58 bytes and runs
the `ObjMovieRecorder` constructor 0x008fbf6c (`MWF::ObjActiveBase::ObjActiveBase(8, "ObjMovieRecorder",
0x2e)` at 0x00f0e515, then vptr group 0x01358888 / RTTI 0x01358878 `16ObjMovieRecorder`, stored vptr
0x01358890); that vtable's slot +0 is 0x008fae19 (the class destructor body, which re-stores the vptr and
calls `MWF::ObjActiveBase::StopThread()` plus teardown) and slot +4 is 0x008fb00d = the 22-byte deleting
form 0x008fb00c (`bl 0x008fae18; blx operator delete; mov r0, r4; pop`). So `_Destroy` resolves to
0x008fb00d for a stock object.

`ObjMovieRecorder_Init` 0x008f8b88 (16 B, 0x008f8b88..0x008f8b98):

```
push {r7, lr} ; add r7, sp, #0
bl 0x00910fa8
bl 0x009125e0
movs r0, #0
pop {r7, pc}
```

It takes no argument, has no test and always returns 0. `0x00910fa8` (0x00910fa8..0x00911074, reachable
only from this call site) installs the module's three log objects: it reads the flag word
`MprCtrl::GetMonFlt(0x2e)` (PLT 0x00103fd4), then three times `operator new(0xc)` + constructor 0x008f7594,
which calls `MonCtrl::MonCtrl(char const*, bool)` (PLT 0x00103328) and stores vptr group 0x013578b0
(RTTI 0x013578c0 `23ObjMovieRecorderMonCtrl`, entry 0x013578b8): name `"ObjMovieRecorder][ERR"`
(0x0104ad85) with enable `flags & 1`, then name `"ObjMovieRecorder"` (0x00f0e515) with enable
`(flags >> 1) & 1` and `(flags >> 2) & 1`. The three objects are stored at `.bss` 0x01425748, 0x01425718 and
0x0142573c, their `MonCtrl::GetFlagPtr()` results (PLT 0x000fffc8) at `.data` 0x013eaeb8 +4, +0xc and +0x14,
and `.bss` 0x01425750 is then zeroed; a throwing allocation runs `operator delete` + `__cxa_end_cleanup`
(0x00911044/0x0091104e). `0x009125e0` (0x009125e0..0x0091260c) then caches the two getters 0x009111a0
(returns `*(u32*)0x01425718`) and 0x00911188 (returns `*(u32*)0x0142573c`) into `.bss` 0x01425758 and
0x0142575c. So `Init` publishes the two live `ObjMovieRecorder` monitor objects for later readers; the flag
word it consults is a monitor-verbosity mask, not an error channel.

Neither export has a `.rel.plt` slot and no relocated word in the image points at them, so their callers are
outside `libObj.so`.

## Confirmed / not claimed

Confirmed by reading: all eight bodies to their last instruction, the three `Model*` constructors, the three
vtable groups (offset-to-top, RTTI pointer, class-name pointer, base typeinfo and the stored primary/secondary
entry points), the 12-byte and 18-byte record layouts, the `setBlogData` type-4 message contract, the
`ObjMovieRecorder` vtable slot +4 target 0x008fb00d, the log-object construction and caching in `Init`, and the
absence of any in-image caller or data pointer.

Not claimed: the meaning of the six record halfwords or of the trailing 4-byte field, who consumes the 0x0083
message or the 0x01425758/0x0142575c pointers, the virtual functions behind the other vtable slots, whether
`operator new` throws or returns null, and any run-time behaviour. No original bytes were executed, so nothing
here is `SPEC_READY`.

## Ledger

8 rows, one per promoted export, in `docs/libobj-map/O2B-blog-objmovierec.jsonl`. The shard's `functions`
block moves from `located: 8, decompiled: 6` to `located: 0, decompiled: 14` (total 14 unchanged); the tags,
imports, `abi_items` and the six other exports are unchanged, and no `vaddr`, `size`, name or total was edited.
