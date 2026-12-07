# E8515 - O2D display/renderer lifecycle: eight LOCATED exports decoded

2026-12-01. Offline analysis of the FW 2.00 updater `libObj.so` (ILCE-6400). No camera, USB or network access.

Image: `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF32 LE ARM `ET_DYN`, load base 0 (map addresses are file addresses).

Shard `O2D_renderer_display.json`. Scope: the eight `LOCATED` exports of this slice; each body was read to its last instruction from the bytes and each is promoted to `DECOMPILED`. No other shard, item, address, size or name is changed; `ObjRenderer_Create` (E0795) and the `RegisterCommand`/`UnregisterCommand`/`HighlightManager` rows (E2743/E2749/E8503) are cited as context only.

## Method

`libobj.py disasm`/`dossier`/`refs` for the bodies, call sites and indexed call lists; `readelf -sW`/`-rW` for the `st_value`/`st_size`, the GOT slots and the `R_ARM_RELATIVE`/`R_ARM_ABS32` addends; direct byte reads for the vtable words, the typeinfo/name words, the literal pools and the `.text` immediates. Two tool annotations were re-derived by hand before use: the `[pc, #imm]` literal address (`align4(addr+4)`), the `add rX, pc` base (unaligned PC = `addr+4`, which lands on `.got` `0x0136a320`), and the file-offset delta of `.got`/`.data.rel.ro` (`0x00008000`). With those, a `ldr r3,[pc,#imm]` + `add r4, pc` pair resolves to a GOT slot whose word is the vtable base, not the vtable itself: `0x0136fe68 -> 0x01362b20` for `ObjDisplay`. No bytes were executed, so no item is graded above `DECOMPILED`.

## Bodies read in full

All symbols are the exported Thumb entry points; `st_value` has bit 0 set, so the map `vaddr` is `st_value & ~1`.

### `ObjDisplay_Create` 0x00da3f84, 44 B (`st_value` 0x00da3f85, `st_size` 44)

```
p = operator new(0x2dc)                 ; blx veneer 0x000fd974
ctor_ObjDisplay(p)                      ; bl 0x00db4cec, r0 = p
*arg1 = (p == 0) ? 1 : 0                ; rsbs r3,r4,#1 ; it lo ; movlo r3,#0 ; str r3,[r5]
return p                                ; r0 = p
landing pad 0x00da3fa6: operator delete(p) ; blx 0x000fef74, then __cxa_end_cleanup 0x000fee50
```

`ctor` target `0x00db4cec..0x00db4f00` (532 B, unnamed, its only caller is this export): the first 0x78 bytes read are `ObjActiveBaseAvbbc::ObjActiveBaseAvbbc(int,char const*,unsigned int)` at `0x001036c0` with `(this, 8, 0x00f0770e "ObjDisplay", 0x2a)`, then `r3 = *(u32*)0x0136fe68 = 0x01362b20`, `r3 += 8`, `*(u32*)this = 0x01362b28`, then zeroing of the member words from `+0x70`. The indexed call list of the ctor holds 17 sites (`0x00da52e8`, `0x00dafc18` x3, `0x00db5ff8`, `0x00dc0d20`, `0x00db23b0`, `0x00dadc3c`, `0x00dc0ce8`, `0x00db5fc0`, `0x00dae428` x3, `0x00da5254`) plus the `ObjActiveBaseAvbbc::~ObjActiveBaseAvbbc`/`__cxa_end_cleanup` landing pad at `0x00db4eea`/`0x00db4eee`.

Vtable of the stored vptr: base `0x01362b20` = `{offset-to-top 0x00000000, RTTI 0x01362bc0}`, address point `0x01362b28`, slot 0 `0x00daf085`; the RTTI descriptor at `0x01362bc0` = `{0x00000008, 0x0116004a}` and the name word `0x0116004a` is `"N10OBJDISPLAY10ObjDisplayE"` (`OBJDISPLAY::ObjDisplay`). The same `*arg1 = (p == 0) ? 1 : 0` idiom and `"ObjDisplay"` base-constructor name make this the `ObjDisplay` member of the `ObjRenderer_Create` (E0795, `new(0x2a8)` -> ctor `0x001daf24`) family.

### `ObjDisplay_Destroy` 0x00da3fb0, 14 B, and `ObjRenderer_Destroy` 0x001e1a78, 14 B

Both bodies are byte-identical in shape (`st_size` 14, i.e. `0x00da3fb0..0x00da3fbe` / `0x001e1a78..0x001e1a86`):

```
if (this) (*((void (**)(void *))*(u32*)this + 1))(this);   ; ldr r3,[r0] ; ldr r3,[r3,#4] ; blx r3
return;
```

i.e. virtual slot index 1 (`+0x04`, the Itanium deleting destructor) with the object pointer as its only argument, and no null-dereference when `this == 0`. The bytes after the 14-byte symbol (`0x00da3fbe` `b.w 0x000fe5b8 MWF::ObjBase::SetEventSender(EventSender*)`, `0x00da3fca` `[vptr+8]`; likewise `0x001e1a86`/`0x001e1a92`) are separate 12-byte Thumb thunks inside the same `.ARM.exidx` row (the row spans 38 B) and belong to the neighbouring `SetEventSender`/`[vptr+8]` exports, not to `_Destroy`.

### `ModelDisplayToInstance` 0x0053191c, 48 B (`st_size` 48)

```
p = operator new(0x230); ctor_ModelDisplay(p);            ; blx 0x000fd974 ; bl 0x005318d4
q = p ? p + *(u32*)(*(u32*)p - 0xc) : 0;                  ; ldr r3,[r4] ; ldr r0,[r3,#-0xc] ; adds r0,r4,r0
*(u32*)(q + 0x20) = arg1;                                 ; str r5,[r0,#0x20]
return q;
```

Ctor `0x005318d4..0x0053191c` (72 B, its only caller is this export): `bl 0x003fe58c(this+0x1ac)` (base ctor of the second sub-object), then `bl 0x003af5b4(this, 0x013445f8+4)` with the three-word descriptor `0x013445fc = {0x01344534, 0x0134458c, 0x013445e0}`; `0x003af5b4` stores the first word at `[this]` and positions the other two at `[this + i32[vptr-0xc]]` and `[+0x24]` further (`i32[0x01344528] = 0x1ac`). The ctor then overwrites the three vptrs with `0x01344610+0xc = 0x0134461c` at `[this]`, `0x01344690` at `[this+0x1ac]` and `0x013446e4` at `[this+0x1d0]`. Because `i32[0x01344610] = 0x1ac`, the exported body returns `p + 0x1ac` (the sub-object whose vptr is `0x01344690`, header `0x01344684 = {0, -0x1ac, 0x013445e8}`) and writes the caller's instance pointer at `p + 0x1ac + 0x20`. RTTI descriptor `0x013445e8` (reachable as the `+4` word of all three vtables) = `{0x00000008, 0x00f7db3c}` and `0x00f7db3c` is `"12ModelDisplay"`. This matches the E8502 `Model<X>ToInstance` family (`ModelAudioLevelMeterToInstance` 0x003af6e4 returns `this+0x3c`, `ModelSpeakerToInstance` 0x006c8a44 stores at `this+0x20`).

### `ModelFocusDisplayHsToInstance` 0x005535c0, 34 B (`st_size` 34)

```
p = operator new(0x8c); ctor_ModelFocusDisplayHs(p);      ; blx 0x000fd974 ; bl 0x00553598
*(u32*)(p + 0x20) = arg1;                                  ; str r5,[r4,#0x20]
return p;
landing pad 0x005535d8: operator delete(p) ; __cxa_end_cleanup
```

Ctor `0x00553598..0x005535c0` (40 B): `bl 0x003fe58c(this)`, then `r3 = *(u32*)GOT -> 0x01345a50` (`{0, 0x01345a44}`) writes `[this] = 0x01345a50+8 = 0x01345a58` and `[this+0x24] = 0x01345a50+0x5c = 0x01345aac` (second header `0x01345aa4 = {-0x24, 0x01345a44}`). RTTI `0x01345a44 = {8, 0x00f804e9}`, name `0x00f804e9` = `"19ModelFocusDisplayHs"`; the base name `0x00f804dc` is `"10ModelFocus"`. No null test: the body stores `+0x20` unconditionally because the allocation goes through the throwing `operator new`.

### `LkmLineout::setDisplayPrepare(bool)` 0x0041b608, 138 B (`st_size` 138)

Object layout proven by the body: `+0x10` = state word, `+0x15` = prepare byte, `+0x18` = record-array base, `+0x1c` = record count, records of stride `0x1c` (loop counter `r5 += 0x1c`, index `r8`).

```
if (this->prepare_0x15 == flag) return;              ; ldrb r3,[r0,#0x15] ; cmp ; beq 0x41b68c
this->prepare_0x15 = flag;
if (!flag) return;
if (this->state_0x10 == 3) return;
this->vptr[9](this, this->state_0x10 != 2);          ; ldr r3,[vptr,#0x24] ; r1 = (state==2)?0:1
this->vptr[6](this, this->state_0x10 == 1);          ; ldr r3,[vptr,#0x18] ; r1 = (state==1)?1:0
for (i = 0; i < this->count_0x1c; i++) {             ; ldr r3,[r4,#0x1c] ; cmp r8,r3 ; blt
  rec = this->array_0x18 + i*0x1c;
  if (rec->kind_0x00 != 1) continue;                 ; ldr r2,[r2,r5] ; cmp r2,#1 ; bne
  this->vptr[8](this, i, rec->[0xc], rec->[0x10], rec->[0x14], rec->[0x18]);  ; 6 args, two on the stack
  this->vptr[7](this, rec->kind_0x00, i);            ; ldr r3,[vptr,#0x1c]
}
return;
```

Virtual slot indices are `+0x18` -> 6, `+0x1c` -> 7, `+0x20` -> 8, `+0x24` -> 9. The order is slot 9 (state pick), slot 6 (state pick), then the record loop; the flag is written before the early returns, so a repeated call with the same value is a no-op.

### `View::drawDirect()` 0x00840e78, 14 B (`st_size` 14)

```
return draw_0x008455b6(this->obj_0x24);   ; ldr r0,[r0,#0x24] ; pop {r7,lr} ; b.w 0x008455b6
```

The 14 bytes are `push {r7,lr}`, `add r7,sp,#0` (frame marker), the load, `pop.w {r7,lr}` and the tail branch; the following 4 bytes `0x00840e86` (`movs r0,r0`) are alignment padding before the next body at `0x00840e88`. The callee `0x008455b6..0x008455ce` (24 B) calls `ScalarAppfwIF::IsViewModeDiadem()` (import `0x000fcfb8`); on non-zero it loads `[obj+0x14]` and tail-branches to `0x00847470` (160 B, the diadem draw body that reads `+0x29`, `ux::core::ID::operator!=` `0x000fddf8`, `WidgetSystem::getLayer` `0x00103dac`), otherwise it returns without touching the object. So `drawDirect` performs no work outside diadem view mode and does not null-check `this->obj_0x24`.

### `TextRM_drawText` 0x0054f808, 812 B (`st_size` 812, body to `0x0054fb08` + literal pool `0x0054fb0c..0x0054fb34`)

A text-run blitter: `(TextRM* this, const Layout* l, const void* buffer, u16* outWidth)`. It takes the static mutex at `0x013ef564` (`pthread_mutex_lock` `0x000fe57c`, unlock `0x00104774`) for the whole call.

* Arguments: `l` reads `u16 x = [l+0]`, `u16 y = [l+2]`, `u32 = [l+4]`; `buffer == NULL` logs `"[ERROR] %s"` (`0x00f7f6b8`) with `"The specified buffer is null reference pointer ..."` (`0x00f7fb48`) at line `0x81` through `0x0054e684` and returns `-7` (`mvn r5,#6`, `0xfffffff9`); `this == NULL` also returns `-7`.
* Object fields: `+0x08` font/context, `+0x0c`, `+0x10`, `+0x18` draw mode, `+0x1c` byte flags (mode), `+0x1d` byte flags (buffer layout). The default return value is `0xffffd8f1` (`-9999`, literal `0x0054fb0c`), cleared to `0` only when the selected helper returns 0 (`cmp r0,#0 ; it eq ; moveq r5,#0`).
* Preparation: when `[+0x1c] != 0` it calls `0x00562406(font, *(u32*)0x013ef54c, frame)`, else `0x0057ad1c(font, [this+0x1c], frame)`; both write a 4-word block then call `0x0054f338` (geometry), and `[+0x1c] == 0` additionally runs `TsDrawGlyphParams_init` (`0x00103bd0`) plus `0x0054db58`/`0x0054db72`/`0x0054db88(this, ...)` setters. If `outWidth != 0` the result of `0x0054f568(x, y, u16[frame+0xf0])` is stored through it.
* Draw mode `[this+0x18] == 1` (colour): `0x0054ef7c(*(u32*)0x013ef548, [this+0xc])`, then either `ColorImageBlockBuffer_init` (`0x000fd18c`) + `0x00572328` + blit `0x00580742`/`0x00580670` + `0x00572304`/`0x005722f0`, or `ColorImageBuffer_init` (`0x000fe970`) + `0x00566920` + the same blit pair + `0x005668fc`/`0x005668e8`, chosen by the `[this+0x1d]` byte.
* Draw mode `!= 1` (grey): the parallel `GrayImageBlockBuffer_init` (`0x000ffeb4`) + `0x00567144` + `0x00567120`/`0x0056710c`, or `GrayImageBuffer_init` (`0x001006dc`) + `0x0055eda4` + `0x0055ed80`/`0x0055ed6c`.
* Every failure path of the two `init`+blit branches raises `-9999`; success leaves `0`. The mutex is released at the single exit `0x0054faf8` and the function returns `r5`.

## Map movement

Eight export items move `LOCATED` -> `DECOMPILED`: `ObjDisplay_Create` `0x00da3f84`, `ObjDisplay_Destroy` `0x00da3fb0`, `ObjRenderer_Destroy` `0x001e1a78`, `ModelDisplayToInstance` `0x0053191c`, `ModelFocusDisplayHsToInstance` `0x005535c0`, `_ZN10LkmLineout17setDisplayPrepareEb` `0x0041b608`, `_ZN4View10drawDirectEv` `0x00840e78`, `TextRM_drawText` `0x0054f808`. Shard `O2D` functions `located 8 -> 0`, `decompiled 22 -> 30`, total 35 and unmapped 0 unchanged. Ledger `docs/libobj-map/o2d-display.jsonl` carries one row per address. No byte was executed, so nothing is raised above `DECOMPILED`; the constructor targets, virtual slot indices, vtable/typeinfo addresses and `.bss` globals above are the contract basis, not a replay result.
