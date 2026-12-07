# E8542 - libObj.so shard O1B: WidgetBase capture, animation, timer and draw-notice members

- **Date:** 2026-12-01
- **Scope:** 100 % offline, static read-only decode of five exported Thumb-2 `ux::wgtsys::WidgetBase`
  members in the FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`,
  ELF shared object, load base 0 (all addresses below are virtual addresses/ELF `st_value`;
  even addresses are the instruction bodies, odd `.dynsym` values carry the Thumb bit).
  No camera, USB, SD, emulator or original-byte execution was performed. `libobj.py decompile`
  was used only as a reading aid; every claim below is taken from the disassembly and ELF data.
- **Status:** five shard-O1B export items `LOCATED -> DECOMPILED`, each read to its last byte
  (including literal pools and the onDrawNotice tail). Nothing is `SPEC_READY`: no original byte ran.
- **Related:** E8520 (Widget/ViewBase lifecycle: same `WidgetBase` hierarchy), E8527/E8528
  (ViewBase lifecycle/layout methods of the same shard), E2743 (`isAnimate()` 0x006069ba is
  already `SPEC_READY`; this record reads its caller only). The claim is C8542 in
  `docs/map/sources/l3-userspace.toml`; ledger `docs/libobj-map/O1B-widgetbase-timers.jsonl`.

## 1. Input, extents and the shared global

| Shard export | Address | `st_size` | Bytes read |
| --- | --- | ---: | --- |
| `_ZN2ux6wgtsys10WidgetBase15setMouseCaptureEhb` | `0x006068fc` | 88 | code `0x006068fc..0x00606948`; literal words `0x0060694c`=`0x00d63a12`, `0x0060694e`=`0x71f400d6`, `0x00606950`=`0x000071f4` |
| `_ZN2ux6wgtsys10WidgetBase10setAnimateEb` | `0x006069c8` | 80 | code `0x006069c8..0x00606a0c`; literal words `0x00606a10`=`0x00d63944`, `0x00606a12`=`0x71f400d6`, `0x00606a14`=`0x000071f4` |
| `_ZN2ux6wgtsys10WidgetBase8addTimerENS0_9TimerTypeEjRKNS_4core2IDE` | `0x00606a18` | 52 | code `0x00606a18..0x00606a40`, `nop` `0x00606a42`; literal words `0x00606a44`=`0x00d638fa`, `0x00606a46`=`0x71f400d6`, `0x00606a48`=`0x000071f4` |
| `_ZN2ux6wgtsys10WidgetBase11removeTimerERKNS_4core2IDE` | `0x00606a4c` | 36 | code `0x00606a4c..0x00606a64`; literal words `0x00606a68`=`0x00d638ca`, `0x00606a6a`=`0x71f400d6`, `0x00606a6c`=`0x000071f4` |
| `_ZN2ux6wgtsys10WidgetBase12onDrawNoticeEv` | `0x00606ba4` | 12 | thunk `0x00606ba4..0x00606bb0`; tail `0x00606b70..0x00606ba4`; tail literals `0x00606b9c` (`0x00d637a4`), `0x00606ba0` (`0x000071f4`) |

Every one of the five reaches the same global pointer. Each function builds the `.got` base
`0x0136a320` with a PC-relative literal (`ldr r4,[pc,#…]` then `add r4,pc`), adds the index
`0x71f4` and loads the `.got` word at `0x01371514`. That word is an `R_ARM_RELATIVE`
relocation with addend `0x013ef718`, i.e. the `.bss` pointer `g` used by the
Widget/WidgetBase registry (E8520). A further `ldr r0,[r3]` / `ldr r3,[r3]` dereference
passes the object `*g` to the helpers below. These are exact file facts, not a guess about
the loader: the relocation type and addend were read from `.rel.dyn`, and the resolution
matches the `libobj.py disasm` annotations at `0x00606918`, `0x006069e4`, `0x00606a2a`,
`0x00606a58` and `0x00606b8e`.

## 2. Body contracts (all from disassembly)

### `setMouseCapture(unsigned char index, bool capture)` - `0x006068fc`

`r6=this`, `r5=index`, `r8=capture`. When `capture != 0`, the helper `0x0060688c` (32 B)
starts from `mode = *(uint8*)(this+0x21)` and loops over `0x00606830` (30 B: `0x00606810`
walks the `this+4` link via `0x007aea76`, then `0x005fd978`/`0x005fd95c` return the node at
`[this+4+0x18]`), keeping the maximum `*(uint8*)(node+0x21)`; a non-zero result vetoes the
capture (`0x00606912` -> `0x00606948`, return). Otherwise `0x005f0ff4(*g,index)` returns
`*(WidgetBase**)(*g + index*0x14 + 0x4b8)` (36 B, `mla r3,r2,r1,r3` with `r2=0x14`).
The owner gate is asymmetric: on the *acquire* path `cmp r6,r0; beq 0x00606948`
(`0x00606920..0x00606922`) skips the store when `this` already equals the current
owner, so the acquire store at that word runs only when `this` is **not** the owner;
only the *release* path is owner-gated, `cmp r6,r0; bne 0x00606948`
(`0x00606936..0x00606938`), so only the current owner may release. Both surviving
paths converge on `0x00606944 b.w 0x005f1488`. That tail (64 B) writes
`*(*g + index*0x14 + 0x4b8) = this` when acquiring or `0` when releasing, then
sets/clears bit `1 << index` in `*(uint32*)(*g+0x520)` (`r4=0x14-0x13=1`,
`lsls r1,r4,index`, `orr`/`bic`). No vtable call; a release by a non-owner and an
acquire that finds `this` already the owner both return early.

### `setAnimate(bool enable)` - `0x006069c8`

`blx` through PLT `0x00103d58` calls `isAnimate()` at `0x006069ba` (14 B:
`ldrb [this+0x20]; ubfx r0,r0,#2,#1`), so bit 2 of the flag byte at `this+0x20` is the
animate state. If `enable` already equals that bit the function returns at `0x00606a0c`.
Enable sets bit 2 (`orr #4`, `strb [this+0x20]`) at `0x006069e8..0x006069ec` and tail-calls
`0x005f14e4` (16 B inside the indexed row starting at `0x005f14e4`):
`++*(int*)(*g+0x510)`. Disable clears bit 2 (`bic #4`) at `0x006069fa..0x006069fe` and
tail-calls `0x005f14f4` (16 B): `--*(int*)(*g+0x510)`. Both tails load `r0=[g]` first; no other field changes.
(The index row `0x005f14e4..0x005f153c` also contains the `+0x514` increment at
`0x005f1504`, the decrement at `0x005f1514` and an unrelated `0x007aef60` thunk; those
are separate bodies.)

### `addTimer(TimerType type, unsigned int value, ux::core::ID const& id)` - `0x00606a18`

Marshalling only: `r5=r2 (value)`, `r6=r1 (type)`, `lr=r0 (this)`, `str r3,[sp]` saves the
ID pointer as a fifth argument, then `r0=[g]`, `r1=this`, `r2=type`, `r3=value` and
`bl 0x005f2ff0`. That 288-byte helper owns the allocation/list work (its cross-references
include `malloc`, `getID` and `ux::core::ID::operator==/!=`); it is not part of this export
and was not graded here. The
returned `r0` is passed through unchanged. `ux::core::ID` is the 16-byte value type used
in earlier O1B work; here only its `const&` pointer is forwarded.

### `removeTimer(ux::core::ID const& id)` - `0x00606a4c`

`r4=this`, `r2=r1 (id pointer)`, `r1=this`, `r0=[g]`, then `b.w 0x005f2d30` with no
stack frame and no local branch. The 160-byte helper's own cross-references show
`getID()` (PLT 0x00102e30), `0x005f20d2`, `0x005f2cb8`, `ux::core::ID::operator==/!=`
(PLTs 0x000fda00 / 0x000fddf8), `0x005ebe88` and `free` (PLT 0x0010236c); its complete
contract is not graded here. The decompiler's `decompile 0x00606a4c`
output inlines that helper body (and so is not a faithful rendering of the 36-byte export);
the disassembly above is the evidence.

### `onDrawNotice()` - `0x00606ba4`

The 12-byte export is a pure tail thunk (`push {r7,lr}; add r7,sp,#0; pop.w {r7,lr};
b.w 0x00606b70`). `0x00606af8` returns `1 - (flag&8)` clamped to 0, i.e. 1 only while
bit 3 (`0x8`) of `*(uint8*)(this+0x20)` is clear. On that first call `0x00606b80..0x00606b88`
sets bit 3, `0x00606b8e` loads `g`, and the tail `0x005f1514` decrements `*(int*)(*g+0x514)`
(`ldr [r0,#0x514]; subs r3,#1; str [r0,#0x514]`).
Later calls return at `0x00606b9a` with no change.

The xref index row `0x00606ba4..0x00606bf8` (84 B) merges three more *separate* bodies:
`0x00606bb0` (stores `ux::core::ID::ZERO` through the GOT-derived word `0x013ef7a4`),
`0x00606bd0` and `0x00606bf0`. The pc reference to `0x013ef7a4` and the `ID::ZERO`
reference at `0x00606bbc` belong to that neighbouring initializer, **not** to
`onDrawNotice`; the 12-byte method itself has no data reference.

## 3. Vtable placement of `onDrawNotice`

`libobj.py refs 0x00606ba4` prints the first 25 `.data.rel.ro` words carrying an
`R_ARM_ABS32` relocation to this export (its default output limit, so the list is a
sample and not the full relocation set). The twelve named in the slice brief are
`0x0133a53c`, `0x0133a7ec`, `0x0133a8a4`, `0x0133a9c4`, `0x0133aa94`, `0x0133adb4`,
`0x0133aedc`, `0x0133b264`, `0x0133b59c`, `0x0133b6ec`, `0x0133b8dc`, `0x0133b9ec`;
`refs` additionally finds `0x0133bb54`, `0x0133bd04`, `0x0133c004`, `0x0133c0fc`,
`0x0133c4c4`, `0x0133c5d4`, `0x0133c72c`, `0x0133c84c`, `0x0133c98c`, `0x0133cce4`,
`0x0133ce4c`, `0x0133d00c`, `0x0133d194`. The file words are zero; only `.rel.dyn`
identifies the symbol. Every one of these words sits in the same run of consecutive
slots: `onReset(bool)` at `+0x78` (word `0x0133a530`), `onTimer(ID const&, unsigned long)`
at `+0x7c` (`0x0133a534`), `onAnimate()` at `+0x80` (`0x0133a538`), `onDrawNotice()` at
`+0x84` (`0x0133a53c`) and `Widget::onDump(libra::Dictionary&)` at `+0x88` (`0x0133a540`).
The table's address point is `0x0133a4b8`, with typeinfo word `0x0133a4b4`=`0x0133a5c0`
and offset-to-top `0` at `0x0133a4b0`, so the word `0x0133a53c` is virtual slot `+0x84`
(index 33), between `onAnimate` at `+0x80` and `onDump` at `+0x88`. The two words
`0x0133a4b8`/`0x0133a4bc`, previously read as table header, are slots at byte offsets
`+0x0`/`+0x4` (code `0x003c5d58`/`0x003c5d8c`; file values `0x003c5d59`/`0x003c5d8d`).
That placement, not the name alone, identifies the virtual method.

## 4. Map changes and limitations

The five matching `exports` entries of `docs/libobj-map/shards/O1B_ux_viewbase_input.json`
move `LOCATED -> DECOMPILED` with `evidence: ["E8542"]`; `vaddr`, `size`, names and the
`functions` summary block (`407 / 0 / 213 / 75 / 119`) are untouched, because these are
`.dynsym` exports rather than function-count rows. Five rows were added to
`docs/libobj-map/O1B-widgetbase-timers.jsonl`.

Open: the semantic meaning of the `index` argument of `setMouseCapture` and of the
`this+0x21` mode byte; the concrete implementations and callers of the 0x005f* helpers;
the meaning of the `*(int*)(*g+0x510)`/`*(int*)(*g+0x514)` counters and of the
`*(uint32*)(*g+0x520)` bits outside the fields written here; the full contract of `addTimer`/`removeTimer`'s 288/160-byte helpers;
which derived classes override these vtable slots. No byte was executed, so none of the
five rises above `DECOMPILED`.
