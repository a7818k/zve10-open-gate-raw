# E8508 - libObj.so O2A camera-mode tags and the PrintWriteStillParam dump

Date: 2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or
network access; no firmware code was executed. This record raises, in shard O2A
(`docs/libobj-map/shards/O2A_model_camera_media.json`) only:

- 5 tags `LOCATED -> DECOMPILED`: `CAMERA_MODE_STILL`, `CAMERA_MODE_PANORAMA`, `CAMERA_MODE_MOVIE`,
  `CAMERA_MODE_GOLFSHOT`, `CAMERA_MODE_BIGIMAGE`.

Nothing is raised above `DECOMPILED`: no bytes were executed, so no `SPEC_READY` is claimed. The other
`[TAG]`s whose strings sit in the same dump (`JPG_QUALITY_*`, `FILE_FORMAT_*`, `PANORAMA_SIZE_*`,
`PANORAMA_DIRECTION_*`, `STILL_SIZE_*`, `MOVIE_ASPECT_*`, `CAMERA`, `M_MEDIA`, ...) and the O2A ABI item
`model-camera-state` are not graded or cited here. Function states and counts are untouched (tags only).

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

The hash is the map's `image_sha256`; addresses are file addresses (load base 0). Method: the loop's
`loop/tools/libobj.py` `dossier`/`disasm`/`refs` commands (capstone 5, Thumb-2) over the two complete
bodies below, `struct` reads of their literal pools, and the `.rodata` strings read byte for byte.
No decompiler output was used.

## The two consumers (both read to their last instruction)

| Function | Ledger range | Instruction body | Literal pool (data) |
| --- | --- | --- | --- |
| 0x0099d280 | 0x0099d280..0x0099d824 (1444 B) | 0x0099d280..0x0099d722, `pop {r4,r5,r6,r7,pc}` at 0x0099d722 | 0x0099d724..0x0099d824 (first word loaded by `ldr.w r3,[pc,#0x4a0]` at 0x0099d280) |
| 0x00df0614 | 0x00df0614..0x00df0b90 (1404 B) | 0x00df0614..0x00df0a96, `pop {r4,r5,r6,r7,pc}` at 0x00df0a96 | 0x00df0a98..0x00df0b90 |

Both bodies were read instruction by instruction to their epilogue; the bytes after each `pop` are the
function's own literal pool, which decodes as garbage and is never executed.

**ObjMsg id.** Both start with `MonCtrl::GetFlagPtr()` (0x000fffc8), return if the flag byte is zero
(0x0099d29c / 0x00df0624), then call `MWF::ObjMsg::GetMessageId()` (0x00102690) and compare with **0x1000**:
0x0099d2aa `cmp.w r0,#0x1000` / 0x0099d2b0 `bne` to the epilogue, and 0x00df0632 `cmp.w r0,#0x1000` /
0x00df0638 `bne`. So each is the handler for message id **0x1000** and prints nothing for any other id.

**Differences at entry.** 0x0099d280 additionally builds an object at `r7+0x2a0` (word preset to -1 at
0x0099d2b8) through 0x0099a6a0, whose body calls the imported `open` (0x0010270c) on `/dev/stream2`
(0x00ee7b41) and logs `OpenStreamDriver` (0x0106a9a1) and `ObjStillRecorderMcmd.cpp` (0x0106aacd); a non-zero
return aborts the whole dump (0x0099d2c6). The matching `close` (0x000fe524) is 0x0099a710, called at
0x0099d718 before the return. 0x00df0614 has no such driver open/close.

## ObjMsg parameters dumped (identical order in both bodies)

| Param id | Type arg | Size copied | Group printed |
| --- | --- | ---: | --- |
| 0x1000 (the message id) | 8 (uint) | - | `    +- captureId : [%x]` 0x0106cb5c |
| 0x1001 | 0x28 (Struct) | 0xa | `    +- capDate` 0x0106cb89, then `td/year/month/day/hour/minute/second` |
| 0x1007 | 0x28 | 0x90 | helper 0x0099ccac (or 0x00df0054) prints `    +- GpsInfo` 0x0106c201 |
| 0x1008 | 0x28 | 2 | `    +- RepresentativeImageInfo` 0x0106cb98 (faceScore, bracketScore) |
| **0x1005** | 0x28 | **0x20** | `    +- StillSizeInfo` 0x010675d1, then cameraMode, jpgQuality, fileFormat, size/aspect |
| 0x100e | 0x28 | 8 | `    +- StillRecCtrlInfo` 0x0106d3ef |
| 0x100b | 0x28 | 0xb0 | helper 0x0099c7b8 (or 0x00defb74) prints `    +- JpgInfo` 0x0106ba3d |
| 0x100f | 0x28 | (read in place) | `    +- MpoInfoAdr : [%08x][%08x][%08x]` 0x0106bcd5, then helper 0x0099c900 (or 0x00defcac) prints `    +- MpoInfo` 0x0106bd10 |
| 0x100d | 0x28 | 0x120 | helper 0x0099caac (or 0x00defe48) prints `    +- RawInfo` 0x0106c03b |

`MWF::ObjMsg::GetParam(unsigned int, MWF::Param::Type)` is 0x001000f0 and `MWF::Struct::GetValue()` 0x000fd168
for every `0x28` case; each copy is `bl 0x002ccaec` with `(destination, Struct::GetValue(), size)` into the
stack frame.

## The printed mode/status field

The mode name is selected from **`StillSizeInfo.cameraMode`, the 32-bit field at offset 0** of the 32-byte
struct carried by ObjMsg **param id 0x1005** (copied to `r7+0x264` at 0x0099d41a / 0x00df078c; the word read is
`[r7,#0x264]` at 0x0099d428 / 0x00df079a; the group header `    +- StillSizeInfo` 0x010675d1 is printed by
0x0099d422 / 0x00df0794). It is followed in the same struct by jpgQuality at +4 (`[r7,#0x268]`), fileFormat at
+0xc (`[r7,#0x270]`) and the size/aspect word at +0x18/+0x1c (`[r7,#0x27c]`/`[r7,#0x280]`); the size block is
printed only for cameraMode 0 (stillSize/stillAspect), 1 (panoramaDirection/panoramaSize) and 3
(movieAspect) - values 2 and 4 skip it (0x0099d4e8, 0x0099d564, 0x0099d5c4 in the first body).

The **value itself is never printed numerically**: each mode name is a complete constant format string with
no conversion specifier at all, passed as the format argument of `MonCtrl::ConPrintfMessage(char const*, ...)`
(0x001036dc). The
value -> name relation therefore comes from the compare chain, not from the output text.

## Observed value -> mode name (identical chain in both bodies)

| `cameraMode` value | Printed string | String address | 0x0099d280 site | 0x00df0614 site |
| ---: | --- | --- | --- | --- |
| 0 | `        \|  cameraMode                 : [CAMERA_MODE_STILL]` | 0x0106cc15 | 0x0099d42e-0x0099d434 | 0x00df07a0-0x00df07a6 |
| 1 | `        \|  cameraMode                 : [CAMERA_MODE_PANORAMA]` | 0x0106cc51 | 0x0099d43a-0x0099d440 | 0x00df07ac-0x00df07b2 |
| 2 | `        \|  cameraMode                 : [CAMERA_MODE_BIGIMAGE]` | 0x0106cc90 | 0x0099d446-0x0099d44c | 0x00df07b8-0x00df07be |
| 3 | `        \|  cameraMode                 : [CAMERA_MODE_MOVIE]` | 0x0106cccf | 0x0099d452-0x0099d458 | 0x00df07c4-0x00df07ca |
| 4 | `        \|  cameraMode                 : [CAMERA_MODE_GOLFSHOT]` | 0x0106cd0b | 0x0099d45e-0x0099d464 | 0x00df07d0-0x00df07d6 |
| any other (0xffffffff, >=5) | `        \|  cameraMode                 : [???]` | 0x0106cd4a | 0x0099d466-0x0099d46c | 0x00df07d8-0x00df07de |

The `cbnz`/`cmp r3,#n`/`bne` chain (`cbz`+`cmp #1`+`bne`, `cmp #2`+`bne`, `cmp #3`+`bne`, `cmp #4`+`bne`)
reaches the `???` string for every other 32-bit value, including negative ones. The enum behind the compare
chain is therefore `{0: STILL, 1: PANORAMA, 2: BIGIMAGE, 3: MOVIE, 4: GOLFSHOT}`. The string layout
in `.rodata` (0x0106cc15, 0x0106cc51, 0x0106cc90, 0x0106cccf, 0x0106cd0b, 0x0106cd4a) is in the same order as
the numeric values, so memory order and value order coincide. Each of the five strings is referenced by
exactly the two code sites above (the index's `tag-xrefs.jsonl` counts two code references per tag; that
index is a linear-sweep floor, so it proves no other loader it can see, not that none exists at run time).

## One handler or two classes' handlers?

Two different functions, not one shared handler. They use byte-identical text (the same `[TAG]` string
addresses, the same header lines and the same 9-step param sequence, sizes and offsets) but differ in ABI,
in their sub-dump helpers and in the entry guard:

- 0x0099d280 takes only the `ObjMsg` in `r0` (`mov r5,r0` at 0x0099d292) and obtains the printer from the GOT
  slot **0x014257c4** (`ldr r3,[pc,#0x4a0]`/`ldr r2,[pc,#0x49c]`/`ldr r4,[r3,r2]`/`ldr r0,[r4]`, 0x0099d280-0x0099d296;
  the slot is `.bss` per `dossier`). Its sub-dump helpers are 0x0099ccac (GpsInfo), 0x0099c7b8 (JpgInfo),
  0x0099c900 (MpoInfo), 0x0099caac (RawInfo). The 0x100f (MpoInfo) block is mapped through 0x0099a7a0
  (`DmmAccess::DmmOpen` 0x000fd670, `DmmAccessPLA::GetExtCountFromDmmOpen` 0x001028f0) and unmapped by
  0x0099a984 (`munmap` 0x000ff7c0). It calls 0x0099a6a0, which
  prints `ObjStillRecorderMcmd.cpp` 0x0106aacd and opens `/dev/stream2`; the same file string is printed by the
  sibling dumper 0x0099c68c, which also logs `OSREC_Capture` 0x0106a8bf. This is the still-recorder MCMD
  object's message handler (`ObjStillRecorderMcmd.cpp` translation unit).
- 0x00df0614 takes `(MonCtrl*, ObjMsg*)` (`mov r4,r0` / `mov r5,r1` at 0x00df061c/0x00df061e) and prints on
  the caller-supplied object. Its helpers are 0x00df0054 (GpsInfo), 0x00defb74 (JpgInfo), 0x00defcac
  (MpoInfo), 0x00defe48 (RawInfo), 0x00de61c4 (the same DMM open path as 0x0099a7a0, with `ImageBuilder.cpp`
  0x011754cc error strings) and 0x00de63ac (`munmap`). Its
  only caller is 0x00df51b2 inside 0x00df4fe0 (600 B, prints `    + ImageMgr` 0x011777da and
  `******* Image Data [%d]` 0x0117788b), which forwards `[this+0xc]` and `cell+0x16c` and calls it only when
  its second argument r8 is 4 or 5 (`sub.w r3,r8,#4; cmp r3,#1; bhi` at 0x00df51a4-0x00df51aa); that r8 is the
  store mode is inferred from the caller's own dump, not read. This is the
  image-entry builder / ImageMgr side.

0x0099d280 has **no direct caller and no 32-bit pointer** in the image: `refs 0x0099d280` lists none and a
word search for 0x0099d280 / 0x0099d281 finds no occurrence, so its registration is indirect (message
dispatch computed at run time).

## Confirmed / not claimed

Confirmed by reading: the ObjMsg id 0x1000 in both bodies, the param ids/types/sizes, the field
(`StillSizeInfo.cameraMode`, offset 0 in the 0x1005 struct), the value -> name mapping 0..4 plus the
default, the identity of both clusters and the absence of any other loader of the five strings.

Not claimed: actual console output at run time, the meaning of store mode 4/5, the wider enum behind
0x1005 and its producers, the class of 0x00df0614 beyond its `ImageBuilder.cpp`/ImageMgr cluster, and any
state above `DECOMPILED`. E2742 remains the evidence for the `LOCATED` grade of these strings.

## Ledger

Tags only: `occurrences` (1) and `sample_vaddr` are unchanged for all five; no function rows move, so no
`docs/libobj-map/*.jsonl` row is added and the shard's `functions` block is untouched.
