# E4021: Shard `2F` zero-site closure for `[LensData0]`, `[LensData1]`, `[LensDrive]` on `dd8f8d0c`

- **ID:** E4021
- **Date:** 2026-11-30
- **Scope:** Shard `2F` (`docs/avcam-map/shards/S2F_peripherals_lens.json`), items `LensData0`, `LensData1`, `LensDrive`.
  Static disassembly, index queries and live-Ghidra (`rea`) cross-references of the pinned `av-cam.bin`. No camera,
  USB, NAND or emulator run. All three items stay `UNMAPPED`.
- **Status:** verified (static; a negative result, so no execution was possible or needed)
- **Related:** `E1843` (image identity and tag extraction), `E6006`/`E6010` (5- and 7-binary linked Unicorn closures
  that left these three as the only UNMAPPED `S2F` tags), `E0771`/`E2039` (the `lens_*_data` correction path).

## 1. Inputs and identities

| Artifact | Size (bytes) | SHA-256 | Base |
| --- | ---: | --- | --- |
| `artifacts/qemu-a6400/inputs-a/av-cam.bin` | `16,803,048` | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` | `0x635c6000` (ORIL v4) |

`loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256`) names the same digest, so the function, string,
`string_ref`, `string_pointer`, `command`, region and literal tables used below describe this image only.

Region table used throughout (from the same index):

| Kind | Start | End |
| --- | --- | --- |
| code | `0x635c6000` | `0x63de6000` |
| data | `0x63de6000` | `0x63ea6000` |
| rodata | `0x63ea6000` | `0x63f36000` |
| data | `0x63f36000` | `0x63f56000` |
| rodata | `0x63f56000` | `0x63f96000` |
| data | `0x63f96000` | `0x64056000` |
| bss | `0x64056000` | `0x644e6000` |
| data | `0x644e6000` | `0x645cc4e8` |

`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` is a **different** image (the ILCE-6400 2.00
updater dump) that is not present on this server. Every address in the notes this record replaces
(`0x63efa513`, `0x63efa51f`, `0x63efa52b`) belongs to that other image.

## 2. The three items and their exact rows

| Tag | VA | Bytes | Row neighbours within the label block |
| --- | --- | ---: | --- |
| `[LensData0]` | `0x63f11a1c` | 11 + NUL = 12 | `0x63f11a02` `[    LC->DFE ] StartParam`, `0x63f11a28` `[LensData1]` |
| `[LensData1]` | `0x63f11a28` | 11 + NUL = 12 | `0x63f11a1c` `[LensData0]`, `0x63f11a34` `[LensDrive]` |
| `[LensDrive]` | `0x63f11a34` | 11 + NUL = 12 | `0x63f11a28` `[LensData1]`, `0x63f11a40` `[ImagerDrive]` |

All three sit in `.rodata` (`0x63ea6000..0x63f36000`) in one contiguous block of eleven rows
`0x63f11a02..0x63f11acb` (`[    LC->DFE ] StartParam`, `[LensData0]`, `[LensData1]`, `[LensDrive]`, `[ImagerDrive]`,
`[AfPredictData0        ]`, `[AfPredictData1        ]`, `[AfPredictResult depth ]`, `[AfPredictResult dvcode]`,
`zpd_capture_sequence.cpp`, `LC: [LC][%s] Error : s_tank_num Index over`).

## 3. Method

A six-channel census over the pinned image, plus the live-Ghidra cross-reference query. The channels are disjoint in
what they can see: position-independent literal pairs, plain literal loads (including pools outside the owning
function), halfword-immediate materialisation (`movw`/`movt`), PC-relative `adr`/`add rd, pc`, raw 4-byte words at
every byte offset (little- and big-endian), and a streaming dataflow pass that propagates pooled words into every
register/offset use. A positive control per channel prevents a silently broken scan.

**Reproduced in this pass (2026-11-30, this image):**

- `avcam.py dossier LensData0 LensData1 LensDrive`: one string each, `reference sites 0`, `functions that reference
  them (0)`.
- `avdis.pairs_to(va)` for each of the three VAs: `[]`.
- `avdis.literal_words(va)` (4-byte aligned absolute word): `[]`, and a raw byte search for the little-endian **and**
  big-endian 4-byte encodings at **every** byte offset of the file: `0` hits for each VA.
- `movw`/`movt` presence: `24,825` `movw` and `943` `movt` encodings in the code region (identical to the census
  totals), and `0` of either with imm16 `0x63f0` or `0x63f1` (exact Thumb-2 T3 encodings `0xf246`/`0xf2c6` with
  `imm3 = 3`, `imm8 = 0xf0|0xf1`; checked at every halfword offset).
- `string_ref` and `string_pointer` tables: `0` rows for each of the three string VAs. In the whole eleven-label
  block only `0x63f11ab2` (`zpd_capture_sequence.cpp`) has a reference (`0x6381d406`, `add r1, pc` at
  `0x6381d414`; second site `add r1, pc` at `0x6381d5f2`).
- `rea xrefs artifacts/qemu-a6400/inputs-a/av-cam.bin 0x63f11a1c`: `normalized_result: []` (`ev_2ed36672`).
  Finishing the remaining two VAs repeated the same empty answer (`ev_1b6e99e1` for `0x63f11a28`,
  `ev_ac17f279` for `0x63f11a34`), matching the census pass.
- Positive control for the PIC channel: `0x63f11396` (`drv_UpdateLensData`) is reached by the `ldr`/`add r0, pc` pair
  `0x63810dd2`/`0x63810dd4` inside `0x63810dc2`, and the decoded `drv_UpdateLensData` label is logged from there.
- Descriptor array `0x64556780`: `literal_words` and `pairs_to` are empty at `0x64556780`, `0x645567e0`, `0x64556800`
  and `0x64556880`; its 17 entries of 16 bytes span `0x64556780..0x64556890`, and the names it points at include
  `uc_SelectMap` (`0x63f173cb`), `uc_LensData0TypeReq` (`0x63f17446`), `uc_LensData1TypeReq` (`0x63f1745a`),
  `uc_LensData0Type` (`0x63f1746e`) and `uc_LensData1Type` (`0x63f1747f`).

**Taken from the census pass and not re-derived here** (recorded so the numbers are attributable, not guessed):
`109,599` PIC `ldr`+`add(,pc)` rows; `180,460` `ldr`-literal encodings with `0` pool words within `±0x2000` of a tag
VA (`177` sanity hits to indexed string starts); `0` `adr`/`add rd, pc, #imm` within `±0x1000` of a tag VA;
no word within `+-0x2000` of a tag VA carries a tag VA; a streaming dataflow pass validated on `1,248` references into the `LC`
blob that never produces a tag VA in any register/offset use.

## 4. Negative results

On `dd8f8d0cc74a...` no instruction loads, computes, compares, stores or otherwise materialises `0x63f11a1c`,
`0x63f11a28` or `0x63f11a34`:

| Channel | Result for all three VAs |
| --- | --- |
| SQLite `string_ref` / `string_pointer` / `command` tables | `0` rows |
| PIC `ldr`+`add(,pc)` (109,599 rows; control passes) | `0` |
| `ldr` literal (180,460 encodings, any pool distance) | `0` |
| `movw`/`movt` imm16 `0x63f0`/`0x63f1` (24,825/943 present) | `0` |
| `adr` / `add rd, pc, #imm` within `±0x1000` | `0` |
| 4-byte word at every byte offset, LE and BE | `0` |
| Streaming dataflow across all uses (validated on 1,248 refs) | `0` |
| `rea xrefs` (data and code) | empty |

The format therefore **emits nowhere on this image**. It is a dead pooled literal in a label block whose only live
member is `zpd_capture_sequence.cpp`; it is not a consumer that is loaded by a path the index cannot see. There is
also no writer: nothing in the image computes into a table indexed by these labels, and the `uc_LensData{0,1}Type[Req]`
descriptor array at `0x64556780..0x64556890` has no referrer and no computed writer, so the names it holds are dead
as a group.

## 5. The live lens-data path on this image (read in the disassembly)

The nearest live consumer of "lens data" is the command `0x40ab` correction-data path, and it never touches the three
labels.

- Command table (`command` rows of the index): `0x40ab` → handler `0x63beecd0`, checker `0x63be87ec`, flag `0`.
- Handler `0x63beecd0` (100 B): `ldr`/`add r4, pc` → `0x6442451c`; `ldrb r3, [r0, #8]` → `str.w r3, [r4, #0x150]`,
  `[r0, #9]` → `[r4, #0x158]`, `[r0, #0xa]` → `[r4, #0x160]`, `[r0, #0xb]` → `[r4, #0x164]` (i.e. four zero-extended
  message bytes into four words of the same object), then `bl #0x63bea904` (state update on `+0x16c`/`+0x174`/`+0x178`/
  `+0x17c`), then, if `(*(u8 *)(0x645c1798 + 0x4a38) & 1)`, logs `FW: SET_LENS_CORRECTION_DATA[%d],[%d],[%d],[%d]`
  (`0x63f9bc9a`) from `0x63beed0c` with the four stored values, and returns `1`.
- Accessor `0x63bf0554` (3 instructions): `ldr r0, [pc, #4]` (`0x00833fc2`) + `add r0, pc` → `0x6442451c`; `bx lr`.
  The checker obtains the object this way, so handler and checker share `0x6442451c` (`.bss`).
- Checker `0x63be87ec` (144 B): `bl #0x63bf0554` → `r5 = 0x6442451c`; only when `r1 == 1` it compares
  `[r5, #0x150]` vs `[r4, #8]`, `[r5, #0x158]` vs `[r4, #9]`, `[r5, #0x160]` vs `[r4, #0xa]` and `[r5, #0x164]` vs
  `[r4, #0xb]`, and on a mismatch logs through `0x6394ec5c` with `CheckSetLensCorrectionData` (`0x63f9d72d`) and the
  formats `FW: LiroSeq ParamCheckErr@%s[lens_distortion_data] cur:%d req:%d` (`0x63f979f6`, `add r0, pc` at
  `0x63be880a`), `...[lens_shading_data]` (`0x63f97a37`, at `0x63be8820`), `...[lens_chroma_aberr_data]`
  (`0x63f97a75`, at `0x63be8836`) and `...[lens_pfr_data]` (`0x63f97ab8`, tail call from `0x63be884c`).
  `0x63f11a1c`/`0x63f11a28`/`0x63f11a34` are never passed to `0x6394ec5c` or to any other logger.
- `drv_UpdateLensData` (`0x63f11396`) is a trace label only: `0x63810dc2` loads it with `ldr`/`add r0, pc` at
  `0x63810dd2`/`0x63810dd4` and falls into `bl #0x637b2260` (logger) when `[r0, #5] == 0`; the sibling label
  `drv_AlreadyLatched` (`0x63f113a9`) is reached from `0x63810e00`. It is not part of the correction-data path.
- Separate, also live and also unrelated to the labels: the S2F tags `lens_distortion_data`, `lens_shading_data`,
  `lens_chroma_aberr_data` and `lens_pfr_data` own the four compare/log sites above.

## 6. Sibling-fact correction

The `lens_*_data` notes of this shard cite `0x63bd8f2a`, `0x63bd8f40` and `0x63bd8f6c` as compare sites. On
`dd8f8d0cc74a...` those are not compare sites: `0x63bd8f2a` is the first halfword of a `bl` inside the function at
`0x63bd8ef4`, and `0x63bd8f40` and `0x63bd8f6c` are the second halfwords of `bl` instructions (linear decoding there
is misaligned). Their text is from `90d515cf`. Whoever re-verifies `E0771`/`E2039` must re-locate the compare sites on
this image rather than reuse those addresses.

## 7. What remains open

- Which component (and which of `[LensData0]`, `[LensData1]`, `[LensDrive]`) would have emitted these labels: the
  format string is present only as a pooled literal, so nothing on this image says what the intended variable names,
  widths or formats were.
- Whether a linker/`printf`-table or an `#ifdef`-removed diagnostic is the reason the rows survived. The block also
  holds `[AfPredictData*]` and `[AfPredictResult *]` rows with no references, so at least one whole diagnostic group
  was dropped together.
- The four message bytes of command `0x40ab` still have no established meaning; the mapping `+8..+0xb` to the four
  `lens_*_data` names is confirmed only by the log order in `0x63be87ec`, not by a writer that names them.
- The shard header of `S2F_peripherals_lens.json` still declares the `90d515cf` digest, and most sibling notes in
  the shard cite `90d515cf` addresses. Re-pinning the whole shard is a separate slice; `E4021` pins only these three
  items to `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`.
- No execution was possible for a negative result: `LensData0`, `LensData1` and `LensDrive` must stay `UNMAPPED`.
  They are not promoted by this record.

## 8. Reproduction

```sh
cd loop/scratch/s2f-ship
python3 loop/tools/avcam.py dossier LensData0 LensData1 LensDrive
python3 - <<'PY'
import sys; sys.path.insert(0, "loop/tools"); import avdis
for va in (0x63f11a1c, 0x63f11a28, 0x63f11a34):
    print(hex(va), avdis.string_at(va), avdis.pairs_to(va), avdis.literal_words(va))
PY
rea xrefs artifacts/qemu-a6400/inputs-a/av-cam.bin 0x63f11a1c    # ev_2ed36672, empty
python3 loop/tools/avdis.py func 0x63be87ec
python3 loop/tools/avdis.py func 0x63beecd0
python3 loop/tools/avdis.py func 0x63bf0554
python3 loop/tools/avdis.py func 0x63810dc2
```
