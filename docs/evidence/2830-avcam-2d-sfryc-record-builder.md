# E2830 - `av-cam.bin` shard 2D: the `SfrYc.cpp` record builder and its `stdYc2sfrYc_*` converters

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:**
  - 13 index functions of shard 2D between `0x63a85980` and `0x63a862ec` are read in
    full. No evidence record or shard note described any of them before; E0788 names
    `0x63a862ec` only as a caller of the `[SFRa]` error helper `0x63a85488`.
  - `0x63a862ec` (file name `SfrYc.cpp`) builds a 0x318-byte "SFR YC" record. It
    acquires data block `0xE0B00`, looks up seven sections of it by id, and converts
    each one into the record with a `stdYc2sfrYc_*` converter.
  - The other 12 are the converters, a byte dump and the `getSeq()` selector.
  - Shard 2D: 13 functions `UNMAPPED` -> `DECOMPILED` (unmapped 78 -> 65, decompiled
    1 -> 14). No tag or page changes state; the `SFRA` tag note gains a summary.
- **Related:** E0787 and E0788 (the SFRA service, the error helper and the stub logger),
  E1919 (`ScalarInfra*` file names), E1967 (the `SFRa` replay).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. Offsets such as `+0x2E8` are byte offsets into a structure.
`src` and `dst` are a converter's second and first arguments.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The 2D function list was taken from the shard ownership model
(`avcam_shards._own_domains` and `_propagate` over the index). Each function was
disassembled from its index start to its last return. Every callee named below was
disassembled too, except where section 6 says it was not.

All `[SFRA]` messages in this record go to `0x63c154f4`. E0788 shows that this function
discards its arguments and returns 0, so this image does not print them.

## 3. Findings

### 3.1 The record builder `0x63a862ec(rec, arg)`

1. Calls `0x63a7d5d8(0xE0B00, arg, &desc)`. That function takes a 0x50-byte message
   from pool `0x61003c`, sets its type halfword to 5 and `+2` to `arg`, and passes it
   to `0x63a7d514`. It then fills `desc` with the id, `arg` and words from the message.
   Then it calls the error helper
   `0x63a85488(err, "SfrYc.cpp", 0x1C3)`.
2. Wraps `desc[+0xC]` in a section reader (`0x63a82dd4`) and looks up seven sections
   with `0x63d8314c(reader, id)` for ids 0, 1, 2, 4, 5, 6 and 0x12.
   - `0x63d83122` walks a directory: count at `hdr+0xC` (at most 0x40), first entry at
     `hdr + hdr[0x10]`, id at `entry+4`, next entry at `hdr + entry[0x14]`.
   - `0x63d8314c` returns `hdr + entry[0xC]`, or 0 when the id is absent.
3. If `rec` is NULL, logs `[SFRA] init_SFR_YC_COMMON_HEADER( header=NULL )` and skips
   step 4. Steps 5 and 6 still run with `rec = 0`.
4. Writes the header halfwords `{2, 0x80, 8, 0x318}` at `+0x0..+0x6` and zeroes bytes
   `+0x48..+0x7F`.
5. Fills the sub-records:

   | Record offset | Size | Section id | Converter |
   | --- | ---: | ---: | --- |
   | `+0x080` | 0x36 | 0 | `0x63a85d90` (`_XXX`) |
   | `+0x0B8` | 6 | 1 | `0x63a85e34` (`_XXX`) |
   | `+0x0C0` | 0x14 | 2 | `0x63a85eac` (`_XXX`) |
   | `+0x0D4` | 0xE0 | 4 | `0x63a85f74` `FACE_INFO` |
   | `+0x1B4` | 0x70 | 5 | `0x63a860d0` `CAMERA_INFO` |
   | `+0x224` | 0xC4 | 6 | `0x63a86114` `MOVIE_QUALIY_INFO` (spelling as in the image) |
   | `+0x2E8` | 0x2B | 0x12 | `0x63a86288` `FOCUS_INFO` |

6. Stores `0xE1E3E5E7` at `+0x314`.
7. Releases the block with `0x63a7d660(&desc)`, which sends a type-6 message carrying
   `desc+4` (that is, `arg`). Then it
   calls `0x63a85488(err, "SfrYc.cpp", 0x1EC)` and destroys the reader (`0x63a82c2c`).

The sizes tile the record exactly: `0x80 + 0x36 = 0xB6` (aligned to 0xB8), then
`0xB8 + 6`, `0xC0 + 0x14`, `0xD4 + 0xE0`, `0x1B4 + 0x70` and `0x224 + 0xC4` each end
where the next sub-record starts. `0x2E8 + 0x2B` ends at `0x313`, and the marker word
fills `0x314..0x317`. The total, `0x318`, is the value in header `+6`, and the header
size, `0x80`, is the value in `+2`.

The callers are `0x63a84948` (site `0x63a849ee`) and `0x63a85a94` (site `0x63a85ac6`,
in `ScalarInfraSequenceUtility.cpp`). Both are outside shard 2D.

### 3.2 The converters

Each converter is `(dst, src)`. When `src` is NULL it logs `[SFRA] stdYc2sfrYc_<name>(
src=NULL )`. The converters with a size then tail-call `0x63d838b2(dst, size)`, which
writes `0xEE` to every byte (`movs r2, #0xee; strb r2, [r0, r3]` loop). The three
`_XXX` converters only log. Otherwise each converter copies fields one at a time with
the width shown.

| Function | Name in message | NULL fill | Copy |
| --- | --- | ---: | --- |
| `0x63a85e5c` | `IMAGE_OUT_CREATE_TIM` | 8 | words `+0`, `+4` |
| `0x63a85e84` | `IMAGE_OUT_TRANS_TIM` | 8 | words `+0`, `+4` |
| `0x63a85eac` | `XXX` | none | `0x63a85e5c` at `+0`, `0x63a85e84` at `+8`, then `dst+0x10 = src+0x14` (word) |
| `0x63a85edc` | `SUBJECT_DATA` | 0x10 | halfwords `+0..+6`, bytes `+8..+0xC` |
| `0x63a85f20` | `FACE_DATA` | 0x14 | halfwords `+0..+6`, word `+8`, bytes `+0xC..+0x12`, then `dst+0x13 = src+0x14` |
| `0x63a85f74` | `FACE_INFO` | 0xE0 | see below |
| `0x63a86028` | `REC_CAM_PARAM` | 0x64 | see below |
| `0x63a860d0` | `CAMERA_INFO` | 0x70 | `0x63a85e5c` at `+0`; `0x63a86028` from `src+8` to `dst+8`; `dst+0x6C = src+0x23C` (byte); `dst+0x6E = src+0x23E` (halfword) |
| `0x63a86114` | `MOVIE_QUALIY_INFO` | 0xC4 | see below |
| `0x63a86288` | `FOCUS_INFO` | 0x2B | `dst[0..3] = src[1..4]`, `dst[4..0x10] = src[6..0x12]` (bytes) |

- **`FACE_INFO`:**
  1. `0x63a85e5c` at `+0`.
  2. Eight `FACE_DATA` entries, from `src + 8 + 0x18*i` to `dst + 8 + 0x14*i`. The
     source entry is 4 bytes longer than the destination entry.
  3. `0x63a85e5c` from `src+0xC8` to `dst+0xA8`, and `SUBJECT_DATA` from `src+0xD0` to
     `dst+0xB0`.
  4. `0x63a85e5c` from `src+0xE0` to `dst+0xC0`, and `SUBJECT_DATA` from `src+0xE8` to
     `dst+0xC8`.
  5. Bytes `src+0xF6..+0xFD` to `dst+0xD8..+0xDF`.
- **`REC_CAM_PARAM`:**
  - Same offset on both sides for `+0x00..+0x50`: words `+0`, `+4`, `+8`, `+0xC`,
    `+0x14`, `+0x1C..+0x28`, `+0x38..+0x4C`; halfwords `+0x10`, `+0x2C..+0x34`; bytes
    `+0x12`, `+0x13`, `+0x36`, `+0x37`, `+0x50`.
  - Then 16 bytes, from `src+0x51..+0x60` to `dst+0x54..+0x63`.
  - Nothing is written to `dst+0x18..+0x1B` or `dst+0x51..+0x53`.
- **`MOVIE_QUALIY_INFO`:**
  - Same offset on both sides: words `+8`, `+0xC`, `+0xA8`; halfwords `+0x24..+0x2A`,
    `+0xAC`, `+0xB6`; bytes `+0x18`, `+0x2C`, `+0x74`, `+0x98`, `+0xA4`.
  - Twelve halfwords `+0x80..+0x97`, and three 20-byte blocks at `+0x38`, `+0x4C`,
    `+0x60`.
  - `0x63a85e5c` at `+0`, `+0x10`, `+0x1C`, `+0x30`, `+0x78` and `+0x9C`. The last is
    a tail branch (`b.w` at `0x63a86280`).
  - Shifted bytes: `src+0xAE..+0xB0` to `dst+0xB0..+0xB2`; `src+0xB4`, `+0xB5` to
    `dst+0xB3`, `+0xB4`; `src+0xC4..+0xC8` to `dst+0xB8..+0xBC`; halfword `src+0xCA`
    to `dst+0xBE`; `src+0xCE`, `+0xCF` to `dst+0xC0`, `+0xC1`.
- **The `_XXX` converters** (in the index span `0x63a85d34`, which is not owned by
  2D):
  - `0x63a85d90` copies a 0x36-byte structure at the same offsets (bytes, words and
    halfwords up to `+0x34`).
  - `0x63a85e34` copies 6 bytes.

So the source ("standard YC") and destination ("SFR YC") layouts are the same for
most fields. They differ where the destination packs fields closer together, and in
`FOCUS_INFO`, which keeps 17 of the source bytes.

### 3.3 The dump `0x63a85980(buf, len, name)`

If `name` is not NULL, logs `[SFRA] dump %s`. Then, for each 4 bytes while
`i < len` (signed), logs `[SFRA]   %02x %02x %02x %02x` with `buf[i..i+3]`. It has 8
call sites in 7 functions: `0x63a81cb4`, `0x63a82ab8`, `0x63a83a9c`, `0x63a8470c`,
`0x63a84840` (twice), `0x63a85b7c` and `0x63a85c28`. Because the logger is the stub
(section 2), this function has no effect in this image.

### 3.4 `getSeq()` at `0x63a85cd8(msg)`

It tests `msg` with four predicates. Each requires the halfword `msg+2` to be `0x8120`,
and then tests the halfword `msg+0xC`:

| Predicate | Test on `msg+0xC` | Returns the word at | Value in the image |
| --- | --- | --- | --- |
| `0x63d836b4` | `== 1` | `0x645aafbc` | `0x643a68a8` |
| `0x63d836d0` | `0x30` or `0x31` | `0x645a9940` | `0x643a64b0` |
| `0x63d836ee` | `== 0x20` | `0x645a6cac` | `0x643a6c8c` |
| `0x63d8370a` | `== 0x42` | `0x645ab5a8` | `0x643a6ae8` |

The addresses are `0x645a21e4` plus `0x8dd8`, `0x775c`, `0x4ac8` and `0x93c4`. If no
predicate matches, it logs `[SFRA] getSeq() Invalid Seq!!!` and returns the first
word. The only caller is `0x63a81cb4` (site `0x63a81e86`), the `[SFRA][CMD]`
dispatcher of E0787. The function after it, `0x63a85d34` (`getCloseSeq()`), is built
the same way. Its first predicate tests for `0x8110`; the other three were not read.
It is not owned by 2D.

### 3.5 Index notes

- The index span `0x63a85d34` (296 bytes) holds three functions: `getCloseSeq()`,
  `0x63a85d90` and `0x63a85e34`. The index does have call edges from `0x63a862ec` to
  the last two.
- The tail branch `b.w 0x63a85e5c` at `0x63a86280` is not in the index's `call_edge`
  table. The five `bl` calls from `0x63a86114` are.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2D | `0x63a85980`, `0x63a85cd8`, `0x63a85e5c`, `0x63a85e84`, `0x63a85eac`, `0x63a85edc`, `0x63a85f20`, `0x63a85f74`, `0x63a86028`, `0x63a860d0`, `0x63a86114`, `0x63a86288`, `0x63a862ec` | `UNMAPPED` -> `DECOMPILED` (read in full) |
| 2D | function counts | unmapped 78 -> 65, decompiled 1 -> 14 |
| 2D | tag `SFRA` | stays `LOCATED`; note adds a summary of this record |

Before promoting, `git grep` over the whole tree at the base commit, for the 13
addresses and for `SfrYc`, `stdYc2sfrYc`, `SFR_YC` and `ScalarInfraSequenceUtility`,
found:

- `0x63a862ec` in E0788 (line 152, as the last of the error helper's callers) and in
  `docs/avcam-map/shards/S2D_codecs_raw_aif.json` (the `SFRa` tag note, as the end of
  the caller range `0x63a81cb4..0x63a862ec`);
- `0x63a85980` in `docs/avcam-map/shards/S9R_residue.json` (one note, as a callee
  that dumps a message);
- the other 11 addresses and all four names nowhere.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every offset, size, constant, string, call and caller above.
- Inferred:
  - that "standard YC" and "SFR YC" are the source and destination formats, from the
    function names in the messages;
  - that `0x63a7d5d8` and `0x63a7d660` acquire and release block `0xE0B00`, from the
    message types 5 and 6 and the pairing.
- Not read: `0x63a7d514` (the message send), `0x63c01d7c` (called by the reader
  constructor), the objects at `0x643a68a8`, `0x643a64b0`, `0x643a6c8c` and
  `0x643a6ae8`, and the callers `0x63a84948` and `0x63a85a94`.
- Not established:
  - what block `0xE0B00` is or who fills it;
  - what the fields mean;
  - who consumes the SFR YC record;
  - why `FOCUS_INFO` is sized 0x2B but only 17 bytes are written.

## 7. Next boundary

Read the two callers of `0x63a862ec` (`0x63a84948` and `0x63a85a94`) to find where the
record goes. After the call, `0x63a85a94` builds a `0x2009`/`0x1100` message, calls
`0x63d83684` with the string `comp msg`, and passes the message to `0x63a859c4`; whether
the record is part of that message was not checked. Then read the remaining `SFRS` functions of
shard 2D (`0x63a86770..0x63a90f4e`).
