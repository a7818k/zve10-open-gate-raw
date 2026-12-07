# E0787 - `av-cam.bin` shard 2D: `RATECONTROL`, `RC`, `RCH` and `RCV` tags located

- **Date:** 2026-11-28
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.7 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** 4 of the 12 `UNMAPPED` shard-2D tags promoted from `UNMAPPED` to
  `LOCATED`. Nothing was decompiled; no item is promoted beyond `LOCATED`. The fifth
  rate-control-adjacent tag, `RC_Acquire`, stays `UNMAPPED` (section 3.5).
- **Deliverables:** item `state`/`notes` for tags `RATECONTROL`, `RC`, `RCH`, `RCV` in
  [S2D_codecs_raw_aif.json](../avcam-map/shards/S2D_codecs_raw_aif.json), regenerated
  `docs/images/avcam-status.svg`. `docs/avcam-map/denominators.json` is unchanged. The
  shard `status` was already `LOCATED` and is unchanged.

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

The image is byte-identical to the camera capture indexed in
[E0759](0759-avcam-phase0-index-shards-and-research-map.md). ORIL base `0x635c6000`;
all addresses below are virtual addresses in that mapping.

## 2. Exact commands and observed output

`tools.research.unpack_firmware` was re-run on the updater and still fails exactly as
recorded in E0764: the first-`DEND` byte search cuts the DAT at 236,810,362 bytes and
`fwtool` raises `AttributeError: 'NoneType' object has no attribute 'type'` in
`dat.readChunks`. Its partial output went to the new, git-ignored
`firmware/extracted_Update_ILCE6400V200/`; the earlier chunk-walking extraction
(`tools/research/sony_updater_payload.py` + `fwtool.py unpack`, E0764) was not
modified and is the source of the image above, verified by SHA-256.

```powershell
.\.venv\Scripts\python.exe -m tools.research.unpack_firmware firmware\Update_ILCE6400V200.exe
.\.venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
[*] Extracting DAT container (236,810,362 bytes) -> ...\firmware_extracted.dat...
[-] fwtool.py reported an error during unpacking.
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages in 60.8 s
overall maturity 0.00 % -> artifacts\analysis\avcam-map\avcam_progress.md
```

Method (uncommitted scratch helpers, described so they can be repeated):

1. Read each tag's strings from `string_tag`/`string`, and their references from
   `string_ref`, `call_edge` and `function` in the SQLite map.
2. For every string without a `string_ref` row, brute-force PIC sites over the code
   region `0x635c6044..0x63dd6000`: each 16-bit `add rD, pc` (`hw & 0xff78 == 0x4478`)
   is paired with the nearest preceding `ldr rD, [pc, #imm]` (T1 or T2 `0xf8df`) within
   64 bytes, and reported when `literal + site + 4 == string`.
3. Capstone Thumb disassembly of each referencing function, resolving `ldr`+`add pc`
   pairs inline.

## 3. Findings

### 3.1 `RATECONTROL` (26 strings): SFRA still-JPEG size rate control

All 26 strings (`0x63f60915..0x63f610e9`) start with `[SFRA][RATECONTROL]`. The
dispatcher of the same family, `0x63a81cb4`, references `ScalarInfraAsyncMain.cpp` and
the `[SFRA][CMD] ***SET_JPEG_PARAM***` and `***GET_JPEG***` log lines.

| Function | Size | Role (observed) |
| --- | ---: | --- |
| `0x63a82ba4` | 164 | `fcmdSetJpegParam`: copies payload byte `+8` to `compressRate` `[this+0x2b]`, logs `set compressRate=%d` (site `0x63a82bce`), builds a `0x2009`/`0x1100` `COMP MSG` (`0x63a82bfe`); called from `0x63a81cb4` at `0x63a81f8a` |
| `0x63a82740` | 456 | Option intake, called from `0x63a82942` (`ScalarInfraSequenceJpeg.cpp`) at `0x63a829a0`; accepts the block only when `keyCode` `[opt+0x1c] == 0x9c9c9c9c` (`0x63a82754`), logs `invalid keyCode` for any other non-zero value and returns silently for zero |
| `0x63a834a8` | 308 | Q-scale step: logs `compressRate`, compares the encoded size with six thresholds, adjusts `qscl` `[this+0x1d4]` and clamps it, logs `size/tsize/minf/maxf/qscl` (site `0x63a835bc`) |
| `0x63a835dc` | 408 | Result handler; no direct caller, a Thumb pointer to it is the word at `0x64500698` in initialised RW data |

Result handler `0x63a835dc` (this = `r1`, result record `r5 = [this+0x14]`):

| Condition | Log | Code passed to `0x63d8548a(7, line, 0x9c9c, code, size, status)` |
| --- | --- | --- |
| status `[r5+8] == 0` and size `[r5+0xc] <= [this+0x30] << 10` | `SUCCEEDED` | none; calls `0x63a834a8(this, size)` |
| over the limit, or status 5 with size `-1`; retries `[this+0x238]` reached the byte maximum `[this+0x259]`, or close request `[this+0x10] != 0` | `SKIP ... retryCount closeReq` | line `0x103`, code 5 |
| as above, retries remain, size != `-1` | `RETRY ... LIMIT SIZE OVER` | line `0x10b`, code 2; increments `[this+0x238]` |
| as above, retries remain, size == `-1` | `RETRY ... WORK SIZE OVER` | line `0x10f`, code 3; increments `[this+0x238]` |
| any other status | `ERROR SKIP ... UNEXPECTED ERROR` | line `0x119`, code 4 |

The option intake writes into an object 12 bytes below the one the step function
reads: `iqscaleMax`/`iqscaleMin` halfwords `+0x238`/`+0x23a` are read as the clamp
`+0x244`/`+0x246`, `targetSizeMin2/1/0Nume` `+0x23c..+0x23e` as `+0x248..+0x24a`,
`targetSizeMax2/1/0Nume` `+0x240..+0x242` as `+0x24c..+0x24e`, the six `iqscale*Diff`
bytes `+0x244..+0x24a` as `+0x250..+0x256`, and `retryCount` `+0x24d` as the retry
maximum `+0x259`. Every pairing is consistent; the 12-byte base difference itself is
inferred, not traced.

### 3.2 `RC` (12 strings): resize/copy/fill/distortion driver

- `[RC][ERROR]     ` (`0x63f5c614`) is loaded by 48 functions from `0x63a06ef0` to
  `0x63a18588`. Those functions also load `src/RcDriver.cpp` (19), `src/RcResize.cpp`
  (15), `src/RcResizeDst.cpp`, `src/RcResizeList.cpp`, `src/RcNormalizeDist.cpp`,
  `src/RcCalc.cpp`, `src/RcCalcDst.cpp`, `src/RcCopy.cpp`, `src/RcFill.cpp`,
  `src/RcRequest.cpp`, `src/api_rc.cpp`, and step names such as `ResizeSeqCt`,
  `CopySeqCt`, `FillSeqCt`, `SetDistParamCalcSeqCt` and `SetStblzVectorHSeqCt`.
- `rcct_*` error strings: `rcct_SetFixedFilter` in `0x63a05d6c` (site `0x63a05dda`,
  resolved by step 2), `rcct_NormalizeDistParamLR` in `0x63a06048`,
  `rcct_RcNormalizeDistParam` in `0x63a06090`. `rcct_NormalizeStblzVec` (`0x63f5c555`)
  and `rcct_CheckSeamlessParamLR` (`0x63f5c582`) have no reference found by either pass.
- SFRA client side, `DrvCallRc.cpp`: `0x63a7dbec` (`ChangeRcSdsIibNumber`), `0x63a7dc4c`
  and `0x63a7e6f0` (`ChangePblIibSdsIibNumber`, `FATAL ERROR`, `ERROR`, and
  `rcrt result error` at site `0x63a7e8c2`), `0x63a7e664` (`rc result=0x%08x`).

### 3.3 `RCH` (1 string) and 3.4 `RCV` (2 strings)

`0x638e4b84` (`r0` = H bits, `r1` = V bits, `r2` = 2-byte state) logs
`FW: [RC LOG][RCH]ProcessOverExecute: current_bit[...] request_bit[...]` (site
`0x638e4b96`) when `r0 & state[0]` is non-zero and the `[RCV]` variant (site
`0x638e4ba6`) when `r1 & state[1]` is non-zero, then stores `state[0] |= r0` and
`state[1] |= r1`. Its only indexed caller is `0x63d35998` (site `0x63d359dc`), which
itself has 12 callers. The second `RCV` string, `[SDF][RCV]  MSG ID: %s REQ ID: %d`
(`0x63ecb455`), is a different family: it is loaded at `0x636cb664` in `0x636cb64e`.

### 3.5 Not promoted: `RC_Acquire`

`[VEF][RC_Acquire] id:0x%X, Func:0x%X` (`0x63ee51f2`) has no `string_ref` row, no
4-byte pointer word, no exact PIC site (step 2), and no PIC base in the whole code
region that resolves to it. The 27 PIC sites that resolve into
`0x63ee5100..0x63ee5300` (VEF functions `0x637332f4..0x63736810`, `0x6373ad00`,
`0x6374b488`, `0x63a7e238`, `0x63a7ec80`) target other strings. A forward scan of
`0x63720000..0x63760000` for base-plus-immediate arithmetic also found nothing. It
stays `UNMAPPED`.

## 4. Verification

```powershell
.\.venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\.venv\Scripts\python.exe -m tools.research.render_avcam_status --write
.\.venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg -q
.\.venv\Scripts\python.exe -m tools.research.ci_check --summary
```

The dashboard check reported `shards cover 285 commands, 748 tags, 1220 MMIO pages,
17 ABI items and 58144 functions`; the SVG tests ran 2 tests OK. The `ci_check` result
is recorded in the pull request.

## 5. Inference and limits

- `LOCATED` means the strings and functions are found and attributed. The branch tables
  above are read from straight-line disassembly; no function is claimed as decompiled.
- Observed: every address, offset, constant and string above. Inferred: that `tsize` is
  `(f(0x63a83080) * f(0x63d831c6) * 2) / compressRate` (the divide helper `0x635d9da0`
  and both factor functions are unread); that `0x63d8548a` is an error-report call (its
  arguments look like a module id, source line and file key); the meaning of the `RC`,
  `rcct` and `rcrt` prefixes; and that `[SFRA]` code is still-image JPEG work rather
  than movie work.
- `RC` is used by the SFRA JPEG path and by stabilisation/distortion steps; whether it
  belongs to 2D or to an imaging shard is left to a reviewed change.
  [E0715](0715-qemu-f01-playback-capture-uhs-mmio-and-kexec-prereqs.md) models an
  `RcDriver` UYVY resize on `RC0` (`0xF3881000`) in QEMU; this record does not trace
  which MMIO page the `RC` functions above access.
- `RCH`/`RCV` are tagged 2D by the automatic signal, but `0x638e4b84` lives next to the
  `p_rc_export_pst.distMargin` logger `0x638e473c`; their owning subsystem is open.

## 6. Next boundary

Decompile `0x63a834a8` and `0x63a835dc` with the Ghidra raw import to confirm the
threshold-to-delta mapping and the vtable slot semantics at `0x64500690`; trace a JPEG
capture in QEMU to observe a `RETRY` with `qscl` changes; find the caller chain of
`0x63d35998`; and look for `RC_Acquire` through argument flow into the `[VEF]` log helper.
