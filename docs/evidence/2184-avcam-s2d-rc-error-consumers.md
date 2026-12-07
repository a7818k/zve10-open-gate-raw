# E2184 - `av-cam.bin` shard 2D: the core `[RC]` error/status log consumers on `dd8f8d0c`

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only analysis of the capture
  `artifacts/qemu-a6400/inputs-a/av-cam.bin` with the Phase 0 SQLite index
  `loop/scratch/avcam-map/avcam_map.sqlite` and Capstone 5.0.7 Thumb disassembly.
  No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the shard-2D tag `RC` is promoted from `LOCATED` to `DECOMPILED`
  for its core `[RC]` driver-log family: 63 of the 65 core format strings are
  attributed to **570** consumer sites in **142** functions on the
  `dd8f8d0c` build, and two strings are recorded as unreferenced. No
  `SPEC_READY` claim is made. The 2 `[SFR][RC]` and 4 `[SFRA][RC]` strings that
  the index also files under `RC` are the `SFR` and `SFRA` items and are not
  claimed here.
- **Deliverables:** item `state`/`notes` for `RC` in
  [S2D_codecs_raw_aif.json](../avcam-map/shards/S2D_codecs_raw_aif.json) and
  claim `C2184` in [qemu-a6400.toml](../map/sources/qemu-a6400.toml). The
  tracked `docs/avcam-map/denominators.json` and the tracked shard baseline are
  unchanged.

## 1. Input and baseline (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `artifacts/qemu-a6400/inputs-a/av-cam.bin` | 16,803,048 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| `loop/scratch/avcam-map/avcam_map.sqlite` | 25,530,368 | index meta `image_sha256 = dd8f8d0c...`, `image_size = 16803048` |

The tracked shard was written against the `90d515cf` ILCE-6400 2.00 updater
build, which is not present in this checkout. Its `RC` note cites the
`90d515cf` range `0x63a05d6c..0x63a18588` and "48 functions". This record
re-derives every consumer on the `dd8f8d0c` capture that is present, so the two
baselines are not interchangeable. ORIL base `0x635c6000`.

## 2. What the `[RC]` family is

The core family is the Resize/Copy/Fill/Distortion driver that names itself in
its own log arguments. Every detailed line is

```
[RC][ERROR]     ErrCode: 0x%x in %s() [%s (line %d)]\n        (format 0x63f73938)
```

called with `r0` = that format, `r1` = the error/return code, `r2` = a
function-name string (`rcrt_*`, `rcct_*`, `Calc*`, `Check*`, ...), `r3` = a
source-file string (`src/api_rc.cpp`, `src/RcDriver.cpp`, ...), and the line
number pushed on the stack. A second, shorter line (for example the bare
prefix `[RC][ERROR]     ` at `0x63f73afe`, or a specific text such as
`[RC][ERROR]     request = NULL\n` at `0x63f73f83`) usually follows.

This is the same driver family the old shard note named (`src/RcDriver.cpp`,
`RcResize*.cpp`, `api_rc.cpp`), now read on the `dd8f8d0c` build with exact
addresses, function names and source files taken from the code's own arguments.

## 3. Method

The index tables `string_tag` and `string_ref` are a floor, and on this build
they are also blind to most of the family (section 8). Every string was
therefore re-resolved independently:

1. Enumerate every NUL-terminated printable run that begins `[RC]` in rodata
   `0x63f73926..0x63f74442`: **65** strings.
2. Disassemble all 58,626 indexed functions from their indexed entry for their
   indexed size. For every `LDR Rd,[pc,#imm]` / `LDR.W Rd,[pc,#imm]`, read the
   pool word `W` at `((ldr_va + 4) & ~3) + imm`; for every later `ADD Rd,pc`
   whose destination register still holds that word, compute
   `target = W + (add_va + 4)`.
3. Accept a hit only when `target` is the exact start of one of the 65 strings
   (the byte before it is `0x00`), so a misdecoded data word cannot count.
4. For each site, follow the next `BL`/`BLX` (or a tail `B.W`) to check it
   reaches the no-op sink `0x63c26e94`
   (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`).
5. For the detailed format `0x63f73938`, read the `r2` and `r3` arguments and
   the `__LINE__` stack argument in the same call block.

Two false-negative traps were found and corrected during verification:

- Disassembling from `fva - 4` (needed only for split-prologue entries) lands
  mid-instruction for some functions and makes Capstone yield **zero**
  instructions, silently dropping the whole function. This hid 21 functions,
  including `0x63a18504` `CalcAifDirection` and `0x63a24dac`
  `CheckInputImageOverSpec`. Disassembling from the indexed entry recovers them;
  the family has no consumer whose `ldr` precedes its function entry.
- `extract_strings` only indexes NUL-terminated runs of bytes `0x20..0x7e` in
  non-code regions, so every format string containing `\n` is absent from the
  index (section 8). The census parses the raw bytes instead.

## 4. Census

| Quantity | Value |
| --- | ---: |
| Core `[RC]` strings in `0x63f73926..0x63f74442` | 65 |
| Referenced strings | 63 |
| Unreferenced strings | 2 |
| Consumer sites | 570 |
| Consumer functions | 142 |
| Function address range | `0x63a1388c..0x63a27f5c` |
| Sites with direct `BL` to sink `0x63c26e94` | 568 |
| Sites with tail `B.W` to sink | 1 (`0x63a19c00` in `0x63a19bae`) |
| Sites reaching the sink through a shared join block | 1 (`0x63a145ec` -> `b 0x63a14646` -> `bl 0x63c26e94`) |

All 142 functions are named by the code's own `r2` argument except two that emit
only `[RC]backupId(%x)\n` and no detailed line: `0x63a1388c` and `0x63a19bae`
(the latter is the tail site above). The 140 named functions are listed in
section 5.

## 5. Consumer functions by source file

Each entry is `function VA` `name` (`sites`). The name and file are the `r2`
and `r3` strings the function itself passes to the detailed log.

- **src/RcCalc.cpp** (16 functions, 86 sites):
  `0x63a16588` CalcStripWidth (2) · `0x63a1669c` CalcRcCoreAbx (2) · `0x63a167a0` CalcRcCoreAllStrip (2) · `0x63a1698c` CalcInputStrip (6) · `0x63a16c90` AdjustInputStripTop (2) · `0x63a16d6c` AdjustInputStripBottom (2) · `0x63a16e38` AdjustInputStripLeft (6) · `0x63a17160` AdjustInputStripRight (8) · `0x63a175e0` AdjustInputStripPixelAlignmentH (10) · `0x63a17940` AdjustInputStripDcdAlignmentH (6) · `0x63a17b98` AdjustOutputStripDceAlignmentH (6) · `0x63a17dfc` CalcDcd (8) · `0x63a18124` CalcDce (6) · `0x63a18390` CheckSttxRange (6) · `0x63a18504` CalcAifDirection (6) · `0x63a18a00` CalcRcCoreEachStrip (8)

- **src/RcCalcDst.cpp** (5 functions, 20 sites):
  `0x63a156a4` CheckSttxRange (6) · `0x63a15818` CalcStripWidth (2) · `0x63a15a80` CalcDstCoreAbx (2) · `0x63a15b88` CalcDstCoreAllStrip (2) · `0x63a15e74` CalcDstCoreEachStrip (8)

- **src/RcCopy.cpp** (2 functions, 6 sites):
  `0x63a1930c` CheckParam (2) · `0x63a195cc` CalcRegister (4)

- **src/RcDriver.cpp** (31 functions, 204 sites):
  `0x63a19c2c` ResizeReqRt (10) · `0x63a19fa8` CopyReqRt (10) · `0x63a1a330` FillReqRt (10) · `0x63a1a69c` JobSeqRt (10) · `0x63a1a9f4` CancelSeqRt (6) · `0x63a1ac04` FinishJobSeqRt (4) · `0x63a1ad44` AcquireSeqCt (6) · `0x63a1af40` ReleaseSeqCt (6) · `0x63a1b194` SetAicParamSeqCt (2) · `0x63a1b26c` SetAicParamSeqCt (2) · `0x63a1b344` SetDistParamCalcSeqCt (4) · `0x63a1b498` ResizeCalcSeqCt (12) · `0x63a1b9c0` CopySeqCt (12) · `0x63a1bcf8` SetDistParamSeqCt (4) · `0x63a1bebc` InitHSeqCt (4) · `0x63a1c014` InitVSeqCt (4) · `0x63a1c16c` ResizeHSeqCt (12) · `0x63a1c504` ResizeVSeqCt (12) · `0x63a1c8a4` ResizeSeqCt (12) · `0x63a1cc3c` TermHSeqCt (4) · `0x63a1cd88` TermVSeqCt (4) · `0x63a1ced4` SetStblzPowerSeqCt (4) · `0x63a1cffc` SetStblzGridHSeqCt (4) · `0x63a1d124` SetStblzVectorHSeqCt (4) · `0x63a1d2c4` SetStblzParamVSeqCt (4) · `0x63a1d464` FillSeqCt (12) · `0x63a1d78c` SetFixedFilterSeqCt (2) · `0x63a1d82c` InitHvSeqCt (4) · `0x63a1d970` TermHvSeqCt (4) · `0x63a1daac` ResizeOverSpecReqRt (14) · `0x63a1e10c` CancelSeqCt (2)

- **src/RcFill.cpp** (2 functions, 4 sites):
  `0x63a1f7c6` CheckBuffer (2) · `0x63a1f860` CheckParam (2)

- **src/RcNormalizeDist.cpp** (2 functions, 8 sites):
  `0x63a20d50` RcNormalizeDistParam (6) · `0x63a20ea4` NormalizeDistParamLR (2)

- **src/RcRequest.cpp** (1 function, 2 sites):
  `0x63a211a0` CalcRegister (2)

- **src/RcResize.cpp** (23 functions, 90 sites):
  `0x63a242d8` CheckOutputImageType (2) · `0x63a24384` CheckOutputImage (10) · `0x63a24668` CheckInputImage (12) · `0x63a249b0` CheckImage (2) · `0x63a24aea` CheckBuffer (10) · `0x63a24dac` CheckInputImageOverSpec (12) · `0x63a250ea` CheckImageDecimal (2) · `0x63a251c2` CheckImagePhase (2) · `0x63a2527c` CheckImagePhaseValue (2) · `0x63a253e8` CheckInputImageObject (2) · `0x63a254c4` CheckSkipInfo (2) · `0x63a25598` CheckInputImageType (2) · `0x63a25644` CheckOutputImageOverSpec (10) · `0x63a2592a` CheckFilterDirect (2) · `0x63a259d6` CheckFilterAuto (2) · `0x63a25a84` CheckFilter (2) · `0x63a25b50` CalcRegisterRc (2) · `0x63a25edc` CalcRegisterSrc (2) · `0x63a267f4` CheckOutputImageMirrorYcCompAlignment (2) · `0x63a2689c` CheckOutputImageMirrorYcCompStripWidth (2) · `0x63a26938` CheckParamOverSpecCt (2) · `0x63a26bc4` CheckParamOverSpecRt (2) · `0x63a26e68` CheckParam (2)

- **src/RcResizeCalc.cpp** (3 functions, 15 sites):
  `0x63a21354` CheckParam (2) · `0x63a21618` CalcRegisterSrc (5) · `0x63a219cc` CalcRegisterRc (8)

- **src/RcResizeDst.cpp** (5 functions, 28 sites):
  `0x63a22298` CheckOutputImage (10) · `0x63a22568` CheckInputImage (12) · `0x63a22890` CheckOutputImageType (2) · `0x63a22984` CheckParam (2) · `0x63a22de4` CalcRegister (2)

- **src/RcResizeDstV.cpp** (1 function, 2 sites):
  `0x63a23130` CheckParam (2)

- **src/RcResizeH.cpp** (2 functions, 4 sites):
  `0x63a236ba` CheckParamH (2) · `0x63a23794` CheckParam (2)

- **src/RcResizeList.cpp** (3 functions, 6 sites):
  `0x63a23af4` CheckBuffer (2) · `0x63a23b90` CalcRegisterRc (2) · `0x63a23f20` CalcRegisterSrc (2)

- **src/RcResizeV.cpp** (3 functions, 6 sites):
  `0x63a27432` CheckParamV (2) · `0x63a2750c` CheckParam (2) · `0x63a278bc` CheckParamOverSpecRt (2)

- **src/RcResourceMgr.cpp** (1 function, 3 sites):
  `0x63a27f5c` ReleaseRc (3)

- **src/api_rc.cpp** (40 functions, 84 sites):
  `0x63a13934` rcrt_Resize (2) · `0x63a139e4` rcrt_ResizeSpecifyRc (2) · `0x63a13a9c` rcrt_Copy (2) · `0x63a13b48` rcrt_CopySpecifyRc (2) · `0x63a13bf8` rcrt_Fill (2) · `0x63a13c9c` rcrt_ResizeOverSpec (2) · `0x63a13d4c` rcrt_ResizeOverSpecSpecifyRc (2) · `0x63a13dfc` rcrt_CopyOverSpec (2) · `0x63a13eac` rcrt_CopyOverSpecSpecifyRc (2) · `0x63a13fd4` rcct_Acquire (2) · `0x63a1402c` rcct_Release (2) · `0x63a14084` rcct_SetAicParam (2) · `0x63a140f0` rcct_SetAicVmcParam (2) · `0x63a14140` rcct_SetAicParamDicEic (2) · `0x63a141d0` rcct_ResizeRetSeqId (2) · `0x63a14350` rcct_DistCorrectionRetSeqId (2) · `0x63a143b0` rcct_SetDistParamCalc (2) · `0x63a14454` rcct_DistCorrectionCalc (2) · `0x63a14518` rcct_DistCorrectionCalcRotate (4) · `0x63a1469c` rcct_CopyRetSeqId (2) · `0x63a1474c` rcct_HoldV (4) · `0x63a1484c` rcct_SetDistParam (2) · `0x63a14898` rcct_InitH (2) · `0x63a148e0` rcct_DistCorrectionHRetSeqId (2) · `0x63a14950` rcct_ResizeH (2) · `0x63a14a08` rcct_TermH (2) · `0x63a14a50` rcct_InitV (2) · `0x63a14a98` rcct_DistCorrectionVRetSeqId (2) · `0x63a14b00` rcct_TermV (2) · `0x63a14b48` rcct_SetStblzPower (2) · `0x63a14b94` rcct_SetStblzGridH (2) · `0x63a14be0` rcct_SetStblzParamV (2) · `0x63a14c44` rcct_Fill (2) · `0x63a14cf0` rcct_SetFixedFilter (2) · `0x63a14db4` rcct_ResizeFixedFilter (2) · `0x63a14e8c` rcct_InitHV (2) · `0x63a14f2c` rcct_TermHV (2) · `0x63a14fcc` rcct_NormalizeDistParamLR (2) · `0x63a15014` rcct_RcNormalizeDistParam (2) · `0x63a1505c` rcct_Cancel (2)

- **unnamed** (2 functions, 2 sites):
  `0x63a1388c` (1) · `0x63a19bae` (1), both only `[RC]backupId(%x)\n`.

## 6. Per-string consumer counts

`0x63f73938` (the detailed `ErrCode` format) is reached at 281 sites; the bare
prefix `0x63f73afe` at 138 sites; `acquireId` at 31; `execCtrl = NULL` at 24;
the rest are listed here.

| String VA | Sites | Text |
| --- | ---: | --- |
| `0x63f73926` | 2 | `[RC]backupId(%x)\n` |
| `0x63f73938` | 281 | `[RC][ERROR]     ErrCode: 0x%x in %s() [%s (line %d)]\n` |
| `0x63f7397d` | 10 | `[RC][ERROR]     seqId %d\n` |
| `0x63f73997` | 31 | `[RC][ERROR]     acquireId %d\n` |
| `0x63f739b5` | 1 | `[RC][ERROR]     rcct_SetFixedFilter Error` |
| `0x63f739df` | 1 | `[RC][ERROR]     rcct_NormalizeDistParamLR Error` |
| `0x63f73a0f` | 1 | `[RC][ERROR]     rcct_RcNormalizeDistParam Error` |
| `0x63f73aae` | 6 | `[RC][ERROR]     sttx %d\n` |
| `0x63f73ac7` | 2 | `[RC][ERROR]     stripWidth %d\n` |
| `0x63f73ae6` | 2 | `[RC][ERROR]     abx %d\n` |
| `0x63f73afe` | 138 | `[RC][ERROR]     ` |
| `0x63f73b1e` | 1 | `[RC][ERROR]     outputSize %d\n` |
| `0x63f73b3d` | 1 | `[RC][ERROR]     input valid x %d\n` |
| `0x63f73b5f` | 1 | `[RC][ERROR]     input valid y %d\n` |
| `0x63f73b81` | 2 | `[RC][ERROR]     input canvas y %d\n` |
| `0x63f73ba4` | 1 | `[RC][ERROR]     leftOffset %d\n` |
| `0x63f73bc3` | 1 | `[RC][ERROR]     input valid offset x %d\n` |
| `0x63f73bec` | 3 | `[RC][ERROR]     lturn %d\n` |
| `0x63f73c06` | 1 | `[RC][ERROR]     right edge %d\n` |
| `0x63f73c25` | 1 | `[RC][ERROR]     tmp window size x %d\n` |
| `0x63f73c4b` | 1 | `[RC][ERROR]     input validoffset x %d, windowoffset x %d, window size x %d, canvas x %d\n` |
| `0x63f73ca5` | 2 | `[RC][ERROR]     rturn %d\n` |
| `0x63f73cbf` | 1 | `[RC][ERROR]     val offset x %d, win offset x %d, win size x %d, canvas x %d\n` |
| `0x63f73d0d` | 3 | `[RC][ERROR]     win size x %d\n` |
| `0x63f73d2c` | 2 | `[RC][ERROR]     left offset %d\n` |
| `0x63f73d4c` | 1 | `[RC][ERROR]     val offset x %d, win offset x %d, win size %d, canvas x %d\n` |
| `0x63f73d98` | 1 | `[RC][ERROR]     val offset x %d, win offset x %d, win size %d, can x %d\n` |
| `0x63f73de1` | 1 | `[RC][ERROR]     left del num x %d\n` |
| `0x63f73e04` | 2 | `[RC][ERROR]     left del num %d, right del num %d\n` |
| `0x63f73e37` | 1 | `[RC][ERROR]     right del num %d\n` |
| `0x63f73e59` | 1 | `[RC][ERROR]     left ins num %d\n` |
| `0x63f73e7a` | 1 | `[RC][ERROR]     right ins num %d\n` |
| `0x63f73e9c` | 1 | `[RC][ERROR]     left ins num %d, right ins num %d\n` |
| `0x63f73ecf` | 1 | `[RC][ERROR]     in start place %d, out start place %d\n` |
| `0x63f73f06` | 1 | `[RC][ERROR]     in end place %d, out end place %d\n` |
| `0x63f73f39` | 1 | `[RC][ERROR]     Cannot exec RC_MIRROR_ON\n` |
| `0x63f73f83` | 8 | `[RC][ERROR]     request = NULL\n` |
| `0x63f73fa3` | 1 | `[RC] ResizeReqRt Set Request OK \n` |
| `0x63f73fc5` | 1 | `[RC] ResizeReqRt SendMsg OK \n` |
| `0x63f73fe3` | 24 | `[RC][ERROR]     execCtrl = NULL\n` |
| `0x63f74004` | 1 | `[RC][ERROR]     reqeust = NULL\n` |
| `0x63f74024` | 1 | `[RC][ERROR]     execCtrl =NULL\n` |
| `0x63f74044` | 1 | `[RC][ERROR]     func is illegal!!!\n` |
| `0x63f74068` | 1 | `[RC][ERROR]     feature %d\n` |
| `0x63f74084` | 1 | `[RC][ERROR]     CheckParam error!\n` |
| `0x63f740a7` | 1 | `[RC][ERROR]     CalcJobParam error!\n` |
| `0x63f740cc` | 1 | `[RC][ERROR]     StartJob error!\n` |
| `0x63f740ed` | 1 | `[RC][ERROR]     execCtrl=NULL\n` |
| `0x63f7411b` | 1 | `[RC][ERROR]     memList count %d (must be 1)\n` |
| `0x63f74188` | 2 | `[RC][ERROR]     CalcDcd error!\n` |
| `0x63f741a8` | 2 | `[RC][ERROR]     left_del_num %d, right_del_num %d\n` |
| `0x63f741db` | 1 | `[RC][ERROR]     CalcDce error!\n` |
| `0x63f741fb` | 1 | `[RC][ERROR]     left_ins_num %d, right_ins_num %d\n` |
| `0x63f74242` | 2 | `[RC][ERROR]     Not RC_IP_TYPE_IP: 8byte alignment\n` |
| `0x63f74276` | 2 | `[RC][ERROR]     canvas x %d (64 pixels alignment)\n` |
| `0x63f742a9` | 2 | `[RC][ERROR]     target size (%d,%d)\n` |
| `0x63f7431b` | 1 | `[RC][ERROR]     canvas(%d,%d) , valid(%d,%d), target(%d,%d)\n` |
| `0x63f74358` | 1 | `[RC][ERROR]     memList count %d\n` |
| `0x63f7437a` | 1 | `[RC][ERROR]     target size y %d, memList count %d\n` |
| `0x63f743ae` | 1 | `[RC][ERROR]     canvas y %d, memList count %d, skipLine %d %d\n` |
| `0x63f743ed` | 1 | `[RC][ERROR]     skip start %d\n` |
| `0x63f7440c` | 1 | `[RC][ERROR]     canvas y != target\n` |
| `0x63f74442` | 1 | `[RC] ReleaseRc SendMsg OK \n` |

## 7. Negative evidence (unreferenced strings)

Two core strings have no consumer of any kind:

| String VA | Text |
| --- | --- |
| `0x63f73a3f` | `[RC][ERROR]     rcct_NormalizeStblzVec Error` |
| `0x63f73a6c` | `[RC][ERROR]     rcct_CheckSeamlessParamLR Error` |

For each, all of the following are empty: (a) every indexed function scanned for
an `ldr`/`ldr.w` + `add pc` pair resolving to the VA; (b) every 4-byte
little-endian word in the image equal to the VA; (c) every `MOVW`/`MOVT` pair
assembling the VA; (d) the index `string_ref` and `string_pointer` rows. Both
VAs are exact string starts (previous byte `0x00`). They are the short
"`... Error`" companion lines of two distance-parameter functions whose
detailed log (`0x63f73938`) is emitted but whose short line is dead in this
build.

Correction to an earlier draft of this census: `0x63f73ecf`, `0x63f73f06` and
`0x63f73f39` are **not** dead; they are read by `0x63a18504`
`CalcAifDirection` at sites `0x63a185c8`, `0x63a18712`, `0x63a18864`
respectively. They appear unreferenced only if the scan starts at `fva - 4` for
that function, which desynchronises the decoder (section 3).

## 8. Index audit

The Phase 0 index is not a usable cross-reference for this family on this build:

- `extract_strings` indexes only NUL-terminated runs of bytes `0x20..0x7e` in
  non-code regions. Every format string that contains `\n` is therefore absent
  from `string`; 59 of the 65 core strings are missing, including the detailed
  format `0x63f73938` and all the `... %d\n` lines.
- `string_tag` labels only 6 of the 65 core strings `RC` (the 5 `rcct_* Error`
  texts plus the bare prefix `0x63f73afe`). The index's `RC` row count of 12 is
  that 6 plus the 2 `[SFR][RC]` and 4 `[SFRA][RC]` strings cross-tagged by the
  indexer's first-token rule.
- `string_ref` for these functions mostly records the `r2`/`r3` argument
  literals (`src/RcDriver.cpp`, function names), not the `r0` `[RC]` format; it
  misses the detailed-format consumers entirely and undercounts the prefix.

## 9. Exclusions (other tags, not claimed here)

The whole-image `[RC` scan also finds 11 strings that are not the core driver
family and stay with their own items:

| String VA | Text prefix | Owner |
| --- | --- | --- |
| `0x63ee1016` | `[SDF][ERROR][RC Callback]` | SDF |
| `0x63ee29bb` | `[SDF][RCV]` | RCV |
| `0x63efc6fb` | `[VEF][RC_Acquire]` | RC_Acquire / VEF |
| `0x63f28b5d` | `[RC LOG][RCH]` | RCH (already `SPEC_READY`) |
| `0x63f28ba6` | `[RC LOG][RCV]` | RCV/LIF (already `SPEC_READY`) |
| `0x63f76b3d` | `[SFR][RC]` | SFR (`DECOMPILED`, E1978) |
| `0x63f76b85` | `[SFR][RC]` | SFR (`DECOMPILED`, E1978) |
| `0x63f76c1a` | `[SFRA][RC]` | SFRA |
| `0x63f76c3d` | `[SFRA][RC]` | SFRA |
| `0x63f76c5d` | `[SFRA][RC]` | SFRA |
| `0x63f76c77` | `[SFRA][RC]` | SFRA |

## 10. Grading and what is not established

Graded `DECOMPILED`, not `SPEC_READY`: the sink `0x63c26e94` is a no-op in this
build, so the surrounding control flow and the error paths were read but not
replayed; the meaning of the `r1` error codes (return values of
`0x63a20838`/`0x63a20d50`/`0x63a20ea4`/`0x63a1ff10`/`0x63a1ff88` and the
`RC_*` status values) is not established, and the dead
`rcct_NormalizeStblzVec` / `rcct_CheckSeamlessParamLR` short lines are recorded
as negative evidence rather than guessed.

## 11. Verification

Five disjoint shards were mapped and then re-checked by five independent
read-only verifiers, each re-deriving its shard from the raw image and the
index without reusing the census script. All five passed: 570/570 records
reproduced, 0 missing sites, 0 false positives, 0 invented VAs, and no
register-reuse false positives between each `ldr` and its `add`. The red-team
found the `fva - 4` false-negative class (21 recovered functions) and the
single shared-join site `0x63a145ec`; both are recorded above. The
unreferenced-string result was reproduced by three independent methods
(per-function scan, raw-word search, `MOVW`/`MOVT` scan).
