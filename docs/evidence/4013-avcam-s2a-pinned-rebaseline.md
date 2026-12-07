# E4013 - S2A `RECPin`, `seq_panoramaParallelStitch` and `RE` re-baselined on `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static re-derivation; no runtime, no camera)
- **Slot:** Shard `2A` (`S2A_mode_sequencer.json`)

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| ORIL base | `0x635c6000` |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| Disassembler | capstone 5.0.7, Thumb |

This record appends a pinned-image (`dd8f8d0c`) re-baseline to three `S2A` tags that
were already `DECOMPILED` from the older `90d515cf` map build: `RECPin`,
`seq_panoramaParallelStitch` and `RE`. It changes no item state. `CDIAG` and `DBGCMD`
were not re-baselined in this pass (larger surfaces: 44 sites/29 functions and
91 sites/74 functions respectively) and keep their earlier-build notes.

## 2. Method

1. **Validated whole-image PIC census.** The census scans every even Thumb halfword
   in the code region `0x635c6000..0x63de6000` for a 16-bit `LDR Rt,[pc,#imm]`
   (`0x48xx`) or 32-bit `LDR.W Rt,[pc,#imm12]` (`0xF8DF`), takes the literal word at
   `((LDR+4)&~3)+disp`, and requires the next same-`Rt` `add(,pc)`/`add.w` within 60
   bytes. The target is `word + (ADD+4) + imm`. On the pinned image this census
   reproduces `TRK` exactly: **582 sites / 339 string_tag rows / 338 distinct
   strings**, the same totals independently derived for `TRK`, so the scanner is not under- or over-counting
   on a known tag.
2. **Raw-byte re-derivation.** A read-only worker re-decoded every site for its tag
   from the image bytes (instruction halfwords, literal pool, target VA, string text,
   index `string_tag` membership, enclosing function extent) and read the enclosing
   function body to the log sink.
3. **Independent red-team.** A separate read-only verifier per tag re-derived the
   same sites with its own decoders, re-queried the index, checked function
   containment, checked `git status --porcelain`, and looked for overstatement. All
   three verifications passed; their corrections are folded into the shard notes.

## 3. Per-tag results

### 3.1 `RECPin`

- Tagged strings: **1** (`0x63f2fff4` `"FW: [RECPin] vx[%d] vy[%d] rx[%d] ry[%d]"`).
- Sites: **1** - LDR `0x6393a900` (pool `0x6393ac28`, word `0x5f56ee`) +
  `add r0,pc` `0x6393a902`, target `0x63f2fff4`.
- Function: `0x6393a7ac`, 1224 bytes, ends `0x6393ac74`.
- Guard: `cmp r5,#1` `0x6393a8e6` / `bne 0x6393a906` `0x6393a8e8`; helper
  `0x63d4f3ba` returns 1 iff its argument is 1 or 2. The `r5==1` path loads the
  RECPin format; `r1/r2/r3/[sp]` come from halfwords at `0x643761b0+0x5c/0x5e/0x50/0x52`.
- Tail/sink: shared tail `0x6393a924` -> generic variadic formatted-log helper
  `0x6394ec5c` (vsnprintf into a `0x81`-byte buffer) -> writer `0x6394e4e4` at
  levels 1 and 3.
- **Index correction:** `0x63f2fff4` has **0** `string_ref`, **0** `string_pointer`
  and **0** `literal_ref` rows. The earlier "zero-reference" census was an index
  false negative; the whole-image LDR+add census finds exactly this one native site.
- Open: `[sb+3]` guard-byte semantics; vx/vy/rx/ry units; whether `0x6393a7ac` is the
  true entry (its first `0x4c` bytes decode as a data-like table and it has no direct
  call edge); sink channel/level meaning; post-log `SYNC_EE_PIN_START`/teardown.

### 3.2 `seq_panoramaParallelStitch`

- Tagged strings: **12** (11 `[ERR]` formats + `0x63f2109b`
  `"[seq_panoramaParallelStitch][OK] SRotateLeftProc OK : %s:%d"`).
- Sites: **12** LDR/LDR.W + `add(,pc)` sites, all inside one function
  `0x638cc738`, 3020 bytes. Raw-byte re-derivation matches all 12 `string_tag` rows.
- Sink: all 12 reach the terminal log sink `0x638ca678` (variadic formatter
  `0x63ace2fc`, send via `0x635dd534`/`0x635dd470`), either directly or through
  shared B tails `0x638cc7fe`, `0x638ccc84`, `0x638ccfae`, each ending in
  `BL 0x638ca678`.
- Every sibling source-file load resolves to `0x63f20b17`
  `"still_seq_panoramaStitch.cpp"` (11 via `r2`, the `[OK]` site via `r1`).
- The 11 error reports pass `r0=format, r1=error, r2=__FILE__, r3=line`; the
  `[OK]` site `0x638cd138` passes line `0x1d3`.
- Open: sink destination; callee semantics/error-code map; full state machine and
  image/stitch layout; the second report emitted by `0x638ccf6a` after
  `0x638ccf64` already logged.

### 3.3 `RE`

- Tagged strings: **30**, split `[VDF][RE]` 2, `[VEF][RE]` 27, `[SFR][RE]` 1.
- Sites: **33** LDR/LDR.W + `add(,pc)` sites in **15** functions
  (`[VDF]` 2 sites/2 strings, `[VEF]` 30 sites/27 strings, `[SFR]` 1/1).
- Sink: all 33 reach the common sink `0x63c26e94`, which on this build is a discard
  stub (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`). It drops the format
  pointer, so **no downstream log destination is reachable in-image**: 30 sites
  `bl` it directly; `0x6374a7f6` branches to shared tail `0x6374a814`
  (`bl 0x63c26e94`) into which `0x6374a810` also falls; `0x637543e2` and
  `0x63a9cab8` tail-call it via `pop.w; b.w`. The old-build sink `0x63c154f4`
  exists here only as an interior instruction of a different function
  `0x63c154c8`.
- Guards are `cbz`/`cbnz`/`bne` on virtual-call results (vtable
  `+0x54/0x68/0x84/0x180`) or VFC comparisons.
- **Index correction:** the string thunks whose true starts are `0x6374a368` and
  `0x6374fc74` are indexed 2 bytes late (`0x6374a36a`/`0x6374fc76`), so their
  `add`/`bl` sit just past the cited extent. The sites themselves resolve correctly.
- Open: thunk reachability; real log destination; vtable/object identity; VFC
  operand naming and `uniqueId`/VFC provenance; why `SetMode` is duplicated as
  `[VEF] 0x63efd6a0` and `[SFR] 0x63f7b7bc`.

## 4. Negative evidence: the 23 `UNMAPPED` tags

Under the same validated census (the one that reproduces `TRK` exactly), every one of
the 23 `UNMAPPED` string tags has **0 accepted sites** on `dd8f8d0c`:

- `S2A` (5): `seq_bigImageClippingDecode`, `seq_bigImageEncode`,
  `seq_bigImageResizeEncode`, `seq_makePanoramaMakerNoteData`, `seq_panoramaResize`.
- `S2C` (2): `cmp_fill_validArea`, `cmp_resizeMirror`.
- `S2D` (1): `RC_Acquire`.
- `S2F` (3): `LensData0`, `LensData1`, `LensDrive`.
- `S9R` (12): `AFMAP`, `Err`, `ImagerDrive`, `JpegResizeEncodeInfo`, `JpegSweepInfo`,
  `PBX`, `PanoramaResize`, `PanoramaResizeEncode`, `TrsSgcStart`, `YuvDecodeWorkInfo`,
  `dda_rc_resize`, `ddas_rc_set_rcct_param`.

They remain `UNMAPPED`; this is negative evidence, not a promoted item.

## 5. Why no `SPEC_READY` promotion

`SPEC_READY` in this project requires replaying the whole local body through real
callees with `stub_hits == []` (E4001/E4005/E4010 pattern). The linked VM needs
`osal_uipc.ko`, `liro.ko`, `backup.ko`, `dmm.ko`, `osal_utm.ko`, `utimer.ko` and
`CX62600_UC2.bin`; none of them are present in this tree, and a search of the local
worktree tarballs and the initrd/eMMC images did not yield extractable copies. The
`RECPin` and `seq_panoramaParallelStitch` sinks are in-image log helpers, but the
surrounding state (the object at `0x643761b0`, the panorama/stitch stage state) and
the indirect callers remain open, so no `DECOMPILED -> SPEC_READY` claim is made.

## 6. Reproduction

Scratch (gitignored): `loop/scratch/avcam-map/s2a/`.

```bash
# validated census (writes census_all.json; reproduces TRK 582 sites/339 strings)
PYTHONPATH=tools/research python3 loop/scratch/avcam-map/s2a/s2a_tools.py census
PYTHONPATH=tools/research python3 loop/scratch/avcam-map/s2a/s2a_tools.py tag RECPin
PYTHONPATH=tools/research python3 loop/scratch/avcam-map/s2a/s2a_tools.py tag seq_panoramaParallelStitch
PYTHONPATH=tools/research python3 loop/scratch/avcam-map/s2a/s2a_tools.py tag RE
# per-site context and per-function disassembly
PYTHONPATH=tools/research python3 loop/scratch/avcam-map/s2a/site_analyze.py RECPin seq_panoramaParallelStitch RE
```

Worker/verifier receipts: `RECPin.facts.json`, `RECPin.verify.json`,
`seq_panoramaParallelStitch.facts.json`, `seq_panoramaParallelStitch.verify.json`,
`RE.facts.json`, `RE.verify.json` (all under the scratch path above).

## 7. Conclusion

`RECPin`, `seq_panoramaParallelStitch` and `RE` are now recorded against the pinned
`dd8f8d0c` image with exact site, function and sink VAs and with the corrections
above. Their states stay `DECOMPILED`; the 23 `UNMAPPED` tags are confirmed
zero-reference under a scanner calibrated on `TRK`. `CDIAG` and `DBGCMD` remain on
their earlier-build notes pending a separate replay.
