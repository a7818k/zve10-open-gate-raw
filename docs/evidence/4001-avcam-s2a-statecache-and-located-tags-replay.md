# E4001: `av-cam.bin` Shard 2A `STATECACHE` Methods, Optical/Release Checkers, and Remaining `LOCATED` Tags Replay

- **ID:** E4001
- **Date:** 2026-11-29
- **Scope:** 100% offline static disassembly and bounded Unicorn original-code execution (`tests/test_avcam_s2_s2a_statecache_and_checkers.py`) on ILCE-6400 v2.00 `av-cam.bin`. No physical camera, USB, `/dev/mem`, or SD card access was performed.
- **Status:** verified offline
- **Related:** `E0764`, `E0776` (suppressed logger original-code grading rule), `E0782` (`seq_panoramaParallelStitch`), `E1841`, `E1968` (`Release`), `E2057` (`RedEyeReductionMode`, `RefocusPoint_X`/`Y`), `E2254` (`seq_brcEncode`), `E2702` (`seqSRotateCallBack`), `E2712`.

## 1. Input Identity & Reproducibility

| Item | Value |
| --- | --- |
| Binary | `av-cam.bin` (`16,674,456` bytes, ORIL v4 at base `0x635c6000`) |
| SHA-256 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Source installer | `Update_ILCE6400V200.exe` (`ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6`) |
| Test harness | `python -m unittest tests.test_avcam_s2_s2a_statecache_and_checkers -v` |

## 2. Five Shard-2A `SPEC_READY` Functions (Zero Synthesized Callee Returns)

Following the `E0776` / `E2711`-`E2716` grading contract, five of Shard 2A's 20 attributed functions execute 100% of their own instructions as unmodified image code in Unicorn with zero synthesized callee returns:

1. **`0x6377e786` (true pre-`push` entry `0x6377e780`, `Release`):** `17 / 17` instructions (`0x6377e780..0x6377e7a6`) replayed across 12 `(gate_byte, object_id)` combinations (`gate in {0x00, 0xfe, 0x01, 0xff}`, `id in {0, 7, -1}`). Even gate bytes return to caller `LR` with `SP` restored; odd gate bytes execute `0x63cd6814` (`ldr r0, [r0]; bx lr`) and tail-branch into `0x6393ff0c` (`0x63ab877c` `memset` + `0x63abea24` `vsnprintf`), producing exact NUL-terminated `"IMG:[Release]id<signed_id>"` at first consumer `0x6393f794`.
2. **`0x63bd6ea0` (`CheckSetRedEyeReductionMode`, `0x4025`):** `18 / 18` instructions (`0x63bd6ea0..0x63bd6ec8`) replayed across 15 `(marker, saved_u32, req_u8)` cases. `marker != 1` and `saved_u32 == req_u8` return `0x64407c40` via `0x63bd6ec8`; `marker == 1 && saved_u32 != req_u8` tail-branches to `0x6393ff0c` and formats `"FW: LiroSeq ParamCheckErr@CheckSetRedEyeReductionMode[RedEyeReductionMode] cur:<s32> req:<u8>"` at `0x6393f794`.
3. **`0x6368c198` (`sfmc_enc_state_cacherec` `ENC_STOP_COMP`, `160` B):** `59 / 59` instructions (`0x6368c198..0x6368c226`) replayed across `ch in {0x00, 0x03, 0x82, 0xff}` with constructed singleton guard `0x64386fac = 1` and logger suppression byte `0x64386fa4 = 1`. Executes original `0x639d3d68`, `0x63c15e4a` (`ldr r0, [r0, #4]; bx lr`), `0x63c50052` (`ldr r0, [r0]; bx lr`), and two suppressed `0x63d5ad58 -> 0x639d3e04` logger calls (`enc/sfmc_enc_state_cacherec.cpp` lines `0x2d0` `"[STATECACHE]ENC_STOP_COMP err = %x"` and `0x2d1` `"[STATECACHE]ENC_STOP_COMP"` with sign-extended `sxtb(ch)`), restores `SP` and caller `LR`, and tail-branches to `0x6368bd94(this, 0x4e0, 7, [arg1])`.
4. **`0x6368cf2c` (`ENC_PREPROC_COMP`, `136` B):** `51 / 51` instructions (`0x6368cf2c..0x6368cfa6`) replayed across `ch in {0x00, 0x03, 0x82, 0xff}` with zero synthesized returns through `0x639d3d68`, `0x63c15e4a`, `0x63c50060` (`ldr r0, [r0, #4]; bx lr`), and two suppressed `0x63d5ad58` calls (lines `0x1f8` and `0x1f9`, `"[STATECACHE]ENC_PREPROC_COMP"`), reaching tail-branch `0x6368ce54(this, [arg1+4], 0)` with `SP` and caller `LR` restored.
5. **`0x6368d08c` (`ENC_POSTPROC_COMP`, `136` B):** `51 / 51` instructions (`0x6368d08c..0x6368d106`) replayed across `ch in {0x00, 0x03, 0x82, 0xff}` with zero synthesized returns through `0x639d3d68`, `0x63c15e4a`, `0x63c5006a` (`ldr r0, [r0, #4]; bx lr`), and two suppressed `0x63d5ad58` calls (lines `0x20b` and `0x20c`, `"[STATECACHE]ENC_POSTPROC_COMP"`), reaching tail-branch `0x6368cfb4(this, [arg1+4], 0)` with `SP` and caller `LR` restored.

## 3. Thirteen Shard-2A `DECOMPILED` Functions (Completing `20 / 20` S2A Function Coverage)

Alongside existing `DECOMPILED` functions `0x638bc6e8` (`E2254`) and `0x638bcaa4` (`E2702`), the remaining 13 S2A functions are replayed in Unicorn (`15 DECOMPILED + 5 SPEC_READY = 20 / 20`, leaving `0 UNMAPPED` and `0 LOCATED` in Shard 2A):

- **`0x63bd9968` (`CheckSetMovieAFRefocusPoint`, `0x4122`):** `23 / 23` instructions covered across `marker != 1`, equal `(X, Y)`, `X` mismatch, and `Y` mismatch (kept `DECOMPILED` per `E2057` because simultaneous `X` and `Y` mismatch requires `0x6393f794` -> `0x635dd4ac` return).
- **Twelve `sfmc_enc_state_cacherec` methods (`0x6368bd94`, `0x6368bf20`, `0x6368c060`, `0x6368cacc`, `0x6368cc20`, `0x6368e5f8`, `0x6368e6a8`, `0x6368e780`, `0x6368eae4`, `0x6368eb5c`, `0x6368ec34`, `0x6368f654`):**
  - `0x6368bd94` (`288` B) builds a `0x20`-byte inner record (`+0x02 = u16 kind`, `+0x0c = [payload+4]`, `+0x10 = u8 [payload+0xa]`, `+0x12 = u16 [payload+8]`, `+0x14 = u8 [payload+0xb]`, plus conditional `+0x15 = u8 [payload+0xc]` iff `kind == 0x85`, `+0x1c = r1`), wraps it in header `{0x2003, 0x8201, 0x28, 1}` via `0x63a92a6c`/`0x63a92bfc`/`0x63a92bb8`/`0x63d872ee`, and dispatches via `0x63a93934` (`0x635dd4ac` `osal_valloc_msg_wait`); nonzero return logs `"[STATECACHE]error sndMsg : %s %u @%s:"` (line `0x38a`) before destructors `0x63a93664`/`0x63a92a5c`.
  - All 11 callers (`0x6368bf20..0x6368f654`) execute end-to-end in Unicorn with staged `0x635dd4ac` return and virtual `vtable+{0x08, 0x34, 0x5c, 0x68}` callback stub on `[this + 0xc]`.

## 4. Seven Shard-2A `LOCATED -> DECOMPILED` Tag Replays

1. **`STATECACHE` (`31` indexed strings):** PIC scan over `0x6368b800..0x63690000` resolves all `31 / 31` SQLite `[STATECACHE]` strings (plus `116` newline-suffixed `[STATECACHE]` strings skipped by `MIN_STRING` printable filtering, `147` total distinct strings in `0x63eb3df1..0x63eb563e`), backed by Unicorn execution of all 15 S2A `STATECACHE` functions.
2. **`CDIAG` (`37` strings):** `0x639ffd68` replayed across `r1 != 0` (native zero-stub path writing 17-byte record `{u8 8, u8 1, ..., [4]=0, [6]=u16 0, [8]=u32 0, [12]=u32 1, [16]=u8 [r0+0x2d8]}` and returning `0`) and `r1 == 0` (logging `[CDIAG]` via `0x63c154f4`, loading singleton via `0x63a01bbc`, staging `0x63d691aa`, and returning `2`).
3. **`DBGCMD` (`89` strings):** Console handlers `0x6360b784`, `0x6360b7b8`, and `0x6360b7f0` replayed end-to-end as 100% original code with guard-set `0x635ec8e8` (`[0x642e641c] = 1`), copying 4-byte singleton fields `+0x14`, `+0x18`, `+0x10` via ARM `memcpy` wrappers `0x63c05db4`/`0x63c05dd6`/`0x63c05d92`, logging both `[ADF][DBGCMD]` strings through `0x63c154f4`, and returning `0` (`DECOMPILED` at tag level because the remaining 25 `DBGCMD` console handlers call audio/IPC setters outside this slice).
4. **`RE` (`30` strings):** `[SFR][RE]` setter `0x63a8db22` (`vtable+0x160`, stores `r1` at `[ret + 0x502c]`) and `[VEF][RE]` setter `0x637456ba` (`vtable+0x174`, stores `r1` at `[ret + 0x4f4]`) replayed end-to-end through `0x63c154f4` returning `0` (`DECOMPILED`: indirect `blx r3` vtable getter staged).
5. **`SEQID` (`4` strings):** Profile handlers `0x63be129c` (`SET_PROFILE_SAVE`) and `0x63be1334` (`SET_PROFILE_LOAD`) replayed with trace-gate byte `+0x32` bit 0 enabled, proving unaligned little-endian `u32` assembly of `msg[4..7]`, 144-byte zero/copy staging, and `[DstId]%x, [SEQID]%x` logging via `0x6393ff0c` before `0x6393ff78` return `1`.
6. **`PMV` (`16` strings):** Stop-message sender `0x637697a4` replayed across `0x63763f3c == 0` (`"[TRK]: [PMV] Stop Message Alloc Error"` via `0x63763eb4`, returns `2`) and `0x63763f3c != 0` (populates 3-byte command `{1, 0, 8}` via identity leaf `0x63cd1e5e` and submits via `0x63763f6c`, returns `0`).
7. **`seq_panoramaParallelStitch` (`12` strings):** Coordinator `0x638bd9d0` replayed from entry across `r0` mode check and staged `0x63d2b7c2` / `0x638bcb38` failures, verifying `[seq_panoramaParallelStitch]` error reports to `0x638bb910` at lines `0x144` and `0x14c`.

## 5. What Remains Open

- Full `SPEC_READY` promotion of the 15 `DECOMPILED` S2A tags requires proving the underlying OSAL message-allocation/send contracts (`0x635dd4ac`/`0x635dd3e8`), concrete C++ vtables for `[this + 0xc]` in `STATECACHE` and `[VEF][RE]`, and the remaining `DBGCMD`/`CDIAG`/`PMV`/panorama callees.
- Five unreferenced `[seq_*]` tags in `S2A` (`seq_bigImageClippingDecode`, `seq_bigImageEncode`, `seq_bigImageResizeEncode`, `seq_makePanoramaMakerNoteData`, `seq_panoramaResize`) have zero code or pointer references in `90d515cf...` (`E1841`).
