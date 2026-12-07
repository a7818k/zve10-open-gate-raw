# E3010 - S2C `GOLFSHOT` tag: 64 consumers on `dd8f8d0c`

2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No
camera, USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`,
16,803,048 bytes, base `0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`. Index
`loop/scratch/avcam-map/avcam_map.sqlite` (image SHA in `meta`). capstone 5.0.7.

This record changes shard `S2C_isp_imaging` item `GOLFSHOT` from `LOCATED` to
`DECOMPILED`. The previous note described the `90d515cf` build (consumer VAs
`0x638cfac4`, `0x638f7418`, `0x639092c8..0x6392ca34`, sink `0x6393ff0c`); those
addresses do not carry this consumer set on `dd8f8d0c`, and the live set is
recorded below. Four read-only workers read disjoint function sets; four
independent read-only verifiers re-derived every cited site, pool word and body
from the image bytes and the index. All four verifications passed.

## Method

1. Every indexed function body (`select va,size from function`) was decoded
   linearly with capstone in Thumb mode (`skipdata` on, literal pools kept as
   data). Each `LDR`/`LDR.W Rt,[pc,#imm]` was paired with the next same-`Rt`
   `ADD`/`ADD.W` carrying the PC operand within 18 instructions. The pool word
   `W` is at `((LDR+4)&~3)+mem.disp`; the target is `W + (ADD+4)`.
2. A whole-image 4-byte-aligned scan collected every stored word equal to one
   of the 64 `GOLFSHOT` string VAs. It found zero absolute references.
3. Every one of the 64 indexed `string_tag.tag='GOLFSHOT'` strings has at least
   one PIC site, so the 64-string set is closed with no unresolved entry.
4. Each string text was re-read from the index `string` table.
5. Every worker result was re-derived by a separate verifier: raw instruction at
   the cited `LDR`/`ADD`, recomputed pool word and target, function extent,
   string text, and every `BL`/`BLX`/`B.W` callee (embedded literal pools were
   decoded at instruction boundaries, not as code). The verifiers confirmed no
   tracked file was modified.

## Summary

| Tag | Indexed strings | Verified strings | Verified sites | Functions | State |
| --- | ---: | ---: | ---: | ---: | --- |
| `GOLFSHOT` | 64 | 64 | 77 (16-bit `LDR` + Thumb-2 `LDR.W`) | 13 | `LOCATED -> DECOMPILED` |

Some VAs are shared by more than one function (e.g. the ADF_STOP/ANALYZE pairs
and `FREE_ERR SSP_IMAGE`), so the 77 sites carry 64 distinct strings.

## Consumers

| Function | Bytes | Sites | Distinct strings | Role |
| --- | ---: | ---: | ---: | --- |
| `0x638de82c` | 304 | 1 | 1 | `FREE_ERR[%d]: SSP_IMAGE[%d]` on a `0x63d5202e(state,5)` cleanup path |
| `0x63906168` | 136 | 3 | 3 | `SA_LPF` / `SA_BGEST` / `SA_SSP` execution errors |
| `0x63906348` | 224 | 1 | 1 | `vfc2indx: Shot Timing Transform Error` |
| `0x63918018` | 5724 | 13 | 13 | shot-timing warning, `Seq._SndDetEE: FATAL ERR`, ALOCK image-lock errors, `SA Open Err`, `JPEG_DEC OPEN OFF` |
| `0x63919674` | 1308 | 6 | 6 | `ADF_START` send/recv/completion errors and retries |
| `0x63919b90` | 2844 | 14 | 14 | `ADF_STOP` and `ADF_ANALYZE` send/recv/completion errors and retries |
| `0x6391a6ac` | 1976 | 12 | 12 | second `ADF_STOP`/`ADF_ANALYZE` state machine |
| `0x6391c678` | 1984 | 2 | 2 | `FREE_ERR SSP_IMAGE` and `Seq._HSPre: SND_DET START OFF` |
| `0x6391ce38` | 1488 | 4 | 4 | `Seq._HSEnd` SND_DET stop/analyze OFF, `OSAL_MSGQ_ID Leak`, `osal_free_msgq_id ERR` |
| `0x6391d408` | 4316 | 6 | 6 | `Seq._GolfBgest` ALOCK/GetRsrc/`SA LPF`/`SA BGEST`/completion errors |
| `0x6391ff90` | 2352 | 3 | 3 | `Seq._GolfSsp` ALOCK/GetRsrc/APL_LMV errors |
| `0x639208c0` | 5692 | 11 | 11 | `Seq._GolfSsp` SA SSP/rcct/RCV_OUT and `FREE_ERR` image frees |
| `0x6393b784` | 776 | 1 | 1 | `GS_Apl_Wrapper: ALOCK_SHARE_ERR: APL_INPUT(JPEG_DEC)` |

## Behaviour read from the bodies

- **Print sink.** All 64 strings are passed to the print helper `0x6394ec5c`
  (the old note's `0x6393ff0c` is the `90d515cf` sink). The callers load the
  format with the `LDR`+`ADD-pc` pair reported in the shard note and call the
  helper with the format in `r0`.
- **FREE_ERR.** `0x638de82c` and `0x6391c678` log `FREE_ERR[%d]: SSP_IMAGE[%d]`
  after `0x63d5202e` reports a non-zero state check on the image slot; the
  `0x639208c0` body logs the matching `FREE_ERR` family for `BG_IMAGE`,
  `BG_MASK_IMAGE`, `INPUT_IMAGE`, `INPUT_LPF_IMAGE`, `ALPHA_IMAGE`,
  `KEY_ALPHA_LPF_IMAGE` and `PRE_KEY_SSP_IMAGE`.
- **SA jobs.** `0x63906168` selects one of `SA_LPF Exec[%02d]`, `SA_BGEST Exec`
  or `SA_SSP Exec[%03d]` from the input bytes `+7`/`+0xa` and state flags; the
  no-log path is `r6==0 && r5==1`. `0x63906348` searches a `0x2c`-stride table
  for the shot timing index and logs the `vfc2indx` transform error when the
  index is not found.
- **ALOCK / timing.** `0x63918018` holds the shot-timing warning and the
  `ALOCK_ERR` image-lock chain (BG input/image/mask, input image/LPF, alpha,
  key-alpha-LPF, SSP, pre-key SSP) plus `SA Open Err` and the
  `JPEG_DEC OPEN OFF(for debug)` path. `0x6391d408`, `0x6391ff90` and
  `0x639208c0` repeat the ALOCK/GetRsrc pattern for the GolfBgest/GolfSsp
  stages and add `rcct_Acquire`, `rcct_Resize`, `RCV_OUT` and `APL_LMV`
  diagnostics.
- **ADF state machines.** `0x63919674` is `ADF_START`; `0x63919b90` and
  `0x6391a6ac` are the `ADF_STOP`/`ADF_ANALYZE` send/recv/retry/completion
  machines. A send/recv error is logged when the corresponding helper returns
  non-zero; `RECV COMP ERR`/`NG` require a non-zero completion status (with the
  `0xe007` status excluded on the analyze path).
- **HSPre/HSEnd.** `0x6391c678` logs the `Seq._HSPre` SND_DET START OFF debug
  line and the `FREE_ERR SSP_IMAGE` case; `0x6391ce38` logs the `Seq._HSEnd`
  STOP/ANALYZE OFF lines and the OSAL message-queue leak/free errors.
- **GolfSsp / wrapper.** `0x639208c0` also logs the `SA SSP`, `rcct_Acquire`,
  `rcct_Resize`, `RCV_OUT` and image-free errors. `0x6393b784` is the
  `GS_Apl_Wrapper` ALOCK_SHARE_ERR path for the APL input JPEG decode.

## Index corrections

- **`0x639208c0` starts in a literal pool.** Its first words are
  `0x0060b5f7`, `0x0060b4ef`, `0x0060b47f`; the word at `0x639208c8` is read by
  the `LDR` at `0x639208a8` in `0x6391ff90` (and resolves to the non-GOLFSHOT
  string `0x63f2bd2d`). Coherent code starts at `0x639208cc`, has no local
  prologue, and shares the `0x5b4` frame and the single epilogue at
  `0x63921e82` with `0x6391ff90`. The GOLFSHOT sites in the `0x639208c0` index
  range are real; the entry boundary is not.
- **False `string_ref` row.** The index records `0x63f2d644` at `0x6391a8ac`,
  but that instruction is `ldr.w r3,[r3,#0xac4]`, not a string load. The real
  `0x63f2d644` consumer is `0x639211a4` (in `0x639208c0`). The worker correctly
  omitted the false row.
- **Embedded literal pools.** The large bodies contain literal islands
  (`0x6391848c`, `0x63919162`, `0x63919aa0`, `0x6391a040`, `0x6391a562`,
  `0x63919648`, `0x63919b8c`, ...). A naive raw `BL` sweep over the whole range
  invents callees; callee lists here were decoded at instruction boundaries and
  match the index `call_edge` rows.

## Verification

- Four workers read disjoint function sets (3 + 3 + 3 + 4 = 13 functions,
  5 + 33 + 18 + 21 = 77 sites).
- Four independent read-only verifiers re-decoded every cited site from raw
  bytes (16-bit `LDR` and 32-bit `LDR.W` forms), recomputed the pool word and
  `ADD-PC` target, re-read each string text, decoded every `BL`/`BLX`/`B.W`
  callee at instruction boundaries, checked the function extents, and confirmed
  no tracked file was modified.
- Verifier corrections folded in: gate registers in `0x63919674`/`0x63919b90`
  are `[r5+0x44]/[r5+0x45]/[r5+0x3d]` (not `r7`); `0x63918018`'s r7/r8 register
  roles; the `[global+0xaae]=1` write at `0x6391a5d8`; the `0x6393b784`
  `JPEG_DEC` wording. None changes a site or a tag grade.
- Result: `GOLFSHOT` 64/64 indexed strings attributed; 0 cited site reverted.

## Limits

- Static analysis only. The bodies were read as instruction traces; no runtime
  replay was executed for this record. Object meanings beyond the loaded fields
  and logged formats are not claimed.
- The census iterates the index `function` rows. The `0x639208c0` boundary is
  corrected above; literal pools immediately after the studied bodies are data,
  not instructions.
- The state is `DECOMPILED`, not `SPEC_READY`: no linked replay was available in
  this checkout (the firmware kernel modules are absent).
