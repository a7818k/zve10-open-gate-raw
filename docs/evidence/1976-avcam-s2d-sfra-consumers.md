# E1976 - S2D `SFRA` consumers on `dd8f8d0c`

2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera,
USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`, 16,803,048 bytes, base
`0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`. Index
`loop/scratch/avcam-map/avcam_map.sqlite` (58,626 functions, 21,112 strings; image SHA and
function count in `meta`). capstone 5.0.7.

This record promotes shard `S2D_codecs_raw_aif` item `SFRA` from `LOCATED` to
`DECOMPILED`. The old note mixed E1836 (12 formats), E1842 and E2830 (the `SfrYc.cpp`
record builder on the older `90d515cf` image). This record reads every consumer body on
the `dd8f8d0c` image, where the 107 `[SFRA]` strings occupy
`0x63f76ade..0x63f78efe`.

## Census

- **107 strings** are tagged `SFRA` in the index.
- **126 verified string-load sites** in **50 indexed function extents**. Every site lies
  inside an indexed extent; unlike `SFRS` no load falls in the two bytes before a
  prologue.
- **107/107 strings are referenced.** There are no unreferenced `SFRA` strings in this
  build.
- Every load is the in-function `LDR Rd,[pc,#imm]` + high-register `ADD Rd,pc` idiom:
  the literal is `LDR` `0x4800|(Rd<<8)|imm8` at the site, the pool word `W` is at
  `((site+4)&~3)+imm8*4`, the paired `ADD` is `0x4400|...` with `Rm=PC(15)`, and
  `target = W + (add_va + 4)` (the PC operand is not rounded down).
- Every format pointer is passed as the `r0` format of the no-op sink `0x63c26e94`
  (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`), which discards its arguments and
  returns 0. 119 sites call it with a direct `BL`; the other 7 reach it through a tail
  `b.w` or a shared log block: `0x63a90e4e` and `0x63a90fd6` share `0x63a90fda`,
  `0x63a93b78`/`0x63a93b86` branch to the shared block `0x63a93b68`,
  `0x63a94d18`/`0x63a94dbc` use `b.w 0x63c26e94`, and `0x63a94e38`'s NULL path is
  `b.w 0x63c26e94` at `0x63a94e40`.
- Three indexed functions start four bytes after their real entry; the `SFRA` loads still
  fall inside the index extent. The real entries are `0x63a8c6a0` (index `0x63a8c6a8`),
  `0x63a93ae8` (index `0x63a93aec`) and `0x63a93b44` (index `0x63a93b4c`).

| family | sites | strings | functions |
| --- | ---: | ---: | ---: |
| AsyncMain / buffer pool / Dmm / close teardown | 38 | 36 | 10 |
| Rate control, option parser, allocators | 33 | 33 | 8 |
| RC + JPEG/LiveView sequence | 17 | 14 | 8 |
| SA notify / result / YC data | 23 | 21 | 11 |
| `stdYc2sfrYc_*` converters + SFR YC header | 15 | 15 | 13 |

Family counts overlap only where a string is shared (`0x63f77c24`, `0x63f77c4a`,
`0x63f781f0`, `0x63f78194`, `0x63f78b44`, `0x63f789f5`, `0x63f78c5e`, `0x63f78caf`,
`0x63f78d39`, `0x63f78d15`). The 50 function rows are listed per family below.

## Method

1. A whole-image scan read every 2-byte offset of the image and decoded the
   `0x4800`-class `LDR` literal and the `0x4400`-class `ADD Rd,PC` register form
   independently of the index `string_ref` rows. Pairing each `LDR` with the first
   same-`Rd` `ADD` within 32 bytes and resolving `W + (add+4)` gave 126 sites covering
   107/107 strings.
2. The index `string_ref` was audited separately: 71 `SFRA` rows in 35 functions cover 66
   strings; all 71 are `via=base` and match a genuine pair (the row's `site_va` is the
   `ADD`, two bytes after the `LDR`). The index misses 41 strings and 15 consumer
   functions. Its unrelated row `0x63a8d674 -> 0x63f76b85` at `0x63a8d6bc` is not an
   `SFRA` pair: the bytes are `ldr.w lr,[r1,#0x10]` and are excluded.
3. Six read-only workers read the 50 extents in five disjoint groups; a separate read-only
   verifier re-derived every pair from bytes, re-decoded each body, checked the true
   entries and challenged the behavioural claims. The verifiers found no refuted pair and
   corrected span/offset prose on five functions (recorded inline below). The uncovered
   `0x63a91ca8` was read and verified by the orchestrator.
4. No emulation was used. The grade is `DECOMPILED` (every consumer body read), not
   `SPEC_READY` (callees and branch paths were not replayed).

## Errata

- E2830 cites `0x63d838b2` as the `0xEE` NULL-fill helper. On `dd8f8d0c` the fill is
  `0x63d9530c` (`movs r3,#0; movs r2,#0xee; strb r2,[r0,r3]` loop); `0x63d838b2` is the
  middle of a 32-bit instruction (`ldrb.w r4,[r3,#0x28]` at `0x63d838b0`), not a
  function. The `0xEE` value itself is confirmed.
- E1967's `SFRa` (mixed-case tag) is a different item. Its `updateSaResult` copies
  `0x63a88758` and `0x63a84b64` are distinct from the two copies read here at
  `0x63a93ae8` and `0x63a976dc`; the field layout matches but the bytes differ.

## Consumer contracts

### AsyncMain, buffer pool, Dmm and close teardown (38 sites, 10 functions)

`0x63a8c6a0` (`DrvCallDmm::UtilityGetAddr`, index starts at the `push` `0x63a8c6a8`)
logs `[SFRA][ERROR] DrvCallDmm::UtilityGetAddr(handle=0x%04x)` on the `handle==0xffff`
path before returning 0. `0x63a90c38` is `ScalarInfraAsyncMain`: it dequeues messages,
reads the type at `[msg+4]` through `0x63d98ca8`, and compares it with 2; a type != 2
message runs a sequence of independent predicate calls (`0x63d95204`, `0x63d951f4`,
`0x63d950f0`, `0x63d950e0`, `0x63d95100`, `0x63d9526e`, `0x63d95254`, `0x63d95238`,
`0x63d9521e`, `0x63d952d8`, `0x63d952f2`, `0x63d952be`) that log the 20 `CMD`/`CMP`
strings and call the matching handler. The first four sites also call the real formatter
`0x63d96f14` before the sink. The unknown-message path logs
`[SFRA] ScalarInfraAsyncMain: Unknown Message(%d)!!!` with the counter at `[sp+0x14]`;
`0x63a9103a` is the format-string load, not the counter. `0x63a912b0` and `0x63a91ca8`
are close teardowns: both test `[ctx+0x10]`, clear it and call `0x63a94588`, log
`[SFRA][CMP] ***SET_PATH_CMP(CLOSE)***`, and `0x63a912b0` additionally frees
`[ctx+0xc]` through `0x63a9450c`; both finish with an indirect `[ctx]+0x20` call.
`0x63a915a8` (`freeReadyBufAll`) walks the ready list via `0x63d948ca`/`0x63d94894`,
logs `freeReadyBufAll: Free(handle=0x%04x)` or the `0xffff` FATAL, and frees with
`0x63d93900(handle,-1,-1)`. `0x63a9161c` (`getReadyBuf`) gets state 3, translates the
handle with the true entry `0x63a8c6a0`, logs `id/handle/addr`, and logs
`NO READY JPEG BUF` when empty. `0x63a9168c` (`dumpBufState`) logs a header and then 12
records of `0xc` bytes (id/stat/hdl/size/vfc). `0x63a91e0c` (`getWriteBuf`) is the
state-2 WRITE / state-1 EMPTY / state-3 READY allocator; it logs the three allocation
classes and the `0xffff` FATAL (line `0xeb`) and the all-states-exhausted error (line
`0xf6`). `0x63a91f28` (`freeWriteBuf`) logs the free or the line-`0x100` FATAL.
`0x63a91f94` releases a specific state-2 buffer and logs the line-`0x120`/`0x128`
fatals.

### Rate control, option parser and allocators (33 sites, 8 functions)

`0x63a916c4` parses the rate-control option block: `keyCode` at `opt+0x1c` is valid only
as `0x9c9c9c9c`, and the 18 `[RATECONTROL][OPTION]` rows report `keyCode`,
`en_iqscaleInit`, `iqscaleMax/Min`, the six `targetSize{Min,Max}{0,1,2}Nume` bytes and the
six signed `iqscale{Min,Max}{0,1,2}Diff` bytes, plus `retryCount`; it stores them at
`ctx+0x238..0x259`. `0x63a918c6` validates the instance id (line `0x3c`), clamps the size
limit to `[2,0x100]`, and polls resource `0x276`; exhaustion logs
`[SFRA][ERROR] MEMORY SHORTAGE!!!` at lines `0x65` and `0x6a`. `0x63a91b28` reads the
compress rate byte, stores it at `ctx+0x2b`, logs `set compressRate=%d` and submits a
command through `0x63a94948`. `0x63a9242c` is the quantizer feedback:
`target = (2*K*A)/compressRate` with `A=((u16[ctx+0x2c]+8)&~15)` (`0x63d94c20`),
`K=0x63a92004(ctx)`, and the divide `0x635d9e28`; it compares the encoded size against
`targetSize{Max,Min}{2,1,0}Nume*target>>7` and adds the matching signed diff, clamps the
half-step `qscale` byte at `ctx+0x1d4` to `sxth[ctx+0x244]`..`sxth[ctx+0x246]`, and logs
`size/tsize/minf/maxf/qscl`. `0x63a92560` handles the encode result (`status=[r5+8]`,
`size=[r5+0xc]`, `limit=[ctx+0x30]<<10`) and logs `SUCCEEDED`, `SKIP`,
`RETRY(...LIMIT SIZE OVER)`, `RETRY(...WORK SIZE OVER)` or `ERROR SKIP`. `0x63a92968`
(LiveView begin, line `0x3f`) and `0x63a932fc` (SA open, resource `0x272`, line
`0x8b`) validate the instance id and poll their resources. `0x63a93f00` is the SA-stage
flush: it acquires resource `0x273` (or `0x2de` when `ctx+0x3f0 > 0x400`), logs the
WARNING at line `0x136` after the first retry and the ERROR at line `0x13a` after 2500
attempts.

### RC and JPEG/LiveView sequence (17 sites, 8 functions)

`0x63a8d5e8` logs `[SFRA][RC][ERROR] rc result=0x%08x` only when the incoming result is
nonzero. `0x63a8d674` is the `DrvCallRc` setup/validation: it logs four
`[SFRA][RC] FATAL ERROR!! %s(%d)` rows (lines `0x783`, `0x78f`, `0x795`, `0x79f`), one
`[SFRA][RC] ERROR!! %s(%d)` (line `0x820`), then calls `rcrt_Resize` `0x63a13934` and
logs `rcrt result error:%x` on failure. `0x63a921c0` is the JPEG stage: a pending close
logs `SET_PATH_CMP(JPEG CLOSE)` before teardown. `0x63a92a20` (`fcmdSetJpeg`) logs
`handle NG` (line `0x73`, handle `0xffff`), `Enqueue` (line `0x7b`, sequence mismatch) and
`Old CMD Delete` (line `0x80`). `0x63a92bfc` restores or clears the saved path block and
logs `SET_PATH_CMP(CLOSE)`. `0x63a92cba` logs the
`Autoexec_jpeg_comp NG` message (line `0x11f`). `0x63a92d40` is `StageIdle::exec`:
`closeReq` logs and consumes `[ctx+0x10]` through `0x63a94588`; `openReq` logs and
consumes `[ctx+0xc]` through `0x63a9450c`. `0x63a92e7c` (`Autoexec_jpeg`) logs
`[SFRA]Addr=%x`, runs the DDL JPEG builder `0x63d7918c`, and logs the `ddl_jpeg err`
(line `0x77`) on failure.

### SA notify, result and YC data (23 sites, 11 functions)

`0x63a93690` logs `[NOTIFY] check SA Notify(mask/intfct/mbx)` on entry and then, on the
enabled path, posts the `0x2009/0x1200` notify command. `0x63a937c4`
(`errNotifySaResult`) logs `debugNotifyEnable=%d`, `notifyValue=0x%08x`,
`YC OUT DISABLED` and `[SA COMMAND] YC OUT DISABLED`; `notifyValue` is
`(ctx[0x3a0]<<16)|(ctx[0x3a1]<<8)|ctx[0x3a2]`. `0x63a93ae8` (true entry; index
`0x63a93aec`, real body `0x63a93ae8..0x63a93b3e`) logs the not-ready
`[SFR_ERR_NOTREADY] updateSaResult` when `[obj+0x200]==0xffff` and otherwise copies the
`0x4c`-byte entry `obj+0x1fc -> obj+0x248` before `0x63a93690`. `0x63a93b44` (true entry;
index `0x63a93b4c`, real body to `0x63a93c98`) is `replaceYcSdsYcData`: the four
`[SFRA][ERR] replaceYcSdsYcData:` rows correspond one-to-one to the `0xffff` checks on
`ctx+0x298`/`0x118`/`0x7c`/`0xc8`; on success it logs `Disp SA Ycin` or `Disp SA Ycout`
selected by `ctx+0x3f5`. `0x63a93c98` finalizes and logs `Free RC`/`Free SAYC`.
`0x63a93e88` and `0x63a94098` are two separate functions that both load the same
`SET_PATH_CMP(SA CLOSE)` string (`0x63f78b44`); each logs it only on its
`[ctx+0x10]!=0` close branch (the E1976 verifier corrected an earlier "close/open"
label). `0x63a94904` is the hex-dump helper (`dump %s`, `%02x %02x %02x %02x`).
`0x63a94b00`/`0x63a94bac` are the two `SendFcmdNotifyErr` variants; both log the three
error fields and then either post the `0x2009/0x1200` command or log
`Notify disabled (IDLE path)` when the mode is 1; variant B sends through `0x63a949b0`.
`0x63a976dc` is the indexed `updateSaResult`: it reads the lazy context through
`0x63a96eec`, computes the handle at `ctx+0x4c*index+0x55c`, logs the same not-ready
string, and copies the `0x4c`-byte entry `...0x558 -> ctx+0x7b8` before calling
`0x63a975e0` (the whole handle base comes from the accessor, not from `arg0`).

### `stdYc2sfrYc_*` converters and SFR YC header (15 sites, 13 functions)

`0x63a94c5c` (`getSeq`) and `0x63a94cb8` (`getCloseSeq`) select one of four singletons
through the base `0x645c1798` by testing `msg[+2]` against `0x8120` / `0x8110` and
`msg[+0xC]` against `1`, `0x30/0x31`, `0x20` or `0x42`, logging `Invalid Seq!!!` on no
match. The index extent `0x63a94cb8` (`0x128`) is a merged span: the real `getCloseSeq`
body ends at `0x63a94cf8` (`0x40`), and the extent also holds two real leaf entries not
indexed separately, `0x63a94d14` (copies `0x36` bytes) and `0x63a94db8` (copies 6
bytes), both logging the shared `stdYc2sfrYc_XXX( src=NULL )`. The named converters are
`IMAGE_OUT_CREATE_TIM` `0x63a94de0` (fill 8), `IMAGE_OUT_TRANS_TIM` `0x63a94e08`
(fill 8), the `IMAGE_OUT` composite `0x63a94e30` (NULL logs the generic `_XXX` string and
returns, non-NULL calls the two timers and copies `+0x10`), `SUBJECT_DATA` `0x63a94e60`
(fill `0x10`; the non-NULL copy is 13 bytes), `FACE_DATA` `0x63a94ea4` (fill `0x14`),
`FACE_INFO` `0x63a94ef8` (fill `0xE0`, eight `FACE_DATA` entries with src stride
`0x18`/dst stride `0x14`), `REC_CAM_PARAM` `0x63a94fac` (fill `0x64`),
`CAMERA_INFO` `0x63a95054` (fill `0x70`), `MOVIE_QUALIY_INFO` `0x63a95098` (fill
`0xC4`) and `FOCUS_INFO` `0x63a9520c` (fill `0x2B`). The sized NULL paths tail-call the
fill helper `0x63d9530c`, which writes `0xEE` bytes. `0x63a95270`
(`init_SFR_YC_COMMON_HEADER`) acquires block `0xE0B00` through `0x63a8c55c`, reads
sections `0,1,2,4,5,6,0x12` through `0x63d94ba6`, writes the header halfwords
`{2,0x80,8,0x318}`, zeroes `+0x48..+0x7F`, dispatches the converters into
`+0x80/+0xB8/+0xC0/+0xD4/+0x1B4/+0x224/+0x2E8`, stores `0xE1E3E5E7` at `+0x314`, and
logs `init_SFR_YC_COMMON_HEADER( header=NULL )` through `0x63c26e94`; it also references
`SfrYc.cpp` at `0x63f78ef4` through the trace facade `0x63a9440c`.

## Not established

- The bodies and retail effect of the formatter `0x63d96f14`, the structured diagnostic
  `0x63d96ee4`, the trace facade `0x63a9440c`, the fill helper `0x63d9530c`, the message
  senders `0x63a94948`/`0x63a949b0`, and the ARM copy routine `0x63ac7970`.
- The meaning of the `0x2009`/`0x1200`/`0x318`/`0xE1E3E5E7` record constants.
- Whether the `0x63a91ca8` close path's `0x63a94588(0, byte[ctx+0x27])` argument is a
  channel id or a state byte.
- The indirect `[ctx]+0x8/+0x14/+0x20` vtable targets; calls through computed registers
  are outside the method.
