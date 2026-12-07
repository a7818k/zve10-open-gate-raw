# E1979 - S2D `SFRS` consumers on `dd8f8d0c`

2026-11-29. Offline static analysis of the packaged ILCE-6400 2.00 updater.
No camera, USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`,
16,803,048 bytes, base `0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`.
Index `loop/scratch/avcam-map/avcam_map.sqlite` (58,626 functions, 21,112 strings;
image SHA and function count in `meta`). capstone 5.0.7.

This record promotes shard `S2D_codecs_raw_aif` item `SFRS` from `LOCATED` to
`DECOMPILED`. The old note was the single line `SFRS/DVENC movie HLE (E0715)`.
This record reads the consumer bodies on the `dd8f8d0c` image, where the 209
`[SFRS]` strings occupy `0x63f76bc3..0x63f7bf96`.

## Census

- **209 strings** are tagged `SFRS` in the index.
- **225 verified string-load sites** in **98 functions**: 222 sites inside the
  index function extents (95 functions) and 3 sites in the two bytes before the
  index prologue of three split-prologue functions (see below).
- **209/209 strings are referenced.** There are no unreferenced `SFRS` strings
  in this build.
- Every load is the in-function `LDR Rd,[pc,#imm]` + 16-bit `ADD Rd,pc` idiom:
  the pool word `W` at `((ldr_va+4)&~3)+disp` and the later `ADD` give
  `target = W + (add_va + 4)`. The `ADD` PC operand is `add_va + 4` without
  clearing the low two bits.
- Every format pointer is consumed by the no-op logger `0x63c26e94`
  (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`), which discards its
  arguments and returns 0. 209 sites call it directly within the next 12
  instructions; 13 sites branch to a shared tail block that calls it.
- Subsystem split (a function can log in more than one family, so function
  counts overlap):

| family | sites | strings | functions |
| --- | ---: | ---: | ---: |
| SUPERSTABLE | 34 | 34 | 8 |
| misc | 30 | 25 | 25 |
| PIN/Async | 29 | 21 | 17 |
| AudioManager | 25 | 25 | 11 |
| MOTIONSHOT | 24 | 24 | 11 |
| PathCmd | 21 | 21 | 19 |
| EFFECTMOVIEREC | 21 | 19 | 6 |
| UPM/DFS | 13 | 13 | 5 |
| FuncCmdJpeg | 9 | 9 | 4 |
| FuncCmdLiveView | 9 | 9 | 4 |
| SA_CALC | 6 | 6 | 2 |
| RC/mapper | 3 | 2 | 2 |
| AudioSequence | 1 | 1 | 1 |

## Method

1. A whole-image scan disassembled all 58,626 indexed function extents with
   capstone 5.0.7 and matched every `LDR Rd,[pc,#imm]`/`ADD Rd,pc` pair against
   the 209 `SFRS` VAs. This is independent of the index `string_ref` rows and
   finds 222 sites (206 strings) in 95 functions.
2. Because the index sometimes starts a split-prologue function at the `push`
   two bytes after the real entry, a second scan tested the two bytes before
   every indexed function. It found exactly 3 further `SFRS` loads:
   `0x63a8eacc` -> `0x63f76fd7`, `0x63a8f024` -> `0x63f7720b`,
   `0x63a95fdc` -> `0x63f7986d`. These complete the census to 209/209.
3. Six read-only workers read the 95 extents in six disjoint groups; each row
   was re-disassembled by a separate read-only verifier, which recomputed the
   pool word, the `ADD` target and the text, and checked the prose against the
   bytes. The verifiers corrected prose on 36 points; no string pair, function
   size or census row was refuted. The three entry-2 functions were read and
   verified separately by the orchestrator.
4. No emulation was used. The grade is `DECOMPILED` (every consumer body read),
   not `SPEC_READY` (callees and branch paths were not replayed).

## Consumer contracts

### UPM/DFS state machine (13 strings, 5 functions)

`0x63a8de14` is the `[SFRS][DRV_CALL_UPM]` initialiser: it calls `0x63a9cb24`,
dispatches vtable slot `+0x34`, then `0x63a8dde0`, and logs `Init`, `Init OK`,
`INIT ERR! DFS_ok()= %x` or `ERR! DfsState = %x` depending on the two results;
its only index caller is `0x63d97f06`. `0x63a8deae` and `0x63a8def6` are the
DFS state checks and transitions (`already DFS_OK`, `DFS_ok()`,
`DFS_ng()->FULL_CLOCK`, `DFS_ng()->FULL_TRANS(wait UPM MSG)`, `DFS_ng()->RETRY`,
`already FULL_CLOCK`, `now FULL_TRANS(wait UPM MSG)`). `0x63a8dfb2` reports
`request = %x, currentState = %x`; `0x63aa01f4` logs
`UPM Msg:DFS_FULL_CLOCK`.

### FuncCmdJpeg and FuncCmdLiveView (9 + 9 strings, 8 functions)

`0x63a8eba2`, `0x63a8ecb6` and `0x63a8edf2` log the JPEG command states
(`FcmdJpegOff INIT`/`END_TRANS_WAIT`, `FcmdJpegOn INIT`/`BEGIN_TRANS_WAIT`,
`NowVfc=%d, lastSendTime=%d`, `LIVEVIEW executing error!!`,
`Multi issue error!!`, `makeJpegOnOff(%#x)`, `PATH status error!! (%#x)`).
`0x63a8f0e6`, `0x63a8f1aa` and `0x63a8f26e` are the LiveView mirror
(`FcmdLiveViewOff/On`, `JPEG executing error!!`, `liveViewOnOff(%#x)`).
`0x63a8eace` (`ScalarInfraFuncCmdJpeg::SendComp`, true entry `0x63a8eacc`) and
`0x63a8f026` (`ScalarInfraFuncCmdLiveView::SendComp`, true entry `0x63a8f024`)
log `SendComp err(%#x)` and then build a completion record on an `0x19c`-byte
frame with halfwords `0x2009`, `0x1100` and `0x14` (JPEG) or `0x10` (LiveView)
and dispatch through the command object's vtable. `0x63a90a84` and `0x63a90b70`
log the `FuncCmdJpegMsg`/`FuncCmdLiveViewMsg` `makeJpegOnOff`/`liveViewOnOff`
message handlers.

### Path command / SET_PATH (21 strings, 19 functions)

`0x63a8fa6c` (`SendOpenPathCmdToAsyncTask`) and `0x63a8fbec`
(`SendClosePathCmdToAsyncTask`) log the async path commands and
`msg->GetMsgLength()`; `0x63a9483c` logs `SendPathCmdToAsyncTask msgId(%#x)
cmdId(%#x)`. `0x63a8fc96`, `0x63a8fd2a`, `0x63a8fe82`, `0x63a8ff72`,
`0x63a90062`, `0x63a900ea`, `0x63a90172` and `0x63a901fa` log the
`ScalarInfraPathCmdSetPath::TransPath*` `msg->GetStatus()=0x%08x` states.
`0x63a902f8` logs `SendComp() err=0x%08x` and `SET_PATH_CMP(0x%02x)`;
`0x63a903b6` logs `SET_PATH(0x%02x)` and `PATH_STATUS_ERR`; `0x63a904f0` logs
`ScalarInfraPathCmdSetPath %x %x` / `%x %x %x`. `0x63a91d80` logs
`ScalarInfraSequenceJpegStageIdle openReq`/`closeReq`; `0x63a8f6dc` logs
`FUNCCMD_SETRECSTATE 0x%x`; `0x63a8f5c0` logs the
`FUNC_CMD_SET_MOTIONSHOTVIDEO_PARAM_PARAMETER_ERROR`.

### ScalarInfraAudioManager and AudioSequence (25 + 1 strings, 12 functions)

`0x63a95782` (`ExecSaOpenInit`) logs the seven open failures
(`encoderBootParamOpen`, `encoderProgramParamOpen`, `controlInfoOpen`,
`aaugiBufferOpen`, `esBufferOpen`, `zoomNrBootParamOpen`,
`zoomNrProgramParamOpen`) and the open entry/exit markers. `0x63a9595a`
(`CheckCommonBuffer`) logs the `esBufferSize`/`aaugiBufferSize` overflows;
`0x63a959c4` dumps the boot/program/control/aaugi/es/zoom-NR addresses;
`0x63a95a44` logs `SetAudioSharedMemParam`; `0x63a95ad4` logs
`SetSaCodecOpenParam`. `0x63a95b1c`, `0x63a95db0`, `0x63a95e94`, `0x63a95f34`
and `0x63a95f7c` log the zoom-NR/open/confirm/finalize/close waits;
`0x63a95b88` is the main `ExecSaOpenInit` (10 logs, including the
`SFR_FUNCTION_CODE_INVALID` and common-buffer failures); `0x63a96056` and
`0x63a960f6` are the `Finalize` and `Initialize` dispatchers; `0x63a956f4` and
`0x63a95728` log the codec close/open callbacks. `0x63a95fde`
(`SendErrComp`, true entry `0x63a95fdc`) logs `err=%#x` and sends an error
completion (`0x63d96f14` with `r0=0x19`, `r1=0x2d1`). `0x63a96504`
(`ScalarInfraAudioSequenceStageAudio::Execute`) logs the non-regular
`PATH_STATUS` case.

### EFFECTMOVIEREC (21 sites, 19 strings, 6 functions)

`0x63a97124` logs `EXEC_POST nowVfc`; `0x63a972de` logs `EXEC_SA nowVfc`, the
`EFFECT_MOVIE_REC_SAOUT_BUFFER_ALLOC_FAILED` report and `EXEC_SA_SA_BUSY`;
`0x63a97756` logs `EXEC_VFX currentCanvasHandle/nowVfc` and
`ERR Alloc Open err:0x%x line:%x`; `0x63a97a9e` logs `CONFIG_FULL!`;
`0x63a97bbc` logs the manager acquire/mbox-open states and
`SET_PATH_EFFECTMOVIEREC_Initialize_COMP`; `0x63a97efc` logs the SRC/VFX
release states and `FINALIZE_COMP`; `0x63a981d8` logs
`SEND_MSG_TO_EXECUTER`; `0x63a982ce` logs `ExecSRC canvas`, the open/alloc
failures and `EXEC_SRC_SRC_KICK_FAILED`.

### MOTIONSHOTVIDEO (24 strings, 11 functions)

`0x63a9853e` logs the work-buffer allocation failure; `0x63a986e6` logs the
`Finalize`/free-close states; `0x63a98b44` logs
`MOTIONSHOTVIDEO_BUFFER_FREE_FAILED`; `0x63a98c38` logs
`EXEC_WAIT_SA_COMP_WAIT`; `0x63a98ccc` logs the RC-out allocation failure;
`0x63a98d5e` logs the RC set-param/bottom/kick and `RC_OUT_BUFFER_FULL`;
`0x63a98fc8` and `0x63a99072` log the SRC out allocation and SRC set-param/kick;
`0x63a991c4` logs the SA-out/param allocations and MMU open;
`0x63a99372` logs `SET_SA_PARAM_FAILED`; `0x63a994cc` and `0x63a99536` log
`MultiplexTriggerExecuterActivate`/`Close`.

### SUPERSTABLEMOVIE (34 strings, 8 functions)

`0x63a9964c` and `0x63a996f4` log the mailbox set/get drive failures;
`0x63a99812` is the 14-log `Initialize` sequence (`SaOpen`, `Acquire`,
`SaSetBandWidth`, `SaCalcStart`, `WaitReadyState`, `Initialize_COMP`);
`0x63a99ed6` is the 8-log `Finalize` sequence (mailbox, `SaClose`, RC/VFX/RC-out
IIB releases, `Finalize_COMP`); `0x63a9a5f4` logs `RECORDSIZE`; `0x63a9a706`
and `0x63a9a93c` log the RC/VFX kick failures; `0x63a9aac6` logs the
RC-input/VFX-output allocation, share, PIN-send and free failures.

### PIN/Async, SA_CALC and RC/mapper (29 + 6 + 3 sites)

`0x63a9d4c0` and `0x63a9d720` log the `SystemCmdAsyncClosePathComp`/
`OpenPathComp` trigger states; `0x63a9d592` and `0x63a9d660` log the `SETPIN`
and `GETPIN` debug traces. `0x63a9e27a`, `0x63a9e368`, `0x63a9e39a`,
`0x63a9ea96`, `0x63a9ecbe`, `0x63a9f286`, `0x63a9f522`, `0x63a9fb4a` and
`0x63a9ed4a` are the `[SFRS][PINSEND]`/`[SFRS][ERROR][PINSEND]` file/line
reporters; `0x63a9e5f6` logs the `RecPin`/`EEPin` counters.
`0x63a9f9e2` and `0x63a9fa70` log the `AudioPinFree`/`AudioPinSend` handles;
`0x63a963f8` logs the `CheckAudioBuffer` record checks; `0x63a9fe4a` and
`0x63a9fed2` log the `SA_CALC_CMP`/`SA_ERR`/`SA_ACK`/`SA_OPEN_CMP`/
`SA_CLOSE_CMP` messages. `0x63a8cbd0` and `0x63a8cc48` log
`RC_CALLBACK result:0x%x` and `ERR at CtSetAicParam`; the `RC_CALLBACK` tail
of `0x63a8cbd0` is a separate tail block that logs the callback result.

## Split-prologue functions

Three `SFRS` loads sit at the real entry, two bytes before the index `push`:

| function (index VA) | true entry | ldr | add | pool | word | string |
| --- | --- | --- | --- | --- | --- | --- |
| 0x63a8eace | 0x63a8eacc | 0x63a8eacc | 0x63a8ead6 | 0x63a8eb98 | 0x004e84fd | 0x63f76fd7 |
| 0x63a8f026 | 0x63a8f024 | 0x63a8f024 | 0x63a8f02e | 0x63a8f0dc | 0x004e81d9 | 0x63f7720b |
| 0x63a95fde | 0x63a95fdc | 0x63a95fdc | 0x63a95fe8 | 0x63a96050 | 0x004e3881 | 0x63f7986d |

The last one explains a concrete index defect: the indexed `0x63a95f7c`
extent is 98 bytes and ends at `0x63a95fde`, overlapping the true entry
`0x63a95fdc`; the `literal_ref` row `0x004e3881` therefore appears under
`0x63a95f7c` even though it belongs to `0x63a95fde`.

## Index audit

- The index has **106 `SFRS` `string_ref` rows** in 62 functions, covering 102
  strings. 104 rows (`via=base`) correspond to a genuine pair in the cited
  function.
- The two `via=direct` rows `0x63aa1424` and `0x63aa14a4` -> string
  `0x63f76e12` (`[SFRS][DFS] DFS_ng()->RETRY`) are not format consumers: both
  load the interior pointer `0x63f76e29` (`"ETRY"`) and pass it with length 4
  to `0x63ac7970` / `0x63aca81c`. The real `0x63f76e12` consumer is
  `0x63a8def6`.
- The index therefore misses 107 of the 209 strings and 36 of the 98 consumer
  functions. It records a reference per function/string, not the complete set
  of load sites; the whole-image scan is authoritative here.

## String table (all 209)

`entry-2` marks a load at the true entry two bytes before the index prologue.

| string | text | consumer | ldr | add | sites |
| --- | --- | --- | --- | --- | ---: |
| 0x63f76bc3 | `[SFRS]RC_CALLBACK result:0x%x` | 0x63a8cbd0 | 0x63a8cc3a | 0x63a8cc3c | 1 |
| 0x63f76be1 | `[SFRS][ERR]ERR at CtSetAicParam` | 0x63a8cc48 | 0x63a8cc88 | 0x63a8cc8a | 2 |
| 0x63f76d06 | `[SFRS][DRV_CALL_UPM] Init ` | 0x63a8de14 | 0x63a8de26 | 0x63a8de28 | 1 |
| 0x63f76d21 | `[SFRS][DRV_CALL_UPM] Init OK` | 0x63a8de14 | 0x63a8de36 | 0x63a8de38 | 1 |
| 0x63f76d3e | `[SFRS][DRV_CALL_UPM] INIT ERR! DFS_ok()= %x` | 0x63a8de14 | 0x63a8de5e | 0x63a8de62 | 1 |
| 0x63f76d6a | `[SFRS][DRV_CALL_UPM] ERR! DfsState = %x` | 0x63a8de14 | 0x63a8de7a | 0x63a8de7e | 1 |
| 0x63f76d92 | `[SFRS][DFS] already DFS_OK` | 0x63a8deae | 0x63a8dec2 | 0x63a8dec4 | 1 |
| 0x63f76dad | `[SFRS][DFS] DFS_ok()` | 0x63a8deae | 0x63a8decc | 0x63a8dece | 1 |
| 0x63f76dc2 | `[SFRS][DFS] DFS_ng()->FULL_CLOCK` | 0x63a8def6 | 0x63a8df38 | 0x63a8df3a | 1 |
| 0x63f76de3 | `[SFRS][DFS] DFS_ng()->FULL_TRANS(wait UPM MSG)` | 0x63a8def6 | 0x63a8df4e | 0x63a8df50 | 1 |
| 0x63f76e12 | `[SFRS][DFS] DFS_ng()->RETRY` | 0x63a8def6 | 0x63a8df62 | 0x63a8df64 | 1 |
| 0x63f76e2e | `[SFRS][DFS] already FULL_CLOCK` | 0x63a8def6 | 0x63a8df6e | 0x63a8df70 | 1 |
| 0x63f76e4d | `[SFRS][DFS] now FULL_TRANS(wait UPM MSG)` | 0x63a8def6 | 0x63a8df7a | 0x63a8df7c | 1 |
| 0x63f76e76 | `[SFRS][DRV_CALL_UPM] ERR! request = %x, currentState = %x` | 0x63a8dfb2 | 0x63a8dfd8 | 0x63a8dfdc | 1 |
| 0x63f76fd7 | `[SFRS][ERR] ScalarInfraFuncCmdJpeg::SendComp err(%#x)` | 0x63a8eace entry-2 | 0x63a8eacc | 0x63a8ead6 | 1 |
| 0x63f7700d | `[SFRS][INFO] ScalarInfraFuncCmdJpeg::FcmdJpegOff INIT` | 0x63a8eba2 | 0x63a8ebd2 | 0x63a8ebd6 | 1 |
| 0x63f77043 | `[SFRS][INFO] ScalarInfraFuncCmdJpeg::FcmdJpegOff END_TRANS_WAIT` | 0x63a8eba2 | 0x63a8ec44 | 0x63a8ec48 | 1 |
| 0x63f77083 | `[SFRS][INFO] ScalarInfraFuncCmdJpeg::FcmdJpegOn INIT` | 0x63a8ecb6 | 0x63a8ece6 | 0x63a8ecea | 1 |
| 0x63f770b8 | `[SFRS][DEBUG] NowVfc=%d, lastSendTime=%d` | 0x63a8ecb6 | 0x63a8ed20 | 0x63a8ed22 | 4 |
| 0x63f770e1 | `[SFRS][INFO] ScalarInfraFuncCmdJpeg::FcmdJpegOn BEGIN_TRANS_WAIT` | 0x63a8ecb6 | 0x63a8ed84 | 0x63a8ed88 | 1 |
| 0x63f77122 | `[SFRS][ERR] ScalarInfraFuncCmdJpeg LIVEVIEW executing error!!` | 0x63a8edf2 | 0x63a8ee30 | 0x63a8ee34 | 1 |
| 0x63f77160 | `[SFRS][ERR] ScalarInfraFuncCmdJpeg Multi issue error!! ` | 0x63a8edf2 | 0x63a8eeb8 | 0x63a8eeba | 1 |
| 0x63f77198 | `[SFRS][ERR] ScalarInfraFuncCmdJpeg makeJpegOnOff(%#x)` | 0x63a8edf2 | 0x63a8ef2a | 0x63a8ef30 | 1 |
| 0x63f771ce | `[SFRS][ERR] ScalarInfraFuncCmdJpeg PATH status error!! (%#x)` | 0x63a8edf2 | 0x63a8ef9c | 0x63a8ef9e | 1 |
| 0x63f7720b | `[SFRS][ERR] ScalarInfraFuncCmdLiveView::SendComp err(%#x)` | 0x63a8f026 entry-2 | 0x63a8f024 | 0x63a8f02e | 1 |
| 0x63f77245 | `[SFRS][INFO] ScalarInfraFuncCmdLiveView::FcmdLiveViewOff INIT` | 0x63a8f0e6 | 0x63a8f116 | 0x63a8f11a | 1 |
| 0x63f77283 | `[SFRS][INFO] ScalarInfraFuncCmdLiveView::FcmdLiveViewOff END_TRANS_WAIT` | 0x63a8f0e6 | 0x63a8f142 | 0x63a8f146 | 1 |
| 0x63f772cb | `[SFRS][INFO] ScalarInfraFuncCmdLiveView::FcmdLiveViewOn INIT` | 0x63a8f1aa | 0x63a8f1da | 0x63a8f1de | 1 |
| 0x63f77308 | `[SFRS][INFO] ScalarInfraFuncCmdLiveView::FcmdLiveViewOn BEGIN_TRANS_WAIT` | 0x63a8f1aa | 0x63a8f206 | 0x63a8f20a | 1 |
| 0x63f77351 | `[SFRS][ERR] ScalarInfraFuncCmdLiveView JPEG executing error!!` | 0x63a8f26e | 0x63a8f2ac | 0x63a8f2b0 | 1 |
| 0x63f7738f | `[SFRS][ERR] ScalarInfraFuncCmdLiveView Multi issue error!! ` | 0x63a8f26e | 0x63a8f334 | 0x63a8f336 | 1 |
| 0x63f773cb | `[SFRS][ERR] ScalarInfraFuncCmdLiveView liveViewOnOff(%#x)` | 0x63a8f26e | 0x63a8f3a6 | 0x63a8f3aa | 1 |
| 0x63f77405 | `[SFRS][ERR] ScalarInfraFuncCmdLiveView PATH status error!! (%#x)` | 0x63a8f26e | 0x63a8f414 | 0x63a8f416 | 1 |
| 0x63f77446 | `[SFRS][ERR] ***FUNC_CMD_SET_MOTIONSHOTVIDEO_PARAM_PARAMETER_ERROR` | 0x63a8f5c0 | 0x63a8f602 | 0x63a8f606 | 1 |
| 0x63f77488 | `[SFRS][FUNC]********************FUNCCMD_SETRECSTATE 0x%x********************` | 0x63a8f6dc | 0x63a8f76c | 0x63a8f770 | 1 |
| 0x63f774d5 | `[SFRS] SendOpenPathCmdToAsyncTask` | 0x63a8fa6c | 0x63a8fa70 | 0x63a8fa74 | 1 |
| 0x63f774f7 | `[SFRS] msg->GetMsgLength() = %d` | 0x63a8fa6c | 0x63a8fa94 | 0x63a8fa98 | 2 |
| 0x63f77517 | `[SFRS]  Notify replyId=0x%08x` | 0x63a8fa6c | 0x63a8fae4 | 0x63a8fae6 | 1 |
| 0x63f77535 | `[SFRS] SendClosePathCmdToAsyncTask` | 0x63a8fbec | 0x63a8fbf0 | 0x63a8fbf6 | 1 |
| 0x63f77558 | `[SFRS] ScalarInfraPathCmdSetPath::TransPathIdle() msg->GetStatus()=0x%08x` | 0x63a8fc96 | 0x63a8fca4 | 0x63a8fca6 | 1 |
| 0x63f775a2 | `[SFRS] ScalarInfraPathCmdSetPath::TransPathJpeg() msg->GetStatus()=0x%08x` | 0x63a8fd2a | 0x63a8fd38 | 0x63a8fd3a | 1 |
| 0x63f775ec | `[SFRS] ScalarInfraPathCmdSetPath::TransPathSaThrough() msg->GetStatus()=0x%08x` | 0x63a8fe82 | 0x63a8fe90 | 0x63a8fe92 | 1 |
| 0x63f7763b | `[SFRS] ScalarInfraPathCmdSetPath::TransPathSaProc() msg->GetStatus()=0x%08x` | 0x63a8ff72 | 0x63a8ff80 | 0x63a8ff82 | 1 |
| 0x63f77687 | `[SFRS] ScalarInfraPathCmdSetPath::TransPathMotionShotVideo() msg->GetStatus()=0x%08x` | 0x63a90062 | 0x63a90070 | 0x63a90072 | 1 |
| 0x63f776dc | `[SFRS] ScalarInfraPathCmdSetPath::TransPathSuperStableMovie() msg->GetStatus()=0x%08x` | 0x63a900ea | 0x63a900f8 | 0x63a900fa | 1 |
| 0x63f77732 | `[SFRS] ScalarInfraPathCmdSetPath::TransPathLiveView() msg->GetStatus()=0x%08x` | 0x63a90172 | 0x63a90180 | 0x63a90182 | 1 |
| 0x63f77780 | `[SFRS] ScalarInfraPathCmdSetPath::TransPathEffectMovieRec() msg->GetStatus()=0x%08x` | 0x63a901fa | 0x63a90208 | 0x63a9020a | 1 |
| 0x63f777d4 | `[SFRS] ScalarInfraPathCmdSetPath::SendComp() err=0x%08x` | 0x63a902f8 | 0x63a9030a | 0x63a9030c | 1 |
| 0x63f7780c | `[SFRS][CMP] ***SET_PATH_CMP(0x%02x)***` | 0x63a902f8 | 0x63a90312 | 0x63a90316 | 1 |
| 0x63f77833 | `[SFRS][CMD] ***SET_PATH(0x%02x)***` | 0x63a903b6 | 0x63a903d4 | 0x63a903d6 | 1 |
| 0x63f77856 | `[SFRS] PATH_STATUS_ERR` | 0x63a903b6 | 0x63a903f8 | 0x63a903fa | 1 |
| 0x63f7786d | `[SFRS][ERR] ScalarInfraPathCmdSetPath %x %x` | 0x63a904f0 | 0x63a90554 | 0x63a90556 | 1 |
| 0x63f77899 | `[SFRS][ERR] ScalarInfraPathCmdSetPath %x %x %x` | 0x63a904f0 | 0x63a90582 | 0x63a90584 | 1 |
| 0x63f778ee | `[SFRS][INFO] ***FuncCmdJpegMsg, makeJpegOnOff(%#x)` | 0x63a90a84 | 0x63a90ae4 | 0x63a90aee | 1 |
| 0x63f77921 | `[SFRS][INFO] ***FuncCmdLiveViewMsg, liveViewOnOff(%#x)` | 0x63a90b70 | 0x63a90b82 | 0x63a90b90 | 1 |
| 0x63f78278 | `[SFRS][ERR] ScalarInfraSequenceJpegStageIdle closeReq` | 0x63a91d80 | 0x63a91d98 | 0x63a91d9a | 1 |
| 0x63f782ae | `[SFRS][ERR] ScalarInfraSequenceJpegStageIdle openReq` | 0x63a91d80 | 0x63a91dc8 | 0x63a91dca | 1 |
| 0x63f78bf5 | `[SFRS] SendPathCmdToAsyncTask msgId(%#x) cmdId(%#x)` | 0x63a9483c | 0x63a94842 | 0x63a9484a | 1 |
| 0x63f78f2e | `[SFRS] ScalarInfraAudioManager::SaCodecCloseCallback uniqueId(%#x)` | 0x63a956f4 | 0x63a956f8 | 0x63a95700 | 1 |
| 0x63f78f71 | `[SFRS] ScalarInfraAudioManager::SaCodecOpenCallback uniqueId(%#x)` | 0x63a95728 | 0x63a9572c | 0x63a95734 | 1 |
| 0x63f78fb3 | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit encoderBootParamOpen ERROR!!(%#x) handle(%#x)` | 0x63a95782 | 0x63a957b0 | 0x63a957b6 | 1 |
| 0x63f79010 | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit encoderProgramParamOpen ERROR!!(%#x) handle(%#x)` | 0x63a95782 | 0x63a957ea | 0x63a957f0 | 1 |
| 0x63f79070 | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit controlInfoOpen ERROR!!(%#x) handle(%#x)` | 0x63a95782 | 0x63a95828 | 0x63a9582e | 1 |
| 0x63f790c8 | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit aaugiBufferOpen ERROR!!(%#x) handle(%#x)` | 0x63a95782 | 0x63a95862 | 0x63a95868 | 1 |
| 0x63f79120 | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit esBufferOpen ERROR!!(%#x) handle(%#x)` | 0x63a95782 | 0x63a9589c | 0x63a958a2 | 1 |
| 0x63f79175 | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit zoomNrBootParamOpen ERROR!!(%#x) handle(%#x) zoomNr(%#x)` | 0x63a95782 | 0x63a958e0 | 0x63a958ea | 1 |
| 0x63f791dd | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit zoomNrProgramParamOpen ERROR!!(%#x) handle(%#x)` | 0x63a95782 | 0x63a95924 | 0x63a9592c | 1 |
| 0x63f7923c | `[SFRS] CheckCommonBuffer esBufferSize OVER!!!(%#x)` | 0x63a9595a | 0x63a95980 | 0x63a95984 | 1 |
| 0x63f7926f | `[SFRS] CheckCommonBuffer aaugiBufferSize OVER!!!(%#x)` | 0x63a9595a | 0x63a959a8 | 0x63a959ac | 1 |
| 0x63f792a5 | `[SFRS] BootParamAddr(%#x) ProgramParamAddr(%#x) controlInfoAddr(%#x) aaugiBufferAddr(%#x)` | 0x63a959c4 | 0x63a95a1e | 0x63a95a22 | 1 |
| 0x63f792ff | `[SFRS] esBuffeAddr(%#x) zoomNrBootParamAddr(%#x) zoomNrProgramParamAddr(%#x)` | 0x63a959c4 | 0x63a95a2c | 0x63a95a30 | 1 |
| 0x63f7934c | `[SFRS] SetAudioSharedMemParam esAddr(%#x) esSize(%#x) aaugiAddr(%#x) aaugiSize(%#x) programSize(%#x)` | 0x63a95a44 | 0x63a95abc | 0x63a95ac2 | 1 |
| 0x63f793b1 | `[SFRS] SetSaCodecOpenParam functionCode(%#x) zmaCfgInfo(%#x) extCfgInfo(%#x) mbx0(%#x)` | 0x63a95ad4 | 0x63a95b02 | 0x63a95b06 | 1 |
| 0x63f79408 | `[SFRS] ScalarInfraAudioManager::ExecSaZoomNrOpenWait uniqueId(%#x)` | 0x63a95b1c | 0x63a95b38 | 0x63a95b3e | 1 |
| 0x63f7944b | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit` | 0x63a95b88 | 0x63a95ba4 | 0x63a95baa | 1 |
| 0x63f7947a | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit encoderFunctionCode(%#x) zoomNrFunctionCode(%#x)` | 0x63a95b88 | 0x63a95bc4 | 0x63a95bca | 1 |
| 0x63f794da | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit SFR_FUNCTION_CODE_INVALID!! sapd(%#x)` | 0x63a95b88 | 0x63a95be0 | 0x63a95be4 | 1 |
| 0x63f7952f | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit OpenCommonBuffer ERROR!!(%#x)` | 0x63a95b88 | 0x63a95c0a | 0x63a95c0c | 1 |
| 0x63f7957c | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit CheckCommonBuffer ERROR!!(%#x)` | 0x63a95b88 | 0x63a95c32 | 0x63a95c34 | 1 |
| 0x63f795ca | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit aaugiBufferSize ERROR!! size(%d)` | 0x63a95b88 | 0x63a95c70 | 0x63a95c74 | 1 |
| 0x63f7961a | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit audioSharedMemOpen ERROR!!(%#x)` | 0x63a95b88 | 0x63a95c96 | 0x63a95c98 | 1 |
| 0x63f79669 | `[SFRS] audioSharedMem Init addr(%#x) size(%#x)` | 0x63a95b88 | 0x63a95cb8 | 0x63a95cc2 | 1 |
| 0x63f79698 | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit ZoomNR Open` | 0x63a95b88 | 0x63a95ce6 | 0x63a95ce8 | 1 |
| 0x63f796d3 | `[SFRS] ScalarInfraAudioManager::ExecSaOpenInit Encode Open` | 0x63a95b88 | 0x63a95d16 | 0x63a95d18 | 1 |
| 0x63f7970e | `[SFRS] ScalarInfraAudioManager::ExecSaEncodeOpenWait uniqueId(%#x)` | 0x63a95db0 | 0x63a95dca | 0x63a95dd0 | 1 |
| 0x63f79751 | `[SFRS] ScalarInfraAudioManager::ExecSaEncodeOpenConfirmWait SFR_SA_LOAD_COMPLETE` | 0x63a95e94 | 0x63a95eb4 | 0x63a95eb6 | 1 |
| 0x63f797a2 | `[SFRS] *****SET_PATH_AUDIO Initialize [end]*****` | 0x63a95e94 | 0x63a95ece | 0x63a95ed4 | 1 |
| 0x63f797d3 | `[SFRS] SFR_SA_ENCODE_OPEN_CONFIRM_RETRY` | 0x63a95e94 | 0x63a95f02 | 0x63a95f04 | 1 |
| 0x63f797fb | `[SFRS] *****SET_PATH_AUDIO Finalize [end]*****` | 0x63a95f34 | 0x63a95f6e | 0x63a95f70 | 1 |
| 0x63f7982a | `[SFRS] ScalarInfraAudioManager::ExecSaEncodeCloseWait ZoomNR Close` | 0x63a95f7c | 0x63a95f92 | 0x63a95f94 | 1 |
| 0x63f7986d | `[SFRS] ScalarInfraAudioManager::SendErrComp err=%#x` | 0x63a95fde entry-2 | 0x63a95fdc | 0x63a95fe8 | 1 |
| 0x63f798a1 | `[SFRS] *****SET_PATH_AUDIO Finalize [start]*****` | 0x63a96056 | 0x63a96072 | 0x63a96074 | 1 |
| 0x63f798d2 | `[SFRS] ScalarInfraAudioManager::Finalize CASE ERROR!!` | 0x63a96056 | 0x63a960d4 | 0x63a960d6 | 1 |
| 0x63f79908 | `[SFRS] *****SET_PATH_AUDIO Initialize [start]*****` | 0x63a960f6 | 0x63a96114 | 0x63a96116 | 1 |
| 0x63f7993b | `[SFRS] ScalarInfraAudioManager::Initialize CASE ERROR!!` | 0x63a960f6 | 0x63a96182 | 0x63a96184 | 1 |
| 0x63f79a93 | `[SFRS][PIN] CheckAudioBuffer ERROR!! ch[%#x:%#x] format[%#x:%#x] mute[%#x:%#x]` | 0x63a963f8 | 0x63a9644c | 0x63a9644e | 1 |
| 0x63f79ae2 | `[SFRS][PIN] CheckAudioBuffer ERROR!! buffAdr[%#x:%#x] buffSize[%#x:%#x]` | 0x63a963f8 | 0x63a96480 | 0x63a96486 | 1 |
| 0x63f79b2a | `[SFRS][PIN] CheckAudioBuffer ERROR!! dataAdr[%#x] buffAdr[%#x]` | 0x63a963f8 | 0x63a964ba | 0x63a964be | 1 |
| 0x63f79b69 | `[SFRS][PIN] CheckAudioBuffer ERROR!! dataAdr[%#x] dataEndAdr[%#x]` | 0x63a963f8 | 0x63a964e0 | 0x63a964e6 | 1 |
| 0x63f79bab | `[SFRS][PIN] ScalarInfraAudioSequenceStageAudio::Execute NOT PATH_STATUS_REGULARITY` | 0x63a96504 | 0x63a9653c | 0x63a9653e | 1 |
| 0x63f79f8f | `[SFRS] ***EFFECTMOVIEREC_EXECUTER_EXEC_POST nowVfc:0x%x transTime 0x%x configNum:0x%x` | 0x63a97124 | 0x63a97150 | 0x63a97152 | 1 |
| 0x63f79fe5 | `[SFRS] ***EFFECTMOVIEREC_EXECUTER_EXEC_SA nowVfc:0x%x transTime 0x%x configNum:0x%x` | 0x63a972de | 0x63a97366 | 0x63a97368 | 1 |
| 0x63f7a039 | `[SFRS][ERR] ***EFFECT_MOVIE_REC_SAOUT_BUFFER_ALLOC_FAILED` | 0x63a972de | 0x63a973ac | 0x63a973ae | 2 |
| 0x63f7a073 | `[SFRS] ***EFFECTMOVIEREC_EXECUTER_EXEC_SA_SA_BUSY` | 0x63a972de | 0x63a974a0 | 0x63a974a2 | 1 |
| 0x63f7a0a5 | `[SFRS] ***EFFECTMOVIEREC_EXECUTER_EXEC_VFX currentCanvasHandle:0x%x nowVfc:0x%x transTime 0x%x configNum:0x%x` | 0x63a97756 | 0x63a97872 | 0x63a97874 | 1 |
| 0x63f7a113 | `[SFRS] ***ERR Alloc Open err:0x%x line:%x` | 0x63a97756 | 0x63a97976 | 0x63a9797c | 1 |
| 0x63f7a13d | `[SFRS][ERR] ***CONFIG_FULL!` | 0x63a97a9e | 0x63a97b4c | 0x63a97b4e | 1 |
| 0x63f7a159 | `[SFRS] ***SET_PATH_EFFECTMOVIEREC_MANAGER_SRC_ACQUIRE_DONE` | 0x63a97bbc | 0x63a97bf2 | 0x63a97bf6 | 1 |
| 0x63f7a194 | `[SFRS][ERR] ***EFFECTMOVIEREC_MANAGER_VFX_ACQUIRE_FAILED` | 0x63a97bbc | 0x63a97c12 | 0x63a97c18 | 3 |
| 0x63f7a1cd | `[SFRS] ***SET_PATH_EFFECTMOVIEREC_MANAGER_VFX_ACQUIRE_DONE` | 0x63a97bbc | 0x63a97c28 | 0x63a97c2a | 1 |
| 0x63f7a208 | `[SFRS] ***SET_PATH_EFFECTMOVIEREC_MANAGER_MBOX_PARAM_OPEN_DONE` | 0x63a97bbc | 0x63a97d52 | 0x63a97d54 | 1 |
| 0x63f7a247 | `[SFRS] ***SET_PATH_EFFECTMOVIEREC_MANAGER_MBOX_OPEN_DONE` | 0x63a97bbc | 0x63a97dcc | 0x63a97dce | 1 |
| 0x63f7a280 | `[SFRS][ERR] ***EFFECTMOVIEREC_MANAGER_MBOX_OPEN_FAILED` | 0x63a97bbc | 0x63a97dd6 | 0x63a97ddc | 1 |
| 0x63f7a2b7 | `[SFRS][CMP] ***SET_PATH_EFFECTMOVIEREC_Initialize_COMP` | 0x63a97bbc | 0x63a97ec2 | 0x63a97ec4 | 1 |
| 0x63f7a2ee | `[SFRS][CMP] ***SET_PATH_EFFECTMOVIEREC_MANAGER_SRC_RELEASE_DONE` | 0x63a97efc | 0x63a97f50 | 0x63a97f54 | 1 |
| 0x63f7a32e | `[SFRS][ERR] ***SET_PATH_EFFECTMOVIEREC_MANAGER_SRC_RELEASE_FAILED` | 0x63a97efc | 0x63a97f5c | 0x63a97f5e | 1 |
| 0x63f7a370 | `[SFRS][CMP] ***SET_PATH_EFFECTMOVIEREC_MANAGER_VFX_RELEASE_DONE` | 0x63a97efc | 0x63a97f8a | 0x63a97f8c | 1 |
| 0x63f7a3b0 | `[SFRS][ERR] ***SET_PATH_EFFECTMOVIEREC_MANAGER_VFX_RELEASE_FAILED` | 0x63a97efc | 0x63a97f94 | 0x63a97f98 | 1 |
| 0x63f7a3f2 | `[SFRS][CMP] ***SET_PATH_EFFECTMOVIEREC_MANAGER_FINALIZE_COMP` | 0x63a97efc | 0x63a98062 | 0x63a98064 | 1 |
| 0x63f7a42f | `[SFRS][INFO] ***SEND_MSG_TO_EXECUTER, cateID:0x%x msgID:0x%x err:0x%x` | 0x63a981d8 | 0x63a98272 | 0x63a98278 | 1 |
| 0x63f7a475 | `[SFRS]ExecSRC canvas:0x%x, time:0x%x, nowVfc:0x%x configNum:0x%x` | 0x63a982ce | 0x63a98342 | 0x63a98344 | 1 |
| 0x63f7a4b6 | `[SFRS][ERR] ***EFFECTMOVIEREC_OPEN_FAILED` | 0x63a982ce | 0x63a983d4 | 0x63a983da | 1 |
| 0x63f7a4e0 | `[SFRS][ERR] ***EFFECTMOVIEREC_SRCOUTBUFFER_ALLOC_FAILED` | 0x63a982ce | 0x63a9840c | 0x63a98412 | 1 |
| 0x63f7a518 | `[SFRS][ERR] ***EFFECTMOVIEREC_EXEC_SRC_SRC_KICK_FAILED err:0x%0x` | 0x63a982ce | 0x63a984a0 | 0x63a984a4 | 1 |
| 0x63f7a559 | `[SFRS][ERR] ***SET_PATH_MOTIONSHOTVIDEO_WORKBUFFER_ALLOC_FAILED` | 0x63a9853e | 0x63a985ee | 0x63a985f4 | 1 |
| 0x63f7a599 | `[SFRS][ERR] ***MOTIONSHOTVIDEO_WORKBUFFER_ALLOC_FAILED` | 0x63a9853e | 0x63a9863c | 0x63a98642 | 1 |
| 0x63f7a5d0 | `[SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_Finalize` | 0x63a986e6 | 0x63a98742 | 0x63a98744 | 1 |
| 0x63f7a601 | `[SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_RC/SRC_FREECLOSE_DONE` | 0x63a986e6 | 0x63a98754 | 0x63a98756 | 1 |
| 0x63f7a63f | `[SFRS][ERR] ***SET_PATH_MOTIONSHOTVIDEO_RC/SRC_FREECLOSE_FAILED` | 0x63a986e6 | 0x63a9875e | 0x63a98762 | 1 |
| 0x63f7a67f | `[SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_WORKBUFFER_FREECLOSE_DONE` | 0x63a986e6 | 0x63a9879e | 0x63a987a0 | 1 |
| 0x63f7a6c1 | `[SFRS][ERR] ***SET_PATH_MOTIONSHOTVIDEO_WORKBUFFER_FREECLOSE_FAILED %04d %04d %04d` | 0x63a986e6 | 0x63a987a8 | 0x63a987ae | 1 |
| 0x63f7a714 | `[SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_Finalize0` | 0x63a986e6 | 0x63a987ec | 0x63a987ee | 1 |
| 0x63f7a746 | `[SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_Finalize1` | 0x63a986e6 | 0x63a98802 | 0x63a98806 | 1 |
| 0x63f7a778 | `[SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_Finalize_COMP` | 0x63a986e6 | 0x63a98856 | 0x63a98858 | 1 |
| 0x63f7a7ae | `[SFRS][ERR] ***MOTIONSHOTVIDEO_BUFFER_FREE_FAILED` | 0x63a98b44 | 0x63a98c10 | 0x63a98c16 | 1 |
| 0x63f7a7e0 | `[SFRS] ***MOTIONSHOTVIDEO_EXEC_WAIT_SA_COMP_WAIT` | 0x63a98c38 | 0x63a98cae | 0x63a98cb0 | 1 |
| 0x63f7a811 | `[SFRS][ERR] ***MOTIONSHOTVIDEO_RCOUTBUFFER_ALLOC_FAILED` | 0x63a98ccc | 0x63a98d3c | 0x63a98d3e | 1 |
| 0x63f7a849 | `[SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_RC_SET_PARAM_FAILED` | 0x63a98d5e | 0x63a98e40 | 0x63a98e42 | 1 |
| 0x63f7a881 | `[SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_RC_BOTTOM` | 0x63a98d5e | 0x63a98e8a | 0x63a98e8c | 1 |
| 0x63f7a8af | `[SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_RC_RC_KICK_FAILED` | 0x63a98d5e | 0x63a98f3c | 0x63a98f3e | 1 |
| 0x63f7a8e5 | `[SFRS][ERR] ***RC_OUT_BUFFER_FULL` | 0x63a98d5e | 0x63a98f90 | 0x63a98f92 | 1 |
| 0x63f7a907 | `[SFRS][ERR] ***MOTIONSHOTVIDEO_SRCOUTBUFFER_ALLOC_FAILED` | 0x63a98fc8 | 0x63a99052 | 0x63a99054 | 1 |
| 0x63f7a940 | `[SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_SRC_SET_PARAM_FAILED` | 0x63a99072 | 0x63a990f2 | 0x63a990f4 | 1 |
| 0x63f7a979 | `[SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_SRC_SRC_KICK_FAILED err:0x%0x` | 0x63a99072 | 0x63a99180 | 0x63a99184 | 1 |
| 0x63f7a9bb | `[SFRS][ERR] ***MOTIONSHOTVIDEO_SA_OUT_BUFFER_ALLOC_FAILED` | 0x63a991c4 | 0x63a9921c | 0x63a99222 | 1 |
| 0x63f7a9f5 | `[SFRS][ERR] ***MOTIONSHOTVIDEO_PARAM_BUFFER_ALLOC_FAILED` | 0x63a991c4 | 0x63a99260 | 0x63a99262 | 1 |
| 0x63f7aa2e | `[SFRS][ERR] ***MOTIONSHOTVIDEO_PARAM_MMU_OPEN_FAILED err:0x%x` | 0x63a991c4 | 0x63a9934c | 0x63a99354 | 1 |
| 0x63f7aa6c | `[SFRS][ERR] ***MOTIONSHOTVIDEO_SET_SA_PARAM_FAILED` | 0x63a99372 | 0x63a99422 | 0x63a99424 | 1 |
| 0x63f7aa9f | `[SFRS]MultiplexTriggerExecuterActivate` | 0x63a994cc | 0x63a994d0 | 0x63a994d6 | 1 |
| 0x63f7aac6 | `[SFRS]MultiplexTriggerExecuterClose` | 0x63a99536 | 0x63a99548 | 0x63a9954a | 1 |
| 0x63f7ab16 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_SETMAILBOX_DRIVE_FAILED,err=0x%08x` | 0x63a9964c | 0x63a996ce | 0x63a996d2 | 1 |
| 0x63f7ab59 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_GETMAILBOX_DRIVE_FAILED,err=0x%08x` | 0x63a996f4 | 0x63a9975c | 0x63a99760 | 1 |
| 0x63f7ac0b | `[SFRS] ***SET_PATH_SUPERSTABLEMOVIE::Initialize_SaOpen` | 0x63a99812 | 0x63a9984a | 0x63a9984e | 1 |
| 0x63f7ac42 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_SAPARAMMEM_ALLOC_FAILED, err=0x%08x` | 0x63a99812 | 0x63a998c0 | 0x63a998ca | 1 |
| 0x63f7ac86 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_SA_OPEN_FAILED,%d` | 0x63a99812 | 0x63a99936 | 0x63a9993c | 1 |
| 0x63f7acb8 | `[SFRS] ***SET_PATH_SUPERSTABLEMOVIE::Initialize_Acquire` | 0x63a99812 | 0x63a99984 | 0x63a99988 | 1 |
| 0x63f7acf0 | `[SFRS][ERR] ***SUPERSTABLEMOVIE RC(=SRC) Acquire Failed: 0x%x` | 0x63a99812 | 0x63a999e6 | 0x63a999ec | 1 |
| 0x63f7ad2e | `[SFRS][ERR] ***SUPERSTABLEMOVIE VFX Acquire Failed: 0x%x` | 0x63a99812 | 0x63a99a42 | 0x63a99a46 | 1 |
| 0x63f7ad67 | `[SFRS][ERR] ***SUPERSTABLEMOVIE RC_OUT IIB Acquire Failed: 0x%x` | 0x63a99812 | 0x63a99a92 | 0x63a99a96 | 1 |
| 0x63f7ada7 | `[SFRS] ***SET_PATH_SUPERSTABLEMOVIE RC/VFX outIIB Acquire OK: %d %d %d` | 0x63a99812 | 0x63a99aac | 0x63a99ab0 | 1 |
| 0x63f7adee | `[SFRS] ***SET_PATH_SUPERSTABLEMOVIE::Initialize_SaSetBandWidth` | 0x63a99812 | 0x63a99af4 | 0x63a99af6 | 1 |
| 0x63f7ae2d | `[SFRS][ERR] ***SUPERSTABLEMOVIE_SASETBANDWIDTH_FAILED,err=0x%08x` | 0x63a99812 | 0x63a99b80 | 0x63a99b84 | 1 |
| 0x63f7ae6e | `[SFRS] ***SET_PATH_SUPERSTABLEMOVIE::Initialize_SaCalcStart` | 0x63a99812 | 0x63a99bb6 | 0x63a99bb8 | 1 |
| 0x63f7aeaa | `[SFRS][ERR] ***SUPERSTABLEMOVIE_SACALCSTART_FAILED,err=0x%08x` | 0x63a99812 | 0x63a99c96 | 0x63a99c9e | 1 |
| 0x63f7aee8 | `[SFRS] ***SET_PATH_SUPERSTABLEMOVIE::Initialize_WaitReadyState SaState:%d` | 0x63a99812 | 0x63a99cee | 0x63a99cf2 | 1 |
| 0x63f7af5c | `[SFRS][CMP] ***SET_PATH_SUPERSTABLEMOVIE_Initialize_COMP SaAcquiredId:%02d` | 0x63a99812 | 0x63a99de6 | 0x63a99dec | 1 |
| 0x63f7afde | `[SFRS] ***SET_PATH_SUPERSTABLEMOVIE::Finalize_SetMailBox` | 0x63a99ed6 | 0x63a99f40 | 0x63a99f42 | 1 |
| 0x63f7b017 | `[SFRS] ***SET_PATH_SUPERSTABLEMOVIE::Finalize_SaClose` | 0x63a99ed6 | 0x63a99fe8 | 0x63a99fea | 1 |
| 0x63f7b04d | `[SFRS][ERR] ***SUPERSTABLEMOVIE RC Release Failed: 0x%x` | 0x63a99ed6 | 0x63a9a030 | 0x63a9a034 | 1 |
| 0x63f7b085 | `[SFRS][ERR] ***SUPERSTABLEMOVIE VFX Release Failed: 0x%x` | 0x63a99ed6 | 0x63a9a078 | 0x63a9a07c | 1 |
| 0x63f7b0be | `[SFRS][ERR] ***SUPERSTABLEMOVIE RC_OUT IIB Release Failed: 0x%x` | 0x63a99ed6 | 0x63a9a0be | 0x63a9a0c2 | 1 |
| 0x63f7b0fe | `[SFRS] ***SET_PATH_SUPERSTABLEMOVIE RC/VFX/RCoutIIB Release OK` | 0x63a99ed6 | 0x63a9a0de | 0x63a9a0e0 | 1 |
| 0x63f7b13d | `[SFRS][ERR] ***SUPERSTABLEMOVIE_SA_CLOSE_FAILED,%d` | 0x63a99ed6 | 0x63a9a12e | 0x63a9a132 | 1 |
| 0x63f7b170 | `[SFRS][CMP] ***SET_PATH_SUPERSTABLEMOVIE_Finalize_COMP` | 0x63a99ed6 | 0x63a9a1f0 | 0x63a9a1f2 | 1 |
| 0x63f7b33f | `[SFRS][ERR] ***SUPERSTABLEMOVIE_RECORDSIZE x:%d y:%d` | 0x63a9a5f4 | 0x63a9a660 | 0x63a9a66a | 1 |
| 0x63f7b374 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_EXEC_RC RC_KICK_FAILED err:0x%0x` | 0x63a9a706 | 0x63a9a918 | 0x63a9a920 | 1 |
| 0x63f7b3b5 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_EXEC_VFX_VFX_KICK_FAILED err:0x%0x` | 0x63a9a93c | 0x63a9aaa0 | 0x63a9aaa4 | 1 |
| 0x63f7b3f8 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_RCINPUTMEM_ALLOC_FAILED, err=0x%08x` | 0x63a9aac6 | 0x63a9ab3a | 0x63a9ab42 | 1 |
| 0x63f7b43c | `[SFRS][ERR] ***SUPERSTABLEMOVIE_VFXOUTPUTMEM_ALLOC_FAILED, err=0x%08x` | 0x63a9aac6 | 0x63a9abac | 0x63a9abb4 | 1 |
| 0x63f7b482 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_EXEC_TC_CECIL_OUT_RC1ST_RC2ND_VFX_FAILED, TC[0x%x] RC[0x%x] RC[0x%x] VFX[0x%x]` | 0x63a9aac6 | 0x63a9ac1c | 0x63a9ac24 | 1 |
| 0x63f7b4f1 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_VFXOUTPUTMEM_SHARE_FAILED, 0x%x` | 0x63a9aac6 | 0x63a9acde | 0x63a9ace6 | 1 |
| 0x63f7b531 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_EXECUTE_PIN_SEND, dataContent:0x%x, dataPlacement:0x%x, dataTransfer:0x%x, scanline:0x%x` | 0x63a9aac6 | 0x63a9ad5e | 0x63a9ad60 | 1 |
| 0x63f7b5aa | `[SFRS][ERR] ***SUPERSTABLEMOVIE_RCINPUTMEM_FREE_FAILED, 0x%x` | 0x63a9aac6 | 0x63a9adc8 | 0x63a9add0 | 1 |
| 0x63f7b5e7 | `[SFRS][ERR] ***SUPERSTABLEMOVIE_VFXOUTPUTMEM_FREE_FAILED, 0x%x` | 0x63a9aac6 | 0x63a9ae22 | 0x63a9ae2a | 1 |
| 0x63f7b86c | `[SFRS][ERR] SystemCmdAsyncClosePathComp TRIGGER_ASYNC_FUNC_COMP` | 0x63a9d4c0 | 0x63a9d4d0 | 0x63a9d4d2 | 1 |
| 0x63f7b8ac | `[SFRS][ERR] SystemCmdAsyncClosePathComp TRIGGER_ASYNC_PATH_COMP` | 0x63a9d4c0 | 0x63a9d4e2 | 0x63a9d4e4 | 1 |
| 0x63f7b8ec | `[SFRS][DEBUG][SETPIN] YccOut(false): file=%s line=%d` | 0x63a9d592 | 0x63a9d5bc | 0x63a9d5c2 | 1 |
| 0x63f7b93d | `[SFRS][DEBUG][GETPIN] ReqYccAsap(true): file=%s line=%d` | 0x63a9d660 | 0x63a9d694 | 0x63a9d69a | 1 |
| 0x63f7b9ae | `[SFRS][ERR] SystemCmdAsyncOpenPathComp TRIGGER_ASYNC_FUNC_COMP` | 0x63a9d720 | 0x63a9d730 | 0x63a9d732 | 1 |
| 0x63f7b9ed | `[SFRS][ERR] SystemCmdAsyncOpenPathComp TRIGGER_ASYNC_PATH_COMP` | 0x63a9d720 | 0x63a9d742 | 0x63a9d744 | 1 |
| 0x63f7bb7e | `[SFRS][ERR][PINSEND]  ERROR!!: file=%s line=%d` | 0x63a9e27a | 0x63a9e332 | 0x63a9e33a | 2 |
| 0x63f7bbad | `[SFRS][ERROR][PINSEND]  ERROR!!: file=%s line=%d` | 0x63a9e368 | 0x63a9e36e | 0x63a9e374 | 8 |
| 0x63f7bbde | `[SFRS]Send RecPin  GetCounter:0x%x, nowVfc:0x%x osalID:0x%x Handle:0x%x` | 0x63a9e5f6 | 0x63a9e91a | 0x63a9e920 | 1 |
| 0x63f7bc26 | `[SFRS]Send EEPin  GetCounter:0x%x, nowVfc:0x%x osalID:0x%x Handle:0x%x` | 0x63a9e5f6 | 0x63a9e9d0 | 0x63a9e9d6 | 1 |
| 0x63f7bc88 | `[SFRS][DEBUG][PINSEND] IP trans: file=%s line=%d` | 0x63a9ed4a | 0x63a9ef54 | 0x63a9ef5c | 1 |
| 0x63f7bcd5 | `[SFRS][ERR]Received EE Pin of unsupported image size in SuperStableMovie!: size:%d file=%s line=%d` | 0x63a9ed4a | 0x63a9f052 | 0x63a9f05a | 1 |
| 0x63f7bd38 | `[SFRS][PINSEND] kari review free: file=%s line=%d` | 0x63a9ed4a | 0x63a9f0a8 | 0x63a9f0b0 | 1 |
| 0x63f7bd6a | `[SFRS][PINSEND] kari review thru: file=%s line=%d` | 0x63a9ed4a | 0x63a9f0c4 | 0x63a9f0cc | 1 |
| 0x63f7bd9c | `[SFRS][PINSEND] shutter mute thru: file=%s line=%d` | 0x63a9ed4a | 0x63a9f0e6 | 0x63a9f0ee | 1 |
| 0x63f7bdcf | `[SFRS][PINSEND]  YC FREE at async task: file=%s line=%d` | 0x63a9f286 | 0x63a9f4a0 | 0x63a9f4a8 | 1 |
| 0x63f7be07 | `[SFRS][PIN] AudioPinFree handle(%#x)` | 0x63a9f9e2 | 0x63a9f9f0 | 0x63a9f9f4 | 1 |
| 0x63f7be2c | `[SFRS][PIN] AudioPinSend handle(%#x)` | 0x63a9fa70 | 0x63a9fa88 | 0x63a9fa8c | 1 |
| 0x63f7bee3 | `[SFRS] ***SA_CALC_CMP errCode:0x%x errStatus:0x%x` | 0x63a9fe4a | 0x63a9fe62 | 0x63a9fe68 | 1 |
| 0x63f7bf15 | `[SFRS] ***SA_ERR errCode:0x%x errStatus:0x%x` | 0x63a9fe4a | 0x63a9fe90 | 0x63a9fe96 | 1 |
| 0x63f7bf42 | `[SFRS] ***SA_ACK` | 0x63a9fed2 | 0x63a9ff48 | 0x63a9ff4a | 1 |
| 0x63f7bf53 | `[SFRS] ***SA_OPEN_CMP` | 0x63a9fed2 | 0x63a9ff52 | 0x63a9ff54 | 1 |
| 0x63f7bf69 | `[SFRS] ***SA_CALC_CMP` | 0x63a9fed2 | 0x63a9ff66 | 0x63a9ff68 | 1 |
| 0x63f7bf7f | `[SFRS] ***SA_CLOSE_CMP` | 0x63a9fed2 | 0x63a9ff7a | 0x63a9ff7c | 1 |
| 0x63f7bf96 | `[SFRS] UPM Msg:DFS_FULL_CLOCK` | 0x63aa01f4 | 0x63aa01f8 | 0x63aa01fe | 1 |

## Function table (all 98)

| function | size | SFRS sites | note |
| --- | ---: | ---: | --- |
| 0x63a8cbd0 | 120 | 1 | |
| 0x63a8cc48 | 252 | 2 | |
| 0x63a8de14 | 154 | 4 | |
| 0x63a8deae | 72 | 2 | |
| 0x63a8def6 | 188 | 5 | |
| 0x63a8dfb2 | 80 | 1 | |
| 0x63a8eace | 212 | 1 | (true entry 0x63a8eacc) |
| 0x63a8eba2 | 276 | 2 | |
| 0x63a8ecb6 | 316 | 3 | |
| 0x63a8edf2 | 510 | 4 | |
| 0x63a8f026 | 192 | 1 | (true entry 0x63a8f024) |
| 0x63a8f0e6 | 196 | 2 | |
| 0x63a8f1aa | 196 | 2 | |
| 0x63a8f26e | 506 | 4 | |
| 0x63a8f5c0 | 228 | 1 | |
| 0x63a8f6dc | 188 | 1 | |
| 0x63a8fa6c | 224 | 3 | |
| 0x63a8fbec | 170 | 1 | |
| 0x63a8fc96 | 148 | 1 | |
| 0x63a8fd2a | 344 | 2 | |
| 0x63a8fe82 | 240 | 2 | |
| 0x63a8ff72 | 240 | 2 | |
| 0x63a90062 | 136 | 1 | |
| 0x63a900ea | 136 | 1 | |
| 0x63a90172 | 136 | 1 | |
| 0x63a901fa | 136 | 1 | |
| 0x63a902f8 | 190 | 2 | |
| 0x63a903b6 | 314 | 2 | |
| 0x63a904f0 | 200 | 2 | |
| 0x63a90a84 | 236 | 1 | |
| 0x63a90b70 | 200 | 1 | |
| 0x63a91d80 | 140 | 2 | |
| 0x63a9483c | 200 | 2 | |
| 0x63a956f4 | 52 | 1 | |
| 0x63a95728 | 56 | 1 | |
| 0x63a95782 | 472 | 7 | |
| 0x63a9595a | 106 | 2 | |
| 0x63a959c4 | 128 | 2 | |
| 0x63a95a44 | 144 | 1 | |
| 0x63a95ad4 | 72 | 1 | |
| 0x63a95b1c | 108 | 1 | |
| 0x63a95b88 | 512 | 10 | |
| 0x63a95db0 | 56 | 1 | |
| 0x63a95e94 | 160 | 3 | |
| 0x63a95f34 | 72 | 1 | |
| 0x63a95f7c | 98 | 1 | |
| 0x63a95fde | 120 | 1 | (true entry 0x63a95fdc) |
| 0x63a96056 | 160 | 2 | |
| 0x63a960f6 | 170 | 2 | |
| 0x63a963f8 | 268 | 4 | |
| 0x63a96504 | 220 | 1 | |
| 0x63a97124 | 188 | 1 | |
| 0x63a972de | 622 | 4 | |
| 0x63a97756 | 812 | 2 | |
| 0x63a97a9e | 254 | 1 | |
| 0x63a97bbc | 824 | 9 | |
| 0x63a97efc | 396 | 5 | |
| 0x63a981d8 | 246 | 1 | |
| 0x63a982ce | 552 | 4 | |
| 0x63a9853e | 424 | 2 | |
| 0x63a986e6 | 418 | 8 | |
| 0x63a98b44 | 244 | 1 | |
| 0x63a98c38 | 148 | 1 | |
| 0x63a98ccc | 146 | 1 | |
| 0x63a98d5e | 618 | 4 | |
| 0x63a98fc8 | 170 | 1 | |
| 0x63a99072 | 338 | 2 | |
| 0x63a991c4 | 430 | 3 | |
| 0x63a99372 | 346 | 1 | |
| 0x63a994cc | 106 | 1 | |
| 0x63a99536 | 112 | 1 | |
| 0x63a9964c | 168 | 1 | |
| 0x63a996f4 | 152 | 1 | |
| 0x63a99812 | 1530 | 14 | |
| 0x63a99ed6 | 898 | 8 | |
| 0x63a9a5f4 | 274 | 1 | |
| 0x63a9a706 | 566 | 1 | |
| 0x63a9a93c | 394 | 1 | |
| 0x63a9aac6 | 980 | 7 | |
| 0x63a9d4c0 | 74 | 2 | |
| 0x63a9d592 | 90 | 1 | |
| 0x63a9d660 | 98 | 1 | |
| 0x63a9d720 | 74 | 2 | |
| 0x63a9e27a | 238 | 1 | |
| 0x63a9e368 | 50 | 1 | |
| 0x63a9e39a | 604 | 1 | |
| 0x63a9e5f6 | 1184 | 3 | |
| 0x63a9ea96 | 552 | 1 | |
| 0x63a9ecbe | 140 | 1 | |
| 0x63a9ed4a | 1078 | 5 | |
| 0x63a9f286 | 668 | 2 | |
| 0x63a9f522 | 722 | 1 | |
| 0x63a9f9e2 | 142 | 1 | |
| 0x63a9fa70 | 218 | 2 | |
| 0x63a9fb4a | 376 | 1 | |
| 0x63a9fe4a | 136 | 2 | |
| 0x63a9fed2 | 244 | 4 | |
| 0x63aa01f4 | 68 | 1 | |

## Not established

The bodies of the completion/report helpers `0x63d96ee4`, `0x63d96f14`,
`0x63aa2800`, `0x63ac7970` and `0x63aca81c` were not read, so what they do with
the records and constants is not established. The runtime effect of the no-op
format sink `0x63c26e94` in a retail build is not established. No branch path
was replayed, which is why this record grades `DECOMPILED`, not `SPEC_READY`.
