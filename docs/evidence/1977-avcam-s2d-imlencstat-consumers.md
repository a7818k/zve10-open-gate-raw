# E1977 - `av-cam.bin` shard 2D: the `IMLENCSTAT` consumers on the `dd8f8d0c` build

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of the capture
  `artifacts/qemu-a6400/inputs-a/av-cam.bin` with the Phase 0 SQLite index
  `loop/scratch/avcam-map/avcam_map.sqlite` and Capstone 5.0.7 Thumb disassembly.
  No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the shard-2D tag `IMLENCSTAT` is promoted from `LOCATED` to
  `DECOMPILED`: all 26 strings are attributed to 22 consumer functions whose bodies
  were read on the `dd8f8d0c` build. No `SPEC_READY` claim is made.
- **Deliverables:** item `state`/`notes` for `IMLENCSTAT` in
  [S2D_codecs_raw_aif.json](../avcam-map/shards/S2D_codecs_raw_aif.json). The tracked
  `docs/avcam-map/denominators.json` and the tracked shard baseline are unchanged.

## 1. Input and baseline (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `artifacts/qemu-a6400/inputs-a/av-cam.bin` | 16,803,048 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| `loop/scratch/avcam-map/avcam_map.sqlite` | 25,530,368 | index meta `image_sha256 = dd8f8d0c...` |

The tracked shard was written against the `90d515cf` ILCE-6400 2.00 updater build,
which is not present in this checkout. This record re-derives every consumer address on
the `dd8f8d0c` capture. Tag names and string texts are identical between the builds.

ORIL base `0x635c6000`. Capstone `CS_ARCH_ARM` / `CS_MODE_THUMB` 5.0.7.

## 2. Method

The index `string_ref` rows cover only 21 of the 33 `(function, string)` pairs for this
tag (it also misses whole functions). Every string was therefore re-resolved
independently by scanning all 58,626 indexed functions for the in-function PIC idiom:

1. disassemble a function from its entry for its indexed size;
2. for every `LDR Rd,[pc,#imm]` / `LDR.W Rd,[pc,#imm]`, read the pool word at
   `((ldr_va + 4) & ~3) + imm`;
3. for every later `ADD Rd,pc` (same destination register), compute
   `target = pool_word + (add_va + 4)` — the `add` PC value is not 4-byte aligned;
4. a hit is `target == a string VA of the tag` (exact start, so a misdecoded data word
   cannot be counted).

That finds 33 pairs / 26 distinct strings across 22 consumers. Three workers then read
each consumer body; an independent red-team pass reproduced 33/33 pairs and checked every
cited branch. Two citation slips were corrected before this record was written: the
`GET_ES` third-site BLs are `0x639df9b4`/`0x639df9c0`, and one `0x639dca20` callee is
`0x63d67e3c`.

All messages are logged through `0x63d6c784`.

## 3. Pair table (33 pairs, 26 strings)

| String VA | Text | Consumer | LDR (pool) | ADD | Log BL | Gate |
| --- | --- | --- | --- | --- | --- | --- |
| `0x63f5dfac` | `[IMLENCSTAT]action_reset_exec_command_stop()` | `0x639dca20` | `0x639dca50` (`0x639dcb08`=`0x581556`) | `0x639dca52` | `0x639dca58` | unconditional: straight-line from entry; no compare/branch precedes the BL at 0x639dca58 |
| `0x63f5e13c` | `[IMLENCSTAT]Queue Reset Param Event Error` | `0x639dcd64` | `0x639dcda4` (`0x639dcdc8`=`0x581392`) | `0x639dcda6` | `0x639dcdac` | [r3]!=0 AND ret(0x639dadc4)==0: gated by cbz r2,#0x639dcdc0 (0x639dcd6c; r2=ldrb [r3]) not taken and cbnz r0,#0x639dcdc0 (0x639dcd82; r0=ret of BL 0x639dcd7c) not taken |
| `0x63f5e1ab` | `[IMLENCSTAT]action_reset_exec_command_removech` | `0x639dce40` | `0x639dce66` (`0x639dce84`=`0x58133f`) | `0x639dce68` | `0x639dce6e` | unconditional: straight-line from entry after BL 0x639dce46 (0x639e2ac4); no compare/branch precedes the BL at 0x639dce6e |
| `0x63f5e1fe` | `[IMLENCSTAT]receive fatal_error_callback` | `0x639dced4` | `0x639dcefa` (`0x639dcf20`=`0x5812fe`) | `0x639dcefc` | `0x639dcf02` | unconditional: straight-line from entry after BL 0x639dceda (0x639e2ac4); no compare/branch precedes the BL at 0x639dcf02 |
| `0x63f5e278` | `[IMLENCSTAT]picture_width:%d` | `0x639dcffc` | `0x639dd086` (`0x639dd334`=`0x5811ec`) | `0x639dd088` | `0x639dd092` | unconditional: straight-line after BL 0x639dd06a (0x639e2ac4); logs ldrh r3,[r5,#8] |
| `0x63f5e295` | `[IMLENCSTAT]picture_height:%d` | `0x639dcffc` | `0x639dd0b6` (`0x639dd338`=`0x5811d9`) | `0x639dd0b8` | `0x639dd0c2` | unconditional: straight-line after BL 0x639dd096 (0x639e2ac4); logs ldrh r3,[r5,#0xa] |
| `0x63f5e2b3` | `[IMLENCSTAT]overwrite config_create_ch_param !` | `0x639dcffc` | `0x639dd122` (`0x639dd340`=`0x58118b`) | `0x639dd124` | `0x639dd12a` | [r6,#4]==0xFFFFFFFF AND r2==0: six field compares at 0x639dd0cc/0x639dd0d4/0x639dd0dc/0x639dd0e4/0x639dd0ec/0x639dd0f4 all fall through; then cmp.w r3,#-1 (0x639dd0fa) with bne 0x639dd16e (0x639dd0fe) NOT taken, and cbnz r2,#0x639dd12e (0x639dd100) NOT taken |
| `0x63f5e2e2` | `[IMLENCSTAT]found config_create_ch_param index:%d` | `0x639dcffc` | `0x639dd15a` (`0x639dd348`=`0x581182`) | `0x639dd15c` | `0x639dd166` | same path as overwrite (r3==-1, r2==0) after BL 0x639dd136 (0x639dcf24); extra arg [sp,#0x14]=[r6,#0x14] loaded at 0x639dd160 |
| `0x63f5e314` | `[IMLENCSTAT]found config_create_ch_param index:%d ->fixed` | `0x639dcffc` | `0x639dd19e` (`0x639dd350`=`0x581170`) | `0x639dd1a0` | `0x639dd21e` | [r6,#4]!=-1 AND [r6,#4]==[r5,#0x18]: at 0x639dd16e ldr r1,[r5,#0x18]; cmp r3,r1 (0x639dd170) with bne 0x639dd1b0 (0x639dd172) NOT taken; then BL 0x639dd17c (0x639dcf24). Shares BL 0x639dd21e with the dummy paths |
| `0x63f5e34e` | `[IMLENCSTAT][dummy] found config_create_ch_param index:%d` | `0x639dcffc` | `0x639dd204` (`0x639dd35c`=`0x581144`) | `0x639dd206` | `0x639dd21e` | main scan found nothing (cmp r2,#0 at 0x639dd1bc; bne 0x639dd27a at 0x639dd1be NOT taken) AND secondary-loop match: cmp r2,r1 0x639dd1c8 / cmp r0,r2 0x639dd1d0 / cmp r0,r2 0x639dd1d8 all fall through (bne 0x639dd224 not taken); BL 0x639dd1e4 (0x639dcf24) precedes |
| `0x63f5e34e` | `[IMLENCSTAT][dummy] found config_create_ch_param index:%d` | `0x639dcffc` | `0x639dd264` (`0x639dd368`=`0x5810e4`) | `0x639dd266` | `0x639dd21e` | second dummy path: secondary loop exhausted (cmp r6,#0xa8 at 0x639dd228; bne 0x639dd1c6 not taken) AND third-loop match: cmp r3,r1 0x639dd230 / cmp r2,r3 0x639dd238 fall through (bne 0x639dd270 not taken); BL 0x639dd244 (0x639dcf24) precedes |
| `0x63f5e4bf` | `[IMLENCSTAT]exec_sys_v() state_err` | `0x639dd52c` | `0x639dd56c` (`0x639dd854`=`0x580f4d`) | `0x639dd56e` | `0x639dd574` | ret(0x639da3c4)==0: cbnz r0,#0x639dd588 (0x639dd54c; r0=ret of BL 0x639dd546) NOT taken |
| `0x63f5e4e2` | `[IMLENCSTAT]check_result error : %0x%X` | `0x639dd52c` | `0x639dd5d4` (`0x639dd85c`=`0x580f08`) | `0x639dd5d6` | `0x639dd5dc` | ret(0x63d60846)!=0: cbz r0,#0x639dd5ee (0x639dd5b2; r0=ret of BL 0x639dd5ac) NOT taken |
| `0x63f5e806` | `[IMLENCSTAT][SndINF]VIDEO_ENC_OPEN_COMP` | `0x639ddd0c` | `0x639ddd96` (`0x639de038`=`0x00580a6a`) | `0x639ddd98` | `0x639ddd9e` | Unconditional at the emission point: BL 0x63d6c784 at 0x639ddd9e follows BL 0x63d6bcf4 at 0x639ddd78 with no intervening compare/conditional branch; message pointer stored to [sp,#0x10] at 0x639ddd9a. (The tail error log at 0x639de018 is separately gated by 'cbz r0, #0x639de028' at 0x639ddff2.) |
| `0x63f5eae4` | `[IMLENCSTAT][SndINF]VIDEO_ENC_CLOSE_COMP` | `0x639de074` | `0x639de0d0` (`0x639de184`=`0x00580a0e`) | `0x639de0d2` | `0x639de0d8` | Unconditional at the emission point: BL 0x63d6c784 at 0x639de0d8 follows BL 0x63d6bd2c at 0x639de0b2 with no intervening compare/conditional branch; message pointer stored to [sp,#0x10] at 0x639de0d4. (Tail error log 0x235 is gated by 'cbz r0, #0x639de176' at 0x639de140.) |
| `0x63f5ebeb` | `[IMLENCSTAT][SndINF]VIDEO_ENC_INITIALIZE_COMP` | `0x639de194` | `0x639de1f0` (`0x639de2a4`=`0x005809f5`) | `0x639de1f2` | `0x639de1f8` | Unconditional at the emission point: BL 0x63d6c784 at 0x639de1f8 follows BL 0x63d6bd54 at 0x639de1d2 with no intervening compare/conditional branch; message pointer stored to [sp,#0x10] at 0x639de1f4. The tagged string is emitted at the 0x244 trace, not at the initial 0x23e trace. (Tail error log 0x24b gated by 'cbz r0, #0x639de296' at 0x639de260.) |
| `0x63f5ed00` | `[IMLENCSTAT][SndINF]VIDEO_ENC_FINALIZE_COMP` | `0x639de2b4` | `0x639de310` (`0x639de3c4`=`0x005809ea`) | `0x639de312` | `0x639de318` | Unconditional at the emission point: BL 0x63d6c784 at 0x639de318 follows BL 0x63d6bd7c at 0x639de2f2 with no intervening compare/conditional branch; message pointer stored to [sp,#0x10] at 0x639de314. The tagged string is emitted at the 0x25a trace, not at the initial 0x254 trace. (Tail error log 0x261 gated by 'cbz r0, #0x639de3b6' at 0x639de380.) |
| `0x63f5ede4` | `[IMLENCSTAT][SndINF]VIDEO_ENC_START_COMP` | `0x639de3d4` | `0x639de8c4` (`0x639deaa4`=`0x0058051a`) | `0x639de8c6` | `0x639de8cc` | No compare/conditional branch at the emission site: BL 0x63d6c784 at 0x639de8cc follows BL 0x63ac7970 at 0x639de8a6 in straight line; message pointer stored to [sp,#0x10] at 0x639de8c8. The containing block (0x639de86a..) is entered only when 0x639d6c98 returned nonzero ('cbnz r0, #0x639de814' at 0x639de7d0); the two top-level enumeration paths are split by 'cmp r0, #0 / beq.w 0x639de6ce' at 0x639de51c/0x639de51e. |
| `0x63f5f3c5` | `[IMLENCSTAT][SndINF]VIDEO_ENC_STOP_COMP` | `0x639deac8` | `0x639deb54` (`0x639dec0c`=`0x0058086b`) | `0x639deb56` | `0x639deb5c` | Unconditional at the emission point: BL 0x63d6c784 at 0x639deb5c follows BL 0x63d6bdd4 at 0x639deb36 with no intervening compare/conditional branch; message pointer stored to [sp,#0x10] at 0x639deb58. (Tail error log 0x33a gated by 'cbz r0, #0x639debf8' at 0x639debc2.) |
| `0x63f5f3c5` | `[IMLENCSTAT][SndINF]VIDEO_ENC_STOP_COMP` | `0x639dec1c` | `0x639dec78` (`0x639deda4`=`0x00580747`) | `0x639dec7a` | `0x639dec80` | Unconditional at the emission point: BL 0x63d6c784 at 0x639dec80 follows BL 0x63d6bdd4 at 0x639dec5a with no intervening compare/conditional branch; message pointer stored to [sp,#0x10] at 0x639dec7c. (Tail error log 0x31a gated by 'cbz r0, #0x639ded1c' at 0x639dece6.) |
| `0x63f5f639` | `[IMLENCSTAT][SndINF]VIDEO_ENC_SET_QOS_PARAM_COMP` | `0x639dedc4` | `0x639dee52` (`0x639deea0`=`0x5807e1`) | `0x639dee54` | `0x639dee5a` | unconditional at merge 0x639dee32; the only branch is `0x639dedf6 cbz r0, #0x639dee32` (r0 = ret 0x63d6b8bc, 0x639dedf0) guarding the dataflow_infra_err log; that error branch rejoins 0x639dee32 after `0x639dee2e bl 0x639e2714` |
| `0x63f5f639` | `[IMLENCSTAT][SndINF]VIDEO_ENC_SET_QOS_PARAM_COMP` | `0x639def9c` | `0x639df05e` (`0x639df0b0`=`0x5805d5`) | `0x639df060` | `0x639df066` | unconditional at merge 0x639df03e; the only branch is `0x639df008 cbz r0, #0x639df03e` (r0 = ret 0x63d6b8bc, 0x639df002) guarding the dataflow_infra_err log; error branch rejoins 0x639df03e after `0x639df03a bl 0x639e2714` |
| `0x63f5f88e` | `[IMLENCSTAT][SndINF]VIDEO_ENC_WHISTLE_SET_GOP_MODE_COMP` | `0x639df0b8` | `0x639df1fa` (`0x639df2c8`=`0x58068e`) | `0x639df1fc` | `0x639df202` | unconditional: entry dispatch `0x639df122 cmp r0, #0` + `0x639df124 beq.w #0x639df2a6`, `0x639df128 cmp.w sb, #0` + `0x639df12c bne.w #0x639df2a6`, and `0x639df2a6 cmp.w sb, #1` + `0x639df2aa bne #0x639df1cc` all merge at 0x639df1cc before the emit (r0 = ret 0x63d6817e, 0x639df11a) |
| `0x63f5f9cd` | `[IMLENCSTAT][SndINF]VIDEO_ENC_RESET_COMP` | `0x639df2d8` | `0x639df334` (`0x639df3ec`=`0x580693`) | `0x639df336` | `0x639df33c` | unconditional (straight-line from entry; no compare/branch between entry and the BL) |
| `0x63f5f9cd` | `[IMLENCSTAT][SndINF]VIDEO_ENC_RESET_COMP` | `0x639df3fc` | `0x639df458` (`0x639df50c`=`0x58056f`) | `0x639df45a` | `0x639df460` | unconditional (straight-line from entry; no compare/branch between entry and the BL) |
| `0x63f5fc49` | `[IMLENCSTAT][SndINF]VIDEO_ENC_RELEASE_PICTURE_NOTIFY` | `0x639df51c` | `0x639df5f0` (`0x639df680`=`0x580653`) | `0x639df5f2` | `0x639df5f8` | unconditional after the result-code dispatch merge 0x639df5b0; the `cmp r3, #1/#2/#3` + `bne` chain (0x639df52c/0x639df52e, 0x639df55a/0x639df55c, 0x639df57e/0x639df580) only selects the earlier IMOLA_RESULT_* logs, and every path falls through to 0x639df5b0 |
| `0x63f5fd74` | `[IMLENCSTAT][SndINF]VIDEO_ENC_GET_ES_NOTIFY` | `0x639df688` | `0x639df87c` (`0x639dfa88`=`0x5804f2`) | `0x639df87e` | `0x639df884` | emit iff (r0 & 0x3000) != 0x3000, r0 = ret 0x63d6082e (call 0x639df74c). Gate: `0x639df764 cmp.w r3, #0x3000` + `0x639df768 bne #0x639df7a8` with r3 = r0 & 0x3000 at 0x639df75e; the ==0x3000 path logs 'param err' (0x639df792) and returns via 0x639dfa64 |
| `0x63f5fd74` | `[IMLENCSTAT][SndINF]VIDEO_ENC_GET_ES_NOTIFY` | `0x639df688` | `0x639df950` (`0x639dfa94`=`0x58041e`) | `0x639df952` | `0x639df958` | emit iff ret 0x63d68376 != 0 (call 0x639df8e2). Gate: `0x639df8e6 cmp r0, #0` + `0x639df8e8 beq #0x639df9a4` |
| `0x63f5fd74` | `[IMLENCSTAT][SndINF]VIDEO_ENC_GET_ES_NOTIFY` | `0x639df688` | `0x639dfa08` (`0x639dfaa0`=`0x580366`) | `0x639dfa0a` | `0x639dfa10` | emit iff [ret 0x63d67bac (BL 0x639df9b4) + 0x1c] == 1 AND ret 0x63d683a4 (BL 0x639df9c0) != 0. Gates: `0x639df9ba cmp r3, #1` + `0x639df9bc bne #0x639dfa64`, and `0x639df9c4 cmp r0, #0` + `0x639df9c6 beq #0x639dfa64` |
| `0x63f5fddc` | `[IMLENCSTAT][SndINF]VIDEO_ENC_ERROR_NOTIFY` | `0x639dfaa8` | `0x639dfad8` (`0x639dfb70`=`0x5802fe`) | `0x639dfada` | `0x639dfae0` | unconditional (straight-line from entry; first log, no compare/branch before the BL) |
| `0x63f5fe07` | `[IMLENCSTAT]MSG_RESOURCE_VIDEO_ENC_ERROR_NOTIFY result:0x%X` | `0x639dfaa8` | `0x639dfb00` (`0x639dfb74`=`0x580301`) | `0x639dfb02` | `0x639dfb08` | unconditional (emitted immediately after the VIDEO_ENC_ERROR_NOTIFY log; no branch between the two BL sites) |
| `0x63f600de` | `[IMLENCSTAT][SndINF]VIDEO_ENC_ENCODE_PICTURE_COMP` | `0x639dfb7c` | `0x639e01c0` (`0x639e079c`=`0x57ff16`) | `0x639e01c4` | `0x639e01ca` | emit iff (r8 & 0x3000) != 0x3000, r8 = ret 0x639c8384 (call 0x639e0078). Gate: `0x639e00a6 cmp.w r3, #0x3000` + `0x639e00aa bne #0x639e011a` with r3 = r8 & 0x3000 at 0x639e00a2; the ==0x3000 path logs at 0x639e00dc/0x639e0108 and returns via 0x639e04f0 -> 0x639e0762 |
| `0x63f600de` | `[IMLENCSTAT][SndINF]VIDEO_ENC_ENCODE_PICTURE_COMP` | `0x639dfb7c` | `0x639e0596` (`0x639e07e0`=`0x57fb42`) | `0x639e0598` | `0x639e059e` | emit iff (r8 & 0x3000) != 0x3000, r8 = ret 0x639c8384 (call 0x639e0456). Gate: `0x639e0484 cmp.w r3, #0x3000` + `0x639e0488 bne #0x639e04f8` with r3 = r8 & 0x3000 at 0x639e0480 |

## 4. Consumer roles

### 4.1 Reset, fatal-error and command dispatch (6 functions)

- `0x639dca20` (244 B) - reset stop-command action: logs `action_reset_exec_command_stop()`,
  then reads a state word at `r4+0xe970` via `0x639c4690` and logs/steps again when
  `(result & 0x3000)==0x3000`; it calls `0x639dc5b0`/`0x639d9dc4` on the way out.
- `0x639dcd64` (108 B) - queue-reset parameter-event error: consumes the one-byte flag at
  `*r3`; the message is emitted only if the flag was set (`cbz` at `0x639dcd6c` not taken)
  and `0x639dadc4` returns 0 (`cbnz` at `0x639dcd82` not taken).
- `0x639dce40` (72 B) - reset remove-channel action: logs
  `action_reset_exec_command_removech` and calls `0x639dcdcc`.
- `0x639dced4` (80 B) - fatal-error callback: logs `receive fatal_error_callback` and
  notifies `0x639dc5b0`/`0x639d9dc4` with the handle at `[r4,#4]`.
- `0x639dcffc` (908 B) - `config_create_ch_param` matcher/updater over a 168-entry,
  stride-0x28 array at `0x63e3b554`. It logs the incoming `picture_width` (`ldrh [r5,#8]`)
  and `picture_height` (`ldrh [r5,#0xa]`) unconditionally, then scans and emits
  `overwrite ... !` / `found ... index:%d` on the `[r6,#4]==0xffffffff` miss path, and
  `found ... ->fixed` or one of two `[dummy] found ... index:%d` lines on the later
  compare loops (gates in the table). The arrays and three compare loops are the body of
  the function; the exact meaning of the `[r5,#0x18]` and `[r6,#0x14]` fields is not
  established.
- `0x639dd52c` (884 B) - `exec_sys_v` dispatcher: dequeues via `0x639da3c4` (logs
  `state_err` when it returns 0), reads two type bytes at `SP+0x5a`/`SP+0x5b`, switches
  through a `tbh` on kinds 0..3 to `0x639c4dcc`/`0x63d60870`/`0x639c58b8`/`0x639da1c4`/
  `0x639d9fc4`, and logs `check_result error : %0x%X` when `0x63d60846` returns nonzero.

### 4.2 Encoder operation completion handlers (7 functions)

These are per-op completion callbacks. Each builds a small descriptor, logs the op's
`[SndINF]VIDEO_ENC_*_COMP` trace unconditionally in its own block, then either copies a
0xc/0x38/0x90-byte completion record into the encoder context (reached through
`0x63d67bac`, field `+0x10`) and returns 1, or logs a tail error and calls `0x639e2714`.

| Function | Size | Op / decisive facts |
| --- | ---: | --- |
| `0x639ddd0c` | 872 B | OPEN_COMP: re-inits state (`0x30` memset + `0x639d82a0`/`0x63d6bcf4`/`0x63d6ba7a`/`0x63d6085e`), logs the completion plus ~13 fields, copies a 0x38 record. |
| `0x639de074` | 288 B | CLOSE_COMP: builds a 0xc descriptor with `0x63d6bd2c`, copies 0xc. |
| `0x639de194` | 288 B | INITIALIZE_COMP: descriptor `0x63d6bd54`, tagged string at trace 0x244. |
| `0x639de2b4` | 288 B | FINALIZE_COMP: descriptor `0x63d6bd7c`, tagged string at trace 0x25a. |
| `0x639de3d4` | 1780 B | START_COMP: mode byte from {4,5,9,0xa}, 0x88-byte record (`0x63d6bda4` + `0x63ac8054` + `0x63ac7970`), 0x90 copy. The tagged log block is entered only when `0x639d6c98` returned nonzero (`cbnz` at `0x639de7d0`). |
| `0x639deac8` | 340 B | STOP_COMP variant A: descriptor `0x63d6bdd4`, logs `[r1+4]`/`[r1+5]` at trace 0x32d, tagged string at 0x333. |
| `0x639dec1c` | 424 B | STOP_COMP variant B: same descriptor, tagged string at 0x313; afterwards optionally logs `ctx+0xec00+0x1b0`/`+0x1b4`. |

The two STOP functions emit the identical string from different build sites; whether both
are reachable in one flow is not established.

### 4.3 Action, notify and picture-loop handlers (9 functions)

- `0x639dedc4` (228 B) - "immediately" SET_QOS completion: resolves the channel, logs the
  QOS trace, and emits `SET_QOS_PARAM_COMP` at the merge `0x639dee32`; the only branch
  (`cbz` at `0x639dedf6`) guards the `dataflow_infra_err` path.
- `0x639def9c` (284 B) - "static" SET_QOS: applies the second argument through `0x63d683be`,
  builds the same trace, and emits the same string at merge `0x639df03e`.
- `0x639df0b8` (544 B) - WHISTLE SET_GOP_MODE completion: dispatches on `0x63d6817e` and
  `[r6+0x10]`, then emits at merge `0x639df1cc`.
- `0x639df2d8` (292 B) - RESET completion for the removed channel: emits
  `VIDEO_ENC_RESET_COMP` and posts the reset resource message (`0x63d6bb62`).
- `0x639df3fc` (288 B) - RESET completion for the reset command: same string, different
  build site, then posts the reset message.
- `0x639df51c` (364 B) - RELEASE_PICTURE notify: classifies the IMOLA result code in
  `byte [r1]` (separate logs), then emits `RELEASE_PICTURE_NOTIFY` at merge `0x639df5b0`.
- `0x639df688` (1056 B) - DMA330 / GET_ES notify: emits `GET_ES_NOTIFY` from three sites,
  gated by `(r0 & 0x3000) != 0x3000`, by `0x63d68376 != 0`, and by `[0x63d67bac()+0x1c]==1
  && 0x63d683a4 != 0`.
- `0x639dfaa8` (212 B) - ERROR notify: emits `VIDEO_ENC_ERROR_NOTIFY` and
  `MSG_RESOURCE_VIDEO_ENC_ERROR_NOTIFY result:0x%X` back-to-back, unconditionally, then
  looks up the error object via `0x63d68770`.
- `0x639dfb7c` (3212 B) - `encode_picture_loop`: two structurally parallel sub-pipelines
  each call `0x639c8384` and emit `ENCODE_PICTURE_COMP` only when `(ret & 0x3000) != 0x3000`
  (`cmp.w ... #0x3000` at `0x639e00a6`/`0x639e0484`). The 3212-byte body is described
  structurally, not decompiled.

## 5. Reproduce

```text
PYTHONPATH=tools/research python3 - <<'PY'
import capstone, struct, sqlite3
data = open('artifacts/qemu-a6400/inputs-a/av-cam.bin','rb').read()
BASE = 0x635c6000
db = sqlite3.connect('loop/scratch/avcam-map/avcam_map.sqlite')
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
md.detail = True; md.skipdata = True
targets = {va for (va,) in db.execute(
    "select distinct s.va from string_tag st join string s on s.va=st.string_va "
    "where st.tag='IMLENCSTAT'")}
for fn, size in db.execute("select va,size from function"):
    for ins in md.disasm(data[fn-BASE:fn-BASE+size], fn):
        if not ins.mnemonic.startswith('ldr'):
            continue
        mem = next((o.mem for o in ins.operands
                    if o.type == capstone.arm.ARM_OP_MEM
                    and o.mem.base == capstone.arm.ARM_REG_PC), None)
        if mem is None:
            continue
        pool = ((ins.address + 4) & ~3) + mem.mem.disp
        word = struct.unpack_from('<I', data, pool - BASE)[0]
        # then the following ADD Rd,pc: target = word + add_va + 4
PY
```

Every pair in section 3 was produced by that scan; the second step (the `ADD Rd,pc`
target) turns a pool word into a string address.

## 6. Alternative explanations and limitations

- The `dd8f8d0c` capture differs from the tracked `90d515cf` updater build; VAs are not
  interchangeable. The old `ECS encode op=0x1B (E0715)` note is kept only as history.
- `DECOMPILED` means the 22 consumer bodies and the string attribution were read. It is
  not a full ABI or state-machine proof, so no item is `SPEC_READY`.
- The config array layout at `0x63e3b554`, the encoder context fields reached through
  `0x63d67bac`, the `0x3000` result class, the IMOLA result codes, and the two STOP
  variants' reachability are not established by these instructions.
- No `IMLENCSTAT` string is left unresolved: the full-image scan accounts for 26 / 26.

## 7. Next experiment

Promote the remaining shard-2D `LOCATED` tags on the same build, largest first:
`SFRS` (102 / 209 refs), `SFRA` (66 / 107), `SFR` (14 / 34), `RC` (8 / 12), one tag per
slice. All are static reads on the same image.
