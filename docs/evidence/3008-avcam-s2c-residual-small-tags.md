# E3008 - S2C residual small tags: `CMP`, `CMR`, `STAPLE`, `Staple` on `dd8f8d0c`

2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No
camera, USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`,
16,803,048 bytes, base `0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`. Index
`loop/scratch/avcam-map/avcam_map.sqlite` (image SHA in `meta`). capstone 5.0.7.

This record changes shard `S2C_isp_imaging` items `CMP`, `CMR`, `STAPLE` and
`Staple` from `LOCATED` to `DECOMPILED`. Four read-only workers read disjoint
work-shards; four independent read-only verifiers re-derived every cited site,
pool word and body from the image bytes and the index. All four verifications
passed; the corrections they raised are folded in below (the `0x63856610`
spurious index split, the 32-bit `LDR.W` census gap, and three rejected CMR
sites). No cited site was reverted.

## Method

1. An independent boundary-free sweep decodes every even Thumb halfword: each
   16-bit `LDR Rt,[pc,#imm]` (`0x48xx`) is paired with the next same-`Rt`
   `ADD Rd,pc` (`0x44xx` high-register form) within 48 bytes. The pool word is
   `W` at `((LDR+4)&~3)+imm8*4`; the target is `W + (ADD+4)` with the PC operand
   **not** rounded down. This catches the misaligned-`ADD` sites the index
   `(ADD+4)&~3` rule drops.
2. Each indexed function was then walked linearly with capstone for `ADR`,
   `MOVW`/`MOVT` and 32-bit `LDR.W`-literal forms. The `LDR.W` halfword pass is
   the correction that the first census lacked: 7 genuine `LDR.W`+`ADD pc`
   sites in the Staple family were unresolved by the 16-bit-only matcher.
3. Raw printable runs containing `[CMP]`, `[CMR]`, `[STAPLE]` or `[Staple]`
   were also scanned, so unindexed strings are counted rather than hidden.
4. Each tag's strings were cross-checked against every verified site. Tag counts
   below are the indexed `string_tag` counts; discovered-but-unindexed strings
   are reported separately.
5. Every worker result was re-derived by a separate verifier: raw halfwords,
   pool word, `ADD` site, target, function extent, and every `BL`/`BLX`/`B.W`
   target. The verifiers also confirmed the workers changed no tracked file.

## Summary

| Tag | Indexed strings | Verified strings | Verified sites | Functions | State |
| --- | ---: | ---: | ---: | ---: | --- |
| `CMP` | 25 | 25 | 28 | 13 | `LOCATED -> DECOMPILED` |
| `CMR` | 22 | 22 (+1 unindexed) | 24 accepted / 27 census | 9 genuine (10 index VAs) | `LOCATED -> DECOMPILED` |
| `STAPLE` | 9 | 9 | 9 (7 `LDR` + 2 `LDR.W`) | 2 | `LOCATED -> DECOMPILED` |
| `Staple` | 49 | 49 | 60 (55 `LDR` + 5 `LDR.W`) | 8 | `LOCATED -> DECOMPILED` |

The four tags share no function outside the two panorama-staple entries
(`0x637836E8`, `0x637838D6`), which serve both `STAPLE` and `Staple`.

## `CMP` (`LOCATED -> DECOMPILED`)

All 25 indexed `[SFRA][CMP]`/`[SFRS][CMP]` formats have a verified static
consumer. 28 verified `LDR`+`ADD` sites in 13 functions; 0 rejects.

| String | Text | Consumer site (function) |
| --- | --- | --- |
| `0x63f7780c` | [SFRS][CMP] ***SET_PATH_CMP(0x%02x)*** | `0x63a90312` in `0x63a902f8` |
| `0x63f7798c` | [SFRA][CMP] ***GET_INFO_CMP*** | `0x63a90d80` in `0x63a90c38` |
| `0x63f779fb` | [SFRA][CMP] ***SET_PATH_CMP(OPEN)*** | `0x63a90e4e` in `0x63a90c38` |
| `0x63f77a40` | [SFRA][CMP] ***SET_SA_NOTIFY_CMP*** | `0x63a90ec6` in `0x63a90c38` |
| `0x63f77a84` | [SFRA][CMP] ***GET_SA_RESULT_CMP*** | `0x63a90eea` in `0x63a90c38` |
| `0x63f77ac9` | [SFRA][CMP] ***SET_JPEG_PARAM_CMP*** | `0x63a90f12` in `0x63a90c38` |
| `0x63f77b09` | [SFRA][CMP] ***GET_JPEG_CMP*** | `0x63a90f3a` in `0x63a90c38` |
| `0x63f77b43` | [SFRA][CMP] ***CMD_JPEG_CMP*** | `0x63a90f86` in `0x63a90c38` |
| `0x63f77b81` | [SFRA][CMP] ***CMD_LIVEVIEW_CMP*** | `0x63a90faa` in `0x63a90c38` |
| `0x63f77bc8` | [SFRA][CMP] ***LiveView SET_JPEG_CMP*** | `0x63a90fd6` in `0x63a90c38` |
| `0x63f77c24` | [SFRA][CMP] ***SET_PATH_CMP(CLOSE)*** | `0x63a912c6` in `0x63a912b0`; `0x63a91ce2` in `0x63a91ca8`; `0x63a92c82` in `0x63a92bfc` |
| `0x63f783f0` | [SFRA][CMP] ***SET_PATH_CMP(JPEG CLOSE)*** | `0x63a92200` in `0x63a921c0` |
| `0x63f78b44` | [SFRA][CMP] ***SET_PATH_CMP(SA CLOSE)*** | `0x63a93ec6` in `0x63a93e88`; `0x63a940d8` in `0x63a94098` |
| `0x63f7a2b7` | [SFRS][CMP] ***SET_PATH_EFFECTMOVIEREC_Initialize_COMP | `0x63a97ec2` in `0x63a97bbc` |
| `0x63f7a2ee` | [SFRS][CMP] ***SET_PATH_EFFECTMOVIEREC_MANAGER_SRC_RELEASE_DONE | `0x63a97f50` in `0x63a97efc` |
| `0x63f7a370` | [SFRS][CMP] ***SET_PATH_EFFECTMOVIEREC_MANAGER_VFX_RELEASE_DONE | `0x63a97f8a` in `0x63a97efc` |
| `0x63f7a3f2` | [SFRS][CMP] ***SET_PATH_EFFECTMOVIEREC_MANAGER_FINALIZE_COMP | `0x63a98062` in `0x63a97efc` |
| `0x63f7a5d0` | [SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_Finalize | `0x63a98742` in `0x63a986e6` |
| `0x63f7a601` | [SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_RC/SRC_FREECLOSE_DONE | `0x63a98754` in `0x63a986e6` |
| `0x63f7a67f` | [SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_WORKBUFFER_FREECLOSE_DONE | `0x63a9879e` in `0x63a986e6` |
| `0x63f7a714` | [SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_Finalize0 | `0x63a987ec` in `0x63a986e6` |
| `0x63f7a746` | [SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_Finalize1 | `0x63a98802` in `0x63a986e6` |
| `0x63f7a778` | [SFRS][CMP] ***SET_PATH_MOTIONSHOTVIDEO_Finalize_COMP | `0x63a98856` in `0x63a986e6` |
| `0x63f7af5c` | [SFRS][CMP] ***SET_PATH_SUPERSTABLEMOVIE_Initialize_COMP SaAcquiredId:%02d | `0x63a99de6` in `0x63a99812` |
| `0x63f7b170` | [SFRS][CMP] ***SET_PATH_SUPERSTABLEMOVIE_Finalize_COMP | `0x63a9a1f0` in `0x63a99ed6` |

Behaviour read from the bodies:

- `0x63A902F8` is the `SET_PATH_CMP` virtual-dispatch helper: it calls
  `[arg3+8]`, reads the 16-bit code at `[ret+4]`, logs the format via
  `0x63C26E94`, and submits a 12-byte (`id 0x2a8`) or 8-byte (`id 0x2af`)
  packet to `0x63D96F14`.
- `0x63A90C38` is the `ScalarInfraAsyncMain` pump: it initializes queue objects
  and dispatches each recognized message type to a handler, logging the ten
  `[SFRA][CMP]` banners at the sites in the table.
- `0x63A912B0`, `0x63A91CA8`, `0x63A92BFC` and `0x63A921C0` are close helpers;
  three share `0x63F77C24` and the JPEG-close path logs `0x63F783F0`.
- `0x63A93E88`/`0x63A94098` close the SA path and log `0x63F78B44`.
- `0x63A97BBC`/`0x63A97EFC` initialize and tear down `EffectMovieRec`,
  acquiring/releasing SRC and VFX and logging `0x63F7A2B7/A2EE/A370/A3F2`.
- `0x63A986E6` finalizes `MotionShotVideo` (six formats, including RC/SRC and
  work-buffer free paths).
- `0x63A99812`/`0x63A99ED6` initialize and finalize `SuperStableMovie`
  (SA open/acquire and finalize, including `0x63F7AF5C` with `SaAcquiredId`).

The index `string_ref` table is incomplete for this tag (for example it omits
`0x63F7A601`, `0x63F7A714` and `0x63F7A746` for `0x63A986E6` and `0x63F78B44`
for `0x63A94098`); the raw re-decode above is authoritative and agrees with the
four verifiers.

## `CMR` (`LOCATED -> DECOMPILED`)

All 22 indexed `[CMR]` formats have a verified static consumer. 24 accepted
sites; 3 census sites rejected. 10 index function VAs, of which 9 are genuine:
`0x63856610` is a spurious index split (see below).

| String | Text | Consumer site (function) |
| --- | --- | --- |
| `0x63f18286` | EC: [CMR] job_LENS_CMR_ExtInt_PI_dis( intID=%d ) dis_int return %d | `0x6385558e` in `0x6385557c`; `0x638561c4` in `0x63855dd4` |
| `0x63f182de` | [CMR] CMR sequence state is UNKNOWN value -> 0x%x | `0x638557c6` in `0x6385574e` |
| `0x63f18310` | EC: [CMR] Timer INIT failed. OsalErr -> %d | `0x63855a70` in `0x638559ba` |
| `0x63f1833b` | EC: [CMR] Timer Get NG (unindexed) | `0x63855a7a` in `0x638559ba` |
| `0x63f18353` | EC: [CMR] Timer CANCEL failed. OsalErr -> %d | `0x63855cb4` in `0x63855c62` |
| `0x63f18380` | EC: [CMR] Timer FREE failed. OsalErr -> %d | `0x63855d88` in `0x63855c62` |
| `0x63f183ab` | EC: [CMR] Time of Int PI1 %ld usec | `0x63856122` in `0x63855dd4` |
| `0x63f183ce` | EC: [CMR] Time of Int PI2 %ld usec | `0x6385614c` in `0x63855dd4` |
| `0x63f183f1` | EC: [CMR] Time of Int RTG %ld usec | `0x63856176` in `0x63855dd4` |
| `0x63f18414` | EC: [CMR] Timer START failed. sui_RtgIntCh -> 0x%x | `0x6385618a` in `0x63855dd4` |
| `0x63f18447` | EC: [CMR] Timer START failed. RTG::SetInterruption() returned ERR | `0x63856196` in `0x63855dd4` |
| `0x63f18489` | EC: [CMR] Timer START failed. OsalErr -> %d | `0x638561a4` in `0x63855dd4` |
| `0x63f184b5` | EC: [CMR] !! Timer takes over 36msec to Brake CMR (%ld usec) | `0x6385624e` in `0x63855dd4` |
| `0x63f184f2` | EC: [CMR] cmrPosInstruction is UNKNOWN value -> 0x%x | `0x638562b6` in `0x63855dd4` |
| `0x63f18527` | [CMR] State ended in ERROR, but "errState" is NOT set. | `0x63856812` in `0x63855dd4` continuation |
| `0x63f1855e` | EC: [CMR] InOutMoveError = %02x, %02x, %02x | `0x63856834` in `0x63855dd4` continuation |
| `0x63f1858a` | [CMR] cmrOnoff_1d is UNKNOWN value -> 0x%x | `0x638568ac` in `0x63855dd4` continuation |
| `0x63f185b5` | [CMR] cmrInOutCurrentStatus is UNKNOWN value -> 0x%x | `0x6385690c` in `0x63855dd4` continuation |
| `0x63f18671` | [EC][CMR] Astra<->CMRBonobo Initial 0A Com Err | `0x6385a678` in `0x6385a23c` |
| `0x63f186a0` | [EC][CMR] Astra<->CMRBonobo Download Err | `0x6385a6aa` in `0x6385a23c` |
| `0x63f186c9` | [EC][CMR] Astra<->CMRBonobo SIO Com Err | `0x6385a6dc` in `0x6385a23c` |
| `0x63f186f1` | [EC][CMR] CMRBonobo Abnormal Elec Currency Err | `0x6385a712` in `0x6385a23c` |
| `0x63f18720` | [EC][CMR] CMRBonobo Thermistor Err | `0x6385a74e` in `0x6385a23c` |

Behaviour read from the bodies:

- `0x6373C58C` is a command/state dispatcher on the event byte `[r0]`
  (`0x01..0xee` jump table). Its census site resolves to `0x63F18585`, the
  `%02x` inside `0x63F1855E`, not the full message.
- `0x6385557C` disables one CMR external interrupt and logs the `intID` and
  status on failure.
- `0x6385574E` maps a CMR sequence-state value `0..7` through a `TBB` table to
  `r0=0x1811`, `r1=1..8`, and logs the unknown-state format otherwise.
- `0x638559BA` lazily creates the CMR OSAL timer and logs `0x63F18310`; on the
  failing `Get` path it logs the unindexed `0x63F1833B`. `0x63855C62` cancels
  and frees it, logging `0x63F18353`/`0x63F18380`.
- `0x63855DD4` is the CMR interrupt/timer handler: it snapshots the global CMR
  object at `0x6431A2F8`, measures PI1/PI2/RTG interrupt latency, starts timer
  channels, warns when the brake path exceeds 36 ms, and handles unknown
  instruction values. Its continuation at `0x63856618` (reached by `bne.w`
  `0x63856488`) handles the error-state and `InOutMoveError` formats.
- `0x6385A23C` is the CMRBonobo communication/status supervisor; the five
  `0x63F18671..0x63F18720` strings latch the initial/download/SIO/over-current/
  thermistor errors.
- `0x63946398` formats snapshot bytes with `%02x` (`0x63F18585`), so its census
  site is not a full-message consumer.

Census corrections:

- The index lists `0x63856610` as a separate function of size 1048. Its first
  words are literal words (`0x63856610=0x00bdb54c`, `0x63856614=0x00ac3e72`,
  read by `0x63856466`/`0x63856480`); coherent code starts at `0x63856618`,
  reached by `bne.w` at `0x63856488` inside `0x63855DD4` (size 2104, ending
  `0x6385660C`). The four continuation strings are therefore attributed to
  `0x63855DD4`; the genuine function count is 9.
- Three census sites are rejected: `0x6373C900`, `0x63946474` and `0x63A9D960`
  all recompute to `0x63F18585` (`0x63F1855E` + 39, the third `%02x`), not the
  message start. (`0x6373C900`: pool `0x6373CC54=0x7dbc7b`, add
  `0x6373C906`; `0x63946474`: pool `0x639464B4=0x5d2107`, add `0x6394647A`;
  `0x63A9D960`: pool `0x63A9DC00=0x47ac1d`, add `0x63A9D964`.)
- `0x63F1833B` (`EC: [CMR] Timer Get NG\n`) is in the image but absent from the
  sqlite `string` table; it is consumed at `0x63855A7A` (pool
  `0x63855AB4=0x6c28bb`, add `0x63855A7C`).

## `STAPLE` and `Staple` (`LOCATED -> DECOMPILED`)

All 9 `STAPLE` and all 49 `Staple` indexed strings have a verified static
consumer in the panorama-staple family. The family spans `0x637830A0`,
`0x63783110`, `0x6378314C`, `0x63783188`, `0x637836E8`, `0x6378374C`,
`0x637838D6` and `0x637847F4`.

The first census was 16-bit-only and therefore reported 6 strings as "no-site".
They are not orphans: they are consumed by 32-bit Thumb-2 `LDR.W Rt,[pc,#imm12]`
followed by `ADD pc`, verified independently:

| String | Site | Instruction | Pool / word | ADD pc | Target |
| --- | --- | --- | --- | --- | --- |
| `0x63f077ff` | `0x63783914` | `ldr.w r1,[pc,#0xb24]` | `0x6378443c` / `0x783ee1` | `0x6378391a` | `0x63f077ff` |
| `0x63f0781e` | `0x63783930` | `ldr.w r1,[pc,#0xb0c]` | `0x63784440` / `0x783ee4` | `0x63783936` | `0x63f0781e` |
| `0x63f0783f` | `0x63783966` | `ldr.w r1,[pc,#0xadc]` | `0x63784444` / `0x783ecb` | `0x63783970` | `0x63f0783f` |
| `0x63f07868` | `0x63783f76` | `ldr.w r1,[pc,#0x4e0]` | `0x63784458` / `0x7838e2` | `0x63783f82` | `0x63f07868` |
| `0x63f078d7` | `0x63783fe2` | `ldr.w r1,[pc,#0x478]` | `0x6378445c` / `0x7838e7` | `0x63783fec` | `0x63f078d7` |
| `0x63f07938` | `0x63784014` | `ldr.w r1,[pc,#0x448]` | `0x63784460` / `0x78391a` | `0x6378401a` | `0x63f07938` |

A seventh `LDR.W` site, `0x63784048` -> `0x63F0795B` (`[TRK]: [Staple] image
Error`), is also verified; the same string has two further 16-bit sites at
`0x63784080`/`0x637840BA`.

`STAPLE` (9 strings, 9 sites: 7 `LDR` + 2 `LDR.W`):

| String | Text | Consumer site (function) |
| --- | --- | --- |
| `0x63f076f1` | [TRK]: [STAPLE] <comp_cbfunc> osal_handle == NULL | `0x637836f4` in `0x637836e8` |
| `0x63f077ff` | [TRK]: [STAPLE] CAM_MODE_CLOSE | `0x63783914` in `0x637838d6` |
| `0x63f0781e` | [TRK]: [STAPLE] STATE ERROR : %d | `0x63783930` in `0x637838d6` |
| `0x63f07f39` | [TRK]: [STAPLE] GetHundleMMU Input error | `0x637845bc` in `0x637838d6` |
| `0x63f07f62` | [TRK]: [STAPLE] mmu make param error %x | `0x63784618` in `0x637838d6` |
| `0x63f07fb1` | [TRK]: [STAPLE] SetMmu - MMU_HANDLE CloseError :0x%x | `0x6378471e` in `0x637838d6` |
| `0x63f07fe6` | [TRK]: [STAPLE] SetMmu - MMU_HANDLE OpenError :0x%x | `0x63784726` in `0x637838d6` |
| `0x63f0801a` | [TRK]: [STAPLE] ddl_saCalcStart(): %d | `0x6378475a` in `0x637838d6` |
| `0x63f08040` | [TRK]: [STAPLE] SA activation error:%d | `0x6378477e` in `0x637838d6` |

`Staple` (49 strings, 60 sites: 55 `LDR` + 5 `LDR.W`):

| String | Text | Consumer site (function) |
| --- | --- | --- |
| `0x63f07599` | [TRK]: [Staple] Message Alloc Error | `0x637830b8` in `0x637830a0` |
| `0x63f075bd` | [TRK]: [Staple] Stop Message Alloc Error | `0x6378311c` in `0x63783110`; `0x63783158` in `0x6378314c`; `0x63783194` in `0x63783188` |
| `0x63f07723` | [TRK]: [Staple] abort error_code: %d, %d | `0x6378372e` in `0x637836e8` |
| `0x63f0774c` | [TRK]: [Staple] abort error_status: %d, %d | `0x63783738` in `0x637836e8` |
| `0x63f07777` | [TRK]: [Staple] int_factor: %d | `0x6378377a` in `0x6378374c` |
| `0x63f07796` | [TRK]: [Staple] error_code: %d | `0x637837a4` in `0x6378374c` |
| `0x63f077b5` | [TRK]: [Staple] error_status: %d | `0x637837c4` in `0x6378374c` |
| `0x63f077d6` | [TRK]: [Staple] mmu handle free error:%d | `0x637838a8` in `0x6378374c` |
| `0x63f0783f` | [TRK]: [Staple] work memory error:%d, %d | `0x63783966` in `0x637838d6` (LDR.W) |
| `0x63f07868` | [TRK]: [Staple] Work null pointer[%d] : 0x%08x, ... | `0x63783f76` in `0x637838d6` (LDR.W) |
| `0x63f078d7` | [TRK]: [Staple] Work Alignment Error[%d]: 0x%08x, ... | `0x63783fe2` in `0x637838d6` (LDR.W) |
| `0x63f07938` | [TRK]: [Staple] pYc Error: 0x%x@%d | `0x63784014` in `0x637838d6` (LDR.W) |
| `0x63f0795b` | [TRK]: [Staple] image Error : (w:%d,h:%d,b:%d)@%d | `0x63784048` (LDR.W), `0x63784080`, `0x637840ba` in `0x637838d6` |
| `0x63f0798d` | [TRK]: [Staple] image_level error : %d | `0x637840dc` in `0x637838d6` |
| `0x63f079b4` | [TRK]: [Staple] norm_ratio_inv : %d@%d | `0x637840f2` in `0x637838d6` |
| `0x63f079db` | [TRK]: [Staple] responseMaskRadius : %d@%d | `0x6378411c` in `0x637838d6` |
| `0x63f07a06` | [TRK]: [Staple] basePatch<->angle error : (w:%d,h:%d) angle:%d | `0x63784132`, `0x63784142` in `0x637838d6` |
| `0x63f07a45` | [TRK]: [Staple] basePatch size : (w:%d,h:%d) | `0x6378417a` in `0x637838d6` |
| `0x63f07a72` | [TRK]: [Staple] basePatch error : (x:%d, w:%d) image_w:%d | `0x637841aa` in `0x637838d6` |
| `0x63f07aac` | [TRK]: [Staple] basePatch error : (y:%d, h:%d) image_h:%d | `0x637841e2` in `0x637838d6` |
| `0x63f07ae6` | [TRK]: [Staple] Band error : %d, %d, %d, %d | `0x637841fe` in `0x637838d6` |
| `0x63f07b12` | [TRK]: [Staple] colorPatch size : (x:%d,w:%d) | `0x6378422c` in `0x637838d6` |
| `0x63f07b40` | [TRK]: [Staple] colorPatch size : (y:%d,h:%d) | `0x63784240` in `0x637838d6` |
| `0x63f07b6e` | [TRK]: [Staple] colorPatch size : (w:%d,h:%d) | `0x63784288` in `0x637838d6` |
| `0x63f07b9c` | [TRK]: [Staple] faceAngle :%d | `0x63784296` in `0x637838d6` |
| `0x63f07bba` | [TRK]: [Staple] clipHog :%d | `0x637842aa` in `0x637838d6` |
| `0x63f07bd6` | [TRK]: [Staple] trainFgRatio > trainNaRatio : (%d, %d) | `0x637842d4` in `0x637838d6` |
| `0x63f07c0d` | [TRK]: [Staple] histMergeFactor_fg, histMergeFactor_bg : (%d, %d) | `0x637842f6` in `0x637838d6` |
| `0x63f07c4f` | [TRK]: [Staple] trainNaRatio : (%d) | `0x6378430c` in `0x637838d6` |
| `0x63f07c73` | [TRK]: [Staple] trainFgRatio : (%d) | `0x6378431a` in `0x637838d6` |
| `0x63f07c97` | [TRK]: [Staple] detectSearchRatio : (%d) | `0x6378432a` in `0x637838d6` |
| `0x63f07cc0` | [TRK]: [Staple] color_respMergeMethod : (%d) | `0x63784338` in `0x637838d6` |
| `0x63f07ced` | [TRK]: [Staple] respMergeParam : (%d) | `0x6378434a`, `0x637843e6`, `0x6378455e` in `0x637838d6` |
| `0x63f07d13` | [TRK]: [Staple] df_socre_param : (%d) | `0x63784376` in `0x637838d6` |
| `0x63f07d39` | [TRK]: [Staple] af_area_num : (%d) | `0x6378438c`, `0x637843fe`, `0x6378441e`, `0x6378442e` in `0x637838d6` |
| `0x63f07d5c` | [TRK]: [Staple] af_area_w, af_area_w : (%d, %d) | `0x637843a4` in `0x637838d6` |
| `0x63f07d8c` | [TRK]: [Staple] af_area_diff_w : (%d) | `0x637843b6` in `0x637838d6` |
| `0x63f07db2` | [TRK]: [Staple] af_area_diff_h : (%d) | `0x637843c6` in `0x637838d6` |
| `0x63f07dd8` | [TRK]: [Staple] respMergeMethod : (%d) | `0x637843d6`, `0x6378454c` in `0x637838d6` |
| `0x63f07dff` | [TRK]: [Staple] defocus : (%d) | `0x637843f0` in `0x637838d6` |
| `0x63f07e1e` | [TRK]: [Staple] score_table : (%d) | `0x6378440c` in `0x637838d6` |
| `0x63f07e41` | [TRK]: [Staple] Work Alignment Error: 0x%x, 0x%x, 0x%x | `0x63784504` in `0x637838d6` |
| `0x63f07e78` | [TRK]: [Staple] Work Alignment Error: 0x%x | `0x63784522` in `0x637838d6` |
| `0x63f07ea3` | [TRK]: [Staple] response_ext : (%d) | `0x63784540` in `0x637838d6` |
| `0x63f07ec7` | [TRK]: [Staple] staple_psr_calc_target : (%d) | `0x63784574` in `0x637838d6` |
| `0x63f07ef5` | [TRK]: [Staple] psr_offset : (%d) | `0x63784584` in `0x637838d6` |
| `0x63f07f17` | [TRK]: [Staple] init_color : (%d) | `0x63784598` in `0x637838d6` |
| `0x63f07f8a` | [TRK]: [Staple] Message Alloc Error:%d | `0x63784644` in `0x637838d6` |
| `0x63f08067` | [TRK]: [Staple] ddl_saCalcCancel:%d | `0x63784850` in `0x637847f4` |

Behaviour read from the bodies:

- `0x637830A0` reserves a `0x1dc`-byte message, writes header bytes
  `[1,0,0x1f]`, copies `0x1c4` bytes and appends three arguments; it logs
  `0x63F07599` when the reserve fails. `0x63783110`/`0x6378314C`/`0x63783188`
  are the three 3-byte stop-message subtypes `0x20`/`0x21`/`0x22`, all logging
  `0x63F075BD` on allocation failure.
- `0x637836E8` is the `comp_cbfunc` callback. It reads the OSAL handle through
  the unindexed accessor `0x637835E0`; when zero it logs `0x63F076F1`. Its
  range also contains a distinct prologue-less leaf entry at `0x63783728`
  (`ldrb r2,[r0,#6]; ldrb r3,[r0,#7]; ...`) that logs the two abort formats
  `0x63F07723`/`0x63F0774C`.
- `0x6378374C` is the abort/cleanup handler: it selects one of the
  `int_factor`/`error_code`/`error_status` logs by mode, builds a `0x106` or
  `0x506` message, cancels a timer, and frees the MMU handle (logging
  `0x63F077D6` on failure).
- `0x637838D6` (3870 bytes) is the main Staple validator/config builder: it
  logs `CAM_MODE_CLOSE` when the global is null, `STATE ERROR` when the `0x20`
  allocation fails, then obtains work memory and fills two `0x114`-stride
  descriptor blocks. Per band it checks the eight work pointers for NULL and
  `0x1f` alignment, then validates image/patch/band/colorPatch/af_area/
  response and alignment fields with the formats listed above.
- `0x637847F4` is the cancel-message sender; it builds the `0x14`-byte
  `ddl_saCalcCancel` request and logs `0x63F08067` if `0x63D8F2E6` fails.

Stale-note correction: the previous `STAPLE` note cited the older `90d515cf`
build (`0x637749D0`, `0x63774BBE`, strings `0x63EF01E8`/`0x63EF02F6`). On
`dd8f8d0c` those VAs do not carry this consumer set; the live strings are
`0x63F076F1..0x63F08040` and the live consumers are the eight functions above.

## Verification

- Four workers, each confined to one disjoint work-shard: `CMR` (10 index VAs),
  `CMP` part A (6), `CMP` part B (7), `STAPLE`+`Staple` (8).
- Four independent read-only verifiers re-decoded every cited site from raw
  halfwords (both 16-bit `LDR` and 32-bit `LDR.W` forms), recomputed the pool
  word and `ADD-PC` target, checked every `BL`/`BLX`/`B.W` target, checked the
  function extents, and confirmed no tracked file was modified.
- Verifier corrections folded in: the `0x63856610` spurious split; the 3
  rejected CMR `%02x` sites; the 32-bit `LDR.W` census gap; and two prose
  corrections in the CMP part-B work notes (two string pools sit in
  post-function literal gaps, and `0x63A99812` reaches its shared epilogue
  through six 16-bit `b` branches). None of these changes a tag grade.
- Result: `CMP` 25/25, `CMR` 22/22 (+1 unindexed), `STAPLE` 9/9, `Staple` 49/49
  indexed strings attributed; no cited site reverted.

## Limits

- Static analysis only. The bodies were read as instruction traces; no runtime
  replay was executed for this record. Object meanings beyond the loaded fields
  and logged formats are not claimed.
- Function boundaries are the index `function` rows except where corrected
  above (`0x63856610` spurious; `0x63783728` prologue-less leaf inside
  `0x637836E8`). Literal pools and data islands at the end of the large bodies
  (`0x63784438..0x637844F3`, `0x637847B4..0x637847F3`) are not instructions.
- The index `string_ref` table is incomplete for `CMP`; the raw re-decode is the
  census of record for this tag.
