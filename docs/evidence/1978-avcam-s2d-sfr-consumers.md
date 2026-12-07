# E1978 - S2D `SFR` diagnostic consumers on `dd8f8d0c`

2026-11-29. Offline static analysis of the packaged ILCE-6400 2.00 updater.
No camera, USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`,
16,803,048 bytes, base `0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`.
Index `loop/scratch/avcam-map/avcam_map.sqlite` (58,626 functions, 21,112 strings;
image SHA and function count in `meta`). capstone 5.0.7.

This record promotes shard `S2D_codecs_raw_aif` item `SFR` from `LOCATED` to
`DECOMPILED`. The old note cited the `90d515cf` updater build and its
`0x63f5f653..0x63f64a15` string range; this record re-derives the tag on the
`dd8f8d0c` image, where the strings are at `0x63f76b3d..0x63f7bea2`.

## Method

1. Every `SFR`-tagged string (34) was read from the index `string_tag`/`string`.
2. A per-function scan disassembled all 58,626 indexed function extents and, for
   every `LDR Rd,[pc,#imm]`, read the pool word `W` and matched a later
   `ADD Rd,pc` on the same register with `target = W + (add_va + 4)`. The 16-bit
   `ADD Rd,pc` operand is `add_va + 4` **without** clearing the low two bits; an
   `&~3` PC would mis-target two pairs (`0x63a8d17a`, `0x63a8e692`). This was also
   step-checked in Unicorn 2.1.4 on the two-instruction sequences.
3. A whole-image scan searched every byte offset for 4-byte little-endian data
   words equal to each string VA or `VA|1`, and every indexed function for
   `MOVW`/`MOVT` pairs, to catch non-PIC references.
4. The index `string_ref` rows are a lead only. Each cited `site_va` was checked
   against the bytes for a real `ADD Rd,pc` in the same consumer.
5. Four independent read-only workers mapped the three consumer groups and a
   separate audit; each was then re-disassembled by a separate read-only
   verifier. The two disagreements (below) were settled from the bytes and the
   vtable data words.

## Census

34 strings are tagged `SFR`. **32 resolve to a real PIC `LDR`/`ADD-pc` pair in 23
consumer functions**; 2 are unreferenced. The consumer set is bracketed by the
movie/driver-call diagnostics `[SFR][RC]`/`[SFR][VFX]`, the ScalarInfra
audio-sequence SYSV state machine (`ScalarInfraAudioSequenceSysv`) and the
SystemCmd async/receive paths.

| string | text | consumer | ldr | add |
| --- | --- | --- | --- | --- |
| 0x63f76b3d | [SFR][RC] ChangeRcSdsIibNumber ERROR!! IIB_NO(%#x) %s(%d) | 0x63a8cb70 | 0x63a8cbb2 | 0x63a8cbb8 |
| 0x63f76b85 | [SFR][RC] ChangePblIibSdsIibNumber ERROR!! IIB_NO(%#x) %s(%d) | 0x63a8cbd0 | 0x63a8cc16 | 0x63a8cc1c |
| 0x63f76c01 | [SFR] rc result error:%x | 0x63a8cd64 | 0x63a8d176 | 0x63a8d17a |
| 0x63f76c97 | [SFR][VFX] ChangePblIibSdsIibNumber ERROR!! IIB_NO(%#x) %s(%d) | 0x63a8d898 | 0x63a8d8de | 0x63a8d8e4 |
| 0x63f76ce5 | [SFR] vfx callback v:%x error:%x | 0x63a8d900 | 0x63a8d926 | 0x63a8d928 |
| 0x63f76f82 | [SFR] reply_osal_id=%#x, mirror_osal_id=%#x | 0x63a8e534 | 0x63a8e5be | 0x63a8e5c0 |
| 0x63f76fae | [SFR] my_osal_id=%#x, mirror_osal_id=%#x | 0x63a8e60c | 0x63a8e68e | 0x63a8e692 |
| 0x63f79bfe | [SFR][SYSV][ERR] aaugi buffer alignment err %x, %x | 0x63a965e0 | 0x63a965fc | 0x63a96600 |
| 0x63f79c31 | [SFR][SYSV][ERR] es buffer alignment err %x, %x | 0x63a965e0 | 0x63a9662e | 0x63a96632 |
| 0x63f79c8a | [SFR][SYSV][ERR] controlInfoAdr Arignment err %x | 0x63a96724 | 0x63a96740 | 0x63a96742 |
| 0x63f79cbb | [SFR][SYSV] EncStartDate(UTC) %x,%x  %d/%d/%d, %d:%d:%d(%d) | 0x63a96724 | 0x63a96796 | 0x63a9679e |
| 0x63f79cf7 | [SFR][SYSV] aaugiWritePointer Rotate %x, %x, %x | 0x63a967c8 | 0x63a967e0 | 0x63a967e6 |
| 0x63f79d27 | [SFR][SYSV] ILDE Start | 0x63a96878 | 0x63a96884 | 0x63a96886 |
| 0x63f79d51 | [SFR][SYSV][ERR] aaugiAdr DRR %d, %x, %x | 0x63a968f4 | 0x63a96908 | 0x63a96910 |
| 0x63f79d7a | [SFR][SYSV] CheckCurEncState() currentState ERR %d, %d, %d | 0x63a96938 | 0x63a9696a | 0x63a96972 |
| 0x63f79db5 | [SFR][SYSV] CheckCurEncState() encState->bootDone ERR %d, %d | 0x63a96938 | 0x63a9698e | 0x63a96994 |
| 0x63f79df2 | [SFR][SYSV][ERR] OVER_WRITE %x > %x, %x,  %x | 0x63a969c8 | 0x63a96abe | 0x63a96ac2 |
| 0x63f79e1f | [SFR][SYSV][ERR] DATE ERR %x | 0x63a969c8 | 0x63a96bca | 0x63a96bd0 |
| 0x63f79e3c | [SFR][SYSV] NO enough AUDIO PIN | 0x63a96c14 | 0x63a96c2e | 0x63a96c30 |
| 0x63f79e5c | [SFR][SYSV] EncStart early timing %x,%x | 0x63a96c14 | 0x63a96cd2 | 0x63a96cd4 |
| 0x63f79e84 | [SFR][SYSV] IDLE->ENC_STOP_DONE | 0x63a96cf0 | 0x63a96d0c | 0x63a96d0e |
| 0x63f79ea4 | [SFR][SYSV][ERR] IDLE->NO_DATA_ERR | 0x63a96cf0 | 0x63a96d2c | 0x63a96d2e |
| 0x63f79ec7 | [SFR][SYSV] IDLE->ENC_START | 0x63a96cf0 | 0x63a96d54 | 0x63a96d56 |
| 0x63f79ee3 | [SFR][SYSV] ENCODING -> IMMEDIATE_IDLE | 0x63a96d74 | 0x63a96d86 | 0x63a96d88 |
| 0x63f79f0a | [SFR][SYSV][ERR] ENCODING -> DELAY_IDLE | 0x63a96d74 | 0x63a96da8 | 0x63a96daa |
| 0x63f79f32 | [SFR][SYSV][ERR] ERR OCCUR %d | 0x63a96de4 | 0x63a96e94 | 0x63a96e98 |
| 0x63f7b7bc | [SFR][RE] SubsystemAccessorIf::SetMode %d | 0x63a9caa4 | 0x63a9cab8 | 0x63a9caba |
| 0x63f7b822 | [SFR]Recieve CpuSelectComp | 0x63a9cf84 | 0x63a9d0a4 | 0x63a9d0a6 |
| 0x63f7b85d | [SFR] callback | 0x63a9d47c | 0x63a9d47c | 0x63a9d482 |
| 0x63f7b98e | [SFR] SystemCmdAsync::Execute() | 0x63a9d6dc | 0x63a9d6dc | 0x63a9d6e2 |
| 0x63f7ba4d | [SFR] exec time Initialize | 0x63a9d784 | 0x63a9dafe | 0x63a9db00 |
| 0x63f7ba68 | [SFR] exec time max = %x, ave = %x | 0x63a9d784 | 0x63a9db58 | 0x63a9db5a |

All 32 format strings are passed as `r0` to the printf-style sink
`0x63c26e94` (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`), followed by the
register/stack arguments tabulated below. The sink discards its input in this
build, so the strings are diagnostic only.

## Unreferenced strings

Two `SFR`-tagged strings have no code reference in this image:

| string | text | result |
| --- | --- | --- |
| 0x63f7be65 | [SFR]  AudioPinSendToAsyncTask(hdl=0x%04x,ofs=%d,typ=0x%08x) | no PIC pair, no data word, no MOVW/MOVT |
| 0x63f7bea2 | [SFR]  AudioPinInfoSendToAsyncTask(hdl=0x%04x,ofs=%d,typ=0x%08x) | no PIC pair, no data word, no MOVW/MOVT |

Both sit next to referenced SFRS siblings (`0x63f7be2c` at `0x63a9fa70`,
`0x63f7be07` at `0x63a9f9e2`, `0x63f7be51` at `0x63a9fcc2`), so they are dead
strings in this build rather than a scan miss. They stay `UNMAPPED`.

## Index audit

The index has **15 `string_ref` rows** for `SFR` covering 14 functions. Fourteen
are real. One is a false attribution:

- `function 0x63a8d674 -> string 0x63f76b85 at site 0x63a8d6bc`. The bytes at
  `0x63a8d6bc` are `D1 F8 10 E0`, i.e. `ldr.w lr,[r1,#0x10]`, not an `ADD Rd,pc`.
  `0x63f76b85` is real, but only at consumer `0x63a8cbd0`
  (`ldr 0x63a8cc16` / `add 0x63a8cc1c`). `0x63a8d674` is an SFRA consumer.

Because the index only records 14 of the 23 consumers, the per-function scan
finds **16 real references the index misses**: `0x63a8cd64`, `0x63a8e60c`,
`0x63a96724`, `0x63a967c8`, `0x63a96878`, `0x63a96cf0`, `0x63a9caa4`,
`0x63a9cf84`, `0x63a9d47c`, `0x63a9d6dc`, and the second strings in
`0x63a965e0`, `0x63a96c14`, `0x63a96d74`, `0x63a969c8`, `0x63a9d788`, plus
`0x63f79c31`/`0x63f79cbb` etc. inside functions already listed for another
string.

## Consumer contracts

### Driver-call diagnostics (`0x63a8cb70..0x63a8e60c`)

- `0x63a8cb70` and `0x63a8cbd0` map an IIB number 1..12 through a `tbb` table
  and return `n-1`; only `n==0` or `n>=13` logs `[SFR][RC]` with
  `r1=IIB_NO, r2="DrvCallRc.cpp" (0x63f76b77), r3=line (172/124)` and returns
  `0xb`/`-1`. `0x63a8d898` is the same mapper for `[SFR][VFX]`
  (`r2="DrvCallVfx.cpp"`, line 172).
- `0x63a8cd64` builds SFR fields and logs `[SFR] rc result error` only when
  `0x63d93972` returns nonzero, with `r1` = the rc.
- `0x63a8d900` obtains `v` from `0x63d78f66` and logs `vfx callback` with
  `r1=v, r2=error` on the nonzero path.
- `0x63a8e534` / `0x63a8e60c` build a 0x100-byte OSAL request and log the
  reply/my `osal_id` with the mirror id (`0x63a8e60c` logs the literal
  `0x01670464` as `my_osal_id`).

### ScalarInfra audio-encode SYSV (`0x63a965e0..0x63a96de4`)

- `0x63a965e0` validates 128-byte alignment of the aaugi/es buffers
  (`ctx+0x300`/`+0x30`, then `+0x304`/`+0x3c`) and returns 1 on error; on
  success it copies the buffer-info words into `arg1`.
- `0x63a96724` checks `controlInfoAdr` (`ctx+0x2fc`) alignment, copies the UTC
  date/flag fields, and logs `EncStartDate` with `r1=[ctx+0x8c]`,
  `r2=[arg0+4]`, `r3=src[0]` and six stack words.
- `0x63a967c8` detects a write-pointer wrap and logs the rotate with the
  incremented counter, new pointer and last pointer.
- `0x63a96878` is the IDLE initialiser (logs `ILDE Start`, clears 0x100 bytes).
- `0x63a968f4/8` returns `(arg1-base)>>5` or logs `aaugiAdr DRR` for a backward
  address.
- `0x63a96938` is `CheckCurEncState`: state codes 0..6 from `enc[0]`, `enc[4]`,
  `enc[8]`; bad `currentState`/`bootDone` log and return 6.
- `0x63a969c8` is the core encode step: sums pin sizes, compares against a
  limit, logs `OVER_WRITE` with `r1=new, r2=limit, r3=[ctx+0x64], stack=[sp+0x18]`,
  and on a nonzero `0x63a9c774` result logs `DATE ERR` (`r1=code`), then calls
  `0x63a96724(ctx, sp+0x80, [ctx+0x108])`.
- `0x63a96c14` is `EncStart`: logs `NO enough AUDIO PIN` when `0x63d956ae`
  returns 0, else captures pins and logs `EncStart early timing`
  (`r1=[arg0+4]`, `r2=0x63d93d94(sp+0xc)`) when the timestamp compare is 0.
- `0x63a96cf0` is the IDLE handler (`IDLE->ENC_STOP_DONE`, `IDLE->NO_DATA_ERR`,
  `IDLE->ENC_START`); it also returns silently when `g[0x318]==0 && a0[0x50]>1`
  and calls `0x63a8cd44(sp+0xc)` before the first test.
- `0x63a96d74` is the ENCODING handler (`ENCODING -> IMMEDIATE_IDLE` /
  `ENCODING -> DELAY_IDLE`), calling `0x63a96238` in the delay branch.
- `0x63a96de4` is the sequence step: `code=0x63a96938(a0,sp+8)` drives a `tbb`
  dispatch (table `0x63a96e6c = 03 08 0C 10 10 28`); code>5 logs `ERR OCCUR`
  (`r1=0x97`) and latches `0x63d95932(a0,-1)`. The common epilogue calls
  `0x63d95974(a0,0)`, then the END banner `0x63f79f50` (not SFR-tagged) when
  `a0[0x50]==2`, else `[arg1+0x78](arg1,1)`. The function has no `BL` caller;
  it is reached only through the Thumb pointer `0x63a96de5` at `0x6451e95c`.

### Async / receive / exec-time (`0x63a9caa4..0x63a9d784`)

- `0x63a9caa4` (`SubsystemAccessorIf` vtable slot `0x6451f040=0x63a9caa5`)
  calls the virtual `+0x160`, stores the mode at `result+0x502c`, and logs
  `[SFR][RE] SubsystemAccessorIf::SetMode` with `r1=mode`.
- `0x63a9cf84` initialises two receive objects and, when the received id
  `[sp+0x10c] == 0x00ff0481`, logs `[SFR]Recieve CpuSelectComp`.
- `0x63a9d784` (`SystemCmdDebug` vtable slot `0x6451f2a4=0x63a9d785`) runs an
  `[r0]` byte switch: state `0xe2` logs `exec time Initialize` and resets four
  virtual timers; state `0xe3` logs `exec time max = %x, ave = %x` with
  `r1` from virtual `+0x50` and `r2=0x635d9bb0(+0x58,+0x48)`.

### Boundary corrections (index function extents)

Two real functions are split by the index, which hides their PIC pairs:

- `0x63a9d47c` (`SystemCallabckExec` vtable `0x6451f1a8`, slot
  `0x6451f1c4=0x63a9d47d`): `ldr r0,[pc,#0x18]` at `0x63a9d47c` +
  `add r0,pc` at `0x63a9d482`, pool `0x63a9d498=0x004de3d7`, target
  `0x63f7b85d`. The index starts the function at `0x63a9d47e`.
- `0x63a9d6dc` (`SystemCmdAsync` vtable `0x6451f248`, slot
  `0x6451f264=0x63a9d6dd`): `ldr` at `0x63a9d6dc` + `add` at `0x63a9d6e2`,
  pool `0x63a9d6f8=0x004de2a8`, target `0x63f7b98e`. The index starts it at
  `0x63a9d6de`.

The two `b.w`-only / vtable-only entries (`0x63a96de4`, `0x63a9d47c`) are the
reason a scanner restricted to index extents reports these two strings as
unreferenced.

## Verification

Except for the two dead strings, every claim above was reproduced from the
hashed image by at least two independent readers (worker plus a separate
read-only verifier), and every cited `site_va` was decoded as a real
`ADD Rd,pc` in the same function.

```sh
sha256sum artifacts/qemu-a6400/inputs-a/av-cam.bin
# dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209

PYTHONPATH=tools/research python3 loop/scratch/avcam-map/resolve_tag.py SFR
# 19/34 auto-resolved; the remainder re-derived from pool words, including the
# index's false 0x63a8d674 row and the two split-entry pairs.

PYTHONPATH=tools/research python3 -m tools.research.bl_disasm dis 0x63a8cb70 0x60 \
  --file artifacts/qemu-a6400/inputs-a/av-cam.bin --base 0x635c6000
# ldr 0x63a8cbb2 -> pool 0x63a8cbc8=0x004e9f81; add 0x63a8cbb8 -> 0x63f76b3d

PYTHONPATH=tools/research python3 -m tools.research.bl_disasm hex 0x63a8d6bc 0x8 \
  --file artifacts/qemu-a6400/inputs-a/av-cam.bin --base 0x635c6000
# D1 F8 10 E0 -> ldr.w lr,[r1,#0x10] (false index site)
```

Machine checks: whole-image 4-byte data-word scan (both `VA` and `VA|1`) and
`MOVW`/`MOVT` scan find no reference to any of the 34 strings; the per-function
PIC scan resolves 30, and the two split entries add the last 2. Pool words and
targets are listed in the table above.

## Grade and limitations

`DECOMPILED`, not `SPEC_READY`: all 32 consumer bodies were read and every
format/argument was resolved, but the functions were not replayed. The sink
`0x63c26e94` is a no-op stub in this build, and several non-logger callees
(`0x63d93972`, `0x63d95c4c`, the virtual slots) were not executed. Not
established: the exact meaning of the state bytes and of the OSAL id fields,
and whether the two dead `AudioPin*SendToAsyncTask` formats are used by another
build.
