# SFR tag located: ScalarInfra movie-encoder framework diagnostics (shard 2D)

- **Date:** 2026-11-28
- **Image:** `av-cam.bin` SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (16,674,456 B, unpacked from the public ILCE-6400 2.00 updater `Update_ILCE6400V200.exe` by `python -m tools.research.unpack_firmware`)
- **Tooling:** `python -m tools.research.avcam_indexer build <av-cam.bin> --out artifacts/analysis/avcam-map` (58,144 functions, 748 tags, 1,220 MMIO pages), SQL queries over `artifacts/analysis/avcam-map/avcam_map.sqlite`, Thumb disassembly via capstone 5.0.9 at base `0x635c6000`
- **Scope:** shard `S2D_codecs_raw_aif` only — the tag `SFR` promoted `UNMAPPED -> LOCATED`; nothing else in this shard or in `denominators.json` was touched
- **Mode:** offline static analysis only, nothing decompiled, no trace

## 1. Finding

`[SFR]` is the diagnostic tag family of the ScalarInfra movie-encoding framework
that sits between the `SFRS`/`SFRA` movie services and the encoder driver. The
attribution to ScalarInfra is direct: two strings referenced from SFR-string
functions carry the framework's own source filenames — `DrvCallRc.cpp`
(`0x63f5f717` block, referenced in `0x63a7e6f0`) and
`ScalarInfraSequenceSaStage.cpp` (referenced in `0x63a85114`, the sole indexed
caller of `0x63a7e6f0`), and the `[SFR][SYSV]` cluster ends with the banner
`------------ScalarInfraAudioSequenceSysv [END]--------------` (`0x63a87e60`,
site `0x63a87f14`). The `[SFR][SYSV]` group is therefore the SYSV
audio-encode sequencing stage of that framework: it checks aaugi/es buffer
alignment, walks the encoder state machine (`CheckCurEncState()`, the
`IDLE->ENC_START` / `IDLE->ENC_STOP_DONE` / `ENCODING->IMMEDIATE_IDLE` /
`ENCODING->DELAY_IDLE` transitions, `ERR OCCUR %d`), reports encoder start
date/time and write-pointer rotation, and refuses to start on
`NO enough AUDIO PIN` or `EncStart early timing`.

The remaining SFR strings are three smaller groups: `[SFR][RC]`/`[SFR][VFX]`
IIB-number remap errors (callback bookkeeping in the RC/VFX driver-call layer,
`DrvCallRc.cpp`), `[SFR] reply_osal_id=%#x, mirror_osal_id=%#x` (OSAL
mailbox pairing in `0x63a7f5b0`), and the `[SFR] exec time` / `AudioPin*`
group (`0x63a8e804`, a 1,246 B timing/async-task entry point). Together with
`0x63a7d8b4` (the SFRA result-release helper already cited by E0788's
`SFR_ERR_NOTREADY` note) the group is the ScalarInfra glue between the movie
services and the codec drivers.

## 2. Evidence

`string_tag` lists 34 `[SFR]` strings (`0x63f5f653..0x63f64a15`). The Phase 0
xref pass resolves 15 of them to 14 distinct functions; every resolution was
read back as a `ldr rX,[pc,#imm]`/`add rX,pc` PIC pair from the disassembly.

| Function | Size (B) | SFR string at site | Callers (indexed) |
| --- | ---: | --- | --- |
| `0x63a7dbec` | 96 | `ChangeRcSdsIibNumber ERROR` @ `0x63a7dc34` | `0x63a7dde0`, `0x63a7e238` |
| `0x63a7dc4c` | 120 | `ChangePblIibSdsIibNumber ERROR` @ `0x63a7dc98` | `0x63a7dde0`, `0x63a7e238` |
| `0x63a7e6f0` | 548 | `ChangePblIibSdsIibNumber ERROR` @ `0x63a7e738`; also `DrvCallRc.cpp` and `[SFRA][RC]` strings | `0x63a85114` |
| `0x63a7e914` | 104 | `[SFR][VFX] ChangePblIibSdsIibNumber ERROR` @ `0x63a7e960` | `0x63a7e9b8` |
| `0x63a7e97c` | 60 | `vfx callback v:%x error:%x` @ `0x63a7e9a4` | (none indexed) |
| `0x63a7f5b0` | 216 | `reply_osal_id=%#x, mirror_osal_id=%#x` @ `0x63a7f63c` | (none indexed) |
| `0x63a8765c` | 180 | `aaugi buffer alignment err` @ `0x63a8767c` | `0x63d84030` |
| `0x63a87974` | 64 | `aaugiAdr DRR %d, %x, %x` @ `0x63a8798c` | (none indexed) |
| `0x63a879b4` | 144 | `CheckCurEncState() encState->bootDone ERR` @ `0x63a87a10` | `0x63a87e60` |
| `0x63a87a44` | 588 | `DATE ERR %x` @ `0x63a87c4c` | `0x63a87c90`, `0x63a87df0` |
| `0x63a87c90` | 220 | `NO enough AUDIO PIN` @ `0x63a87cac`, `EncStart early timing` @ `0x63a87d50` | `0x63a87d6c` |
| `0x63a87df0` | 112 | `ENCODING -> IMMEDIATE_IDLE` @ `0x63a87e04` | `0x63a87e60` |
| `0x63a87e60` | 264 | `ERR OCCUR %d` @ `0x63a87f14`; banner `------------ScalarInfraAudioSequenceSysv [END]--------------` | (none indexed) |
| `0x63a8e804` | 1,246 | `exec time Initialize` @ `0x63a8eb7c` | (none indexed) |

Reference reading (one representative, disassembled at base `0x635c6000`):
the `[SFR][RC] ChangeRcSdsIibNumber` site in `0x63a7dbec` is
`ldr r0,[pc,#0x28]` at `0x63a7dc2c` (pool word at `0x63a7dc58`) followed by
`add r0,pc` at `0x63a7dc30`, resolving to `0x63f5f653`, then
`bl 0x63c154f4` (the stub logger) — the same PIC idiom the other 13 sites
use.

Functions not referenced by any SFR string were not claimed; the shard's
function numerators move by exactly the 14 listed functions
(`unmapped` 92 -> 78, `located` 3 -> 17), all taken from the SFR attribution
above.

`RC_Acquire` (1 string) was re-checked and stays `UNMAPPED`: `0x63ee51f2`
still has no `string_ref` row and no stored pointer word; the two coincidental
pool words `0x6373bbf4`/`0x63741628` remain non-references for the reasons
recorded in E0787 §3.5 and E0788 §3.5. Nothing new was found, so no change.

## 3. Shard change

`docs/avcam-map/shards/S2D_codecs_raw_aif.json`, tag item `SFR`:
`state` `UNMAPPED -> LOCATED`, notes filled with the attribution above
(image SHA, tooling, the 34-string inventory split into its four groups, the
14 functions with sites, the source-filename anchors and the banner, plus
limits). `denominators.json` untouched.

## 4. Verification

```sh
PYTHONPATH=. python3 -m tools.research.avcam_dashboard --check --out docs/avcam-map
PYTHONPATH=. python3 -m tools.research.render_avcam_status --write
PYTHONPATH=. python3 -m unittest tests.test_avcam_status_svg -q
PYTHONPATH=. python3 -m tools.research.ci_check --summary
```

Results recorded in the pull request.

## 5. Inference and limits

- Observed: every address, site, size and string above, from SQL queries over
  the rebuilt index and straight-line disassembly.
- Inferred: that `[SFR]` denotes the ScalarInfra framework (the strings name
  `ScalarInfraAudioSequenceSysv` and `ScalarInfraSequenceSaStage.cpp`
  directly; the `SFR` prefix expansion itself is not in the image); that the
  `[SFR][SYSV]` group is audio-encode sequencing (the strings describe encoder
  state and audio pins, but the state machine's guard conditions are unread).
- 19 of the 34 SFR strings have no resolved code reference (the measured
  static attribution boundary of §5.1 in `docs/AVCAM_RESEARCH_MAP.md`); no
  function beyond the 14 referenced ones is claimed.
- `LOCATED` means strings and functions are found and attributed. No function
  is claimed as decompiled, and no trace confirms any of this dynamically.

## 6. Next boundary

Decompile `0x63a87e60` and `0x63a87a44` with the Ghidra raw import to recover
the encoder state machine's guard conditions and the `CheckCurEncState()`
layout; resolve the 19 unreferenced SFR strings through interprocedural
argument flow; keep `RC_Acquire` open pending an argument-flow pass into the
`[VEF]` logger (`0x63733e50` and neighbours).
