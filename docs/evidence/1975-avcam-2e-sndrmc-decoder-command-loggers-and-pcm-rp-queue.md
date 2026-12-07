# E1975 - `av-cam.bin` shard 2E: the `[SndRMC]` decoder command loggers and the `SET_PCM_RP` queue

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** first function-level record for shard 2E. The six functions that the
  `SndRMC` tag assigns to 2E are read: five print one decoder command each, field by
  field, from a caller-built argument record, and one (`AUDIO_DEC_SET_PCM_RP`) drains a
  46-entry queue and sends a 16-byte message. The two `SndINF` functions are read in
  part. Shard 2E functions: 5 `UNMAPPED` -> `DECOMPILED`, 3 `UNMAPPED` -> `LOCATED`
  (unmapped 50 -> 42).
- **Related:** the S2E `SndRMC` and `SndINF` tag notes (located earlier from the
  `AUDIO_DEC_OPEN` and `AUDIO_ENC_OPEN_COMP` strings); E0784 (Glee `[AVIO]` audio driver).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. All addresses are virtual addresses in the ORIL mapping.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The list of 2E functions was taken from `avcam_shards._own_domains` and `_propagate`
run on that index (50 functions, equal to the shard's `functions.total`). Strings were
resolved from each `ldr rX, [pc, #imm]` / `add rX, pc` pair; call edges from the
index's `call_edge` table.

## 3. Findings

### 3.1 Shared logging pattern

Every log line in the functions below is one call to `0x63d5ad58` with `r1 = 0x57`,
`r2` a small constant (`2`, `7`, `0xb`, `1` or `0` in these functions), `r3 = 2` or `3`,
and stack arguments `[sp] = 2`, `[sp+4]` = the sign-extended byte returned by
`0x63c15e4a`, `[sp+8]` = the source-file string, `[sp+0xc]` = a line number,
`[sp+0x10]` = the format string, `[sp+0x14]` = a name read through the GOT (the
leading `%s`), and the format's fields from `[sp+0x18]` on.

| Helper | Observed behaviour |
| --- | --- |
| `0x639d3d68` | returns the address of a static object; on the first call (flag bit 0 clear) it initialises it through `0x639d3ba4` and `0x63ab27c4` and sets the flag |
| `0x63c15e4a` | `return *(r0 + 4)` |
| `0x63d5ad58` | repacks its stack arguments and calls `0x639d3e04` |

The meaning of `r1 = 0x57` and of the `r2` values was not established; they are
recorded as constants.

### 3.2 Decoder command loggers

Each function takes `(this, args)`; `this[0]` leads to the object passed to
`0x63c15e4a`, and `args` is the record whose fields are printed. Offsets are into
`args`. Line numbers are the `[sp+0xc]` values.

| Function | Source file | Command line (format) | Fields printed |
| --- | --- | --- | --- |
| `0x636515c8` | `dec/sfmc_dec_input_audio.cpp` | `0x4f3` `[SndRMC]AUDIO_DEC_STOP_DECODE` | `target` = word `+0x8` (`0x4f4`); `stopSample` = doubleword `+0x10` (`0x4f5`, printed `0x%08X`); `isCancel` = byte `+0x18` (`0x4f6`) |
| `0x636516e0` | `dec/sfmc_dec_input_audio.cpp` | `0x54f` `[SndRMC]AUDIO_DEC_SET_AUGI[0x%02X](pts31_0, esLength, esBuffAdr, FadeIn/Out)` | index = `+0x8`; `pts32` = `+0xc`; `pts31_0` = `+0x10`; `esLength` = `+0x14`; `esBuffAdr` = `+0x18`; `endFlag` = byte `+0x1c`; `ptsExist` = byte `+0x1d`; `FadeIn/Out` = bytes `+0x1f` / `+0x1e`. Lines `0x551`/`0x552` print the labels `UnivAAUGI` and `augi` with no field |
| `0x63651978` | `dec/sfmc_dec_input_audio.cpp` | `0x55e` `[SndRMC]AUDIO_DEC_SET_ES_WP[0x%02X](esWp=0x%08X(=%u))` | index = `+0x8`; `esWp` = `+0xc` (passed twice for `%08X` and `%u`) |
| `0x63658c60` | `dec/sfmc_dec_input_video.cpp` | `0x631` `[SndRMC]VIDEO_DEC_STOP` | `channel_id` = `+0x0` (`0x632`); `vfc` = `+0x4` (`0x633`, printed `0x%06X(=%u)`) |
| `0x63658d3c` | `dec/sfmc_dec_input_video.cpp` | `0x638` `[SndRMC]VIDEO_DEC_CLOSE` | `channel_id` = `+0x0` (`0x639`); `power_save` = `+0x4` (`0x63a`) with the string `POWER_SAVE_OFF` when it is 0 and `POWER_SAVE_ON` otherwise (`cbnz` at `0x63658dd6`) |

So the `SndRMC` tag is not audio-only: two of the five commands are `VIDEO_DEC_*`
from `sfmc_dec_input_video.cpp`.

The loggers only read `args`. For `AUDIO_DEC_STOP_DECODE` the caller is visible:
`0x63c238d0` clears a stack record (`0x63c16ffc`), fills `+0x8`, `+0x10` and byte
`+0x18` from the getters `0x63c237da`, `0x63c237de` and `0x63c237e2` (with `+0x14 = 0`),
calls the logger `0x636515c8`, then passes the same record to `0x636526dc`, and
returns 1. `0x636526dc` was not read.

`0x63651978` returns at `0x636519cc` after one log call (`0x56` bytes). The index
function starting there is 552 bytes long because it also covers the code from
`0x636519e0`: a `tbh` switch on `r1` (`cmp r1, #0x32`) whose cases load stream-type
names (`VIDEO_MPEG_1` … `HEVC`, `AUDIO_LPCM` … `AUDIO_GENERAL_LPCM`, `undefined?` as the
default). That second routine has no separate index entry and was not decoded; the
function is therefore graded `LOCATED`, not `DECOMPILED`.

### 3.3 `AUDIO_DEC_SET_PCM_RP` (`0x6365c4a0`, `dec/sfmc_dec_output_audio.cpp`)

`0x6365c4a0(this, vfc)` works on a ring at `this + 0x4a48`:

| Helper | Ring operation |
| --- | --- |
| `0x63c287fa(q)` | returns 1 if `q[0]` (count) is 0, else 0 |
| `0x63c28806(q)` | returns `q + 0xc + q[2] * 8` (entry at the head index `q[2]`) |
| `0x63c28810(q)` | if the count is nonzero: count - 1, head + 1, head wraps from `0x2e` to 0 |

So the ring holds 46 entries of 8 bytes, `{entry_vfc, pcm_read_address}`.

1. Empty ring: return 1.
2. Head entry `entry_vfc == vfc`: store `vfc` at `this + 0x11a0`, log line `0xb2`
   `[SndRMC]AUDIO_DEC_SET_PCM_RP(vfc=0x%06X, pcm_read_address=0x%08X)`, build a 16-byte
   message and send it (3.4), pop the entry, return 0.
3. Otherwise call `0x63d5b24a(last = this[0x11a0], vfc, entry_vfc)`. If it returns 0,
   return 0 and leave the entry queued. If it returns 1, log line `0xc3`
   `[%s]cannot send SET_PCM_RP(vfc=0x%06X, pcm_read_address=0x%08X)` with the entry's
   values, pop the entry, return 0.

`0x63d5b24a(a, b, c)` returns 1 exactly when `c` lies in the interval from `a` to `b`
inclusive, treated as wrapping: for `a <= b` the test is `a <= c <= b`; for `a > b` it
is `c <= b` or `a <= c < 0x1000000`. The `0x1000000` bound matches the 24-bit width of
`vfc` in the formats (`0x%06X`). So an entry whose frame count was passed over between
the last sent `vfc` and the current one is logged and dropped [I: "passed over" is the
reading of the interval test].

### 3.4 The `SET_PCM_RP` message

`0x63c19c96(msg)` writes the halfwords `0x2103`, `0x040c`, `0x0010`, `0x0001` at
`msg + 0..6` and zeroes the words at `+0x8` and `+0xc`. `0x6365c4a0` then sets
`+0x8 = this[0x54]` and `+0xc = pcm_read_address` and calls `0x6365c3e0(this, msg)`.
`0x6365c3e0` copies the 16 bytes into a local object (`0x63a92a6c`, `0x63a92bfc` with
length `0x10`), passes it to `0x63a93934` with `this[0x50]` as the second argument, and
on a nonzero result logs line `0x2e6` `[%s]SendAsync Err:0x%X`. The transport behind
`0x63a93934` and the meaning of the header halfwords were not established.

### 3.5 `SndINF` (read in part)

`0x639dc6a8` (`enc/sa_audio_enc_ctrl.cpp`) logs `[A ENC CTRL]alloc_unit_new error
err:0x%08X unit_type:0x%08X` at lines `0x79` and `0x8b` and
`[A ENC CTRL][SndINF]AUDIO_ENC_OPEN_COMP` at line `0x9b`. `0x639dc90c` logs
`[A ENC CTRL][SndINF]AUDIO_ENC_RESOURCE_INFO(InitDone)` at line `0xcf`. Neither has a
direct caller in the index. Their other callees were not followed.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2E | `0x636515c8`, `0x636516e0`, `0x63658c60`, `0x63658d3c`, `0x6365c4a0` | `UNMAPPED` -> `DECOMPILED` (read in full, 3.2 and 3.3) |
| 2E | `0x63651978` | `UNMAPPED` -> `LOCATED` (index span also covers an undecoded switch, 3.2) |
| 2E | `0x639dc6a8`, `0x639dc90c` | `UNMAPPED` -> `LOCATED` (3.5) |
| 2E | function counts | unmapped 50 -> 42, located 0 -> 3, decompiled 0 -> 5 |

Before promoting, `git grep` on the base commit found none of these function addresses
in any evidence record or shard. The helpers in 3.1, 3.3 and 3.4 and the caller
`0x63c238d0` are described but not counted: they are not owned by 2E.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every address, offset, string, line number, constant, comparison and call
  order above.
- Inferred: that the interval test drops entries whose frame count was skipped (3.3).
- Not established: what `SFMC` and `SndRMC` stand for; which core or task receives the
  `SET_PCM_RP` message; the meaning of `r1 = 0x57`, the `r2` values and the message
  header; who fills the ring at `this + 0x4a48`; the 13 callers of `0x6365c4a0`.

## 7. Next boundary

Read `0x636526dc` (what `AUDIO_DEC_STOP_DECODE` does after logging), the ring's
producer, and `0x63a93934`, to name the receiver of the decoder commands; then decode
the stream-type switch at `0x636519e0`.
