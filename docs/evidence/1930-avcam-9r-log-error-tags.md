# E1930: `av-cam.bin` Shard 9R Log/Error/Debug Tag Family Audit

- **ID:** E1930
- **Claim:** Offline static disassembly of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) shows the 9R residue tags `INT_ERROR`, `ERR`, `ERROR`, `Error`, `NG`, `debug`, `Debug`, `DEBUG`, `Warning` are one firmware-wide logging/diagnostics convention -- bracketed subsystem + severity prefixes on format strings passed to a small set of shared log emitters -- and promotes them to `LOCATED` with verified PIC references; `Err` stays `UNMAPPED` because all 5 of its strings are unreferenced rodata.
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`).
- **Source:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (read-only) and Capstone 5.0.7 Thumb disassembly of the firmware file at `firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin`.
- **Method:** SQLite `string_tag`/`string`/`string_ref`/`call_edge`/`function` inspection; per-tag representative references verified at the exact `site_va` as `ldr rX, [pc, #imm]` literal + `add rX, pc` (literal word + align(site+4) == string VA) in Capstone Thumb; random 8-ref samples per tag re-verified the same way. Offline static analysis only -- no camera, no QEMU run, no firmware execution.

## Observation

All ten tags name severity tokens (`INT_ERROR`, `ERR`, `ERROR`, `Error`, `Err`, `NG`, `debug`, `Debug`, `DEBUG`, `Warning`) that appear inside otherwise ordinary diagnostic format strings, not subsystem identifiers. The referencing functions route into a small set of shared log emitters:

- **`0x63c154f4`** -- variadic no-op stub: `push {r0, r1, r2, r3}; movs r0, #0; add sp, #0x10; bx lr` (discards four register arguments; 2,846 distinct callers image-wide). This is the terminal sink for most `[ERR]`/`[ERROR]`/`[NG]`/`[debug]`/`[DEBUG]`/`[INT_ERROR]` strings: the retail build keeps the log call sites but compiles the emitter to a no-op.
- **`0x6393ff0c`** -- YC log emitter: pushes the four register args onto the stack, copies them to a `0x81`-byte buffer via `blx 0x63ab877c` (ARM-mode `memcpy`-like), formats via `0x63abea24` (vsnprintf-like, result clamped to `0x80`), then emits through `0x6393f794` into a ring whose head pointer is at `pc+0x3c` (`0x6393ff74` literal).
- **`0x636c8ec0`** -- SDF event logger (636 distinct callers): serializes `{byte, byte, half, half, half, ...}` event records from register args.
- **`0x63763eb4`** -- TRK/Avio log emitter (`0x81`-byte buffer, formats via `0x63abea24`).
- **`0x63d73a12`** -- VFX log path used by `[VFX][Debug]` strings.

Per-tag results (strings = tag row count in `docs/avcam-map/shards/S9R_residue.json`; refs/functions from `string_ref`):

| Tag | Strings | Refs / functions | Representative site (string VA -> site VA in function) | Verdict |
|---|---|---|---|---|
| `INT_ERROR` | 3 | 189 / 189 | `0x63ec7486` `'[SDF][INT_ERROR] '` -> `0x635c7cac` in `0x635c7c70` (callers `0x636b9f30`, `0x636c01ac`, `0x636c5e8c`, `0x63c6a40c`); `0x636c31f4` in `0x636c30ec`; `0x636d5e48` in `0x636d5de8` (callers `0x63c6b2cc`, `0x63c6c31a`) | LOCATED |
| `ERR` | 191 | 95 / 79 | `0x63e84b16` `'[ADF][ERR]AdfInputProMsgSetChSource::...'` -> `0x635e8784` in `0x635e876a`; `0x63ed16a3` -> `0x636f41d4` in `0x636f41cc`; `0x63f646f1` -> `0x63a90b7c` in `0x63a90aec` (caller `0x63a90d3e`) | LOCATED |
| `ERROR` | 98 | 109 / 79 | `0x63ec61af` `'[SDF][ERROR] [%s][%d] %s() err:%x'` -> `0x636a2144` in `0x636a20a0` (30 callers); `0x63f5c614` `'[RC][ERROR]     '` 48 refs, e.g. `0x63a0dfe4` in `0x63a0df50`; `0x63f70781` -> `0x63b0e188` in `0x63b0e158` | LOCATED |
| `Error` | 31 | 23 / 15 | `0x63ee868a` `'YC: [Error] MemOpen (%X)'` -> `0x6375459c` in `0x637544cc` (callers `0x6392c48c`, `0x6392c7b8`, `0x6392ca34`); `0x63f225bf` -> `0x6395ab48` in `0x6395ab1c` (caller `0x638c5634`); `0x63eda7b5` -> `0x6372158c` in `0x637212a4` | LOCATED |
| `Err` | 5 | 0 / 0 | all strings (`0x63f09334`, `0x63f09373`, `0x63f093b4`, `0x63f0949f`, `0x63f09543`, `[seq_bigImage*][Err]` family) unreferenced | UNMAPPED (negative) |
| `NG` | 13 | 11 / 4 | `0x63f585b2` `'[ddl_jpeg_close][NG] uid : 0x%x (%d)'` -> `0x639f5d88` in `0x639f5d70` (callers `0x63d67dc6`, `0x63d67dfe`); `0x63f5874a` -> `0x639f5eb8` in `0x639f5e08` (callers `0x63d67e3a`, `0x63d67e44`); `0x63f5a702` -> `0x63a01dd4` in `0x63a01d70` | LOCATED |
| `debug` | 13 | 15 / 14 | `0x63ed95f5` -> `0x63708868` in `0x63708830` and `0x637081b0` in `0x63708178`; `0x63ed95d3` -> `0x63708168` in `0x63708130` (also `0x63708820`, `0x63708320`); `0x63ed95ae` -> `0x63708120` in `0x637080e8` and `0x637087d8` in `0x637087a0` | LOCATED |
| `Debug` | 10 | 10 / 7 | `0x63f0ce7c` -> `0x638d2284` in `0x638d21f0` (call `0x6393ff0c`); `0x63f5e0da` -> `0x63a20cf4` in `0x63a20ba0`; `0x63f5e123` -> `0x63a21968` in `0x63a218bc` | LOCATED |
| `DEBUG` | 8 | 4 / 4 | `0x63ec792d` `'[SDF][DEBUG] detaNum:%d'` -> `0x636a49f8` in `0x636a49dc` (callers `0x636a4ad4`, `0x636a4b78`); `0x63f5fbce` -> `0x63a80e58` in `0x63a80da6`; `0x63f647fb` -> `0x63a8ffd8` in `0x63a8fdc6` (lit `0x63a90084` val `0x4d481f` + pc) | LOCATED |
| `Warning` | 4 | 3 / 3 | `0x63eedf56` `'[TRK]: [Warning][BT] int_factor: %d, %d'` -> `0x6376b004` in `0x6376af98` (lit `0x6376b180` val `0x782f4e` + pc, class id 3 to `0x63763eb4`); `0x63f12460` -> `0x638eac08` in `0x638eab06` (lit `0x638eac1c` val `0x627854` + pc, call `0x6393ff0c`) | LOCATED |

Subsystem prefix distribution (unreferenced strings included): `ERR` = `[ADF]` 71, `[SFRS]` 71, `[CDiag CdCtrlCore]` 11, `[SFR]` 9, `[TCUB]` 4, `[SFRA]` 4; `ERROR` = `[SDF]` 64, `[SFRA]` 14, `[MC]` 8, `[RC]` 6; `Error` = `YC:` 25, `FW:` 4, `[VDF]` 2; `NG` = `[ddl_jpeg_*]` 13; `debug` = `[VDF]` 12; `Debug` = `[VFX]` 4, `FW:` 3; `DEBUG` = `[SFRS]` 4, `[SDF]` 2; `Warning` = `FW:` 3, `[TRK]` 1.

`INT_ERROR` is not an interrupt-handler marker: all 189 references come from SDF still-image codec functions (`ModulePanoramaCcnrEncode.cpp` 34, `ModuleOnePassBase.cpp` 25, `ModuleOnePassCcnrEncode.cpp` 22, `ModuleOnePassSplitEncode.cpp` 18, ...) that also reference `.cpp` path strings; 134 of them additionally call the SDF event logger `0x636c8ec0`. The prefix `'[SDF][INT_ERROR] '` (`0x63ec7486`) is passed as the format string of the no-op logger `0x63c154f4` immediately after a formatted call carrying the `.cpp`/line payload (e.g. at `0x635c7caa`/`0x635c7cae`).

Emitter routing by referencing function: `INT_ERROR` 189/189 -> `0x63c154f4` (134 also -> `0x636c8ec0`); `ERR` 72/79 -> `0x63c154f4`; `ERROR` 72/79 -> `0x63c154f4`; `Error` 13/15 -> `0x6393ff0c`; `NG` 4/4 -> `0x63c154f4`; `debug` 14/14 -> `0x63c154f4`; `Debug` 4 -> `0x6393ff0c`, 3 -> `0x63d73a12`, 3 -> `0x63c154f4`; `DEBUG` 4/4 -> `0x63c154f4`; `Warning` 1 -> `0x63763eb4`, 2 -> `0x6393ff0c`.

Scanner caveats (recorded, not fixed here): two `string_ref` rows are mis-anchors -- `0x63f12460` claimed at `0x638c6f9a` in `0x638c6f74` (that instruction is `add.w r3, r0, #0x7100`; the function's actual `ldr r0,[pc,#0x208]` at `0x638c6f8a` resolves to non-string data `0x63f0b360`), and `0x63ed95ae` claimed at `0x636fa300` in `0x636f9fe0` (a vtable `ldr.w r3, [r3, #0xa2c]`). Both strings have other verified references, so the LOCATED verdicts are unaffected.

## Confidence and limitations

- High confidence for the convention verdict and the verified sites (exact literal + `add rX, pc` arithmetic reproduced in Capstone; 8-ref random samples per tag passed except the two documented mis-anchors).
- The no-op stub `0x63c154f4` is verified by its four-instruction body; whether a build flag re-routes it to a live emitter elsewhere is not established by this offline pass. `0x63abea24`/`0x63ab877c` are vsnprintf/memcpy-like by call shape only (inferred).
- Representative verification covers 2-4 sites per tag, not all 449 references; the per-tag function/ref counts come from the SQLite index.

## Next experiment

- Decompile `0x6393ff0c`, `0x636c8ec0`, and `0x63763eb4` to recover the log-record ABI (class/severity ids, ring layout at the `0x6393ff74`-relative head pointer) and correlate it with the avlog state block (magic `0xB5`, version 4) documented in E1895; determine what links `0x63c154f4`'s callers to the disabled avlog budget.
