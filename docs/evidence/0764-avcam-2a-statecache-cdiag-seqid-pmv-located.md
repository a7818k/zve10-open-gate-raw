# E0764 - `av-cam.bin` shard 2A: `STATECACHE`, `CDIAG`, `SEQID` and `PMV` tags located

- **Date:** 2026-11-28
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** 4 of 25 shard-2A tags promoted from `UNMAPPED` to `LOCATED`. Nothing was
  decompiled; no item is promoted beyond `LOCATED`.
- **Deliverables:** item `state`/`notes` for tags `STATECACHE`, `CDIAG`, `SEQID`, `PMV`
  in [S2A_mode_sequencer.json](../avcam-map/shards/S2A_mode_sequencer.json), shard
  `status` `UNMAPPED` -> `LOCATED`, regenerated `docs/images/avcam-status.svg`.
  `docs/avcam-map/denominators.json` is unchanged.

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

The `av-cam.bin` unpacked from the public 2.00 updater is byte-identical to the
camera-captured image indexed in [E0759](0759-avcam-phase0-index-shards-and-research-map.md)
(same SHA-256 and size), so the E0759 index applies unchanged and can be reproduced from
the public download alone. ORIL base `0x635c6000`.

## 2. Exact commands and observed output

`tools.research.unpack_firmware` did not unpack this updater: its first-`DEND` byte
search cut the UFU container at 236,810,362 bytes, and `fwtool` then failed in
`dat.readChunks` (`AttributeError: 'NoneType' object has no attribute 'type'`).
`fwtool unpack` on the `.exe` itself reported `Unknown exe file`. The payload was taken
with the chunk-walking extractor instead, which documents exactly this truncation:

```powershell
.\.venv\Scripts\python.exe -I tools\research\sony_updater_payload.py firmware\Update_ILCE6400V200.exe firmware\payload
.\.venv\Scripts\python.exe fwtool.py\fwtool.py unpack -f firmware\payload\Update_ILCE6400V200.ufu -o firmware\extracted_a6400
.\.venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
Update_ILCE6400V200.exe        UFU    0xae9d4..0x12364f5c         -> Update_ILCE6400V200.ufu (304,833,928 B)
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages in 63.6 s
overall maturity 0.00 % -> artifacts\analysis\avcam-map\avcam_progress.md
```

`fwtool.py` is `ma1co/fwtool.py` (with `PyYAML` 6.0.3 and `pycryptodomex` 3.24.2).

Attribution used the index tables `string_tag`, `string_ref`, `call_edge` and `command`,
then Capstone Thumb disassembly of each referencing function. PC-relative string loads
(`ldr rX, [pc, #imm]` followed by `add rX, pc`) were resolved by hand where the index has
no `string_ref` row.

## 3. Findings

All addresses are virtual addresses in the ORIL mapping.

### 3.1 `STATECACHE` (31 strings): `sfmc_enc::sfmc_enc_state_cacherec`

- All 31 strings are `[STATECACHE]ENC_*` messages (`OPEN`, `START`, `STOP`, `CUT`,
  `THM`, `CLOSE`, `PREPROC`, `POSTPROC`, their `_ACK`/`_COMP` replies, `fatal error.`,
  `EXEC_RESET_COMMAND err`, `error sndMsg`), strings `0x63eb3e15..0x63eb55e4`.
- 22 referencing functions, all inside `0x6368bd94..0x6368f654`.
- `0x6368ee92` (size `0x746`) loads `virtual void sfmc_enc::sfmc_enc_state_cacherec::exec_host_msg(void*, OSAL_ID, OSAL_ID)`
  (`0x63ec4bee`) and `enc/sfmc_enc_state_cacherec.cpp` (`0x63eb3dd1`). It compares its
  fourth argument with `0x109`, `0x201` and `0x108`; on `0x201` it checks the word at
  `[r1+0x24]` against `0x210` (else `0x440` at `0x6368f34e`), copies 32 bytes from
  `r1+8`, and dispatches on the halfword at copy offset `+2` with a 9-entry `tbh` at
  `0x6368eedc` (values above 8 go to `0x6368f300`).
- Jump-table targets and the first `ENC_*` string each loads:

  | Index | Target | String loaded |
  | ---: | --- | --- |
  | 0 | `0x6368eef2` | `ENC_OPEN` |
  | 1 | `0x6368f022` | `ENC_START` |
  | 4 | `0x6368f0ba` | `ENC_CLOSE` |
  | 7 | `0x6368f284` | `ENC_THM` |
  | 8 | `0x6368f208` | `ENC_CUT` |
  | 3 | `0x6368f176` | only the `.cpp` file name; not resolved |
  | 2, 5, 6 | `0x6368f300` | default path (`exec_host_msg` signature) |

  `ENC_PREPROC` (`0x6368f44c`) and `ENC_POSTPROC` (`0x6368f4c8`) are loaded on the
  `0x108` (`0x6368f3fa`) and `0x109` (`0x6368f476`) paths, not through the table.
- Other names in the same range: `send_preproc_comp(OSAL_ID, __uint32_t)` (from
  `0x6368ce54`) and `send_postproc_comp(OSAL_ID, __uint32_t)` (from `0x6368cfb4`).
- `0x6368bd94` (logs `error sndMsg`) has 12 callers in the range and builds a
  `0x28`-byte message whose first halfwords are `0x2003`, `0x8201`, `0x0028`, `0x0001`.

### 3.2 `CDIAG` (37 strings): `JpegDiag` JPEG codec diagnostic

- Strings `0x63f59183..0x63f5a2ff`; 23 referencing functions, all inside
  `0x639ffd68..0x63a01888`.
- Embedded names: `JpegDiag::CdCtrlCore::{SetCompNormal, SetCompSetData, SetCompGetData,
  SetCompDeleteData, RunCodec, RelMemArea, SetData}`, `JpegDiag::CdCtrlIf::{ExecCmd,
  ExecSensCmd, ExecSensComp}`, `CdCtrlJpgDec::{SetMemArea, RelMemArea}`,
  `CdCtrlJpgEnc::{SetMemArea, RelMemArea}`, `JpegDiag::CdUtilCmpData::CompareByteData`,
  all prefixed `CDIAGER`. Sub-tags: `CTRLCORE`, `CTRLIF`, `CTRLJPGDEC`, `CTRLJPGENC`,
  `TSKCORE`.
- `0x63a003b0` logs `[SET_DIAG_MODE] mode[0x%02X] func[0x%02X]` and stores `mode` and
  `func` as bytes at `[r0+4]` and `[r0+5]`.
- `0x63a008ac` (`SEND MSG EXEC CMD`) builds a 12-byte message: halfword `cmd`, then
  two bytes copied from its third argument, and calls `0x63a00840`.
- The content is a JPEG encode/decode diagnostic harness (run codec, set/release memory
  area, compare data). It was auto-assigned to 2A by tag; by content it belongs with
  the codec domain (2D). The item is not moved here (shard rule 3); the note records it.

### 3.3 `SEQID` (4 strings): profile save/load command handlers

| String | VA | Handler | Command id | Table slot |
| --- | --- | --- | --- | --- |
| `FW: SET_PROFILE_LOAD [DstId]%x, [SEQID]%x [Data]` | `0x63f85431` | `0x63be1334` | `0x40ba` | |
| `FW: SET_PROFILE_SAVE ...` | `0x63f85400` | `0x63be129c` | `0x40bb` | `0x64577dec` |
| `FW: SET_MR_PROFILE_LOAD ...` | `0x63f85496` | `0x63be1478` | `0x40fe` | |
| `FW: SET_MR_PROFILE_SAVE ...` | `0x63f85462` | `0x63be13e8` | `0x40ff` | `0x64577e0c` |

- The command id and handler come from the index `command` table (`av_command_table`
  at `0x645773c8`); all four share checker `0x63dc41df`.
- The two LOAD strings have no `string_ref` row in the index. The string loads were
  resolved by disassembly at `0x63be1382` (`0x63f85431`) and `0x63be14da`
  (`0x63f85496`). Why the xref pass missed them was not investigated.
- `[SEQID]` is a field in a log line of these handlers, not a sequencer step id. The
  four commands themselves are not promoted here (they are items of another shard).

### 3.4 `PMV` (16 strings): `[TRK]` PMV parameter checks

- Strings `0x63eed76f..0x63eed9fd`, all prefixed `[TRK]: [PMV]`.
- `0x63769904` (size `0x404`) loads `CAM_MODE_CLOSE`, `MEMORY ALLOC ERROR`,
  `ALIGNMENT ERR`, `Param GM conf_th1 ERR`, `Param Affine_err_thresh ERR` and
  `Param Vector_thresh ERR`.
- `0x637697e0` loads `Unexpected Interruption : %d` and `Pmv int`; a Thumb pointer to
  it (`0x637697e1`) is stored at `0x6452be48` in initialised RW data.
- `0x637697a4` loads `Stop Message Alloc Error`; its only indexed caller is `0x63b17850`.
- 9 of the 16 strings have no indexed reference (for example `Param ImageSIze ERR`,
  `Param Motion_frame_num ERR`).

## 4. Verification

```powershell
.\.venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\.venv\Scripts\python.exe -m tools.research.render_avcam_status --write
.\.venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg -q
.\.venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 5. Inference and limits

- `LOCATED` means the strings and functions are found and attributed. No control flow,
  structure layout or parameter list is claimed as decompiled.
- Observed: every address, constant, string and table value above. Inferred: that
  `STATECACHE` is an encoder state record that relays host messages (from the class and
  method names), and that `0x637697e0` is an interrupt-style callback (from `Pmv int` and
  `Unexpected Interruption`). The meaning of `PMV` and `sfmc` is not established.
- Three of the four tags (`CDIAG`, `SEQID`, `PMV`) are not mode-sequencer code. Their
  notes say so; reassignment is left to a reviewed change.
- Jump-table index 3 and the meaning of the message kinds `0x108`/`0x109`/`0x201` and
  sub-kinds `0x210`/`0x440` are open.

## 6. Next boundary

Decompile `exec_host_msg` (`0x6368ee92`) to map table index to message id and resolve
index 3; promote commands `0x40ba`/`0x40bb`/`0x40fe`/`0x40ff` in their owning shard;
investigate the missing `string_ref` rows for `0x63be1334` and `0x63be1478`.
