# E2865 - `av-cam.bin` shard 9R: every reference and consumer of tags `CMD`, `DFE`, `EC`, `OUT` and `SA`

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater (SHA-256 `90d515cf...125e`), using the E0759 SQLite
  index and Capstone 5.0.9 Thumb disassembly. No camera, USB, `/dev/mem`, SD or
  emulator operation was performed.
- **Status:**
  - The E2860 census was applied to the 60 strings of five `LOCATED` shard-9R tags: code
    loads (including loads that point into a string's middle), plus aligned data words.
  - Every string has a reference: 43 PC-relative code loads for `CMD`, `DFE` and `EC`,
    and 24 command-table rows for `OUT` and `SA`. None of the code loads points into a
    string's middle.
  - **Code loads:** each passes its format in `r0` to a logger. The 32 `DFE`/`EC` loads
    go to the common logger `0x6393ff0c`; 4 of them do so through a shared `bl` (2) or a
    tail `b.w` (2). The 11 `CMD` loads go to the stub `0x63c154f4`.
  - **Table rows:** each `OUT` and `SA` string is the long name of a row. All 24
    handlers are identified:
    - 14 are `SPEC_READY` in the `linked-v3` ledgers;
    - 10 are small `SA` wrappers read here.
  - Shard 9R: tags `CMD`, `DFE`, `EC`, `OUT` and `SA` `LOCATED` -> `DECOMPILED`.
- **Related:**
  - E2860 (the method, and the same `audioip` table);
  - E1897 (two `EC` labels);
  - E2722 (`[OUT]`);
  - E0787, E0788, E1979 and E2830 (the SFRA dispatcher and `[SFRS]`/`[SFRA]` logs);
  - E2845 (`SaBackUpCtrl` and its accessor `0x639ee04c`);
  - E0788 (the stub logger).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The census, validation and consumer trace are those of E2860, section 2.

## 3. Findings

### 3.1 `CMD`: 11 strings, 11 loads, stub logger

| Function | Loads | Strings |
| --- | ---: | --- |
| `0x63a81432` | 1 | `[SFRS][CMD] ***SET_PATH(0x%02x)***` |
| `0x63a81cb4` (the `[SFRA][CMD]` dispatcher of E0787) | 10 | `GET_INFO`, `SET_PATH(CLOSE)`, `SET_PATH(OPEN)`, `SET_SA_NOTIFY`, `GET_SA_RESULT`, `SET_JPEG_PARAM`, `GET_JPEG`, `CMD_JPEG`, `CMD_LIVEVIEW`, `LiveView SET_JPEG` |

These are the command-entry logs that pair with the `[CMP]` completion logs of the same
dispatcher. Because the logger is the stub, this image prints none of them.

### 3.2 `DFE`: 12 strings, 19 loads, common logger

Except where noted, each message follows a call that returned a nonzero error (`cbz r0`
skips the message on 0), and the error is logged.

| String | Loads (function) | Failing call |
| --- | --- | --- |
| `[%d][DFE][Main]SetSyncParam Error 0x%x` | `0x638a63ce` (`0x638a62f0`) | `0x63d1fff2`; logged with line `0x1C4` |
| `[%d][DFE][Sub]SetSyncParam Error 0x%x` | `0x638a6400` (`0x638a62f0`) | `0x63d1fff2`; line `0x1CB` |
| `[DFE] SensVDMask doesn't support SensVDMaskNum=%d.` | `0x638a8404` (`0x638a83f0`) | not a call: byte 0 of the record from `0x6377d9c4` is set and byte 1 is not 2 |
| `[DFE]SetOfSgcStartCallBack Error` | `0x638cb770`, `0x638cb7b0` (`0x638cae38`) | `0x63d1fc12`; the first load reaches the shared `bl` at `0x638cb7b4` |
| `[DFE] Start Error %d` | `0x638cba5e` (`0x638cae38`), `0x638d473c` (`0x638d4394`) | `0x63d1fc4e` |
| `[DFE] Start Error` | `0x638cba84`, `0x638cbb84` (`0x638cae38`) | `0x63d1fc4e`; the first load reaches the shared `bl` at `0x638cbb8a` |
| `[DFE] DdrPowerOn Error` | `0x638cca4e` (`0x638cc828`) | `0x63d1fca0`, when a flag byte at `+0x673C` is clear |
| `[DFE] GetDfeDrvParam Error %d` | `0x638d4718` (`0x638d4394`), `0x638daee2` (`0x638daea8`) | `0x63d1fba8` |
| `[DFE] GetDfeDrvParam Error` | `0x638daf2c` (`0x638daea8`) | `0x63d1fba8` |
| `[DFE]SetParam Error %d` | `0x638dbeec` (`0x638dbe70`), `0x638dee46` (`0x638ded00`) | `0x63d1fc34` (nonzero) in the first; in the second, logged when `0x638de658` returns 0 |
| `[DFE]SetParam Error` | `0x638de786` (`0x638de658`) | `0x63d1fc34` |
| `[%d][DFE]SetParam Error 0x%x` | `0x63902fc8` (`0x63902874`), `0x639213e8` (`0x6392129a`), `0x63921608` (`0x6392147a`) | `0x63d1fc34` in the first; `0x638a62f0` in the other two (lines `0x370`, `0x18FF`, `0x1961`) |

All texts begin with `FW: `. The existing `DFE` note located the `0x638dbeec` case
(through `0x63d1fc34`); the other 18 loads are new here. `0x63d1fb6e..0x63d1fff2` look
like a DFE driver API; they were not read.

### 3.3 `EC`: 13 strings, 13 loads, common logger

- **Five `[EC][CMR] ...` strings** (`0x63f01168..0x63f01217`) are also tagged `CMR`.
  These are the CMRBonobo error checks in `0x6384b4d4`; each follows `0x6393e70c` with
  code `0x13..0x16`.
- **The other eight**, all beginning `EC: [EC] `:

  | String | Load (function) | Trigger |
  | --- | --- | --- |
  | `(S_PB and ND_CTRL_CMR_LINEAR) is unexpected.` | `0x63b7523e` (`0x63b74d34`) | after a file/line log (line `0x10A`) and `0x63b4d9f8`; tail `b.w` to the logger |
  | `CAM_AE Error[%d]` | `0x63b8c63c` (`0x63b8c600`) | `0x635dd7a8(0x4F, 0xE)` returns nonzero; tail `b.w` |
  | `job_EC_Calc4K2KMode : unknown pattern.` | `0x63b91866` (`0x63b914e4`) | no case of `0x303`, `0x404`, ... matched; stores 1 at `+0x66C` |
  | `job_EC_GetAePropertyCmd : unknown AfArea.` | `0x63b95012` (`0x63b914e4`) | reached when neither branch of the AF-area bit test (mask `0x8A`) applies |
  | `job_EC_GetDetect : WL_PROTOCOL_OPT &  REAR_SYNC Exc...` | `0x63b967ae` (`0x63b914e4`) | `[+0x370] == 1` and `[+0x36C] - 4 <= 1` |
  | `job_EC_CalcFocusPointLinkSpotMeterEnable : unknown ...` (two strings) | `0x63badb96`, `0x63badbb4` (`0x63badb68`) | the first when neither mask `0xFE7` nor `0x1018` matches; the second on the `0x63b4da18` path (E1897 verified both) |
  | `peak_coef_reg value is out of range: 0x%x.` | `0x63baedd6` (`0x63bae5f4`) | the halfword (bit 7 cleared) is above `0xF` |

### 3.4 `OUT`: 11 table rows

The 11 `[OUT]` strings are the long names of rows in the `adf` console table at
`0x6450d1a0..0x6450d290`. Each row is a 6-word pair: a command row `{short, long,
handler}`, then a help row `{"", help, 0}`.

| Short | Long | Handler | Ledger state |
| --- | --- | --- | --- |
| `sout` | `[OUT]SetOutput` | `0x6360c924` | `SPEC_READY` |
| `soutc2` | `[OUT]SetOutputContinue2` | `0x6360c8e8` | `SPEC_READY` |
| `soutc3` | `[OUT]SetOutputContinue3` | `0x6360c89c` | `SPEC_READY` |
| `soutc4` | `[OUT]SetOutputContinue4` | `0x6360c838` | `SPEC_READY` |
| `djack` | `[OUT]DetectJack` | `0x6360c9a4` | `SPEC_READY` |
| `shdmi` | `[OUT]SetHdmiFormat` | `0x6360ca24` | `SPEC_READY` |
| `santi` | `[OUT]SetAntiClipping` | `0x6360caa4` | `SPEC_READY` |
| `spswap` | `[OUT]SetSpSwap` | `0x6360cb20` | `SPEC_READY` |
| `shpmoni` | `[OUT]Pro SetHpMonitor` | `0x6360cba0` | `SPEC_READY` |
| `shpout` | `[OUT]Pro SetHpOut` | `0x6360cc20` | `SPEC_READY` |
| `smute` | `[OUT]SetAdjI2sMute` | `0x6360cca0` | `SPEC_READY` |

All 11 states are from `linked-v3-functions-4.jsonl`.

### 3.5 `SA`: 13 table rows

The 13 `[SA]` strings are the long names of rows in the `audioip` table, just before
E2860's `WRAP` rows.

- **Three are `SPEC_READY`** in `linked-v3-functions-4.jsonl`: `sznrp` /
  `SetZoomNrPreset` (`0x639ecef4`), `sznr0p` (`0x639ecec4`) and `sznr1p` (`0x639ece94`).
- **The other ten are 28-byte wrappers** (`0x639ecd7c..0x639ece78`, stride `0x1C`), read
  here. Each:
  1. logs a fixed text through the stub (for example `Sa SaLpsOpen\n`);
  2. calls a singleton accessor;
  3. calls one method;
  4. returns 0.

| Short | Long | Handler | Accessor -> method |
| --- | --- | --- | --- |
| `szncbk` | `ZoomNr ChangeBackup` | `0x639ece78` | `0x639ee04c` (`SaBackUpCtrl`, E2845) -> `0x639ee194` |
| `slpopn` | `Lps Open` | `0x639ece5c` | `0x639ed384` -> `0x63d65d18` |
| `slpcls` | `Lps Close` | `0x639ece40` | `0x639ed384` -> `0x63d65d1e` |
| `slpinit` | `Lps SetInit` | `0x639ece24` | `0x639ed384` -> `0x639edccc` |
| `slpidle` | `Lps SetIdle` | `0x639ece08` | `0x639ed384` -> `0x639edce0` |
| `slppb` | `Lps SetPb` | `0x639ecdec` | `0x639ed384` -> `0x639edd28` |
| `slpv` | `Lps SetSysv` | `0x639ecdd0` | `0x639ed384` -> `0x639eddb8` |
| `slgmb` | `Lps GetMailBox` | `0x639ecdb4` | `0x639ed384` -> `0x639edd78` |
| `slpwbk` | `Lps WriteBackup` | `0x639ecd98` | `0x639ee04c` -> `0x639ee510` |
| `slpcbk` | `Lps ChangeBackup` | `0x639ecd7c` | `0x639ee04c` -> `0x639ee1e4` |

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 9R | tags `CMD`, `DFE`, `EC`, `OUT`, `SA` | `LOCATED` -> `DECOMPILED`; each note gains a summary of section 3 |

No function counts change. No test under `tests/` names any of these tags, and no open
pull request changes them at the time of writing.

Before promoting, `git grep` searched the whole tree at `402f30bc`, including `tests/`.
It found:

- E1897 (the two `EC` focus-point labels);
- E2722 (`[OUT]`);
- E0787, E0788, E1979 and E2830 (the SFRA/SFRS command logs);
- the existing shard notes.

No `[SA]Set`/`[SA]Lps` or `[DFE]` string appears in any record.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every load, row, handler address, sink, condition and call above, and the
  bodies of the 10 `SA` wrappers.
- Relied on: the `linked-v3` ledgers for the 14 handlers they grade.
- Not read:
  - the DFE driver calls `0x63d1fb6e..0x63d1fff2`;
  - `0x638a62f0`'s body beyond its two sites;
  - the accessor `0x639ed384`;
  - the `SA` methods.
- Not established: what DFE, LPS and the `OUT` commands control in hardware terms.

## 7. Next boundary

Name the `0x639ed384` singleton and the DFE driver API (`0x63d1fb6e..0x63d1fff2`). Then
apply the census to `PRC`, `BR` and `d`.
