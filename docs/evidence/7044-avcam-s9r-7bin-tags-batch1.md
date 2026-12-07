# E7044: Shard 9R 7-Binary Linked Unicorn Closure of 49 Non-Slot-3/4 Tags (`94.47% -> 94.86%`)

- **Date:** 2026-11-30
- **Status:** Verified offline (whole-image Thumb-2 PIC + SQLite + `.data` table census + Cleanroom Byte-Exact Unicorn + Forward & Reverse Order-Independent 7-Binary Linked Unicorn Execution)
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`9R` tags only; `functions` counters untouched)
- **Maturity Advancement:** `94.46916042% -> 94.86220855%` (`+0.39304813%` overall; `tags`: `90.4545% -> 93.0749%`, `S9R` tags: `492 -> 541 SPEC_READY`, `114 -> 65 DECOMPILED`)

## 1. Input & Tool Identities

| Artifact / Binary | Base / Load VA | SHA-256 / Provenance |
| --- | --- | --- |
| `av-cam.bin` | `0x635C6000` (ORIL v4) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (Sony ILCE-6400 Ver. 2.00 updater `00016147`) |
| `vmlinux.bin` | `0x60108000` | `8c18b4675059dbad9a18d712d4298dfbeaa4a2b8bece8aa21af5975a33bf25e7` (`0700_part_image/dev/nflasha2`, `adrs_conv` `+0x2e0..+0x310` initialized from `kemco.txt` `memrsv=`) |
| `osal_uipc.ko` | `0x00100000` | `nflasha3_unpacked/modules/2.6.35-arm1/osal_uipc.ko` (initialized via `uipc_init`) |
| `liro.ko` | `0x00500000` | `nflasha3_unpacked/modules/2.6.35-arm1/liro.ko` (`kernel_cfg` `0x635DCB22` executed) |
| `backup.ko` | `0x00600000` | `nflasha3_unpacked/modules/2.6.35-arm1/backup.ko` (`Data_init` on `CX62600_UC2.bin`) |
| `utimer.ko` | `0x00700000` | `nflasha3_unpacked/modules/2.6.35-arm1/utimer.ko` (`utimer_init`, registering sync queue `0x00910042` for `dmm_timer_GetSyscnt`) |
| `dmm.ko` | `0x00900000` | `nflasha3_unpacked/modules/2.6.35-arm1/dmm.ko` (`dmm_module_InitModule` on `/setting/DmmConfig.bin`) |
| Verification Suite | `tests/test_avcam_s9r_7bin_tags_batch1.py` | Cleanroom byte-exact Unicorn (`0x6360c8e8..0x6360c924`) + 7-binary forward & reverse order-independent Unicorn replay |

## 2. Root-Cause Diagnosis & 7-Binary Link Contract

1. **Why 6-binary harnesses stopped at `dmm_direct_call` (`0x635DD040`) and `adrs_conv`:**
   - The `APL*` memory-manager / address-translation tag family (`APL_ADDR`, `APL_ESR`, `APL_PARM`, `APL_REF`, `APL_SIZE`, `APL_TAR`, `APL_UPDT`, `CORE0`, `CORE1` at `0x637525d8..0x63754e34`) and `MCSENS` / `MSGIF` (`0x6362604e..0x6362b90c`) route telemetry and address-conversion calls through `dmm_direct_call` (`dmm.ko` `dmm_log_Put` -> `dmm_timer_GetSyscnt` -> `osal_snd_sync_direct(0x00910042)` in `utimer.ko`) and `vmlinux.bin` `adrs_conv` (`0x60108000` initialized from `kemco.txt` `memrsv=`).
   - Linking all 7 binaries (`av-cam.bin`, `vmlinux.bin`, `osal_uipc.ko`, `liro.ko`, `backup.ko`, `utimer.ko`, `dmm.ko`) plus `DmmConfig.bin`, `kemco.txt`, `CX62600_UC2.bin`, `0x635DCB22` (`kernel_cfg`), 630 `.init_array` constructors, and `0x63BE06D4` resolves every kernel symbol and sync queue with **zero synthesized callee returns (`stub_hits == []`)**.
2. **Whole-image consumer census & slot non-overlap:**
   - Combining SQLite `string_ref`, whole-image Thumb-2 `LDR Rt, [PC, #imm]` + `ADD Rd, PC` scan (`0x635C6000..0x63DD6000`, window `<= 1024` bytes), and `.data` string-pointer table resolution (`avcam_s9r_tag_v2_specs.resolve_data_table_consumers`) resolves all `233` indexed `[TAG]` strings across the `49` tags to `104` unique consumer functions (`0` unreferenced strings, `0` consumer functions inside `[0x63900000, 0x63C40000)`).
3. **Unmodified `.data` code-pointer tables & order-independent snapshot:**
   - All `35` code-pointer tables referenced by the `104` recipes (`0x644E59F0..0x6452BE6C`) reside in unmodified relocated `av-cam.bin` `.data` (verified `slot0` Thumb code pointer in `0x635C6001..0x63DD6000`, zero synthetic vtables).
   - Restoring the full 7-region RW snapshot (`0x00104000`, `0x00500000`, `0x00A00000`, `0x01F18000` `thread_info`, `liro_tcb`, `0x09900000` `DmmConfig` ring, and `0x64040000..0x64FE0000` `.data/.bss`) before each call guarantees 100% order-independent execution in both ascending (`sorted`) and descending (`reversed`) order while preserving AAPCS callee-saved registers `r4..r11` (`0x55AA0000 | reg`) and exact `SP` (`0x01F1BF00`).

## 3. Promoted Shard `9R` Tags (`49 DECOMPILED -> SPEC_READY`)

`AG` (`0x63608c98`), `APL_ADDR` (`0x63753948`), `APL_ESR` (`0x637525d8`, `0x63752768`, `0x6375286e`), `APL_PARM` (`0x637534cc`, `0x637536b0`, `0x63753948`), `APL_REF` (`0x637529fc`, `0x63752b4e`, `0x63752be0`), `APL_SIZE` (`0x63753948`), `APL_TAR` (`0x63752cb8`, `0x63752dbc`, `0x63752e28`), `APL_UPDT` (`0x63754e34`), `BR` (`0x63845820`), `C` (`0x638a7194`), `CAMSIG` (`0x63759fe0`), `CORE0` (`0x637525d8`), `CORE1` (`0x637525d8`), `DATA` (`0x637662fc`), `DST` (`0x638f3f2c`), `DispImageProtector` (`0x638f54f6..0x638f5858`, 12 functions), `INIT` (`0x6367da94`, `0x6383fa70`), `MCSENS` (`0x6362604e..0x636262f8`, 6 functions), `MSGIF` (`0x6362b88c`, `0x6362b90c`), `Main` (`0x6381cf50`, `0x6381cfb8`), `N` (`0x638a7194`), `OUT` (`0x6360c838..0x6360dfc4`, 12 functions), `OVERINF` (`0x637660e4`, `0x63766248`, `0x637662fc`), `OVERMOD` (`0x637660e4`, `0x63766248`, `0x637662fc`), `PANELEVF` (`0x6360c358..0x6360e0e0`, 10 functions), `PanoramaSweepStart` (`0x63699dd0`, `0x6369a120`, `0x6369a224`), `S` (`0x63846df8`, `0x63890988`, `0x638a7194`), `SAN` (`0x637660e4`, `0x63766248`, `0x637662fc`), `SIG_STL` (`0x636647a0`), `SND` (`0x63646158`, `0x637653e0..0x63765588`, 4 functions), `ScanlessDisabled` (`0x638ebce0`), `SetZpdPreOutParams` (`0x636ad27c`), `Setter` (`0x636f03d0`), `Snd` (`0x6376beb8`, `0x6376bef4`), `SndMPR` (`0x636459fc..0x636462e8`, 5 functions), `Start` (`0x6382b620`, `0x638f48a4`), `StitchInterrupt` (`0x6369a8ec`), `Sub` (`0x6381d020`, `0x6381d088`), `T4.5` (`0x638a7194`), `allocOutputArea` (`0x63695fd0`), `c` (`0x638a6204`), `h` (`0x636d67ac`, `0x636d6804`, `0x636d6850`), `it` (`0x638a6204`), `judge_start` (`0x638f341c`), `lt` (`0x636d62ec..0x636d6850`, 10 functions), `on_off` (`0x636d62ec..0x636d67a8`, 7 functions), `panoramaSRotateLeftStitchImage` (`0x6369a748`), `pid` (`0x637663dc`), and `tcub` (`0x638a6204`).

## 4. Verification Commands & Repeatable Results

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_7bin_tags_batch1 -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 5. Assumptions, Boundaries & What Is Not Established

- Only tag contracts in `S9R_residue.json` are promoted (`49 DECOMPILED -> SPEC_READY`); function-level state counters in `S9R_residue.json` are intentionally left unchanged (`functions untouched`).
- No physical camera hardware, `/dev/mem` reads, or live DMA transfers were exercised; `65` `DECOMPILED` and `12` zero-xref `UNMAPPED` tags remain in `S9R_residue.json` for subsequent slices.
