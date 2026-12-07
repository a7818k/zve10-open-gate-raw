# E5011: `av-cam.bin` Shard `9R` Slot-3 VA-Band (`0x63900000..0x63aa0000`) 40-Tag 7-Binary Unicorn Closure

- **ID:** `E5011`
- **Date:** `2026-11-30`
- **Status:** `verified`
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`SESSION_SLOT: 3` assigned VA band `0x63900000..0x63aa0000`)
- **Supersedes / extends:** extends `E2713` (`SetRswConfigExecGard` `0x639e9150` now replayed through real `0x639ed280` + `0x63d65a0e` + `0x63c154f4` with zero stubbed callees), `E2721` (`AVC_DEC_TASK` `0x639dffac` channel `0` reset + nonzero-channel assert log `0x639d39b8` and `[0 + 4]` abort at `0x63d62088`), `E1869`/`E1923` (`PROXYPin` `0x6392add4`), and `E7033` (`S9R` tag census)

## Claim

Whole-image 16/32-bit Thumb-2 PIC literal-pool + raw 32-bit pointer census and 7-binary linked Unicorn original-code execution (`av-cam.bin` + `vmlinux.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko` + `utimer.ko` + `dmm.ko` initialized against `CX62600_UC2.bin`, `DmmConfig.bin`, and `kemco.txt`, with `CPSR` reset before every call, **zero** synthetic C++ vtables, and **zero** synthesized callee returns `stub_hits == []`) promote **40** non-overlapping `S9R` tags (`232` indexed strings across **`83` unique consumer functions** strictly inside Slot 3's assigned VA band `0x63900000..0x63aa0000`) from `DECOMPILED` to `SPEC_READY`. Two sibling `ddl_jpeg` CLI unit-test tags (`ddl_jpeg_analyze_stream_info` and `ddl_jpeg_decode`) are retained at `DECOMPILED` because their shared CLI test driver `0x639f5ab4` hardcodes dev-board physical address `0xB6000000` (`mov.w r0, #-0x4a000000` at `0x639f5af4`), which exceeds the ILCE-6400 768 MiB kernel Bank-1 ceiling `0x8FFFFFFF` (`cmnls r2, #0x70000001` at `vmlinux.bin:arch_phys_to_noncache` `0x6011f160`).

## Input & Tool Identities

| Input / Tool | Path / Module | Size (B) | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00, ORIL base `0x635c6000`) | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` (`nflasha1` kernel) | `artifacts/qemu-a6400/capture-20261117/run/vmlinux.bin` | — | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `osal_uipc.ko` | `lib/modules/3.0.101/ambarella/osal_uipc.ko` | — | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `lib/modules/3.0.101/ambarella/liro.ko` | — | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `lib/modules/3.0.101/ambarella/backup.ko` | — | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `utimer.ko` | `lib/modules/3.0.101/ambarella/utimer.ko` | — | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `dmm.ko` | `lib/modules/3.0.101/ambarella/dmm.ko` | — | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `DmmConfig.bin` | `0700_part_image/dev/nflasha3_unpacked/DmmConfig.bin` | — | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `kemco.txt` | `0700_part_image/dev/nflasha3_unpacked/kemco.txt` | — | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |
| Verification suite | `python -m unittest tests.test_avcam_s9r_s3_band_tags_closure -v` | — | Unicorn ARM/Thumb + Capstone + SQLite census |

## Method & Observations

### 1. Whole-Image Census of the 40 Slot-3-Band `S9R` Tags

Scanning every 16-bit (`ldr Rt, [pc, #imm]`) and 32-bit (`ldr.w Rt, [pc, #+-imm]`) Thumb literal load paired with `add Rd, pc` across `0x635c6000..0x63dc7280` plus raw 4-byte pointers across the full `16,674,456`-byte image maps all `232` indexed strings of the `40` tags exclusively to `83` functions in `0x6392add4..0x63a8470c`:

- **Imola / Video Codec / VFC / RSW (`0x639b1254..0x639ef428`):**
  - `port` (`1` string, `0x639b1254`), `IMLCMNSTATE` (`8` strings across `0x639bd6f4`, `0x639bd858`, `0x639bd964`, `0x639be6a4` — constructed via `ImolaEnc` `0x639e0ce8`, `std::map` RB-tree header `parent_iml + 0xd9f8`, channel context `[parent_iml + 0xd96c]`, and non-cached DMM PA `0x14200000 -> 0x74200000` through `0x639d3670`/`0x63d5a77a -> arch_phys_to_noncache` and doorbell pointer `0x639d377c`), `WARN` (`4` strings, `0x639bd6f4`), `dummy` (`4` strings, `0x639c8af8`, `0x639ce2a0`), `QoS` (`19` strings, `0x639c9fc4`), `NORMAL` (`1` string, `0x639d3e04`).
  - `LIB_VFC` (`9` strings across all `7` functions `0x639d4e94..0x639d5226`, including `0x639d5140 -> 0x6363a72c` index table `0x6450e6c8` and `0x639d5224 -> 0x63d5b396` `tbb` mode `0..3` selector).
  - `set_avcon_info` (`1` string, `0x639d790a`), `DST_NORMAL` (`2` strings, `0x639d7d50`), `DST_BASE` (`4` strings across `0x639d8de8`, `0x639d8efc`, `0x639d90c4`).
  - `MC` (`36` strings across all `7` functions `0x639def54..0x639df414`), `DEC` (`5` strings across `0x639dfdf6`, `0x639e09d8`), `GET_HW_LOG` (`10` strings across `0x639dfdf6`, `0x639e09d8`, `0x639e0d8a`, `0x639e2a84`).
  - `AVC_DEC_TASK` (`1` string, `0x639dffac`): channel `0` (`[r0 + 8] == 0`) resolves `0x63d620a2 -> base + 0x288` and clears `[base + 0x28c] = 0` via `0x63d62086`; nonzero channel (`[r0 + 8] == 1`) returns `0` from `0x63d620a2`, executes assert logger `0x639d39b8`, and faults at `PC = 0x63d62088` storing `0` to `0x00000004` (confirming `E2721`).
  - `ABB` (`1` string) and `SetRswConfigExecGard` (`1` string) at `0x639e9150` (`push` at `0x639e9152`): `[r1] <= 2` returns `0`; `[r1] > 2` executes real `0x639ed280` + `0x63d65a0e` + `0x63c154f4` and returns `0x1001` (closing `E2713`'s faked-callee boundary).
  - `ZNR_EE` (`3` strings across `0x639eead8`, `0x639eeccc`, `0x639ef428`).

- **`ddl_jpeg` / `CTRLJPG*` / `TSKCORE` (`0x639f5714..0x63a01d70`):**
  - `ddl_jpeg_close` (`8` strings), `ddl_jpeg_open` (`8` strings, including split prologue `0x63a01c8c: cmp r0, #1` verified on both `r0 <= 1` table lookup `0x63a01c96` and `r0 > 1` fallback `r5 = 0xb`), `ddl_jpeg_sort_close` (`5` strings), `ddl_jpeg_sort_open` (`6` strings), `ddl_jpeg_decode_sync` (`2` strings, `0x639f5714` + CLI `tbb` dispatcher `0x639f6108`), `NG` (`13` strings across `0x639f5d70`, `0x639f5e08`, `0x63a01c8e`, `0x63a01d70`).
  - `osal_snd_msg` (`1` string) and `osal_try_valloc_msg` (`1` string) in `0x639f61a4`: allocates a 16-byte UIPC message on `0x00640100` via `0x635dd4ac`, parses 12 `argv` byte tokens via `0x63ab662c`, stamps header word `0x645e2093` at `[msg - 4]`, and dispatches via `0x635dd3e8` (`osal_snd_msg`).
  - `CTRLIF` (`3` strings across `0x63a008ac`, `0x63a00918`), `CTRLJPGDEC` (`9/10` live strings across `8` functions `0x63a00cf0..0x63a01040`; `0x63f59e7b` has zero code or raw-pointer references), `CTRLJPGENC` (`9/10` live strings across `8` functions `0x63a010e4..0x63a013e0`; `0x63f5a134` has zero code or raw-pointer references).
  - `TSKCORE` (`1` string, `0x63a01888`): RTOS task loop receiving UIPC messages on mailbox `0x006406a6` (`0x63a93500 -> osal_rcv_msg_tmo`); enqueuing a live `0x00640100` pool message onto `0x006406a6` executes the full receive/parse/dispatch iteration cleanly to loop-back `0x63a018fa` with `stub_hits == []`.

- **ISP / `VFX` / `ACTSENS_R_I` / `RateControl` (`0x6392add4..0x63a8470c`):**
  - `PROXYPin` (`1` string, `0x6392add4`), `Async` (`2` strings, `0x6396dc54`), `Sync` (`1` string, `0x6396defc`), `LGA` (`3` strings, `0x6396dc54`, `0x6396defc`), `NLAP` & `YC` (`2/5` live strings in `0x639752a2`; `0x63f24e57`, `0x63f24ea7`, `0x63f24ed3` have zero code or raw-pointer references), `VFX` (`5` strings across `0x63a20ba0`, `0x63a2155c`, `0x63a218bc`, `0x63a7e914`), `ACTSENS_R_I` (`2` strings across `0x63a615f2`, `0x63a616f2`), `BUF` (`11` strings across `6` functions `0x63a82624..0x63a83010`), `OPTION` (`18` strings in `0x63a82740`), and `NOTIFY` (`1` string in `0x63a8470c`).

### 2. Why `ddl_jpeg_analyze_stream_info` and `ddl_jpeg_decode` Remain `DECOMPILED`

`0x639f5ab4` (the CLI test case `2` target of `0x639f6108`) materializes a stack `ddl_jpeg` test parameter block using immediate `mov.w r0, #-0x4a000000` (`0xB6000000`) at `0x639f5af4` (`str r0, [sp, #4]` and `str r0, [sp, #0x20]`). Downstream `0x63d67732 -> 0x639f9c98 -> 0x63d687f6 -> 0x63d685ae` translates `0xB6000000` via `0x63c01d7c(0xB6000000, 0x10, 3) -> vmlinux.bin:arch_phys_to_noncache` (`0x6011f130`). At `0x6011f160`, the ILCE-6400 768 MiB kernel enforces `cmnls r2, #0x70000001` (`PA <= 0x8FFFFFFF`), rejecting `0xB6000000` and returning `NULL`, which faults in `memcpy` (`0x63d6884a -> 0x63ab8134`). Per repository fidelity rules, no kernel range check is patched and both tags stay `DECOMPILED`.

## Reproducibility & Guardrails

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s3_band_tags_closure -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## Boundaries & What Is Not Established

- Only the `40` verified zero-stub, zero-synthetic-vtable Slot-3-band tags are promoted to `SPEC_READY`; the `15` polymorphic `SFRS`/`SCALAR_INFRA` tags in `0x63a7ef00..0x63a90e00` remain `DECOMPILED` pending concrete derived C++ subclass instantiation, and `S9R_residue.json` function counters are unchanged in this slice.
- Offline Unicorn execution proves deterministic ARM/Thumb + kernel-module functional contracts, not cycle-accurate hardware DMA timing.
