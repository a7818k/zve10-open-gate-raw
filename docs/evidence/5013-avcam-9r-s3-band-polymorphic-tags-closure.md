# E5013: `av-cam.bin` Shard `9R` Slot-3 VA-Band (`0x63900000..0x63aa0000`) Final 16 Polymorphic Tag Closure

- **ID:** `E5013`
- **Date:** `2026-11-30`
- **Status:** `verified`
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`SESSION_SLOT: 3` assigned VA band `0x63900000..0x63aa0000`)
- **Extends:** `E5011` (`38` Slot-3-band `S9R` tags), `E2713` (`SCALAR_INFRA-NOF` `0x63a8c054`), `E2865` (`CMD` census), and `E1979` (`SFRS`/`ScalarInfra` hierarchy)

## Claim

Whole-image 16/32-bit Thumb-2 PIC literal-pool + raw 32-bit pointer census and order-independent 7-binary linked Unicorn execution (`av-cam.bin` `90d515cf…` + `vmlinux.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko` + `utimer.ko` + `dmm.ko` initialized against `CX62600_UC2.bin`, `DmmConfig.bin`, and `kemco.txt`, using **exclusively unmodified Itanium C++ vtables in relocated `av-cam.bin` `.data`** — `0x644e6370`, `0x64500528`, `0x64500970`, `0x64500988`, `0x64500c50`, `0x64500d60`, `0x64501050`, `0x645011d8`, `0x64501270`, `0x64501538`, and `0x64501f48` — with **zero** synthetic scratch vtables and **zero** synthesized callee returns `stub_hits == []`) promote all **16** remaining feasible pure Slot-3-band `S9R` tags (`CMD`, `DFS`, `DRV_CALL_UPM`, `END`, `FUNC`, `GETPIN`, `INFO`, `PIN`, `PINSEND`, `SCALAR_INFRA-ABT`, `SCALAR_INFRA-BUG`, `SCALAR_INFRA-DFI`, `SCALAR_INFRA-NOF`, `SETPIN`, `end`, `start`: `62/62` strings across **`78` unique consumer functions** in `0x63a7ee90..0x63a91caa`) from `DECOMPILED` to `SPEC_READY`.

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
| Verification suite | `python -m unittest tests.test_avcam_s9r_s3_band_tags_batch2 -v` | — | Unicorn ARM/Thumb + Capstone + SQLite census |

## Method & Observations

1. **Concrete Unmodified `ScalarInfra` / `SFRS` Itanium C++ Vtables in Relocated `.data`:**
   - Scanning runtime-relocated `av-cam.bin` `.data` (`0x64480000..0x64580000`) identifies `123` concrete `ScalarInfra` / `SFRS` Itanium C++ vtables (`[vt - 8] == 0` offset-to-top, `0x64400000 <= [vt - 4] <= 0x645A0000` RTTI typeinfo, zero `__cxa_pure_virtual` `0x63c01df5` slots), including `76`-slot concrete subclass vtables `0x64501050` and `0x64501f48` and `SCALAR_INFRA-NOF`'s owning vtable `0x64500c50` (`+0x10 = 0x63a8c055`).
   - Replaying `SCALAR_INFRA-NOF` (`0x63a8c054`, indexed at `0x63a8c058`) with concrete `.data` vtable `0x64501050` (and `0x644e6370`) executes all four virtual slot dispatches (`+0x1c`, `+0x20`, `+0x18`, `+0x14`) plus logger `0x63c154f4` through unmodified `av-cam.bin` code, closing `E2713`'s faked-object-table boundary.

2. **All 16 Tags (`62/62` Strings, `78/78` Consumer Functions):**
   - `CMD` (`11` strings across `0x63a81432` and `ScalarInfraAsyncMain` `0x63a81cb4` `msg_type == 2` dispatch on UIPC queue `0x0167046a`), `DFS` (`7` strings, `0x63a7ef2a`, `0x63a7ef72`), `DRV_CALL_UPM` (`5` strings, `0x63a7ee90`, `0x63a7f02e`), `END` (`1` string, `0x63a87e60` via `ScalarInfraAudioManager` `0x63a866f4()` `+0x8c/+0x2f4/+0x2fc`), `FUNC` (`1` string, `0x63a80758` at `-4` with `76`-slot `.data` vtable `0x64501050`), `GETPIN` (`1` string, `0x63a8e6dc`), `SETPIN` (`1` string, `0x63a8e60e` at `-2` with `0x64501050`), `INFO` (`11` strings across `7` functions `0x63a7fc1e..0x63a89254`), `PIN` (`7` strings across `4` functions `0x63a87474..0x63a90aec`), `PINSEND` (`7` strings across `11` functions `0x63a8f2f6..0x63a90bc6`), `SCALAR_INFRA-ABT` (`3` strings across `16` functions `0x63a8c02c..0x63a91caa`, including circular intrusive list `0x64160648` -> sentinel `0x64160528` and SDS async server `0x63a8e000` on `0x01670464`), `SCALAR_INFRA-BUG` (`1` string across `26` functions `0x63a8cc98..0x63a8d65a`), `SCALAR_INFRA-DFI` (`1` string across `5` functions `0x63a8edb6..0x63a8f0f2` with `0x64501050`), `SCALAR_INFRA-NOF` (`1` string, `0x63a8c054`/`0x63a8c058`), `end` (`2` strings, `0x63a86f10` with `0x64501f48`, `0x63a86fb0`), and `start` (`2` strings, `0x63a870d2` with `0x64501050`, `0x63a87172`).

## Reproducibility & Guardrails

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s3_band_tags_batch2 -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## Boundaries & What Is Not Established

- Combined with `E5011` (`PR #877`), **56 / 58** pure Slot-3-band (`0x63900000..0x63aa0000`) `S9R` tags are now `SPEC_READY`; only `ddl_jpeg_analyze_stream_info` and `ddl_jpeg_decode` (`0x639f5ab4`, hardcoded dev-board PA `0xB6000000` > `0x8FFFFFFF`) remain `DECOMPILED`.
- Offline Unicorn execution verifies deterministic ARM/Thumb + kernel-module functional contracts, not cycle-accurate hardware timing.
