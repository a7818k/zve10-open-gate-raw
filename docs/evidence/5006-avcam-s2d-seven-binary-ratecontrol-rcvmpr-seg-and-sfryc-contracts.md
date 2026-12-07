# E5006 - av-cam S2D seven-binary linked Unicorn closure: `RATECONTROL`, `RcvMPR`, `SEG`, `SfrYc.cpp`, and 45 `S2D` function contracts

2026-11-30. Offline static Thumb-2 / C++ vtable decode and seven-binary linked Unicorn execution of unmodified packaged Sony ILCE-6400 v2.00 updater binaries and setting files. No physical camera commands were issued. This record closes shard `S2D_codecs_raw_aif.json` tags `RATECONTROL` (`DECOMPILED -> SPEC_READY`), `RcvMPR` (`DECOMPILED -> SPEC_READY`), and `SEG` (`DECOMPILED -> SPEC_READY`), promotes 45 newly replayed `S2D` functions (`14 DECOMPILED + 2 LOCATED + 29 UNMAPPED -> SPEC_READY`), and restores the 15 `S2D` `SPEC_READY` function counts verified in [E5003](5003-avcam-s2d-craw2-rcraw-prc-mmio-and-codec-tags.md) (`tests/test_avcam_s2d_mmio_tags_and_contracts.py`, inadvertently overwritten during the [E1977](1977-avcam-2d-imlencstat-consumers.md) shard merge), bringing `S2D` functions to `unmapped: 22, located: 13, decompiled: 0, spec_ready: 60` (`60/95 = 63.16% SPEC_READY`).

## Inputs and tools

| Input | Size | SHA-256 / Identity |
| --- | ---: | --- |
| `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (ORIL base `0x635c6000`) | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (base `0x60108000`) | `4,085,888` B | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `38,940` B | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `65,276` B | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `73,860` B | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `20,156` B | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `84,896` B | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin` (`Data_init` preset image) | `1,148,036` B | `241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154` |
| `0800_appli/setting/DmmConfig.bin` | `77,108` B | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `0800_appli/setting/kemco.txt` | `1,655` B | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |

Tools: Python 3.14, Unicorn (`UC_CPU_ARM_CORTEX_A9` with VFP enabled), Capstone (`ARM:LE:32:v7`), `pyelftools`, `tests/test_avcam_s2d_mmio_tags_and_contracts.py`, and `tests/test_avcam_s2d_seven_binary_tags_and_contracts.py`. Mandatory map-first queries executed before analysis (`IMLENCSTAT`, `RATECONTROL`, `RcvMPR`, `SEG`, `SFR`, `SFRA`, `SFRS`, `RC`, `RC_Acquire`, `E5003`, `E2830`, `arch_phys_to_va`) found zero retracted or refuted claims on these targets.

## 1. Full ten-slot `vmlinux.bin` `adrs_conv` ORIL table linkage

Inspection of `liro.ko`'s `.rel.init.data` (`+0x2e0..+0x310`) and `vmlinux.bin`'s `adrs_conv.c` (`0x6011ef40..0x6011f410`) resolves all ten kernel address-conversion entries referenced through ORIL `0x635c60d8`:

- `+0x2e0`: `arch_phys_to_noncache` (`0x6011f130`), `+0x2e4`: `arch_phys_to_cache` (`0x6011f07c`), `+0x2e8`: `arch_va_to_phys` (`0x6011f410`), `+0x2ec`: `arch_va_to_noncache` (`0x6011f354`), `+0x2f0`: `arch_va_to_cache` (`0x6011f2a0`), `+0x300`: `arch_phys_to_va` (`0x6011f1f4`, invoked by `0x635dd888` in DDL `0x63a70108`), `+0x304`: `arch_phys_to_memtype` (`0x6011ef40`), `+0x308`: `arch_va_to_memtype` (`0x6011eff4`), `+0x30c`: `arch_phys_to_cachetype` (`0x6011ef9c`), and `+0x310`: `arch_va_to_cachetype` (`0x6011f03c`).

With all seven binaries initialized (`k_uipc_init`, `Data_init`, `utimer_init`, `dmm_module_InitModule`, RTOS `kernel_cfg` `0x635dcb22`, 630 `.init_array` static constructors, and `0x63be06d4`), `av-cam.bin` registers its own live Standard Data Structure (`SDS`) sync server on UIPC queue `0x01670464` (pool `0x0061003c`), enabling end-to-end `0x63a7d558` / `0x63a7d5d8` / `0x63a7d660` SDS creation, acquisition, and release backed by real `DmmConfig.bin` physical memory (`0x1096c700` -> `0x7096c700`) with zero test callbacks and `stub_hits == []`.

## 2. Three `S2D` string tags promoted to `SPEC_READY`

1. **`RATECONTROL` (`DECOMPILED -> SPEC_READY`, 26 `[SFRA][RATECONTROL]` strings):**
   - Whole-image PIC `LDR + ADD pc` scan on `90d515cf…` confirms all 26 strings sit in four functions (`0x63a82740` `S2D`, `0x63a82ba4` `S9R`, `0x63a834a8` `S2D`, `0x63a835dc` `S2D`):
     - `0x63a82740(this, cfg)`: copies `[this+0x237] -> [this+0x1c8]`; returns silently when `cfg[+0x1c] == 0`, logs invalid `keyCode` when `!= 0x9c9c9c9c`, and stores `[this+0x250] = 0x9c9c9c9c` plus all 18 `[OPTION]` fields across `[cfg+3] != 0`, `[cfg+0] == 1`, `[cfg+1] == 1`, `[cfg+2] == 1`, and `[cfg+0x18] == 1`.
     - `0x63a82ba4(this, msg, dst_q, rc)`: reads `[msg+0x10]` via `0x63d83672` into `[this+0x2b]`, logs `compressRate`, and emits a `0x10`-byte `0x2009`/`0x1100` UIPC reply via `0x63a859c4 -> osal_uipc.ko`.
     - `0x63a834a8(this, size)`: computes target size via `0x63a83080` and `0x635d9da0` (`__aeabi_idiv`), steps `[this+0x1d4]` across all six upper/lower threshold bands (`+0x248..+0x24e`, deltas `+0x250..+0x256`), clamps to signed halfwords `+0x244`/`+0x246`, and logs `size/tsize/minf/maxf/qscl`.
     - `0x63a835dc(unused, this)` (`ScalarInfraSequenceJpeg` `vtable 0x64500638`): releases `[this+0xa4]` via `0x63a7d660` and executes all six completion branches (`SUCCEEDED`, `SKIP` on `retryCount >= [this+0x259]`, `SKIP` on `[this+0x10] != 0`, `RETRY LIMIT`, `RETRY WORK SIZE OVER`, and `ERROR SKIP`) including virtual stage transitions `[vtable+0x20]` (`0x63d82c7e`) and `[vtable+0x14]` (`0x63d82e10`).

2. **`RcvMPR` (`DECOMPILED -> SPEC_READY`, 7 `[RcvMPR]` strings):**
   - Whole-image PIC scan confirms all 7 strings live in `sfmc_dec::sfmc_dec_state` message handler `0x6366aa9c` (indexed `0x6366aa9e`, `1,462` B). Executing the parent `sfmc_dec` constructor `0x6363b85c` initializes `sfmc_dec_state` (`+0x2c`, ctor `0x63c335b0`), `sfmc_dec_timing` (`+0x9c000`, ctor `0x6366d0a4`, `vtable 0x644e7760`), and `[mpr_obj+8]` (`0x63c32b5e`), after which `0x6366aa9c` executes cleanly across `code` in `{0x9999, 0x107, 0x1302, 0x9303}`, bad-length `0x201` (`[msg+0x24] != 0x220`), and all eight `0x201` sub-commands (`cid = 0..6`: `DEC_OPEN`, `DEC_START`, `DEC_CHGSPEED`, `DEC_NEXTFRAME`, `DEC_CLOSE`, `DEC_STOP`, `DEC_NEXTTHM`, converting parameter PAs at `+0x18, +0x20, +0x28, +0x30, +0x38, +0x3c, +0x48` via `0x63c01d7c -> vmlinux.bin:arch_phys_to_noncache`, plus `cid = 7` `Unknown cid`).

3. **`SEG` (`DECOMPILED -> SPEC_READY`, 24 `[TRK]: [SEG]` strings):**
   - Whole-image PIC and 32-bit literal scan on `90d515cf…` attributes 23 of the 24 strings to `0x63772e2c`, `0x637730b0`, unsplit `0x637730f0`, `0x63773114`, `0x6377326c`, and `0x63773788`, and proves `0x63eef831` (`"[TRK]: [SEG] Message Alloc Error"`) unreferenced anywhere in `av-cam.bin`.
   - Replays `0x63772e2c` across normal (`0`) and `0x000b047e` pool-exhausted (`3`) paths, `0x637730b0` (`osal_handle == NULL`), `0x637730f0` (`abort error_code` / `abort error_status`), `0x63773114` (`completion/abort`), `0x63773788` (`ddl_saCalcCancel` across idle/busy), and `0x6377326c` across all error gates (`0xA` `CAM_MODE_CLOSE`, `4` `STATE ERROR`, `0xB` `WORK MEMORY ERROR`, `7` null/alignment/QVGA/QQVGA geometry, `6` `mmu make param error`) plus full end-to-end SA activation (`0x63d7eadc -> 0x63a737a0 -> 0x63a70108`/`0x63a70634`/`0x63a704e0` over `osal_uipc.ko` queue `0x009306cc`, `DmmConfig.bin` unit `0x017b` at `PA 0x09916000`, `0x63d7d880` `ddl_saCalcStart`, setting `[0x6445e2e0] = 4`).

## 3. Forty-five newly proven `S2D` functions + 15 restored `E5003` `S2D` functions (`60/95 SPEC_READY`)

| Source state -> `SPEC_READY` | `S2D` indexed function VAs | Verified contract |
| --- | --- | --- |
| `DECOMPILED -> SPEC_READY` (`14`: clears `S2D` `decompiled` to `0`) | `0x63a834a8`, `0x63a85980`, `0x63a85cd8`, `0x63a85e5c`, `0x63a85e84`, `0x63a85eac`, `0x63a85edc`, `0x63a85f20`, `0x63a85f74`, `0x63a86028`, `0x63a860d0`, `0x63a86114`, `0x63a86288`, `0x63a862ec` | `RATECONTROL` `updateQscale` (`0x63a834a8`), `[SFRA]` hex dump (`0x63a85980`), `getSeq` (`0x63a85cd8`), all ten `stdYc2sfrYc_*` converters (valid copy + `NULL` `0xEE` fill), and `SfrYc.cpp` `0x63a862ec` executed end-to-end against `av-cam.bin`'s live SDS server (`0x63a7d558` -> `0x01670464` -> `PA 0x1096c700` / `VA 0x7096c700`), writing `{2, 0x80, 8, 0x318}` and `0xe1e3e5e7`. |
| `LOCATED -> SPEC_READY` (`2` new + `1` `E5003`) | `0x63a7dbec`, `0x63a7dc4c` (plus `0x637686c4` from `E5003`) | 12-way `tbb` IIB-number mappers in `DrvCallRc.cpp` (`1..12` + out-of-range `0xB` / `-1` diagnostic paths). |
| `UNMAPPED -> SPEC_READY` (`29` new + `14` `E5003`) | `0x6366aa9e` (`0x6366aa9c`), `0x6376a068` (`0x6376a064`), `0x6376a484`, `0x63773c48`, `0x63a7e664`, `0x63a7f140`, `0x63a82740`, `0x63a835dc`, `0x63a86770`, `0x63a867a4`, `0x63a869d6`, `0x63a86a40`, `0x63b2aef8`, `0x63b2b6f4`, `0x63b2d1b6` (`0x63b2d1b4`), `0x63b2e060` (`0x63b2e05c`), `0x63b2f0c0`, `0x63b2f294`, `0x63b32724`, `0x63b392b6` (`0x63b392b2`), `0x63b3a7cc`, `0x63b3a980`, `0x63b3aa14`, `0x63b3aa92` (`0x63b3aa8c`), `0x63b3ab10`, `0x63b3bc9e` (`0x63b3bc9c`), `0x63b3c194`, `0x63b3c264`, `0x63db2386` (plus 14 from `E5003`) | `RcvMPR` handler, `[TRK]` RTOS mutex/static initializers, `DrvCallRc` / `ScalarInfra` singleton & UIPC helpers, and 17 `RCRAW` / `DMM` functions (`0x63db2386` + `0x63b3bc9c` allocate `DmmConfig.bin` PAs `0x17ae3000`, `0xfe413e80`, and `0x16796000` into `0xf303159c`/`0xf30317c0`/`0xf30317c4`, consumed by `0x63b3a7cc` -> `0x167a2000` and `0x63b3c194`/`0x63b3c264` -> `0x17ae7390`). |

## Assumptions, boundaries, and what is not established

- Five `S2D` tags (`IMLENCSTAT`, `RC`, `SFR`, `SFRA`, `SFRS`, plus unreferenced `RC_Acquire`) and 35 `S2D` functions (`22 UNMAPPED + 13 LOCATED`) remain for subsequent slices.
- Kernel `printk`, `udelay`, `__backtrace`, and `dmm.ko`'s `filp_open`/`vfs_read` on `/setting/DmmConfig.bin` are serviced by deterministic host callbacks supplying the exact `0800_appli/setting/DmmConfig.bin` bytes (`3e68b4f4…`); DDL peer replies on `0x009306cc` are queued through `osal_uipc.ko:osal_valloc_msg_wait` + `osal_snd_msg`.

## Reproduction

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2d_mmio_tags_and_contracts tests.test_avcam_s2d_seven_binary_tags_and_contracts -v
```

Result: `Ran 4 tests in 1.369s — OK` (verified clean `skipTest` when local extracted firmware is absent).
