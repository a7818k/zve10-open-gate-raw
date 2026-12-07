# E0785 — QEMU `sony-a6400` WBI Media Flow Runner, Unit Verification, and Packaged-Input `ObjCntMgr` `LOAD_EVT` Boundary

```text
ID: E0785
Date: 2026-11-26
Status: superseded by E0786 (renumbered from E0716/E0767 to avoid ID collisions on main)
Claim: Adds the headless WBI playback, still-capture/reopen, and movie-recording harness (tools/research/qemu_wbi_media_flows.py) and unit tests (tests/test_qemu_wbi_media_flows.py), and documents live QEMU v11.1.3 observations on the repository's packaged-updater ILCE-6400 2.00 inputs (qemu-a6400/data/, later relocated to emulators/qemu-a6400/data/): full WBI boot reaches step 42 (0x0102) with liveview color bars + OSD, empty-slot Play, Menu navigation (Camera 1 File Format RAW->JPEG, Playback1, Setup1..5), Linux vfat mount/read/write on /dev/mmca1, and libmpr.so AVIMMGR DCIM detection (DCF[1]), while ObjCntMgr (libObj.so) initially failed LOAD_EVT with SendFsysCommand : [00011002] / Load Err = 0x on inspected packaged-input runs (resolved in follow-up E0786).
```

## Input and Tool Identities

| Artifact / Binary | Size | SHA-256 |
| --- | ---: | --- |
| Built QEMU `$A6400_QEMU_DIR/build/qemu-system-arm` (`v11.1.3` + `qemu-a6400` overlay) | 33,436,824 B | `7e488f2534ca6d59b79ecae5eb405e10b45ca5ee3827893cf1b72657530e42cb` |
| `qemu-a6400/data/av-cam.bin` (`ILCE-6400` 2.00 packaged) | 16,674,456 B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `qemu-a6400/data/nflasha3-Image` (`ILCE-6400` 2.00 packaged) | 4,085,888 B | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `qemu-a6400/data/nflasha3-initrd` (`ILCE-6400` 2.00 packaged) | 3,963,904 B | `15803c2d5e2ba7be50de08edc87f7cce335f1763b38a814a133cce2663a13e83` |
| `qemu-a6400/data/setting.tar` (`Backup.bin` `1,148,036 B` + `kemco.txt`) | 1,157,120 B | `a9d680acf98ac433c288d78590c4ee3981714bd0969cb5fb80450a12b9bfd871` |
| `qemu-a6400/data/submicro-frames-powered.bin` | 384 B | `7dfdd07a5b9292ec20187c934663f39bc470718372d33a4d9e2a7872fbc664c2` |
| Staged `ulogio-a6400-wbi.bin` | 3,772 B | `a7b1aa1919c3f3273baa1e4a9ece71c620e0d755b9d9c197e49be74c4a790a44` |
| Harness & tests | — | `tools/research/qemu_wbi_media_flows.py`, `tests/test_qemu_wbi_media_flows.py`, `tools/research/qemu_media.py` (Python 3.15 + `pillow-13.0.0`) |

## Observations

### 1. Harness and Unit Verification (`15/15` PASS)

- `build_wbi_env` configures opt-in `EMOUNT_LENS=none`, `SUBMICRO_LENS_POWER=1`, `SD_UHS_U3=1`, `STILL_CAPTURE=1`, `LIVEVIEW_SOURCE=bars`, `ZMA1_STARTUP=1`, `ZMA1_JPEG_FILL=1`, `ZMA1_JPEG_DECODE=1`, `MOVIE_CODEC_HLE=1`, `REAR_CONTROLS=1`, `SHUTTER_EDGE_IRQ=1`, `EVSEL_LATE_US=500`, `CAMPIG_ENABLE_READBACK=1`, `SGC1_EVENT_A=1`, `WORK_DMA=1`, `DDRB_CONTROL=1`, `DFS_CONTROL=1`, `PERIPHERALS=1`, `CLKRST_MODEL=1`, `HDMI_PLUGGED=0`, and `-icount shift=0,sleep=on`, explicitly stripping `GATE_FORCE_PROBE` and `ENTRY_FORCE_PROBE`, with optional `data_dir` (`A6400_QEMU_DATA_DIR`) and `idt_cam` (`IDT_CAM`) overrides for captured-input hosts.
- `build_high_contrast_jpeg` emits a DCF 2.0-compliant baseline `SOF0` `YCbCr 4:2:2` (`H1V1=0x21`, `subsampling=1`, `optimize=False`, `progressive=False`, standard Annex K `DHT` lengths `31/181/31/181`) JPEG with `APP1` `Exif\x00\x00` immediately following `SOI` (no JFIF `APP0`). Note: the live packaged-input runs below predated this review fix and used Pillow's default `4:2:0` JFIF output; however, the `ObjCntMgr` `0x00011002` failure also occurred identically on blank SD cards (`DCF[0]`, no JPEG present) and during `Setup5 -> Format`.
- `tests.test_qemu_wbi_media_flows` (`6/6`) and `tests.test_qemu_media` (`9/9`) pass (`15/15`).

### 2. Live WBI Boot, SD Mount, and UI Navigation (`qemu-a6400/data/`)

- **Liveview & empty-slot Play:** `WbiQemuSession.wait_liveview()` reaches sequencer `step 42` (`0x0102`) with `306,809` nonblack pixels (`vph` `en144=0x1000233`, grayscale liveview bars + shooting HUD). Pressing `play` on an empty slot displays `"No memory card. Cannot play."` (`5,680` nonblack pixels) and pressing `play` again returns to liveview (`P  NO CARD`).
- **SD insertion & Linux/user-space visibility:** Hot-inserting a 4 GiB MBR+FAT32 SDHC image (`create_sdhc_fat32_image`) completes `[MMCD_IOCTL_MOUNT] END` (`mmca10: p1`, `mmca10p1` in `/proc/partitions`). In the guest Linux shell, `mount -t vfat /dev/mmca1 /mnt && ls -la /mnt/DCIM/100MSDCF && touch /mnt/test.txt && umount /mnt` succeeds (`VFAT_OK`). In `ulogio` fixed memory (`0x20098000`, `507,904 B` `pmemsave`), Linux user-space `im.elf` (`libmpr.so` `AVIMMGR` / `dfs_Core`) sees `DCIM/100MSDCF` (`DCF[1] ==bExist:[1]==`, `res->isAppStructureExist = [00000001]`) on seeded cards and `DCF[0]` on blank cards.
- **Menu defaults:** `Menu` navigation confirms `Camera 1` (`1/14`) `File Format` defaults to `RAW` (selectable to `RAW & JPEG` or `JPEG`), and `Setup5` (`5/7`) `Format` becomes enabled (white text) after SD mount. (The `10 s` Power Save timeout documented in `E0652` is from captured `Backup.bin`; `Setup2` Power Save was not directly inspected on the packaged `CX62600_UC2.bin`.)

### 3. Blocking `ObjCntMgr` `LOAD_EVT` Failure on Packaged Inputs

On `qemu-a6400/data/` runs where `ulogio` (`0x20098000`) was dumped and inspected — 4 GiB FAT32 hotplug seeded, 4 GiB FAT32 hotplug blank, 4 GiB FAT32 `-S` cold-insert at reset (where `VPH` also remained `en144=0x3000232` / `0` nonblack), and 64 MiB `mformat` FAT16 hotplug — `ObjCntMgr` (`im.elf` / `libObj.so`) fails `LOAD_EVT` after SD mount:

- `[COMMONDCFMSV] ChangeRecDir error` / `[MSV][MS1]dir non existance` (seeded card) or `[AVIMMGR][MS1]GetCurrentRecDirNo : GetCurrentDirId Error [25F1000A]` (blank card)
- `[ObjCntMgr][0x1000][ERROR] SendGpsCommand : [00000004]`
- `[ObjCntMgr][0x1000][ERROR] SendFsysCommand : [00011002]` (`0x89f40c` -> `0x8abe48` in `libObj.so`)
- `[ObjCntMgr][0x1000][ERROR] GetStillRecInfo() : Invalid`
- `[ObjCntMgr][0x1000][ERROR] Load Err = 0x` (`0x870756` in `libObj.so`)

Two additional flag-isolation runs on 4 GiB FAT32 hotplug (`STILL_CAPTURE=0`, `MOVIE_CODEC_HLE=0`, `SD_UHS_U3=0`; and `WORK_DMA=0`, `CLKRST_MODEL=0`) reproduced the same `PLAY -> 0` nonblack outcome (their `ulogio` buffers were not separately parsed).

Observed UI/device consequences on packaged inputs:
- `Playback1` menu items (`Protect`, `Rotate`, `Delete`, `Rating`, `Specify Printing`) remain grayed out, and pressing `play` with an inserted SD card blanks `vph` (`0` nonblack, `en144=0x1000232`) with `0` `ZMA1` calls.
- `Setup5 -> Format -> Enter` displays `"Formatting memory card..."` at 0% with `0` SD writes (4 GiB blank image SHA-256 `8f3436af3c8e8b61270096f4efe4129a27ced2d44f07b3f98fab0e01bab6d0b2` unchanged) and `[InfraStillPool][ERR]SequenceError MsgId : [0x00002011] State : [00000000]`.
- Simultaneous two-stage `shutter-half` + `shutter-full` (`Q_KEY_CODE_S` + `Q_KEY_CODE_SPC`) and `movie` (`Q_KEY_CODE_R`) produce `0` SD writes and `0` `[CAIF]`, `[ZMA]`, `[SFRS]`, or `[DVENC]` events.

This is consistent with [E0650](0650-qemu-virtual-media-gates.md), where packaged-updater WBI runs did not complete SD card initialization, whereas `ModelBrowser` #2 and SD writes (`Preparing Image Database File`) were only observed on **captured** inputs with `IDT_CAM`.

## Verification Commands

```bash
python3 -m unittest tests.test_qemu_wbi_media_flows tests.test_qemu_media -q
# -> Ran 15 tests - OK (Python 3.15 + pillow-13.0.0)
python3 -m tools.research.ci_check --summary
# -> PASS (6/6 checks)
```

## Assumptions, Boundaries, and Next Steps

- **Emulator-only scope:** No physical camera, physical SD card, or USB device was accessed. All temporary `4 GiB` `sd_*.img` test artifacts were removed after verification.
- **No captured inputs on host:** Captured `ILCE-6400` `emmc.img` and `setting.tar` are not present on this host; packaged `sabin/idt_cam.bin` is identical to captured `IDT_CAM` and is now wired for `qemu-a6400/data/` in `qemu-a6400/run.sh` (see follow-up below).
- **Next:** Complete `2c` still capture and `2d` (`cxd90045-imola`) movie recording on packaged `qemu-a6400/data/`, or run `tools.research.qemu_wbi_media_flows all --data-dir <captured> --idt-cam <idt_cam.bin>` on a host with captured `ILCE-6400` inputs.

### Follow-up (2026-11-27): `AVIMMGR` `FlashMount` Trace, Packaged `IDT_CAM` Wiring, and `0x010e` (`EE_STOP`) Boundary

- **Disassembly correction on `SendFsysCommand` / `SendGpsCommand`:** Static disassembly of `libObj.so` (`0x89f40c` -> `0x8abe48`) shows `SendFsysCommand : [00011002]` and `SendGpsCommand : [00000004]` are normal command-dispatch IDs logged at `[ERROR]` level (`0x00011000` empty, `0x00011002` inserted), not error codes.
- **`libmpr.so` `FlashMount -> DiscMount` root-cause trace:**
  - `AviMMgrCmd::MountCmd` (`0x734bf0` / `0x734e58`) calls `FlashMount` (`0x7345d8` / `0x7347a0`) -> `GRecMount` (`0x49b304`), which succeeds (no `FlashMount : FileSystem Mount Error` logged), then logs `[AVIMMGR][MS1]MountCmd : Flash Mount Error` (`0xad8bcd`, via `PullOutMedia` / `CheckMSId` `"MS IDs are not same!"`) and falls back to `DiscMount` (`0x733d08` / `0x734170`), producing downstream `CS_FlashAcsr` `INT_ERCD_SEQUENCE : 0x208`, `DiscLoadAvcHdForBuiltInSlot` (`MPR::ER_UNRECOGNIZED`), `DiscLoadXavc` (`MPR::ER_INTERNAL`), `[COMMONDCFMSV] ChangeRecDir error`, and `ObjCntMgr` `GetStillRecInfo() : Invalid` (`0x8a5a5a`) / `Load Err = 0x%X` (`0x871aae`).
  - Formatting `nflasha23` (`/PMBP`, 2 MiB) as FAT12 in a disposable qcow2 overlay (leaving `qemu-a6400/data/emmc.img` untouched) did not clear `MountCmd : Flash Mount Error` or `Err RcsBackupTblData`.
- **Packaged `sabin/idt_cam.bin` parity & launcher/harness fixes:**
  - `nflasha3_unpacked/sabin/idt_cam.bin` in the public `ILCE-6400` 2.00 updater (`176,528 B`, SHA-256 `d21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92`) is byte-for-byte identical to the captured `IDT_CAM` pinned in `qemu-a6400/run.sh`.
  - Updated `tools/research/qemu_packaged_inputs.py` to copy `sabin/idt_cam.bin` into the packaged output directory (`qemu-a6400/data/idt_cam.bin`).
  - Updated `qemu-a6400/run.sh` to auto-detect `PACKAGED=1` when `manifest.json` is present, add the verified packaged `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) + `nflasha3-Image` (`12eeec82...`) pair to the opt-in `IDT_CAM` allowlist, and remove a duplicate `sd-uhs-u3=on` property append.
  - Updated `tools/research/qemu_wbi_media_flows.py` `build_wbi_env()` to select `A6400_QEMU_DATA_DIR` (when `boot-manifest.json` exists) vs `A6400_PACKAGED_DATA_DIR` (otherwise) and auto-wire `data_dir / 'idt_cam.bin'` when present.
- **Live verification on `qemu-a6400/data/` with `IDT_CAM` + `DDRB_CONTROL=1`:**
  - `WbiQemuSession` reaches `av-cam` step 42 (`0x0102`, `25.0 s`, `304,818` nonblack pixels, `ddrb 0xF0105138 = 0x00010300`, `sd-uhs-u3=on` once).
  - After SD insertion, `av-cam` transitions from `0x0102` (`m1=0x0102`, `m3=0x0302`) to `0x010e` (`EE_STOP` / `ModelRepair`: `m1=0x011f`, `m3=0x030f`, `ddrb=0x00010000`, `0` nonblack pixels, `wr_operations=0` over 60 s), matching the shared `0x010e` boundary noted in `E0715`.

### Follow-up (2026-11-27, later): post-insert `0x011f` boundary inside `VD_Sequence`

- Live packaged-input hot-insert timeline (`WbiQemuSession`, 4 GiB FAT32, QMP `xp`): +0..2 s `VPH 0xF3440144 = 0x01000233`, `ddrb = 0x00010300`, about 305k nonblack px; +3 s `0x01000232`, `ddrb = 0x00010000`, 0 nonblack px for the rest of the run. S, center and Play inputs do not change it.
- Read-only RSP breakpoints (`rsp_hitcount.py` client): Module 1 publish `0x63923A1A` reports `0x0102`, then `0x011F` once at about 4.7 s. `VD_Sequence` (`0x63923874`) is entered at 4.79 s and reaches `0x63923A0E` (call to `0x638F8FB0`), but `0x63923B8C` (exit) and the publish are never hit again, while the HS root `0x639242D8` keeps running. This places the block inside `0x638F8FB0`, not in a spin loop or in `EE_STOP` itself. The exact blocked callee is not yet pinned.
- Appframework RBUF in the ulogio log buffer (`0x03085000`) ends at `PrepOFF`, `EtryStpW` (ModelCamera stop-wait, 4.760 s). UIPC `/proc/osal/uipc` shows GMSGQ `4BC` with 3 queued messages; the consumer is unidentified.
- Cold insert (`-S`) on packaged inputs stays at sequencer step 0 with a black screen, so it is not an alternative path.
- Status unchanged: blocked-on-packaged-inputs. No emulator contract was added from this follow-up; it only narrows the next boundary.

### Follow-up (2026-11-27, F01 WIP + review hardening): Stateful PRC, `2a` Playback & `2b` Format PASS, `2c`/`2d` WIP

- **Stateful PRC (`Cxd90045Prc`, `0xF3040000`, opt-in when `clkrst-model=on || ddrb-control=on`):** Clearing `+0x100` (`PRC_EN`) clears `+0x110` (`PRC_RUN`) bit 0, unblocking `EE_STOP` (`0x010e`) and `ModelRepair` DB creation on packaged `qemu-a6400/data/` while preserving default `-M sony-a6400` `L0108` `cxd90045.f304` behavior.
- **Verified live packaged-input flows:**
  - `2a` Playback: **PASS** (`ZMA1` raw-ECS decode `op=0x1100`, 2D sub-rect fill `op=0x1300`, `VPH` non-zero `skip` UYVY, `0xF30A1000` 2-ch VFX AIF, `GP-DMAC1` LLI Tile 1; `verify_playback` `MAE = 4.71 <= 12`).
  - `2b` `Setup5 -> Format`: **PASS** on 4 GiB FAT32 SDHC (wipes sentinel, writes 9 Sony DB files readable via `export_sd_tree`).
- **Remaining WIP boundaries:**
  - `2c` still capture: reaches `CapStart -> CapsNW -> SpinalReflex ON`, still open on `IMG:Release ofmt0Block` / `P2SWaitTransComp` / `DrvSGC0`.
  - `2d` movie recording: opt-in `cxd90045-imola` (`0xF4000000` GIC INTID 58 + `0xF3850000`, `movie-codec-hle=on`) fires `boot_done` IRQ 58 and retires `trigger boot command error` + `proc_vsync error`; no `.MP4`/`.MTS` clip written yet.
- **Review hardening:** Validated LLI bounds in `aif_copy_dram_to_dram` / `aif_complete_mask`, added `.impl` 4-byte access alignment and `unrealize` timer cleanup to `cxd90045-imola`, guarded `sa_jpeg_decode` `full_jpeg` on `ecs_off == 0` + `0xFF` fill-byte SOF0 scan + `sa_jpeg_fill` `ext_w0` mask, registered `qemu_register_reset` for all new `g_new0` opt-in devices in `sony_a6400.c`, added RAM0+RAM1 bounds and reject-without-IRQ to `fe_dmac_write`, fixed `fopd_write` W1C order, replaced `stderr` spam with `qemu_log_mask(LOG_UNIMP, ...)`, and fixed/expanded `tests/test_qemu_clkrst_pmic_uhs_hdmi.py` (3-message CAIF `S2REQ` drain + IMOLA qtest).
