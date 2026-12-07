# E0812 — `nolan2628/ZVE10-Plugin` (`44d74f5b`): offline cross-body verification across `ILCE-ZV-E10` 2.03, `ILCE-6400` 2.00, and `ILCE-6400A` 1.01

Date: 2026-12-01. **Offline only.** Static binary, ELF symbol/ABI, and literal-pool verification against unpacked local firmware dumps of `ILCE-ZV-E10` (`2.03`), `ILCE-6400` (`2.00`), and `ILCE-6400A` (`1.01`). **No camera, USB device, physical SD card, service mode (`camtool` / Senser / Jiritsu), or `/dev/mem` access was involved; nothing in this record was run on hardware.** Upstream source `nolan2628/ZVE10-Plugin` is licensed under `GPL-3.0` (pinned commit `44d74f5b82184b7c4cb60d2d9e1e9399e49f7114`); no upstream code was cloned or executed.

Labels: `[C]` confirmed by local binary/ELF inspection and `report.json`, `[L]` upstream lead not yet locally re-derived on `ILCE-6400`/`ILCE-6400A`, `[I]` inference.

## 0. Short answer

- `[C]` **VPH 11-bit LCD calibration MMIO (`0xF3445300` / `0xF3445400`) is shared across all three `CXD90045` bodies.** `av-cam.bin` (`VMA_BASE = 0x635C6000`) on `zve10_203`, `a6400_200`, and `a6400a_101` contains the exact same literal counts: **54** occurrences of `0xF3445300` (3x3 CCM, stride `0x10`) and **3** occurrences of `0xF3445400` (3x33 1D LUT, stride `0x38`), plus the same 8 `0xF3445xxx` base literals (`0xF3445000`, `0xF3445100`, `0xF3445200`, `0xF3445218`, `0xF3445300`, `0xF3445400`, `0xF3445500`, `0xF3445600`). `[L]` Upstream `zvp_color_cal.h` ZV-E10 `.data`/PA slot addresses (`0x0441FD54`, `0x0441BB68`, `0x044C0EEC`, `0x044BE732`), 16-pair `.data` source-template persistence, and `[R, G, B]` channel ordering are ZV-E10-specific until re-derived on `ILCE-6400`.
- `[C]` **`av-cam.bin` LIRO / DFE / `CamCore` vtable slots & strings:** All **20/20** ZV-E10 `zvp_craw_shm.h` `.data`/vtable slot pointers match `zve10_203` (`av-cam.bin` end `0x646430AC`). All 8 class/module strings (`SplitEEController`, `EEController`, `SplitCapController`, `Sequence_Movie.cpp`, `RdcW0`, `RdcW1`, `CamAif`, `hsMovieRec`) exist in `a6400_200` (`end 0x645ACE98`) and `a6400a_101` (`end 0x645D106C`) at build-specific VMAs.
- `[C]` **`libObj.so` OSD RGBA4444 overlay & `viewUnified*.so`:** `GEN_CacheInsImg::GEN_CacheInsImg()` (`144 B`, contains `04f5ae76` = `add.w r6, r4, #0x15c`), `ux::core::GraphicsImage::sys_getInternalObject(void*)` (`52 B`, contains `a069` = `ldr r0, [r4, #0x18]`), and `ux::wgtsys::WidgetBase::onAnimate()` (`6 B`, `80b500af80bd`) are present with identical sizes and internal struct-offset encodings across all three bodies, at body-specific symbol addresses. `PAS_MenuListTab` and `PAS_MenuListPopup` reside in `viewUnified2.so` on `a6400_200` and `a6400a_101` (whereas `zve10_203` spans `viewUnified2.so`, `viewUnified3.so`, and `viewUnified4.so`).
- `[C]` **5 GHz Wi-Fi gate is ZV-E10-specific (`libNetService.so` / `CautionConfig.so`):** `zve10_203` `libNetService.so` exports `isValidWifi5GHz` at `0x00065AB9` (`68 B`, prefix `90b595b00e4900af`) and `CautionConfig.so` holds `0x20` at `0x00D778E4`. Both `a6400_200` and `a6400a_101` `libNetService.so` have **0** `wifi5g`/`5ghz`/`isvalidwifi` symbols (negative parity).
- `[C]` **`share/avsystemsound/*.bin` 32-byte block format:** 100% of `.bin` files across all three bodies are non-empty multiples of `32 B` (`36/36` on `zve10_203`, `29/29` on `a6400_200`, `29/29` on `a6400a_101`). `Dslr_Emnt_10FPS_Kasha.bin` is byte-identical between `a6400_200` and `a6400a_101` (`49b002a4...`).
- `[C]` **`im.elf` ARM EABI5 soft-float ABI:** All three `im.elf` binaries use `EM_ARM`, `e_flags = 0x05000002` (`EABI5`, `EF_ARM_ABI_FLOAT_HARD` clear), and `GLIBC_2.4` / `GCC_3.5` (plus `OPENSSL_3.0.0` on `zve10_203` and `a6400a_101`).

## 1. Inputs, tools, and receipt

- **Upstream source:** `https://github.com/nolan2628/ZVE10-Plugin` at commit `44d74f5b82184b7c4cb60d2d9e1e9399e49f7114` (`2026-11-30`, `GPL-3.0`).
- **Verification tool:** `tools/research/verify_zve10_plugin_contracts.py` (clean-room stdlib + `pyelftools`).
- **Unit tests:** `tests/test_verify_zve10_plugin_contracts.py` (`5/5 PASS`).
- **Command:**
  ```powershell
  .\venv\Scripts\python.exe -m tools.research.verify_zve10_plugin_contracts --out artifacts/analysis/e0810-zve10-plugin-contracts/report.json
  ```
- **Receipt:** `artifacts/analysis/e0810-zve10-plugin-contracts/report.json` (`all_checks_passed=True, failures=0`).

### Verified local binary identities

| Body | File | Size (B) | SHA-256 |
| --- | --- | ---: | --- |
| `zve10_203` | `av-cam.bin` | 17,289,388 | `bc6cba98c1ce5ef9c7692b9701ed855c25958d285a646ef90dc3fdf398f5c4fa` |
| `zve10_203` | `libObj.so` | 21,305,528 | `cfdc59b94fa56116e9d99154ca03a2c1aaf6039dd272679b78b0b76e21c722ac` |
| `zve10_203` | `libNetService.so` | 674,776 | `da6f6d6900b0f47d05940f0cc29e1b6d0c9d3085c619eb40edcae5c7c95a4d72` |
| `zve10_203` | `CautionConfig.so` | 17,694,160 | `5ad8746a229da259fe00b297e8f897d682f7ae9a13393025b3d1c95a808e68d7` |
| `zve10_203` | `im.elf` | 23,240 | `3fd399b62b468c0302b370362378a3719df6b7d68ff9f6e1c09312a84beeabbf` |
| `a6400_200` | `av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `a6400_200` | `libObj.so` | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| `a6400_200` | `libNetService.so` | 682,040 | `1557bfa2c3e205e33089a4114001a5e32c55b6a2327656c0b11872e71bbd3d09` |
| `a6400_200` | `CautionConfig.so` | 12,070,800 | `bfd1bd7bad0ab3478b894da5dbb51c15464b1bedc4201240ccb61cd743150ef7` |
| `a6400_200` | `im.elf` | 21,868 | `866729eb0bc1e6f5aba04d8bf8e45491985afe89a078ccb106a1ce2476865225` |
| `a6400a_101` | `av-cam.bin` | 16,822,380 | `3029a174b393fee9b2624d27737c20bc60e71cbbb33736b2a9363b57184ee03d` |
| `a6400a_101` | `libObj.so` | 20,732,776 | `bf8dd162cdd50ffb0cf0cf9e66eacfd75aa3149e5f15176352231f6721666887` |
| `a6400a_101` | `libNetService.so` | 682,424 | `a4558fc52fbbff36ca557f6a5a11b041664ed844183958f01bb0f8b2caf35447` |
| `a6400a_101` | `CautionConfig.so` | 12,070,832 | `5ff622c8a30595fe88195d3e492643ceeb5ad2da68e556076eed593851a4d3e9` |
| `a6400a_101` | `im.elf` | 23,240 | `de26c4b208d9d4524a0d0e76474b626ddd5902a868c2b271d19ec1c7caffdbe5` |

## 2. VPH 11-bit LCD calibration (`0xF3445300` / `0xF3445400`)

`[C]` Literal-pool scan of `av-cam.bin` (`0x635C6000`) confirms identical VPH register cluster references across all three bodies:

| Body | `0xF3445300` count / first VMA / stride | `0xF3445400` VMAs | Distinct `0xF3445xxx` literals |
| --- | --- | --- | --- |
| `zve10_203` | `54` / `0x63A5AA70` / `0x10` | `0x63A5AE20`, `0x63A5AE58`, `0x63A5AE90` | `0xF3445000`, `0xF3445100`, `0xF3445200`, `0xF3445218`, `0xF3445300`, `0xF3445400`, `0xF3445500`, `0xF3445600`, `0xF34458E1` |
| `a6400_200` | `54` / `0x63A27374` / `0x10` | `0x63A27724`, `0x63A2775C`, `0x63A27794` | `0xF3445000`, `0xF3445100`, `0xF3445200`, `0xF3445218`, `0xF3445300`, `0xF3445400`, `0xF3445500`, `0xF3445600` |
| `a6400a_101` | `54` / `0x63A38620` / `0x10` | `0x63A389D0`, `0x63A38A08`, `0x63A38A40` | `0xF3445000`, `0xF3445100`, `0xF3445200`, `0xF3445218`, `0xF3445300`, `0xF3445400`, `0xF3445500`, `0xF3445600` |

`[L]` Upstream `include/zvp_color_cal.h` describes `0xF3445300` as a 3x3 `Q2.9` (`0x200 = 1.0`) color matrix and `0xF3445400` as a 3x33 11-bit (`max = 2047`) RGB 1D LUT (`PanelOut`, LCD-only), with `[R, G, B]` channel ordering and 16-pair `.data` source templates + dirty flag (`0x0441BB68` / `0x0441BB6C` on ZV-E10) surviving playback and half-press AF. Local `.data` slot addresses and register-level behavior on `ILCE-6400` remain to be derived from `0x63A27374` / `0x63A27724`.

## 3. `av-cam.bin` LIRO / DFE / `CamCore` vtables & strings

- `[C]` On `zve10_203`, all 20 `.data`/vtable pointers in `include/zvp_craw_shm.h` (`CAMRDC_CFG`, `RDCW0_S7`, `CAMAIF_S4`, `IFMT_S4`, `IFMT_S10`, `SEQ_MOVIE`, `G_AIF_MGR`, `DFE_RDC_S10`, `DFE_RDC_CFG`, `DFE_MAIN`, `STATE_HDL`, `DFE_RDCW0`, `RDCW1_S7`, `RDCW1_S8`, `SPL_EE_S2`, `EE_S2`, `SPL_EE_S17`, `EE_S17`, `SPL_EE_S22`, `SPL_CAP_S23`) match `av-cam.bin` (`20/20`).
- `[C]` Image end VMAs (`0x635C6000 + len`): `0x646430AC` (`zve10_203`), `0x645ACE98` (`a6400_200`), `0x645D106C` (`a6400a_101`).
- `[C]` Key pipeline strings appear in all three images at build-specific VMAs:

| String | `zve10_203` | `a6400_200` | `a6400a_101` |
| --- | --- | --- | --- |
| `SplitEEController` | `0x63F5C6CE` | `0x63EE96C5` | `0x63F036EC` |
| `EEController` | `0x63F5C6D3` | `0x63EE96CA` | `0x63F036F1` |
| `SplitCapController` | `0x63F5DF3D` | `0x63EEAED8` | `0x63F04EFF` |
| `Sequence_Movie.cpp` | `0x63F8BB94` | `0x63F163AC` | `0x63F30483` |
| `RdcW0` | `0x63F5E199` | `0x63EEB113` | `0x63F0513A` |
| `RdcW1` | `0x63F5E1B1` | `0x63EEB12B` | `0x63F05152` |
| `CamAif` | `0x63F5E0B4` | `0x63EEB02E` | `0x63F05055` |
| `hsMovieRec` | `0x63F15112` | `0x63EA1C63` | `0x63EBB986` |

## 4. `libObj.so` OSD RGBA4444 overlay & `viewUnified*.so`

`[C]` All three `libObj.so` binaries share identical symbol sizes and Thumb-2 struct-offset encodings (`04f5ae76` = `add.w r6, r4, #0x15c` in `GEN_CacheInsImg::GEN_CacheInsImg()`, `a069` = `ldr r0, [r4, #0x18]` in `GraphicsImage::sys_getInternalObject(void*)`, and `80b500af80bd` in `WidgetBase::onAnimate()`), while symbol VMAs differ per body:

| Symbol | `zve10_203` | `a6400_200` | `a6400a_101` | Size |
| --- | --- | --- | --- | ---: |
| `_ZN15GEN_CacheInsImgC1Ev` | `0x001527DD` | `0x00403BB5` | `0x001435FD` | 144 B |
| `_ZN15GEN_CacheInsImg5resetEv` | `0x0015286D` | `0x00403C45` | `0x0014368D` | 82 B |
| `_ZN2ux4core13GraphicsImage21sys_getInternalObjectEPv` | `0x0064114D` | `0x006422E1` | `0x00602291` | 52 B |
| `_ZN2ux6wgtsys10WidgetBase9onAnimateEv` | `0x0062C8AB` | `0x0060666B` | `0x005ED743` | 6 B |

`[C]` Menu UI string scan across `nflasha15_unpacked/lib/*[Vv]iew*.so`:
- `zve10_203`: `viewUnified2.so` (`Tab`+`Popup`), `viewUnified3.so` (`Popup`), `viewUnified4.so` (`Tab`+`Popup`).
- `a6400_200` and `a6400a_101`: `viewUnified2.so` only (`PAS_MenuListTab` + `PAS_MenuListPopup`).

## 5. 5 GHz Wi-Fi gate (`libNetService.so` / `CautionConfig.so`)

- `[C]` `zve10_203` `libNetService.so` exports `isValidWifi5GHz` at `0x00065AB9` (`68 B`, prefix `90b595b00e4900af`) and `CautionConfig.so` holds `0x20` at `0x00D778E4`.
- `[C]` Neither `a6400_200` nor `a6400a_101` `libNetService.so` exports any symbol matching `wifi5g|5ghz|isvalidwifi`. ZV-E10 `libbackup.so` IDs (`0x013E003A`, `0x013E0061`, `0x00A5000B`, `0x00A5000C`, `0x01071C54`) are unverified on `ILCE-6400`.

## 6. `avsystemsound` 32-byte block format & `im.elf` ABI

- `[C]` All `share/avsystemsound/*.bin` files are non-empty multiples of `32 B`: `36/36` (`zve10_203`), `29/29` (`a6400_200`), `29/29` (`a6400a_101`). `Dslr_Emnt_10FPS_Kasha.bin` is identical on `a6400_200` and `a6400a_101` (`49b002a481b790e20eb41e4da8aee112831effb2651d5f23b950a7e6ddbcc6b5`) and differs on `zve10_203` (`957ae8939f66bff6fdc1810cf854dbed51306d34cf6c8838e944bb5ed78be3fd`).
- `[C]` `im.elf` ABI across all three bodies: `ET_EXEC`, `EM_ARM`, `e_flags = 0x05000002` (`EABI5`, `EF_ARM_ABI_FLOAT_HARD` clear), `version_needs` = `['GCC_3.5', 'GLIBC_2.4']` (`a6400_200`) and `['GCC_3.5', 'GLIBC_2.4', 'OPENSSL_3.0.0']` (`zve10_203`, `a6400a_101`).

## 7. Safety & transfer boundaries

- **PrFILE2 drive-letter reversal:** `ZVE10-Plugin` (`include/zvp_abi.h`) treats `A:` as internal virtual INFO/LICENSE and `B:` as the physical SD card. On `ILCE-6400` (`E0222`), **`A:/dev/mmca` is SD** and **`B:/dev/nflasha23` is internal flash (excluded)**. Never transfer ZV-E10 `B:` paths to `ILCE-6400`.
- **Excluded procedures:** USB `camtool`/Jiritsu staging, `/setting/mode/dmode` (`3p`) / `/setting/mode/preload`, `/setting/kemco.txt` (`warm.mode=0`), `zvc_fl4.ko` loading, `/dev/mem` writes, and on-camera LIRO code injection remain excluded from local camera authorization.
- **License boundary:** `nolan2628/ZVE10-Plugin` is `GPL-3.0`; clean-room verification and documentation only.

## 8. Next boundaries

1. Disassemble `ILCE-6400` `av-cam.bin` around `0x63A27374` (`0xF3445300`) and `0x63A27724` (`0xF3445400`) to map the `ILCE-6400` `.data` VPH calibration slot/dirty-flag addresses and add VPH CCM/1D-LUT register observability to `qemu-a6400`.
2. Re-derive `ILCE-6400` `av-cam.bin` `.data`/vtable slots for `SplitEEController`, `EEController`, `CamRdc`, `DFECore::RdcW0`, and `CamCore::RdcW1` against `artifacts/analysis/avcam-map/avcam_map.sqlite`.
