# CXD90045 Mod & Research Opportunities (`ILCE-6400` / `ILCE-6400A`)

## 1. Purpose and Provenance

This guide directs future researchers and mod makers working on `CXD90045` bodies (`ILCE-6400` 2.00 and `ILCE-6400A` 1.01) by synthesizing:
- Cross-body binary verification in [E0812](evidence/0812-zve10-plugin-cxd90045-cross-body-contract-verification.md) (`tools/research/verify_zve10_plugin_contracts.py`, receipt `artifacts/analysis/e0810-zve10-plugin-contracts/report.json`).
- Upstream leads from [nolan2628/ZVE10-Plugin](https://github.com/nolan2628/ZVE10-Plugin) (pinned commit `44d74f5b82184b7c4cb60d2d9e1e9399e49f7114`, `GPL-3.0`), cataloged in [RELATED_REPOSITORIES.md](RELATED_REPOSITORIES.md).
- Existing local knowledge-map areas: [imaging-pipeline](map/imaging-pipeline.md), [menu-touch-ui](map/menu-touch-ui.md), [l3-userspace](map/l3-userspace.md), [wifi-and-remote](map/wifi-and-remote.md), [platform-multidevice](map/platform-multidevice.md), and [mods](map/mods.md).

All recommendations below are **offline-first**: prototype and verify in Unicorn / QEMU (`sony-a6400`) against identity-matched binaries before any authorized physical test.

---

## 2. Safety, License, and Transfer Guardrails

1. **Clean-room implementation (`GPL-3.0` boundary):** Upstream `nolan2628/ZVE10-Plugin` is `GPL-3.0`. Do not copy upstream source code into non-GPL files; re-implement contracts independently from verified local disassembly and documented register/ABI specs.
2. **PrFILE2 drive-letter reversal (`H02` / `E0222`):** `ZVE10-Plugin` targets `B:` as the physical SD card. On `ILCE-6400`, **`A:/dev/mmca` is SD** and **`B:/dev/nflasha23` is excluded internal flash**. Never transfer `B:` SD paths from ZV-E10 to `ILCE-6400`.
3. **Excluded write-path procedures:** Do not use USB `camtool`/Jiritsu staging, `/setting/mode/dmode=3p`, `/setting/mode/preload`, `/setting/kemco.txt` (`warm.mode=0`), `zvc_fl4.ko` loading, `/dev/mem` writes, or on-camera LIRO code injection on physical hardware without explicit scope.
4. **Per-body address verification:** Even where `ILCE-ZV-E10` (`2.03`), `ILCE-6400` (`2.00`), and `ILCE-6400A` (`1.01`) share `CXD90045` hardware blocks and `av-cam.bin` load base (`0x635C6000`), every symbol VMA, `.data` slot, and vtable pointer differs per firmware build (`E0812`).

---

## 3. Improvements to Existing Mods (`mods/`)

### 3.1 `mods/menu_touch_full` — Fn 2x6 Grid, Playback Gestures & 180-Degree Flip
- **What to add:** Extend touch coverage beyond main `MENU` tabs/rows/popups to the **Fn 2x6 quick grid** and **Playback gestures** (left/right swipe navigation, double-tap zoom, drag panning while zoomed), plus automatic 180-degree coordinate inversion when the rear LCD is flipped forward.
- **Local `E0812` (`menu-touch-ui:C16`) finding:** On `ILCE-6400 2.00` and `ILCE-6400A 1.01`, `PAS_MenuListTab` and `PAS_MenuListPopup` reside solely in `viewUnified2.so` (unlike `ZV-E10 2.03`, which spans `viewUnified2.so`, `viewUnified3.so`, and `viewUnified4.so`). Keep gesture classification in pure host-testable C.

### 3.2 `mods/rcraw_enable_test`, `mods/rcraw_w2_probe`, `mods/open_gate` — `av-cam.bin` W0/RdcW1 Telemetry
- **What to add:** Build non-invasive QEMU RAM spy/telemetry hooks for `Sequence_Movie`, `CamRdc::cfg`, `DFECore::RdcW0`, `CamCore::RdcW1`, `CamAif::Enable/Disable`, and `SplitEEController` before mutating pipeline state.
- **Local `E0812` (`imaging-pipeline:C0812-2`) finding:** All 8 key class/module strings (`SplitEEController`, `EEController`, `SplitCapController`, `Sequence_Movie.cpp`, `RdcW0`, `RdcW1`, `CamAif`, `hsMovieRec`) are present in `ILCE-6400 2.00` (`0x63EA1C63..0x63F163AC`) and `ILCE-6400A 1.01` (`0x63EBB986..0x63F30483`) and can be traced directly in `artifacts/analysis/avcam-map/avcam_map.sqlite`.

### 3.3 `mods/film_sims` & `mods/arri_isp` — SD Hot-Import & Live-View Mini-Widget
- **What to add:** Support hot-importing look/LUT bundles from SD (`A:/...`) without rebooting, plus a compact live-view quick-switch widget rendered via the verified `libObj.so` RGBA4444 overlay contract (`E0812` `menu-touch-ui:C16`).

### 3.4 `mods/mods_tab_look` & Mod Loader v2 (`mlv2`) — Soft-Float ABI Gate & Overlay Primitive
- **Build-time ABI gate (`E0812` `l3-userspace:C0812-2`):** Add an offline ELF check for all ARM `.so`/`.mod` outputs verifying `ET_DYN` / `EM_ARM` / `EABI5`, `EF_ARM_ABI_FLOAT_HARD` clear, `GLIBC <= 2.11.2` (`dlsym@GLIBC_2.4` version-script binding), and writable `.dynamic` `PT_LOAD` placement.
- **Shared RGBA4444 overlay primitive (`E0812` `menu-touch-ui:C16`):** `GEN_CacheInsImg::GEN_CacheInsImg()` (`144 B`, `add.w r6, r4, #0x15c`), `ux::core::GraphicsImage::sys_getInternalObject(void*)` (`52 B`, `ldr r0, [r4, #0x18]`), and `ux::wgtsys::WidgetBase::onAnimate()` (`6 B`, `80b500af80bd`) are verified across all three bodies and can power lightweight non-intrusive HUD widgets in `mlv2`.

### 3.5 `mods/wifisync` — Negative Transfer Boundary
- **Confirmed non-applicable lead (`E0812` `wifi-and-remote:C11`):** `ZV-E10 2.03` `libNetService.so` exports `isValidWifi5GHz` (`0x00065AB9`, `68 B`), whereas `ILCE-6400 2.00` and `ILCE-6400A 1.01` `libNetService.so` contain **zero** `wifi5g`/`5ghz`/`isvalidwifi` symbols. Do not attempt to port ZV-E10's stock 5 GHz menu unlock to `ILCE-6400`; keep the existing `mods/wifisync` custom AP/BCM4339 approach.

---

## 4. Prioritized New Mod Candidates

### P1. `RearLcdColorCal.mod` — 11-Bit LCD-Only Hardware Calibration (Highest Value)
- **Evidence base:** `E0812` (`imaging-pipeline:C0812`) proved `av-cam.bin` across `ZV-E10 2.03`, `ILCE-6400 2.00`, and `ILCE-6400A 1.01` references the exact same VPH display-calibration registers: **54** occurrences of `0xF3445300` (3x3 `Q2.9` CCM, stride `0x10`) and **3** occurrences of `0xF3445400` (3x33 11-bit 1D LUT), plus the same 8 base literals `0xF3445000..0xF3445600` and `0xF3445218`.
- **Behavior:** Modifies rear LCD (`PanelOut`) in RAM only without altering recorded JPG/RAW/video, HDMI output, or Backup Flash; supports 8-axis tuning (Temp, Tint, Sat, Contrast, Gamma, R/G/B gains) and presets (`D65`, `Apple P3`, `Outdoor Hi-Con`, `Low-Sat`), surviving playback and half-press AF via `.data` source-template patching.
- **Next offline step (Frontier `F04`):** Disassemble `ILCE-6400 2.00` `av-cam.bin` around `0x63A27374` (`0xF3445300`) and `0x63A27724` (`0xF3445400`) to extract `ILCE-6400` `.data` slot/dirty-flag addresses and add VPH CCM/LUT observability to `qemu-a6400`.

### P2. `AspectGuides.mod` — Non-Destructive Framing Masks & Rule-of-Thirds
- **Evidence base:** `E0812` (`menu-touch-ui:C16`) `libObj.so` RGBA4444 overlay contract (`GEN_CacheInsImg` / `GraphicsImage` `+0x18` / `WidgetBase::onAnimate`).
- **Behavior:** Pure user-space `im.elf` overlay drawing live-view framing masks (`2.39:1`, `2.35:1`, `16:9`, `4:3`, `1:1`, `9:16`) with adjustable opacity and rule-of-thirds lines. Requires zero `av-cam.bin` or kernel changes and pairs directly with `mods/open_gate`.

### P3. `CustomShutterSound.mod` — SD `.WAV` to Sony `24 kHz` `F0` Shutter Sound
- **Evidence base:** `E0812` (`l3-userspace:C0812`) confirmed `29/29` `share/avsystemsound/*.bin` files on `ILCE-6400 2.00` and `ILCE-6400A 1.01` are 32-byte aligned (`Dslr_Emnt_10FPS_Kasha.bin` is byte-identical across both, `49b002a4...`), and [E8502](evidence/8502-libobj-o2e-audio-factories.md) already decompiled `ObjSystemSound` and `ExecCmdStartSystemSound` in `libObj.so`.
- **Behavior:** Clean-room PCM `.WAV` resampler/encoder to Sony `24 kHz` `F0` 32-byte blocks (`31` samples/block) staged in `/tmp` from SD (`A:/...`), triggered per exposure in single and burst modes (natural companion to `mods/silent_shutter_unlock`).

### P4. `LiveColorPad.mod` — Floating 2D Color/Tone & WB Shift Touch Pad
- **Evidence base:** Combines `libObj.so` RGBA4444 overlay (`E0812` `menu-touch-ui:C16`), touch gesture handling (`mods/menu_touch_full`), and real-time ISP/WB composition (`mods/film_sims` / `mods/arri_isp`).
- **Behavior:** Draggable 2D pad toggled via long-press (`>= 500 ms`) on `Fn` or `C1` without disrupting short-press stock behavior.

### P5. `BayerW0Probe.mod` / `Craw2kTest.mod` — Experimental 2K cRAW / W0 Bayer RAW Routing
- **Evidence base:** `E0812` (`imaging-pipeline:C0812-2`) string locations in `ILCE-6400 2.00` and `ILCE-6400A 1.01` `av-cam.bin` (`RdcW0`, `RdcW1`, `CamAif`, `SplitEEController`, `Sequence_Movie.cpp`).
- **Behavior:** QEMU-first telemetry and experimental compressed Bayer RAW routing building on `mods/rcraw_w2_probe`.

---

## 5. Verified Starting Addresses (`ILCE-6400 2.00` & `ILCE-6400A 1.01`)

| Contract / Symbol | `ILCE-6400 2.00` | `ILCE-6400A 1.01` | Source |
| --- | --- | --- | --- |
| `av-cam.bin` SHA-256 / End VMA | `90d515cf...` / `0x645ACE98` | `3029a174...` / `0x645D106C` | `E0812` |
| `0xF3445300` first literal (54x, stride `0x10`) | `0x63A27374` | `0x63A38620` | `E0812` (`imaging-pipeline:C0812`) |
| `0xF3445400` literals (3x, stride `0x38`) | `0x63A27724..0x63A27794` | `0x63A389D0..0x63A38A40` | `E0812` (`imaging-pipeline:C0812`) |
| `SplitEEController` / `Sequence_Movie.cpp` | `0x63EE96C5` / `0x63F163AC` | `0x63F036EC` / `0x63F30483` | `E0812` (`imaging-pipeline:C0812-2`) |
| `RdcW0` / `RdcW1` / `CamAif` | `0x63EEB113` / `0x63EEB12B` / `0x63EEB02E` | `0x63F0513A` / `0x63F05152` / `0x63F05055` | `E0812` (`imaging-pipeline:C0812-2`) |
| `libObj.so` `GEN_CacheInsImg::GEN_CacheInsImg()` | `0x00403BB5` (`144 B`) | `0x001435FD` (`144 B`) | `E0812` (`menu-touch-ui:C16`) |
| `libObj.so` `GraphicsImage::sys_getInternalObject` | `0x006422E1` (`52 B`) | `0x00602291` (`52 B`) | `E0812` (`menu-touch-ui:C16`) |
| `libObj.so` `WidgetBase::onAnimate()` | `0x0060666B` (`6 B`) | `0x005ED743` (`6 B`) | `E0812` (`menu-touch-ui:C16`) |
| `PAS_MenuListTab` / `PAS_MenuListPopup` | `viewUnified2.so` only | `viewUnified2.so` only | `E0812` (`menu-touch-ui:C16`) |
| `isValidWifi5GHz` (`libNetService.so`) | Absent (0 matches) | Absent (0 matches) | `E0812` (`wifi-and-remote:C11`) |

### Re-Verification Commands

```powershell
.\venv\Scripts\python.exe -m tools.research.verify_zve10_plugin_contracts --out artifacts/analysis/e0810-zve10-plugin-contracts/report.json
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0xF3445300
.\venv\Scripts\python.exe -m tools.research.knowledge_map query E0812
```
