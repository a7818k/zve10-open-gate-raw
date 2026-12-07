# E0794 — Custom OS UI: handshake contract, console stall, SIGUSR1 race, SRAM plane window, and a green same-build gate

Date: 2026-11-29
Scope: `custom_os/` (nested Git repo) and `emulators/qemu-a6400/qemu-overlay/`
Plan: [custom-os-liveview-ui-finalize.md](../plans/custom-os-liveview-ui-finalize.md)

## 1. Question

The plan's W1 handshake contradicted its measured root cause 6, a fresh QEMU rerun no longer
reproduced the plan's Phase A PASS, and `vphreg` reported `ch51 addr=fe16a400` while the model log
reported `ch51 base=0x14e90000/0x14fbc000`. This record fixes the contract drift, the UI startup
defects the reruns exposed, and the live-view pixel failure, and records a green Phase A + Phase B
pair on one build identity.

## 2. Inputs and identities

| Item | Value |
| --- | --- |
| Build | `artifacts/tests/custom-os-build-69` (Werror clean, GLIBC ≤ 2.11, no VFP/NEON) |
| `hybrid_gui` | `6d4689d5709e68c58f812d9a2dd3426401e379fab4c32a5e657ec7a436ab13d9` |
| `imlaunch` | `2b1b84c0aa49243e196a70a93c5b6bc51c47ee6000914814040418afe0b6f72f` |
| `tcp_debugd` / `vphreg` | `a6363194…` / `41354e61…` |
| `mwftap.so` / `dwftap.so` | `43f33830…` / `849d12cd…` |
| Full initrd | `custom_os/build/hybrid/custom-full-initrd.ext2.gz`, 1,082,132 B, `sha256=87ec50352c853fc55fc6912f669f61e21a3e274a7d99ec21ed186b9c73ea7a51` |
| Kernel | `artifacts/custom-kernel-ramboot-v1/custom-Image`, `33803be1…26b8` |
| QEMU | pinned `sony-a6400-qemu-11.1.3` checkout `005c61c`, overlay from `emulators/qemu-a6400/qemu-overlay`, rebuilt (diagnostic log caps only) |
| Phase A receipt | `artifacts/tests/qemu-custom-kernel-verify-20261129-h` (PASS, 61.7 s) |
| Phase B receipt | `artifacts/tests/qemu-ramboot-custom-full-20261129-a/custom_kernel_full` (OK) |
| Probe receipts | `artifacts/tests/probe-vph-liveview-1..4` |

Full hash list: `artifacts/tests/custom-os-build-69/sha256.txt`.

## 3. Changes

1. **W1 made single-valued.** `imlaunch.c` publishes `cam_ready` once, at the display-ready point
   after LIRO/act/dmmrule, and reports the replay/VDF outcome separately in `IML replay_status`.
   The dead "publish only when clean" branch is removed; replay/VDF stay independent gate items.
   `ui_bridge_shm.h`, `hybrid_gui.c`, `gate_checks.py` and the plan now state that contract.
2. **Non-blocking console.** With the early handshake the UI starts while the replay floods the
   serial console. `hybrid_gui`'s blocking `printf("[HYBRID_GUI_READY] …")` stalled the render loop.
   `stdout` is now `O_NONBLOCK` and the ready marker is written through the already non-blocking
   kmsg pipe first.
3. **SIGUSR1 race.** The kicker child signals the parent on every ch53 arm edge, but the parent
   installed its `SIGUSR1` handler only after the OSD/VPH setup. An early arm therefore terminated
   the parent with the default action between `fork()` and `signal(SIGUSR1, …)` (receipt `…-f`:
   `[HYBRID_SH] bridge_main`, `cam_ready=1`, OSD map and VPH line printed, no
   `[HYBRID_GUI_READY]`, OSD buffers all zero). The handlers are now installed before any fork.
4. **SRAM window regression.** `CXD90045_SRAM_SIZE` was `1 MiB` in the repository overlay, so the
   second live-view Y8 plane at `0xFE16A400` (`+0xA0480`) fell outside the mapped window: its DMA
   writes went to unassigned memory and the VPH composed zeros. E0712 had measured and fixed this
   (0x220000); the value regressed in the overlay. It is now `0x220000`, with the two plane addresses
   in the machine map and the define comment.
5. **Layout paths / runner fallback.** The 2026-11-28 reorganisation left `build_full_initrd.py`,
   `run_qemu_custom_kernel_verify.py`, `run_handover_test.py` and `build_ramboot.py` on `qemu-a6400/`;
   they now resolve `emulators/qemu-a6400` with a legacy fallback. `stage_custom_full` also accepts
   the WSL `ramboot.ko` name when `RAMBOOT.KO` is absent.
6. **Gate sampling.** `gate_checks.ui_item` samples the panel with a bounded retry (60 s) until a
   frame carries both the live-view bars and the opaque UI chip. `png_roi` itself is unchanged.
7. **New probe.** `custom_os/hybrid/probe_vph_liveview.py` boots the same fixture and records, per
   sample, `vphreg` ch51/ch53/en144/0x140, a QMP screendump with its ROI, and the first 8 KiB of
   `0xFE060000`, `0xFE16A400` and `0x14E90000`.
8. **Unit tests.** `tests/test_gate_checks.py` gains `CamReadyTests`; `tests.test_gate_checks`
   passes 11/11.

## 4. Measurements

### 4.1 The ch51 / model discrepancy, resolved

The probe shows one timeline (guest virtual time; `[AIF-LV]` logs every destination change):

- until ≈9.8 s the AIF live-view writer fills `0x14E90000`/`0x14FBC000` and the VPH ch51 reads the
  same pair — bars visible;
- from ≈9.8 s the guest moves the live-view planes into the SRAM window and both the AIF channel
  and VPH ch51 alternate `0xFE060000`/`0xFE16A400` each frame.

Probe `probe-vph-liveview-3` (old 1 MiB window) read the planes back while the game was running:

```
13.7s ch51=fe16a400 roi_ok=False contrast=0   planes fe06=7296 fe16a=0    14e9=7296
16.0s ch51=fe060000 roi_ok=True  contrast=88  planes fe06=7296 fe16a=0    14e9=7296
```

`fe16a400` is zero because it is outside the 1 MiB region: unassigned-memory writes are accepted
and discarded, and the VPH reads zeros. The model log's `ch51 base=0x14e…` lines were the earlier
DRAM stage, not a second register instance; the guest does re-point ch51 into the SRAM window.

After setting `CXD90045_SRAM_SIZE = 0x220000`, probe `probe-vph-liveview-4`:

```
13.6s ch51=fe16a400 roi_ok=True  contrast=88  planes fe06=7296 fe16a=7296 14e9=7296
20.3s ch51=fe16a400 roi_ok=True  contrast=88  planes fe06=7296 fe16a=7296 14e9=7296
22.6s ch51=fe060000 roi_ok=True  contrast=88  planes fe06=7296 fe16a=7296 14e9=7296
```

Both planes carry bars and the ROI passes on either one.

### 4.2 Phase A — PASS

`python3 custom_os/hybrid/run_qemu_custom_kernel_verify.py --build-dir
artifacts/tests/custom-os-build-69 --out artifacts/tests/qemu-custom-kernel-verify-20261129-h`

`verdict PASS`, 61.7 s, all eight items `true`:

| Item | Evidence |
| --- | --- |
| `liro_load` | `insert_rc 0`, `adr=0x35c6000 fn=/system/av-cam.bin load=1 debug=0` |
| `dmmrule5` | `0` |
| `replay` | 168 commands, 0 problems |
| `vdf_unmute` | `setYUVMute=0 setPanelOut=0` |
| `cam_ready` | `IML cam_ready 1` |
| `vph` | `en144=01000233`, `0x140=10000000`, `ch51 addr=fe16a400` (both bases seen), `ch53 addr=23a80000` |
| `ui` | `hybrid_gui_ready=true`, 3 key events, `frame_changed`, bars `168,168,143,143,105,105,80,80`, contrast 88, accent 1183 px, OSD `alpha_f_words=11410`, HDMI negative control rejected |
| `f30a_fill` | zero fill executed, 0 refused |

A second run with the final model logging (`…-20261129-g`) also returned PASS.

### 4.3 Phase B — OK on the same initrd

`python3 custom_os/ramboot/run_handover_test.py --build artifacts/tests/ramboot-build-11 --out
artifacts/tests/qemu-ramboot-custom-full-20261129-a --case custom_kernel_full --boot-wait 30`

`verdict OK`, `hybrid_ready=true`, guard `NONE`, all gate items true including `ui` and `vph`.
`custom-full-payload.json` records the same `RBKERN.IMG 33803be1…` and `RBINITRD.IMG
87ec5035…` (1,082,132 B) as Phase A, i.e. one build identity for both gates.

### 4.4 Unit suite

`artifacts/tests/unittest-ui-20261129c/log.txt`: **3,176 tests, 3 failures, 0 errors, 182 skipped**.
The three failures are the known local/environmental ones: the camera-daemon `a6400-lived` pin
size/hash, the untracked `Sony-PMCA-RE` checkout, and `test_a6400_open_gate`'s `LIRO` magic check
against the pinned camera build (`artifacts/hardware/av-cam-camera-original.bin` still matches
`dd8f8d0c…`, 16,803,048 B). `tests.test_gate_checks` passes 11/11.

### 4.5 Camera (ILCE-6400, stock OS over USB, RAM only)

The camera enumerated for the first time in this workstream (`ping` → `PONG … pid=703`), so the
plan's manual step was executed with read-only/preflight receipts and the two declared probes:

| Step | Receipt |
| --- | --- |
| Stock state | `ping` PONG; `/proc/uptime 505.93`; boot_id `415b607b-…`; stock `vphreg` `0x140=30000000 en144=01000232 ch51 addr=1f7c1180 lb=0x7c0 lines=0x21b ch53 addr=23b16000` |
| `hybrid_gui --flash-only` (stock OS, `/dev/stream`) | `[HYBRID_SH] flash-only stream kicks=120` in the klog ring at `573.969`, uptime `586.33 → 589.53` |
| Handover | `artifacts/tests/camera-fullos-ui-10/result.json`: dryrun clean, then `[RAMBOOT] start: dryrun=0 … deadman=90s`, `RBKERN 33803be1…`, `RBINITRD 87ec5035…` (both FNV-verified) |
| Custom OS | klog ring: `[CUSTOM_OS_SH] IML cam_ready 1` (612.54), `hybrid_gui … --stream --vph-kick` (612.94), `[HYBRID_GUI_READY]` (613.13), `first_frame_us=462875` (613.74), `[HYBRID_VPH] ch53 ctrl=… addr=23a80000 0x144=01000233 0x140=30000000 yuv_live=1` every 5 s with `arm_signals=492…7869` and `repairs=0` |
| `arch_phys_to_cache` | the known av-cam oops at `611.09` (E0717) still appears, but it did **not** stop the UI or the machine this time; the UI ran until the deadman |
| Return | `WARMBOOT`; new boot_id `d5719d66-…`, uptime 57.81, `/tmp_bt` only stock entries, `ping` PONG |

`artifacts/tests/camera-fullos-ui-10/klog-ring-custom.txt` is the 52,795-byte CRC-checked ring
(`boots=3`). Panel **visibility** (the ~2 s magenta flash and the animated UI over LiveView) is an
operator observation: this run was not visually observed by the agent, so the plan's manual
visibility row stays an observation to be confirmed by the operator, not a host claim.

## 5. Why this is not a weakened gate

`png_roi` still requires the eight-bar contrast, four levels and the opaque Sony-orange chip in the
same frame, and the HDMI-head negative control still has to be rejected. The retry only waits for a
frame in which both layers are composed, and the SRAM fix makes the guest's own `ch51` plane
readable instead of aliasing it to zeros.

## 6. Reproduce

```bash
bash custom_os/launcher/build_wsl.sh artifacts/tests/custom-os-build-69
python3 custom_os/hybrid/build_full_initrd.py --build-dir artifacts/tests/custom-os-build-69
python3 custom_os/hybrid/probe_vph_liveview.py --out artifacts/tests/probe-vph-liveview-4 --seconds 30
python3 custom_os/hybrid/run_qemu_custom_kernel_verify.py \
    --build-dir artifacts/tests/custom-os-build-69 \
    --out artifacts/tests/qemu-custom-kernel-verify-20261129-h
python3 custom_os/ramboot/run_handover_test.py --build artifacts/tests/ramboot-build-11 \
    --out artifacts/tests/qemu-ramboot-custom-full-20261129-a --case custom_kernel_full --boot-wait 30
```

The rebuilt QEMU needs the overlay's full `hw/arm/meson.build` file list; the local checkout's copy
lagged and `scratch/patch_qemu_meson.py` copies the list from
`emulators/qemu-a6400/patches/qemu-v11.1.3-sony-a6400.patch` before `ninja qemu-system-arm`.

## 7. Next boundary

Only the operator's visual confirmation remains: the magenta flash at `~573.9 s` and the animated
UI between `~613 s` and the deadman at `696 s` on the panel. The host-side receipts prove the UI
process, the panel registers and the return; whether the panel was visibly composed is an
observation the operator must record (`artifacts/tests/camera-fullos-ui-10/panel-observation.txt`).
