# Finalized plan — Full Custom OS with LiveView + animated UI on the ILCE-6400

Status: active implementation plan (2026-11-22). Follows E0685 and the last four camera runs.
2026-11-29: handshake contract, console stall, SIGUSR1 race, SRAM plane window and layout paths are
fixed; QEMU Phase A is PASS and Phase B OK on one build, and the camera flash/handover ran cleanly
(E0794). Only the operator's panel-visibility observation remains.

## Evidence base

| Claim | Receipt |
|---|---|
| `/dev` is the initrd's read-only static directory: `can't create /dev/kmsg: Read-only file system` for `custom_start.sh` lines 31/41/44 and 47 | `artifacts/tests/qemu-custom-kernel-verify-14/serial.log` |
| No printk at all for ~84 s after `LIRO … entry_main` until the deadman; the UI never reported | `artifacts/tests/camera-fullos-stream-kmsg-1/klog-ring.txt` |
| Hardware clears the AIF `ch53` start bit every frame, so the OSD must be re-armed at 60 Hz | `custom_os/docs/evidence/0648-ilce6400-panel-display-contract.md` §3 |
| `3200/2030`, `3200/204a`, `3200/2048`, `3200/2047` reprogram the OSD surface during the replay (the resulting `ch53` base is not recorded there) | `custom_os/launcher/replay-min5-nolens-v1.txt` |
| OSD A/B live at `0x23A80000` / `0x23B16000`; `im.elf` maps them through `/dev/stream`, and CPU copies into those mappings appeared on the panel | E0298, E0653 |
| `0x140 = 0x30000000` is normal display-pipeline status, not a mute: the stock OS reads exactly that while Sony's own UI is fully visible (`en144=01000232`, ch51 `14e90000`, ch53 `23a80000`) | stock-OS `vphreg` probe 2026-11-23 (camera, read-only) |
| `/dev/mem` without `O_SYNC` is Normal-cacheable, with `O_SYNC` it is non-cacheable | `docs/evidence/0647-…devmem-reboot-root-cause-and-policy.md` §2 |
| DRAM `/dev/mem` is FORBIDDEN on the camera without a per-address go-ahead; `/dev/stream` is the proven OSD path | `tools/devmem_policy.py`, E0647 policy table, E0074 |
| `hybrid_gui` page fault at `0x00367000` was a **read** past `bb`: `present()` scanned 4 pixels at a time with `i < W` while `W = 854`, so the last row read `bb[W*H]`, exactly `_end`/mapping end (`pc 0x195e0`, `ldr ip,[r3,#8]`, `r3 = bb + 479*3416 + 3408`) | `artifacts/tests/qemu-custom-kernel-verify-15/serial.log`, `artifacts/tests/hybrid-debug-1/` (addr2line, nm, disassembly) |

## Root causes

1. **No writable device nodes.** `/dev` is read-only in the custom boot, so `kmsg()` and the OSD
   opens silently fail; every `[HYBRID_*]` marker was lost.
2. **Race between `imlaunch` and `hybrid_gui` [I].** `hybrid_gui --bridge` starts 4–6 s in, while
   `imlaunch` is still replaying `2030`/`204a`/`2048`/`2047`, which reprogram the OSD surface. The
   replay file shows the commands but not the resulting `ch53` base; the takeover is an inference
   until a run logs the observed `ch53 addr`. The kicker logs it, and the handshake is fail-closed.
3. **Missing 60 Hz `ch53` re-arm in `--flash-only`.** The bridge path already kicks the start bit
   every millisecond, but it kicks whatever buffer `av-cam` last programmed, and `--flash-only` had
   no kicker at all. Both paths now program the descriptor and kick.
4. **OSD mapping and cacheability [I].** `/dev/stream` without `O_SYNC` may be Normal-cacheable;
   `O_SYNC` is requested on both devices. E0653 shows CPU copies into `im.elf`'s `/dev/stream`
   mappings reaching the panel, so `/dev/stream` is the camera path. DRAM `/dev/mem` stays off the
   camera (policy) and is used only inside QEMU, where no such policy applies.
5. **Row-scan over-read in `present()` [C].** The transparent-row scan stepped 4 pixels at a time
   with `i < W`; since `W = 854` the last iteration read `src[854]`/`src[855]`. On the final row that
   is one element past `bb`, which is the last `.bss` object and ends exactly at `_end`, so the read
   faults at `0x00367000`. Fixed by `i + 3 < W` plus a scalar tail loop; this is why Phase A died
   right after `[HYBRID_GUI_READY]` while its VPH registers were already correct.
6. **Replay duration is not stable on hardware [C].** Measured handshake times after the jump: ~10 s
   in one boot and ~192 s in another (QEMU: ~13 s); the 168-command replay blocks on event waits whose
   completion depends on av-cam's state. A wait-for-replay gate is therefore unusable on the camera:
   the first 50 s budget never fired the UI, and a 300 s deadman expired exactly at a 192 s handshake.
   `imlaunch` now publishes `cam_ready` right after LIRO/act/dmmrule (early) and the UI re-asserts
   `ch53` every millisecond while the replay runs; `IML replay done`/`replay_status` still report the
   replay outcome separately.
7. **`0x140=0x30000000` is not a mute [C].** A read-only stock-OS probe shows the same value while
   Sony's UI is visible, so the plan's "clear the mute bits" assumption is refuted; the gate records
   the value and only rejects the two top bits. The steady-magenta bridge probe (`--magenta`,
   `custom_os.magenta=1`) now decides whether `ch53` is composed at all once av-cam owns the panel.
8. **Early handshake + console flood stalls the UI [C].** Publishing `cam_ready` before the replay
   means `hybrid_gui` starts while `imlaunch` writes thousands of replay lines to the same serial
   console. A blocking `printf("[HYBRID_GUI_READY] …")` then stopped the render loop (measured:
   VPH line printed, no ready marker, no frame). `stdout` is now non-blocking and the ready marker
   is written to the non-blocking kmsg pipe first (E0794).
9. **Layout drift broke the plan's tools [C].** The 2026-11-28 move to `emulators/qemu-a6400` left
   `build_full_initrd.py` and both QEMU runners pointing at `qemu-a6400/`; they now resolve the new
   path with a legacy fallback (E0794).
10. **The 0xFE000000 window regressed to 1 MiB [C].** The guest programs two 0xA0480-byte Y8 planes
    at `0xFE060000`/`0xFE16A400`, but the repo overlay's `CXD90045_SRAM_SIZE` was back to `1 MiB`
    (E0712 had set `0x220000`). The second plane's DMA writes went to unassigned memory, so
    `ch51=fe16a400` composed zeros while `fe060000` showed bars. Restored to `0x220000`; probe
    receipts show both planes backed (`artifacts/tests/probe-vph-liveview-3` vs `-4`).
11. **SIGUSR1 handler installed after the kicker fork [C].** The kicker signals the parent on the
    first ch53 arm edge, which can arrive between `fork()` and `signal(SIGUSR1, …)`; the default
    action then kills `hybrid_gui` right after its VPH line (no `[HYBRID_GUI_READY]`, zero OSD
    buffers). Handlers are now installed before any fork.

## Work items (dependency chain W1 → W2 → W3)

### W1 — handshake flag (`custom_os/hybrid/ui_bridge_shm.h`, `custom_os/launcher/imlaunch.c`)

- Add `volatile uint32_t cam_ready;` after `cam_seq`; reset it in `ui_attach()`.
- Make `run_replay()` return its problem count and keep `run_vdf_unmute()`'s return value; both are
  reported in `IML replay_status problems=<n> vdf=<rc>`.
- Publish at the display-ready point, i.e. right after LIRO/act/dmmrule and **before** the replay:
  write `cam_ready = 1`, create `/tmp_bt/cam_ready` (content `1`), print `IML cam_ready 1 …`, and
  write it through kmsg with a `<1>` priority (`/dev/kmsg`, else `mknod /tmp_bt/dev/kmsg c 1 11`).
- Why early (resolves root cause 6 against the first draft of this item): the replay's event waits
  measured 10 s to >190 s on the camera, so a replay/`vdf` wait starves the UI and a 50 s init wait.
  The kicker re-asserts `ch53` every millisecond while the replay runs. Replay and VDF correctness
  remain separate gate items, so a broken replay still fails the gate even though the panel is
  driven; a launcher that never reaches the display-ready point leaves the flag absent and both
  waiters fail closed.
- The flag file is what the init script waits on; the console/kmsg copies keep the marker visible
  in `serial.log` and in the camera klog ring.

### W2 — `custom_os/hybrid/hybrid_gui.c` (depends on W1)

- `kmsg()`: try `/dev/kmsg`, then `mknod` + write `/tmp_bt/dev/kmsg` (`c 1 11`).
- `osd_open(name, major, minor, sync)`: try `/dev/<name>`, then `/tmp_bt/dev/<name>` after `mknod`
  (`mem` `c 1 1`, `stream` `c 249 7`, `kmsg` `c 1 11`, `stream2` `c 249 8`, `uipc` `c 251 0`).
  `O_SYNC` is requested on both devices; the device is selected by the `--stream` / `--osd` flag.
- Single `vph_program(v, osd_pa, yuv_live)` writing `0x028`, `0x404=0`, `0x1320/0x1324/0x132C/0x1348`,
  `0x144` (OSD enable) and leaving `0x140` bits 28-29 untouched (they are normal panel-stage
  status, see root cause 7; the code does not clear them, E0685).
- Non-blocking console: `stdout` is set `O_NONBLOCK` at startup and the ready marker goes through
  the existing non-blocking kmsg pipe first. Without this the early handshake lets the replay's
  console flood stall `printf` before `[HYBRID_GUI_READY]` (measured, E0794).
- `vph_kick(v)`: `if (!(ctrl & 1)) ctrl = (ctrl & ~6u) | 3u`.
- Kicker child: every 1 ms `vph_kick`; every 500 ms re-assert `vph_program` and log the observed
  `ch53` base, so an `av-cam`/ObjRenderer takeover is both repaired and visible in klog.
- `--flash-only`: magenta into both OSD buffers with the kicker running; logs
  `[HYBRID_SH] flash-only kicks=<n>` (n ≥ 60) before clearing.
- `--bridge`: bounded wait (30 s) for `ui_shm.cam_ready`. **Fail closed:** on timeout log
  `[HYBRID_ERR] cam_ready timeout` (stdout + kmsg) and exit non-zero without drawing. Otherwise
  program VPH and draw immediately; the blocking magenta hold is gone (kept only behind
  `--magenta`).

### W3 — initrd sequencing (`custom_os/hybrid/build_full_initrd.py`; depends on W1)

- `custom_start.sh`: create `/tmp_bt/dev` nodes (`mem`, `kmsg`, `stream`, `stream2`, `uipc`, `null`,
  `console`) and write every marker to `$DEV/kmsg` (no `> /dev/kmsg`, which is EROFS in the initrd).
- **Keep** the QEMU branch's `imlaunch` stdout on `/dev/console`: `gate_checks.py` reads every replay
  marker from `serial.log`, so redirecting it to a file would break the gate. The hardware branch
  keeps `/tmp_bt/iml.log`.
- OSD device: `--osd` only when `custom_os.qemu=1` is on the cmdline; `--stream` otherwise. The
  camera therefore never touches DRAM `/dev/mem` for the OSD.
- Wait (bounded 180 s in `wait_cam_ready`) for the flag file `/tmp_bt/cam_ready` before
  `hybrid_gui --bridge …` in both branches; on timeout log `[CUSTOM_OS_SH] cam_ready timeout` and
  do **not** start the UI. The bound is generous because the handshake is published at the
  display-ready point; it no longer waits for the replay.

### W4 — verification

1. WSL build (`custom_os/launcher/build_wsl.sh`) into `artifacts/tests/custom-os-build-25b`, plus a
   copy of `artifacts/tests/wifi_up.sh`; then rebuild the initrd from that directory:
   `python3 custom_os/hybrid/build_full_initrd.py --build-dir artifacts/tests/custom-os-build-25b`
   (the gate refuses a `custom-full-initrd.ext2` older than `imlaunch`). Record binary, `mwftap.so`,
   `wifi_up.sh` and initrd hashes in `artifacts/tests/custom-os-build-25b/sha256.txt`.
2. Gate check first: add a `cam_ready` item to `custom_os/hybrid/gate_checks.py` that requires
   `IML cam_ready 1` and is part of the PASS verdict; the runner passes the serial buffer it already
   has. Then QEMU Phase A (`run_qemu_custom_kernel_verify.py --build-dir
   artifacts/tests/custom-os-build-25b`, out `artifacts/tests/qemu-custom-kernel-verify-15`) and
   Phase B (`qemu-ramboot-custom-full`, out `artifacts/tests/qemu-ramboot-custom-full-6`).
3. Full unittest suite into `artifacts/tests/unittest-ui-1/log.txt`.
4. Camera, RAM only, **on `/dev/stream`**: stock-OS over-USB `--flash-only` and
   `--bridge --stream --vph-kick` (telemetry live), then the full-OS `deadman=90` handover with the
   same binaries into `artifacts/tests/camera-fullos-ui-2`.

## Results

### 2026-11-29 (current)

Receipt: [E0794](../evidence/0794-custom-os-ui-handshake-console-stall-and-layout-paths.md).

- **Build `artifacts/tests/custom-os-build-69`** — `build_wsl.sh` Werror clean, GLIBC ≤ 2.11, no
  VFP/NEON; `hybrid_gui 6d4689d5…`, `imlaunch 2b1b84c0…`, `tcp_debugd a6363194…`,
  `mwftap.so 43f33830…`, `dwftap.so 849d12cd…`, `wifi_up.sh 1b1e5663…`; initrd
  `custom-full-initrd.ext2.gz` 1,082,132 B, `sha256 87ec5035…` (newer than `imlaunch`).
  Full list in `artifacts/tests/custom-os-build-69/sha256.txt`.
- **Phase A `artifacts/tests/qemu-custom-kernel-verify-20261129-h` — PASS** (61.7 s): all eight
  items true. `cam_ready` marker present; `vph` `en144=01000233`, `ch51 addr=fe16a400` with both
  bases seen, `ch53 addr=23a80000`; `ui` `hybrid_gui_ready=true`, three key events, bars
  `168,168,143,143,105,105,80,80`, contrast 88, accent 1183 px, OSD `alpha_f_words=11410`; HDMI
  negative control rejected; `f30a_fill` executed with no refusals.
- **Phase B `artifacts/tests/qemu-ramboot-custom-full-20261129-a/custom_kernel_full` — OK**:
  `hybrid_ready=true`, guard `NONE`, all gate items true. Its `custom-full-payload.json` records
  the same kernel `33803be1…` and initrd `87ec5035…` as Phase A, so both gates share one identity.
- **Two defects the reruns exposed and fixed** (E0794): the SRAM window had regressed to 1 MiB, so
  the second Y8 plane at `0xFE16A400` was outside it and composed zeros (restored to `0x220000`);
  and `SIGUSR1` was installed after the kicker fork, so an early ch53 arm killed the UI before
  `[HYBRID_GUI_READY]` (handlers now installed first). The probe
  `custom_os/hybrid/probe_vph_liveview.py` records the per-sample `vphreg`/screendump/plane-readback
  evidence (`artifacts/tests/probe-vph-liveview-3` fails, `-4` passes).
- **Earlier builds and the stale receipt:** `qemu-custom-kernel-verify-16/result.json` was
  overwritten by a later `custom-os-build-66` run and now records `FAIL`; the 2026-11-23 PASS is no
  longer recoverable from that path and is kept only as history. `qemu-ramboot-custom-full-7` was an
  older initrd identity.
- **Unittests** (`artifacts/tests/unittest-ui-20261129c/log.txt`): 3,176 tests, 3 failures, 0 errors,
  182 skipped. Failures: camera-daemon `a6400-lived` pin size/hash; untracked `Sony-PMCA-RE`; and
  `test_a6400_open_gate` rejecting `av-cam-camera-original.bin` because it starts with an ARM branch
  while `check_readonly_image` requires `LIRO` (the file still matches the pinned camera build
  `dd8f8d0c…`, 16,803,048 B). `tests.test_gate_checks` passes 11/11.
- **Camera run — executed (stock OS over USB, RAM only)**: `ping` PONG; stock `vphreg` captured
  (`0x140=30000000`, `ch51 addr=1f7c1180`, `ch53 addr=23b16000`); `hybrid_gui --flash-only` logged
  `[HYBRID_SH] flash-only stream kicks=120`; then `launch_custom_kernel_flow.py --mode deadman=90
  --skip-liveview-wait --bundle-dir artifacts/custom-kernel-fullos-loader-v1` verified both payload
  FNVs and jumped. The custom OS logged `IML cam_ready 1`, `[HYBRID_GUI_READY]`,
  `first_frame_us=462875` and `[HYBRID_VPH] … ch53 addr=23a80000 … yuv_live=1 … repairs=0` until
  the deadman; the known av-cam `arch_phys_to_cache` oops still appears but no longer stops the UI.
  WARMBOOT returned to stock: new boot_id, `/tmp_bt` clean, ping answers. Receipts:
  `artifacts/tests/camera-fullos-ui-10/` (`result.json`, `klog-ring-custom.txt`). Panel visibility
  is an operator observation and is not claimed from host data.

### 2026-11-23 (historical)

- Build `custom-os-build-26`, Phase A `verify-16` PASS, Phase B `ramboot-7` OK, camera bundle
  `custom-kernel-fullos-loader-v1`; camera run blocked on enumeration. See the git history of this
  page for the original text; the two QEMU receipts above have since been reused by later runs.

## Remaining step (operator observation)

The camera run is done (`artifacts/tests/camera-fullos-ui-10`): the stock-OS magenta self-test
logged `kicks=120`, the `deadman=90` handover staged both payloads with matching FNVs, the custom OS
published `IML cam_ready 1` / `[HYBRID_GUI_READY]` and kept `ch53 addr=23a80000` armed, and WARMBOOT
returned to stock. What host data cannot decide is whether the panel visibly showed:
1. a ~2 s magenta flash at `~573.9 s`, and
2. the animated Custom UI over LiveView from `~613 s` until the deadman (`~696 s`).
Record that observation in `artifacts/tests/camera-fullos-ui-10/panel-observation.txt`; it is an
observation, not host evidence.

## Acceptance status

| Check | Status |
|---|---|
| Build + hashes | PASS (`custom-os-build-69/sha256.txt`) |
| QEMU Phase A | PASS — `qemu-custom-kernel-verify-20261129-h/result.json`, 8/8, 61.7 s |
| QEMU Phase B | OK — `qemu-ramboot-custom-full-20261129-a/custom_kernel_full/result.json`, same initrd |
| Camera bundle identity | PASS — `artifacts/custom-kernel-fullos-loader-v1` regenerated from initrd `87ec5035…` (1,082,132 B), cmdline FNV `ffef5e4f` |
| Unittests | 3,176 tests, 3 failures (two known local, one camera-build magic pin); log `artifacts/tests/unittest-ui-20261129c/log.txt` |
| Camera self-test + handover | EXECUTED — `camera-fullos-ui-10`: flash-only `kicks=120`, deadman=90 handover, `cam_ready`/`HYBRID_GUI_READY`/frames, clean return; panel visibility awaits operator confirmation |

## Acceptance (original criteria)

The artifact paths below are the contract as written on 2026-11-22; they are superseded by the
status table above where a path was later reused by another run (E0794 §4).

| Check | Artifact |
|---|---|
| Build | `artifacts/tests/custom-os-build-26/sha256.txt`: Werror clean, GLIBC ≤ 2.11, no VFP/NEON |
| QEMU Phase A | `artifacts/tests/qemu-custom-kernel-verify-16/result.json`: PASS, 168/0, `en144=01000233`, `ch53 addr=23a80000`, ≥2 ch51 bases, non-blank screendump, ≥1 key event, `cam_ready` item true |
| QEMU Phase B | `artifacts/tests/qemu-ramboot-custom-full-7/custom_kernel_full/result.json`: same items, verdict OK |
| Handshake marker | `artifacts/tests/qemu-custom-kernel-verify-16/serial.log` and `artifacts/tests/camera-fullos-ui-2/klog-ring.txt`: `IML cam_ready 1` |
| UI/OSD marker | same files: `[HYBRID_SH] osd=` and `[HYBRID_VPH] … ch53 addr=…` |
| Panel registers | `artifacts/tests/camera-fullos-ui-2/vphreg.txt`: `en144=01000233`, `ch53 addr=23a80000` |
| Camera health | `artifacts/tests/camera-fullos-ui-2/post-reboot-state.txt`: new `boot_id`, `/tmp_bt` without payload, `ramboot` absent, ping answers |
| Unittests | `artifacts/tests/unittest-ui-1/log.txt`: only the two known local failures |
| Panel visibility (manual) | user observation of the magenta self-test and the animated UI, recorded in `artifacts/tests/camera-fullos-ui-2/panel-observation.txt` and labeled as an observation, not host evidence |
