# Open Gate Research Handoff (`CXD90045` / `ILCE-6400` -> `ILCE-6100`)

This document is the entry point for contributors continuing **3:2 Open Gate** movie-recording research on Sony `CXD90045` (`BIONZ X`) bodies — specifically **`ILCE-6100` (`a6100`)** — building on the `ILCE-6400` (`a6400`) and `ILCE-6400A` (`a6400a`) work on this branch.

---

## 1. Attribution & Separation of Work

### Upstream Work by ArcaneLantern

All credit for originating the squeezed 3:2 RAM-patch technique, the MP4 container-dimension rewrite concept, and the guarded test-kit methodology goes to **ArcaneLantern**:

1. **Squeezed 3:2 Open Gate RAM Technique (`ArcaneLantern/a7iii-open-gate-test`):**
   - Pinned upstream reference: [`ArcaneLantern/a7iii-open-gate-test`](https://github.com/ArcaneLantern/a7iii-open-gate-test) commit `1644dac1c30a037f76064b410a96712edda7ed1b` (`og_m3_v2` / `m3og_v3`, plus kit 2 v15 `7617c19` / v16 `d679075`).
   - Originated: shifting the sensor `reglist` Y-window (`Y_START` / `Y_SIZE`), scaling vertical Front-End (`FE`) record fields into the `3840x2160` encoder canvas, lockstep `(h, v)` timing scaling, and identifying the `S-Ele Refresh` reboot root cause.
2. **MP4 Container-Dimension Rewrite Concept (`L4-mp4size`):**
   - Originated in ArcaneLantern's A7 IV kit (and also used in `zve1-open-gate-test`): rewriting container display/sample-entry dimensions (`tkhd`, `stsd`, Sony `PROF` where present) for anamorphic/open-gate aspect correction.
3. **Guarded Test-Kit Design (`docs/TESTING_STANDARD.md`):**
   - `predictions.json`, `SimDriver.unexpected`, 3-way verdicts, read-only `check` preflight before any write, `camera_private/` receipt layout, and `verify` / `putback` workflow — adopted in `mods/opengate_a1/kit/`.

See [docs/RELATED_REPOSITORIES.md](RELATED_REPOSITORIES.md) and [docs/TESTING_STANDARD.md](TESTING_STANDARD.md) for the full upstream catalog and pinned commit boundaries.

### Our Original `CXD90045` / `ILCE-6400` Research

Everything below was independently reverse-engineered, modeled, implemented, and verified in this repository for `CXD90045` (`IMX284` sensor, `av-cam.bin` builds `dd8f8d0c` [camera] and `90d515cf` [QEMU/map], plus `ILCE-6400A` `1.01`):

- **Sensor / `FE` / `CAMOUT_V` Mapping (`og-sensor-mode-state`):**
  - Mapped all 19 `IMX284` modes, `reglist` (125 rows x 13 columns), `.bss rt_t10` / `rt_t14` runtime tables, and `FE[6]`/`FE[9]` records ([docs/avcam-map/og-sensor-mode-state-spec.md](avcam-map/og-sensor-mode-state-spec.md), [src/a6400/avcam/og_sensor_mode_state.py](../src/a6400/avcam/og_sensor_mode_state.py)).
  - Identified key `IMX284` vs `IMX410` (A7 III) differences: `reg 0x0001 = 0x41 -> 0x40` full-gate 3:2 unlock across all 13 `reglist` columns, 66 FE vertical offsets (including `+0x0FA`, vs 65 on A7 III), symmetric `h1 == h2` timing (vs `h1 != h2` on A7 III), absence of the 3 A7 III OB reglist bytes, and the `S-Ele` deliberate null-deref crash guard (`0x603F -> 0xBF00` at `0x63907870`).
- **ISP Crop, Aspect, `CamPig` / `CamCore` Resizer & `ZIMA_AVC` Chains:**
  - Mapped `ExlHelper_CalcCrop`, `output_aspect` (`0` = 3:2 vs `1` = 16:9), `CamPig`/`CamCore` `v_step` Q12/Q14 resizer math, and `ZIMA_AVC` / `IMOLA` encoder dimension chains ([og-isp-crop-rsz-spec.md](avcam-map/og-isp-crop-rsz-spec.md), [og-venc-dim-chain-spec.md](avcam-map/og-venc-dim-chain-spec.md), [og-isp-hd-3to2-caller-spec.md](avcam-map/og-isp-hd-3to2-caller-spec.md), [og-mpr-dim-source-spec.md](avcam-map/og-mpr-dim-source-spec.md), [og-campig-vstep-spec.md](avcam-map/og-campig-vstep-spec.md)).
  - Root-caused the Patch B v1 ~10% bottom wrap-around to `output_aspect = 1` (`16:9`) keeping `v_step = 25607` (`3376` lines) instead of `30340` (`4000` lines), resolved in Patch B v2 (`+4` sites).
- **Deterministic `ram_patch_ctl` Specs (`src/a6400/avcam/og_patch_specs.py`):**
  - **Patch A v4** (37 sites): HD 3:2 (`1920x1080`) via `IMX284` Mode 10 (`0x44`, `1996x1332`) with `24p` lockstep timing and `col 12` `Y_START`/`Y_SIZE`.
  - **Patch B v2** (176 sites): 6K Full-Gate (`6000x4000` -> `3840x2160`) with `reg 0x0001 = 0x40`, `S-Ele` guard, and `3:2` `v_step` scaling.
- **`SMOD v2` + `SMNU` Runtime Mods & `libmpr.so` Analysis:**
  - `OpenGate32.mod` & `OpenGateSensor.mod` ([mods/open_gate/README.md](../mods/open_gate/README.md), `E0741`), including the `5.1K True 4K` (`5064x3376` / `4140x2760` with `FE <= 3445`) stock-FE tier, `Mode 10` full-FOV 2K tier, and `6K Reg01 Full` tier.
  - `libmpr.so` MP4 box-writer analysis (`E0754`, `E0756`, `E0757`, `E0795`, `og-mpr-dim-source-spec.md`).
- **Full-System QEMU (`11.1.3`) Models & Fail-Closed Harness:**
  - `cxd90045_cam.c`, `cxd90045_fe.c`, `cxd90045_camcore.c`, `cxd90045_imola.c`, and `sony_a6400.c` (`RC1`/`MIF1`) in `emulators/qemu-a6400/qemu-overlay/`.
  - Fail-closed `90d515cf <-> dd8f8d0c` `.spec` translator and TCG MMIO evaluation harness ([tools/research/qemu_opengate_runner.py](../tools/research/qemu_opengate_runner.py), [docs/QEMU_OPENGATE_WORKFLOW.md](QEMU_OPENGATE_WORKFLOW.md)).

---

## 2. Verification Status & Open Boundaries

| Scope | Status | What Is Verified | Open Boundary |
| :--- | :--- | :--- | :--- |
| **Offline (Unicorn + Static)** | **PASS** | `og_patch_specs.py` (Patch A v4 37 sites, Patch B v2 176 sites), `Q14StepPhase` (`25607 -> 30340`), `FE[6]`/`FE[9]` (`4066/4016/6888`), `REGLIST_APPLY_FN`, `RT_T14_POPULATE_FN`, `S-Ele` NOP guard, `OpenGate32.mod` / `OpenGateSensor.mod` | Offline Unicorn covers isolated function/table slices, not full-system DMA/encoder pipelines |
| **Offline (QEMU `sony-a6400`)** | **PASS (MMIO/Resizer)** | `Patch B v2` dual-stripe 4K 24p (`Mode 16`): both left/right stripes (`0xF3011204..10` / `0xF3111204..10`) compute `in_h=4016`, `v_step_q12=6888`, `FE 0xFC0A1120=0x02DA1007`, zero `Lost CAMOUT_V`, `176/176` fail-closed translation to `dd8f8d0c` | Dual-stripe 4K -> `SPICA`/`CCNR` (`0xF3810000`/`0xF3850000`) `YC_PIN` handoff in QEMU remains an open QEMU-only model boundary (`ENC_WAIT_ENCODE -> state yc pin waiting`) |
| **Physical (`ILCE-6400`)** | **Historical Rounds Only** | Earlier rounds (`E0720`–`E0728`, `E0752`–`E0757`, `E0813`–`E0814`) tested earlier hypotheses on live `dd8f8d0c` (`A1`–`A19`, `opengate_a1`) | **Patch B v2 (176 sites)** and **Patch A v4 (37 sites)** have **not** yet been run on physical `ILCE-6400` hardware and await supervised physical validation |

---

## 3. Complete Research Index

| Area | Files |
| :--- | :--- |
| **Patch Specs & Plan** | [docs/avcam-map/og-patch-specs-plan.md](avcam-map/og-patch-specs-plan.md), [src/a6400/avcam/og_patch_specs.py](../src/a6400/avcam/og_patch_specs.py), [tests/test_og_patch_specs.py](../tests/test_og_patch_specs.py) |
| **Sensor / Mode / FE Map** | [docs/avcam-map/og-sensor-mode-state-spec.md](avcam-map/og-sensor-mode-state-spec.md), [docs/avcam-map/og-sensor-mode-state-map.jsonl](avcam-map/og-sensor-mode-state-map.jsonl), [src/a6400/avcam/og_sensor_mode_state.py](../src/a6400/avcam/og_sensor_mode_state.py) |
| **ISP Crop & Resizer** | [docs/avcam-map/og-isp-crop-rsz-spec.md](avcam-map/og-isp-crop-rsz-spec.md), [docs/avcam-map/og-campig-vstep-spec.md](avcam-map/og-campig-vstep-spec.md), [docs/avcam-map/og-isp-hd-3to2-caller-spec.md](avcam-map/og-isp-hd-3to2-caller-spec.md), [src/a6400/avcam/og_isp_crop_rsz.py](../src/a6400/avcam/og_isp_crop_rsz.py) |
| **Encoder & `libmpr.so` Dim Chain** | [docs/avcam-map/og-venc-dim-chain-spec.md](avcam-map/og-venc-dim-chain-spec.md), [docs/avcam-map/og-mpr-dim-source-spec.md](avcam-map/og-mpr-dim-source-spec.md), [src/a6400/avcam/og_venc_dim_chain.py](../src/a6400/avcam/og_venc_dim_chain.py) |
| **QEMU Open Gate Harness** | [docs/QEMU_OPENGATE_WORKFLOW.md](QEMU_OPENGATE_WORKFLOW.md), [tools/research/qemu_opengate_runner.py](../tools/research/qemu_opengate_runner.py), [tests/test_qemu_opengate_runner.py](../tests/test_qemu_opengate_runner.py) |
| **QEMU Device Models** | `emulators/qemu-a6400/qemu-overlay/hw/arm/sony_a6400.c`, `hw/misc/cxd90045_{cam,fe,camcore,imola}.c` |
| **Runtime `SMOD v2` Mods & Kits** | [mods/open_gate/README.md](../mods/open_gate/README.md), [mods/opengate_a1/kit/README.md](../mods/opengate_a1/kit/README.md), [tools/research/a6400_open_gate.py](../tools/research/a6400_open_gate.py), [tools/research/verify_open_gate.py](../tools/research/verify_open_gate.py) |
| **Campaign Plans & Evidence** | [docs/plans/open-gate/README.md](plans/open-gate/README.md), `docs/evidence/0578-*`, `0620-*`, `0720-*`..`0728-*`, `0741-*`, `0752-*`..`0757-*`, `0795-*`, `0813-*`, `0814-*` |

---

## 4. Guide for Continuing on `ILCE-6100` (`a6100`)

### What Transfers vs. What Must Be Re-Mapped

- **Transfers conceptually:** `ILCE-6100` uses the same **`CXD90045` (`BIONZ X`)** SoC and **`IMX284`** APS-C sensor family, with the same `av-cam.bin` `ORIL` architecture (`0x635C6000` load base), `reglist`, `FE` records, `CamCore`/`CamPig`, `ExlHelper_CalcCrop`, `ZIMA_AVC`, and `libmpr.so` pipeline.
- **Must be re-mapped per firmware build:** Every `av-cam.bin` VA/PA, `ORIL` data-section header (`ORIL <phys_base> <data_va> <data_sz>`), `reglist` / `FE` / `rt_t14` / `size_rows` table addresses, `S-Ele` guard address, and `libmpr.so` offsets. **Never apply `ILCE-6400` addresses directly to `ILCE-6100` without fail-closed verification.**

### Existing `ILCE-6100` Groundwork in This Repository

- Firmware dump & identity notes: [docs/evidence/0707-firmware-dump-sets-a6100-a6400.md](evidence/0707-firmware-dump-sets-a6100-a6400.md)
- `Mod Loader v2` port & memory layout: [docs/evidence/9103-a6100-mod-loader-port.md](evidence/9103-a6100-mod-loader-port.md), [tools/native_camera/mlv2/a6100_layout.py](../tools/native_camera/mlv2/a6100_layout.py)
- `RCRAW` / `AIF W2` / `FOPD` pipeline gates: [docs/evidence/9105-a6100-rcraw-aif-w2-and-fopd-gates.md](evidence/9105-a6100-rcraw-aif-w2-and-fopd-gates.md)
- QEMU boot inputs & target profile: [tools/research/qemu_boot_inputs_a6100.py](../tools/research/qemu_boot_inputs_a6100.py), [apps/isp-studio/crates/bionz-target/profiles/a6100.toml](../apps/isp-studio/crates/bionz-target/profiles/a6100.toml)

### Recommended Step-by-Step Workflow for `a6100`

1. **Pin the `ILCE-6100` `av-cam.bin` identity:** Record its SHA-256 and `ORIL` header (`+0xB8` / `+0xBC`) so all patches fail closed on build mismatch.
2. **Translate/locate all anchor sites:** Use `tools.research.avcam_xbuild` / `tools.research.signature_scanner` against the `docs/avcam-map/og-*-map.jsonl` anchor tables (`dd8f8d0c` / `90d515cf`) to locate the `a6100` equivalents of `REGLIST_1`, `FE_REC_0A`/`FE_REC_19`, `SIZE_ROWS`, `RCV_DESC`, `TIMING_NTSC`/`PAL`, `RT_T14`, `ExlHelper_CalcCrop` callers, `GetInfo_MainLsi` HD `drive_key` sites, and the `S-Ele` guard.
3. **Verify offline in Unicorn first:** Port the Unicorn checks in `tests/test_og_patch_specs.py`, `tests/test_og_sensor_mode_state.py`, and `tests/test_og_campig_vstep.py` to your `a6100` `av-cam.bin` image and confirm `v_step`, `FE[6]`/`FE[9]`, `REGLIST_APPLY_FN`, and `RT_T14_POPULATE_FN` outputs.
4. **Follow hardware safety boundaries:** Use single-page `ro_page` reads (`tools/native_camera/ro_page.c` via `tools/devmem_policy.py`), fail-closed `ram_patch_ctl` stock-byte checks (`check` -> `apply` -> `restore`), and always include the `S-Ele` NOP guard when testing `6K` `reg 0x0001 = 0x40`. Never run bulk `/dev/mem` reads on a live camera.
