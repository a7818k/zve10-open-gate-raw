# ILCE-6400 `av-cam.bin` CamPig / CamCore Vertical Resizer Step (`v_step`) & Patch B Wrap-Around Root-Cause Specification

- **Batch:** `og-campig-vstep` (`S2C_isp_imaging`)
- **Primary image:** `artifacts/qemu-a6400/capture-20261117/run/av-cam.bin` (`SHA-256: 90d515cf...`, base `0x635C6000`)
- **Cross-build image:** `artifacts/hardware/av-cam-camera-original.bin` (`SHA-256: dd8f8d0c74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`, base `0x635C6000`, `PA = VA - 0x60000000`)
- **Map ledger:** [`docs/avcam-map/og-campig-vstep-map.jsonl`](og-campig-vstep-map.jsonl)
- **Verification suite:** [`tests/test_og_campig_vstep.py`](../../tests/test_og_campig_vstep.py)
- **Verification scope (`[OFFLINE]`):** Static Thumb-2 disassembly, whole-image `3376` (`0x0D30`) byte/table scans, `avcam_xbuild` cross-build pinning, and Unicorn Cortex-A5 Thumb-2 execution on `dd8f8d0c`. No live camera or USB hardware was accessed.

---

## 1. Complete `[r5, #0x1b8]` -> `0x63CD0EF0` / `0x63CD1002` -> `CamPig`/`CamCore` MMIO Chain (`[OFFLINE]`)

### 1.1 `[r5, #0x1b8]` Path (`0x637607F0` / `0x63761458` -> `0x63CD0EF0`)

1. **Wrapper `0x63760498` (`dd8f8d0c`: `0x6376F1B0`)**:
   - Called from `0x63765148` (`dd8f8d0c`).
   - Divides `in_w > 3520` (`0xDC0`) by `3` (`6000 -> 2000`), optionally divides `in_h` by `3`, and **clamps `out_h <= 1242` (`0x4DA`)** at `0x6376F2A6` (`movw r3, #0x4da`). This path serves the `<= 1242`p LV/HD stream, not `3840x2160` 4K output.
   - Invokes `0x63CD0EF0` (`dd8f8d0c`: `0x63CE28BC`), which dispatches `cam_mode != 6` to `0x637607F0` (`dd8f8d0c`: `0x6376F508`) and `cam_mode == 6` to `0x63761458` (`dd8f8d0c`: `0x63770170`).
2. **`[r5, #0x1b8]` Computation (`0x63760C6E` / `0x6376172E`, `dd8f8d0c`: `0x6376F986` / `0x63770446`)**:
   - At `0x6376F784..0x6376F7F2` (`dd8f8d0c`), `s17 = in_h / [r6, #0x44]`, `top_pad = 2 * int(0.5 * (1.0 + [r6, #0x40] * s17))`, `bot_pad = 2 * int(0.5 * (1.0 + [r6, #0x48] * s17))`, and `[r5, #0x180] = in_h + top_pad + bot_pad`.
   - `0x6376F986` (`0x63760C6E` in `90d515cf`) stores `[r5, #0x1a8] = [r5, #0x180]` into `[r5, #0x1b8]`.
   - `0x6376FC12..0x6376FC48` sets `[r5, #0x9c] = [r5, #0x1b8] // out_h` and `[r5, #0xa4] = [r5, #0x1b8]`.
   - `0x6376FC4C..0x6376FC6E` (`0x6377066C..0x6377068E` in `0x63770170`) calls `0x635C8518(out_w, out_h, 1.0f, 1.0f, &r5[0xa8], &r5[0xac], &r5[0xb0], &r5[0xb4])` (unit `1.0f` grid step: `16384 / out_w`, `16384 / out_h`).
3. **MMIO Shadow Packers (`0x63CD0EF0` / `0x63CD1002`)**:
   - **`Packer 0x340` (`0x6375FA98` / `dd8f8d0c: 0x6376E7B0` -> `CamPig +0x00C04..+0x00CF0`, `CamCore +0x15018..+0x15020`)**: reads `[r0, #0x1b8]` (`in_h_padded`) and `[r0, #0xec..#0xf0]` (vertical crop start/end). Unicorn execution on `dd8f8d0c` confirms `[r5, #0x1b8]` and `CamPig +0x00C20..` scale automatically from `3376` to `4000` when `in_h` changes `3376 -> 4000`.
   - **`Packer 0x3D8` (`0x6375F820` / `dd8f8d0c: 0x6376E538` -> `CamPig +0x00D08..+0x00DA0`, `CamCore +0x150CC..+0x150D8`)**: packs:
     - `CamCore +0x150CC`: `([r0, #0x9c] << 16) | [r0, #0x98]`
     - `CamCore +0x150D0`: `([r0, #0xa4] << 16) | [r0, #0xa0]`
     - `CamCore +0x150D4`: `(v_phase_q14 << 16) | h_phase_q14` (`[r0, #0xb4]`, `[r0, #0xb0]`)
     - `CamCore +0x150D8`: `(v_step_q14 << 16) | h_step_q14` (`[r0, #0xac]`, `[r0, #0xa8]`)

### 1.2 Main `Q14` Resizer `v_step` Path (`0x635C8518` -> `0x63CD1002`)

- `0x635C8518` (`Q14StepPhase`, identical VA in `90d515cf` and `dd8f8d0c`) is the **only** function in `av-cam.bin` that computes `Q14` resizer `h_step`, `v_step`, `h_phase`, `v_phase`:
  $$\text{v\_step}_{Q14} = \left\lfloor \frac{16384.0}{\text{out\_h} \cdot s_v} \right\rfloor = \left\lfloor 16384.0 \cdot \frac{\text{in\_h}}{\text{out\_h}} \right\rfloor$$
- Its only non-`1.0f` caller is `0x63761D34` (`dd8f8d0c`: `0x63770A4C` at `0x63770A92`), which feeds:
  - `DevelopController` (`0x63766388` -> `0x63CCE0B2` -> `0x63CE29CE` (`0x63CD1002`) -> `0x63770B50`) and `NRController` (`0x63766750` -> `0x63CCE6C0` -> `0x63CE29CE`), packing `[r5, #0xa8..#0xb4]` into `CamCore +0x150CC..+0x150D8`.
  - The horizontal stripe splitter (`0x638E0924` -> `0x63CCFA2C` -> `0x63767E00` -> `0x63CE1E7E` -> `0x63770A4C` -> `0x63767EEC` -> `0x63CE1F7E`).
- Unicorn verification on `dd8f8d0c` (`0x635C8518`):
  - Stock 4K (`6000x3376 -> 3840x2160`, `s_v = 1/3376`): `h_step = 25600` (`1.5625x`), **`v_step = 25607`** (`1.5629x`), `h_phase = 4608`, `v_phase = 4611`.
  - Full-gate 4K (`6000x4000 -> 3840x2160`, `s_v = 1/4000`): `h_step = 25600` (`1.5625x`), **`v_step = 30340`** (`1.8518x`), `h_phase = 4608`, `v_phase = 6978`.
  - Ratio: `30340 / 25607 = 1.184832` (`4000 / 3376 = 1.184834`, `32 / 27 = 1.185185`).

---

## 2. Root Cause of the Live Patch B Bottom ~10% Wrap-Around (`[OFFLINE]`)

1. **Exhaustive `3376` (`0x0D30`) scan of `dd8f8d0c`**:
   - Scanning all `u16` and `u32` values in `0x63E10000..0x63E26000` (and all `MOVW` immediates across code) confirms that `size_rows[16,17]+0x3C` (`0x63E2546C`, `0x63E254B8`), `fe_rec_0a` (`0x63E14E94`), `fe_rec_19` (`0x63E15E54`), and `rcv_desc_b` (`0x63E19798`) were the **only** `3376` geometry entries in the `CamCore`/`FE` descriptor tables — and Patch B already updated all of them to `4000`.
2. **Unpatched `16:9` aspect locks in `CamCore` / `ExlHelper_CalcCrop`**:
   - The `CamCore` descriptor dispatcher `0x63771C78` (`dd8f8d0c`) maps `drive_key = 0x1F` / `0x89` (4K) to the `0x540`-byte `fe_rec_0a` (`0x63E14E94`, `[r0, #8] == 0x0A`) and `fe_rec_19` (`0x63E15E54`, `[r0, #8] == 0x19`) records — the exact same `0x540`-byte descriptor layout as `CAMCORE_0X44_BASE_VA = 0x63E14414` in Patch A (`og_patch_specs.py`).
   - Patch B left four `output_aspect = 1` (`16:9`) sites unpatched:
     - `0x6376F4F2` (`0x6376F30C` -> `ExlHelper_CalcCrop` `0x63CE2232`): `movs r1, #1` (`0x2101`).
     - `0x63CE28AE` (`0x63CE279A` -> `ExlHelper_CalcCrop` `0x63CE2232`): `movs r1, #1` (`0x2101`).
     - `0x63E15184` (`fe_rec_0a + 0x2F0`): `u32 = 1` (`16:9`).
     - `0x63E16144` (`fe_rec_19 + 0x2F0`): `u32 = 1` (`16:9`).
   - Because `output_aspect` remained `1` (`16:9`) in `ExlHelper_CalcCrop` (`CamPig +0x00F08..+0x00F3C`) and `fe_rec_0a`/`fe_rec_19 + 0x2F0`, the `CamCore` crop/resizer stage retained the `16:9` vertical window (`6000 * 9/16 = 3375 ~ 3376` active lines) and stock `v_step = 25607` (`1:1` vertical scale relative to stock 4K in the top ~90%), while the front-end/`FE` delivered `4000` lines — causing the excess `4000 - 3376 = 624` lines to wrap cleanly from the top of the frame into the bottom ~10%.

---

## 3. Pinned `dd8f8d0c` Sites for `3:2` `v_step` Scaling (`~1.185x`) (`[OFFLINE]`)

All addresses below are verified in `artifacts/hardware/av-cam-camera-original.bin` (`dd8f8d0c`, `PA = VA - 0x60000000`):

| `dd8f8d0c` VA | `PA` | `90d515cf` VA | Kind | Stock | Patched | Role |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `0x6376F4F2` | `0x0376F4F2` | `0x637607DA` | `U16` | `0x2101` | `0x2100` | `0x6376F30C -> ExlHelper_CalcCrop`: `movs r1, #1 -> #0` (`3:2`) |
| `0x63CE28AE` | `0x03CE28AE` | `0x63CD0EE2` | `U16` | `0x2101` | `0x2100` | `0x63CE279A -> ExlHelper_CalcCrop`: `movs r1, #1 -> #0` (`3:2`) |
| `0x63E15184` | `0x03E15184` | `0x63E02BFC` | `U32` | `0x00000001` | `0x00000000` | `fe_rec_0a + 0x2F0`: default `output_aspect` `1 (16:9) -> 0 (3:2)` |
| `0x63E16144` | `0x03E16144` | `0x63E03BBC` | `U32` | `0x00000001` | `0x00000000` | `fe_rec_19 + 0x2F0`: default `output_aspect` `1 (16:9) -> 0 (3:2)` |
