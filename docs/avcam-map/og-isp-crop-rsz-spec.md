# ILCE-6400 `av-cam.bin` ISP Crop, Aspect, and Resizer (`og-isp-crop-rsz`) Specification

- **Batch:** `og-isp-crop-rsz` (`S2C_isp_imaging`)
- **Primary image:** `artifacts/qemu-a6400/capture-20261117/run/av-cam.bin` (`SHA-256: 90d515cf...`, base `0x635C6000`)
- **Cross-build image:** `artifacts/hardware/av-cam-camera-original.bin` (`SHA-256: dd8f8d0c...`, base `0x635C6000`)
- **Clean-room model:** [`src/a6400/avcam/og_isp_crop_rsz.py`](../../src/a6400/avcam/og_isp_crop_rsz.py)
- **Map ledger:** [`docs/avcam-map/og-isp-crop-rsz-map.jsonl`](og-isp-crop-rsz-map.jsonl)

- **Verification scope (`[OFFLINE]`):** Static disassembly, byte-level table checks, and Cortex-A5 Thumb-2 Unicorn execution against `av-cam.bin` (`90d515cf...`). No live camera hardware was accessed.

---

## 1. End-to-End Pipeline Overview (`[OFFLINE]`)

In `av-cam.bin`, sensor-to-output geometry flows through five coupled components:

1. **Imager Aspect & Output Aspect (`ExlHelper`)**: `0x6375C59C` (`dd8f8d0c`: `0x6376B2B4`) maps `imager_aspect` (`0..6`) to `(aspect_w, aspect_h)` and applies aspect scaling, while `[obj + 0x70]` (`output_aspect`: `0` = `3:2`, `1` = `16:9`) gates `0x6375F4F4` (`0x6376E20C`) and `ExlHelper_CalcCrop` `0x63CD0866` (`0x63CE2232`).
2. **Q14 Resizer Step & Phase (`0x635C8518`) + Windowing (`0x6375F740`)**: Computes independent horizontal and vertical `Q14` (`16384.0`) scale steps and initial phases, then clamps start/end pixel coordinates and checks `hsiz_arc % 8 == 0`, `hsiz_nr <= 2240` (`0x8C0`), and `hsiz_sig <= 2240` (`0x8C0`) in `0x63761E38`.
3. **CamPig / CamCore Shadow Builder (`0x63CD0EF0` / `0x63CD1002`)**: Populates a `0x424`-byte hardware register shadow struct using 13 sub-block packers and writes it to `CamPig` (`0xF3000000` / `0xF3100000`) and `CamCore` (`0xF3010000` / `0xF3110000`) via 13 MMIO offset tables (`0x6452B96C..0x6452BD44`).
4. **EC Waku / Aspect Bounds (`0x63BADCF4`, `0x63BAD3FC`)**: Validates AE/EC window coordinates `(x_sta, x_end, y_sta, y_end)` against aspect-indexed bounds (`320x240`, `352x240`, `384x208`).
5. **VDF Line Aspect & Codec Handler Crop**: `VDF::LineAspectUpdateBiz` (`0x6370C230` -> `0x636FD908` -> `0x636FD750`) propagates line-aspect updates; `[ENCHANDLER]` (`0x639B95F0`) and `[DECHANDLER]` (`0x639B56A0`) expose `InputCropEnable`, `InputCropHOffset`, and `InputCropVOffset` at the video codec boundary.

---

## 2. Imager Aspect, EC Waku, VDF, and Codec Crop Contracts

### 2.1 Imager Aspect Table (`0x6375C59C` / `0x6376B2B4`)

`0x6375C6B4` (`tbb [pc, r1]` on `imager_aspect` `0..6`) populates `(aspect_w, aspect_h)`:

| `imager_aspect` | Ratio (`w:h`) | Notes |
| :---: | :---: | :--- |
| `0` | `16:9` | Standard 16:9 video window |
| `1` | `3:2` | Full-gate APS-C sensor aspect |
| `2` | `8:3` | |
| `3` | `6:2` | |
| `4` | `17:9` | DCI-like aspect |
| `5` | `2:1` | |
| `6` | `4:3` | |

### 2.2 EC Waku Aspect Bounds (`0x63BAD278`, `0x63BAD3FC`, `0x63BADCF4`)

`0x63BAD278` maps the camera aspect enum (`0..6`) to EC aspect index `0..2`, and `0x63BAD3FC` returns the coordinate grid limits (`0x63E7CF48`, `0x63E7CF4C`, `0x63E7CE84`):

| EC Aspect Index | `max_x` | `max_y` | Log Format (`0x63F7A2EF`) |
| :---: | ---: | ---: | :--- |
| `0` (`4:3`) | `320` | `240` | `EC: CallPoint:%d, WakuNo.:%d, Aspect:%d, x_sta:%d, x_end:%d, y_sta:%d, y_end:%d` |
| `1` (`~3:2`) | `352` | `240` | Validated: `x_sta < x_end < max_x`, `y_sta < y_end < max_y` |
| `2` (`~16:9`) | `384` | `208` | |

### 2.3 `VDF::LineAspectUpdateBiz` & `[ENC/DEC]HANDLER` Crop

- `VDF::LineAspectUpdateBiz` (`0x6370C230`, string `0x63EDF4CF`) calls `0x63C97146` and dispatches via `0x636FD908` -> `0x636FD750` (querying subsystem vtable slots `+0x534`, `+0x1DC`, `+0x2DC`, `+0x2C4`, `+0x980`, `+0xB30`).
- `[ENCHANDLER]` (`0x639B95F0`) and `[DECHANDLER]` (`0x639B56A0`) log `InputCropEnable`, `InputCropHOffset`, and `InputCropVOffset` (`0x63F3FE4E..0x63F3FEB0`, `0x63F3EBFD..0x63F3EC59`) for encoder/decoder-side crop offsets.

---

## 3. Resizer Fixed-Point Math (`0x635C8518`, `0x6375F740`, `0x6375F464`, `0x63CD0866`)

### 3.1 Q14 Resizer Step & Phase (`0x635C8518`)

Given output dimension $O$ and reciprocal input scale $s = 1 / I_{\text{rsz}}$ (in IEEE-754 `float32`):

$$\text{step}_{Q14} = \left\lfloor \frac{16384.0}{O \cdot s} \right\rfloor = \left\lfloor 16384.0 \cdot \frac{I_{\text{rsz}}}{O} \right\rfloor$$

$$\text{phase}_{Q14} = \left\lfloor \left(0.5 - \frac{0.5}{O \cdot s}\right) \cdot 16384.0 \right\rfloor$$

### 3.2 Resizer Input Window (`0x6375F740`)

Given `(out_size, crop_offset, denom, phase_init, step_q14, max_in_size)`:
- `q_start = trunc(phase_init / denom) * step_q14 + crop_offset` -> `start_px = max(0, q_start >> 14)`, `init_phase_q14 = q_start & 0x3FFF`.
- `q_end = trunc((out_size - 1 + phase_init) / denom) * step_q14 + crop_offset` -> `end_px_m1 = min(max_in_size - 1, (q_end >> 14) + (1 if q_end & 0x3FFF else 0))`.
- `span_px = (1 - start_px) + end_px_m1` (clamped to `max_in_size`).

### 3.3 `CamCore` Horizontal Size Constraints (`0x63761E38`)

`0x63761E38` enforces:
- `hsiz_arc % 8 == 0` (`0x63EEAC9D`)
- `hsiz_nr <= 2240` (`0x8C0`, `0x63EEACC6`)
- `hsiz_sig <= 2240` (`0x8C0`, `0x63EEACE6`)

When `crop_w > 2240` (e.g. `6000`, `5064`, `4140`), `CamCore` requires pre-binning / stripe division (`pre_bin_h >= ceil(crop_w / 2240)`).

### 3.4 `ExlHelper_CalcCrop` (`0x63CD0866` / `0x63CE2232`) & Q16/Q17 Helper (`0x6375F464` / `0x6376E17C`)

- `0x6375F464` computes `h_step = (0x18000 * out_h) // (in_w - 1)` (`0x18000 = 1.5 * 65536`) and `v_step = (denom << 17) // (in_h - 1)` (`0x20000 = 2.0 * 65536`).
- `0x63CD0866` packs the 8-word `CamPig +0x00F00` crop/aspect shadow block using `cam_mode`, `output_aspect` (`[r3, #0x70]`), and `(in_w_unit, in_h_unit)`.

---

## 4. `CamPig` / `CamCore` MMIO Register Map (`0xF3000000..0xF301FFFF`, `0xF3100000..0xF31FFFFF`)

The `0x424`-byte shadow struct built by `0x63CD0EF0` / `0x63CD1002` is committed to `CamPig` (`+0x0300..+0x0F00`, `+0x3C80`) and `CamCore` (`+0x12000`, `+0x13000`, `+0x15000`) via 13 copy routines (`0x6375F1AC..0x63762AB4`) using tables at `0x6452B96C..0x6452BD44`. In particular:
- `0x6375F4F4` (`0x6376E20C`) -> `+0x164..+0x1D0` (27 regs) -> `CamPig +0x00E20..+0x00E98`, `CamCore +0x13004..+0x13028`.
- `0x63CD0866` (`0x63CE2232`) -> `+0x1D0..+0x1F0` (8 regs) -> `CamPig +0x00F08`, `+0x00F20..+0x00F3C`.
- `0x6375F820` -> `+0x3D8..+0x424` (19 regs) -> `CamPig +0x00D08..+0x00DA0`, `CamCore +0x15034`, `+0x150CC..+0x150D8`.

---

## 5. Solving 3:2 Sensor Geometry into `1920x1080` (Anamorphic 3:2) (`[OFFLINE]` / `[INFERENCE]`)

`[OFFLINE]` Because `0x635C8518` and `0x6375F740` parameterize horizontal and vertical `Q14` steps **independently**, a full-gate `3:2` sensor image maps into a stock `1920x1080` (`16:9`) container in two ways (`[INFERENCE]` `pre_bin_h` and `PAR 27:32` solver derived from the observed `hsiz_nr <= 2240` gate and independent `Q14` H/V step formulas):

1. **Anamorphic 3:2 in `1920x1080` (`PAR = 27:32 = 0.84375`, `DAR = 3:2`):**
   - Full `3:2` FOV is retained (`6000x4000` or `1996x1332` uncropped; or `5064x3376` / `4140x2760` horizontal 3:2 crop from 16:9 readout).
   - `h_step_q14` and `v_step_q14` are decoupled (`v_step / h_step = (16/9) / (3/2) = 32/27`):
     - `1996x1332 -> 1920x1080`: `pre_bin_h = 1`, `h_step_q14 = 17032` (`1.0396x`), `v_step_q14 = 20206` (`1.2333x`).
     - `6000x4000 -> 1920x1080`: `pre_bin_h = 3` (`rsz_in = 2000x4000 <= 2240`), `h_step_q14 = 17066` (`1.0416x`), `v_step_q14 = 60681` (`3.7037x`).
2. **Native Square-Pixel 3:2 (`1620x1080` / `3240x2160`, `PAR = 1:1`):**
   - `1996x1332 -> 1620x1080`: `h_step_q14 = 20186` (`1.2321x`), `v_step_q14 = 20206` (`1.2333x`).
   - `5064x3376 -> 3240x2160`: `pre_bin_h = 3` (`rsz_in = 1688x3376 <= 2240`), `h_step_q14 = 8535` (`0.5209x`), `v_step_q14 = 25607` (`1.5629x`).
