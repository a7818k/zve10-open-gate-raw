# IMX284 Sensor Mode State, 13-Column Reglist, and `FE`/`CAMOUT_V` Specification (`og-sensor-mode-state` / `S2B_sensor_readout`)

## 1. Build Identities and Anchor `0x63905C9C`

- **Map / QEMU capture build (`90d515cf`):** `artifacts/qemu-a6400/capture-20261117/run/av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL VA base `0x635C6000`.
- **Physical camera build (`dd8f8d0c`):** `artifacts/hardware/av-cam-camera-original.bin`, SHA-256 `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`, ORIL VA base `0x635C6000`, physical RAM `PA = VA - 0x60000000`.

### Anchor `0x63905C9C` (`dd8f8d0c`) / `0x638F6F4C` (`90d515cf`)
- **Enclosing function:** `GetInfo_MainLsi.cpp` movie/SuperSlowMotion mode dispatcher (`0x63905880` in `dd8f8d0c`, `0x638F6B30` in `90d515cf`).
- **Behavior at anchor (`subs r2, r0, #2; cmp r2, #3; bhi ...; tbb [pc, r2]`):**
  - Dispatches on frame-rate enum `r0`:
    - `r0 == 2` (24p NTSC): calls `0x63909DAC` (`dd8f8d0c`) / `0x638FB05C` (`90d515cf`) -> `0x201F` (4K) / `0x2007` (HD).
    - `r0 == 3` (25p PAL): checks `[[r4]+0x87C] == 1` (override `0x20`), else calls `0x63909E80` (`dd8f8d0c`) / `0x638FB130` (`90d515cf`) -> `0x2089` (4K) / `0x2005` (HD).
    - `r0 == 4` (case 2): calls `0x63909FC4` (`dd8f8d0c`).
    - Default (`bhi`, 30p/60p NTSC): checks `[[r4]+0x87C] == 1`, else calls `0x63D4DA60` (`dd8f8d0c`) / `0x63D3C034` (`90d515cf`) -> `0x2013` (4K) / `0x2005` (HD).
  - When `[[r4+8]+0x70] != 0`, post-processes `drive_key` via `0x63D4DBCC` (`dd8f8d0c`).

## 2. All 19 IMX284 Sensor Modes

Pinned tables (`90d515cf` / `dd8f8d0c`):
- `DRIVE_KEYS`: `0x63E12F8C` / `0x63E25514` (19 x `uint32`)
- `MODE_TO_COL`: `0x63EF94D8` / `0x63F109E1` (19 x `uint8`, values `0..12`)
- `CONFIG_TABLE`: `0x63E12610` / `0x63E24B98` (19 x `0x20` B; ADC bits `(bw[4] >> 8) & 0xFF`, channels `(bw[3] >> 16) & 0xFFFF`)
- `SIZE_ROWS`: `0x63E129E8` / `0x63E24F70` (19 x `0x4C` B; `width = +0x1C`, `height = +0x3C`)
- `TIMING_NTSC`: `0x63E13284` / `0x63E2580C` (19 x `0x18` B; `hmax = w[0]`, `vmax = w[1]` @ 36 MHz)
- `TIMING_PAL`: `0x63E1344C` / `0x63E259D4` (19 x `0x18` B; `hmax = w[0]`, `vmax = w[1]` @ 36 MHz)
- `REGLIST_1`: `0x6452D3A4` / `0x6454C484` (125 rows x 20 B: `u32 dest_va` + 16 col bytes; cols `0..12` active, cols `13..15` zero)

| Idx | `drive_key` | Col | Active Bayer | Bits | Ch | NTSC `(H, V)` | PAL `(H, V)` | `reg 0x0000` | `reg 0x0001` | `Y_START` / `Y_SIZE` | Gate / Role |
|---:|:---:|---:|---|---:|---:|---|---|---:|---:|---|---|
| 0 | `0x0B` | 0 | `6000x4000` | 14 | 1 | `(1260, 4148)` | `(1260, 4148)` | `0x04` | `0x04` | `106 / 1132` | Still 14-bit uncompressed |
| 1 | `0x37` | 0 | `6000x4000` | 14 | 1 | `(1260, 4148)` | `(1260, 4148)` | `0x04` | `0x04` | `106 / 1132` | Still 14-bit compressed |
| 2 | `0x68` | 1 | `6000x4000` | 12 | 1 | `(831, 4148)` | `(831, 4148)` | `0x0C` | `0x04` | `106 / 1132` | Continuous Hi+ burst A |
| 3 | `0x4E` | 2 | `6000x4000` | 12 | 1 | `(831, 4148)` | `(831, 4148)` | `0x0C` | `0x04` | `106 / 1132` | Continuous Hi+ burst B |
| 4 | `0x01` | 3 | `1996x570` | 11 | 1 | `(619, 1940)` | `(619, 2325)` | `0x2C` | **`0x40`** | `106 / 1132` | Full-gate 3:2 LiveView A |
| 5 | `0x12` | 3 | `1996x570` | 11 | 1 | `(619, 970)` | `(620, 1161)` | `0x2C` | **`0x40`** | `106 / 1132` | Full-gate 3:2 LiveView B |
| 6 | `0x08` | 8 | `1996x438` | 11 | 1 | `(546, 550)` | `(547, 657)` | `0x54` | **`0x40`** | `106 / 1132` | High-rate AF/EVF A |
| 7 | `0x66` | 5 | `1996x438` | 11 | 1 | `(546, 550)` | `(547, 657)` | `0x54` | `0x00` | `106 / 1132` | High-rate AF/EVF B |
| 8 | `0x0A` | 8 | `1996x438` | 11 | 1 | `(546, 550)` | `(546, 550)` | `0x54` | **`0x40`** | `106 / 1132` | High-rate AF/EVF C |
| 9 | `0x03` | 4 | `1996x800` | 11 | 1 | `(619, 1940)` | `(619, 2325)` | `0x24` | **`0x40`** | `106 / 1132` | Full-gate 3:2 LiveView |
| 10 | `0x44` | 12 | `1996x1332` | 12 | 1 | `(660, 1820)` | `(660, 2180)` | `0x1C` | **`0x40`** | `106 / 1132` | Full-width 3:2 `3x3` cap-avg |
| 11 | `0x05` | 6 | `1996x1122` | 11 | 1 | `(840, 1430)` | `(960, 1500)` | `0x1C` | **`0x41`** | `338 / 1138` | 16:9 window HD 30p/25p |
| 12 | `0x07` | 6 | `1996x1122` | 11 | 1 | `(858, 1750)` | `(858, 1750)` | `0x1C` | **`0x41`** | `338 / 1138` | 16:9 window HD 24p |
| 13 | `0x46` | 7 | `1752x986` | 11 | 1 | `(546, 1100)` | `(600, 1200)` | `0x1C` | **`0x41`** | `542 / 998` | 16:9 window 1080p120 S&Q |
| 14 | `0x0F` | 9 | `1024x684` | 11 | 1 | `(1232, 975)` | `(1232, 1168)` | `0x0C` | **`0x41`** | `30 / 708` | 16:9 window focus mag |
| 15 | `0x13` | 10 | `4896x2760` | 11 | 2 | `(840, 1430)` | `(900, 1600)` | `0x0C` | **`0x41`** | `650 / 2780` | 16:9 window 4K30/25p |
| 16 | `0x1F` | 11 | `6000x3376` | 11 | 2 | `(862, 1740)` | `(862, 1740)` | `0x0C` | **`0x41`** | `342 / 3396` | 16:9 window 4K24p |
| 17 | `0x89` | 11 | `6000x3376` | 11 | 2 | `(827, 1740)` | `(827, 1740)` | `0x0C` | **`0x41`** | `342 / 3396` | 16:9 window 4K25p |
| 18 | `0x2F` | 0 | `6000x4000` | 14 | 1 | `(1260, 4835)` | `(1260, 4835)` | `0x04` | `0x04` | `106 / 1132` | Silent / long-exp still |

- **`reg 0x0001` readout gate:** `0x40` (`bit 0 = 0`, cols `3, 4, 8, 12`) selects uncropped full-gate 3:2 continuous readout; `0x41` (`bit 0 = 1`, cols `6, 7, 9, 10, 11`) enables the 16:9 vertical window crop.
- **P2S reglist application:** `C_ImagerCtrl_IMX284::SetMode` (`0x6379F380` / `0x63790668`) calls `REGLIST_APPLY_FN` (`0x6379D618` / `0x6378E900`, vtable `+0x100`), which executes a bare `strb` per row into the P2S staging cells (`0x645A1D30..0x645A1FE8` in `dd8f8d0c`; rows 10..13 are `Y_START_LO/HI`, `Y_SIZE_LO/HI`; row 92 `reg 0x00B3 = 0x90` triggers P2S Ch 1 burst).

## 3. Live `.bss` State Indicators (with Physical Camera PAs)

`C_ImagerCtrl_IMX284` static singleton: `0x641E42A4` (`90d515cf`) / `0x64200A48` (`dd8f8d0c`, `PA 0x04200A48`):

| Indicator | `90d515cf` VA | `dd8f8d0c` VA | `dd8f8d0c` PA (`VA - 0x60000000`) | Type / Meaning |
|---|---|---|---|---|
| `C_ImagerCtrl_IMX284+0x11C` | `0x641E43C0` | `0x64200B64` | `0x04200B64` | `u32` active `drive_key` |
| `C_ImagerCtrl_IMX284+0x120` | `0x641E43C4` | `0x64200B68` | `0x04200B68` | `u32` previous `drive_key` |
| `C_ImagerCtrl_IMX284+0x124` | `0x641E43C8` | `0x64200B6C` | `0x04200B6C` | `u32` pending/next `drive_key` |
| `C_ImagerCtrl_IMX284+0x128` | `0x641E43CC` | `0x64200B70` | `0x04200B70` | `u8` active `mode_idx` (`0..18`) |
| `C_ImagerCtrl_IMX284+0x254` | `0x641E44F8` | `0x64200C9C` | `0x04200C9C` | `u8` `ntpal_flag` (`0`=NTSC, `1`=PAL) |
| `C_ImagerCtrl_IMX284+0x00A/B` | `0x641E42AE/AF` | `0x64200A52/53` | `0x04200A52/53` | `u8` prev/active `drive_key` low bytes |
| `rt_t10` (stride `0x30`) | `0x641E4758` | `0x64200EFC` | `0x04200EFC` | `+0x12`=`round(h1*133/72)`, `+0x24`=`round(24*h2/h1)` |
| `rt_t14` (stride `0x78`) | `0x641E4AE8` | `0x6420128C` | `0x0420128C` | `+0x08/0C`=`(h1,v1)`, `+0x50`=`v_act`, `+0x68/6C`=`(h2,v2)` |
| `Lost CAMOUT_V` latch / sticky | — | `0x644B02B9 / BB` | `0x044B02B9 / BB` | `u8` set to `1` on `0x63907E6A` |
| `S-Ele` debug / state bytes | — | `0x6434FD7E / D9AB` | `0x0434FD7E / D9AB` | `u8` bit `0x40` skips `0x63907870` fault store |

## 4. `FE`/`CAMOUT_V` Timing Boundaries and 6K Full-Gate Requirements

- **E0725 / E0728 `FE` vs `Lost CAMOUT_V` boundary:**
  - On stock col 11 (`reg 0x0001 = 0x41`, 16:9 window), all passing runs have `FE max V <= 3445` (`fe_rec_0a`/`fe_rec_19` active height `3392`, `rcv_b_vtot = 3447`).
  - Raising *any* FE vertical end coordinate above stock (`FE max V >= 3453`, i.e. `dy >= +8`) stalls `CAMOUT_V` and triggers `FW: Lost CAMOUT_V` (`0x63907E4E` -> `0x63907B74` latch `0x644B02B9 := 1`).
  - `0x6376E518` / `0xF38513A8..41C` / `0xF39513A8..41C` carry no vertical line limit (`E0728`); the upward `dy > 0` `Lost CAMOUT_V` limit is enforced on the external CAM front-end side when `reg 0x0001 = 0x41` clamps the sensor window.
- **Requirements for 6K Full-Gate (`6000x4000`, `dy = +624`) readout:**
  1. Clear `IMX284` col 11 `reg 0x0001` bit 0 (`0x41 -> 0x40`) so the sensor outputs full-gate 3:2 instead of clamping at `<= 3396` lines.
  2. Set `Y_START = 30`, `Y_SIZE = 4020` in col 11 rows `10..13`.
  3. Advance all `66 x 2` `FE[6]`/`FE[9]` vertical offsets by `+624` (`3392 -> 4016` active, `+0x20E: 5818 -> 6888`), `size_rows[16,17]+0x3C` & `.bss` `rt_t14[16,17]+0x50` (`3376 -> 4000`), and all `6` `rcv_desc` halfwords (`+624`).
  4. Apply lockstep frame timing (`24p`: `(731, 2052)`, `25p`: `(701, 2052)`) in `TIMING_NTSC`/`TIMING_PAL` and `.bss` `rt_t14`.
  5. Arm the `S-Ele` crash guard (`0x63907870`: `0x603F -> 0xBF00` NOP).
