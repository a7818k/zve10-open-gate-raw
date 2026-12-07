# ILCE-6400 `av-cam.bin` HD `3:2 -> 1920x1080` Caller Trace & Minimal RAM Patch Specification

- **Primary map image:** `artifacts/qemu-a6400/capture-20261117/run/av-cam.bin` (`SHA-256: 90d515cf...`, base `0x635C6000`)
- **Physical camera image:** `artifacts/hardware/av-cam-camera-original.bin` (`SHA-256: dd8f8d0c...`, base `0x635C6000`, `PA = VA - 0x60000000`)
- **Map ledger:** [`docs/avcam-map/og-isp-hd-3to2-caller-map.jsonl`](og-isp-hd-3to2-caller-map.jsonl)
- **Verification (`[OFFLINE]`):** Static Thumb-2 disassembly, cross-build translation via `tools.research.avcam_xbuild`, byte-exact checks against both images, and Cortex-A5 Unicorn execution. No live camera or USB hardware was accessed.

---

## 1. Backwards Caller Trace (`[OFFLINE]`)

### 1.1 LiveView / HD Movie Resizer & `ExlHelper_CalcCrop` Chain
```
Sequence_MovieSplit.cpp (0x63917084 @ 0x63917B2C)
  └─> Sequence_Common::Sync_SetCamCore (0x63902874 / dd8f8d0c 0x639115C4)
        ├─> 0x63755FE8 (dd8f8d0c 0x63764D00) [@ 0x63902DC2, 0x63903048, 0x63903142]
        │     └─> 0x63CBCA06 (dd8f8d0c 0x63CCE3D2) [tail-call 0x63756046]
        │           ├─> 0x63CBC526 -> 0x63CBDD32 -> 0x63762F60 (CamCore drive_key lookup)
        │           │     ├─ drive_key=0x44 (Mode 10): 0x63E01E8C / dd8f8d0c 0x63E14414
        │           │     └─ drive_key=0x05/0x07 (HD): 0x63E02E4C / dd8f8d0c 0x63E153D4
        │           └─> 0x637605F4 (dd8f8d0c 0x6376F30C) [@ 0x63CBCB0A]
        │                 ├─> 0x6375F464 (Q16/Q17 crop step)
        │                 ├─> 0x6375F740 (H/V resizer input window) [@ 0x6376076A, 0x63760790]
        │                 └─> 0x63CD0866 (ExlHelper_CalcCrop) [@ 0x637607DC]
        │                       **HARDCODED r0=0, r1=1 (output_aspect=1, 16:9)**
        └─> 0x63CBB6B0 (12 vtables 0x644F923C..0x644F972C) -> 0x63CD0DCE (dd8f8d0c 0x63CE279A)
              ├─> 0x6375F740 (H/V resizer input window) [@ 0x63CD0E7A, 0x63CD0EA0]
              └─> 0x63CD0866 (ExlHelper_CalcCrop) [@ 0x63CD0EE4]
                    **HARDCODED r0=0, r1=1 (output_aspect=1, 16:9)**
```

### 1.2 Q14 Step/Phase (`0x635C8518`) & `0x6375F4F4` Chain
- `0x635C8518` (`dd8f8d0c 0x635C8518`) is called by:
  - `0x637607F0` (`0x6376F508`, `@ 0x63760F56`) and `0x63761458` (`0x63770170`, `@ 0x63761976`) inside `0x63CD0EF0` (`0x63CE28BC`, Still/AfterCap path: `0x638D1DA0`/`0x638DC350` -> `0x63755D04` -> `0x637562D0` -> `0x63760498` -> `0x63CD0EF0`).
  - `0x63761D34` (`0x63770A4C`, `@ 0x63761D7A`) from `0x63757670`, `0x63757A38`, `0x63CD04B2`.
- `0x6375F4F4` (`dd8f8d0c 0x6376E20C`) is tail-called from `0x63CD091A` (`@ 0x63CD091E`) inside `0x63CD0EF0` and `0x63CD1002`. It reads `output_aspect` at `[r0, #0x70]` (`0x6375F526`) and forces `r3 = 1` when `output_aspect == 1` (`0x6375F562..0x6375F566`).

---

## 2. Where `1332` Vertical Lines Are Cropped / `16:9` Is Forced (`[OFFLINE]`)

1. **Sensor readout (`GetInfo_MainLsi.cpp`, `0x638F6B30` / `dd8f8d0c 0x63905880`):**
   - Stock HD movie selects `drive_key = 0x05` (Mode 11, 25p/30p/60p) or `0x07` (Mode 12, 24p), which use IMX284 col 6 (`reg 0x0001 = 0x41` 16:9 window, `1996x1122`).
   - `Mode 10` (`drive_key = 0x44`, col 12) reads full-gate `3:2` `1996x1332` (`reg 0x0001 = 0x40`, NTSC `(660, 1820)` = 29.97p, PAL `(660, 2180)` = 25p).
2. **`CamCore` descriptor `0x63E01E8C` (`dd8f8d0c 0x63E14414`) for `drive_key = 0x44`:**
   - Returned by `0x63762F60` (`@ 0x6376308A..0x63763094`).
   - Sensor-side blocks (`+0x00`, `+0x14`, `+0x28`, `+0xA8`, `+0xBC`) are `1996x1332`, **but ISP/CamCore blocks `+0x3C`, `+0x50`, `+0x6C`, `+0x80` (`raw_cut` -> `r4+0x540`), `+0x94` crop to `1600x1188`**, `+0xD0..+0xD8` = `(1600, 1188, 400, 297)`, `+0x108+0x164+0x24` = `(1195, 1591)`, and `+0x108+0x1E8` = `1` (`16:9` aspect).
3. **Hardcoded `output_aspect = 1` (`16:9`) in `ExlHelper_CalcCrop` callers:**
   - `0x637607DA` (`dd8f8d0c 0x6376F4F2`) in `0x637605F4`: `movs r1, #1` (`01 21`).
   - `0x63CD0EE2` (`dd8f8d0c 0x63CE28AE`) in `0x63CD0DCE`: `movs r1, #1` (`01 21`).

---

## 3. Minimal `dd8f8d0c` RAM Patch Sites for Anamorphic 3:2 in `1920x1080` (`[OFFLINE]`)

All `PA = VA - 0x60000000`. No `libmpr.so` changes are required; the encoder continues to receive `1920x1080` frames with `PAR = 27:32` (`DAR = 3:2`).

| Site | `90d515cf` VA | `dd8f8d0c` VA | `dd8f8d0c` PA | Stock Bytes | Patch Bytes | Role |
|---|---|---|---|---|---|---|
| `GetInfo_MainLsi` 24p `drive_key` | `0x638FB0CC` | `0x63909E1C` | `0x03909E1C` | `0720` | `4420` | `moveq r0, #0x44` (Mode 10) |
| `GetInfo_MainLsi` 25p `drive_key` A | `0x638FB1C0` | `0x63909F10` | `0x03909F10` | `0520` | `4420` | `moveq r0, #0x44` (Mode 10) |
| `GetInfo_MainLsi` 25p `drive_key` B | `0x638FB1D4` | `0x63909F24` | `0x03909F24` | `0520` | `4420` | `moveq r0, #0x44` (Mode 10) |
| `GetInfo_MainLsi` 25p `drive_key` C | `0x638FB256` | `0x63909FA6` | `0x03909FA6` | `0520` | `4420` | `movs r0, #0x44` (Mode 10) |
| `GetInfo_MainLsi` 30p/60p `drive_key` | `0x63D3C06C` | `0x63D4DA98` | `0x03D4DA98` | `0520` | `4420` | `moveq r0, #0x44` (Mode 10) |
| `0x637605F4` `ExlHelper_CalcCrop` aspect | `0x637607DA` | `0x6376F4F2` | `0x0376F4F2` | `0121` | `0021` | `movs r1, #0` (`output_aspect=0`, 3:2) |
| `0x63CD0DCE` `ExlHelper_CalcCrop` aspect | `0x63CD0EE2` | `0x63CE28AE` | `0x03CE28AE` | `0121` | `0021` | `movs r1, #0` (`output_aspect=0`, 3:2) |
| `CamCore` `0x44` `+0x3C,+0x50` (40 B) | `0x63E01EC8` | `0x63E14450` | `0x03E14450` | `5006a804...` | `(2008,1336,0,0,2008,1336,4,2,1996,1332) x2` | Uncrop `1600x1188` -> `1996x1332` |
| `CamCore` `0x44` `+0x6C,+0x80,+0x94` (60 B) | `0x63E01EF8` | `0x63E14480` | `0x03E14480` | `6006a804...` | `(2024,1336,8,0,2008,1336,12,2,1996,1332) x3` | Uncrop `raw_cut` -> `1996x1332` |
| `CamCore` `0x44` `+0xD0..+0xDC` (16 B) | `0x63E01F5C` | `0x63E144E4` | `0x03E144E4` | `4006a404900129010000000090012901` | `(1996,1332,499,333,0,0,499,333)` | Uncrop `1600x1188` -> `1996x1332` |
| `CamCore` `0x44` `+0x108+0x164+0x24` (4 B) | `0x63E0211C` | `0x63E146A4` | `0x03E146A4` | `ab043706` | `3b05bf07` | `max_in=(1339, 1983)` (`1336+3, 1996-13`) |
| `CamCore` `0x44` `+0x108+0x1E8` (4 B) | `0x63E0217C` | `0x63E14704` | `0x03E14704` | `01000000` | `00000000` | Default `output_aspect=0` (3:2) |
