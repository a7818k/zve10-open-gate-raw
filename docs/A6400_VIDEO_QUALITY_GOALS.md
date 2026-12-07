# ILCE-6400 (`CXD90045`) Video Quality Goals & Roadmap

## 1. Hardware Boundary Summary (`DEV -> RC0 -> APL0 -> IMOLA`)

Offline static analysis of `artifacts/hardware/av-cam-camera-original.bin` (`ORIL v4` @ `0x635c6000`), multi-donor cross-checks against `PXW-Z90 V2.03` (`CXD90045`, native 1080p 10-bit 4:2:2 XAVC-L), `PXW-FS5 V4.03` / `PXW-Z150 V2.02` (`CXD90014`), and `FX2` (`CXD90060`) in [E0815](evidence/0815-a6400-cxd90045-10bit-pre-imola-donor-audit.md) (35/35 Unicorn contracts PASS), and live `ILCE-6400` hardware experiments (`C0060.MP4`-`C0067.MP4`) establish the exact bit-depth boundary of the `CXD90045` Movie YC pipeline:

- **`IMOLA` (`0xF3422000`) supports 10-bit 4:2:2 H.264 natively in stock firmware:**
  - Verified live in `C0060.MP4` (`HdComp0.mod`): `High 4:2:2`, `Level 4.1`, `1920x1080`, `yuv422p10le`, `24000/1001`, 0 dropped frames, clean LiveView.
  - Verified live in `C0061.MP4` and offline in ARM + MIPS32LE `vcd_firmware.bin` (`E0815`): `IMOLA InputFormat = 5` accepts real 10-bit packed 4:2:2 input (`2.5` B/px = `4800` B/line, 16-byte stride aligned), while `InputFormat >= 7` is rejected (`0x301e`).
  - **Key `PXW-Z90` (`CXD90045`) discovery (`E0815`):** `IMOLA InputFormat = 3` (stock `APL0` 50% DPCM, 64-px aligned, `1.00` B/px) carries **full 8-bit 4:2:2 chroma** (NOT 4:2:0). When `CodecConf` selects `High 4:2:2 10-bit` (`prof=0x7a`, `chroma=2`, `bd=1`), `IMOLA VBB_RX` (`0x8000e6c0`) writes `0xbf075110 = 3` and `0xbf075100 = 3` and **skips `0xbf0751b0` (4:2:2 -> 4:2:0 down-conversion)**. This is the exact mechanism Sony ships in `PXW-Z90` for native 1080p 10-bit 4:2:2 XAVC-L -- meaning `ILCE-6400` can keep **full 4:2:2 chroma at `1.00 B/px` WITHOUT bypassing `APL0` and WITHOUT overflowing 4K DMM pools (`UNIT 0x02d9` = `6x 8,294,400 B` = exact `3840x2160 x 1.00 B/px`)**.
- **`DEV -> AIF -> RC0 / APL0 / VFX` has NO firmware-programmed `>8-bit` YC-to-DRAM path on `CXD90045` (`E0815`):**
  - Every `CamCore`/`DEV` accessor (`0xF3000000..0xF301FFFF`, 964/964 regs), `CamDev_HW1/2`, `CamAif`, `DevYcSetter` (23 regs, max 9-bit `0x1FF`), `IIF0/1`, `ARC0/1`, `RC0`/`RC2`/`DST`/`5x DEV RCs` (`bytes_per_pixel` in `{1, 2}`), all 82 `AIF` channels, `SPICA0/1` (`2 B/px`), `VFX0/1` (`0x10000` 16 bpp only), `APL0/1/2` + `DCE`/`DCD` (`+0x18 = 0`, 8-bit 50% DPCM), and `VPH` has **0 register diffs** between `ILCE-6400` and `PXW-Z90` (0 verified Z90-only `0xF3xxxxxx` MMIO registers).
  - **Refuted prior assumption (`CalcDither` / `0xF3003900`, `E0815`):** `YC: CalcDither` (true entry `0x6399b778..0x6399b924`, previously cited mid-function at `0x6399b850`) and `YC: GetDitherMode` (`0x63993938`) are **front-end Lens Shading (`LEO SHD`)** routines writing `[DFE_BASE + 0xA57A4]` (`PC 0x6379817c`), and `0xF3003900` (`0xEE4400E4`) is hardcoded **`HEAD SHD`** (`CAM-HEAD`) -- NOT `DEV` YC 10->8-bit quantization. Both are instruction-for-instruction identical in `PXW-Z90`. The 10+ bit -> 8-bit narrowing occurs in fixed/unconfigured silicon inside `DEV` or the `DEV -> AIF/RC0/APL0` YC interface.
  - **Refuted prior assumption (`HdComp0.mod` `0x6393ca76`/`0x6393cb90`, `E0815`):** Those `4 -> 6` patches modify **AIC bus arbiter priorities** (`0x40000474 -> 0x40000476` on DIC `0xF28040a0`/`0xF2804198` and EIC0 `0xF2805090`/`0xF2805170`), NOT VFX pixel formats.
  - `pbl_aif_set_func` (`0x639bfee8` -> `0x639be72c`, `186/186 B` identical in `PXW-Z90`) is byte-stream agnostic DMA with no pixel bit-depth packing.
  - `RC0+0x2004` control bits `26, 24, 14, 12` (`C0062`-`C0065`) are unconditionally cleared (`bic #0x5000000; bic #0x4000; bfc #12, #1`) across `ILCE-6400`, `PXW-Z90`, `PXW-FS5`, and `PXW-Z150`.
  - `PXW-FS5` and `PXW-Z150` (`CXD90014`) use an external PCIe codec (`Beaune`) over `VIO_VOUT`/`IIB` (absent on `CXD90045`); `FX2` (`nflasha3`, BIONZ XR `CXD90060`) adds XR-only `IMOLA2` `InputFormat = 13/14` and removes `DevYcSetter`/`CalcDither`/`rcct_DistCorrectionV`.
- **Mandatory 10-bit verification gate (`tools/research/verify_10bit_lsb.py`):**
  - Container metadata (`yuv422p10le`, `bits_per_raw_sample=10`) does NOT prove true >8-bit source precision (stock `PXW-Z90` encodes 8-bit 4:2:2 `InputFormat = 3` into a 10-bit `High 4:2:2` bitstream, and lossy 10-bit H.264 DCT/deblocking interpolates smooth 10-bit reconstructed LSBs in decoded MP4s as observed on `C0104.MP4` in `E0815`).
  - Any future claim of true >8-bit sensor/ISP precision MUST be validated offline on **uncompressed pre-IMOLA DRAM / raw `yuv422p10le` captures** (or lossless QP=0 captures) with `python -m tools.research.verify_10bit_lsb <raw_yuv_or_clip>` (29/29 unit tests PASS; fail-closed rejection of zero-padded, bit-replicated, Bayer-dithered, and noise-masked 8-bit signals).

> Note: True 11-bit `cRAW2` RAW video capture (`0xF3030000`) is explicitly deferred; this roadmap focuses on maximizing the visual quality of the `DEV -> RC0 -> APL0 -> IMOLA (High 4:2:2 10-bit)` H.264 pipeline.

---

## 2. Quality Roadmap (`DEV -> RC0 -> APL0 -> IMOLA High 4:2:2 10-bit`)

### Pillar 1 -- Bitrate Boost (`100-150M` 1080p, `150-200M` 4K) + Native 4K `High 4:2:2 10-bit` via `InputFormat = 3` (Active Target)
- Upgrade `HdComp0.mod` beyond `1080p 50M` (`C0060.MP4`):
  - Raise `IMOLA` target/max bitrate in `1080p` (`100-150 Mbps`) and `4K` (`150-200 Mbps`) so fine tonal transitions and micro-textures are preserved instead of being quantized into macroblocks/banding.
  - **New 4K 4:2:2 10-bit path unlocked by `E0815` (`PXW-Z90` contract):** Keep stock `APL0` 50% DPCM (`InputFormat = 3`, `1.00 B/px`, `UNIT 0x02d9` = `6x 8,294,400 B` = exact `3840x2160` 4K frame size) instead of bypassing `APL0` to `2.00 B/px` uncompressed `UYVY` (`InputFormat = 4`). Because `InputFormat = 3` is already **8-bit 4:2:2** and `IMOLA VBB_RX` skips `0xbf0751b0` down-conversion when `CodecConf` is `High 4:2:2 10-bit`, full **`3840x2160` 4K 24p/25p/30p `High 4:2:2 10-bit`** fits inside `UNIT 0x02d9` with zero `APL0` bypass and zero DMM pool overflow (`IMX284` Mode 16 `6000x3376` 6K-oversampled readout).

### Pillar 2 -- Front-End Shading (`CalcDither` Refuted -- Re-Scoped)
- **Superseded (`E0815`):** Prior Pillar 2 proposed forcing `YC: GetDitherMode` (`0x63993938`) to `DitherMode = 2` to keep `DEV` `10->8` YC dithering always ON. Track 1 (`E0815`) proved `GetDitherMode` / `CalcDither` (`0x6399b778`) control front-end **`LEO SHD` Lens Shading** (`DFE_BASE + 0xA57A4`), NOT `DEV` YC quantization. Do NOT patch `0x63993938` expecting `DEV` YC dither changes.

### Pillar 3 -- Custom 10-bit `EC_GAMMA` (`PA 0x04427840`) & 3DLUT (`0xF300C000`) Inside `DEV`
- `DEV` performs 3DLUT and `EC_GAMMA` shaping in 10+ bit prior to fixed/unconfigured silicon narrowing to 8-bit.
- Tuning the 10-bit curve/LUT in-camera reduces post-production stretching of the 8-bit `DEV` output, minimizing shadow/sky banding.

### Pillar 4 -- Full-Range (`0-255`) Luma/Chroma + VUI `video_full_range_flag = 1`
- Legal range (`16-235`) discards ~14% of 8-bit luma code values (`220` vs `256` levels). Full-range signaling and output adds +16% tonal steps directly out of `DEV`.

### Pillar 5 -- Movie Noise Reduction (`APL`) & Sharpening Tuning
- Softening aggressive temporal NR (`APL0`, `0xF3850000`) in Movie mode preserves organic sensor grain and fine detail while keeping `APL0` `InputFormat = 3` 4:2:2 compression active.

---

## 3. Verified Progress (2026-12-01 to 2026-12-02)

- **`C0066.MP4` (`1080p 24p` `High 4:2:2` `10-bit` @ `111.68 Mbps`):**
  - Verified clean LiveView, `1920x1080`, `yuv422p10le`, `bits_per_raw_sample=10`, `84` frames (`3.505 s`), `0` dropped frames (`unique packet durations: {'1001'}`), `50.34 MB`.
- **`C0067.MP4` (`XAVC S 4K 24p 100M` mode -> `6K`-oversampled `1080p 24p` `High 4:2:2` `10-bit` @ `147.21 Mbps`):**
  - Verified clean LiveView, `High 4:2:2`, `Level 5.1`, `yuv422p10le`, `96` frames (`4.005 s`), `0` dropped frames (`unique packet durations: {'1001'}`), `75.50 MB`, crisp 6K-oversampled detail (`hdiff=15.50`, `vdiff=15.94`).
- **4K Uncompressed Buffer Boundary (`UNIT 0x02d7` / `0x02d9` / `0x0369`, clarified in `E0815`):**
  - When bypassing `APL0` to `2.00 B/px` uncompressed `UYVY` (`InputFormat = 4`), `UNIT 0x02d9` (`6x 8,294,400 B`) holds `1920x1080` (`4,147,200 B`) with headroom, which is why Sony's `0x639265b8` clamp caps `APL0`-bypassed `4K` at `1920x1080` (removing the clamp overflows `8,294,400 B` for `3840x2160 x 2 = 16,588,800 B`). `UNIT 0x02da` does not exist in `DmmConfig.bin`, and `ext 0x4ab` (`UNIT 0x0369`, `4x 16,588,800 B`) is an IMOLA decoder playback pool.
  - **2026-12-02 Breakthrough (`E0815`):** With `InputFormat = 3` (`APL0` 8-bit 4:2:2 50% DPCM, `1.00 B/px`), full `3840x2160` 4K 4:2:2 requires exactly **`8,294,400 B`/frame** -- matching `UNIT 0x02d9` (`6x 8,294,400 B`) with zero `APL0` bypass!
- **Multi-Donor Pre-IMOLA Audit & 10-Bit Verification Gate (`E0815`, 2026-12-02):**
  - Completed offline audit across `ILCE-6400`, `PXW-Z90`, `PXW-FS5`, `PXW-Z150`, and `FX2` (35/35 Unicorn contracts PASS; 3 encrypted broadcast donors `PXW-Z280`/`PXW-FX9`/`PXW-FS7` documented as blocked).
  - Landed `tools/research/verify_10bit_lsb.py` and `tests/test_verify_10bit_lsb.py` (29/29 unit tests PASS) as the mandatory verification gate for all 10-bit claims.
