# E0815 -- ILCE-6400 (CXD90045) 10-Bit Pre-IMOLA Pipeline & Multi-Donor Offline Audit

- **ID:** E0815
- **Date:** 2026-12-02
- **Scope:** 100% offline, read-only firmware extraction, cross-device ARMv7 Thumb-2 / MIPS32LE / ARM64 static disassembly, and bounded Unicorn contract verification across `ILCE-6400` (`CXD90045`), `PXW-Z90` (`CXD90045`), `PXW-FS5` (`CXD90014`), `PXW-Z150` (`CXD90014`), `FX2` (`CXD90060`), and 3 encrypted broadcast donors (`PXW-Z280`, `PXW-FX9`, `PXW-FS7`), plus landing the fail-closed 10-bit LSB verification gate (`tools/research/verify_10bit_lsb.py`). RCRAW paths (`0xF3030000`) were excluded by scope; no live camera, USB, `/dev/mem`, or Git remotes were touched.
- **Evidence Tags:** `[O]` direct observation from binary bytes, disassembly, Unicorn replay, or unit test; `[I]` inference grounded in `[O]`; `[A]` assumption or open silicon boundary not directly observable offline.

---

## 1. Executive Verdict

1. **No firmware-programmed `>8-bit` `DEV -> DRAM` YC path exists on `CXD90045` (`[O]` / `[I]`):**
   - Exhaustive auditing of `ILCE-6400` (`CXD90045`) vs. `PXW-Z90 V2.03` (`CXD90045`, native 1080p 10-bit 4:2:2 XAVC-L) proves **0 register/bitfield diffs** across every YC-producing and YC-transporting hardware engine: `CamDev`/`CamDev_HW1/2` (`71/71`), `CamAif` (`11/11`), `CAM-HEAD` (`127/127`), `NR_STL` (`460/460`), `DEV`/`PQD0` (`295/295`), `IIF0/1` (`16/16`), `ARC0/1` (`4/4`), `RC0`/`RC2`/`DST`/`5x DEV RCs` (`1,204 B` table, `bytes_per_pixel` strictly in `{1, 2}`), all `82` `AIF` DMA channels (`984/984 B`), `SPICA0/1` (strictly `2 B/px`), `VFX0/1` (strictly `16 bpp` 8-bit YC `0x10000`), `APL0/1/2` (`1,812 B` setter block) + `DCE`/`DCD` (`21/21` modes set `+0x18 = 0`, 8-bit 50% DPCM), `VPH` (`3,076 B` setter block, sole write ch `0x40` hardcoded `128 B/line`), and `IMOLA` (`161/161` MMIO refs).
   - Full `0xF3000000..0xF3FFFFFF` scan found **0 verified `PXW-Z90`-only MMIO registers** (all 34 raw apparent hits were verified false positives: 15 mid-instruction second halfwords + 19 literal-pool data words).
   - The 10+ bit -> 8-bit narrowing occurs in fixed or firmware-unconfigured silicon inside `DEV` or the `DEV -> AIF/RC0/APL0` YC interface before DRAM.
2. **Complete resolution of the `PXW-Z90` (`CXD90045`) native 1080p 10-bit 4:2:2 XAVC-L paradox (`[O]` / `[I]`):**
   - `PXW-Z90` has no external codec driver (`0` `ExCodec`/`EXCODECTSK` strings) and never produces 10-bit DRAM frames for `IMOLA`.
   - `PXW-Z90` `sfmc_enc_codec_video` (`0x63687572`, identical to `ILCE-6400` `0x63682d2e`) unconditionally hardcodes `input_image_chroma = 0`, rendering `InputFormat = 4` (8-bit 4:2:2 uncompressed) and `InputFormat = 5` (10-bit 4:2:2 packed uncompressed) unreachable. Its `0x3c`-byte VDF pin object (`0x63d0bf0a..0x63d0c0be`) has no `+0x36` (`input_image_bit_depth`) setter, and all writers emit only `compress in {0, 1}` with `bit_depth = 0`.
   - For native 1080p 10-bit 4:2:2 XAVC-L, `PXW-Z90` selects one of 23 `High 4:2:2 10-bit` `CodecConf` rows (`prof=0x7a`, `chroma=2`, `bd=1` -- identical table in `ILCE-6400`) while sending **`BasebandConf.InputFormat = 3`** (stock `APL0` 8-bit 4:2:2 50% DPCM, 64-px aligned, `1.00 B/px`) or `InputFormat = 6` (8-bit 4:2:0 NV12 uncompressed) to `IMOLA`.
   - Inside `IMOLA` MIPS32LE `vcd_firmware.bin` (`SW_VER_12_21_31_0` on `ILCE-6400` vs. `SW_VER_12_22_00_0` on `PXW-Z90`, **0 semantic diffs** across VBB, `cmd_adaptor`, and `BasebandConf`), `VBB_RX` (`0x8000e6c0`) writes independent input format (`0xbf075110 = 3`) and output/internal format (`0xbf075100 = 3` = 10-bit 4:2:2), **skipping `0xbf0751b0` 4:2:2 -> 4:2:0 chroma down-conversion** (which activates only when `InputFormat != 6` AND `0xbf075100 < 2`). The bit-depth check helper `0x8000e074` is dead/uncalled code (`0` `JAL`/pointer refs).
3. **Practical `ILCE-6400` implication (`[I]`):**
   - Because `InputFormat = 3` (`APL0` 50% DPCM) already carries full **8-bit 4:2:2** chroma at **`1.00 B/px`** (and `IMOLA VBB_RX` preserves 4:2:2 when `0xbf075100 = 3`), `ILCE-6400` can match `PXW-Z90`'s exact `High 4:2:2 10-bit` firmware contract **without bypassing `APL0` and without overflowing 4K DMM pools** (`UNIT 0x02d9` = `6x 8,294,400 B` = exact `3840x2160 x 1.00 B/px`), removing the prior `1920x1080` uncompressed `0x2d7` / `0x639265b8` clamp ceiling for 4K 4:2:2 10-bit container experiments.
   - Conversely, achieving **true >8-bit source precision** into `IMOLA` has no firmware-programmed `DEV -> DRAM` path on `CXD90045`; any future claim of true >8-bit video on `ILCE-6400` MUST pass `tools/research/verify_10bit_lsb.py`.

---

## 2. Verified Input Identities & Donor Inventory (`[O]`)

Source inventory: `artifacts/tests/10bit-donors/donor_inventory.json` (18/18 file sizes and SHA-256 hashes independently audited).

| Role / Donor | SoC (Observed) | File Path | Size (B) | Format / Base VA | SHA-256 | Status |
|---|---|---|---:|---|---|---|
| **ILCE-6400 FW 2.00** (target) | `CXD90045` | `artifacts/hardware/av-cam-camera-original.bin` | 16,803,048 | `ORIL v4` @ `0x635C6000` | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` | Baseline target |
| **ILCE-6400 VCD FW** | `CXD90045` | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin` | 5,445,340 | MIPS32LE `0x80000000` (`SW_VER_12_21_31_0`) | `18b06ba859d7849c702b3d77c9e86c9141f29b70c0989aa036758dc8f1c09cb2` | Baseline IMOLA VCD |
| **ILCE-6400 DMM** | `CXD90045` | `firmware/extracted_a6400/firmware.tar_unpacked/0800_appli/setting/DmmConfig.bin` | 77,108 | Binary table (`dmm.ko` `c5cb6257...`, 84,896 B) | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` | Baseline DMM |
| **#1 PXW-Z90 V2.03** (archive) | `CXD90045` | `firmware/PXW-Z90_V203.zip` | 441,653,014 | ZIP -> Packman CAB -> UFU AES-CBC | `8d31ad5013cdcb7466d9ce64d495a4d34487ee6c5b4aae7baffbdd8a3d2bcdcb` | Decrypted (Rank 1) |
| **#1 PXW-Z90 `av-cam.bin`** | `CXD90045` | `firmware/extracted_pxw_z90_v203/unpacked/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 15,606,720 | `ORIL v4` @ `0x635C6000` | `40ee100d79efcfe1df944784cd41acfcb1641a8ba2561216af2a94b2e5ed8e96` | Direct sibling (7/7 MMIO) |
| **#1 PXW-Z90 VCD FW** | `CXD90045` | `firmware/extracted_pxw_z90_v203/unpacked/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/codec/vcd_firmware.bin` | 5,445,340 | MIPS32LE `0x80000000` (`SW_VER_12_22_00_0`) | `80b2cb8ae975518fe258b90b39fe008c79bc2b04bfd91ffb5c8e6d82090f3528` | 0 VBB semantic diffs |
| **#1 PXW-Z90 DMM / libs** | `CXD90045` | `DmmConfig.bin` (80,472 B) / `dmm.ko` (78,704 B) / `libmpr.so` (12,395,764 B) / `libObj.so` (24,164,552 B) | -- | Extracted `nflasha15` + `0800_appli` | `4fc5e916...` / `1f877b57...` / `264eafa3...` / `50a9053a...` | Audited (`0x03d0` = dec) |
| **#2 PXW-FS5 V4.03** | `CXD90014` | `firmware/extracted_pxw_fs5_v403/.../av-cam.bin` (matches `FS5-20261202T080312Z-1-001.zip` dump) | 12,014,616 | `ORIL v4` @ `0x43541000` | `50b9fe88e23f0622517e94f27b1a5bfb1aa83f470f47ba16f85ee97f2ac33b5f` | Decrypted (Rank 2; `9770924a...` / `88d75308...`) |
| **#3 PXW-Z150 V2.02** | `CXD90014` | `firmware/extracted_pxw_z150_v202/.../av-cam.bin` | 12,306,380 | `ORIL v4` @ `0x43541000` | `f604c44979ca667c2c4f32cf1db87505600f04591f1b1ea252fed666cb3c6fc4` | Decrypted (Rank 3; `d87df0ec...`) |
| **FX2 (`nflasha3`)** (ref) | `CXD90060` | `firmware/extracted_fx2/part/nflasha3` | 32,379,904 | FAT12; ARM64 `ORIL v5` @ `foff 0x8c000` | `d1eac348f6ca37f6b1a06a42354d9673ab67cdb6d93cdebacf8023d9f22e9e90` | BIONZ XR IMOLA2 stride ref |
| **#4 PXW-Z280 V6.03** | Encrypted | `firmware/FirmwareData_PXWZ280V603.dat` | 300,100,984 | UFU Gen-4 (`0x81040011`, `fwOff=0x31200`) | `460e7ed12cf602d6fcb72d0d397baa764a3881c559cf2e37e1f181a592d6dccc` | Blocked (missing CBC key) |
| **#5 PXW-FX9 V4.00** | Encrypted | `firmware/PXW-FX9_V400.zip` | 368,673,815 | ZIP -> UFU Gen-4 (`0x81040021`, `fwOff=0x33200`) | `745b3a66e8f6390b936779c9cd9ba3bb614afbcf55833e83778f68d05cf28b61` | Blocked (missing CBC key) |
| **#6 PXW-FS7 V4.31** | Encrypted | `firmware/PXW-FS7_V431_firmware.bin` (`T1/DATA23213`: 106,215,288 B, `abc3f67a...`, 7.9973 b/B) | 106,219,520 | Broadcast TAR `enctype="type2"` | `d0db76493f8130bc9030571a4006b7e621930ba4c2f193667b9ea558c6b136f0` | Blocked (unsupported `type2`) |

---

## 3. Refuted Prior Assumptions (`[O]`)

1. **`YC: CalcDither` (`0x6399b778..0x6399b924`) & `0xF3003900` are NOT `DEV` YC 10->8 dither (REFUTED; Track 1):**
   - Prior roadmap notes (`docs/A6400_VIDEO_QUALITY_GOALS.md`) attributed `YC: CalcDither` (cited mid-function at `0x6399b850`), `YC: GetDitherMode` (`0x63993938`), and `0xF3003900` to `DEV` 10->8-bit YC quantization.
   - All 4 callers (`0x6399b934`, `0x6399c00c`, `0x6399d0c0`, `0x6399d214`) belong exclusively to front-end Lens Shading (`SHD`).
   - `CalcDither` (`0x6399b778`) -> `0x63d57154` -> `0x63ceea50` -> `0x63798124` packs 16 bytes (`12x 1-bit + 4x 4-bit`) and writes **`[DFE_BASE + 0x000A57A4]`** (`LEO SHD` in `DfeCore`) at PC `0x6379817c` (`foff 0x1d217c`), with **0 writes** to `0xF3000000..0xF301FFFF`.
   - `0xF3003900` is **`HEAD SHD`** (`CAM-HEAD`): `0x63d567f4` -> `0x63d5685c` -> `0x63cda9ae` -> `0x63cda86c` writes hardcoded `16x 2-bit` `[0,1,2,3, 0,0,0,0, 0,1,0,1, 2,3,2,3]` = `0xEE4400E4` at PC `0x63cda8c6`.
   - Both `CalcDither` (`Z90 0x638eb218`) and `GetDitherMode` (`Z90 0x638e3538`) are **100% instruction-for-instruction identical** in `PXW-Z90`.
2. **`HdComp0.mod` `0x6393ca76` and `0x6393cb90` (`4 -> 6`) are NOT VFX pixel formats (REFUTED; Track 4):**
   - Disassembly (`Sequence_Movie` `0x6393c9c4` -> `ddl_VfxEffectTransferStart` `0x63a30840` -> `0x63d84f2c` -> `0x639beba8` `pbl_aic_set_dicarb` / `0x639bec8c` `pbl_aic_set_eic0arb`) and Unicorn replay prove they modify **AIC bus arbiter priorities** (`bits[2:0]`: `4 -> 6`, `0x40000474 -> 0x40000476`) on DIC `0xF28040a0`/`0xF2804198` and EIC0 `0xF2805090`/`0xF2805170` for `VFX0` Input0 (`AIF ch 0x41`) and Output0 (`AIF ch 0x44`). Changing `adds r2, #3` -> `adds r2, #1` merely preserves adjacent `pri1 = 7`.
   - True VFX plane formats (`0x63a320d8`, 44/44 B identical across `ILCE-6400`, `PXW-Z90`, `PXW-FS5`, `PXW-Z150`) allow only `0x10000` (`16 bpp`, 8-bit YC 4:2:2), `0x20000` (`32 bpp`), `0x20001`/`0x20002` (`16 bpp`), `0x30000` (`1 bpp`), `0x40000` (`4 bpp`), `0x40001` (`1 bpp`). Output planes allow only `8` or `16 bpp`, and `0xF3801080`/`0xF3901080` carries only a 1-bit YC flag per output port.
3. **`RC0+0x2004` bits `26, 24, 14, 12` are NOT 10-bit mode bits (Track 2/3):**
   - All four cameras (`ILCE-6400 0x63d7d4e0`, `PXW-Z90 0x63cf16f0`, `PXW-FS5 0x43ba0942`, `PXW-Z150 0x43b922e0`) execute the exact same 12-byte sequence `bic r3, r3, #0x5000000; bic r3, r3, #0x4000; bfc r3, #12, #1` unconditionally clearing bits `26, 24, 14, 12`, explaining live failures `C0062`-`C0065`.
   - Every `RC` DMA stride subhandler calls `0x63d7d70a`, returning only `1` (`fmt==1`) or `2` B/px (never `2.5`).
4. **DMM Unit ID vs. Extent ID clarification (Track 2/3):**
   - `SSYC` stores DMM Unit IDs (`720/720 B` identical `ILCE-6400` vs. `PXW-Z90`).
   - `UNIT 0x02d9` (`ext 0x3f1`, `6x 8,294,400 B` in `ILCE-6400`; `5x 8,294,400 B` in `PXW-Z90`) fits `1080p` 10-bit packed (`5,184,000 B`, `+3.11 MB` headroom) AND fits `3840x2160` 4K `APL0` 50% DPCM (`1.00 B/px` = `8,294,400 B`).
   - `UNIT 0x02d7` (`ext 0x3ef`) is `2x 9,295,872 B`; `UNIT 0x02da` is absent (`ext 0x2da` = `UNIT 0x0243`, `2x 16,588,800 B`); `ext 0x4ab` = `UNIT 0x0369` (`4x 16,588,800 B`, IMOLA decoder playback, still `4.15 MB` too small for uncompressed 4K 10-bit `20,736,000 B`); `PXW-Z90` `UNIT 0x03d0` (`ext 0x520`, `6x 5,184,000 B`, absent in `ILCE-6400`) is IMOLA 1080p 10-bit decoder playback (`imola_dec_state.cpp`), not recording.

---

## 4. End-to-End `CXD90045` Hardware & `IMOLA` Format Map (`[O]`)

### 4.1 Upstream Engines (`DEV` -> `AIF` -> `RC` / `APL0` / `VFX` / `SPICA` / `VPH`)

| Engine / Range | Verified Contract (Unmodified `ILCE-6400` & Donors) | `Z90` vs `A64` Diff | `>8-bit` YC Output? |
|---|---|---|---|
| `CamDev` / `CamDev_HW1/2` / `CamAif` (`0xF3000C00..0xF30024FF`) | Mode `0..4 << 16`, 19+38 geometry regs, `CamAif` modes `{2, 5}` (`0xF3002400 = 0x0 / 0x100`) | 0 diffs (82/82 regs) | No |
| `DEV` / `PQD0` (`0xF3015000..0xF3015FFF`, 12 `Dev*Setter` classes) | 295 unique regs (`DevYcSetter` 23 regs max 9-bit `0x1FF`; `DevYcpSetter` 4 regs; `0xF3015700..FF` empty); `FS5 - A64 = 0`, `Z150 - A64 = 0` | 0 diffs (295/295 regs) | No |
| `AIF` DMA (`pbl_aif_set_func_inner`, 82 channels, `984 B` table) | Byte-stream agnostic (`+0x20` addr, `+0x24` raw byte line len e.g. `4800`, 4x 2D windows); `186/186 B` identical on `CXD90045` (`182/186` on `CXD90014`, IIB base `0x60000000` vs `0xFF000000`) | 0 diffs (82/82 ch) | Agnostic (no packing) |
| `RC0` / `RC2` / `DST` / `5x DEV RCs` (`0xF388/98/50/0A..1C`) | Shared `1,204 B` table (`RC1` absent); `bytes_per_pixel` in `{1, 2}`; `RC+0x2004` clears bits `26,24,14,12`; `DST` absent in `FS5`/`Z150` | 0 functional diffs | No |
| `APL0/1/2` + `pbl_dce` / `pbl_dcd` (`0xF385/95/A50000`) | 3DNR/HME + 64-px 8-bit 50% DPCM; `1,812 B` APL setters & `28 B` DCE/DCD core identical `A64 == Z90 == FS5`; `21/21` valid modes set `+0x18 = 0` (`+0x18 = 1` exists only in register self-tests) | 0 diffs (`21/21` rows) | No |
| `VFX0/1` (`0xF380/0xF390`) & `SPICA0/1` (`0xF381/0xF391`) | `VFX` 27 fns (1,671 insns), `0x10000` 16 bpp only; `SPICA` 2D Q11 warp hardcoded `(w*h) << 1` = `2 B/px` | 0 semantic diffs | No |
| `VPH` (`0xF344xxxx`), `IIF0/1` (`0xF312xxxx`), `ARC0/1` (`0xF301/111xxx`) | `VPH` `3,076 B` setters identical; 7R + 1W (`ch 0x40`, sole caller `0x63a67b58` hardcodes `line_len = 0x80` = `128 B`); `IIF` 16/16; `ARC` 4/4 | 0 diffs | No |

### 4.2 Complete `IMOLA` `BasebandConf.InputFormat = 0..6` Contract (`ARM` + `MIPS32LE VCD` + `FX2 XR`)

`create_imola_enc_start_param` (`A64 0x639d6c98` == `Z90 0x6391bb6c`) and `IMOLA` `vcd_firmware.bin` (`A64 0x80118c98` == `Z90 0x80118ca4`, `VBB_RX` `0x8000e6c0`, width align `0x8000e7f8`):

| `InputFormat` (`0xbf075110`) | ARM `(compress, chroma, bd)` | VBB Chroma & Planes | Bit Depth | Compression & VBB Align (`0x8000e7f8`) | FX2 Ratio (`foff 0x47eca4`) | Stride @ 1920px | `0xbf0751b0` Downcon (`out=420` / `out=422`) | Reachable in Stock `Z90` / `A64`? |
|---:|---|---|---|---|---|---:|---|---|
| `0` | `(2, any, 0)` | 4:2:2 (1-plane) | 8-bit | 32-px comp (2:1), align `32` | `1/1 = 1.00 B/px` | `1920` | ON (`0x2`) / OFF | No (no `CXD90045` producer) |
| `1` | `(2, any, 1)` | 4:2:2 (1-plane) | 10-bit | 32-px comp (2.5:1), align `32` | `1/1 = 1.00 B/px` | `1920` | ON (`0x2`) / OFF | No (no `CXD90045` producer) |
| `2` | `(3, any, 1)` | 4:2:2 (1-plane) | 10-bit | 32-px comp (2:1), align `32` | `5/4 = 1.25 B/px` | `2400` | ON (`0x2`) / OFF | No (no `CXD90045` producer) |
| **`3`** | **`(1, any, any)`** | **4:2:2 (1-plane)** | **8-bit** | **64-px `APL0` 50% DPCM, align `64`** | **`1/1 = 1.00 B/px`** | **`1920`** | **ON (`0x2`) / OFF** | **YES (stock `APL0` Movie & Z90 XAVC-L)** |
| `4` | `(0, 1, 0)` | 4:2:2 (1-plane) | 8-bit | Uncompressed UYVY, align `2` | `2/1 = 2.00 B/px` | `3840` | ON (`0x2`) / OFF | No (`chroma=0` hardcoded; patched by `HdComp0`) |
| `5` | `(0, 1, 1)` | 4:2:2 (1-plane) | 10-bit | Uncompressed 40-bit packed, align `2` | `5/2 = 2.50 B/px` | `4800` | ON (`0x2`) / OFF | No (`chroma=0` hardcoded; live-verified `C0061`) |
| **`6`** | **`(0, 0, any)`** | **4:2:0 (2-plane NV12)** | **8-bit** | Uncompressed semi-planar, align `2` | `1/1 = 1.00 B/px` | `1920` | OFF / OFF | **YES (`compress=0` stock fallback)** |
| `>= 7` | Unreachable | Rejected (`0x301e`) | -- | `CXD90045` hard ceiling (`sltiu $v0, $a0, 7`) | XR-only `8..15` (`13=5/4`, `14=6/4`) | -- | -- | Rejected by `vcd_firmware.bin` |

### 4.3 `PXW-FS5` / `PXW-Z150` (`CXD90014`) Architecture Finding (`[O]`)

Both `PXW-FS5 V4.03` and `PXW-Z150 V2.02` run a dual-codec architecture absent from `CXD90045`: internal `Mojito` (`Zima`) plus external PCIe codec LSI **`Beaune`** (`ExCodecEnc` / `EXCODECTSK`, `McSyncSetMode` `0x43623480..0x43623844` setting `MC0 = 1 (Beaune)` for `3840x2160` and primary `1080p` modes) plus external SDI/HDMI TX `Furud`. `CXD90014` feeds `Beaune` over `VIO_VOUT`/`IIB` (`VioCtrlDriver`), not `IMOLA` DRAM DMA, while sharing the identical 8-bit `DEV` (`+0x15000`), `RC`, `AIF`, `VFX`, and `APL0`/`DCE` register contracts.

---

## 5. Verification Receipts & Reproducibility (`[O]`)

All **35 bounded Unicorn contracts (6 + 7 + 4 + 6 + 4 + 8)** and **29 unit tests** (plus an independent 37-case adversarial stress suite with 0 FP / 0 FN) executed offline and passed:

| Suite | Track / Report | Script & Receipt JSON | Command | Result |
|---|---|---|---|---|
| Track 1 (`DEV` / `CalcDither` / `CamAif`) | `artifacts/tests/10bit-dev/track1_dev_dither_report.md` | `unicorn_verify_dev.py` / `unicorn_receipts.json` | `py -3.12 artifacts/tests/10bit-dev/unicorn_verify_dev.py` | **6/6 PASS** |
| Track 2/3 (`RC0` / `AIF` / `DMM` / `SSYC`) | `artifacts/tests/10bit-rc-aif/TRACK2_3_REPORT.md` | `verify_rc_aif_contracts.py` / `unicorn_verification_receipt.json` | `$env:PYTHONPATH="venv\Lib\site-packages"; C:\Python314\python.exe artifacts\tests\10bit-rc-aif\verify_rc_aif_contracts.py` | **7/7 PASS** |
| Track 4 (`VFX` / `AIC` / `IMOLA` ARM+MIPS) | `artifacts/tests/10bit-vfx-imola/vfx_imola_report.md` | `unicorn_verify_vfx_imola.py` / `unicorn_receipts.json` | `C:\Python314\python.exe artifacts\tests\10bit-vfx-imola\unicorn_verify_vfx_imola.py` | **4/4 PASS** |
| Phase 2C (`APL0` / `DCE` / `DCD` / `VPH` / `SPICA`) | `artifacts/tests/10bit-dce-vph/PHASE2C_DCE_VPH_REPORT.md` | `verify_dce_vph_contracts.py` / `unicorn_receipts.json` | `$env:PYTHONPATH="venv\Lib\site-packages"; C:\Python314\python.exe artifacts\tests\10bit-dce-vph\verify_dce_vph_contracts.py` | **6/6 PASS** |
| Phase 2B (`vcd_firmware.bin` VBB `0..6`) | `artifacts/tests/10bit-vcd-formats/phase2b_vcd_formats_report.md` | `unicorn_verify_vcd_vbb.py` / `unicorn_vcd_receipts.json` | `C:\Python314\python.exe artifacts\tests\10bit-vcd-formats\unicorn_verify_vcd_vbb.py` | **4/4 PASS** |
| Phase 2A (`PXW-Z90` trace + `VBB_RX` + dead `0x8000e074`) | `artifacts/tests/10bit-z90-trace/phase2a_z90_10bit_report.md` | `unicorn_verify_z90.py` / `unicorn_receipts.json` | `py -3.12 artifacts/tests/10bit-z90-trace/unicorn_verify_z90.py` | **8/8 PASS** |
| 10-Bit LSB Verification Gate (landed) | `tools/research/verify_10bit_lsb.py` (`33f45369...`) | `tests/test_verify_10bit_lsb.py` (`074227da...`) | `.\venv\Scripts\python.exe -m unittest tests.test_verify_10bit_lsb -v` | **29/29 PASS** |

### Local Clip Baseline Check (`[O]` / `[I]`)

- `[O]` Checked the workspace and `artifacts/` for `C0060.MP4`, `C0061.MP4`, `C0066.MP4`, and `C0067.MP4`: **none of those four clips exist locally in the workspace**.
- `[O]` One existing local `ILCE-6400` `High 4:2:2` `yuv422p10le` (`bits_per_raw_sample=10`, `1920x1080`, 12 frames) clip was found at `artifacts/tests/opengate-hd-20261201/K4_32_10bit422/B_patched/C0104.MP4` (`SHA-256 = e7c0fd24d3b368870be0b705dfff8aef33e04ee671a825385dd69125b4968184`). Running `C:\Python314\python.exe -m tools.research.verify_10bit_lsb artifacts\tests\opengate-hd-20261201\K4_32_10bit422\B_patched\C0104.MP4 --max-frames 8` read-only returned `EXIT=0` (`TRUE_10BIT_SIGNAL` on Y/Cb/Cr: Y `entropy=2.000`, `min_lockstep=+0.258`, `min_run_prog=+1.131`; Cb `entropy=1.989`, `min_lockstep=+0.530`; Cr `entropy=1.984`, `min_lockstep=+0.420`). (Note: invoking WinGet's `ffprobe.exe` shim from `.\venv\Scripts\python.exe` returned `rc=3221225794`; system `C:\Python314\python.exe` executed `ffprobe`/`ffmpeg` cleanly.)
- `[I]` **Critical measurement caveat (lossy 10-bit H.264 reconstruction vs. pre-IMOLA baseband):** `C0104.MP4` was recorded via `hd_comp0.spec` (8-bit `InputFormat = 4` UYVY baseband into 10-bit `High 4:2:2` H.264), yet its decoded `yuv422p10le` frames exhibit smooth 10-bit LSB continuity because 10-bit H.264 DCT quantization and 10-bit in-loop deblocking interpolate continuous 10-bit reconstructed gradients. Therefore, `verify_10bit_lsb.py` is definitive for **uncompressed pre-IMOLA DRAM / raw `yuv422p10le` captures** (or lossless QP=0 streams), whereas on lossy 10-bit H.264 MP4s it measures decoded 10-bit codec reconstruction precision rather than proving `>8-bit` pre-IMOLA sensor/ISP input.

---

## 6. Assumptions, Open Silicon Boundaries, and Next Steps (`[A]` / `[I]`)

- **Open silicon boundaries (untestable offline without physical hardware):**
  1. The silicon effect of setting `DCE+0x18 = 1` (never written by production firmware on `ILCE-6400`, `PXW-Z90`, or `PXW-FS5`; present only in register self-tests).
  2. The exact bit ordering inside each 5-byte (40-bit) pixel pair of `IMOLA InputFormat = 5` (performed in VBB silicon DMA, not MIPS CPU loops; stride `5/2 = 2.50 B/px` = `4800 B/line` is verified).
  3. Whether any undocumented silicon register bit outside all shipped `CXD90045` firmwares exists in `DEV`/`RC0`/`DCE`.
  4. Unpacked encrypted broadcast donors (`PXW-Z280`, `PXW-FX9`, `PXW-FS7`) remain unreadable offline without their respective decryption keys/formats.
- **Next engineering boundary:**
  1. Validate full `3840x2160` **4K `High 4:2:2 10-bit`** on `ILCE-6400` using stock `APL0` `InputFormat = 3` (`UNIT 0x02d9`, `1.00 B/px`, zero `APL0` bypass, matching `PXW-Z90`'s exact firmware contract), then audit output clips with `tools/research/verify_10bit_lsb.py`.
  2. Keep `tools/research/verify_10bit_lsb.py` as the mandatory fail-closed gate for any future claim of true >8-bit source precision.
