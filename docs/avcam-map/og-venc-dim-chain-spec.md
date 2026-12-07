# Open Gate Video Encoder Dimension & Buffer Validation Chain (`og-venc-dim-chain`)

This specification documents the complete video encoder dimension, buffer selection, and container metadata propagation chain across `av-cam.bin` (`90d515cf...` / `dd8f8d0c...`) and retail ILCE-6400 2.00 `libmpr.so` (`40a86215...` / `bb31351c...`), synthesizing `E0753`, `E0795`, `E0803`, `E0813`, `E0814`, and offline disassembly/Unicorn verification.

## 1. Binary Identities & Cross-Build Deltas

| Binary | Build | SHA-256 (prefix) | Base / Delta |
| --- | --- | --- | --- |
| `av-cam.bin` | Map (updater `nflasha3`) | `90d515cfec8b936f...` | ORIL base `0x635C6000` |
| `av-cam.bin` | Camera (`og` capture) | `dd8f8d0cc74ad4b7...` | ORIL base `0x635C6000` (`PA = VA - 0x60000000`) |
| `libmpr.so` | Updater (`nflasha15`) | `40a86215a4a03d30...` | ELF `p_vaddr = 0` |
| `libmpr.so` | Captured (live dump) | `bb31351cbd546d88...` | `-0xF480` (`MprLibCore`/`ff4`), `-0x1448` (`AviSeqCommon` Gate B) |

## 2. User-Space `libmpr.so` Validation & Container Chain

### 2.1 Gate A: `MprLibCore::GetPictureSize` (`+0x87F6AC` / `+0x87022C`) [OFFLINE]

`MprLibCore::GetPictureSize(MPR::VResolution, uint16_t* w, uint16_t* h)` executes a `tbb [pc, r0]` over `0..12`:
- `0`: `1280x720`, `1`: `1440x1080`, `2`: `1920x1080`, `3`: `3840x2160`
- `5`: `720x480`, `6`: `720x576`, `7`: `640x480`, `8`: `800x480`, `9`: `640x360`, `12`: `480x270`
- `4, 10, 11, >12`: logs `"GetPictureSize() invalid resolution:0x..."` and returns `0` without writing `*w`/`*h`.
- **Gate for `1620x1080` / `3240x2160`:** Neither 3:2 resolution has a `MPR::VResolution` enum value.

### 2.2 `MprLibCore::EncOpen` (`+0x87FAB0` / `+0x870630`) [OFFLINE]

`MprLibCore::EncOpen(MprIf::EncOpenParam*)` logs via `ShowEncOpenParam` (`+0x87F8B8`) and runs 5 validators sequentially; any `0` return aborts with error `5`:
1. `GetPictureSize` (`+0x87F6AC`): resolves `(w, h)` from `param+8`.
2. `validator2` (`+0x87F5F4`): validates `param+0x14` / `param+0x10` -> `local+0x4D`.
3. `validator3` (`+0x87F64C`): `tbb` over `param+0x1C` (`0..14` -> `0..8, 0x20, 0x33..0x30, 0x34`; else `0xFF`) -> `local+0x4E`.
4. `validator4` (`+0x87F5D8`): validates `param+0x18` -> `local+0x4F`.
5. `validator5` (`+0x87F474`): maps `param+4` (`contentType` bitmask `6, 8, 0x10..0x400000`) -> `(buf_size_class, sub_type)` at `local+0x64` / `local+0x60`.

On 5/5 pass, `+0x35F450` allocates a `0x5C`-byte IPC message via `+0x35AED4` and sends it to `av-cam`.

### 2.3 Gate B: `AviSeqCommon` Lookup (`+0x272570` / `+0x271128`) [OFFLINE]

- Copies an 18 x 12-byte table from `+0x97A0AC` (updater) / `+0x96AC34` (captured) onto the stack.
- Linearly matches `(u16 w, u16 h, u8 flag)` -> `u32 size_id` (`1920x1080, flag=1 -> 12`; `3840x2160, flag=1 -> 14`).
- **Miss behavior:** Returns `0x32000002` and leaves `*out_size_id` untouched. In QEMU (`E0803` run `g2`), a Gate B miss triggers `"Recovering data. Please wait..."` and aborts clip creation.
- **Callers:** `RecStartAvcHdContent` (`+0x2B4F6C`), `RecStartMp4Content` (`+0x2B95A0`), `RecStartXavcContent` (`+0x2BCDD0`, shares 12-byte prologue with `RecStartAvcHdContent`).
- **Propagation:** `RecStartXavcContent` passes `size_id` to `CS_FlashAcsr::MarkDcfContentRecStart` (`+0x328080`), which posts IPC message `0x2B` via `+0x330780`. Re-keying a Gate B row passes REC start, but `size_id` alone does not change container dimensions (`E0803` run `g3b`).

### 2.4 Container Propagation: `tkhd`, `stsd`/`avc1`, SPS, `NonRealTimeMeta` [OFFLINE]

- **Live `tkhd` writer (`E0813`, `E0814`):** `mp4_trak_box_builder` (`+0x83069C` / `+0x82121C`) -> `mp4_tkhd_box_builder` (`+0x837238` / `+0x827DB8`) -> `mp4_tkhd_payload_serializer` (`+0x836FA4` / `+0x827B24`). Reads `0x60` B from `[r5+8]` and writes big-endian 16.16 `[r5+0x5C]` (width) and `[r5+0x60]` (height) to `tkhd` payload `+0x24`/`+0x28` (Unicorn-verified for `1620x1080` and `3240x2160`).
- **`stsd`/`avc1`/SPS:** `mp4_avc1_metadata_writer` (`+0x83FAF4` / `+0x830674`, caller `+0x841842`) and `Ff4RecIf::{AddVideoTrack, AddStsdVideoInfo, SetAvc1AvccInfo, AddAvc1SpsData, AddAvc1PpsData}` emit the `avc1` sample entry and `avcC` SPS/PPS NALs.
- **Sidecar XML:** `+0x90F848` (`DB/NRTMeta/xavcIfo_CommonNRTMeta.cpp`) emits `<VideoLayout pixel= numOfVerticalLine= aspectRatio=>`.

## 3. `av-cam.bin` Buffer Selection, DMM/VPI Sizing & Encoder Tables

### 3.1 `rec_fmt_tbl` (`0x63DFF1C8` map / `0x63E11750` camera) [OFFLINE]

- 19 rows of `(u16 w, u16 h, u16 progressive, u16 pad, u16 section, u16 pad, u16 id, u16 pad)` terminated by `id == 0xFFFF`.
- Searched by `0x6375523C` (map) / `0x63763F54` (camera), called by `0x63948138` / `0x63956E88` (`apl_mov_*` YC/APL config).
- Miss logs `"YC: apl_mov_get_table(core:%d): table not found"`, does not block REC start, but prevented clip close in QEMU (`E0803` run `g4`).

### 3.2 `buf_sel` Selection (`0x638F6B30` map / `0x63905880` camera) [OFFLINE]

- `0x638F6B30` dispatches to `0x638FB130` (`90d515cf`), its sibling `0x638FB080..0x638FB126`, `0x63D3C034` (`dd8f8d0c`: `0x63D4DA60`), and `0x63D3C1A0`, which query capability/availability (`0x6378D4C4` + `0x63CDDBB4`) and select `buf_sel` IDs (`0x05`, `0x07`, `0x44`, etc.) passed to `0x638F69E0` -> `0x638F66B4`.
- `og_hd_bufsel_full.spec` (`dd8f8d0c`) forces `buf_sel = 0x44` at `0x03909E74`, `0x03909FA6`, and `0x03D4DAC8`.

### 3.3 DMM / VPI Buffer Descriptor, Stride & Plane Sizing [OFFLINE]

- `dmm_vpi_buf_desc_builder` (`0x6375F4F8` map / `0x6376E210` camera) and `dmm_vpi_buf_desc_wrapper` (`0x63CD08FC` map / `0x63CE22C8` camera) read `[obj+0x60]` (mode) and `[obj+0x70]` (wide/4K flag; zeroed in `og_hd_bufsel_full.spec` at `0x0376E23E` and `0x03CE22CC`).
- `dmm_vpi_plane_calc` (`0x63CD0866` / `0x63CE2232`) computes an 8-word (`0x20` B) descriptor using multipliers `(20, 14, 21, 12)` and `(3, 1, 2, 6)` and `dmm_vpi_tile_div` (`0x63CD07E4` / `0x63CE21B0`, using `__aeabi_uidivmod`/`__aeabi_uidiv`).
- `vdf_width_1920_gate` (`0x63C9D13A` map / `0x63CAEADA` camera) gates on `r1 == 6` and `width/stride > 0x780` (`1920`).
- `dram_stride_align_bank_avoid` (`0x63D3C23A` map / `0x63D4DC66` camera) aligns strides to 64 B and shifts `0x400`-aligned strides by `+0x80` to avoid DRAM bank collisions.

### 3.4 Height Classifier & `ZIMA_AVC` Tables [OFFLINE]

- `0x63D557C8` (map): classifies `(720, 1080, 2160) -> 2`, `(640x480) -> 0`, `(800x480) -> 4`, all other heights (`1350, 1440, 1620, 2560`) `-> 6`.
- `ZIMA_AVC` packed `(h<<16)|w` table (`0x63E2452C` map / `0x63E36AB4` camera) and width/stride tables (`0x63DDF42C..0x63DDF950` map / `0x63DF19B4..0x63DF1ED8` camera) store `1920` (`0x0780`) / `1920x1080` (`0x04380780`), patched to `1620` (`0x0654`, stride `0x0680`) in `og_hd_zima_1620_full.spec`.

## 4. Required Gates for Native `1620x1080` and `3240x2160` Recording

1. **User-space Gate B (`AviSeqCommon` `+0x272570` / `+0x271128`):** Add or re-key `(1620, 1080, 1) -> size_id` and `(3240, 2160, 1) -> size_id` to prevent `0x32000002` and `"Recovering data"`.
2. **User-space `EncOpen` (`MprLibCore::GetPictureSize` `+0x87F6AC`):** Only needed if `MprLibCore::EncOpen` is invoked with a custom `VResolution`; stock XAVC S passes `2` (`1920x1080`) or `3` (`3840x2160`).
3. **`av-cam.bin` `rec_fmt_tbl` (`0x63DFF1C8` / `0x63E11750`):** Add `(1620, 1080, 1)` / `(3240, 2160, 1)` rows (or map `id`) so `0x6375523C` / `0x63763F54` does not miss during clip close.
4. **`av-cam.bin` `buf_sel` & DMM/VPI descriptors:** Set `buf_sel = 0x44` (for `1620x1080` HD path), clear `[obj+0x70]` wide/4K override where required, bypass `0x780` (`1920`) width gate (`0x63C9D13A` / `0x63CAEADA`), and align stride via 64 B / bank-collision rule (`0x63D3C23A`).
5. **`av-cam.bin` `ZIMA_AVC` encoder tables & H.264 SPS:** Update packed `(h<<16)|w` and width/stride entries (`0x63E2452C` / `0x63DDF42C`) so the hardware encoder emits `1620x1080` / `3240x2160` SPS (`pic_width_in_mbs_minus1`, `pic_height_in_map_units_minus1`, `frame_crop_*`).
6. **Container `tkhd` + `stsd`/`avc1` (`+0x836FA4` / `+0x827B24`, `+0x83FAF4` / `+0x830674`):** Ensure `16.16` `tkhd` dimensions and `avc1` sample entry dimensions match the encoded SPS dimensions.
