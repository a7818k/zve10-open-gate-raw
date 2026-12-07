# `libmpr.so` Container Dimension-Source Trace (`og-mpr-dim-source`)

This specification traces backwards from `mp4_tkhd_box_builder` (`+0x837238` updater / `+0x827DB8` captured) and `mp4_avc1_metadata_writer` (`+0x83FAF4` updater / `+0x830674` captured) in retail ILCE-6400 2.00 `libmpr.so` (captured `bb31351cbd546d88...`, updater `40a86215a4a03d30...`, delta `-0xF480`), closing the gap between `AviSeqCommon` Gate B (`+0x271128`), `av-cam.bin` `rec_fmt_tbl`, and the MP4 `tkhd` / `avc1` writers on clip close.

## 1. Key Findings Summary `[OFFLINE]`

1. **Why `AviSeqCommon` Gate B (`+0x271128`) does not set container dimensions (`E0803`):**
   `RecStartXavcContent` (`+0x2BB9A4` cap / `+0x2BCDD0` upd) calls `AviSeqCommon::LookupSizeId` (`+0x271128`) to map `(w, h, flag) -> size_id` (`12` for `1920x1080`, `14` for `3840x2160`), and passes only `size_id` to `CS_FlashAcsr::MarkDcfContentRecStart` (`+0x326C58`) for UIPC message `0x2B`. `size_id` never enters the MP4/XAVC container writer.
2. **Actual source of `(width, height)` for `tkhd` and `stsd`/`avc1`:**
   Container dimensions originate from the encoder write-unit queue descriptor (`[unit + 0x2C]` = `(height << 16) | width`) consumed by `KKAD::SetWriteUnitInfo` (`+0x613558` cap / `+0x6229D8` upd) and propagated through `XavcFileCreator` -> `xavcIfo_CommonRec` -> `mp4FileLib_Rec` -> `Ff4RecIf` -> `mp4lib`.
3. **`mp4_avc1_metadata_writer` (`+0x830674` cap / `+0x83FAF4` upd) is recovery-only:**
   Disassembly and debug strings identify `+0x830674` as `mp4Ifo_AVISequence::GetInconsistencyMp4RegisterInfo`, called only by `InconsistencyRegister` (`+0x8323C2` cap / `+0x841842` upd) to read `FPRF`/`VPRF`/`APRF`/`BPRF` boxes from an existing file via `GetMovieProfileInfo` (`+0x82B61C` cap). Live recording `avc1` metadata is instead written by `mp4FileLib_Rec::AddAVCSeqParamSet` (`+0x7CB288` cap) -> `Ff4RecIf::AddStsdVideoInfo` (`+0x7DB744` cap) -> `mp4lib_avc1_box_writer` (`+0x818924` cap).
4. **Two new hardcoded width gates in `mp4FileLib_Rec` block `1620x1080` and `3240x2160`:**
   Even when `KKAD` delivers `1620x1080` (`0x04380654`) or `3240x2160` (`0x08700CA8`), both `mp4FileLib_Rec::CreateNewMovieResource` (`+0x7C9AD8` cap) and `mp4FileLib_Rec::AddAVCSeqParamSet` (`+0x7CB288` cap) switch on `width` against `{480, 640, 800, 1280, 1440, 1920, 3840}` and return error `0xB0810001` for any unrecognised width.

## 2. Backward Dimension-Source Chain `[OFFLINE]`

| Stage | Captured Offset | Updater Offset | Delta | Data / Transformation |
| --- | --- | --- | --- | --- |
| Encoder/Muxer Queue Wiring | `+0x3E7194` | `+0x3F6610` | `-0xF47C` | Connects stream queue (`+0x5D5CE4`) to `[KKAD+0x3E4]` (`+0x6105C4`) |
| `KKAD` Queue Pump | `+0x60F164` | `+0x61E5E4` | `-0xF480` | Transfers descriptors `[KKAD+0x3E4]` -> `[KKAD+0x408]` (`+0x8B8E5C`) |
| `KKAD::SetWriteUnitInfo` | `+0x613558` | `+0x6229D8` | `-0xF480` | Peeks `[KKAD+0x408]` via `+0x6BF22C`; stores `[unit+0x28]` -> `[r4+0x3C4]`, `[unit+0x2C]` (`(h<<16)\|w`) -> `[r4+0x3C8]` |
| `KKAD::CreateMovie` | `+0x612C30` | `+0x6220B0` | `-0xF480` | Passes `[r4+0x3C4]` and `[r4+0x3C8]` to `KKAD::SetOpenRecParam` (`+0x610CF4`) |
| `XavcFileCreator::SetParam4OpenRecFile` | `+0x5E4358` | `+0x5F37D8` | `-0xF480` | Copies 56 B into `[this+0x48..+0x7F]`; `(h<<16)\|w` lands at `[this+0x68]` |
| `XavcFileCreator::OpenRecFile` | `+0x5E4118` | `+0x5F3598` | `-0xF480` | Passes `[r4+0x64]` and `[r4+0x68]` to `xavcIfo_Lib::OpenRecFile` (`+0x92EB90`) |
| `xavcIfo_CommonRec::OpenRecFile` | `+0x91220C` | `+0x92168C` | `-0xF480` | Vtable `+0x20`; forwards `(h<<16)\|w` (`[r7+0xF4]`) to `mp4FileLib_If::OpenRecFile` (`+0x7D4204`) |
| `mp4FileLib_Rec::OpenRecFile` | `+0x7C9940` | `+0x7D8DC0` | `-0xF480` | Unpacks `h = r5 >> 16`, `w = r5 & 0xFFFF`; stores `r5` at `[rec+0x2264]` and `[rec+0x226C]` |
| `mp4FileLib_Rec::CreateNewMovieResource` | `+0x7C9AD8` | `+0x7D8F58` | `-0xF480` | Reads `u16 w = [r4+0x64]`, `u16 h = [r4+0x66]`; computes `tkhd_w = (w==1440) ? 0x07800000 : (w<<16)`; **width gate** at `+0x7C9ED2..+0x7CA298` |
| `Ff4RecIf::AddVideoTrack` | `+0x7DB59C` | `+0x7EAA1C` | `-0xF480` | Copies `0x58`-byte param struct (`+0x44..+0x4A` = 16.16 `w, h`) to `mp4lib_add_video_track` (`+0x7E539C`) |
| `mp4lib` `vide` Track Allocator | `+0x820B78` | `+0x82FFF8` | `-0xF480` | Packs `[p+0x44/+0x46]` -> `[r4_track+0x54]` (16.16 `w`) and `[p+0x48/+0x4A]` -> `[r4_track+0x58]` (16.16 `h`) |
| `mp4_trak_copy_tkhd_fields` | `+0x820EF6` | `+0x830376` | `-0xF480` | Copies `0x60` B from `r4_track` into `[r5_tkhd+8..+0x67]`, placing `w, h` at `[r5_tkhd+0x5C/+0x60]` |
| `mp4_tkhd_box_builder` | `+0x827DB8` | `+0x837238` | `-0xF480` | Calls `mp4_tkhd_payload_serializer` (`+0x827B24`), emitting big-endian 16.16 `(w, h)` at `tkhd` `+0x24/+0x28` |
| `mp4FileLib_Rec::AddAVCSeqParamSet` | `+0x7CB288` | `+0x7DA708` | `-0xF480` | Reads `u16 w = [r4+0x64]`, `u16 h = [r4+0x66]`; **width gates** at `+0x7CB304..+0x7CB38E` and `+0x7CB42C..+0x7CB504`; calls `Ff4RecIf::AddStsdVideoInfo` (`+0x7DB744`) -> `mp4lib_avc1_box_writer` (`+0x818924`) |

## 3. Native `1620x1080` and `3240x2160` Requirements `[OFFLINE]`

1. **Encoder / `av-cam.bin` write-unit (`[unit+0x2C]`):** Must deliver `0x04380654` (`1620x1080`) or `0x08700CA8` (`3240x2160`) into `KKAD` (`+0x613558`).
2. **`AviSeqCommon` Gate B (`+0x271128`) & `av-cam.bin` `rec_fmt_tbl`:** Still required so `RecStartXavcContent` does not trigger `"Recovering data"` and `apl_mov_get_table` does not stall clip close (`E0803`).
3. **`mp4FileLib_Rec::CreateNewMovieResource` (`+0x7C9AD8` cap):** Must accept `1620` (`0x654`) and `3240` (`0xCA8`) in the width switch (`+0x7C9ED2..+0x7CA298`) instead of jumping to `0x7CA298` (`0xB0810001`). Note that `+0x7C9E4C` only overrides `w == 1440` (`0x5A0`) to `1920<<16`; `1620` and `3240` naturally compute `0x06540000` and `0x0CA80000`.
4. **`mp4FileLib_Rec::AddAVCSeqParamSet` (`+0x7CB288` cap):** Must accept `1620` and `3240` in the resolution switch (`+0x7CB304..+0x7CB38E`) to set `horizresolution`/`vertresolution` (`0x00480000`) instead of returning `0xB0810001` at `+0x7CB382`.
