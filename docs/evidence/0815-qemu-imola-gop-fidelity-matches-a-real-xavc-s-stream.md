# E0815 — QEMU IMOLA gop-fidelity: the model's stream structure follows the start message, as a real XAVC S clip does

- **ID:** E0815
- **Date:** 2026-12-01
- **Claim:** The opt-in `cxd90045-imola.gop-fidelity=on` layer (needs `codec-limits=on`; `CODEC_LIMITS=1 GOP_FIDELITY=1` in `run.sh`) writes the model stream with the structure the av-cam AVC start message asks for:
  - I/P/B picture types with M, N and Nd from the message;
  - POC type 0 and the real reorder signalling;
  - SliceNum slices, flat-12 scaling lists with the 8×8 transform;
  - the deblocking offsets carried in the message's tuning block;
  - VUI and HRD from the message;
  - PTS/DTS in the AUG blocks so that av-cam's own muxer writes `ctts`.
  
  For a 4K 29.97p start this gives the same picture-type string, POC values, slice starts, scaling lists, deblocking offsets and HRD as a stock XAVC S 4K clip read from a real ILCE-6400. A stock HD 59.94p recording with the layer on closes and decodes with 0 errors. The layer also reports the encoder quality fields the firmware sends.
- **Status:** verified (QEMU only; the real-clip comparison is on file data, not on a camera run)
- **Firmware hash / camera configuration:** `av-cam.bin` SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (packaged ILCE-6400 2.00 inputs). Reference clip: a stock XAVC S 4K 29.97p 100M HLG clip from an ILCE-6400 on FW 2.00 (57 s, 1,710 pictures; the owner's file, not committed).
- **Source:**
  - Model: [cxd90045_imola.c](../../emulators/qemu-a6400/qemu-overlay/hw/misc/cxd90045_imola.c) (`gop-fidelity`).
  - Launcher: [run.sh](../../emulators/qemu-a6400/run.sh) (`GOP_FIDELITY=1`).
  - qtest: [test_qemu_imola_gop_fidelity.py](../../emulators/qemu-a6400/tests/test_qemu_imola_gop_fidelity.py).
  - QEMU binary SHA-256 prefix `96eeae9b8434a7dd` (102,047,992 B).
- **Method:**
  1. The real clip was read with FFmpeg `trace_headers` and `signalstats`:
     - M = 3, N = 15, an I every 15 alternating IDR and non-IDR (IDR every 30);
     - 8 slices per picture; 2 reference frames, 1 reorder, DPB 4;
     - 4 PPS with scaling lists: PPS 0 flat 12, used on 1,688 of 1,710 pictures; PPS 1–3 steeper, used only at rate-control start and in one short stretch;
     - `slice_alpha/beta_offset_div2` −6 on ~95 % of slices;
     - HRD 99,999,744 bit/s, CPB 104,000,000, VBR;
     - slice QP: I mean 21, P 25, B 26.5.
  2. The layer takes M, N, Nd, SliceNum, the VUI/HRD words and the tuning block (+0x50/+0x51 deblocking) from the start message (E0802 decoding).
     - Picture types follow the display order I BB P BB …, with an I every N and an IDR every Nd.
     - B pictures are coded as skipped content.
     - The −6 deblocking is read from tuning table 0 (`0x63E2807C`) in guest RAM. A constant −6 is only the fallback (inference).
  3. qtests inject a 4K and an HD start block and compare against the real clip: the type string for 62 pictures, POC values, first_mb of the 8 slices, the scaling lists, and the VUI/HRD.
  4. One stock HD 59.94p recording per configuration (`qemu_wbi_media_flows` movie flow), n = 1 each.
- **Observation:**

| Item | Real clip (4K) | Model before (`codec-limits`) | Model with `gop-fidelity` |
|---|---|---|---|
| Picture types | `D BB P BB … I BB …`, M 3 | I/P only | same string for 62 pictures (4K start block) |
| I / IDR | I every 15, IDR every 30 | IDR every N | I every N, IDR every Nd |
| POC / refs / reorder / DPB | type 0 / 2 / 1 / 4 | type 2 / 1 / – / – | type 0, identical values / 2 / 1 / 4 |
| Slices | 8 | 1 | SliceNum from the message (4K: 8, same first_mb) |
| Scaling lists | flat 12, 8×8 transform | none | flat 12, 8×8 transform |
| Deblocking | −6 | 0 | −6 from the message |
| HRD | 99,999,744 / 104,000,000 VBR | absent | from the message |
| Entropy / PPS 1–3 / QP | CABAC / used rarely / rate control | — | still CAVLC / PPS 0 only / QP 26 |

  - **HD start message, stock HD 59.94p 50M:**
    - 1920×1080, M 3, N 30, Nd 60, **4 slices**, level 4.2;
    - VUI transfer 11, limited range;
    - quality fields: RCmode 1, **PictureQualityMode 3**, tuning table 0 (deblocking −6/−6), extra-param block 0 (QP min/max, DbfMode and skip modes all 0, so the encoder uses its defaults).
  - **Recordings (n = 1 each):**
    - layer off: video md5 `8179d86a…`, unchanged;
    - `codec-limits` only: the clip closes;
    - with `gop-fidelity`: clip 8,392,497 B (SHA-256 prefix `df97637e7a9f3ddb`) with 60 pictures (1 IDR, 1 I, 18 P, 40 B), 240 slices, −6 on all of them, `ctts` present, 0 FFmpeg decode errors.
  - A first variant with an AUD before the IDR's SPS stopped av-cam from closing the clip. The AUD is now written on non-IDR pictures only.
  - **qtests:** `test_qemu_imola_gop_fidelity.py` 8/8; `test_qemu_imola_codec_limits.py` + `test_qemu_xdmac_chain.py` 20/20.
- **Alternative explanations:**
  - That Nd is the IDR distance is inferred from the real clip, which has IDR every 30 with Nd = 30 in the 4K message (E0817).
  - B-picture content is synthetic; only the structure is modelled.
  - The S-Log3 full-range VUI is passed through from the message's VFullRange (+0x43) and colour-description fields but was not exercised: the packaged settings have no picture profile.
- **Confidence and limitations:**
  - High for the structure fields that are compared one to one.
  - Not modelled: CABAC, PPS 1–3 selection, rate-control QP, Sony's 5 SEI per picture.
  - Not run in a full recording: 4K (it needs E0817's `iif1-model`).
- **Dependent implementation/scenarios:** codec-limits reports (E0802), BitrateBoost and GOP mod checks, any comparison between emulator clips and real-camera clips.
- **Next experiment:** read a stock HD 59.94p clip from a real camera and check the HD prediction: I every 30, IDR every 60, 4 slices, transfer 11. If it holds, make gop-fidelity the codec-limits default.
