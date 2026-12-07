# E1914: `av-cam.bin` Shards 2C & 2D (Remaining Tags and MMIO Audit)

- **ID:** E1914
- **Claim:** Offline static analysis of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) locates 4 of 6 `UNMAPPED` Shard 2C tags (`ADJ`, `CCNR`, `GOLFSHOT`, `STAPLE`), locates 7 of 8 `UNMAPPED` Shard 2D tags (`CODEC_DIAG`, `RcvMPR`, `SEG`, `SFR`, `SFRA`, `SFR_ERR_NOTREADY`, `SFRa`), documents 3 unreferenced strings (`cmp_fill_validArea`, `cmp_resizeMirror`, `RC_Acquire`), promotes 2 genuine Shard 2C MMIO pages (`0xf300c000`, `0xf300d000`) to `LOCATED`, and documents 8 non-MMIO/scanner-FP pages (`5` in 2C, `3` in 2D including `0xf303f000`).
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`).
- **Source:** `artifacts/analysis/avcam-map/avcam_map.sqlite`, `audit_remaining_tags.py`, `audit_all_mmio.py`, `verify_borderline_and_tags.py`.
- **Method:** SQLite `string_ref`/`mmio_ref`, exact `ldr + add pc` PIC verification, and Capstone disassembly. Offline static analysis only.

## Observation

- **Shard 2C (`4` tags + `2` MMIO -> `LOCATED`):**
  - `ADJ` (`27` strings, `11` functions e.g. `0x6361124c`), `GOLFSHOT` (`64` strings, `13` functions e.g. `0x638cfac4`), `STAPLE` (`9` strings, `2` functions `0x637749d0`, `0x63774bbe`), and `CCNR` (`0x63eca1f4`, exact PIC site `0x636b8ba6` in `0x636b8b9c`). `cmp_fill_validArea` and `cmp_resizeMirror` have zero references (`UNMAPPED`).
  - `0xf300c000` (`0xf300c000`, `0xf300c9d0`) and `0xf300d000` (`0xf300d1c0`) are genuine MMIO accessed in `0x6375d0c4` and `0x6375e3f8` (`LOCATED`); `5` other 2C pages (including `0xf3126000`, `0xf3192000`) are literal-pool scanner FPs (`UNMAPPED`).
- **Shard 2D (`7` tags -> `LOCATED`, `0` genuine MMIO):**
  - `CODEC_DIAG` (`0x6362f6a2`, `0x6362f702`), `RcvMPR` (`0x6366aa9e`), `SEG` (`4` functions e.g. `0x63772e2c`), `SFR` (`14` functions e.g. `0x63a7dbec`), `SFRA` (`35` functions e.g. `0x63a7d724`), `SFR_ERR_NOTREADY` (`0x63a88758`), and `SFRa` (`0x63f616dd`, exact PIC site `0x63a85496` in `0x63a85488`). `RC_Acquire` has zero references (`UNMAPPED`, matching `E0787`).
  - All `3` remaining 2D MMIO pages (including `0xf303f000` at `0x6393bd28`) are literal-pool scanner FPs (`UNMAPPED`).

## Confidence and limitations

- High confidence; offline static analysis only.

## Next experiment

- Decompile `0x6375d0c4` and `0x6375e3f8` for `0xf300c000`/`0xf300d000` register contracts.
