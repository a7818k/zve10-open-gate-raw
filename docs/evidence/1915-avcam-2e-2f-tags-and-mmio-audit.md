# E1915: `av-cam.bin` Shards 2E & 2F (Remaining Tags and 59-Page MMIO Audit)

- **ID:** E1915
- **Claim:** Offline static analysis of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) locates both `UNMAPPED` Shard 2E tags (`AVIO`, `Sysv`), locates 4 of 7 `UNMAPPED` Shard 2F tags (`BT`, `RcvINF`, `RcvRMC`, `glee_reg`), documents 3 unreferenced lens-table strings (`LensData0`, `LensData1`, `LensDrive`), promotes 4 genuine Shard 2E MMIO pages (`0xf3400000`, `0xf3442000`, `0xf3443000`, `0xf3c08000`) and 13 genuine Shard 2F MMIO pages (`0xf3801000`–`0xf3980000`) to `LOCATED`, and documents 42 non-MMIO/scanner-FP pages (`9` in 2E, `33` in 2F) as `UNMAPPED`.
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`).
- **Source:** `artifacts/analysis/avcam-map/avcam_map.sqlite`, `audit_remaining_tags.py`, `audit_all_mmio.py`, `verify_borderline_and_tags.py`.
- **Method:** SQLite `string_ref`/`mmio_ref`, exact `ldr + add pc` PIC verification, and Capstone disassembly. Offline static analysis only.

## Observation

- **Shard 2E (`2` tags + `4` MMIO -> `LOCATED`, `9` MMIO kept `UNMAPPED`):**
  - `AVIO` (`92` strings, `47` functions e.g. `0x6361de00`, `0x6361dedc`) and `Sysv` (`0x63ecfc31` in `0x636d8844`).
  - `0xf3400000` (`79` sites in `0x635dc810`, `0x63778874`), `0xf3442000` (`6` sites in `0x639eff08`, `0x63a2b4d8`), `0xf3443000` (`0xf3443004` in `0x63a2b4d8`), `0xf3c08000` (`19` sites in `0x6383a84c`, `0x6383afd6`). `9` non-MMIO/FP pages (including `0xf34b2000` at `0x6374698c`) kept `UNMAPPED`.
- **Shard 2F (`4` tags + `13` MMIO -> `LOCATED`, `3` tags + `33` MMIO kept `UNMAPPED`):**
  - `BT` (`45` strings, `6` functions e.g. `0x6376ab44`), `RcvINF` (`33` strings, `13` functions e.g. `0x639dc10a`), `RcvRMC` (`39` strings, `2` functions `0x6365728e`, `0x636767b2`), and `glee_reg` (`0x63e9a74f`, exact PIC site `0x63627064` in `0x63623b5c`). `LensData0`, `LensData1`, `LensDrive` have zero references (`UNMAPPED`).
  - `13` genuine `0xF38xxxxx`/`0xF39xxxxx` MMIO pages (`0xf3801000`, `0xf3802000`, `0xf3810000`, `0xf3811000`, `0xf3817000`, `0xf3881000`, `0xf388c000`, `0xf388d000`, `0xf3901000`, `0xf3910000`, `0xf3911000`, `0xf3917000`, `0xf3980000`) in `0x63a1fb54` (`Entry SAN Task`), `0x63a1b210`, `0x63a1b9f4`, `0x636b5b76`, `0x639eff08`, `0x639f02d0`, `0x637570ec` (`FW: RC%d_H`). `33` non-MMIO/FP pages (including `0xf392a000` at `0x639bdd98`) kept `UNMAPPED`.

## Confidence and limitations

- High confidence; offline static analysis only.

## Next experiment

- Decompile `0x6383a84c` (`0xf3c08000`) and `0x63a1b9f4` (`0xf3810000`/`0xf3910000`) for full register contracts.
