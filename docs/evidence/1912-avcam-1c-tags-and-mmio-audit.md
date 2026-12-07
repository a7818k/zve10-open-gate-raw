# E1912: `av-cam.bin` Shard 1C (`MemAreaMSDebug_*` Tags and 292-Page MMIO Audit)

- **ID:** E1912
- **Claim:** Offline static disassembly and PIC/xref analysis of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) locate all 3 `UNMAPPED` Shard 1C tags (`MemAreaMSDebug_MiniRAW`, `MemAreaMSDebug_RAW`, `MemAreaMSDebug_YC`) and audit all 292 `UNMAPPED` 1C MMIO pages into 2 genuine `0xF30Axxxx` hardware MMIO pages (`0xf30a1000`, `0xf30ad000` -> `LOCATED`) and 290 Phase-0 literal-pool/Thumb-`bl.w` (`0xf8xxxxxx`) scanner false positives (kept `UNMAPPED` with notes).
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`).
- **Source:** `artifacts/analysis/avcam-map/avcam_map.sqlite` and Capstone disassembly (`audit_all_mmio.py`, `verify_borderline_and_tags.py`).
- **Method:** SQLite `string_ref`/`mmio_ref` inspection, exact Thumb `ldr + add pc` PIC verification, and Capstone Thumb disassembly. Offline static analysis only.

## Observation

- **Tags (`3` -> `LOCATED`):**
  - `MemAreaMSDebug_MiniRAW` (`0x63f0efd7`): exact PIC reference at `0x638dd7f6` in `0x638dd778`.
  - `MemAreaMSDebug_RAW` (`0x63f0ee9d`, `0x63f0eefe`): exact PIC references at `0x638dd41a` and `0x638dd49e` in `0x638dd294`.
  - `MemAreaMSDebug_YC` (`0x63f0ef6b`): SQLite `string_ref` in `0x638dd51c`.
- **MMIO pages (`2` -> `LOCATED`, `290` kept `UNMAPPED`):**
  - `0xf30a1000` (`LOCATED`): `11` verified code sites (`0xf30a1200`, `0xf30a1280`, `0xf30a1284`, etc.) in `entry(pre)` (`0x635dc810`).
  - `0xf30ad000` (`LOCATED`): `5` verified code sites (`0xf30ad000`) in `0x639eff08`.
  - `290` `0xf0xxxxxx`/`0xf8xxxxxx` pages (`UNMAPPED`): verified as Phase-0 literal-pool/Thumb-`bl.w` (`0xf8xx`) scanner false positives with no real code MMIO dereference.

## Confidence and limitations

- High confidence; offline static analysis only.

## Next experiment

- Decompile `0x639eff08` and `0x638dd294..0x638dd778` for full register/buffer contracts.
