# E1913: `av-cam.bin` Shards 2A & 2B (Tags and 37-Page DFE/IMG MMIO Audit)

- **ID:** E1913
- **Claim:** Offline static analysis of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) locates 6 of 12 `UNMAPPED` Shard 2A tags (`DBGCMD`, `RE`, `RECPin`, `RESTART`, `RecLevel`, `Release`), documents 6 unreferenced `seq_*` strings (`UNMAPPED`), locates Shard 2B tag `idt_SetAF_sync` (`0x63b26394`), and audits all 37 `UNMAPPED` Shard 2B MMIO pages into 33 genuine `0xFC00xxxx`–`0xFC0Bxxxx` DFE/IMG MMIO pages (`LOCATED`) and 4 scanner false positives (`UNMAPPED`).
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`).
- **Source:** `artifacts/analysis/avcam-map/avcam_map.sqlite`, `audit_remaining_tags.py`, `audit_all_mmio.py`, `verify_borderline_and_tags.py`.
- **Method:** SQLite `string_ref`, exact `ldr + add pc` PIC verification, `.rodata` `abs-word` lookup, and Capstone disassembly. Offline static analysis only.

## Observation

- **Shard 2A tags (`6` -> `LOCATED`, `6` unreferenced):**
  - `DBGCMD` (`89` strings, `28` functions e.g. `0x6360b050..0x6360b784`), `RE` (`30` strings, `10` functions e.g. `0x636fbe1c`, `0x6373ad00`), `Release` (`0x63ef2798` in `0x6377e786`) via SQLite `string_ref`.
  - `RECPin` (`0x63f18b0a` PIC at `0x6392bbb2` in `0x6392add4`), `RESTART` (`0x63f495a3` PIC at `0x639d48fe` in `0x639d3e04`), `RecLevel` (`0x63f56760` in debug-console table `0x645558a4` paired with Thumb handler `0x639ecd3d`).
  - `seq_bigImageClippingDecode`, `seq_bigImageEncode`, `seq_bigImageResizeEncode`, `seq_makePanoramaMakerNoteData`, `seq_panoramaClippingDecode`, `seq_panoramaResize` have zero SQLite/abs-word/PIC references in `av-cam.bin` (kept `UNMAPPED`).
- **Shard 2B (`1` tag + `33` MMIO -> `LOCATED`, `4` MMIO kept `UNMAPPED`):**
  - `idt_SetAF_sync` (`0x63f74036`): exact PIC site `0x63b263ee` in `0x63b26394`.
  - `33` genuine `0xFCxxxxxx` DFE/IMG MMIO pages (`0xfc001000`, `0xfc002000`, `0xfc00a000`, `0xfc016000`, `0xfc01e000`, `0xfc020000`, `0xfc02d000`, `0xfc02e000`, `0xfc030000`, `0xfc033000`, `0xfc036000`, `0xfc038000`, `0xfc03b000`, `0xfc040000`, `0xfc060000`, `0xfc098000`, `0xfc099000`, `0xfc09a000`, `0xfc0a9000`, `0xfc0ac000`, `0xfc0b1000`–`0xfc0b6000`, `0xfc0b8000`–`0xfc0be000`) in `0x637801cc..0x63788f0c` and `0x639a79c8..0x639ad6a8` (`IMG:Ifmt`, `IMG:DfeCamAif`, `IMG:MIPI CSI-2`, `IMG:DFE DDR3`, `IMG:Err imgSgc`, `IMG:Err lnkSgc`).
  - `4` non-MMIO/scanner-FP pages (including `0xfc0cf000` at `0x63b8c3c8`) kept `UNMAPPED`.

## Confidence and limitations

- High confidence; offline static analysis only.

## Next experiment

- Decompile `0x63784c9c` (`imgSgc`) and `0x639a79c8` for per-register DFE contracts.

**Subsequent correction.** For `seq_panoramaClippingDecode`, the index still has zero string-reference rows. The original Thumb instruction at `0x638bd4fa` forms the exact format address, and the report call receives it on the decode-error path. [E2256](2256-avcam-panorama-clipping-geometry-and-decode-status.md) supersedes this record's zero-reference conclusion for that format.
