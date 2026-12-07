# E5015: `av-cam.bin` Shard `9R` Slot-3 VA-Band (`0x63900000..0x63aa0000`) TIFF/EXIF/MakerNote IFD Streams, All-Byte-Nonzero `.bss`, & `LDR [PC]` Pool Audit (`88` `SPEC_READY` + `4` `DECOMPILED` + `94` `LOCATED`)

- **ID:** `E5015`
- **Date:** `2026-11-30`
- **Status:** `verified`
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`SESSION_SLOT: 3` assigned VA band `0x63900000..0x63aa0000`)
- **Extends:** `E5010`, `E5014`, `E6021`, `E6022`, and `E7043`

## Claim

Extending `LinkedHarnessV9` (`E7043`) with five genuine firmware contracts on Sony ILCE-6400 v2.00 `av-cam.bin` (`90d515cf…`, ORIL base `0x635c6000`) strictly within `[0x63900000, 0x63aa0000)`:

1. Upgrades **`87`** prior `DECOMPILED` Shard-`9R` functions (`0x6391eedc..0x63a9a210`, `6,420 / 6,420` local instructions, `336` satisfiable conditional branches, `235` minimal set-cover witness runs, `stub_hits == []`, `unhandled_ext_hits == []`) to **`SPEC_READY`** in `docs/avcam-map/s3-band-upgrades-2.jsonl`.
2. Closes **`7`** remaining uncited `UNMAPPED` entries in `[0x63900000, 0x63aa0000)`: **`1` `UNMAPPED -> SPEC_READY`** (`0x63a92a70` struct initializer, verified both cold in the linked VM and offline via verbatim Unicorn bytes), **`4` `UNMAPPED -> DECOMPILED`** (`0x63906a64`, `0x639d0e20`, `0x639d5eba`, `0x63a8c096` in `docs/avcam-map/s3-band-functions-2.jsonl`), and **`2` `UNMAPPED -> LOCATED`** (`0x63979b30` -> `LDR` at `0x63979b00`; `0x63a3bf34` -> `LDR` at `0x63a3b408`).
3. Audits `docs/avcam-map/s3-band-functions-1.jsonl` (`E5014`) and reclassifies **`92`** Phase-0 false-prologue literal-pool PIC-offset / ORIL-pointer words (`(word >> 8) & 0xFE == 0xB4`, proven `94/94` together with `0x63979b30`/`0x63a3bf34` as exact `((pc + 4) & ~3) ± disp` targets of Thumb `LDR Rt, [PC, #disp]` / `LDR.W Rt, [PC, ±#imm12]` instructions) from `DECOMPILED -> LOCATED`, retaining only the `13` genuine compiler-emitted Thumb-2 functions in `s3-band-functions-1.jsonl`.

## Input & Tool Identities

| Input / Tool | Path / Module | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3599383d0e9dbb2c6` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| Verification suite | `python -m unittest tests.test_avcam_s9r_s3_band_v15_exif_ifd_upgrades -v` | Unicorn ARM/Thumb + Capstone |

## Five Decoded Firmware Contracts

1. **Sony TIFF / EXIF / MakerNote 12-Byte IFD Directory Streams (`0x63d1f96e`, `0x63d1f9da`, `0x63d1fa18`, `0x63d1faa2` via `0x63d41a00..0x63d41d82`):**
   - `0x63d1faa2` (`<= 35` entries) and `0x63d1fa18` (`<= 66` entries) walk a 4-byte-header + 12-byte-entry TIFF directory stream (`tag` at `+4..5`, `type` at `+6..7`, `count` at `+8..11`, `value_offset` at `+12..15`) referenced through `[ctx + 0x6500..0x6a00]`; `0x63d1f96e` (`<= 213` entries) and `0x63d1f9da` (`<= 125` entries) walk a 2-byte-header (`uint16` count) + 12-byte-entry directory stream referenced through `[ctx + 0x50..0x1000]`. Contrast between `ZERO_CTX` (`0x20970000`) and populated `EXIF_CTX` (`0x20940000`) / 2-hop `EXIF_HOLDER` (`0x20938000`) executes both the `0x6393ff0c` error-logging branch and the full byte-unpacking / serialization payload across `0x6395xxxx..0x639axxxx`.
2. **All-Byte-Nonzero `.bss` Pointer & Flag Seeding (`P_NZ_OBJ = 0x20341104` & `0x01010101`):**
   - Earlier `pbss` profiles wrote `p3 = 0x0001C000` (`b"\x00\xc0\x01\x00"`), leaving byte `+0`, byte `+3`, and `tst #1` equal to `0` on `ldrb`/`tst` `.bss` singleton flags (`0x639398dc`, `0x63a6f8d0`). Seeding `0x20341104` (4-byte aligned valid object pointer with all four bytes `0x04, 0x11, 0x34, 0x20` nonzero) and `0x01010101` exercises nonzero `.bss` byte/bitmask gates cleanly.
3. **`liro.ko` `thread_info->cpu` (`0x00120000` via `0x635dd7c4`):**
   - `0x00120000` masks `sp & ~0x1FFF` and reads `[thread_info + 0x14]` (`cpu`). Varying `thread_info->cpu` (`0` vs `4`) unlocks per-CPU bounds guards (`0x63921ab0`: `cmp r2, #3; bgt`).
4. **Boot-Time `std::locale::_S_initialize_once` (`0x63aa2cec`), Page-Tracked `dirty_rw` `.data`/`.bss` Rollback, & `VT_ITA_NEG1` (`0x6367439f`):**
   - Boots the 14 classic locale facets, initializes second slab pool `0x644089e8 -> 0x20880000`, maps noncache `0x70000000..0x7fffffff`, adds negative-return Itanium vtable `VT_ITA_NEG1` (`mov.w r0, #-1; bx lr` at `0x6367439f`), and restores dirty `.data`/`.bss` pages between runs.
5. **Single-`movw` Constant & `TST` Bitmask Union (`extract_rich_constants_v16`):**
   - Preserves single `movw` immediates (such as `0x4650` `"PF"` magic in `0x639a5022`) and bitwise unions of multiple `tst` masks (`0x10 | 0x01 = 0x11` in `0x639a2334`).

## Shard `9R` Accounting (`95.19819257% -> 95.20154631%`)

- `unmapped`: `1,465 -> 1,458` (`-7`)
- `located`: `141 -> 235` (`+92` from `s3-band-functions-1.jsonl` + `+2` `0x63979b30`, `0x63a3bf34`)
- `decompiled`: `15,360 -> 15,185` (`-92 + 4 - 87`)
- `spec_ready`: `39,816 -> 39,904` (`+1 + 87`)
- Total: `56,782` (`1,458 + 235 + 15,185 + 39,904 == 56,782`)

## Reproducibility & Guardrails

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s3_band_v15_exif_ifd_upgrades tests.test_avcam_s9r_s3_band_unmapped_and_upgrades tests.test_avcam_linked_v4_specs tests.test_avcam_linked_v9_specs -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## Boundaries & What Is Not Established

- Remaining `DECOMPILED` functions in `[0x63900000, 0x63aa0000)` requiring multi-step stateful initialization or `>= 3`-variable deep branch combinations remain `DECOMPILED` for subsequent batches; functions outside `[0x63900000, 0x63aa0000)` are untouched.
