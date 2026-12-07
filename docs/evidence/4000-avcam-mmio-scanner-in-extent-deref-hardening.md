# E4000: `av-cam.bin` MMIO Scanner Hardening via In-Extent Load and Memory-Dereference Verification

- **ID:** E4000
- **Date:** 2026-11-29
- **Scope:** 100% offline static disassembly and dataflow hardening (`tools/research/avcam_image.py`, `tools/research/avcam_indexer.py`), coordinated `denominators.json` and shard regeneration across `docs/avcam-map/`, and deterministic synthetic fixture regression tests (`tests/test_avcam_image.py`, `tests/test_avcam_status_svg.py`). No physical camera, USB, `/dev/mem`, or SD card access was performed.
- **Status:** verified
- **Related:** `E0759` (Phase 0 raw literal MMIO rule), `E1830` (`0xF0000000` message/packet constants), `E1838` (`1A` MMIO audit), `E1910` (`1A` 105-page MMIO audit), `E1912`-`E1915` (`1C` and `2A`-`2F` MMIO audits), `E1932` (`9R` `0xF1000000`, `0xF7FFxxxx`, `0xF44Fxxxx` false positives).

## 1. Input Identity

| Artifact | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `Update_ILCE6400V200.exe` (Sony download `00016147`) | `314,230,712` | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL v4 load base: `0x635c6000` (`ARM:LE:32:v7`, Thumb-2 body `0x635c6044..0x63dd6000`).

## 2. Exact Commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer index `
    firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map-e4000
.\venv\Scripts\python.exe -m tools.research.avcam_indexer report `
    artifacts\analysis\avcam-map-e4000\avcam_map.sqlite
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_image tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Root Cause of Phase 0 MMIO False Positives

In Phase 0 (`E0759`), `avcam_image.scan_image` swept the 8.06 MiB `code` region linearly with Capstone `skipdata=True` and emitted every `LDR Rd, [pc, #imm]` word in `0xF0000000..0xFFFFFFFF` as an `mmio_ref` row (`1,220` pages `<= 0xFCFFFFFF`). Earlier shard audits (`E1830`, `E1838`, `E1910`, `E1912`-`E1915`, `E1932`) identified two structural false-positive classes totaling `1,046` non-MMIO pages:

1. **Linear-sweep code/data aliasing (`1,024` pages):**
   - Low halfwords `0x48xx..0x4fxx` inside 4-byte PIC literal-pool entries (e.g. `0x00xx48xx`) and bytes inside `tbb`/`tbh` switch jump tables (e.g. `0x63db37d2` after `tbb [pc, r3]` at `0x63db37cc`) decoded as phantom 16-bit `ldr Rt, [pc, #imm]` instructions whose computed target read Thumb-2 `bl.w` (`0xF7FFxxxx`, `0xF8xxxxxx`), `mov.w` (`0xF44Fxxxx`), or adjacent-function code/pool words outside the owning function's literal pool.
   - Trailing literal-pool halfwords `0xFFFF` paired with a following function's `2D E9` (`push.w`) straddled function boundaries as 32-bit `vtbl.8` instructions (e.g. `0x6381f162` and `0x63884f76`), causing the second `push.w` halfword `0x4FF0` to misdecode as `ldr r7, [pc, #0x3c0]`.
   - This class includes `0xf2402000` in Shard `1A` (whose sole `mmio_ref` row `(0x638b4f48, 0xf2402000)` came from literal-pool halfword `0x638b4fa8` misdecoding Thumb-2 instruction bytes `00 20 40 f2` at `0x638b5338`; Linux `cxd4115_wdt` owns `0xF2402000` in `E0636`/`E0706`, while `av-cam.bin` has zero aligned non-code words or valid `LDR`/`MOVT` references to `0xf2402xxx`) and `22` Shard `9R` entries that an earlier `2026-11-28` batch template had marked `LOCATED` from misdecoded literal-pool instructions (`0xf0424000`, `0xf06e4000`, `0xf0d44000`, `0xf0f13000`, `0xf1044000`, `0xf104c000`, `0xf19f4000`, `0xf40af000`, `0xf465f000`, `0xf5040000`, `0xf5624000`, `0xf5634000`, `0xf5642000`, `0xf56ef000`, `0xf78df000`, `0xf7ff2000`, `0xf7ff4000`, `0xf7ffb000`, `0xf953f000`, `0xfb024000`, `0xfb31f000`, `0xfc3ef000`, including coprocessor misdecodes such as `stc2` at `0x639eb6ec` and `E1932`-refuted `0xf7ff2000`/`0xf7ff4000`/`0xf7ffb000`).

2. **Scalar / sentinel / fixed-point constants in `0xF0000000..0xFCFFFFFF` (`22` pages):**
   - Reachable `LDR Rd, [pc, #imm]` instructions that load message/packet codes (`0xf0000000` in `E1830`, `0xf1000000` `0xf1000001..0xf100000f` in `E1932`), bitmasks (`0xf000f000`, `0xf0f0f000..0xf0f7f000`), negative Q11/clamp arithmetic constants (`0xfa556000` `0xfa556f00` at `0x639a605e` — previously mis-marked `LOCATED` from literal-pool `ldc2` at `0x639a607a` — along with `0xfad18000`, `0xfb000000`, `0xfb66f000`, `0xfc2e1000`, `0xfc6c7000`), or register data payloads written into another MMIO register (`0xf30c0000`: `0xf30c000c` stored into AudioIp `[0xF3422444]` at `0x639e5d3c`).

## 4. Exact Scanner Contract (`_collect_mmio_refs`)

`tools/research/avcam_image.py` (`_collect_mmio_refs`) enforces two pure byte-level gates with no address allowlists or blocklists:

1. **Per-function in-extent code/pool separation:**
   - Disassembles each candidate function `[va, va + size)` individually (preventing cross-prologue 32-bit straddles), records 4-byte literal-pool targets and `tbb`/`tbh` jump-table extents, skips any instruction inside pool/jump-table bytes, and requires every `LDR Rd, [pc, #imm]` target to fall within `[va, va + size - 4]` (or into the immediately following function when the `LDR` sits in the final 8 bytes of pre-`push` prologue setup, as at `0x63757048..0x6375704a` for `0xf3502000`) and outside decoded code bytes.
2. **Intra- and bounded inter-procedural pointer-use verification:**
   - Tracks `0xF0000000..0xFEFFFFFF` values across `mov`/`add`/`sub` register arithmetic, predicated union writes, local `[sp, #imm]` spill/reload slots, intra-function forward branches, and loop back-edges (2-pass fixed-point).
   - Accepts `(function_va, value)` if and only if the tracked value is:
     - dereferenced as an unscaled base or commuted index register (`[Rn, ...]` or `[Rm, Rn]`, excluding coprocessor/NEON `ldc`/`stc`/`cdp`/`mcr`/`mrc`/`vtbl` encodings),
     - passed in `r0..r3` to a direct callee or tail target (up to depth 2, following Thumb-to-ARM `bx pc` veneers such as `0x639c0010 -> 0x63ab8098` and `r0`-returning address mappers such as `0x63c01d7c`) that dereferences that parameter or stores a 4-byte-aligned address into `[this, #off]` (`0x63cd6b68`, `0x63cbe094`, `0x63d4c71a`),
     - stored as a 256-byte-aligned peripheral base (`(val & 0xFF) == 0`) into a non-stack, non-MMIO RAM object/global slot, or
     - compared via `cmp` as a 256-byte-aligned loop end-pointer against an active memory-base pointer register (`0x63a5b058` / `0x63a5b43c` for `0xf2911000` / `0xf2913000`).

## 5. Measured Impact Across All 10 Shards

Re-indexing `av-cam.bin` (`90d515cf...`) yields **exact 174-page hardware MMIO denominator** (`157 LOCATED`, `17 DECOMPILED`, `0 UNMAPPED`), removing all `1,021` `UNMAPPED` false positives and the `25` mis-marked `LOCATED` false positives while retaining 100% (`174 / 174`) of verified hardware MMIO pages:

| Shard | Before (`mmio_pages`) | After (`mmio_pages`) | Removed False Positives |
| --- | ---: | ---: | --- |
| `S1A_oril_boot_rtos` | 121 | 36 | `84 UNMAPPED`, `1 LOCATED` (`0xf2402000` pool misdecode) |
| `S1B_liro_ipc_commands` | 0 | 0 | `0` |
| `S1C_memory_dma` | 294 | 4 | `290 UNMAPPED` |
| `S2A_mode_sequencer` | 0 | 0 | `0` |
| `S2B_sensor_readout` | 53 | 51 | `2 UNMAPPED` |
| `S2C_isp_imaging` | 24 | 19 | `5 UNMAPPED` |
| `S2D_codecs_raw_aif` | 5 | 3 | `2 UNMAPPED` |
| `S2E_display_audio` | 32 | 26 | `6 UNMAPPED` |
| `S2F_peripherals_lens` | 52 | 22 | `30 UNMAPPED` |
| `S9R_residue` | 639 | 13 | `602 UNMAPPED`, `24 LOCATED` (`2026-11-28` pool/constant misdecodes) |
| **Total** | **1,220** | **174** | **1,046** |

Overall `av-cam.bin` dashboard maturity increases from **`43.66250537%`** (`mmio: 4.5656%`) to **`48.43329866%`** (`mmio: 28.4195%`).

## 6. Assumptions, Boundaries, and What Is Not Established

- Only `LDR Rd, [pc, #imm]` MMIO loads in `0xF0000000..0xFCFFFFFF` are included in the `mmio` denominator (`0xFE000000..0xFEFFFFFF` shared-IPC addresses remain in `mmio_ref` outside the page denominator, matching `E0759`).
- Peripherals driven solely by the Linux kernel (such as `cxd4115_wdt` at `0xF2402000` and Sugilite `gpes_bar0` at `0xF1000000`) are absent from `av-cam.bin`'s `mmio` denominator because `av-cam.bin` itself contains no MMIO load/dereference to those pages.
- Register semantics and runtime completion contracts of the `157 LOCATED` and `17 DECOMPILED` hardware MMIO pages remain per-shard `SPEC_READY` work.
