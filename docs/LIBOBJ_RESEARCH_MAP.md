# `libObj.so` research map (Phase 0 output)

![libObj.so deep-analysis progress](https://raw.githubusercontent.com/ivica00/bionz-x-research/status-assets/libobj-status.svg)

This page is the **Phase 0 map of the deep research required per area** of the
ILCE-6400 `libObj.so` shared library (`DefRootView`, `ux`/`ViewBase`/`GEN_*`, `ModelCamera`,
`InfMovieEncoder`/`MprAcsr`, `ObjRenderer`/`ObjDisplay`). It assigns every measured item
to one of ten domain shards (`O1A`–`O1C`, `O2A`–`O2F`, `O9R`).

| Item | Value |
| --- | --- |
| Input (FW 2.00 updater) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so` |
| SHA-256 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| Size / format | `20,860,436` B, ELF32 ARM little-endian shared object (25 sections) |
| Generated data | `artifacts/analysis/libobj-map/` (`libobj_map.sqlite`, `libobj_index_report.json`, `libobj_progress.md`) |

## 1. Reproduce the skeleton

```powershell
# Scan ELF -> SQLite map -> shards -> progress dashboard
.\venv\Scripts\python.exe -m tools.research.libobj_indexer build `
    firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha15_unpacked\lib\libObj.so `
    --out artifacts\analysis\libobj-map

# Read-only shard validation & SVG render
.\venv\Scripts\python.exe -m tools.research.libobj_dashboard --check --out docs/libobj-map
.\venv\Scripts\python.exe -m tools.research.render_libobj_status --write
```

## 2. Measured ELF profile

| Metric | Weight | Denominator | Notes |
| --- | ---: | ---: | --- |
| ELF ABI & Init | 15% | **10** | ELF32 PHDR/GOT, 269 `.init_array` ctors, `.rel.plt`, `.ARM.exidx`, `DefRootView`, `MprAcsr` |
| Exported C++ API | 20% | **1,853** | `.dynsym` defined `FUNC` symbols across 197 C++ classes (`ux`, `ViewBase`, `DefRootView`, `InputService`, `GEN_*`) |
| `[TAG]` Subsystems | 15% | **1,548** | Unique `[TAG]` tokens across `71,852` NUL-terminated `.rodata` strings (`[ObjEffect]`, `[ObjRenderer]`, `[InfMovieEncoder]`, `[MprAcsr]`, ...) |
| `.ARM.exidx` Functions | 30% | **60,213** | `59,614` unique PREL31 unwind starts in `.text` (`0x104910..0xe39c80`) + exported entry points |
| External `UND` Imports | 20% | **1,919** | `.dynsym` undefined external symbols (including `MprIf`/`FeaIf` calls into `libmpr.so`, OSAL/UIPC, GLES) |

## 3. Domain Shards (`O1A`–`O9R`)

| Domain | Phase | Functions | Exports | Imports | Tags | ABI |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `O1A` ELF ABI, `.init_array`, OSAL/UIPC & `DefRootView` | 1 | 22 | 22 | 95 | 10 | 5 |
| `O1B` `ux`, `ViewBase`, `InputService` & Layout core | 1 | 407 | 409 | 0 | 13 | 1 |
| `O1C` `GEN_*` widgets & `CmnViewMenuData` | 1 | 472 | 472 | 0 | 36 | 1 |
| `O2A` `ModelCamera`, `M_MEDIA`, `M_REPAIR` & `InfBase` | 2 | 188 | 188 | 0 | 19 | 1 |
| `O2B` `InfMovieEncoder`, `MprAcsr` & Movie/Open Gate | 2 | 14 | 14 | 442 | 9 | 1 |
| `O2C` `ObjEffect`, `InfAVEFCT`, `InfDecoder` & Still | 2 | 21 | 21 | 0 | 61 | 0 |
| `O2D` `ObjRenderer`, `ObjDisplay` & `HighlightManager` | 2 | 35 | 35 | 59 | 7 | 1 |
| `O2E` `ObjSpeaker`, `AudioProcessor` & `ObjMixer` | 2 | 14 | 14 | 2 | 12 | 0 |
| `O2F` USB, PTP, Network & External Interfaces | 2 | 48 | 48 | 74 | 18 | 0 |
| `O9R` Residue: unclassified tags, exports, imports & functions | 2 | 58,992 | 630 | 1,247 | 1,363 | 0 |
