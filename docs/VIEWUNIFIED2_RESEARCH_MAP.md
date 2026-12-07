# `viewUnified2.so` research map (Phase 0 output)

![viewUnified2.so deep-analysis progress](https://raw.githubusercontent.com/ivica00/bionz-x-research/status-assets/viewunified2-status.svg)

This page is the **Phase 0 map of the deep research required per area** of the
ILCE-6400 `viewUnified2.so` shared library (`ViewBaseProduct` / `PAS_*` / `CmnPanelCommonPattern` /
`MovieRecView` / `CmnViewAfDraw` / `ViewSinglePb`). It assigns every measured item to one of ten
domain shards (`V1A`–`V1C`, `V2A`–`V2F`, `V9R`) at `UNMAPPED` (`0.00 %` starting maturity).

| Item | Value |
| --- | --- |
| Input (FW 2.00 updater) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/viewUnified2.so` |
| SHA-256 | `1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2` |
| Size / format | `11,530,552` B, ELF32 ARM little-endian shared object (25 sections) |
| Physical camera build | `fa534aa2160fc3e9c93119a85bdd9f1988b5f9f64b62c43fad178fabe4fa823d` (`11,530,508` B, `artifacts/hardware/live-libs/viewUnified2.so`) |
| Generated data | `artifacts/analysis/viewunified2-map/` (`viewunified2_map.sqlite`, `viewunified2_index_report.json`, `viewunified2_progress.md`) |

## 1. Reproduce the skeleton

```powershell
# Scan ELF -> SQLite map -> shards -> progress dashboard
.\venv\Scripts\python.exe -m tools.research.viewunified2_indexer build `
    firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha15_unpacked\lib\viewUnified2.so `
    --out artifacts\analysis\viewunified2-map

# Read-only shard validation & SVG render
.\venv\Scripts\python.exe -m tools.research.viewunified2_dashboard --check --out docs/viewunified2-map
.\venv\Scripts\python.exe -m tools.research.render_viewunified2_status --write
```

## 2. Measured ELF profile

| Metric | Weight | Denominator | Notes |
| --- | ---: | ---: | --- |
| ELF ABI & Init | 15% | **10** | ELF32 PHDR/GOT, 1,429 `.init_array` ctors, `.rel.plt`, `.ARM.exidx`, panel aspect & `_169` layout contracts |
| Exported C++ API | 20% | **1,951** | `.dynsym` defined `FUNC` symbols (`CmnForUseMultipleViewStatus`, `ViewBaseProduct`, `LG_master_*`, `PAS_*`, ...) |
| `[TAG]` Subsystems | 15% | **42** | Unique `[TAG]` tokens across `4,981` NUL-terminated `.rodata` strings (`[ANK]`, `[CKG_DEBUG]`, `[ACT_HLG]`, `[MovieRecView]`, ...) |
| `.ARM.exidx` Functions | 30% | **31,062** | `30,463` unique PREL31 unwind starts in `.text` (`0x156588..0x666968`) + exported entry points |
| External `UND` Imports | 20% | **1,639** | `.dynsym` undefined external symbols (`ux`, `ViewBase`, `InputService`, `LayoutableWidgetBase`, `GEN_*`, `DefRootView`) |

### Open Gate / LCD Aspect Priority (`V2A` & `V2B`)

Rear-LCD aspect handling in `viewUnified2.so` uses enum values.
`CmnPanelCommonPattern::getPanelDisplayPattern()` (`0x2BF8EC`) selects a
pattern from settings. `isPanelAspect16_9` (`0x2FB768`) tests whether the
target aspect enum is 2 or 4. The movie REC layout family is `_169`-only.
[E0754](evidence/0754-a6400-open-gate-round6-avlog-and-3200-3264-candidates.md#4-movie-rear-lcd-aspect-640x360-169-versus-640x428-32-observed)
· [E9319](evidence/9319-viewunified2-v2a-panel-aspect.md)

- The AF-drag boundary checker at `0x2C1804` reads the 6×9 `{f64 x, f64 y,
  f64 w, f64 h}` table at `0x77D090`. It includes the stock 3:2 rectangle
  `(0, 26, 640, 428)` and the 16:9 rectangle `(0, 60, 640, 360)`.
- `CmnViewFocus::doConvertCoordOsdtoYuv` at `0x2CC9B0` uses the parallel
  table at `0x785158`. The `CmnViewFocus` constructor installs the table
  through GOT slot `0x94D814` into the pointer at `0xB2B530`.
- The widget-geometry functions read integer rectangles at `0x7C35B4`.
  The runtime binding to `.uxc` resources remains open.

The V2B factory binds eight Movie REC `_169` layout IDs. Two of those
IDs appear in `viewmovierecpatch.uxc` for the left and right Fn layouts.
The `MovieRecView` widget-update path uses `isPanelAspect16_9()` for
widget positioning. Which layout the camera selects under each panel
setting remains open. The `ACT_HLG` tag has four static logging consumers.
[E9377](evidence/9377-viewunified2-v2b-movie-rec-and-hlg.md)

## 3. Domain Shards (`V1A`–`V9R`)

| Domain | Phase | Functions | Exports | Imports | Tags | ABI |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `V1A` ELF ABI, `.init_array`, `ViewBaseProduct` & OSAL | 1 | 177 | 177 | 22 | 4 | 5 |
| `V1B` `PAS_*`/`GEN_*` widgets, `ux`, `InputService` & `Lkm` | 1 | 223 | 223 | 947 | 1 | 0 |
| `V1C` Menus, Fn, `CmnZakoMenuUtil` & Settings wrappers | 1 | 247 | 249 | 423 | 0 | 1 |
| `V2A` Panel display patterns, 3:2/16:9 aspect & `ShootingInfo` | 2 | 181 | 181 | 2 | 2 | 1 |
| `V2B` Movie REC, `_169` layouts, `HLG`, `TcUb` & Audio UI | 2 | 60 | 60 | 1 | 4 | 1 |
| `V2C` Still REC, Drive, WB, ISO, Interval & Color UI | 2 | 57 | 57 | 0 | 8 | 0 |
| `V2D` Focus, AF draw, Focus Magnification & Orientation AF | 2 | 163 | 163 | 0 | 1 | 1 |
| `V2E` Playback, `PAS_Index`, Calendar, Rating & Folder UI | 2 | 170 | 170 | 0 | 2 | 1 |
| `V2F` Network, Bluetooth Remote, USB/HDMI & External UI | 2 | 72 | 72 | 3 | 1 | 0 |
| `V9R` Residue: unclassified tags, exports, imports & functions | 2 | 29,712 | 599 | 241 | 19 | 0 |
