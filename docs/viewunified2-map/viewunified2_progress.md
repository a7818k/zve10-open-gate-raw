# viewUnified2.so research progress

- image `viewUnified2.so` (`11,530,552` B)
- sha256 `1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2`

**Overall maturity: 85.31 %**

| Metric | Weight | Maturity | Denominator |
| --- | ---: | ---: | ---: |
| ELF ABI & Init | 15% | 100.00 % | 10 |
| Exported C++ API | 20% | 75.44 % | 1,951 |
| `[TAG]` Subsystems | 15% | 100.00 % | 42 |
| `.ARM.exidx` Functions | 30% | 67.40 % | 31,062 |
| External `UND` Imports | 20% | 100.00 % | 1,639 |

## Domains

| Domain | Phase | Functions | Exports | Imports | Tags | ABI | Maturity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V1A ELF ABI, .init_array, ViewBaseProduct & OSAL | 1 | 177 | 177 | 22 | 4 | 5 | 69.66 % |
| V1B PAS_*/GEN_* widgets, ux, InputService & Lkm | 1 | 223 | 223 | 947 | 1 | 0 | 94.43 % |
| V1C Menus, Fn, CmnZakoMenuUtil & Settings wrappers | 1 | 247 | 249 | 423 | 0 | 1 | 86.87 % |
| V2A Panel display patterns, 3:2/16:9 aspect & ShootingInfo | 2 | 181 | 181 | 2 | 2 | 1 | 68.39 % |
| V2B Movie REC, _169 layouts, HLG, TcUb & Audio UI | 2 | 60 | 60 | 1 | 4 | 1 | 85.40 % |
| V2C Still REC, Drive, WB, ISO, Interval & Color UI | 2 | 57 | 57 | 0 | 8 | 0 | 80.98 % |
| V2D Focus, AF draw, Focus Magnification & Orientation AF | 2 | 163 | 163 | 0 | 1 | 1 | 69.76 % |
| V2E Playback, PAS_Index, Calendar, Rating & Folder UI | 2 | 170 | 170 | 0 | 2 | 1 | 69.91 % |
| V2F Network, Bluetooth Remote, USB/HDMI & External UI | 2 | 72 | 72 | 3 | 1 | 0 | 66.49 % |
| V9R Residue: unclassified tags, exports, imports & functions | 2 | 29,712 | 599 | 241 | 19 | 0 | 67.68 % |
