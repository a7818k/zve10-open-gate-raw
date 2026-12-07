# libmpr.so research progress

- image `libmpr.so` (`12,740,352` B)
- sha256 `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12`

**Overall maturity: 30.91 %**

| Metric | Weight | Maturity | Denominator |
| --- | ---: | ---: | ---: |
| ELF ABI & Init | 15% | 76.67 % | 12 |
| Exported C++ API | 20% | 42.43 % | 3,020 |
| `[TAG]` Subsystems | 15% | 22.29 % | 998 |
| `.ARM.exidx` Functions | 30% | 16.20 % | 37,576 |
| External `UND` Imports | 20% | 13.59 % | 586 |

## Domains

| Domain | Phase | Functions | Exports | Imports | Tags | ABI | Maturity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| M1A ELF ABI, .init_array, OSAL/UIPC & logging | 1 | 168 | 171 | 61 | 4 | 5 | 42.30 % |
| M1B MprIf, MprIfMcmd, FeaIf & FeaCore API | 1 | 1,616 | 1,618 | 0 | 2 | 2 | 39.45 % |
| M1C Storage, WFS file access & DFB/CPR buffers | 1 | 120 | 124 | 178 | 3 | 1 | 33.71 % |
| M2A Sequence control, AviMMgr & MMgr state | 2 | 396 | 396 | 0 | 4 | 0 | 50.00 % |
| M2B XAVC S, MP4 muxer, tkhd/stsd & Open Gate | 2 | 10 | 11 | 3 | 13 | 2 | 47.56 % |
| M2C AVCHD, M2PS & MPEG-2 recording | 2 | 36 | 36 | 1 | 4 | 0 | 36.23 % |
| M2D MprLib, MprLibCore & encoder parameters | 2 | 45 | 45 | 11 | 27 | 1 | 28.88 % |
| M2E IFO metadata, METAMGR, chapters & XML | 2 | 170 | 170 | 5 | 4 | 1 | 39.76 % |
| M2F Playback, MON, dubbing & HDMI output | 2 | 167 | 169 | 0 | 3 | 0 | 41.74 % |
| M9R Residue: unclassified tags, exports, imports & functions | 2 | 34,848 | 280 | 327 | 934 | 0 | 14.62 % |
