# E3106 — Shard 9R (`S9R_residue.json`) Pure Slot-1 VA-Band (`0x635c6000..0x63760000`) Tags Closure (`7` Disjoint Tags `SPEC_READY`)

- **Date:** 2026-11-30
- **Status:** Verified offline via whole-image Thumb-2 PIC census + 6-binary linked Unicorn execution (`LinkedHarnessV4`, `stub_hits == []`, `unhandled_ext_hits == []`, `0` code-skipping hooks)
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`7` PR-`#931`-disjoint pure Slot-1 VA-band `DECOMPILED -> SPEC_READY` tags: `CANNOT_QUEUE_EVENT`, `INT_ERROR`, `RG`, `TCUB`, `TIMING120p`, `d`, `debug`)
- **Maturity impact:** `94.92546529% -> 94.98161503%` (`+0.05614974%` overall; `tags: 93.074866% -> 93.449198%`)

## 1. Input & Tool Identities

| Artifact / Module | Path / Role | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | ILCE-6400 v2.00 ORIL application image (`0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | Linked UIPC queue/pool/semaphore kernel module | `2eb6865244bfcc9fa2fb2f11a98e642661bf9bd4e1326b1749c4601b0a66ba62` |
| `osal_utm.ko` | Linked OSAL timer module | `83b557f3b0da2510a1711446778befa1cf9ad8e73581813ad0b6e4e632c031e8` |
| `liro.ko` | Linked uITRON RTOS kernel module | `1bc13a86b385a7c0accd66e5ef594f973d98ba6d6e22dc4c9b2e88c2fb11a084` |
| `backup.ko` | Linked NVRAM/preset backup module | `e97cdbfbd191d93eb35d882a2e2e7023c6c9375a6b88496f552dd1c44b715f11` |
| `dmm.ko` | Linked DMA memory manager module | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| Verification suite | `tests/test_avcam_s9r_s1_band_tags_closure.py` | Tracked in repository |

Exact verification commands:

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s1_band_tags_closure -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 2. Whole-Image Thumb-2 PIC Census & 6-Binary Execution (`7` Tags, `207` Tag-String Entries, `389` Consumers)

A whole-image Thumb-2 PC-relative literal (`ldr` / `ldr.w [pc, #imm] + add rd, pc`) census over `av-cam.bin` (`0x635c6000..0x63dc7280`) across all `207` tag-string entries (`168` unique string VAs; `RG` and `TCUB` share `39` timecode strings) of the `7` PR-`#931`-disjoint pure Slot-1 VA-band `S9R` tags identifies `389` unique consumer functions, **every one of which resides strictly inside Slot 1's `S9R` VA band `[0x635c6000, 0x63760000)` (`out_band == 0`)**:

| Tag | Indexed Strings | Referenced Strings | Consumer Functions in `[0x635c6000, 0x63760000)` | Contract / Execution Summary |
| --- | ---: | ---: | ---: | --- |
| `CANNOT_QUEUE_EVENT` | 10 | 10 | 18 | `0x6363f25c..0x6368fe74` event-queue full paths via `.data` vtables `0x644e6370`, `0x644f8748`, `0x644f8a28` |
| `INT_ERROR` | 3 | 3 | 283 | `0x635c7c70..0x636e4b70` (`[SDF][INT_ERROR]` + CCNR timeout paths; 100% subset of `E3103` `SDF_CONSUMERS`) |
| `RG` | 39 | 39 | 20 | `0x636ed0e4..0x636f4e20` timecode/RG formatters via `.data` vtables `0x644f0868..0x644f28f0` + pre-prologue `0x636f194c`/`0x636f19bc` |
| `TCUB` | 74 | 74 | 42 | `0x636ec028..0x636f4e20` timecode/user-bits formatters incl. `0x636ed4a0` / `0x636f4e20` direct callback slots |
| `TIMING120p` | 4 | 4 | 4 | `0x6369b702` (pre-prologue `0x6369b700`, `0x63d5b396` `[r1 + 0x0c] <= 3` 4-way `tbb`), `0x6369b8ae`, `0x6369b96e`, `0x6369ba2e` |
| `d` | 64 | 59 (+ 5 GC'd) | 24 | `0x6363ce14..0x6366d510` incl. `0x6365c228` (`0x63666434` 15-entry frame-rate lookup) & `0x6366c6cc` (`+0x4508` output descriptor); 5 `.rodata` strings (`0x63ea6ec1..0x63ea6f7f`) have `0` PIC or pointer refs |
| `debug` | 13 | 13 | 18 | `0x6365b978` + `17` `[VDF][debug]` display consumers (`0x636f9fe0..0x63708830`) |

Of the `389` unique consumer functions, `300` were already verified end-to-end on 6-binary `LinkedHarnessV4` in `E3103` (`SDF_CONSUMERS` / `VDF_CONSUMERS`), and all `89` remaining consumer functions (`82` in `E3106_NEW_FAST_82` + `7` in `E3106_NEW_SPECIALIZED_7`) execute cleanly to `LR` with `SP == sp_init`, `stub_hits == []`, and `unhandled_ext_hits == []` using unmodified relocated `.data` C++ vtables.

## 3. Assumptions, Boundaries & What Is Not Established

- Single-CPU non-contended kernel external stubs (`ALLOWED_KERNEL_EXTS_V2 | EXTRA_KERNEL_EXTS`) match `E3104` / `E3105`.
- Downstream consumers of `utrace` log rings remain outside function-level tag contract scope.
