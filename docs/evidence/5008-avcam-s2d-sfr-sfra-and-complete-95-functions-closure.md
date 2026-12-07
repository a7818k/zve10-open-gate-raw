# E5008 — Shard 2D 7-Binary Linked Closure of `SFR`, `SFRA`, and All 95/95 Shard 2D Functions

- **Date:** 2026-11-30
- **Domain:** `S2D_codecs_raw_aif.json` (`2D` — Still/video encoders, RAW develop and AIF DMA)
- **Status:** `SPEC_READY` (2 tags / 141 strings promoted `DECOMPILED -> SPEC_READY`; all 35 remaining `S2D` shard functions promoted `22 UNMAPPED + 13 LOCATED -> SPEC_READY`, reaching **`95 / 95 = 100.00% SPEC_READY`** for `S2D` functions alongside `3 / 3 = 100.00% SPEC_READY` for `S2D` MMIO pages)

## 1. Input & Tool Provenance

All static-census and execution steps run against unmodified Sony `ILCE-6400` v2.00 updater (`00016147`) binaries and setting files:

| Input | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`ORIL` base `0x635c6000`) | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`0x60008000`) | `4,085,888` | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `38,940` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `65,276` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `73,860` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `20,156` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `84,896` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin` | `1,148,036` | `241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154` |
| `0800_appli/setting/DmmConfig.bin` | `77,108` | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `0800_appli/setting/kemco.txt` | `1,655` | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |

Verification commands:

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2d_sfr_sfra_and_full_functions_closure -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 2. Seven-Binary Execution & Protocol Contracts

Earlier `DECOMPILED` records (`E1976:sfra`, `E1978`) read `SFR` and `SFRA` on the `dd8f8d0c` build without executing the updater image `90d515cf...`. Re-censusing `90d515cf...` directly and executing every consumer in the 7-binary linked Unicorn Cortex-A9 VM (`stub_hits == []`, zero synthesized callee returns) establishes:

1. **`SFRA` (107 strings) -> `SPEC_READY`**:
   - Per-function Thumb-2 PIC + `string_ref` census on `90d515cf...` maps all `107 / 107` `[SFRA]` strings across 50 functions (`0x63a7d724..0x63a88758`).
   - `ScalarInfraAsyncMain` (`0x63a81cb4..0x63a820c4`) is a non-returning RTOS task loop: `0x63a81cb4..0x63a81d12` constructs all five `ScalarInfra*` `.bss` singletons (`0x63d82cd0`, `0x63d82caa`, `0x63d82cea`, `0x63d82d1a`, `0x63d82d36`) and binds its `InfraMsg` stack buffer (`0x01f19e60` on a dedicated 8 KB-aligned Linux `thread_info` stack `0x01f19f00`), then loops at `0x63a81d12` receiving from UIPC queue `0x0167046a` (`0x63a93418 -> osal_rcv_msg_tmo`) and dispatching both `msg_type == 2` CMD (`0x63a81d96..0x63a8205a`) and `msg_type != 2` CMP/unknown (`0x63a8205c..0x63a820c4`) routes.
   - All 50 `SFRA` functions execute end-to-end (`stub_hits == []`), including `0x63a7e6f0` (`DrvCallRc` with stack arguments at `sp+0x00`/`sp+0x04` and registered `RcResourceMgr` `0x63a18e98` node), `0x63a84d14`, and `0x63a84f7c` (`0x63a7d834` live DMM resource sync on `0x272`/`0x273` + `0x63a84948` + `0x63a9387c`).

2. **`SFR` (34 strings: 32 live + 2 unreferenced) -> `SPEC_READY`**:
   - Whole-image Thumb-2 PIC + literal-word census on `90d515cf...` resolves 32 of 34 `[SFR]` strings across 24 routines (`0x63a7dbec..0x63a8e804`), including two split-vtable entries (`0x63a8e4f8` for `0x63f643d0`, indexed at `0x63a8e4fa`; and `0x63a8e758` for `0x63f64501`, indexed at `0x63a8e75a`), while proving that `0x63f649d8` and `0x63f64a15` (`AudioPin*SendToAsyncTask`) have zero valid PIC or 32-bit word references anywhere in `90d515cf...`.
   - All 24 routines execute end-to-end (`stub_hits == []`), including `ScalarInfraAudioSequenceSysv` methods (`0x63a8765c..0x63a87e60` on singleton `0x63a866f4()`) and the SDS async server loop `0x63a8e000` (`0x63a8e000..0x63a8e038` init + full dispatch iteration on UIPC queue `0x01670464`).

3. **All 35 Remaining `S2D` Shard Functions Promoted to `SPEC_READY` (`60 -> 95 / 95 = 100.00%`)**:
   - Exact domain attribution (`avcam_shards._signals` + `_own_domains` + `_propagate` on `avcam_map.sqlite`) confirms the 95 `S2D` functions equal the disjoint union `E5003_S2D_15` (`15`) $\cup$ `S2D_NEW_45` (`45`, `E5006`) $\cup$ `S2D_FINAL_35` (`35`).
   - All 35 remaining `S2D` functions (`0x639ce0e4`, `0x639ce178`, `0x639ce2a0`, `0x63a7dde0`, `0x63a7e238`, `0x63a7e6f0`, `0x63a7e97c`, `0x63a7f5b0`, `0x63a80ae8`, `0x63a81374`, `0x63a81cb4`, `0x63a83dbc`, `0x63a867fe`, `0x63a86c04`, `0x63a86e2c`, `0x63a86ff8`, `0x63a87172`, `0x63a8835a`, `0x63a887d2`, `0x63a89cb4`, `0x63a8e804`, `0x63a90ec6`, `0x63a90f4e`, `0x63b2c502`, `0x63b306fc`, `0x63b30e5c`, `0x63b31188`, `0x63b31f4a`, `0x63b332d8`, `0x63b36db4`, `0x63b3bd1e`, `0x63b3d73c`, `0x63b3dcf8`, `0x63b3e260`, `0x63b3f190`) execute with `stub_hits == []`, including:
     - Four split-prologue RCRAW/IDT entries entered at their true Thumb-2 prologues (`0x63b2c4fc -> 0x63b2c502`, `0x63b31f44 -> 0x63b31f4a`, `0x63b332d0 -> 0x63b332d8` with `:uc` PA `[r0 + 0x54] = 0x14200000` aligned via `0x63db25c8` and converted via `vmlinux.bin:arch_phys_to_noncache`, and `0x63b3bd1c -> 0x63b3bd1e`).
     - `ImolaEnc` channel teardown `0x639ce0e4` constructed via real grandparent constructor `0x639e0ce8 -> 0x63d5a574` (`iml_obj = parent + 8`, open channel at `[iml_obj + 0xe970]`, Imola sync RPC `0x0061003c` magic `0x1111`).

## 3. Assumptions, Boundaries, and Remaining `S2D` Items

- Zero-reference dead-string tag `RC_Acquire` (`E0787`, `E1842`) remains `UNMAPPED` per repository convention.
- With `S2D` MMIO at `3/3 = 100%` and `S2D` functions now at `95/95 = 100%`, only three `DECOMPILED` `S2D` tags (`IMLENCSTAT`, `RC`, `SFRS`, whose remaining consumers reside in `S9R`) remain in `S2D_codecs_raw_aif.json`.
