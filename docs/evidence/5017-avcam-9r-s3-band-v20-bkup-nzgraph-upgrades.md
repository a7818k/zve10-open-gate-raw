# E5017 — Shard 9R Slot-3 VA-Band (`0x63900000..0x63aa0000`) `backup.ko` Dual-State NVRAM, All-Byte-Nonzero 3-Level Object Graph, and Direct IFD Stream Upgrades (`57` Contracts)

- **Date:** 2026-11-30
- **Slot / Scope:** `SESSION_SLOT: 3` — `docs/avcam-map/shards/S9R_residue.json`, strict Slot-3 VA band `[0x63900000, 0x63aa0000)`
- **Target image:** ILCE-6400 v2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`)
- **Linked modules & data:** `vmlinux.bin`, `osal_uipc.ko`, `liro.ko`, `backup.ko`, `utimer.ko`, `dmm.ko` (`DmmConfig.bin`, `CX62600_UC2.bin`, `kemco.txt`) — all from the same unpacked ILCE-6400 v2.00 updater (`0700_part_image/dev/nflasha3_unpacked/`)
- **Ledger artifact:** `docs/avcam-map/s3-band-upgrades-4.jsonl` (`57` rows, SHA-256 `e89d5f48e55b2e4677fe8e9e16f6742b82490530d8232c455ee4ea4423460eaa`)
- **Verification suite:** `tests/test_avcam_s9r_s3_band_v20_bkup_nzgraph_upgrades.py`

## 1. Summary of Findings

Profiling the remaining `2,056` `DECOMPILED` functions inside `[0x63900000, 0x63aa0000)` after `E5016` (`s3-band-upgrades-3.jsonl`) exposed three structural ABI/memory bottlenecks in `Slot3HarnessV18`:

1. **`backup.ko` `CX62600_UC2.bin` Always-Initialized Bank Count (`[0x00680010] = 0x2b3`) and Unprobed `0x00680000..0x0088ffff` NVRAM Payloads (`V19`)**:
   - Once `backup.ko:Data_init` initializes against `CX62600_UC2.bin` at `0x00680000`, `[0x00680010]` holds `0x2b3` (`691` active calibration banks), causing valid bank IDs in `Backup_read` (`0x635dd5a8`) / `BkupRead` to succeed unconditionally so caller `cbnz`/`cmp r0, #0` error branches (`BkupRead -> -1` / `E_NOEXS`) were unreachable. Conversely, callers branching on the calibrated payload value read out of `0x00680000..0x0088ffff` could not toggle downstream value predicates because `0x00680000..0x0088ffff` was excluded from concolic `UC_HOOK_MEM_READ` probing.
   - Toggling `[0x00680010] = 0` (`bkup_off: true`, e.g. `0x639b0438`, `0x63a611b8`) alongside page-tracked `0x00680000..0x0088ffff` NVRAM probing (`_dirty_low` rolled back from `low_ram_snap`, e.g. `0x63a67f18`, `0x63a69168`), baking `uipc_opt + 4 = 0x2000`, signaling `8x` OSAL semaphores, extracting immediate constants from direct callees, and extending code-hook start bounds to `min(entry_va, min(local_pcs))` across `8` pre-prologue functions (`0x6394eb36..0x63a8cd7e`) cold-verified **`21` contracts** (`s3_band_v19_bkup_dualstate`).

2. **Zero Low Bytes (`0x00`) in Legacy `0x20050000` / `0x20060000` Object-Pointer Scratch Templates (`V20` All-Byte-Nonzero 3-Level Object Graph)**:
   - Legacy scratch preparation filled `p0..p3` (`0x20010000..0x2004ffff`) with `0x20050000` (`00 00 05 20` LE) and `lvl1` (`0x20050000`) with `0x20060000` (`00 00 06 20` LE). Every 4-byte word had byte `+0 == 0x00`, byte `+1 == 0x00`, and low halfword `+0 == 0x0000`.
   - Consequently, handle/state-guard helpers such as `0x63d6a930` (called by `0x63a02d98`: `ldrb r3, [r0, #4]; cbz r3, #0x63d6a942; ldr r3, [r0]; cmp r1, r3`) always saw `r3 == 0` at `[obj + 4]` and exited early with `2`, starving caller `cmp r0, #0` branches.
   - Constructing a 3-level **all-byte-nonzero aligned pointer graph** (`nz_objs: true` — `p0..p3` filled with `P_NZ_OBJ = 0x20341104`, `0x20340000..0x2034ffff` filled with `P_NZ_LVL2 = 0x20351104`, and `0x20350000..0x2035ffff` filled with `0x01010101`, preserving Itanium vptr slots when `vt != None`) ensures every 4-byte slot is simultaneously a 4-byte aligned mapped pointer and nonzero on every `ldrb`/`ldrh`/`ldr` lane (`0x04`, `0x11`, `0x34`/`0x35`, `0x20`), unlocking **`31` contracts** up to `30` conditional-branch edges (`0x639566fc`) and `167` instructions (`0x6391ae64`).

3. **1-Hop Direct TIFF/EXIF/MakerNote IFD Stream Arguments (`IFD4_VA = 0x20950000`, `IFD2_VA = 0x20960000`)**:
   - While `E5015`'s `0x63d41d82` dereferences `[ctx + 0x6600]` via `EXIF_CTX` (`0x20940000`), sibling metadata parsers such as `0x63d41a00` (called by `0x639a3324` and `0x639a336c` with `r1 = [p0 + 0x18]`) pass `r1` directly to `0x63d1faa2(r0=ifd_ptr, r1=tag)`. Including `IFD4_VA` (`0x20950000`) and `IFD2_VA` (`0x20960000`) directly in register and sub-object pointer candidates unlocked **`12` IFD consumer contracts** (`36` net `V20` contracts combined with `nz_objs`).

## 2. Quantitative Contract Summary

| Metric | Value |
| --- | --- |
| Upgraded `S9R` functions (`DECOMPILED -> SPEC_READY`) | **`57`** (`21` `V19` + `36` `V20`) |
| VA span | `0x6391ae64` .. `0x63a95cb0` (100% inside `[0x63900000, 0x63aa0000)`) |
| Total local instructions executed | **`3,112 / 3,112` (`100.00%`)** |
| Satisfiable conditional-branch edges covered | **`390 / 390` (`100.00%`)** |
| Minimal set-cover replay runs | **`239`** |
| Largest branch-edge contract | `0x639566fc` (`30` conditional-branch edges, `60` instructions) |
| Largest instruction-body contract | `0x6391ae64` (`167` instructions, `28` conditional-branch edges) |
| Synthesized callee returns / unlinked service stubs | **`0`** (`stub_hits == []`, `unhandled_ext_hits == []`) |
| `S9R_residue.json` `decompiled` | `15,023 -> 14,966` (`-57`) |
| `S9R_residue.json` `spec_ready` | `40,066 -> 40,123` (`+57`) |
| Overall `avcam_dashboard` maturity (stacked on `#943` + `#952`) | **`95.23498054% -> 95.24674444%`** |

## 3. Reproducibility & Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s3_band_v20_bkup_nzgraph_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 4. Assumptions, Boundaries, and What Is Not Established

- All `57` upgraded functions execute unmodified `av-cam.bin` (`90d515cf…`) and linked kernel-module `.text` instructions in Unicorn Cortex-A9 Thumb-2/ARM mode with `stub_hits == []`.
- High-level semantic naming of undocumented internal structs in `0x63900000..0x63aa0000` beyond proven instruction/branch/return contracts is not claimed.
- Remaining `DECOMPILED` functions in `[0x63900000, 0x63aa0000)` (~`1,999` entries) require user-space shared-library linkage (`libctl.a.so`, `libcommon.a.so`, `libppr.a.so`), wider CamCore MMIO register modeling, `.data` function-pointer table witness seeding, and uITRON event-flag (`pol_flg`/`wai_flg`) bitmask state transitions.
