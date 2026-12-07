# E6028 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) v19 `209 / 209` Complete ORIL Closure, Dynamic EXIF/MakerNote IFD Streams (`0x6442ec6b` Mode Gate), & 3-Level All-Byte-Nonzero Object Graph (`25` `DECOMPILED -> SPEC_READY` Upgrades)

- **Date:** 2026-11-30
- **Status:** Verified (`25` forward- and reverse-order cold-verified `DECOMPILED -> SPEC_READY` upgrades in `docs/avcam-map/s4-band-upgrades-14.jsonl`, `0` reverse-order drops)
- **Inputs & Tool Identities:**
  - Firmware image: ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL v4 base `0x635c6000`, size `16,674,456` bytes)
  - Complete `209 / 209` ORIL linked runtime (`FullOrilExifNzCowHarnessV19`): `vmlinux.bin` (`5,261` `__ksymtab` exports incl. `tmonitor_write`, `tmonitor_start`, `tmonitor_stop`, `tmonitor_dump`, `memcpy`, `outer_cache_fc_open`, `outer_cache_fc_close`), `osal_uipc.ko`, `osal_utm.ko` (`k_utm_init` thread/subsystem exports), `liro.ko`, `backup.ko` (`CX62600_UC2.bin`), `utimer.ko`, `dmm.ko` (`/setting/DmmConfig.bin` + `0x63be06d4`), `dmac.ko` (`dmac_mem_transfer_async`), `dma330.ko` (`dma330_mem_transfer_async`), plus `8` firmware subsystem singletons (`0x6388eb70..0x639e8480`) and 3rd Dual-Pool slab `0x644089e8 -> 0x20880000`
  - Index database: `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` Phase-0 function rows; `56,782` Shard `9R` rows)
  - Committed ledger: `docs/avcam-map/s4-band-upgrades-14.jsonl` (`25` rows in `[0x63ac5dc4, 0x63c33cf8]`, SHA-256 `0111d79e62bbc95e39012e4a17cc191a964246ee3490ee6659eb4bc1261396fa`)
  - Verification suite: `tests/test_avcam_s9r_s4_band_209_oril_exif_nzgraph_v19_upgrades.py`

## 1. Root-Cause Findings & `FullOrilExifNzCowHarnessV19` Mechanics

1. **Complete `209 / 209` (`100.00%`) ORIL Service Table Closure (`0` Remaining Stubs):**
   - Auditing `liro.ko`'s `.rel.init.data` against `0x635c60d8` in `FullDmmSubsysCowHarnessV18` identified `16` remaining stubbed ORIL service slots: `7` thread/subsystem exports in `osal_utm.ko` (`+0x1e4` `osal_create_thread`, `+0x1e8` `osal_create_waitable_thread`, `+0x1ec` `osal_exit_thread`, `+0x1f0` `osal_wait_thread_exit`, `+0x1f4` `osal_thread_id`, `+0x1f8` `osal_subsystem_id`, `+0x1fc` `osal_set_cpu`), `1` in `dmac.ko` (`+0x2f4` `dmac_mem_transfer_async`), `1` in `dma330.ko` (`+0x314` `dma330_mem_transfer_async`), and `7` in `vmlinux.bin` `__ksymtab` (`+0x2c4` `tmonitor_write`, `+0x2c8` `memcpy`, `+0x2f8` `outer_cache_fc_open`, `+0x2fc` `outer_cache_fc_close`, `+0x320` `tmonitor_start`, `+0x324` `tmonitor_stop`, `+0x328` `tmonitor_dump`).
   - Linking `osal_utm.ko` (`k_utm_init`), `dmac.ko`, `dma330.ko`, and `vmlinux.bin` `__ksymtab` brings unresolved `liro.ko` ORIL relocations to **`0 / 209`**, unlocking thread/OSAL wrappers such as `0x63ac5dc4` (`57` insns, `3` branches calling `0x635dd3e8`, `0x635dd404`, `0x635dd4ac`, `0x635dd4c8`).
2. **Dynamic Per-Function Sony EXIF/MakerNote IFD Directory Streams & `0x638a5d3c` (`[0x6442ec6b]`) Mode Gate:**
   - The EXIF/MakerNote tag-serializer family `0x63aea82c..0x63aeac1c` (`9` functions) calls `0x638a5d3c(out_count_ptr)`, which reads `.bss` byte `[0x6442ec6b]` (`*0x645a7ebc + 3`), returning `0` only when `[0x6442ec6b] in {6, 7, 0xd}` and `-4` (`0xfffffffc`) otherwise, then loops `count` times invoking `0x63d1f96e` / `0x63d1f9da` on `EXIF_HOLDER -> EXIF_CTX -> IFD2_VA`. Contrasting `[0x6442ec6b] == 0` (`rv = -4`) against `[0x6442ec6b] == 6` with dynamically populated 12-byte IFD directory entries (`IFD2_VA` / `IFD4_VA` vs `ZERO_CTX`) proves all `9` functions (`0x63aea82c`..`0x63aeac1c`) plus `0x63bf5be8` (`0x63d1faa2`) across `100%` of instructions and branch edges.
3. **3-Level All-Byte-Nonzero Aligned Object Graph (`NZ_P0..P3 -> NZ_L1 0x20341104 -> NZ_L2 0x20381104 -> 0x01010101`):**
   - Unlike page-aligned scratch pointers (`0x20020000`, whose low byte and low halfword are `0`), `0x20611104 -> 0x20341104 -> 0x20381104` are 4-byte-aligned object pointers with all four byte lanes (`0x04, 0x11, 0x34/0x61, 0x20`) and both halfwords nonzero, unlocking mixed `ldr` + `ldrb`/`ldrh` functions (`0x63ad5474`, `0x63af2044`, `0x63af9a98`, `0x63b54f4c`, `0x63b7486c`, `0x63c239de`, `0x63c337b0`).

## 2. Cold-Verified Results (`s4-band-upgrades-14.jsonl`)

All `25` contracts passed independent cold verification on fresh `FullOrilExifNzCowHarnessV19` instances (`visited_insns == body_insns`, `100%` satisfiable conditional-branch edge coverage, `>= 2` AAPCS-preserving runs, `stub_hits == []`, `unhandled_ext_hits == []`):

- **Upgraded rows (`DECOMPILED -> SPEC_READY`):** `25` functions (`0x63ac5dc4 .. 0x63c33cf8`)
- **Total instructions proven `100%`:** `1,645` local Thumb-2 instructions (`max = 287` instructions at `0x63b7ed70`; `285` at `0x63b7486c`)
- **Total conditional branches proven (`taken` + `fall-through`):** `86` conditional-branch sites (`max = 12` branches at `0x63b7486c`; `11` at `0x63af9a98`, `0x63b54f4c`)
- **Shard `9R` function state transition (stacked on `E6027` / PR `#1002`):**
  - `unmapped`: `1,284` (unchanged)
  - `located`: `385` (unchanged)
  - `decompiled`: `13,871 -> 13,846` (`-25`)
  - `spec_ready`: `41,242 -> 41,267` (`+25`)
  - `total`: `56,782` (`1,284 + 385 + 13,846 + 41,267 == 56,782`)
  - Overall `avcam_dashboard` maturity (on stack): `95.56061638% -> 95.56577598%` (`+0.00515960%`)

## 3. Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_209_oril_exif_nzgraph_v19_upgrades -v
$env:AVCAM_BIN="__missing__"; .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_209_oril_exif_nzgraph_v19_upgrades -v; Remove-Item Env:AVCAM_BIN
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 4. Assumptions, Boundaries & What Is Not Established

- **Assumptions & boundaries:** Bounded offline `209 / 209` ORIL linked Unicorn execution proves deterministic Thumb-2 instruction/branch contracts (`stub_hits == []`, `unhandled_ext_hits == []`); hardware DMA interrupts, SMP scheduling races, and live optical inputs remain outside offline scope.
