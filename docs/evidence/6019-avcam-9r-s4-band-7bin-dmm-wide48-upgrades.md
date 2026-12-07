# E6019 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) 7-Binary `dmm.ko` Linkage, `48-KiB` Wide Object Extents, Two-Hop `.bss` Discovery, and Small-Count Container Layouts (`42` `DECOMPILED -> SPEC_READY`)

- **Date:** 2026-11-30
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`9R`, Session Slot 4 VA band `0x63aa0000..0x63c40000`)
- **Prior evidence:** `E6018`, `E6017`, `E6016`, `E6015`, `E6014`, `E6013`, `E6012`, `E6010`, `E7034`

## 1. Inputs & Tool Identities

| Artifact | Path (local unpacked) | Size (B) | SHA-256 / Identity |
| --- | --- | ---: | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (ORIL v4 base `0x635c6000`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `124,028` | Linked @ `0x00100000` |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `35,632` | Linked @ `0x00120000` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `73,860` | Linked @ `0x00150000` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `84,896` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` (Linked @ `0x00900000`, ORIL slot `+704` `dmm_direct_call`) |
| `lib{ctl,common,ppr}.a.so` | `0800_appli/lib/*.a.so` | — | Linked user/kernel helper archives |
| Ledger | `docs/avcam-map/s4-band-upgrades-8.jsonl` | `79,486` | `42` cold-verified `DECOMPILED -> SPEC_READY` records (`0` overlap with `origin/main`) |
| Verifier | `tests/test_avcam_s9r_s4_band_7bin_wide48_v11_upgrades.py` | — | Unicorn `2.1.x` + Capstone `5.x` (`ARM:LE:32:v7` Thumb-2) |

## 2. Commands Executed

```powershell
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x63b01b96
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x63c15952
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_7bin_wide48_v11_upgrades -v
$env:AVCAM_BIN="__missing__"; .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_7bin_wide48_v11_upgrades -v; Remove-Item Env:\AVCAM_BIN
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.render_research_status --write
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Root-Cause Findings & Architectural Unlocks

1. **7-Binary `dmm.ko` Linkage (`0x635c60d8 + 704 = dmm_direct_call`):**
   - Relocating `dmm.ko` (`c5cb6257…`) at `0x00900000`, running `dmm_log_lkm_CreateArea`, wiring `[ctrl_info + 0x128]`, registering OSAL sync queue `0x00910042` (`dmm_timer_GetSyscnt`), and binding ORIL slot `+704` (`0x635c60d8 + 704`) to `dmm_direct_call` executes `0x63940000..0x63941200` DMM wrappers (such as **`0x63ac557c`**) end-to-end with zero synthesized stubs (`stub_hits == []`).

2. **`64-KiB` (`[-16 KiB .. +48 KiB)`) Wide Object Partitions + Two-Hop `.bss` Discovery:**
   - `p0..p3` (`0x20010000..0x20040000`, stride `0x10000`) previously populated only `[-16 KiB .. +16 KiB)`, leaving sub-objects beyond `+0x4000` (such as `r0 + 0x4288` in **`0x63b01b96`** -> `0x63d9ac86`) zeroed (`UC_ERR_READ_UNMAPPED`). Populating `b + 0x4000` extends each object cleanly to `+48 KiB` without inter-parameter overlap, while setting `0`-valued `.bss` flags from pass 1 to `1` during discovery exposes second-hop globals (`hop2_*`).

3. **Two-Hop `lvl1` Byte/Word-`1` (`modes 10, 11`) & Small-Count `(ptr, 1)`/`(1, ptr)` Container Layouts (`modes 12, 13`):**
   - In `E6012`–`E6018`, `*(uint8_t *)low_lvl1` (`0x00014000`) was `0x00` in every mode, preventing two-hop `[singleton + 0x1c] -> *(uint8_t *)ptr == 1` accessors (`0x63cd614c` / `0x6377b0ac` in **`0x63c15952`**) from taking their active branch. `modes 10..11` populate `low_lvl1` with `0x01010101` / `1` without vtable overwrite (`5` winning runs).
   - Alternating `(low_lvl1, 1)` and `(1, low_lvl1)` words (`modes 12..13`, `28` winning runs) bound mixed `(data_ptr, count)` linear container scans to `1` iteration instead of timing out across `0x00014000` (`81,920`) elements.

## 4. Verification Summary & Scope Boundaries

- **Upgraded ledger (`docs/avcam-map/s4-band-upgrades-8.jsonl`):** **`42` `DECOMPILED -> SPEC_READY`** functions across `0x63ac557c..0x63c3bb06` (`1,630` Thumb-2 instructions, `90` conditional branch sites, `178` clean AAPCS-preserving runs, `stub_hits == []`, `unhandled_ext_hits == []`, `0` overlap with all prior `SPEC_READY` ledgers on `origin/main`).
- **Shard `9R` counters (`docs/avcam-map/shards/S9R_residue.json`):** `total: 56,782`, `unmapped: 1,612`, `located: 141`, `decompiled: 15,972 -> 15,930` (`-42`), `spec_ready: 39,057 -> 39,099` (`+42`).
- **What is NOT established:** Hardware peripheral semantics outside the 7-binary linked image set and the remaining `1,700` non-setting `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` remain open for subsequent slices.
