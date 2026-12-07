# E3109: ILCE-6400 `av-cam.bin` Shard `9R` — Slot-1 VA Band (`0x635c6000..0x63760000`) `S1HarnessV15` `thread_info->task` & `1.5-MiB` Wide-`CamCore` `62` `SPEC_READY` Upgrades

- **Date:** 2026-11-30
- **Status:** Verified (`62` cold-verified `DECOMPILED -> SPEC_READY` function upgrades in `S9R_residue.json` across `[0x635c6000, 0x63760000)`, executing `3,056 / 3,056` local instructions across `162` clean runs and `52` conditional-branch sites with `stub_hits == []`; overall maturity `95.32580281% -> 95.33859863%`)
- **Primary input:** ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`)
- **Linked kernel/RTOS inputs (7-binary `S1HarnessV15` VM):**
  - `liro.ko` (`SHA-256: 35d9edca1ef9e5c627798a9fa18c2734ae784b445fa5e9e919d2b0d4c6de1fd4`)
  - `osal_uipc.ko` (`SHA-256: 7f2ab9aa76810d4db75b80d8a93f94466fa301d2d93e7a485f678926d4fb493d`)
  - `dmm.ko` (`SHA-256: 3da1b55264f6db6b1e58d2e2b65a53df0bfcf36e6187710018a0882ebae1d3a8`)
  - `utimer.ko` (`SHA-256: 590f8e1a666f981430633245f81533f83276b984905b818c2072687e917e644b`)
  - `Merlot_driver.ko` (`SHA-256: 6538d2b05a0b31d81c1d226e0c7f571ff5b0b6e49e587495763ff5c6c0f452d6`)
  - `backup.ko` (`SHA-256: 12b1130e1925c86b3557a8321c97b385a3a588a5cbcf8105742c39d55966a17c`) + `CX62600_UC2.bin`
- **Ledger & verification module:** `docs/avcam-map/s1-band-upgrades-3.jsonl`, `tests/test_avcam_s9r_s1_band_camcore_v15_upgrades.py`

## 1. Commands & Policy

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s1_band_camcore_v15_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Execution policy: 100% original ARM/Thumb-2 instruction execution across all `7` linked binaries in `S1HarnessV15` with zero synthesized callee returns (`stub_hits == []`, `unhandled_ext_hits == []`), full AAPCS `r4..r11` + `SP` preservation, and deterministic cold-VM verification from each record's `profile_specs`.

## 2. Root-Cause Findings & `S1HarnessV15` Mechanics

Profiling fault PCs across remaining `DECOMPILED` functions in `[0x635c6000, 0x63760000)` revealed three structural bottlenecks resolved in `S1HarnessV15`:

1. **Linux `current_thread_info()->task` (`0x001037a8..0x001037c4`) Stack Linkage in `osal_uipc.ko`:**
   - On `-ERESTARTSYS` (`-512`) return paths inside `osal_uipc.ko`, `0x001037ac` computes `r3 = sp & ~0x1fff` (`0x0021e000` for `sp_init = 0x0021fe00`) and dereferences `thread_info->task` at `[r3 + 0xc]` followed by `task->signal` at `[task + 0x8]`. Because `[0x0021e00c]` was `0`, callers of `osal_uipc.ko` wait/sleep wrappers aborted at `0x001037b8` (`ldr r3, [0x0 + 8]`).
   - Wiring `[(sp & ~0x1fff) + 0xc] = self.tasks` (`0x00220000`) and `[0x00220008] = 0x00220100` across both `low_ram_snap_s0` and `low_ram_snap_s1` eliminates `0x001037b8` faults completely.
2. **`1.5-MiB` Wide-`CamCore` Sub-Object Arenas (`0x20240000` `CAMCORE_VT` & `0x20440000` `CAMCORE_DATA`) + `std::vector` Triple-Span Arena (`0x205a0000`):**
   - `CamCore` methods in `0x6363xxxx..0x636axxxx` access embedded sub-object pointers at offsets `+0x0847b0` (`542 KiB`, `0x63c49e3a -> 0x63c15e4a`) and `+0x099868..+0x0998b8` (`614 KiB`, `0x6366381c`, `0x6366222e`), exceeding the `64-KiB` `p0..p3` extents (`0x20010000..0x20060000`).
   - Mapping `CAMCORE_VT` (`0x20200000..0x20380000` -> `SUB_VT1` `0x20390000` -> `SUB_VT2` `0x20392000` with `POLY_VT_BX` vptr and zero scalar tail), `CAMCORE_DATA` (`0x20400000..0x20580000` -> 2-hop 4-byte-aligned data nodes terminating at `SUB_VT2`), and `VEC_OBJ` (`0x205a0000` repeating `(begin, begin+0x10, begin+0x80)` `std::vector` spans) into `tracked_boot_pages` preserves `O(dirty_pages)` rollback while unlocking wide-offset `CamCore` dispatchers and `.bss` `CamCore *` singletons.
3. **`640`-Instruction CFG Window & Simultaneous `2`-Register Pairs:**
   - Raising the CFG ceiling from `256` to `640` instructions and adding simultaneous `(r1, r2)`, `(r2, r3)`, and `(r0, r1)` small-constant pairs upgrades larger multi-guard functions up to `0x636330b4` (`274 / 274` instructions, `10` conditional branches).

## 3. Shard `9R` Accounting & Boundaries

- **Range & totals (`docs/avcam-map/s1-band-upgrades-3.jsonl`):** `62` functions spanning `0x635f30a4..0x63730bb8` (`31` in Cohort 0 + `31` in Cohort 1), `3,056 / 3,056` local instructions (`100.00%`), `52` conditional-branch sites, `162` clean covering runs (`stub_hits == []`).
- **Shard `9R` `functions` counters:** `unmapped: 1,304`, `located: 291`, `decompiled: 15,135 -> 15,073` (`-62`), `spec_ready: 40,052 -> 40,114` (`+62`), preserving `total == 56,782`.
- **Assumptions & what is NOT established:**
  - Hardware timer/WB kernel exports (`hwtimer_init_timer`, `hwtimer_read_clock`, `wbi_drop`) and ORIL slots `708`/`756`/`804` remain unmodeled in `S1HarnessV15`; functions hitting them are conservatively retained at `DECOMPILED`.
