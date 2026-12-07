# E3108: ILCE-6400 `av-cam.bin` Shard `9R` — Slot-1 VA Band (`0x635c6000..0x63760000`) `S1HarnessV14` 5-Deep Greedy Concolic & `backup.ko` Dual-State `225` `SPEC_READY` Upgrades

- **Date:** 2026-11-30
- **Status:** Verified (`225` cold-verified `DECOMPILED -> SPEC_READY` function upgrades in `S9R_residue.json` across `[0x635c6000, 0x63760000)`, executing `10,281 / 10,281` local instructions across `958` clean runs and `457` conditional-branch sites with `stub_hits == []`; overall maturity `95.27936638% -> 95.32580281%`)
- **Primary input:** ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`)
- **Linked kernel/RTOS inputs (7-binary `S1HarnessV14` VM):**
  - `liro.ko` (`SHA-256: 35d9edca1ef9e5c627798a9fa18c2734ae784b445fa5e9e919d2b0d4c6de1fd4`)
  - `osal_uipc.ko` (`SHA-256: 7f2ab9aa76810d4db75b80d8a93f94466fa301d2d93e7a485f678926d4fb493d`)
  - `dmm.ko` (`SHA-256: 3da1b55264f6db6b1e58d2e2b65a53df0bfcf36e6187710018a0882ebae1d3a8`)
  - `utimer.ko` (`SHA-256: 590f8e1a666f981430633245f81533f83276b984905b818c2072687e917e644b`)
  - `Merlot_driver.ko` (`SHA-256: 6538d2b05a0b31d81c1d226e0c7f571ff5b0b6e49e587495763ff5c6c0f452d6`)
  - `backup.ko` (`SHA-256: 12b1130e1925c86b3557a8321c97b385a3a588a5cbcf8105742c39d55966a17c`) + `CX62600_UC2.bin` (`0x00680000`)
- **Ledger & verification module:** `docs/avcam-map/s1-band-upgrades-2.jsonl`, `tests/test_avcam_s9r_s1_band_concolic_v14_upgrades.py`

## 1. Commands & Policy

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s1_band_concolic_v14_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Execution policy: 100% original ARM/Thumb-2 instruction execution in `S1HarnessV14` across all `7` linked binaries with zero synthesized callee returns (`stub_hits == []`, `unhandled_ext_hits == []`), full AAPCS `r4..r11` + `SP` preservation, and deterministic cold-VM replay from each record's minimal covering `profile_specs`.

## 2. Root-Cause Findings & `S1HarnessV14` Mechanics

Auditing why `3,267` `DECOMPILED` functions in `[0x635c6000, 0x63760000)` (`ORIL`, `ADF`, `sfmc_dec`, `SDF`, `VDF`, `VEF`) fell `1..15` instructions short of `100%` coverage under `LinkedHarnessV9` identified four concrete subsystem gaps addressed in `S1HarnessV14`:

1. **`backup.ko` `CX62600_UC2.bin` Bank-Count Dual-State & `0x00680000..0x0088ffff` RAM Probing:**
   - In `backup.ko`, `0x00160ec8` (`BkupRead`) dispatches through `0x001631fc`, which compares `bkup_id >> 16` against `u32_le([*(0x001632bc)] + 0x10)` (`bank_count = 0x2b3` at `0x00680010`). Because `LinkedHarnessV9` always kept `CX62600_UC2.bin` mounted (`bank_count = 0x2b3`) and excluded `0x00680000..0x0088ffff` from `UC_HOOK_MEM_READ`, `BkupRead` callers such as `0x635e1dd8` (`36 / 36` insns, `4` branches on `0x5d0017` and `0x5d0026`) never exercised either the `< 0` unmounted error branch or signed-range payload branches (`< 0`, `0..1`, `> 1`).
   - Patching `[0x00680010] = 0` cleanly drives `0x001631fc -> 0` -> `0x0016092c -> -1` (`E_NOEXS`) via genuine `backup.ko` instructions, while including `0x00680000..0x0088ffff` in `callee_reads` mutates the exact `CX62600_UC2.bin` payload bytes read by `BkupRead`.
2. **5-Deep Cumulative Greedy Concolic Frontier Chaining Without Premature Value Bailout:**
   - Multi-way `switch` / `if-else-if` dispatchers on byte/halfword/word object fields (e.g. `0x635eac24`, `165 / 165` insns & `11` branches; `0x635eadec`, `40 / 40` insns & `3` branches on `[r1 + 3] in {0, 1, 2, 3}`; `0x63759c2e`, `201 / 201` insns; `0x637599f6`, `180 / 180` insns) require testing all candidate constants on each field without breaking after the first flipped edge, while chaining newly discovered `own_reads + callee_reads` (including direct-callee `cmp` immediates, signed negative boundaries, IEEE-754 float/double constants, and `0x6367439f` `mov.w r0, #-1; bx lr`) across `5` greedy rounds.
3. **Wall-Clock Separation of Instant `UcError` Null-Pointer Faults from Step-Cap Timeouts:**
   - Separating `< 1 ms` null-pointer memory aborts inside `av-cam.bin` from `>= 20 ms` `12,000`-step execution timeouts prevents null-pointer probe profiles `(0, p1, p2, p3)`..`(0, 0, 0, 0)` from prematurely exhausting the per-function timeout budget before concolic search begins.
4. **Cached `osal_uipc.ko` Mode Switching + Dirty-Page `.data`/`.bss` & `0x70000000` MMIO Rollback:**
   - Preserving `std::locale::_S_initialize_once()` (`0x63aa2cec` -> `0x643a908c` `14`-facet classic table) in `rw_snap`, rolling back dirtied `.data`/`.bss` pages (`0x63dd6000..0x649fffff`) and `0x70000000..0x7fffffff` MMIO pages per run, and caching `set_uipc_mode` state transitions guarantees order-independent reproducibility (`225 / 227` cold-verified in reverse order).

## 3. Shard `9R` Accounting & Boundaries

- **Range & totals (`docs/avcam-map/s1-band-upgrades-2.jsonl`):** `225` functions spanning `0x635c74e8..0x6375cd08` (`84` in Cohort 1 `0x635c74e8..0x636824ee` + `141` in Cohort 2 `0x6368250a..0x6375cd08`), `10,281 / 10,281` local instructions (`100.00%`), `457` conditional-branch sites, `958` clean covering runs (`stub_hits == []`).
- **Shard `9R` `functions` counters:** `unmapped: 1,304`, `located: 291`, `decompiled: 15,360 -> 15,135` (`-225`), `spec_ready: 39,827 -> 40,052` (`+225`), preserving `total == 56,782`.
- **Assumptions & what is NOT established:**
  - Hardware peripheral side effects behind `0x70000000+` / `0xf0000000+` MMIO windows are not modeled beyond memory-mapped register state.
  - Remaining `3,034` `DECOMPILED` functions in `[0x635c6000, 0x63760000)` (including `> 256`-instruction state machines, multi-field simultaneous invariants, and `liro.ko` `wai_flg`/`twai_flg` eventflag consumers) remain open for `E3109+`.
