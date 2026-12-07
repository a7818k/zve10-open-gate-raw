# E6022 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) v13 `std::locale::_S_initialize_once`, `.data`/`.bss` Fast Rollback, Real-Timeout Separation & `NEG1` Itanium RTTI Replay (`169` Contracts: `6` `UNMAPPED -> SPEC_READY`, `7` `UNMAPPED -> DECOMPILED`, `156` `DECOMPILED -> SPEC_READY`)

- **Date:** 2026-11-30
- **Author / Slot:** Slot 4 (`research/avcam-s4-s9r-locale-retneg1-ops-v13`, stacked on PR `#890` / `E6021`)
- **Primary Image:** ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL v4 base `0x635c6000`, size `16,674,456` B)
- **Linked Companion Binaries (`9`-binary `S4HarnessV13` VM):**
  - `osal_uipc.ko` (`SHA-256: 0b0bf5d0a1a5e195335df9cb82728b1cf3fa0ebff3b60d1dd33cf3a72b5e6305`)
  - `osal_utm.ko` (`SHA-256: 8f8682eb6a1d06d07b0ca9bc1e60e5bd9ff0e351e8ec6ff76cd8f251841d7d76`)
  - `backup.ko` (`SHA-256: e3a9705b2e1d522be0807ca8e97f4f1df0175c627b9a43d4e3b5c1b86d108c4e`) + `CX62600_UC2.bin`
  - `dmm.ko` (`SHA-256: 13fa5e285b35799395d3284f08d07ed4cd3f6b30ab5fa2baef6b401105f7ee6d`)
  - `liro.ko` (`209`-slot ORIL service table + `del_flg` `0x635dcf14` / `del_sem` `0x635dce08`)
  - `libctl.a.so`, `libcommon.a.so`, `libppr.a.so`
- **Artifacts Updated:**
  - `docs/avcam-map/s4-band-functions-4.jsonl` (`169` cold-verified rows in `[0x63aa205c, 0x63c3cd40]`)
  - `docs/avcam-map/shards/S9R_residue.json` (`unmapped: 1,465 -> 1,452`, `decompiled: 15,360 -> 15,211`, `spec_ready: 39,816 -> 39,978`, `total: 56,782`)
  - `tests/test_avcam_s9r_s4_band_locale_rw_rollback_v13_upgrades.py`

## 1. Root-Cause Findings & `S4HarnessV13` Mechanics

1. **Genuine `std::locale::_S_initialize_once()` (`0x63aa2cec` -> `0x643a8da4 = 0x643a908c`):**
   - Disassembly of `std::locale::classic()` (`0x63aa2d20`) showed it loads `[0x643a8da4]` (`_S_classic`) and tail-calls `0x63aa2cec` (`_S_initialize_once`), whereas `0x63aa205c` (`_S_get_c_locale`) writes `0` to `0x643a8da8`.
   - Executing genuine `0x63aa2cec()` at boot populates `[0x643a8da4] = 0x643a908c` (`std::locale::_Impl` with `_M_facets = 0x643a8eb4`, `_M_facets_size = 14`, and all `14` `.bss` facets `0x643a8e1c..0x643a92e8` bearing real `av-cam.bin` `.rodata` RTTI vtables) with `stub_hits == []` and `unhandled_ext_hits == []`. Pairing `[p0] = 0x643a908c` (`loc_c`) with `_M_facets_size = 0` (`loc_bhs`) and `_M_facets[idx] = NULL` (`loc_cbz`) proves `std::has_facet` consumers such as `0x63aa5e7c`, `0x63aa5ec0`, and `0x63aa5f04` across `25 / 25` instructions and `__dynamic_cast` (`0x63ab332c`) returns `{1, 0, 0}`.

2. **Page-Level `.data`/`.bss` (`0x63dd6000..0x64a00000`) & `.ko`/Low-RAM (`0x00100000..0x0093ffff`) Fast Rollback + `task_struct->stack` (`+0x08`):**
   - `LinkedHarnessV4..V8` tracked `dirty_pages` on `0xe3dd6000..0xe4a00000` (`CODE_END | 0x80000000`) and `0x20100000..0x21000000`, omitting direct guest writes to `av-cam.bin`'s primary `.data`/`.bss` (`0x63dd6000..0x64a00000`) and `.ko` `.bss` (`0x00100000..0x0093ffff`). As a result, once-only state guards (e.g. `0x63aa205c`) and aborted `osal_lock` (`0x00100214`, spin bit `0x80000000`) mutations persisted into later profiles of the same function.
   - Adding `UC_HOOK_MEM_WRITE` page-dirty sets over `0x63dd6000..0x649fffff` and `0x00100000..0x0093ffff` (with Phase-C/D queue-registration checkpoints), wiring `[self.tasks + 0x08] = 0x0021e000` (`current->stack` read by `osal_valloc_msg_wait` at `0x001037b8`), and short-circuiting single-threaded `osal_lock` retry spins at `0x00100240` eliminates cross-run state leakage.

3. **Real-Timeout Separation (`_had_uc_err`), `8-KiB` `zero_structs`, `4x` `8-KiB` Itanium RTTI Vtables (Incl. `NEG1 = 0x6367439f`), & 3-Level Ops Tables:**
   - Separating fast `UcError` faults from genuine `step_cap` exhaustion prevents pointer-probing faults from tripping the `8`-timeout cap before `vt = None` (pure writable `pImpl`), `VT_ITA_BX` (`0x20320100`), `VT_ITA_RET0` (`0x20322100`), `VT_ITA_RET1` (`0x20324100`), and `VT_ITA_NEG1` (`0x20326100` using genuine `.text` `mov.w r0, #-1; bx lr` at `0x6367439f`), `8-KiB` `zero_structs`, full 3-level ops tables (`0x00014000..0x00044000`, `lvl1`, `lvl2`), `5th..12th` stack arguments, and `schedule` / `hwtimer_read_clock` kernel trampolines run.
   - Combined with strict function-crediting citation filtering (excluding tag-only E-IDs) and epilogue-safe pre-prologue trimming (`resolve_and_decode_v13`), this closes **`13` uncredited `UNMAPPED` functions** (`6` `UNMAPPED -> SPEC_READY`: `0x63b2b480`, `0x63c05d92`, `0x63c16ffc`, `0x63c19c72`, `0x63c1f146`, `0x63c237ce`; plus `7` `UNMAPPED -> DECOMPILED`) and upgrades **`156` `DECOMPILED` functions to `SPEC_READY`** (including `0x63bbcd0a` `149` insns, `0x63b741f4` `145` insns, `0x63aebbb6` `137` insns/`10` branches, and `0x63b396a0` `122` insns/`14` branches).

## 2. Verification & Boundaries

- **Commands:**
  - `python -m unittest tests.test_avcam_s9r_s4_band_locale_rw_rollback_v13_upgrades tests.test_avcam_s9r_s4_band_subobj_litcmp_v12_upgrades tests.test_avcam_status_svg tests.test_avcam_dashboard -v`
  - `python -m tools.research.avcam_dashboard --check --out docs/avcam-map`
  - `python -m tools.research.knowledge_map check`
  - `python -m tools.research.ci_check --summary`
- **Coverage & Isolation:** All `162` newly `SPEC_READY` functions (`6` from `UNMAPPED` + `156` from `DECOMPILED`) execute `6,421 / 6,421` (`100.00%`) local instructions and all `498` satisfiable conditional-branch sites with `stub_hits == []`, `unhandled_ext_hits == []`, and `169 / 169` (`dropped = 0`) fresh-worker cold-VM reproducibility. Zero addresses overlap any prior function ledger or open PR (`#889`, `#891`, `#928`, `#929`).
- **Not Established:** The `7` `UNMAPPED -> DECOMPILED` rows remain graded `DECOMPILED` (`0.60`), and `std::has_facet` consumers whose facet `id` exceeds the `14` classic facets installed by `0x63aa2cec` (e.g. `0x63aa5e38`) remain `DECOMPILED`.
