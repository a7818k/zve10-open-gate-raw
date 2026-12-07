# E6021 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) v12 Sub-Object/Lane-Exact Replay & UNMAPPED `lv6` Closure (`353` Contracts: `44` `UNMAPPED -> SPEC_READY`, `103` `UNMAPPED -> DECOMPILED`, `206` `DECOMPILED -> SPEC_READY`)

- **Date:** 2026-11-30
- **Author / Slot:** Slot 4 (`research/avcam-s4-s9r-subobj-litcmp-liro-v12`, stacked on PR `#881` / `E6019`)
- **Primary Image:** ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL v4 base `0x635c6000`, size `16,674,456` B)
- **Linked Companion Binaries (`9`-binary `S4HarnessV12` VM):**
  - `osal_uipc.ko` (`SHA-256: 0b0bf5d0a1a5e195335df9cb82728b1cf3fa0ebff3b60d1dd33cf3a72b5e6305`)
  - `osal_utm.ko` (`SHA-256: 8f8682eb6a1d06d07b0ca9bc1e60e5bd9ff0e351e8ec6ff76cd8f251841d7d76`)
  - `backup.ko` (`SHA-256: e3a9705b2e1d522be0807ca8e97f4f1df0175c627b9a43d4e3b5c1b86d108c4e`) + `CX62600_UC2.bin`
  - `dmm.ko` (`SHA-256: 13fa5e285b35799395d3284f08d07ed4cd3f6b30ab5fa2baef6b401105f7ee6d`)
  - `liro.ko` (`209`-slot ORIL service table + `del_flg` `0x635dcf14` / `del_sem` `0x635dce08` + `setjmp` TCB frame at `tcb + 0x60`)
  - Userspace / shared archives mapped via `LinkedHarnessV7`: `libctl.a.so`, `libcommon.a.so`, `libppr.a.so`
- **Artifacts Updated:**
  - `docs/avcam-map/s4-band-functions-3.jsonl` (`353` cold-verified rows in `[0x63aa023a, 0x63c3ad8c]`)
  - `docs/avcam-map/shards/S9R_residue.json` (`unmapped: 1,612 -> 1,465`, `decompiled: 15,930 -> 15,827`, `spec_ready: 39,099 -> 39,349`, `total: 56,782`)
  - `tests/test_avcam_s9r_s4_band_subobj_litcmp_v12_upgrades.py`

## 1. Root-Cause Findings & `S4HarnessV12` Mechanics

1. **Slot-4 Band `lv6` `UNMAPPED` Backlog (`147` Functions Closed):**
   - When `avcam_linked_v6_specs` (`E7038`–`E7039`) introduced `resolve_and_decode_v6` (`4,096`-insn wide CFGs, `WitnessBookV3` pointer-table / `bw-branch` / `pre-prologue-bl` / `data-pointer` / `switch-or-vfp-caller-bl` / `indirect-address-taken` witnesses, indirect jump-table switch linear decode, and uncalled `prologue-cfg` decode), it explicitly skipped `SLOT4_MIN..SLOT4_MAX` (`[0x63aa0000, 0x63c40000)`) to avoid merge conflicts with Slot 4.
   - Auditing `[0x63aa0000, 0x63c40000)` against `lv5.s9r_credited_addresses` and all tracked `docs/avcam-map/*.jsonl` ledgers identified `164` remaining non-cited `UNMAPPED` candidates, of which **`147` resolve cleanly**:
     - **`44` `UNMAPPED -> SPEC_READY`** (`100%` local instruction and satisfiable-branch coverage with `stub_hits == []`, `unhandled_ext_hits == []`), led by `0x63ab0b0c` (`259` instructions, `1` conditional branch, called from `0x63aa526a`), `0x63be00fc` (`97` instructions, pointer-table slot `0x645784bc`), `0x63bdaea4` (`61` instructions, slot `0x6457822c`), and `0x63bdffb4` (`59` instructions, slot `0x6457781c`).
     - **`103` `UNMAPPED -> DECOMPILED`** (`46` `DECOMPILED_REPLAYED` with `>= 2` clean AAPCS-preserving runs, `25` `DECOMPILED_SWITCH_CFG` indirect jump-table functions such as `0x63aa8f34` with `899` instructions and `104` branch sites, and `32` `DECOMPILED_CFG` functions).

2. **`own_reads`-First Sub-Object/Lane-Exact Patching + 9-Binary + Uncached MMIO + Dual-Pool + Itanium RTTI (`206` `DECOMPILED -> SPEC_READY` Upgrades):**
   - Separating `own_reads` (`entry_va <= pc_mr < end_bound`, up to `36` `(addr, width)` slots) ahead of `callee_reads` (`24` slots) while keeping `UC_HOOK_MEM_READ` active across Phases A–D prevents helper/OSAL callee `.bss` reads from crowding out the target function's own `1`/`2`/`4`-byte struct, sub-object (`0x20000000..0x2008ffff` & `0x00010000..0x0005dfff`), `.bss`, and MMIO (`0x70000000..0x7fffffff` uncached `arch_phys_to_noncache` + `0xf0000000..0xfeffffff`) field checks.
   - Combining `LinkedHarnessV7`'s 9-binary linkage (`liro.ko` + `dmm.ko` + `osal_uipc.ko` + `osal_utm.ko` + `backup.ko`), both Sony C++ ref-counted `Pool` slab allocators initialized via `0x63bcacec(0x644071a8, 0x20800000, 0x80000)` and `0x63bcacec(0x644089e8, 0x20880000, 0x80000)` (persisted into `rw_snap` and `tracked_boot_pages`), 256-slot genuine `av-cam.bin` Thumb polymorphic vtables at `0x00060010` / `0x00060810` preceded by Itanium C++ ABI negative-offset RTTI headers (`[-16..0] = (0, 0, 0x644e5ce8, 0)`), PC-relative `[pc, #imm]` literal-pool `CMP` constants + pairwise immediate sums, 1-level CLI `argv` `atoi("0"/"1"/"2")` strings, exhaustive bitmask-partition dead-edge detection (`find_unsatisfiable_partition_edges`), and `liro.ko` `del_flg`/`del_sem` `E_NOEXS` state upgrades **`206` `DECOMPILED` functions to `SPEC_READY`** (`0` dropped in fresh-worker cold-VM verification), including `0x63bd68c4` (`78` insns, `8` branches), `0x63ac8550` (`67` insns, `7` branches), `0x63bdaa58` (`63` insns, `7` branches), `0x63bdc6ac` (`60` insns), and `0x63ac1c04` (`54` insns, `5` branches).

## 2. Verification & Boundaries

- **Commands:**
  - `python -m unittest tests.test_avcam_s9r_s4_band_subobj_litcmp_v12_upgrades tests.test_avcam_status_svg tests.test_avcam_dashboard -v`
  - `python -m tools.research.avcam_dashboard --check --out docs/avcam-map`
  - `python -m tools.research.knowledge_map check`
  - `python -m tools.research.ci_check --summary`
- **Coverage & Isolation:** All `250` newly `SPEC_READY` functions (`44` from `UNMAPPED` + `206` from `DECOMPILED`) execute `5,697 / 5,697` (`100.00%`) local instructions and all `445` satisfiable conditional-branch sites with `stub_hits == []`, `unhandled_ext_hits == []`, `>= 2` clean AAPCS-preserving runs, and `353 / 353` (`dropped = 0`) cold-worker reproducibility. Zero addresses overlap any prior function ledger or open PR `#880`.
- **Not Established:** The `103` `UNMAPPED -> DECOMPILED` functions (including `25` indirect-switch functions and `16` uncalled `prologue-cfg` functions) remain honestly graded `DECOMPILED` (`0.60`), and the `17` unresolved `UNMAPPED` rows in `[0x63aa0000, 0x63c40000)` remain `UNMAPPED`.
