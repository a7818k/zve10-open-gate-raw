# E6023 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) v14 Split Pre-Prologue Extent Unblocking & 6-Deep Live Greedy Concolic Frontier Replay (`203` `DECOMPILED -> SPEC_READY` Upgrades)

- **Date:** 2026-11-30
- **Author / Slot:** Slot 4 (`research/avcam-s4-s9r-greedy-concolic-preprol-v14`, stacked on PR `#932` / `E6022`)
- **Primary Image:** ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL v4 base `0x635c6000`, size `16,674,456` B)
- **Linked Companion Binaries (`9`-binary `S4HarnessV14` VM):**
  - `osal_uipc.ko`, `osal_utm.ko`, `backup.ko` + `CX62600_UC2.bin`, `dmm.ko`, `liro.ko`, `libctl.a.so`, `libcommon.a.so`, `libppr.a.so`
- **Artifacts Updated:**
  - `docs/avcam-map/s4-band-upgrades-9.jsonl` (`203` cold-verified `DECOMPILED -> SPEC_READY` rows in `[0x63aa2f3c, 0x63c04076]`)
  - `docs/avcam-map/shards/S9R_residue.json` (`decompiled: 15,211 -> 15,008`, `spec_ready: 39,978 -> 40,181`, `total: 56,782`)
  - `tests/test_avcam_s9r_s4_band_greedy_concolic_preprol_v14_upgrades.py`

## 1. Root-Cause Findings & `S4HarnessV14` Mechanics

1. **Split Pre-Prologue `pointer-table` / `shrinkwrap-bl` Body-Extent Unblocking (`149` Upgrades):**
   - Auditing the `no-cfg` bailouts in `[0x63aa0000, 0x63c40000)` revealed `157` short (`2..32`-byte) entry rows — predominantly `0x645773c4` `pointer-table` setting/check handlers (`0x63bdb1a8`, `0x63bdb1e4`, `0x63bdb220`, ...) and shrink-wrapped helpers (`0x63ab5e02`, `0x63ab5e4a`) — where the Phase-0 prologue scanner split the pre-`push` instruction (`ldr r2, [pc, #0x28]`, `size = 2`) from the immediately adjacent `push {r3, lr}` body row at `nxt_va = va + size`.
   - Because `decode_local_cfg_v2` stopped at `va + size`, all `157` rows had been capped at linear `DECOMPILED_SWITCH_CFG` (`body_insns = 1`). Extending the CFG decode window in `resolve_and_decode_v14` across `[ent_va, nxt_va + nxt_sz)` whenever `va` (`size <= 32`) falls directly through into `nxt_va` (`nxt_va in local_pcs`) reconstructs the complete `11..60`-instruction function body and proves **`149` of the `157` handlers to `SPEC_READY`**.

2. **6-Deep Live Greedy Concolic Frontier Walk + 128-Arm `TBB`/`TBH` + Signed/IEEE-754 Seeding (`54` Multi-Guard Upgrades):**
   - Keeping `UC_HOOK_MEM_READ` (`own_reads` + `callee_reads`) active through `5` iterative greedy edge-flipping rounds (`depth = 0..4`) ranks partial-coverage frontier seeds by visited source PCs of missing conditional edges `(br_pc, missing_dst)`, tests single register/lane mutations on top of the winning `s_bp`, and immediately promotes newly deepened seeds to the next round (`O(6 * |mrs|)` instead of exponential Cartesian products).
   - Paired with vtable trace-signature deduplication, `128`-arm `TBB`/`TBH` switch CFG decoding, signed negative boundaries (`-1`, `-2`, `0x80000000`, `0x7fffffff`, `0x8000`, `0x80`), and IEEE-754 float/double constants (`0x3f800000`, `0xbf800000`, `0x3ff00000`, `0xbff00000`), this upgrades **`54` non-split multi-guard functions to `SPEC_READY`**, led by `0x63bfddfc` (`104` insns, `14` branches), `0x63b267a0` (`82` insns, `9` branches), `0x63bd53ec` (`56` insns, `8` branches), `0x63b5ca60` (`113` insns, `7` branches), and `0x63bcaa18` (`105` insns, `7` branches).

## 2. Verification & Boundaries

- **Commands:**
  - `python -m unittest tests.test_avcam_s9r_s4_band_greedy_concolic_preprol_v14_upgrades tests.test_avcam_s9r_s4_band_locale_rw_rollback_v13_upgrades tests.test_avcam_status_svg tests.test_avcam_dashboard -v`
  - `python -m tools.research.avcam_dashboard --check --out docs/avcam-map`
  - `python -m tools.research.knowledge_map check`
  - `python -m tools.research.ci_check --summary`
- **Coverage & Isolation:** All `203` upgraded functions execute `5,997 / 5,997` (`100.00%`) local instructions and all `397` satisfiable conditional-branch sites with `stub_hits == []`, `unhandled_ext_hits == []`, and `203 / 203` (`dropped = 0`) fresh-worker cold-VM reproducibility. Zero addresses overlap any prior `SPEC_READY` ledger or open PR.
- **Not Established:** Functions ending in `[[noreturn]]` `__cxa_throw` / `std::__throw_*` blocks (`0x63ab2210`, `0x63ab37f8`, `0x63ab2654`) that do not return to `LR` remain graded `DECOMPILED`.
