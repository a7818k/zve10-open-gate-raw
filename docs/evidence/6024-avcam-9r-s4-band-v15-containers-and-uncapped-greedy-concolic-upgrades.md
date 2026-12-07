# E6024 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) v15 C++ Standard Containers, Reverse-Gradient Field Ordering & Uncapped 6-Deep Greedy Concolic Chaining (`40` `DECOMPILED -> SPEC_READY` Upgrades)

- **Date:** 2026-11-30
- **Author / Slot:** Slot 4 (`research/avcam-s4-s9r-containers-truegreedy-multirow-v15`, stacked on PR `#937` / `E6023`)
- **Primary Image:** ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL v4 base `0x635c6000`, size `16,674,456` B)
- **Linked Companion Binaries (`9`-binary `S4HarnessV15` VM):**
  - `osal_uipc.ko`, `osal_utm.ko`, `backup.ko` + `CX62600_UC2.bin`, `dmm.ko`, `liro.ko`, `libctl.a.so`, `libcommon.a.so`, `libppr.a.so`
- **Artifacts Updated:**
  - `docs/avcam-map/s4-band-upgrades-10.jsonl` (`40` cold-verified `DECOMPILED -> SPEC_READY` rows in `[0x63ac4f68, 0x63c3cace]`)
  - `docs/avcam-map/shards/S9R_residue.json` (`decompiled: 15,008 -> 14,968`, `spec_ready: 40,181 -> 40,221`, `total: 56,782`)
  - `tests/test_avcam_s9r_s4_band_containers_truegreedy_v15_upgrades.py`

## 1. Root-Cause Findings & `S4HarnessV15` Mechanics

1. **Uncapped 96-Seed 6-Deep Greedy Concolic Chaining + Reverse-Gradient Field Ordering:**
   - In `S4HarnessV14`, `frontier_seeds` stopped appending after `16` initial Phase-A/B runs, preventing Phase-C `m_0x...` lane patches and intermediate greedy rounds from chaining onto newly deepened multi-patch seeds.
   - Expanding `frontier_seeds` to a rolling `96`-seed window prioritized by `(visited_missing_edge_sources, accumulated_patch_depth, visited_insns)` and pairing ascending field gradients (`0x100 + i`) with descending reverse gradients (`0x200 - i`, flipping `cmp fieldA, fieldB` relational checks in one run) plus 2-register simultaneous pairs (`p01`/`p12`, e.g. `0x63ae28e4` at `91` insns / `5` branches) solves deep state-machine functions up to **`20` conditional branches**:
     - `0x63bb5d00` (`121` insns, `20` conditional branches),
     - `0x63b7f400` (`113` insns, `19` conditional branches),
     - `0x63b77982` (`71` insns, `15` conditional branches),
     - `0x63b91350` (`65` insns, `13` conditional branches),
     - `0x63be9768` (`395` insns, `12` conditional branches).

2. **C++ `std::vector` / Circular `std::list` / 1-Node `std::_Rb_tree` Container Layouts:**
   - Because `_prepare_scratch` initializes consecutive struct words to identical `0x20050000` pointers (`_M_start == _M_finish`, `size() == 0`), C++ `std::vector<T>` consumers never entered non-empty element loops or had valid `front()`/`back()` spans.
   - Seeding `(lvl1, lvl1 + stride, lvl1 + 0x100)` (`stride in {4, 8, 16, 24}`) across `p0` and `p1` (`vec_o0_s4..s24`), alongside self-linked empty and 1-element circular `std::list` headers and 1-node `std::_Rb_tree` headers, directly proves `std::vector` accessors/iterators `0x63aee538` (`71` insns, `3` branches), `0x63c3ca80` (`10` insns), and `0x63c3cace` (`10` insns).

## 2. Verification & Boundaries

- **Commands:**
  - `python -m unittest tests.test_avcam_s9r_s4_band_containers_truegreedy_v15_upgrades tests.test_avcam_s9r_s4_band_greedy_concolic_preprol_v14_upgrades tests.test_avcam_status_svg tests.test_avcam_dashboard -v`
  - `python -m tools.research.avcam_dashboard --check --out docs/avcam-map`
  - `python -m tools.research.knowledge_map check`
  - `python -m tools.research.ci_check --summary`
- **Coverage & Isolation:** All `40` upgraded functions execute `3,769 / 3,769` (`100.00%`) local instructions and all `276` satisfiable conditional-branch sites (`94.2` insns and `6.9` branches per function on average) with `stub_hits == []`, `unhandled_ext_hits == []`, and cold-worker verification. Zero addresses overlap any prior `SPEC_READY` ledger or open PR.
- **Not Established:** Functions requiring multi-step stateful hardware/IPC protocol sequences beyond single-call memory/register seeding remain `DECOMPILED`.
