# E5016: `av-cam.bin` Shard `9R` Slot-3 VA-Band (`0x63900000..0x63aa0000`) `dmm.ko` Ring/Sync-Queue Linkage, 5-Level Pointer Chains, & 6-Deep Live Greedy Concolic Upgrades (`162` `SPEC_READY` Contracts)

- **ID:** `E5016`
- **Date:** `2026-11-30`
- **Status:** `verified`
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`SESSION_SLOT: 3` assigned VA band `0x63900000..0x63aa0000`)
- **Extends:** `E5015` (`PR #943`), `E6019`, `E6022`, `E6023`, `E6024`, and `E7043`

## Claim

Unblocking `dmm.ko` recursive error-logging (`0x009050b0 <-> 0x00907ab0`), 3..5-hop pointer chains, C++ `std::vector`/`std::list` containers, relational field gradients, and 6-deep missing-edge-source prioritized concolic execution on Sony ILCE-6400 v2.00 `av-cam.bin` (`90d515cf…`, ORIL base `0x635c6000`) upgrades **`162`** disjoint `DECOMPILED` Shard-`9R` functions in `[0x63900000, 0x63aa0000)` (`0x639023ae..0x63a9b586`, `8,563 / 8,563` local instructions, `1,269` satisfiable conditional-branch edges across `764` minimal set-cover runs, up to `48` conditional-branch edges in `0x63a5714e`, `stub_hits == []`, `unhandled_ext_hits == []`) to **`SPEC_READY`** in `docs/avcam-map/s3-band-upgrades-3.jsonl` (`S9R` `spec_ready: 39,904 -> 40,066`, `decompiled: 15,185 -> 15,023`; overall `95.20154631% -> 95.23498054%`).

## Input & Tool Identities

| Input / Tool | Path / Module | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3599383d0e9dbb2c6` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| Verification suite | `python -m unittest tests.test_avcam_s9r_s3_band_v18_dmm_concolic_upgrades -v` | Unicorn ARM/Thumb + Capstone |

## Root-Cause Findings & `Slot3HarnessV18` Mechanics

1. **Unblocking `dmm.ko` Mutual Recursion (`0x009050b0 <-> 0x00907ab0`) & Ring Buffer (`0x0090ef38`):**
   - In `LinkedHarnessV6..V9`, `osal_reg_sync_msg_queue_cb` (`0x0010306c -> alloc_cb 0x00102ad8`) returned `0xfffffc01` (`-1023`) because `k_osal_init` had not been initialized on a non-overlapping `0x00380000` arena. Consequently, `dmm.ko` `0x009050b0` (`osal_snd_sync_direct` on `0x00910042`) failed and entered `0x00907ab0` (`dmm` error logger), which recursively invoked `0x009050b0` until stack exhaustion (`sp_diff = -95,880`).
   - Initializing `k_osal_init` on `0x00380000`, registering `0x00910042`, populating `dmm.ko`'s `.bss` ring-buffer descriptor at `0x0090ef38 -> 0x009e1000`, and sweeping observed downstream sync/async queues (`ret0` / `ret1` / `neg1` `0x6367439f`) eliminates the recursion and executes all `dmm.ko` and sync-UIPC return arms cleanly.
2. **5-Level Deep Pointer-Chain Scratch (`0x00044000 -> 0x00054000`):**
   - `zero_low4` terminated pointer chains at hop 2 (`0x00000000`), faulting 3..5-hop struct traversals (e.g. `p0 -> [p0+0x130] -> [r6+8] -> [r1]`). Adding `ptr_low4` (`0x00044000 -> 0x00054000`) resolves deep multi-hop reads cleanly.
3. **Real-Timeout Separation & Missing-Edge-Source Prioritized 6-Deep Live Greedy Concolic Chainer:**
   - Separating fast `UcError` unmapped-pointer faults (`< 0.1 ms`) from genuine step-cap spinloop timeouts (`>= 1.2 ms`) prevents scalar-`r0` probes from exhausting the timeout budget before concolic expansion.
   - Ranking uncapped `new_cov` frontier seeds by `(len(seed_pcs & missing_edge_sources), patch_depth, len(seed_pcs))` while keeping `UC_HOOK_MEM_READ` live across 6 chaining rounds, paired with ascending/descending relational field gradients, C++ `std::vector`/circular `std::list` layouts, IEEE-754 float/double constants, and `split_pre_prologue_body` / `128`-arm `TBB`/`TBH` CFG decoding, proves `162` multi-branch functions up to `48` conditional-branch edges (`0x63a5714e`).

## Reproducibility & Guardrails

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s3_band_v18_dmm_concolic_upgrades tests.test_avcam_s9r_s3_band_v15_exif_ifd_upgrades tests.test_avcam_linked_v9_specs -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## Boundaries & What Is Not Established

- Remaining `DECOMPILED` functions in `[0x63900000, 0x63aa0000)` remain `DECOMPILED` for subsequent batches; functions outside `[0x63900000, 0x63aa0000)` are untouched.
