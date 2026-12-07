# E6015 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) Non-Overlapping 4-State OSAL UIPC & Halfword-Pair `SPEC_READY` Upgrades (`116` Functions)

- **Date:** 2026-11-30
- **Status:** `SPEC_READY` (`116` cold-verified `DECOMPILED` Shard-9R functions in `[0x63aa0000, 0x63c40000)` strictly disjoint from PR `#853` upgraded to `SPEC_READY` in `docs/avcam-map/s4-band-upgrades-4.jsonl`; `S9R` `decompiled: 17,683 -> 17,567`, `spec_ready: 34,887 -> 35,003`)
- **Domain:** `9R` (`docs/avcam-map/shards/S9R_residue.json`, Slot-4 VA band `0x63aa0000..0x63c40000`)
- **Maturity Delta:** `91.75521079% -> 91.77915135%` (`+0.02394056%` overall; `functions: 79.8670% -> 79.9468%`)

## 1. Input & Tool Identities

| Input / Tool | Path / Version | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| Runtime | Python 3.12+, Unicorn 2.1.4, Capstone 5.x | `tests/test_avcam_s9r_s4_band_4state_osal_upgrades.py` |

## 2. Root Cause & Non-Overlapping 4-State OSAL UIPC Architecture

1. **Non-overlapping `__get_free_pages` arenas for `k_uipc_init` (`0x00300000`) and `k_osal_init` (`0x00380000`):**
   - In `LinkedHarnessV2`, `__get_free_pages` returned the fixed address `self.uipc_reg` (`0x00300000`); calling `k_osal_init()` without bumping `self.uipc_reg` to `0x00380000` caused `k_osal_init()` to overwrite `k_uipc_init()`'s `0x635dcb22` message-vpool descriptors (`0x00060197`, `0x011006e9`, etc.).
   - Separating the two page arenas (`0x00300000` for UIPC vpools/queues and `0x00380000` for OSAL semaphores/threads) alongside multi-word `_find_first_zero_bit_le` (`<= 4,096` bits) keeps **both** `av-cam.bin` vpools and `osal_reg_msg_queue_cb` / `osal_reg_sync_msg_queue_cb` / `osal_sig_sem` / `osal_rcv_msg_tmo` simultaneously operational across all 4 genuine `osal_uipc.ko` states (`u=0` pre-init, `u=1` initialized unregistered, `u=2` registered `avcam_ret0_cb` + signaled semaphores + pre-enqueued receive replies, `u=3` registered `avcam_ret1_cb`).
2. **Unfiltered `memcpy` source-buffer read tracking & halfword-`1` (`u16_ones_8k`) templates:**
   - Keeping `__aeabi_memcpy` (`0x63ab8098`) out of `LOGGER_ONLY_RANGES` exposes pre-copy source-buffer reads (such as `0x63ac5908` / `0x63ac5a00` copying `[r3 + 8]` into a static staging buffer before comparing `u16[+0] == 1 && u16[+2] == 1`), closing **`116` PR-#853-disjoint `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` to `SPEC_READY`** (`s4-band-upgrades-4.jsonl`).

## 3. Verification Commands & Boundaries

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_4state_osal_upgrades tests.test_avcam_s9r_s4_band_v6_dual_uipc_and_upgrades tests.test_avcam_linked_v4_specs tests.test_avcam_status_svg tests.test_avcam_dashboard -v
# Offline CI: AVCAM_BIN=__missing__ -> 2 passed, 1 skipped
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

- **What is not established:** Remaining `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` requiring live `dmm.ko` (`DmmConfig.bin`) handles, `utimer.ko` counters, or complex C++ container invariants.
