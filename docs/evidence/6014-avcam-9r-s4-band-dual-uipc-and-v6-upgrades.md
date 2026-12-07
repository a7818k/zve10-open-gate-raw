# E6014 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) Dual-UIPC (`k_uipc_init` Live vs OOM) & 5-Level Concolic Upgrades (`136` Functions)

- **Date:** 2026-11-30
- **Status:** `SPEC_READY` / `DECOMPILED` (`24` remaining `UNMAPPED` Shard-9R functions in `[0x63aa0000, 0x63c40000)` closed as `12 SPEC_READY + 12 DECOMPILED` in `docs/avcam-map/s4-band-functions-2.jsonl`, plus `112` cold-verified `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` strictly disjoint from PR `#843` upgraded to `SPEC_READY` in `docs/avcam-map/s4-band-upgrades-3.jsonl`; `S9R` `unmapped: 4,095 -> 4,071`, `decompiled: 17,783 -> 17,683`, `spec_ready: 34,763 -> 34,887`)
- **Domain:** `9R` (`docs/avcam-map/shards/S9R_residue.json`, Slot-4 VA band `0x63aa0000..0x63c40000`)
- **Maturity Delta:** `91.72218932% -> 91.75521079%` (`+0.03302147%` overall; `functions: 79.7569% -> 79.8670%`)

## 1. Input & Tool Identities

| Input / Tool | Path / Version | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| Runtime | Python 3.12+, Unicorn 2.1.4, Capstone 5.x | `tests/test_avcam_s9r_s4_band_v6_dual_uipc_and_upgrades.py` |

## 2. Root Cause & Dual-UIPC (`k_uipc_init` Live vs OOM) Architecture

1. **`osal_uipc.ko` `k_uipc_init` premature stop in `LinkedHarnessV2..V5`:**
   - During `LinkedHarnessV2.__init__`, `k_uipc_init()` invoked `__rt_mutex_init` and `__mutex_do_init` (absent from `ALLOWED_KERNEL_EXTS_V2`), causing `u.emu_stop()` before `osal_uipc.ko` finished initializing its message vpools (`0x00060197`, `0x011006e9`, etc.).
   - Consequently, UIPC message senders across `0x63ae0000..0x63c40000` (such as `0x63ae9778`, `0x63b0e2dc`, `0x63b105b8`, `0x63b1079c`, `0x63b10c38` calling `0x63b1ce9c` / `0x635dd4ac`) always received `-1023` (`ERR_OSAL_NO_MSG_POOL`) and never executed their payload-fill + `osal_snd_msg` (`0x63b1cf9c` / `0x635dd3e8`) branch.
   - Allowing Linux kernel spinlock/mutex/proc/cdev init symbols during `k_uipc_init` completes `osal_uipc.ko` vpool registration in `0.45s`, while snapshotting both the pre-mutex-init (`u=0`, `-1023` OOM) and post-`k_uipc_init` (`u=1`, live allocation + `osal_snd_msg`) module/registry states exercises **both** branches through unmodified `osal_uipc.ko` and `av-cam.bin` (`stub_hits == []`).
2. **5-level deep pointer scratch (`0x00014000 -> .. -> 0x00054000`), `std::vector` distinct-bound templates (`begin < end`), `TBB`/`TBH` `0..21` switch sweeps, and `S9R`-scoped citation filtering:**
   - Closes `24` remaining `push`-prologue `UNMAPPED` functions in `[0x63aa0000, 0x63c40000)` (`12 SPEC_READY + 12 DECOMPILED` in `docs/avcam-map/s4-band-functions-2.jsonl`) and upgrades `112` prior `DECOMPILED` functions (strictly disjoint from PR `#843`) to `SPEC_READY` in `docs/avcam-map/s4-band-upgrades-3.jsonl`.

## 3. Verification Commands & Boundaries

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_v6_dual_uipc_and_upgrades tests.test_avcam_s9r_s4_band_tags_and_v5_upgrades tests.test_avcam_linked_v4_specs tests.test_avcam_status_svg tests.test_avcam_dashboard -v
# Offline CI: AVCAM_BIN=__missing__ -> 2 passed, 1 skipped
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

- **What is not established:** Full branch closure of the `12` `DECOMPILED` functions in `s4-band-functions-2.jsonl`, the `11` rejected noreturn/interior/table-jump Phase-0 entries in `[0x63aa0000, 0x63c40000)`, and remaining multi-state `DECOMPILED` functions.
