# E7037: Shard `9R` 3-State OSAL Linked Unicorn `[TAG]` Consumer & Table-Walker Engine (`15` tags promoted: `14 -> SPEC_READY`, `1 -> DECOMPILED`)

- **Date:** 2026-11-30
- **Status:** Verified offline (3-state `osal_uipc.ko` + 6-binary cross-linked Unicorn replay, `stub_hits == []`, `0` verification mismatches across all `15` tag contracts)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Tools, tests, and ledger added:**
  - `tools/research/avcam_s9r_tag_v2_specs.py`
  - `tests/test_avcam_s9r_tag_v2_specs.py`
  - `docs/avcam-map/s9r-tag-contracts-v2.jsonl` (`36,608` bytes, SHA-256: `bc980383db509942e2b226ad75260a2a01f0c6a2866a563815e2d5d16133203d`)

## 2. Three-State Real `osal_uipc.ko` & Descriptor-Table Architecture

1. **Root cause of earlier uninitialized `osal_uipc.ko` pools (`TagHarnessV2`):** In `LinkedHarnessV2`–`V5`, `k_uipc_init` aborted early on Linux `udif_cdev_register` / `proc_mkdir` / `__rt_mutex_init` exports, and `_find_first_zero_bit_le` truncated bitmaps to `32` bits (`min(args[1], 32)`). `TagHarnessV2` supplies full multi-word ARM `_find_first_zero_bit_le` (`0xFFFF0840`) and completes `k_uipc_init` + `k_osal_init` (`0x00105598`), capturing three genuine OSAL states:
   - **State 0 (pre-`k_uipc_init`):** `osal_uipc.ko` genuinely returns `OSAL_ERR_UNINIT` / `OSAL_ERR_NOEXS` on initial pool/queue calls;
   - **State 1 (initialized pools, unregistered target queue):** `osal_valloc_msg_wait` allocates real pool buffers while unregistered `osal_snd_msg` / `osal_snd_sync_msg` return `!= 0`;
   - **State 2 (dynamically registered target queues & signaled semaphores):** registers observed queue IDs via `osal_reg_msg_queue_cb` / `osal_reg_sync_msg_queue_cb` and signals observed semaphore IDs via `osal_sig_sem` so `osal_snd_*` and `osal_wai_sem_tmo` genuinely return `0` (`E_OK`).
2. **`.data` descriptor and command-table walker resolution:**
   - `BR` (`44` strings in 16-byte `.data` table `0x64537a08..` loaded by `0x63845a66`): `LOCATED -> DECOMPILED`;
   - `PRC` (`31` strings across `63` table/handler sites in `0x6450cf0c`, registered by `0x6360dfc4 -> 0x63633a90` plus all `29` non-`NULL` `.text` row handlers `0x6360bbac..`): **`LOCATED -> SPEC_READY`** (`30 / 30` consumers `100%` covered);
   - `ms` (`1` help-row string at `0x6450cfb8` in `0x6450cf0c`, registered by `0x6360dfc4`): **`LOCATED -> SPEC_READY`**.
3. **Twelve `DECOMPILED -> SPEC_READY` `S9R` tags (`100%` consumer instruction & branch coverage, `stub_hits == []`):**
   - `ENC`, `MAGIC` (`8` consumers), `MINNA` (`3` consumers), `NO_TRANS`, `SetDfmAVIO`, `TIMING240p`, `ZNR`, `app`, `get_sa_info`, `tgt`, `vd`, `volume` (`2` consumers).
   - Explicitly excludes all tags modified by concurrent open PRs (`#836`, `#842`, `#844`, `#845`, `#846`) for zero merge overlap.

## 3. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_s9r_tag_v2_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  --jobs 12
```

- Output:
  `verified 15 s9r-tag-v2 contracts: {('LOCATED', 'DECOMPILED'): 1, ('DECOMPILED', 'SPEC_READY'): 12, ('LOCATED', 'SPEC_READY'): 2}`

## 4. Boundaries and Next Steps

- **Boundaries:** Shard `9R` function counters are unchanged in this slice; all `14` `SPEC_READY` tag promotions require `100%` local instruction and conditional-branch coverage across every consumer with `stub_hits == []`.
- **Next steps:** Apply `TagHarnessV2`'s 3-state `osal_uipc.ko` engine (`Linked Scale Engine v6`) across all `16,929` remaining `DECOMPILED` `9R` functions to unlock mass `DECOMPILED -> SPEC_READY` upgrades.
