# E3111: ILCE-6400 `av-cam.bin` Shard `9R` — Slot-1 VA Band (`0x635c6000..0x63760000`) `S1HarnessV17` Non-Overlapping `osal_uipc.ko` `vpool` Arenas & Synchronous IPC `143` `SPEC_READY` Upgrades

- **Date:** 2026-11-30
- **Status:** Verified (`143` cold-verified `DECOMPILED -> SPEC_READY` function upgrades in `S9R_residue.json` across `[0x635c6000, 0x63760000)`, executing `6,550 / 6,550` local instructions across `526` clean runs and `233` conditional-branch sites with `stub_hits == []`; overall maturity `95.35221998% -> 95.38173291%`)
- **Primary input:** ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`)
- **Linked kernel/RTOS inputs (10-binary `S1HarnessV17` VM):**
  - `vmlinux.bin` (`SHA-256: 12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707`, base `0x60108000`)
  - `dmac.ko`, `dma330.ko`, `liro.ko`, `osal_uipc.ko`, `dmm.ko`, `utimer.ko`, `Merlot_driver.ko`, `backup.ko` + `CX62600_UC2.bin`
- **Ledger & verification module:** `docs/avcam-map/s1-band-upgrades-5.jsonl`, `tests/test_avcam_s9r_s1_band_uipc_vpool_v17_upgrades.py`

## 1. Commands & Policy

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s1_band_uipc_vpool_v17_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Execution policy: 100% original ARM/Thumb-2 instruction execution across all `10` linked Sony kernel/RTOS/firmware binaries with zero synthesized callee returns (`stub_hits == []`, `unhandled_ext_hits == []`), full AAPCS `r4..r11` + `SP` preservation, and deterministic cold-VM verification from each record's `profile_specs`.

## 2. Root-Cause Findings & `S1HarnessV17` Mechanics

1. **Non-Overlapping `k_uipc_init` (`0x00300000`) & `k_osal_init` (`0x00400000`) `1-MiB` `__get_free_pages` Arenas (Credit: `E6025`):**
   - In `LinkedHarnessV2..V9`, `__get_free_pages` returned the single fixed address `self.uipc_reg = 0x00300000` on both `k_uipc_init` and `k_osal_init`, causing `k_osal_init` to zero-overwrite `k_uipc_init`'s `vpool` message free-list so `osal_valloc_msg_wait` (`0x63b1ce9c`) and `osal_snd_sync_msg` (`0x635dd420`) always failed with OOM / `-1023`.
   - Separating `k_uipc_init` (`0x00300000..0x003fffff`) from `k_osal_init` (`0x00400000..0x004fffff`) and advancing `kmalloc` above `0x00520000` restores live `vpool` allocation (`rv = 1`, `msg_va` in `[0x00300000, 0x00500000)`) in `s1` while preserving OOM (`0` / `-1023`) in `s0`, unlocking `ORIL`, `ADF`, `SDF`, `VDF`, and `VEF` synchronous/asynchronous IPC senders (`0x635dd9b0`, `0x635ddc1c`, `0x635de49c`, `0x635dea26`, `0x635dea78`, `0x635e0c3c`, ..., `0x63756838`).
2. **Sony Runtime Fatal-Assert Byte Guard (`0x643b66d7`), `0x00300000..0x00500000` Reply-Payload Probing, & Relocated `.data` Function-Pointer Witnesses:**
   - Excluding `0x643b66d4..0x643b66dc` (read by `0x63b1c02c`) from `callee_reads` prevents concolic mutation from arming Sony's intentional `*(0) = 0` fatal-assert trap; including `0x00300000..0x00500000` in `on_mr` probes UIPC reply payload fields; and scanning relocated `.data` (`0x644d3380..0x645b0000`) resolves pre-prologue Thumb function-pointer entries (`0x636dc7fa` at `0x636dc7f4` via `0x644eb6d0`) up to an `864`-instruction CFG window (`0x636857a0`, `771 / 771` insns).

## 3. Shard `9R` Accounting & Boundaries

- **Range & totals (`docs/avcam-map/s1-band-upgrades-5.jsonl`):** `143` functions spanning `0x635dd9b0..0x63756838` (`70` in Cohort 0 + `73` in Cohort 1), `6,550 / 6,550` local instructions (`100.00%`), `233` conditional-branch sites, `526` clean covering runs (`stub_hits == []`).
- **Shard `9R` `functions` counters:** `unmapped: 1,304`, `located: 291`, `decompiled: 15,007 -> 14,864` (`-143`), `spec_ready: 40,180 -> 40,323` (`+143`), preserving `total == 56,782`.
- **Assumptions & what is NOT established:**
  - Asynchronous remote-CPU reply semantics on unregistered UIPC queues beyond registered `avcam_ret0_cb` synchronous acks and `vpool` payload mutations are not claimed.
