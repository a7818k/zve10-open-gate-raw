# E3110: ILCE-6400 `av-cam.bin` Shard `9R` — Slot-1 VA Band (`0x635c6000..0x63760000`) `S1HarnessV16` 10-Binary `vmlinux.bin` + `dmac.ko` + `dma330.ko` ORIL Closure & `1,024`-Slot Vtables (`66` `SPEC_READY` Upgrades)

- **Date:** 2026-11-30
- **Status:** Verified (`66` cold-verified `DECOMPILED -> SPEC_READY` function upgrades in `S9R_residue.json` across `[0x635c6000, 0x63760000)`, executing `2,894 / 2,894` local instructions across `253` clean runs and `111` conditional-branch sites with `stub_hits == []`; overall maturity `95.33859863% -> 95.35221998%`)
- **Primary input:** ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`)
- **Linked kernel/RTOS inputs (10-binary `S1HarnessV16` VM):**
  - `vmlinux.bin` (`SHA-256: 12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707`, base `0x60108000`)
  - `dmac.ko` (`initrd.img_unpacked/kmod/dmac.ko`, relocated at `0x00c00000`)
  - `dma330.ko` (`nflasha15_unpacked/kmod/dma330.ko`, relocated at `0x00c40000`)
  - `liro.ko`, `osal_uipc.ko`, `dmm.ko`, `utimer.ko`, `Merlot_driver.ko`, `backup.ko` + `CX62600_UC2.bin`
- **Ledger & verification module:** `docs/avcam-map/s1-band-upgrades-4.jsonl`, `tests/test_avcam_s9r_s1_band_10bin_v16_upgrades.py`

## 1. Commands & Policy

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s1_band_10bin_v16_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Execution policy: 100% original ARM/Thumb-2 instruction execution across all `10` linked Sony kernel/RTOS/firmware binaries with zero synthesized callee returns (`stub_hits == []`, `unhandled_ext_hits == []`), full AAPCS `r4..r11` + `SP` preservation, and deterministic cold-VM verification from each record's `profile_specs`.

## 2. Root-Cause Findings & `S1HarnessV16` Mechanics

1. **Complete `209`-Slot ORIL Import Table Closure via `vmlinux.bin` (`__ksymtab`), `dmac.ko`, and `dma330.ko`:**
   - Auditing `liro.ko`'s `.rel.init.data` against `0x635c60d8` identified the final `6` ORIL service slots still routed to `0x00890xxx` stubs: `+0x2c4` `tmonitor_write` (`0x635dd78c`, `208` call sites -> `vmlinux.bin` `0x60123644`), `+0x2f4` `dmac_mem_transfer_async` (`0x635dd8c0` -> `dmac.ko`), `+0x314` `dma330_mem_transfer_async` (-> `dma330.ko`), `+0x320` `tmonitor_start` (`0x601230c4`), `+0x324` `tmonitor_stop` (`0x635dd94c` -> `0x601230d8`), and `+0x328` `tmonitor_dump` (`0x6012362c`).
   - Linking `vmlinux.bin` (`5,261` `__ksymtab` symbols), `dmac.ko`, and `dma330.ko` upgrades `0x635dd78c`, `0x635dd8c0`, `0x635dd94c`, and their downstream callers with `stub_hits == []`.
2. **`.ko` Spinlock Dirty-Page Rollback (`0x00100000..0x0088ffff`) Eliminating `osal_lock` (`0x00100214`) Cross-Trial Deadlocks:**
   - When an exploratory probe faulted on a `NULL` callback while holding `osal_lock` (`0x001002a0: str r3, [r5]` with bit 31 `0x80000013` set), `0x00100000..0x0088ffff` was previously unhooked by `restore_guest_dirty_fast`, leaving `[r5]` permanently locked so every subsequent trial spun in `0x00100240..0x00100294`. Restoring dirtied `.ko` / low-RAM pages per trial eliminates cross-trial `osal_lock` deadlocks.
3. **`1,024`-Slot (`4`-KiB, `+0x000..+0xffc`) 4-Polarity Vtables (`0x20600010..0x20606010`) + AAPCS Stack Pointer Seeding + `64`-Bit `LDRD`/`VLDR64` Splitting:**
   - Placing `1,024`-slot `BX_LR` / `RET0` / `RET1` / `NEG1` vtables at `0x20600010..0x20606010` (outside `_prepare_scratch` scratch ranges) unlocks wide `+0x7d0` / `+0x7d8` VDF virtual dispatchers (`0x637082e8`, `0x63708758`, `0x637087a0`, `0x637087e8`, `0x63708830`), while seeding AAPCS stack arguments `[sp_init + 0..0x24]` and splitting `rsz == 8` `LDRD`/`VLDR.64` reads into `(addr, 4)` + `(addr + 4, 4)` upgrades `5..8`-argument VFP functions such as `0x635c852c` (`56 / 56` insns) and `0x6365d304` (`473 / 473` insns).

## 3. Shard `9R` Accounting & Boundaries

- **Range & totals (`docs/avcam-map/s1-band-upgrades-4.jsonl`):** `66` functions spanning `0x635c852c..0x637560a0`, `2,894 / 2,894` local instructions (`100.00%`), `111` conditional-branch sites, `253` clean covering runs (`stub_hits == []`).
- **Shard `9R` `functions` counters:** `unmapped: 1,304`, `located: 291`, `decompiled: 15,073 -> 15,007` (`-66`), `spec_ready: 40,114 -> 40,180` (`+66`), preserving `total == 56,782`.
- **Assumptions & what is NOT established:**
  - Physical DMA channel completion interrupts for `dmac_mem_transfer_async` / `dma330_mem_transfer_async` are not asserted beyond synchronous parameter/descriptor validation and submission paths.
