# E5019 — Shard 9R Slot-3 VA-Band (`0x63900000..0x63aa0000`) 10-Binary Live `DmmConfig.bin` + `0x63be06d4` Copy-On-Write VM, ARM ELF TLS `DTV`, and `CMP`-Bounded `TBB`/`TBH` Upgrades (`52` Contracts)

- **Date:** 2026-11-30
- **Slot / Scope:** `SESSION_SLOT: 3` — `docs/avcam-map/shards/S9R_residue.json`, strict Slot-3 VA band `[0x63900000, 0x63aa0000)`
- **Target image:** ILCE-6400 v2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`)
- **Linked 10-binary live VM:** `av-cam.bin`, `vmlinux.bin` (`kemco.txt` `memrsv=` + `adrs_conv` + `__ksymtab` `tmonitor_*`), `osal_uipc.ko` (`k_uipc_init` `0x00a00000` + `k_osal_init` `0x00b00000` + `uipc_pre_snap` offline toggle), `liro.ko` (`0x635dcb22`), `backup.ko` (`CX62600_UC2.bin`), `utimer.ko` (`utimer_init` + `hwtimer_mod_timer`/`hwtimer_read_clock_cpu`), `dmm.ko` (`dmm_module_InitModule("/setting/DmmConfig.bin")` + `0x63be06d4` + `8` live `DmmConfig.bin` unit handles `0x01010403..0x0101040a`), `Merlot_driver.ko`, `dmac.ko`, and `dma330.ko`
- **Ledger artifact:** `docs/avcam-map/s3-band-upgrades-6.jsonl` (`52` rows, SHA-256 `2dcb8c48b9c5ea400368639f9f0f4000fb166c742dac357df21f95c7c3af60e3`)
- **Verification suite:** `tests/test_avcam_s9r_s3_band_v22_dmm_cow_tls_upgrades.py`

## 1. Root-Cause Findings & `Slot3DmmCowHarnessV22` Mechanics

1. **Full `dmm_module_InitModule("/setting/DmmConfig.bin")` + `0x63be06d4` Client Boot + Live `0x01010403..0x0101040a` Unit Handles + `65,000`-Step `0x800`-Slot Scan Budget**:
   - In `E5016..E5018`, `dmm.ko` was loaded without running `vmlinux.bin` `memrsv=` reservation (`kemco.txt`), `dmm_module_InitModule("/setting/DmmConfig.bin")`, or `av-cam.bin`'s DMM client initializer `0x63be06d4`, and without pre-opened `DmmConfig.bin` unit handles (`0x01010403..0x0101040a` opened via `0x63940be4`). Moreover, `dmm.ko`'s `2,048`-slot descriptor scan at `0x01209fc8..0x0120a034` (`subs r1, r1, #1; bne #0x1209fc8`) requires ~`45,000` instructions, exceeding `E5018`'s `26,000`-step cap.
   - Booting the complete DMM + `AudioIp` (`0x639e8480`) + `ScalarInfra` (`0x63a81cb4`) + Dual-Pool (`0x63bcacec`) stack, linking `liro.ko -> osal_uipc.ko` imports (`rt_down_read`/`rt_up_read`, `hwtimer_mod_timer`, `hwtimer_read_clock_cpu`), and raising the step cap to `65,000` with non-executable `0x09000000..0x40000000` scratch unlocks **`13` DMM handle/buffer contracts** (`0x6395aa70`, `0x639a9be8`, `0x639ac328`, `0x639ae024`, `0x639ae0a4`, `0x639e40b8`, ...) and **`6` `uipc_off` transport-offline contracts** (`0x639c2cc8`, `0x639c2d10`, `0x639ee3a0`, `0x63a9c6dc`, `0x63a9c794`, `0x63a9c838`).

2. **Pre-Write 4-KiB Copy-On-Write (`COW`) `UC_HOOK_MEM_WRITE` Page Rollback Across All 4 GiB**:
   - Capturing the pre-write 4-KiB page snapshot on first guest or host write (`cow[pg] = bytes(mu.mem_read(pg, 0x1000))`) across all mapped memory (including `on_ext` `__memzero`/`memset`/`memcpy` writes and `thread_info` at `sp_init & ~0x1fff` with `addr_limit = 0xFFFFFFFF` and `preempt_count` probing for `sns_ctx` `0x635dd27c`) guarantees 100% bit-for-bit order-independent restoration (`0` forward vs reverse pass diffs across all `52` contracts).

3. **ARM ELF TLS Dynamic Thread Vector (`DTV`), `CMP`-Bounded `TBB`/`TBH` Switch CFG Decoding, and 2-Hop `.bss` Callee Flag Probing**:
   - Wiring `[TPIDRURO] -> DTV -> TLS block` (`___tls_get_addr` `0x63ab9eb4 -> 0x01f05018` via Linux ARM `__kuser_get_tls` at `0xffff0fe0`), bounding `TBB`/`TBH` tables by preceding `cmp rX, #N; bhi/bhs/bgt/bge` guards, and keeping `UC_HOOK_MEM_READ` active across initial memory-sweep candidates (discovering 2-hop `.bss` byte guards such as `0x63a42ee0` in `0x63a2c8ec`) completes all **`52` contracts**.

## 2. Quantitative Contract Summary

| Metric | Value |
| --- | --- |
| Upgraded `S9R` functions (`DECOMPILED -> SPEC_READY`) | **`52`** (`0` overlap with Batch 29 `#1006`, `#1005`, or prior ledgers) |
| VA span | `0x63902460` .. `0x63a9fd54` (100% inside `[0x63900000, 0x63aa0000)`) |
| Total local instructions executed | **`2,178 / 2,178` (`100.00%`)** |
| Satisfiable conditional-branch edges covered | **`277 / 277` (`100.00%`)** |
| Minimal set-cover replay runs | **`209`** (verified in both ascending and descending order) |
| Largest branch-edge contract | `0x63a5ea20` (`21` conditional-branch edges, `59` instructions) |
| Largest instruction-body contract | `0x639ee3a0` (`118` instructions, `6` conditional-branch edges) |
| Synthesized callee returns / unlinked service stubs | **`0`** (`stub_hits == []`, `unhandled_ext_hits == []`) |
| `S9R_residue.json` `decompiled` | `13,993 -> 13,941` (`-52`) |
| `S9R_residue.json` `spec_ready` | `41,120 -> 41,172` (`+52`) |
| Overall `avcam_dashboard` maturity (stacked on `#969` / Batch 28) | **`95.53543751% -> 95.54616949%`** |

## 3. Reproducibility & Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s3_band_v22_dmm_cow_tls_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 4. Assumptions, Boundaries, and What Is Not Established

- All `52` upgraded functions execute unmodified ARM/Thumb-2 instructions across the 10 linked Sony binaries in Unicorn Cortex-A9 mode with `stub_hits == []` and pass both forward and reverse-order cold verification.
- Asynchronous hardware interrupts and physical sensor/DMA completions beyond synchronous return-value contracts are not claimed.
