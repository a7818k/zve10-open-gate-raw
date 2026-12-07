# E5018 — Shard 9R Slot-3 VA-Band (`0x63900000..0x63aa0000`) 10-Binary `209`-Slot ORIL Closure, Non-Overlapping `osal_uipc.ko` `vpool` Delivery, `VT_ITA_DEREF4` / `4-KiB` Vtables, and `.rodata`/`.data` Function-Pointer Upgrades (`47` Contracts)

- **Date:** 2026-11-30
- **Slot / Scope:** `SESSION_SLOT: 3` — `docs/avcam-map/shards/S9R_residue.json`, strict Slot-3 VA band `[0x63900000, 0x63aa0000)`
- **Target image:** ILCE-6400 v2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`)
- **Linked 10-binary VM:** `av-cam.bin`, `vmlinux.bin` (`0x60108000` `__ksymtab`), `osal_uipc.ko`, `liro.ko`, `backup.ko` (`CX62600_UC2.bin`), `utimer.ko`, `dmm.ko` (`DmmConfig.bin`), `Merlot_driver.ko`, `dmac.ko` (`0x00c00000`), and `dma330.ko` (`0x00c40000`) + `lib{ctl,common,ppr}.a.so`
- **Ledger artifact:** `docs/avcam-map/s3-band-upgrades-5.jsonl` (`47` rows, SHA-256 `08ccee5dfda143ef0f298c021d508fda1f07c6720600c2d732cee54c158bc8a0`)
- **Verification suite:** `tests/test_avcam_s9r_s3_band_v21_10bin_vpool_fptr_upgrades.py`

## 1. Root-Cause Findings & `Slot3HarnessV21` Mechanics

1. **Complete `209/209` ORIL Import Table Closure (`vmlinux.bin` + `dmac.ko` + `dma330.ko`) & `.ko` Spinlock Dirty-Page Rollback (`0x00100000..0x0088ffff`)**:
   - Binding the final `6` ORIL slots at `0x635c60d8` (`+0x2c4` `tmonitor_write`, `+0x2f4` `dmac_mem_transfer_async`, `+0x314` `dma330_mem_transfer_async`, `+0x320..+0x328` `tmonitor_start`/`stop`/`dump`) eliminates `stub_hits` across `tmonitor` and DMA submission callers.
   - Wiring `current_thread_info()->task` (`[(sp & ~0x1fff) + 0xc] = 0x00220000`, `[task + 8] = 0x00220100`) and tracking dirty pages across `0x00100000..0x0088ffff` eliminates `-ERESTARTSYS` (`0x001037b8`) faults and cross-trial `osal_lock` (`0x00100214`) deadlocks.

2. **Non-Overlapping `osal_uipc.ko` `vpool` (`0x00300000`) vs `k_osal_init` (`0x00400000`) + Valid Async Queue Capacity `(q, cb, 16, 0)` + Inbound `osal_snd_msg` Enqueue**:
   - In `E5016`/`E5017`, `k_osal_init` at `0x00380000` overlapped the upper `512 KiB` of `k_uipc_init`'s `1-MiB` `vpool` slab (`0x00300000..0x003fffff`), causing `osal_valloc_msg_wait` (`0x63b1ce9c`) to return `-1023` (`OSAL_ERR_OOM`), while `osal_reg_msg_queue_cb(q, cb, 0, 0)` registered zero-capacity async queues.
   - Separating `k_uipc_init` (`0x00300000..0x003fffff`) and `k_osal_init` (`0x00400000..0x004fffff`) restores live `osal_valloc_msg_wait` (`0x63b1ce9c -> rv == 1`, `msg_va = 0x004fffac`), and registering `(q, cb, 16, 0)` with inbound `osal_valloc_msg_wait` + `osal_snd_msg` (`enq: true`) unlocks `osal_rcv_msg_tmo` consumers (`0x63a3603c`, `0x63a6ae20`, `0x63a6aea8`), while protecting `SONY_ASSERT` configuration byte `0x643b66d7` from `on_mr` mutation.

3. **`VT_ITA_DEREF4` (`0x63c15e4a`: `ldr r0, [r0, #4]; bx lr`), `1,024`-Slot (`4-KiB`) Wide Itanium Vtables (`0x20600010..0x20606010`), `Pool` #2 (`0x644089e8`), Wide `CamCore` Arenas, and `.rodata`/`.data` Single Function-Pointer Witnesses**:
   - Adding `VT_ITA_DEREF4` (`0x20325100` backed by unmodified `.text` `0x63c15e4a` returning writable `low_lvl1` at `[this + 4]`) unlocks **`14` virtual-getter callers** (`0x639b60cc..0x63a1d5a8`).
   - `1,024`-slot (`+0x000..+0xffc`) 4-polarity vtables unlock wide-slot virtual callers (`0x63a1e498`, `0x63a7ef2a`, `0x63a8c096`), `1-MiB` `CamCore` sub-object arenas (`0x20240000` / `0x20440000`) unlock `0x639c64b0` and `0x63a1cac0`, container/stack modes unlock `0x639aef80` and `0x639d55c8`, and single Thumb function-pointer slots in `.rodata`/`.data` (`0x63dcadc0..0x63dcae0c`) unlock `0x639058c2`, `0x639a2bbe`, and `0x639acaf2`.

## 2. Quantitative Contract Summary

| Metric | Value |
| --- | --- |
| Upgraded `S9R` functions (`DECOMPILED -> SPEC_READY`) | **`47`** (`0` overlap with open PR `#964` or prior ledgers) |
| VA span | `0x639058c2` .. `0x63a9ebe8` (100% inside `[0x63900000, 0x63aa0000)`) |
| Total local instructions executed | **`2,776 / 2,776` (`100.00%`)** |
| Satisfiable conditional-branch edges covered | **`236 / 236` (`100.00%`)** |
| Minimal set-cover replay runs | **`174`** |
| Largest contract | `0x6394ca34` (`484` instructions, `22` conditional-branch edges) |
| Synthesized callee returns / unlinked service stubs | **`0`** (`stub_hits == []`, `unhandled_ext_hits == []`) |
| `S9R_residue.json` `decompiled` | `14,966 -> 14,919` (`-47`) |
| `S9R_residue.json` `spec_ready` | `40,123 -> 40,170` (`+47`) |
| Overall `avcam_dashboard` maturity (stacked on `#961`) | **`95.24674444% -> 95.25644449%`** |

## 3. Reproducibility & Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s3_band_v21_10bin_vpool_fptr_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 4. Assumptions, Boundaries, and What Is Not Established

- All `47` upgraded functions execute unmodified ARM/Thumb-2 instructions across the 10 linked Sony binaries in Unicorn Cortex-A9 mode with `stub_hits == []`.
- Physical DMA completion interrupts and external hardware state transitions beyond synchronous submission and return-code branching are not claimed.
- Remaining `DECOMPILED` functions in `[0x63900000, 0x63aa0000)` (~`1,973` entries) require `liro.ko` uITRON `set_flg`/`clr_flg`/`del_flg` 3-state eventflag transitions, VFP `S0..S7`/`D0..D3` floating-point input sweeps, indirect-callback slot discovery (`cb_slots`), and multi-variable simultaneous concolic pairs.
