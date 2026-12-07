# E6029: Shard `9R` Slot-4 Band (`0x63aa0000..0x63c40000`) `v20` Dependency-Ordered `.ko` Linkage, `vmlinux.bin` `__kuser_helper`, Clean `R_ARM_ABS32` Kernel Data Globals, and `.text` Tail-Call CFG Upgrades (`23` `DECOMPILED -> SPEC_READY`)

- **Date:** 2026-11-30
- **Status:** Verified model / bounded original-code Unicorn contract (`SPEC_READY`)
- **Author / Slot:** Slot 4 (`0x63aa0000..0x63c40000`)
- **Primary Artifact:** [docs/avcam-map/s4-band-upgrades-15.jsonl](../avcam-map/s4-band-upgrades-15.jsonl) (`LF SHA-256: c19f95c0beed5783336ca1a824dd8e500425d4acd304fd81bc506bb77c3efd5b`)
- **Verification Suite:** [tests/test_avcam_s9r_s4_band_depko_kuser_abs32_v20_upgrades.py](../../tests/test_avcam_s9r_s4_band_depko_kuser_abs32_v20_upgrades.py)

## 1. Inputs & Exact Identities

| Input | Path (local unpacked installer) | SHA-256 / Identity |
| :--- | :--- | :--- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (`16,674,456` B, ORIL v4 base `0x635c6000`) |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` | `KBASE = 0x60108000` (`__kuser_helper` at `vmlinux.bin[0x389020:0x389080]` mapped to `0xFFFF0FA0..0xFFFF1000`) |
| Kernel modules (`8`) | `osal_utm.ko`, `osal_uipc.ko`, `backup.ko`, `utimer.ko`, `dmm.ko`, `dmac.ko`, `dma330.ko`, `liro.ko` | Linked in strict topological order with `0` unresolved cross-module imports and `209 / 209` (`100%`) ORIL service slots |
| Setting inputs | `0800_appli/setting/kemco.txt`, `0800_appli/setting/DmmConfig.bin`, `CX62600_UC2.bin` | Parsed and loaded by original `vmlinux.bin`, `dmm.ko`, and `backup.ko` init routines |

## 2. Root-Cause Findings & `FullOrilKuserKoGraphHarnessV20` Contract

Autopsy of the remaining `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` uncovered five concrete VM and CFG blockers:

1. **Cross-Module `.ko` Load-Order Bug & `__get_free_pages` Arena Collision:**
   - In `FullDmmCowHarness`, `liro.ko` and `backup.ko` were loaded *before* `ext_dict.update(self.uipc_fns)`, leaving `liro.ko` / `backup.ko` calls to `osal_reg_msg_queue_cb`, `osal_snd_msg`, `osal_valloc_msg_wait`, and `osal_wai_sem_tmo` routed to `ext_base` instead of `osal_uipc.ko`, while `k_osal_init` was omitted and `__get_free_pages` returned a static `0x00A00000` pointer.
   - Loading all 8 modules in strict dependency order (`osal_utm.ko -> osal_uipc.ko -> backup.ko -> utimer.ko -> dmm.ko -> dmac.ko -> dma330.ko -> liro.ko`), assigning each `__get_free_pages` caller a disjoint `512-KiB` region (`0x00A00000`, `0x00A80000`, `0x00B00000`, ...), and executing `k_utm_init()`, `k_uipc_init()`, and `k_osal_init()` eliminates every cross-module stub and restores live OSAL message/semaphore execution (`0x63b1d0b0`, `0x63c0cb00`).

2. **`R_ARM_ABS32` Kernel Data Imports Dereferencing `0xE12FFF1E` (`bx lr`):**
   - Inspection of `.rel.text`/`.rel.data` across all 8 `.ko` modules showed 11 `R_ARM_ABS32` undefined kernel data symbols (`cpu_online_mask`, `cpu_cache`, `outer_cache`, `malloc_sizes`, `mem_section`, `udif_km_debug`, `udif_devnodes`, `udif_devices`, `param_ops_int`, `param_ops_uint`, `param_ops_charp`, `param_ops_string`) that had been relocated to `ext_base` (`0xE12FFF1E`), causing `liro.ko` `.text+0x1028` (`ldr r1, [cpu_online_mask]; ldr r0, [r1, cpu>>5, lsl #2]`) and `UDIF_LOG` (`ldr r1, [udif_km_debug]`) to fault on `0xE12FFF1E`.
   - Binding each `R_ARM_ABS32` data symbol to structured RAM descriptors at `0x01FA0000..0x01FA2100` (`cpu_online_mask -> &0x0000000F`, `udif_km_debug -> &zero_bitmap`, `malloc_sizes[0..31]`, `cpu_cache`/`outer_cache` ARM `bx lr` ops tables) eliminates these faults cleanly.

3. **Genuine `vmlinux.bin` ARM Linux `__kuser_helper` Page (`0xFFFF0FA0..0xFFFF1000`) & Pristine `std::locale::_S_classic`:**
   - Mapping `0xFFFF0000..0xFFFF1000` from `vmlinux.bin` (`__kuser_memory_barrier` at `0xFFFF0FA0`, `__kuser_cmpxchg` at `0xFFFF0FC0`, and Cortex-A9 `mrc p15, 0, r0, c13, c0, 3; bx lr` `__kuser_get_tls` at `0xFFFF0FE0`), wiring `[0x643A8DA8] = 0x643A8DA4` (`_S_classic` locale handle), and passing `avcam_ret0_cb` / `avcam_ret1_cb` in register candidates `r0..r3` proves one-time C++/callback wrappers such as `0x63abb680` (`ldr r3, [r0, #0x2c]; cbnz r3, done; blx r1; movs r0, #1; str r0, [r4, #0x2c]`).

4. **Out-of-Body `.text` Tail-Call `B`/`B.W` CFG Support & Tightened Stack COW Protection:**
   - Allowing unconditional `b`/`b.w` transfers whose target lies in valid `.text` (`0x635c6000..0x63dc8000`) outside `[entry_va, end_bound)` to terminate the local block while Unicorn executes the full tail-callee end-to-end back to `ret_base` (`SP == sp_init`, `r4..r11` preserved) unlocks shrink-wrapped tail-call wrappers (`0x63c0cb00 -> 0x6360eba0`), while tightening `on_mw`'s stack skip window to `[sp_init - 0x1C00, sp_init)` preserves `TLS` and `thread_info` across forward/reverse cold verification.

## 3. Upgraded Functions Summary (`docs/avcam-map/s4-band-upgrades-15.jsonl`)

- **Count:** `23` forward- and reverse-order cold-verified `DECOMPILED -> SPEC_READY` upgrades (`0x63abb680..0x63c3b8b6`)
- **Instruction & Branch Coverage:** `1,326 / 1,326` (`100.00%`) local instructions executed (`visited_insns == body_insns` on every record, up to `225` insns at `0x63b8ce5c`) and `86` conditional-branch sites satisfied across both arms (up to `9` branches at `0x63b72c4c`, `0x63b9ca5c`, and `0x63be5056`)
- **Contract Purity:** `stub_hits == []` and `unhandled_ext_hits == []` on every witness run; `SP == sp_init` and `r4..r11` sentinels verified on return to `ret_base`.
- **Representative Contracts:**
  - `0x63abb680` (`10` insns, `1` branch): Once-initializer (`if (*(uint32_t*)(r0 + 0x2c) == 0) { r1(); *(uint32_t*)(r0 + 0x2c) = 1; } return 0;`), verified across both `[r0 + 0x2c] != 0` (`n20_nz1`) and `[r0 + 0x2c] == 0` with Thumb callback `r1 = 0x63cd3033` (`n20_zcb`).
  - `0x63b1d0b0` (`34` insns, `2` branches): OSAL synchronization wrapper verified against live linked `osal_utm.ko` + `osal_uipc.ko` (`k_osal_init`).
  - `0x63c0cb00` (`4` insns, `0` branches): Shrink-wrapped subsystem forwarder (`push {r4, lr}; bl 0x6360eb54; pop.w {r4, lr}; b.w 0x6360eba0`) executing through live `liro.ko` (`cpu_online_mask` `0x00301028` clean) and `osal_uipc.ko` with `rv = 0`.
  - `0x63b8ce5c` (`225` insns, `1` branch), `0x63bc9c70` (`118` insns, `8` branches), `0x63bee674` (`103` insns, `8` branches), `0x63b72c4c` (`99` insns, `9` branches), `0x63b9ca5c` (`92` insns, `9` branches), `0x63be5056` (`88` insns, `9` branches).

## 4. Verification & Boundaries

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_depko_kuser_abs32_v20_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

- **Not established:** Functions issuing raw Linux `svc #0` syscalls (`read`, `lseek`, `ioctl`) or throwing uncaught C++ exceptions (`__cxa_throw`) are intentionally left at `DECOMPILED` with zero synthetic syscall/unwind stubs.
