# E3113: Shard 9R (`S9R_residue.json`) Slot-1 VA-Band (`0x635c6000..0x63760000`) `S1HarnessV19` Base-`.ko` `vmlinux` Relinking, `OSAL_E_TMOUT` (`-1021`), & 2-Field Gradient `271` `SPEC_READY` Upgrades

- **Date:** 2026-11-30
- **Author:** Session Slot 1 (`research/avcam-s1-s9r-s1-band-tbb-2pair-v19-upgrades-7`)
- **Status:** VERIFIED (`271` forward- and reverse-order cold-verified `DECOMPILED -> SPEC_READY` upgrades across `13,802 / 13,802` local instructions, `896` conditional-branch sites, and `1,397` clean 10-binary linked Unicorn runs with `stub_hits == []`)
- **Base:** `origin/main` (`98d0fdf1`, Batch 29)

## 1. Inputs & Provenance

| Artifact | Size (bytes) | SHA-256 | Role |
| --- | ---: | --- | --- |
| `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `26,480,064` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | Primary ORIL application binary (`0x635c6000`) |
| `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` | `5,152,208` | `677f2ca69356e1adfcff3fd640beceee9eb1a559e9045a469b75285b4c149757` | Kernel image (`0x60108000`) providing `5,261` `__ksymtab` functions & globals |
| `initrd.img_unpacked/kmod/osal_uipc.ko` | `51,384` | `f891cd02322b5208f7ba6e1ab68b3dc0d073c8598a4752bc9f1a6fe3e595606e` | Relocated OSAL UIPC / semaphore kernel module |
| `initrd.img_unpacked/kmod/osal_utm.ko` | `15,828` | `83952ba152725261e4ac248332f7ba2b33018acfa72e54f2f82ca5555a7c0c80` | Relocated OSAL UTM timer module |
| `initrd.img_unpacked/kmod/liro.ko` | `90,624` | `aa84da9594c79dbca5ad7ee20e0282192266810d5d33f1e519d1249a20030e04` | Relocated uITRON / ORIL service kernel module |
| `initrd.img_unpacked/kmod/backup.ko` | `57,892` | `781b3939de95ebbd012f38460bd245ed9e939a4f83037e49fd2b7137927ab859` | Relocated NVRAM `Backup_read`/`Backup_write` module |
| `0800_appli/setting/CX62600_UC2.bin` | `322,368` | `4c99ae3f5392408935ef0c1f35022382394fd5024189cc5a474516ba7b26db7d` | Default camera NVRAM preset image |
| `nflasha15_unpacked/kmod/dmm.ko` | `41,668` | `7679bf4506a9942a40687d4fa2c18a35d80cd634406c086600fd61d7eb46cd37` | Relocated DMM allocator module |
| `initrd.img_unpacked/kmod/dmac.ko` | `40,148` | `43cf33737adfa28971a1583f5f82829086666424adfc392ad962cb75f50df87e` | Relocated DMAC module |
| `nflasha15_unpacked/kmod/dma330.ko` | `30,052` | `a2ab7d6cc54ef058709d2c5674185eb6c5e5405f95f95c21bc493c98718d37bb` | Relocated PL330 DMA module |

## 2. Root-Cause Diagnosis & `S1HarnessV19` Architecture

Coverage profiling of the first `300` remaining `DECOMPILED` functions in `[0x635c6000, 0x63760000)` isolated four structural bottlenecks across `liro.ko`, `backup.ko`, `osal_uipc.ko`, and concolic memory-read scheduling:

1. **Base `.ko` Unresolved `vmlinux.bin` Data & Code Relocations (`0x1f00f4..0x1f0220`):**
   - `LinkedHarnessV2.__init__` loaded `osal_uipc.ko`, `osal_utm.ko`, `backup.ko`, `dmm.ko`, and `liro.ko` before `vmlinux.bin`, `dmac.ko`, and `dma330.ko` were mapped in `S1HarnessV16`. Consequently:
     - `R_ARM_ABS32` data relocations inside `liro.ko` (such as `cpu_online_mask` at `[0x12105c] = 0x1f01e4`) pointed to `0x1f01e4` containing ARM `bx lr` (`0xe12fff1e`), causing `liro.ko` `0x121020..0x121028` (`ldr r1, [r1]; ldr r0, [r1, r0, lsl #2]`) to dereference unmapped `0xe12fff1e` (`28 / 300` sampled functions).
     - `R_ARM_CALL` / `R_ARM_JUMP24` calls inside `liro.ko` and `backup.ko` to `hwtimer_read_clock` (`0x12762c -> 0x1f0204`, e.g., `0x635dd0bc`), `hwtimer_init_timer` (`0x126ea4 -> 0x1f01fc`, e.g., `0x635dd0d8`), `hwtimer_mod_timer` (`0x635dd164`), `wbi_drop` (`0x1648d8 -> 0x1f0194`), `dmac_mem_transfer_async` (`0x1f0210`), and `dma330_mem_transfer_async` (`0x1f0214`) hit `on_ext` and aborted with `unhandled_ext_hits`.
   - `S1HarnessV19` re-walks the ELF relocations of all five base `.ko` modules across both `s0` and `s1` snapshots: `R_ARM_ABS32` data symbols (`cpu_online_mask` with CPU-0 bit `1`, `mem_section`, `malloc_sizes`, `cpu_cache`, `outer_cache`, `udif_km_debug`, `param_ops_*`) are patched to genuine `vmlinux.bin` VAs, `hwtimer` CPU 0..3 MMIO base pointers (`0x604be020`) and `wbi_drop` (`0x604f7a64 + 0x2c`) are initialized, and `24`-bit `BL`/`B` relocations (`±32 MiB` range) route through an ARM veneer island at `0x001e0000` (`ldr pc, [pc, #-4]; .word target_va`) into genuine `vmlinux.bin`, `dmac.ko`, and `dma330.ko` code.
2. **Single-Threaded `schedule_timeout` Expiry Unlocking Genuine `osal_uipc.ko` `OSAL_E_TMOUT` (`-1021` / `0xfffffc03`):**
   - When `osal_wai_sem_tmo`, `osal_rcv_msg_tmo`, or `osal_snd_sync_msg` waited on an unsignaled semaphore or unanswered queue with a finite timeout, `osal_uipc.ko` invoked `schedule_timeout` (`0x1f012c`), which previously aborted `on_ext`. Completing `schedule_timeout` with `0` remaining jiffies lets `osal_uipc.ko` execute its own timeout cleanup path and return `-1021` (`0xfffffc03`), unlocking callers that explicitly branch on `mvn r3, #0x3fc; cmp r0, r3`.
3. **Top-of-List `.text` Callback Pointers, Branch-Entering Abort-Rescue Frontier, & `TBB`/`TBH` `0..32` Arm Sweeps:**
   - Promoting `avcam_ret0_cb` (`0x635c6fb5`), `avcam_ret1_cb` (`0x636a0993`), and `AVCAM_NEG1_BX` (`0x635d6125`) to indices `3..5` of `vals_mem` ensures direct `.bss`/struct function-pointer slots (`blx r3`) receive executable Thumb `.text` callbacks within `vals_mem[:20]`, while retaining `abort_seeds` that visit new `local_pcs` (even after `>= 1` clean run) and sweeping `0..32` `TBB`/`TBH` switch indices upgrades `49` `switch-or-vfp-caller-bl` functions in one pass.
4. **Correlated 2-Field Relational Gradient Pairs (`(a1, a2) -> (0, 1), (1, 0), (1, 1), (1, 2), (-1, 0)`):**
   - For functions within `1..3` edges of full coverage, testing adjacent `own_reads` field pairs resolves `cmp rA, rB` (`<`, `==`, `>`) struct-invariant gates.

## 3. Ledger & Verification Summary

- **Ledger:** `docs/avcam-map/s1-band-upgrades-7.jsonl` (`271` records, `0x635c73a0..0x63759fe0`, strictly sorted, `0` overlap with all prior `SPEC_READY` / `*upgrades*.jsonl` ledgers)
- **Instruction & Branch Coverage:** `13,802 / 13,802` (`100.00%`) reachable local instructions and `100.00%` satisfiable conditional-branch/switch edges across `896` conditional-branch sites and `1,397` clean 10-binary runs (`stub_hits == []`, verified `271/271` in both reverse order `14.67s` and forward order `14.34s`), including `559`-insn `0x6365c7c4`, `535`-insn / `18`-branch `0x63696ea4`, `366`-insn `0x6375305c`, `49` `switch-or-vfp-caller-bl` functions, and `liro.ko` `hwtimer` wrappers `0x635dd0bc`, `0x635dd0d8`, and `0x635dd164`.
- **Shard `9R` Counter Delta (`docs/avcam-map/shards/S9R_residue.json`):**
  - `decompiled`: `13,317 -> 13,046` (`-271`)
  - `spec_ready`: `41,806 -> 42,077` (`+271`)
  - `total`: `56,782` (`1,274 + 385 + 13,046 + 42,077 == 56,782`)
- **Dashboard Maturity Impact:** `95.80845505% -> 95.86438515%` (`functions`: `87.9667% -> 88.1531%`)

## 4. Exact Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s1_band_kolink_v19_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 5. Assumptions, Boundaries & What Is Not Established

- All `271` promoted functions execute original `av-cam.bin` Thumb-2 instructions and linked kernel code (`vmlinux.bin` + `8` `.ko` modules) with `stub_hits == []` and zero instruction-skipping hooks inside `av-cam.bin`.
- Single-threaded kernel blocking primitives (`schedule_timeout`, `_mutex_lock`, `_mutex_unlock`) inside relocated `.ko` modules complete synchronously (`0` remaining jiffies on timeout), modeling deterministic single-core expiry without multi-CPU hardware interrupt preemption.
- Remaining `DECOMPILED` functions in `[0x635c6000, 0x63760000)` (`2,450` entries, including `>32`-arm `TBB`/`TBH` indirect switch tables, `mrc`/`mrs` coprocessor readers, and booted subsystem singletons) remain `DECOMPILED` for subsequent slices.
