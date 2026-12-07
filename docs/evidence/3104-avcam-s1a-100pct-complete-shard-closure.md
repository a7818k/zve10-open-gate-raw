# E3104: Shard 1A — 100.00% Complete Shard Closure (`226/226` Functions, `17/17` ABI, `36/36` MMIO, and `5/5` Tags at `SPEC_READY`)

- **Date:** 2026-11-30
- **Status:** `SPEC_READY` (**`100.00%` complete shard closure** of `docs/avcam-map/shards/S1A_oril_boot_rtos.json`: `17/17` ABI items `SPEC_READY`, `36/36` MMIO pages `SPEC_READY`, `5/5` tags `SPEC_READY`, `226/226` functions `SPEC_READY`, `0 DECOMPILED`, `0 LOCATED`, `0 UNMAPPED`)
- **Domain:** `1A` (`docs/avcam-map/shards/S1A_oril_boot_rtos.json`)

## 1. Input & Tool Provenance

All static-census and execution checks run against unmodified Sony `ILCE-6400` v2.00 updater (`00016147`) binaries and setting files:

| Artifact | Path / Role | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`4,085,888` B) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`k_uipc_init`, `fblock_init`, `osal_alloc_init`) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `osal_utm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_utm.ko` (`k_utm_init`) | `83b557f3b0da2510a1711446778befa1cf9ad8e73581813ad0b6e4e632c031e8` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`209`-slot ORIL service table + `tsk_wrapper` `setjmp`/`longjmp`) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` (`Data_init` on `CX62600_UC2.bin`) | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` (`DmmConfig.bin` pools) | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `CX62600_UC2.bin` | `0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin` (`1,148,036` B) | `241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154` |

Verification commands:

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s1a_100pct_complete_closure tests.test_avcam_s1a_zero_unmapped_closure tests.test_avcam_s1a_tags_and_functions_closure tests.test_avcam_s1a_clock_reset_mmio_complete tests.test_avcam_s1a_periph_gpio_combophy_mmio tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 2. Six-Binary Linked Execution & RTOS / Kernel-Module Contracts

Building on `E3000`, `E3003`, `E3005`, `E3100`, `E2840`, and `E3102` (which left `S1A` with `17/17` ABI, `36/36` MMIO, `5/5` tags, `105` `SPEC_READY` functions, `121` `DECOMPILED` functions, and `0` `UNMAPPED`/`LOCATED`), all `121` remaining `DECOMPILED` `S1A` functions (plus cross-verification of `0x637b395a`, covering the complete `122`-function complement to the `104` prior `SPEC_READY` set `E3005_SPEC_35 | E3100_SPEC_READY_53 | E3102_UNMAPPED_TO_SPEC_3 | E3102_DECOMPILED_TO_SPEC_13` = `226/226` total `S1A` functions) execute end-to-end as unmodified `av-cam.bin` + `liro.ko` + `osal_uipc.ko` + `backup.ko` + `dmm.ko` code in `LinkedHarnessV4` with `stub_hits == []` and `unhandled_ext_hits == []`:

1. **`AccyUm` RTOS Worker & `liro.ko` `tsk_wrapper` `longjmp` Self-Termination (`0x635dee00`)**:
   - `0x635dee00` initializes `AccyUm` (`0x635e3364`, `0x635e37a4`, `0x635e0998`, `0x63c0238a`), polls SIO `0xF2000018` TX-ready bit `0x0080` (`0x63d7b0c2`), and loops on UIPC queue `0x005d0046` via `0x635dd43c` (`osal_rcv_msg_tmo`, timeout `15`).
   - Enqueueing event `0x00000002` followed by shutdown `0x00000040` on `0x005d0046` drives both the dispatch arm (`0x635dee52 -> 0x635e0998 -> 0x635e0ad4`) and the `0x40` exit predicate (`0x635dee5e..0x635dee66`: `r5 = (*msg == 0x40)`), freeing both messages (`0x635dd4c8`), branching at `0x635dee7e` (`cbnz r5, #0x635dee92`), running teardown `0x635dee92..0x635deea4`, and calling `0x635dd3b0` (`liro.ko` `ter_tsk`/`ext_tsk` on `[0x6417ce7c]`), which invokes `liro.ko` `+0x1e6c` (`ldm r1, {r4..r12, sp, pc}`) on the `tcb + 0x60` `setjmp` frame (`threads + 0x60`), unwinding cleanly to `ret_base` with `r0 = 1`.
2. **`0x01b3060d` UIPC Relay Worker Loop & `-1` Shutdown (`0x63a958ec`)**:
   - Sets running flag `[0x643a857c] = 1` (`0x63a95910`) and loops at `0x63a95914` calling `osal_rcv_msg_tmo(0x01b3060d, &sp[0x1c], -1)`.
   - Enqueueing `[0x1001, 1, 2, 0, 0x0061003c]` followed by `[0xffffffff, 0, 0, 0, 0]` on `0x01b3060d` exercises both the `0x1001..0x1003` forward path (`osal_valloc_msg_wait` + `memcpy` + `osal_snd_msg(0x0061003c)`) and the `-1` shutdown arm (`0x63a95942..0x63a9594c` clearing `[0x643a857c] = 0`, `osal_free_msg`, and `0x63a959fa -> pop {r4..r7, pc}`).
3. **ORIL Service Slot `0x328` (`tmonitor_dump`, `0x635dd968`) & `liro.ko` Imported Kernel Data Pointers (`0x63a5e14c`)**:
   - `0x635dd968` dispatches ORIL service table slot `+0x328` (`808`, `liro.ko` `.rel.init.data` `tmonitor_dump` via `[r3 + 0x14] + 0x34c`), executing with `stub_hits == []` once `tmonitor_dump` is bound in `ALLOWED_KERNEL_EXTS_V2`.
   - `0x63a5e14c` parses `argv[1..2]` via `0x63ab662c` (`atoi`), allocates a `0x20`-byte message on UIPC queue `0x020e05eb` (`0x63a5e1aa: bl #0x635dd4ac`), translates buffer addresses via `0x63c01d7c`, and configures IRQ masks through `liro.ko` `0x120a10..0x120a4c` against `gic_arch_extn` (`0x120a54`).
4. **Uncached MMIO Register-Dump Helpers (`0x63a59170`, `0x63a59254`, `0x63a592c0`, `0x63a5afb0`, `0x63a5e810`, `0x63a5e87e`, `0x63a5e94c`)**:
   - Dump `0xF2406000`, `0xF2910030`, and `0xF2403000` banks via `0x63a59124`, `0x63a5af64`, and `0x63a5e7c4` (`ldr r3, [r4], #4; bl #0x63ab9ecc`), reading the `0x72xxxxxx` `arch_phys_to_noncache` aperture cleanly.
5. **Specialized C++ Container, PMF, `SndINF`, and `pbl_dmac` Contracts (`0x6366288c`, `0x637b2b80`, `0x637b462e`, `0x637fe888`, `0x6387427c`, `0x639a6b50`, `0x639d1aac`, `0x63a1bb24`) & Remaining `104` General `S1A` Functions**:
   - `0x6366288c`: `0x99880`-byte composite object (`+8`, `+0x94b68`, `+0x99868`, `+0x99880`) calling `0x6366434c`, `0x63c2e556`, `0x63663cb4`, `0x63c2ec2c`, `0x6365d09c`, and `0x6365c4a0`, returning `1`.
   - `0x637fe888` (`776 B`): iterates `0x2c`-stride hash/bucket descriptors (`p0 + 0x24 + 0x2c * i`, `p0 + 0x13bc`, `p2 + 0x3e4`) with `+0x1c` hash callbacks (`0x635ccd73` `ret0`) and links nodes into `0x645016d0` via `0x63cf4fd8`.
   - `0x639a6b50` (entry `0x639a6b4c`): loads the 2-entry C++ PMF table `0x6454b510` (`{0x63d47ea7, 0x63d47d9f}`), selects on `[r0] & 1`, scans the `uint16_t` 2D window (`0x63d47cc0..0x63d47d92`) with `0x64178e1c` crop overrides cleared, and writes `7 - level` and `min_val` to output pointers.
   - `0x639d1aac`: queries `SndINF` channel state (`0x63d56180(obj + 0x10) -> +0x1c = 1`) after `0x63d5a064(obj)` + `0x639cefb0(obj, arg)` construction (`E6009`), calls `0x639d0e20(obj, 1) != 0`, and returns `1`.
   - `0x63a1bb24`: formats `pbl_dmac` channel/AIF status (`0x63e2374c`) with `[-1, -1]` optional slot sentinels at `+0x4c`/`+0x50` and tail-branches to `0x63a1b568(this + 4)`.
   - `0x6387427c`, `0x637b2b80` (ping-pong index `0x642f3e88 == 0`), `0x637b462e` (entry `0x637b462c`, `std::function` slot `0x641f36fc`), plus all remaining `104` `S1A` functions (including the `E2840` C++ static singleton accessors via genuine `0x63ab27c4 -> 0x63ab6450` `__aeabi_atexit` and `0x635d4628` `5,784 B` VFP routine) execute end-to-end with `PC == ret_base`, `SP == sp_init`, `stub_hits == []`, and `unhandled_ext_hits == []`.

## 3. Assumptions, Boundaries, and What Remains Open

- **Complete shard status:** All `17/17` ABI items, `36/36` MMIO pages, `5/5` tags, and `226/226` functions in `docs/avcam-map/shards/S1A_oril_boot_rtos.json` are `SPEC_READY` (`status: "COMPLETE"`, `100.00%`).
- **Declared boundaries:** Linux kernel scheduler preemption internals (`schedule`, `sys_sched_setscheduler` `SVC #0`) and physical silicon bus-snooping / PLL lock analog timing remain governed by kernel/silicon contracts outside `av-cam.bin` (`E1905`–`E1918`, `E3000`, `E3003`, `E3005`).
