# E6026 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) v17 10-Input `vmlinux.bin` + `DmmConfig.bin` Copy-On-Write VM, Tail-Call / `CMP`-Bounded `TBB`/`TBH` CFG Decoder, ARM ELF TLS `DTV`, and Stack-Argument Probing (`131` `DECOMPILED -> SPEC_READY` Upgrades)

- **Date:** 2026-11-30
- **Status:** Verified (`131` forward- and reverse-order cold-verified `DECOMPILED -> SPEC_READY` upgrades in `docs/avcam-map/s4-band-upgrades-12.jsonl`, `0` reverse-pass drops)
- **Inputs & Tool Identities:**
  - Firmware image: ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL v4 base `0x635c6000`, size `16,674,456` bytes)
  - 10-input linked runtime (`FullDmmCowHarness` + `S4HarnessV17`): `vmlinux.bin` (`kemco.txt` `memrsv=` boot reservation + `arch_va_to_phys` / `arch_phys_to_noncache` veneers), `osal_uipc.ko`, `liro.ko`, `backup.ko` (`CX62600_UC2.bin`), `utimer.ko` (`utimer_init`), `dmm.ko` (`dmm_module_InitModule` against `/setting/DmmConfig.bin` + `av-cam.bin` DMM client init `0x63be06d4` + `10` distinct live DMM unit handles `0x403..0x40c` from units `0x160..0x183`), `std::locale::_S_initialize_once()` (`0x63aa2cec` -> `0x643a908c`), and Dual-Pool `0x63bcacec`
  - Index database: `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` Phase-0 function rows; `56,782` Shard `9R` rows)
  - Committed ledger: `docs/avcam-map/s4-band-upgrades-12.jsonl` (`131` rows in `[0x63aa2f18, 0x63c3ea62]`, SHA-256 `1643a0d7fc83a7e509e671aa3fdbcb9c3b69c022668f14364c1d5a84d37849ae`)
  - Verification suite: `tests/test_avcam_s9r_s4_band_10bin_dmm_cow_v17_upgrades.py`

## 1. Root-Cause Findings & `v17` / `FullDmmCowHarness` Architecture

Diagnosing `vis == 0` and partial-branch `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` uncovered six systematic execution and CFG blockers:

1. **Uninitialized `dmm.ko` / `vmlinux.bin` `memrsv` / `0x63be06d4` + `hwtimer_read_clock_cpu` (`FullDmmCowHarness`):**
   - `LinkedHarnessV2..V16` mapped `dmm.ko` without running `vmlinux.bin` `memrsv=` parsing (`kemco.txt`), `utimer_init()`, `dmm_module_InitModule("/setting/DmmConfig.bin")`, or `av-cam.bin`'s DMM client initializer `0x63be06d4`, and treated `hwtimer_read_clock_cpu` as an unhandled external import. Consequently, every DMM client/buffer handler (`0x63ad0878`, `0x63bb015c`, etc.) either spun in `osal_lock` or rejected on `hwtimer_read_clock_cpu`.
   - `FullDmmCowHarness` boots the complete 10-input kernel + `.ko` + `DmmConfig.bin` + `0x63be06d4` stack, pre-opens `10` distinct genuine `DmmConfig.bin` unit handles (`0x403..0x40c`), pairs live-DMM runs with pre-`k_uipc_init` offline UIPC state (`uipc_pre_init_snap`) to exercise transport error branches, and installs a pre-write 4-KiB Copy-On-Write (`COW`) `UC_HOOK_MEM_WRITE` page snapshotter for deterministic rollback across all `4 GiB` non-stack mappings.
2. **Unconditional Tail-Call `B` / `B.W` & `CMP`-Bounded `TBB`/`TBH` Switch CFG Decoding (`decode_local_cfg_v17`):**
   - `decode_local_cfg_v2..v14` rejected any function containing an unconditional tail-call `b` / `b.w` to another indexed function outside `[entry_va, end_bound)` (e.g. `0x63ad0878` exiting via `0x63ad08b0: b.w #0x6393ff0c` and `0x63ad08bc: b.w #0x63cd1f1c`), and scanned `TBB`/`TBH` tables past their `cmp rX, #max; bhi` upper bound into adjacent code. `decode_local_cfg_v17` records external `b`/`b.w` targets in `idx.rows` as direct tail-call callees and bounds `TBB`/`TBH` tables by the preceding `cmp` + `bhi`/`bhs`/`bgt`/`bge` guard.
3. **Whole-Image Thumb `BL`/`B.W` + Full `.rodata`/`.data` (`0x63dc8000..0x649fffff`) Entry Witness Resolution:**
   - Recovers pre-prologue `.rodata` vtable entries (`0x63aa2f18` at `ent = 0x63aa2f14`, `.rodata` slot `0x63dd1ae8`) and unindexed `BL` call sites (`0x63ab5e04` at `ent = 0x63ab5e00`, `0x63ab5e4c` at `ent = 0x63ab5e48`).
4. **ARM ELF TLS Dynamic Thread Vector (`DTV`) at `[TPIDRURO]` & Valid Sub-Object RTTI `type_info`:**
   - `0x63ab9eb4` (`___tls_get_addr`) calls `0x63ac27a0` (`__aeabi_read_tp` -> `TPIDRURO`) and dereferences `dtv = [TPIDRURO + 0]` then `dtv[module_id]` (`[dtv + 8]`). Wiring a valid `DTV` and zeroed TLS block at `[TPIDRURO]` plus `TINFO_OBJ` (`vptr = VT_ITA_RET0`) at `[p0..p3 - 4]` and `[lvl2 - 4]` eliminates NULL dereferences inside TLS and `__dynamic_cast` (`0x63ab332c`) helpers.
5. **Caller Stack-Argument (`[sp_init .. sp_init + 0x38]`) `own_reads` Probing, Signed-16 (`0x8000` / `0xFFFF7FFF`) & Bitmask (`0xFFFFFFFF` / `0x55555555` / `0xAAAAAAAA`) Priority, and Detached `UC_HOOK_MEM_READ`:**
   - Tracking stack-passed parameters (`arg4..arg17`) in `own_reads` and seeding signed `int16_t` overflow/underflow constants (`0x8000`, `0xFFFF7FFF`) unlocks stack-argument DSP saturating helpers (`0x63ad34a8`), while detaching `UC_HOOK_MEM_READ` outside single frontier-discovery probes accelerates concolic throughput ~15x so 6-deep greedy rounds complete before timeout.

## 2. Cold-Verified Results (`s4-band-upgrades-12.jsonl`)

All `131` contracts passed both a forward cold-verification pass on a fresh harness instance and an independent reverse-order (`descending VA`) cold-verification pass (`rev_drops = 0`), with `visited_insns == body_insns`, `100%` satisfiable conditional-branch edge coverage, `>= 2` AAPCS-preserving runs, `stub_hits == []`, and `unhandled_ext_hits == []`:

- **Upgraded rows (`DECOMPILED -> SPEC_READY`):** `131` functions (`0x63aa2f18 .. 0x63c3ea62`: `25` via `S4HarnessV17` + `106` via `FullDmmCowHarness`)
- **Total instructions proven `100%`:** `7,401` local Thumb-2 instructions (`max = 446` instructions at `0x63b6069c`)
- **Total conditional branches proven (`taken` + `fall-through`):** `415` conditional-branch sites (`max = 18` branches at `0x63bb015c`)
- **Representative contracts:**
  - `0x63bb015c` (`329` insns, `18` branches, returns `0x00000403`): DMM unit/buffer controller calling `0x63940224`, proven across all `18` conditional branches via live `DmmConfig.bin` handle `0x403` (`d0_h0`..`d4_h0`) + null/count guards.
  - `0x63ad0878` (`29` insns, `3` branches): DMM/UIPC wrapper with dual tail-call `b.w` exits (`0x6393ff0c`, `0x63cd1f1c`), decoded via `decode_local_cfg_v17` and proven on `FullDmmCowHarness`.
  - `0x63aa2f18` (`ent = 0x63aa2f14`, `.rodata` slot `0x63dd1ae8`, `17` insns, `1` branch): `std::basic_streambuf` virtual method proven across `cmp r1, r2` (`v0_s0gt` / `v0_s0a`) and `cmp r0, #-1` (`VT_ITA_NEG1` vs `VT_ITA_RET0`).
  - `0x63ad34a8` (`25` insns, `2` branches): stack-argument `int16_t` saturating multiply-accumulate helper proven across negative-shift, `> 0x7fff`, `< -0x8000`, and in-range arms.
- **Shard `9R` function state transition (stacked on `E6025` / PR `#955`):**
  - `unmapped`: `1,452` (unchanged)
  - `located`: `141` (unchanged)
  - `decompiled`: `14,930 -> 14,799` (`-131`)
  - `spec_ready`: `40,259 -> 40,390` (`+131`)
  - `total`: `56,782` (`1,452 + 141 + 14,799 + 40,390 == 56,782`)
  - Overall `avcam_dashboard` maturity (on rebased stack): `95.29364524% -> 95.32068156%` (`+0.02703632%`)

## 3. Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_10bin_dmm_cow_v17_upgrades -v
$env:AVCAM_BIN="__missing__"; .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_10bin_dmm_cow_v17_upgrades -v; Remove-Item Env:AVCAM_BIN
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 4. Assumptions, Boundaries & What Is Not Established

- **Assumptions & boundaries:** Bounded offline 10-input Unicorn execution proves deterministic Thumb-2 instruction/branch contracts against initialized `vmlinux.bin` + `.ko` + `DmmConfig.bin` + `av-cam.bin` state (`stub_hits == []`, `unhandled_ext_hits == []`); it does not model asynchronous hardware interrupts, DMA completion timing, or physical sensor frames.
- **Next boundary (`E6027`):** `1,522` `DECOMPILED` functions remain in `[0x63aa0000, 0x63c40000)`; next slice boots subsystem singletons (`0x6388eb70`, `0x639220a0`, `0x638b24a4`, `0x638b6140`, `0x638edf6c`, `0x63a81cb4`, `0x63a7d558`, `0x639e8480`) on `FullDmmCowHarness` to unlock remaining `ScalarInfra` / `AudioIp` / `CamCore` callers.
