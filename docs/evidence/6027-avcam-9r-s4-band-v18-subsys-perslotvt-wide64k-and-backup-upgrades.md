# E6027 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) v18 8-Subsystem Boot (`CamCore`/`ScalarInfra`/`SSM`/`AudioIp`), Per-Slot Field-Backed `.text` Vtable (`VT_PER_SLOT`), `64-KiB` Wide Extents & `backup.ko` Dual-State Replay (`38` `DECOMPILED -> SPEC_READY` Upgrades)

- **Date:** 2026-11-30
- **Status:** Verified (`38` forward- and reverse-order cold-verified `DECOMPILED -> SPEC_READY` upgrades in `docs/avcam-map/s4-band-upgrades-13.jsonl`, `0` reverse-order drops)
- **Inputs & Tool Identities:**
  - Firmware image: ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL v4 base `0x635c6000`, size `16,674,456` bytes)
  - 10-input + 8-subsystem linked runtime (`FullDmmSubsysCowHarnessV18`): `vmlinux.bin` (`kemco.txt` `memrsv=`), `osal_uipc.ko`, `liro.ko`, `backup.ko` (`CX62600_UC2.bin` live vs pre-`Data_init` offline snapshot), `utimer.ko`, `dmm.ko` (`/setting/DmmConfig.bin` + `0x63be06d4` + `10` live unit handles `0x403..0x40c`), plus `8` firmware subsystem initializers (`0x6388eb70`, `0x639220a0`, `0x638b24a4`, `0x638b6140`, `0x638edf6c`, `ScalarInfra` `0x63a81cb4`, `SSM` `0x63a7d558`, `AudioIp` `0x639e8480`)
  - Index database: `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` Phase-0 function rows; `56,782` Shard `9R` rows)
  - Committed ledger: `docs/avcam-map/s4-band-upgrades-13.jsonl` (`38` rows in `[0x63ac97c4, 0x63c3a4ae]`, SHA-256 `bc1ad6719c84539ee4e133719015cd4da2255b0d51f7c25483978871491cb7c4`)
  - Verification suite: `tests/test_avcam_s9r_s4_band_subsys_perslotvt_v18_upgrades.py`

## 1. Root-Cause Findings & `FullDmmSubsysCowHarnessV18` Mechanics

1. **8 Firmware Subsystem Singletons (`0x6388eb70..0x639e8480`):**
   - Executing `0x6388eb70`, `0x639220a0`, `0x638b24a4`, `0x638b6140`, `0x638edf6c`, `0x63a81cb4` (`ScalarInfra`), `0x63a7d558` (`SSM`), and `0x639e8480` (`AudioIp`) (`all 8/8 returning cleanly with stub_hits == [] and unhandled_ext_hits == []`) populates `.bss` registry tables consulted by `0x63b1c9c8` (`0x63b23a1c`, `0x63b23afc`), `0x63b10a6c`, `0x63bea654`, and `ScalarInfra`/`CamCore` helpers before freezing the pristine 4-KiB COW baseline.
2. **Per-Slot Field-Backed Genuine `.text` Vtable (`VT_PER_SLOT` @ `0x20320100`):**
   - Scanning `av-cam.bin` `.text` (`0x635c6000..0x63dc8000`) identifies `30` distinct unmodified 2-instruction Thumb getters `ldr r0, [r0, #4*k]; bx lr` (`k = 1..30`, e.g. `0x63c0227b`, `0x63c050dd`, `0x63c050e5`, `0x639afd73`, ...). Cycling `VT_PER_SLOT`'s `1,984` slots across these `30` genuine `.text` getters backs each virtual slot `s` with `[this + 4*((s % 30) + 1)]`, allowing functions that invoke multiple virtual methods on the same `this` pointer (`0x63ae263c`, `0x63b2e162`) to receive independent concolically mutated return values per slot without synthetic instructions.
3. **`64-KiB` Wide Non-Overlapping `[-16 KiB .. +48 KiB)` Object Extents & `backup.ko` / `osal_uipc.ko` Dual-State COW:**
   - Expands `p0..p3` (`0x20104000`, `0x20204000`, `0x20404000`, `0x20504000`) to `64-KiB` non-overlapping `[-16 KiB .. +48 KiB)` extents (both `lvl1`-seeded and `64-KiB` `zero_structs`), adds dynamic UIPC sync/async peer queue registration (`ret0`/`ret1`) + `osal_snd_msg` pre-queuing, and pairs live `backup.ko` (`Data_init` on `CX62600_UC2.bin`) with pre-`Data_init` offline `backup_pre_init_snap` (`0x00400000..0x00418000`) to exercise NVRAM/backup error arms (`0x63b40d6c`).

## 2. Cold-Verified Results (`s4-band-upgrades-13.jsonl`)

Every contract passed both a forward cold-verification pass and an independent reverse-order (`descending VA`) cold-verification pass on two fresh `FullDmmSubsysCowHarnessV18` instances (`dropped_rev = 0` on the final `38`-row set), with `visited_insns == body_insns`, `100%` satisfiable conditional-branch edge coverage, `>= 2` AAPCS-preserving runs, `stub_hits == []`, and `unhandled_ext_hits == []`:

- **Upgraded rows (`DECOMPILED -> SPEC_READY`):** `38` functions (`0x63ac97c4 .. 0x63c3a4ae`)
- **Total instructions proven `100%`:** `2,433` local Thumb-2 instructions (`max = 269` instructions at `0x63aee26c`)
- **Total conditional branches proven (`taken` + `fall-through`):** `182` conditional-branch sites (`max = 16` branches at `0x63bea654`; `11` at `0x63af95ca`; `8` at `0x63aee26c`, `0x63af05cc`, `0x63b40d6c`)
- **Representative contracts:**
  - `0x63bea654` (`139` insns, `16` branches) & `0x63af95ca` (`ent = 0x63af95c8`, `174` insns, `11` branches): multi-guard subsystem controllers proven across `100%` of instructions and branch edges.
  - `0x63b23a1c` (`39` insns, `2` branches) & `0x63b23afc` (`28` insns, `2` branches): `0x63b1c9c8` subsystem/queue validators proven across both valid-id and `SONY_ASSERT` arms (`[0x643b66d7] == 0`).
  - `0x63ae263c` (`47` insns, `3` branches, returns `0x20104000`) & `0x63b40d6c` (`104` insns, `8` branches): proven via `VT_PER_SLOT` (`m1_a`), `64-KiB` wide `p0 = 0x20104000`, `10` live DMM handles, and dual-state offline UIPC/backup profiles.
- **Shard `9R` function state transition (stacked on `E6026` / PR `#967`):**
  - `unmapped`: `1,452` (unchanged)
  - `located`: `141` (unchanged)
  - `decompiled`: `14,799 -> 14,761` (`-38`)
  - `spec_ready`: `40,390 -> 40,428` (`+38`)
  - `total`: `56,782` (`1,452 + 141 + 14,761 + 40,428 == 56,782`)
  - Overall `avcam_dashboard` maturity (on stack): `95.32068156% -> 95.32852412%` (`+0.00784256%`)

## 3. Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_subsys_perslotvt_v18_upgrades -v
$env:AVCAM_BIN="__missing__"; .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_subsys_perslotvt_v18_upgrades -v; Remove-Item Env:AVCAM_BIN
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 4. Assumptions, Boundaries & What Is Not Established

- **Assumptions & boundaries:** Bounded offline 10-input + 8-subsystem Unicorn execution proves deterministic Thumb-2 instruction/branch contracts (`stub_hits == []`, `unhandled_ext_hits == []`); hardware interrupts, multi-core SMP races, and live sensor timing remain outside offline scope.
