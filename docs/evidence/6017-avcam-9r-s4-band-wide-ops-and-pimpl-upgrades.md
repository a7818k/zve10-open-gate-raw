# E6017 â€” Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) Wide `8-KiB` Genuine-`.text` Vtable/Ops Arenas, Pure Writable `pImpl` Profiles, Pairwise Immediate Sums, and 2D Multi-Index Grids (`89` `DECOMPILED -> SPEC_READY`)

- **Date:** 2026-11-30
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`9R`, Session Slot 4 VA band `0x63aa0000..0x63c40000`)
- **Prior evidence:** `E6016`, `E6015`, `E6014`, `E6013`, `E6012`, `E7034`

## 1. Inputs & Tool Identities

| Artifact | Path (local unpacked) | Size (B) | SHA-256 / Identity |
| --- | --- | ---: | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (ORIL v4 base `0x635c6000`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `124,028` | Linked @ `0x00100000` (`k_uipc_init` @ `0x00300000`, `k_osal_init` @ `0x00380000`) |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `35,632` | Linked @ `0x00130000` |
| `libctl.a.so` | `0800_appli/lib/libctl.a.so` | `181,648` | Linked @ `0x00150000` |
| `libcommon.a.so` | `0800_appli/lib/libcommon.a.so` | `203,912` | Linked @ `0x00180000` |
| `libppr.a.so` | `0800_appli/lib/libppr.a.so` | `83,468` | Linked @ `0x001B0000` |
| Ledger | `docs/avcam-map/s4-band-upgrades-6.jsonl` | `145,286` | `89` cold-verified `DECOMPILED -> SPEC_READY` records (`0` overlap with `PR #856`) |
| Verifier | `tests/test_avcam_s9r_s4_band_wide_ops_v9_upgrades.py` | â€” | Unicorn `2.1.x` + Capstone `5.x` (`ARM:LE:32:v7` Thumb-2) |

## 2. Commands Executed

```powershell
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x63ad0142
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x63b4274c
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades -v
$env:AVCAM_BIN="__missing__"; .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades -v; Remove-Item Env:\AVCAM_BIN
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.render_research_status --write
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Root-Cause Findings & Architectural Unlocks

Sampling `150` post-`E6016` `DECOMPILED` candidates in `[0x63aa0000, 0x63c40000)` showed `0` ORIL import stub hits (`stub_hits == []`), `2` unhandled `schedule` kernel-ext hits, `4` unguarded `_find_first_zero_bit_le` boundary reads, `3` `.rodata` write-protection faults (`0x63af07d2`, `0x63af4004`), and `87` clean-returning partial-coverage functions. Resolving those root causes unlocked **`89` strictly isolated multi-branch `DECOMPILED -> SPEC_READY` functions (`204` conditional branch sites across `89` functions)**:

1. **Pure Writable `pImpl` / Double-Pointer Structs (`vp = None, poly_vt = 0`) + Priority Pairwise Immediate Sums:**
   - Across `438` (`24.2%`) of the remaining candidates, heuristic TU-vtable discovery (`tu_vptrs`) assigned a read-only `.rodata` vtable to `[r0]` (`[p0] = 0x63dcxxxx`) even when `r0` was a non-polymorphic `pImpl` wrapper (`ldr r3, [r0]; ldrh/strb ..., [r3, #off]`), preventing scalar field probing on `[low_lvl1 + off]` and causing `UC_ERR_WRITE_PROT` on double-pointer stores (`0x63af07d2`, `0x63af4004`).
   - Running clean writable `pImpl` discovery & execution profiles (`vp = None, poly_vt = 0` so `[p0] == low_lvl1 == 0x00014000`) alongside priority-ordered body immediates and pairwise immediate sums `(imm_a + imm_b) & 0xFFFFFFFF` closes sparse GCC `movw`+`adds` switch chains such as **`0x63ad0142`** (`entry_va = 0x63ad0140: ldr r3, [r0]; movw r2, #0x409; ldrh r3, [r3, #0x14]; cmp r3, r2; beq; adds r2, #0x7e; cmp r3, r2; beq; movw r4, #0x403; cmp r3, r4; ite eq`, hitting all four cases `0`, `0x403`, `0x409`, and `0x409 + 0x7e = 0x487`).

2. **Wide `8-KiB` (`2,048`-Slot) Genuine-`.text` Vtable & Direct Ops-Table Arenas (`0x20320000..0x20326000`) + `.bss` Callback Pointers:**
   - Populating `0x20320000`, `0x20322000`, and `0x20324000` with `2,048` entries of genuine `av-cam.bin` `.text` Thumb functions (`bx lr` @ `0x635c6bb7`, `movs r0, #0; bx lr` @ `0x635cccd3`, and `movs r0, #1; bx lr`) covers high-offset C++ vtables (`> +0x8c`) and direct C callback tables (`mode = 7, 8`), while including `avcam_ret0_cb` / `avcam_ret1_cb` in `.bss` scalar probes closes `.bss` function-pointer callers such as **`0x63b3eee8`** and **`0x63b3ef08`** (`blx r0` on `[0x643d14c0]` / `[0x643d182c]`).

3. **2D Multi-Index Argument Grids, Selective Single-`.bss` Zeroing, False `lit_halfwords` Bypass, and Guarded `ffz`/`schedule`:**
   - Multi-index `(i, j, k, 0)` and `(p0, i, j, k)` grids close 2D stack-copied `.rodata` lookup functions such as **`0x63b4274c`** (`40/40` insns, `5` conditional branches across `(0, 0, 0, 0)`, `(0, 3, 0, 0)` hitting `0xff00` with `r2 == 0`, and `(0, 3, 1, 0)` hitting `0xff00` with `r2 != 0`).
   - Bypassing false `lit_halfwords` membership for verified `push`-prologue `DECOMPILED` functions unlocks functions such as **`0x63b1d210`** (`14/14` insns across both `0x635dd458()` return branches), while adding `schedule` to `ALLOWED_KERNEL_EXTS_V2` and guarding `_find_first_zero_bit_le` (`nbits == 0` / page boundary) eliminates those kernel-trampoline faults.

## 4. Verification Summary & Scope Boundaries

- **Upgraded ledger (`docs/avcam-map/s4-band-upgrades-6.jsonl`):** **`89` `DECOMPILED -> SPEC_READY`** functions across `0x63aa3c16..0x63c3eac0` (`2,701` Thumb-2 instructions, `204` conditional branch sites, `365` clean AAPCS-preserving runs, `stub_hits == []`, `unhandled_ext_hits == []`, `0` overlap with `PR #856` and all prior `SPEC_READY` ledgers; `2` worker-mutation-sensitive candidates `0x63ace640` and `0x63be4f74` excluded under per-run `VT_WIDE_*` isolation).
- **Shard `9R` counters (`docs/avcam-map/shards/S9R_residue.json`):** `total: 56,782`, `unmapped: 4,071`, `located: 141`, `decompiled: 17,347 -> 17,258` (`-89`), `spec_ready: 35,223 -> 35,312` (`+89`).
- **What is NOT established:** Hardware peripheral semantics outside the 6-binary linked image set and the remaining `1,722` non-setting `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` remain open for subsequent slices.
