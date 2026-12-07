# E7043: Linked Unicorn Function Scale Engine v9 — Dual-Pool `8`-Slab Allocator, `std::locale::classic()`, `8-KiB` Itanium RTTI Vtables, Pure `pImpl` & Uncredited `UNMAPPED` Closure (`247` Contracts)

- **Date:** 2026-11-30
- **Status:** Verified offline (`6`-binary linked Unicorn 2.1.4 replay, `stub_hits == []`, `unhandled_ext_hits == []`, `0` verification diffs across all `247` rows in reverse-order worker replay)
- **Inputs & SHA-256:**
  - `av-cam.bin` (Sony ILCE-6400 Ver. 2.00 updater `00016147`, `0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, ORIL v4 base `0x635c6000`): `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
  - Paired kernel modules (`0700_part_image/dev/nflasha15_unpacked/kmod/`): `osal_uipc.ko`, `osal_utm.ko`, `liro.ko`, `backup.ko`, `dmm.ko` + `CX62600_UC2.bin`
  - Phase-0 SQLite index: `artifacts/analysis/avcam-map/avcam_map.sqlite`
- **Tools & Verification Commands:**
  - `python -m tools.research.avcam_linked_v9_specs build <firmware.tar_unpacked> <avcam_map.sqlite> --jobs 12`
  - `python -m tools.research.avcam_linked_v9_specs verify <firmware.tar_unpacked> <avcam_map.sqlite> docs/avcam-map/linked-v9-*.jsonl --prior "docs/avcam-map/*decompiled-functions*.jsonl" --already-upgraded ... --jobs 12`
  - `python -m unittest tests.test_avcam_linked_v9_specs -v`

## 1. Architecture of `tools/research/avcam_linked_v9_specs.py`

Building on `E7042` (`LinkedHarnessV8`) and extending the runtime subsystem initializers demonstrated on Slot 4's `[0x63aa0000, 0x63c40000)` band (`E6016`–`E6018`) across the remaining `6.5 MiB` of Shard `9R` (`0x635c6000..0x63aa0000` and `0x63c40000..0x63dd6000`), `LinkedHarnessV9` integrates six verified firmware mechanisms:

1. **Boot-time `std::locale::classic()` (`0x63aa205c`) + `std::ios_base` layout seeding:** Executes genuine `0x63aa205c()` once at VM initialization into `rw_snap` (`stub_hits == []`) and tests `std::ios_base` precision/width/flags (`_M_precision = 6, _M_width = 0, _M_flags = 2`) profiles.
2. **Dual-Pool `8`-slab ref-counted smart-pointer heap (`0x63bcacec` @ `0x644071a8`):** Snapshots singleton `0x644071a8` before (`pool_desc_s0`, OOM returning `0`) and after (`pool_desc_s1` + `192 KiB` arena @ `0x20800000`) genuine `0x63bcacec(0x644071a8, 0x20800000, 0x80000)`, automatically contrasting `pl_on = False` vs `pl_on = True` whenever `0x63bcace0..0x63bcae40` executes.
3. **Wide `8-KiB` (`2,048`-slot) Itanium C++ ABI negative-offset RTTI vtables & mandatory `vt = None` pure `pImpl` override:** Populates `VT_ITA_BX = 0x20320100`, `VT_ITA_RET0 = 0x20322100`, and `VT_ITA_RET1 = 0x20324100` with `[-12..0] = (0, 0, TINFO_OBJ)` (`__dynamic_cast`-safe) and `1,984+` genuine `.text` Thumb function pointers (`0x63cd3031`, `0x63cd3033`, `0x635cccd3`), always testing `vt = None` (`[p0] = lvl1`) alongside `own_vptr` so non-polymorphic `pImpl` structs are never trapped behind heuristic TU `.rodata` vptrs.
4. **Writable `.ko` `.data`/`.bss` & `TPIDRURO` / `backup.ko` preset probing + `schedule` allowlist:** Admits ELF `.data`/`.bss` sections of `osal_uipc.ko`, `osal_utm.ko`, `liro.ko`, `backup.ko`, and `dmm.ko` plus `0x00220000..0x00260000` (`TPIDRURO`) and `0x00680000..0x006a0000` (`backup.ko` preset RAM) into `UC_HOOK_MEM_READ` probing, and routes `.ko` `BL schedule` calls to `0xFFFF0800`.
5. **Pairwise immediate sums `(imm_a + imm_b) & 0xFFFFFFFF`, 2D multi-index grids `(i, j, 0/1, 0)` / `(p0, i, j, 0)`, `u16_ones` / `bytes1` leaf templates, and selective single-`.bss` zeroing.**
6. **Strict function-crediting citation filter (`strict_s9r_function_cited_addresses`):** Restricts prose-citation exclusion to commits and evidence records that actually modified `S9R_residue.json` `functions` counters (plus `E0778`, `E2155`, `E2362`, `E6011`), unblocking `UNMAPPED` Shard `9R` functions whose addresses were mentioned only in `"functions untouched"` Tag/MMIO records (`E1932`, `E2860`, `E2865`, `E3011`–`E3013`, `E7016`, `E7033`, `E7037`, `E7041`).

## 2. Verification Receipt (`docs/avcam-map/linked-v9-*.jsonl`)

| Ledger | Transition | Count | VA Span | Local Insns | Visited Insns | Clean Runs |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| `linked-v9-upgrades-1.jsonl` | `DECOMPILED -> SPEC_READY` | `169` | `0x635ca080..0x63dc6ee4` | `4,415` | `4,415` (`100%`) | `801` |
| `linked-v9-functions-1.jsonl` | `UNMAPPED -> SPEC_READY` | `17` | `0x635dd7e0..0x638ed940` | `443` | `443` (`100%`) | `66` |
| `linked-v9-decompiled-functions-1.jsonl` | `UNMAPPED -> DECOMPILED` | `61` | `0x635d8408..0x63dbec14` | `8,499` | `687` | `52` |
| **Combined `v9`** | — | **`247`** | `0x635ca080..0x63dc6ee4` | **`13,357`** | **`5,545`** | **`919`** |

Reverse-order worker verification (`verify --jobs 12`): `verified 247 v9 contracts (0 diffs)` (`0` overlap with `[0x63aa0000, 0x63c40000)` and all prior function/upgrade ledgers).

## 3. Maturity Delta & Scope Boundaries

- **Shard `S9R_residue.json` functions (stacked on `#880`):** `unmapped` `1,612 -> 1,534` (`-78`), `located = 141`, `decompiled` `15,463 -> 15,355` (`-169 + 61 = -108`), `spec_ready` `39,566 -> 39,752` (`+169 + 17 = +186`; `total = 56,782`).
- **Overall `av-cam.bin` maturity (stacked on `#880`):** `93.93101099% -> 93.99354539%` (`functions`: `86.0401% -> 86.2485%`).
- **Boundaries & What Is Not Established:**
  - Uncalled `prologue-cfg` functions are capped at `DECOMPILED`, and indirect-switch functions (`DECOMPILED_SWITCH_CFG`) record structural frame/field/callee decodes without synthetic jump-table targets.
