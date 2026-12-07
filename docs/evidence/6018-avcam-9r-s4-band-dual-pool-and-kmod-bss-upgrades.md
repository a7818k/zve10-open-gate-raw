# E6018 â€” Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) Dual-Pool `8`-Slab Ref-Counted Allocator (`0x63bcacec`), Writable Kernel-Module `.data`/`.bss` & Preset Probing, and Itanium RTTI Vtables (`58` `DECOMPILED -> SPEC_READY`)

- **Date:** 2026-11-30
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`9R`, Session Slot 4 VA band `0x63aa0000..0x63c40000`)
- **Prior evidence:** `E6017`, `E6016`, `E6015`, `E6014`, `E6013`, `E6012`, `E7034`

## 1. Inputs & Tool Identities

| Artifact | Path (local unpacked) | Size (B) | SHA-256 / Identity |
| --- | --- | ---: | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (ORIL v4 base `0x635c6000`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `124,028` | Linked @ `0x00100000` (`.data`/`.bss`: `0x00106714..0x001087ac`) |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `35,632` | Linked @ `0x00120000` (`.data`/`.bss`: `0x00122b04..0x00124e60`) |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `73,860` | Linked @ `0x00150000` (`.data`/`.bss`: `0x0015ad44..0x0015de2c`, preset RAM `0x00680000+`) |
| `lib{ctl,common,ppr}.a.so` | `0800_appli/lib/*.a.so` | â€” | Linked user/kernel helper archives |
| Ledger | `docs/avcam-map/s4-band-upgrades-7.jsonl` | `106,527` | `58` cold-verified `DECOMPILED -> SPEC_READY` records (`0` overlap with `PR #856`) |
| Verifier | `tests/test_avcam_s9r_s4_band_dual_pool_v10_upgrades.py` | â€” | Unicorn `2.1.x` + Capstone `5.x` (`ARM:LE:32:v7` Thumb-2) |

## 2. Commands Executed

```powershell
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x63bcacec
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x63bcb644
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_dual_pool_v10_upgrades -v
$env:AVCAM_BIN="__missing__"; .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_dual_pool_v10_upgrades -v; Remove-Item Env:\AVCAM_BIN
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.render_research_status --write
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Root-Cause Findings & Architectural Unlocks

1. **Dual-Pool `8`-Slab Ref-Counted Smart-Pointer Heap (`0x63bcace0` / `0x63bcacec` / `0x63bcad50` / `0x63bcae0c`):**
   - Across the `0x63bc0000..0x63c00000` C++ event/smart-pointer subsystem, `0x63bcace0` returns singleton `0x644071a8`, whose `8` power-of-two slab classes (`8 Ã— 0x14` B descriptors at `0x644071b8..0x64407258`) are unbacked prior to `Pool::init(0x644071a8, backing_va, backing_sz)` (`0x63bcacec`), causing `0x63bcad50` (`Pool::alloc`) to return `0` (`NULL`) unconditionally in `E6012`â€“`E6017`.
   - Calling `0x63bcacec(0x644071a8, 0x20800000, 0x80000)` at VM boot carves `0x30000` (`192 KiB`) across all `8` slab classes, zeroes refcount halfwords via `0x63dc0656`, and returns `1` (`stub_hits == []`). Toggling between `pl == 1` (`162` winning runs: real ref-counted allocations at `0x20800000+` tracked by `0x63bcadcc` / `0x63bcae0c` / `0x63dc069e`) and `pl == 0` (`55` winning runs: pre-init `0` OOM) unlocks smart-pointer and event factories such as **`0x63bcb644`** (`22/22` insns across `pl1_ibx_m4`, `pl0_ibx_m4`, and selective `.bss` zeroing `bss_sk0_pl1`).

2. **Writable Kernel-Module `.data`/`.bss` & `TPIDRURO` / `backup.ko` Preset Probing:**
   - ORIL thunks `0x635dd1f0` (`slot +0x158` -> `utimer.ko` `0x00127414`), `0x635dd27c` (`slot +0x16c` -> `utimer.ko` `0x001216e4`), and `0x635dd5a8` (`slot +0x298` -> `backup.ko` `0x00160ec8`) read module `.data`/`.bss` sections (`0x00106714..0x001087ac`, `0x00122b04..0x00124e60`, `0x0015ad44..0x0015de2c`), `TPIDRURO` thread-local slots (`0x00220000+`), and `backup.ko` preset tables (`0x00680000+`), all of which lay outside `E6012`â€“`E6017`'s `UC_HOOK_MEM_READ` windows.
   - Admitting ELF `SHF_WRITE & !SHF_EXECINSTR` `.data`/`.bss` sections plus `0x00220000..0x00300000` / `0x00400000..0x00890000` (restored per run and per function) unlocks callers such as **`0x63c0cae0`** (`12/12` insns across `0x635dd5a8` preset byte `0x00680011 == 0` vs `!= 0`).

3. **Itanium C++ ABI Negative-Offset RTTI Vtable Prefixes (`VT_ITA_BX = 0x20320100`, `VT_ITA_RET0 = 0x20322100`, `VT_ITA_RET1 = 0x20324100`) & `std::ios_base` Mode:**
   - Places `(vbase_offset = 0, offset_to_top = 0, type_info = 0x20326000)` at `[vptr - 12 .. vptr]` and sets `_M_precision = 6, _M_width = 0, _M_flags = 2` on `mode = 9` `std::ios_base` objects so `__dynamic_cast` (`0x63ab3344`) and facet consumers avoid negative-vtable faults and oversized padding `alloca`s.

## 4. Verification Summary & Scope Boundaries

- **Upgraded ledger (`docs/avcam-map/s4-band-upgrades-7.jsonl`):** **`58` `DECOMPILED -> SPEC_READY`** functions across `0x63ad5b70..0x63c33fa2` (`2,079` Thumb-2 instructions, `110` conditional branch sites, `217` clean AAPCS-preserving runs, `stub_hits == []`, `unhandled_ext_hits == []`, `0` overlap with `PR #856` and all prior `SPEC_READY` ledgers).
- **Shard `9R` counters (`docs/avcam-map/shards/S9R_residue.json`):** `total: 56,782`, `unmapped: 4,071`, `located: 141`, `decompiled: 17,258 -> 17,200` (`-58`), `spec_ready: 35,312 -> 35,370` (`+58`).
- **What is NOT established:** Hardware peripheral semantics outside the 6-binary linked image set and the remaining `1,659` non-setting `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` remain open for subsequent slices.
