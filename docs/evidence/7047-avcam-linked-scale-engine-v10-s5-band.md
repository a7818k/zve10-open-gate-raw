# E7047: Linked Unicorn Function Scale Engine v10 — Slot-5 Band (`0x63c40000..0x63dc7280`) `474` Contracts (`95.20% -> 95.30%`)

- **Date:** 2026-11-30
- **Status:** Verified offline (9-binary `LinkedHarnessV10` concolic Unicorn execution + cold reverse-order verification across `14` workers with `0` diffs)
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`SESSION_SLOT: 5` exclusive VA band `0x63c40000..0x63dc7280`, strictly below `.ARM.exidx` / `.rodata` boundary `0x63dc7280`; `tags` untouched)
- **Maturity Advancement:** `95.19819257% -> 95.29766973%` (`+0.09947716%` overall; `functions`: `86.5475% -> 86.8790%`; `S9R` `functions`: `unmapped: 1,465 -> 1,455`, `located: 141`, `decompiled: 15,360 -> 14,903`, `spec_ready: 39,816 -> 40,283`, `total == 56,782`)

## 1. Input & Tool Identities

| Artifact / Binary | Base / Path | SHA-256 / Provenance |
| --- | --- | --- |
| `av-cam.bin` | `0x635C6000` (ORIL v4) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (Sony ILCE-6400 Ver. 2.00 updater `00016147`) |
| Companion `.ko` & shared archives | `osal_uipc.ko`, `osal_utm.ko`, `liro.ko`, `backup.ko`, `dmm.ko`, `lib{ctl,common,ppr}.a.so` | Linked via `LinkedHarnessV9` / `LinkedHarnessV7` (`CX62600_UC2.bin` preset loaded) |
| Engine & Test Suite | `tools/research/avcam_linked_v10_specs.py`, `tests/test_avcam_linked_v10_specs.py` | Cleanroom unit + ledger disjointness tests + cold reverse-order parallel verifier |
| Tracked Ledgers | `docs/avcam-map/linked-v10-{upgrades-1,functions-1,decompiled-functions-1}.jsonl` | `464` `DECOMPILED -> SPEC_READY` + `3` `UNMAPPED -> SPEC_READY` + `7` `UNMAPPED -> DECOMPILED` (`474` total) |

## 2. Architectural Unlocks in `LinkedHarnessV10`

1. **Uncached MMIO aperture `0x70000000..0x80000000` (`arch_phys_to_noncache`)** mapped, dirty-page tracked, and probed via `UC_HOOK_MEM_READ` alongside `0xF0000000..0xFEFFFFFF`.
2. **Both Sony C++ ref-counted `Pool` singletons + `std::locale::_S_initialize_once` (`0x63aa2cec`):** Initializes `0x644071a8 @ 0x20800000` and `0x644089e8 @ 0x20880000` via genuine `0x63bcacec` with OOM toggle, and runs `0x63aa2cec` into `rw_snap`.
3. **Breadth-first `vtable` & callback-struct pass (`VT_ITA_NEG1`, `VT_ITA_DEREF4`, direct C callback structs):**
   - Evaluates fast profiles across all candidate vtables (`own_vptr`, `None`, `VT_ITA_BX`, `VT_ITA_RET0`, `VT_ITA_RET1`, `VT_ITA_NEG1` using genuine `.text` `0x6367439e` `mov.w r0, #-1; bx lr`, and `VT_ITA_DEREF4` using genuine `.text` `0x63c15e4a` `ldr r0, [r0, #4]; bx lr` -> writable `low_lvl1`) plus direct function-pointer struct layouts (`cont_mode` `4`/`5`) before deep sweeps so slow profiles never starve later vtable modes.
4. **`64-KiB` (`[-16 KiB .. +48 KiB)`) wide object extents, all-byte-nonzero `.bss` pointer `0x20041104`, two-hop `.bss` discovery, and C++ `[first, last)` iterator/container modes:**
   - Populates `p0..p3 + 0x4000..0xc000` (`wide48`), seeds `zero_bss` with `p3_nz = 0x20041104` (valid 4-byte-aligned struct pointer whose byte/halfword lanes are all nonzero), tests empty/1-element iterator ranges (`r0 == r1`, `r1 == r2`, `r2 == r1 + 4/8/16`) and `(low_lvl1, 1)` / `(1, low_lvl1)` small-count containers, registers async UIPC queues with valid `(q, cb, 16, 0)` capacity plus enqueued messages, and runs a **6-deep greedy concolic branch-flipping hill-climber** across `own_reads` and `r0..r3`.
5. **Literal-pool-exact (`LDR` / `LDR.W` / `VLDR`) & `TRUE_TEXT_END` (`0x63dc7280`) `UNMAPPED` guard:**
   - Excludes every halfword inside `LDR Rt, [PC]`, `LDR.W Rt, [PC]`, and `VLDR Sd/Dd, [PC]` literal pools and caps code scanning strictly below `0x63dc7280` (`.ARM.exidx` / `.rodata` boundary), while bypassing coincidental 16-bit `lit_halfwords` hash collisions up to `2,048` instructions and supporting witnessed `-2..-8` split pre-prologues.

## 3. Promoted Ledgers (`474` Cold-Verified Contracts in `[0x63c40000, 0x63dc7280)`)

- **`docs/avcam-map/linked-v10-upgrades-1.jsonl` (`464` `DECOMPILED -> SPEC_READY`):**
  - Range `0x63c57c8a..0x63dc537a`: `10,888 / 10,888` (`100.00%`) local Thumb-2 instructions and `575` satisfiable conditional-branch sites executed across `2,172` clean AAPCS-preserving runs (`stub_hits == []`, `unhandled_ext_hits == []`, `0` cold reverse-order diffs; `1` order-dependent candidate `0x63cf3392` excluded).
- **`docs/avcam-map/linked-v10-functions-1.jsonl` (`3` `UNMAPPED -> SPEC_READY`):**
  - `0x63caae66` (pointer-table slot `0x644f5f28`, `20 / 20` instructions), `0x63d3f350` (caller `0x638e473c` @ `0x638e48e8`, `18 / 18` instructions), and `0x63dbdee2` (data-pointer slot `0x645651c8`, `12 / 12` instructions): `50 / 50` instructions across `6` clean runs.
- **`docs/avcam-map/linked-v10-decompiled-functions-1.jsonl` (`7` `UNMAPPED -> DECOMPILED`):**
  - `0x63c48168`, `0x63cb3cd6` (slot `0x644f804c`), `0x63d04918` (slot `0x644fc3f8`), `0x63d07680`, `0x63d16fa4` (slot `0x645396c8`, `144` instructions), `0x63d27d0e` (caller `0x63d29dee`), and `0x63dac56c` (`6` `BL` call sites from `0x63b04c70`..): `267` decoded instructions, `11` conditional branches.

## 4. Verification Commands & Repeatable Results

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v10_specs verify <tar_root> <avcam_map.sqlite> docs/avcam-map/linked-v10-upgrades-1.jsonl docs/avcam-map/linked-v10-functions-1.jsonl docs/avcam-map/linked-v10-decompiled-functions-1.jsonl
.\venv\Scripts\python.exe -m unittest tests.test_avcam_linked_v3_specs tests.test_avcam_linked_v4_specs tests.test_avcam_linked_v5_specs tests.test_avcam_linked_v6_specs tests.test_avcam_linked_v7_specs tests.test_avcam_linked_v8_specs tests.test_avcam_linked_v9_specs tests.test_avcam_linked_v10_specs -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 5. Assumptions, Boundaries & What Is Not Established

- Scoped strictly to `SESSION_SLOT: 5`'s assigned Shard-`9R` VA band (`0x63c40000..0x63dc7280`), with zero overlap against in-flight PRs `#934`/`#940`/`#949` (`S1-band`), `#943` (`S3-band`), or `#932`/`#937`/`#941` (`S4-band`).
- `UNMAPPED -> DECOMPILED` functions (`7` rows, including `2` uncalled `prologue-cfg` functions `0x63c48168` and `0x63d07680`) remain graded `DECOMPILED` (`0.60`). No physical camera hardware or `/dev/mem` reads were exercised.
