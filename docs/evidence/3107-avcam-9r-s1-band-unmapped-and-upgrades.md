# E3107: ILCE-6400 `av-cam.bin` Shard `9R` — Slot-1 VA Band (`0x635c6000..0x63760000`) 161 `UNMAPPED` Closure & 8 `SPEC_READY` Upgrades

- **Date:** 2026-11-30
- **Status:** Verified (`169` contracts in `S9R_residue.json` inside `[0x635c6000, 0x63760000)`: `150` byte-proven `LDR`/`VLDR [PC]` literal-pool constants `UNMAPPED -> LOCATED`, `3` `UNMAPPED -> SPEC_READY` + `8` `UNMAPPED -> DECOMPILED` in `docs/avcam-map/s1-band-functions-1.jsonl`, and `8` `DECOMPILED -> SPEC_READY` upgrades in `docs/avcam-map/s1-band-upgrades-1.jsonl`; overall maturity `94.98161503% -> 95.00663910%`)
- **Primary input:** ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`)
- **Linked kernel/RTOS inputs (7-binary `S1HarnessV13` VM):**
  - `liro.ko` (`SHA-256: 35d9edca1ef9e5c627798a9fa18c2734ae784b445fa5e9e919d2b0d4c6de1fd4`)
  - `osal_uipc.ko` (`SHA-256: 7f2ab9aa76810d4db75b80d8a93f94466fa301d2d93e7a485f678926d4fb493d`)
  - `dmm.ko` (`SHA-256: 3da1b55264f6db6b1e58d2e2b65a53df0bfcf36e6187710018a0882ebae1d3a8`)
  - `utimer.ko` (`SHA-256: 590f8e1a666f981430633245f81533f83276b984905b818c2072687e917e644b`)
  - `Merlot_driver.ko` (`SHA-256: 6538d2b05a0b31d81c1d226e0c7f571ff5b0b6e49e587495763ff5c6c0f452d6`)
  - `backup.ko` (`SHA-256: 12b1130e1925c86b3557a8321c97b385a3a588a5cbcf8105742c39d55966a17c`)
- **Verification module:** `tests/test_avcam_s9r_s1_band_unmapped_and_upgrades.py`

## 1. Commands & Policy

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s1_band_unmapped_and_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard tests.test_avcam_linked_v3_specs tests.test_avcam_linked_v4_specs -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Execution policy: 100% original ARM/Thumb-2 instruction execution in `S1HarnessV13` (`LinkedHarnessV9` extended with the `0x70000000..0x7fffffff` uncached MMIO mirror aperture, boot-time `std::locale::_S_initialize_once()` `0x63aa2cec` initialization, dirty-page `.data`/`.bss` rollback after every run, and separation of unmapped-memory aborts from step-cap timeouts) with zero synthesized callee returns (`stub_hits == []`).

## 2. Inventory & Complete Strict `UNMAPPED` Closure in `[0x635c6000, 0x63760000)`

In `avcam_map.sqlite`, Shard `9R` owns `10,451` Phase-0 function rows inside Slot 1's assigned VA band `[0x635c6000, 0x63760000)`. After excluding all prior JSONL function ledgers and any row whose `[va, va + max(size, 4))` extent overlaps an address cited in existing `docs/evidence/*.md` or `S1A..S2F.json` shards, exactly **`161` strict zero-evidence-overlap `UNMAPPED` rows** remained in `[0x635c6000, 0x63760000)`. This slice closes **`161 / 161` (`100.00%`)** of them:

1. **`150` Byte-Proven Thumb `LDR` / `VLDR [PC]` Literal-Pool Constants (`UNMAPPED -> LOCATED`):**
   - `144` rows are 4-byte-aligned pool words targeted directly by 16-bit `LDR Rt, [PC, #imm8*4]` (`0x4800..0x4fff`).
   - `4` rows (`0x63661da8 <- 0x6366199c`, `0x63675678 <- 0x63675228`, `0x63716130 <- 0x63715ff6`, `0x63748e64 <- 0x6374888c`) are 4-byte-aligned pool words targeted by 32-bit `LDR.W Rt, [PC, ±#imm12]` (`0xf8df`/`0xf85f`).
   - `2` rows (`0x635c846c` and `0x635c850c`, each storing `0x3ff9b573` whose upper halfword `0xb573` matched Phase-0's `PUSH {r0, r1, r4, r5, r6, lr}` pattern) are the upper 32-bit IEEE-754 words of 8-byte `double` constants loaded by `VLDR Dd, [PC, ±#imm8*4]` at `0x635c8350 -> 0x635c8468..0x635c846f` and `0x635c84d2 -> 0x635c8508..0x635c850f`.
   - Every `(pool_va, kind, referencing_insn_va)` tuple is embedded and byte-verified in `S1_LITERAL_POOLS` inside `tests/test_avcam_s9r_s1_band_unmapped_and_upgrades.py`.
2. **`11` Genuine Thumb-2 Functions (`docs/avcam-map/s1-band-functions-1.jsonl`):**
   - **`3` `UNMAPPED -> SPEC_READY` (`47 / 47` instructions covered `100%`, `stub_hits == []`):**
     - `0x636b473a` (6-byte PIC pre-prologue `0x636b4734`, `11 / 11` instructions): 3-level C++ inheritance destructor storing Derived vtable `*(GOT + 0x83e0) + 8` into `[r0]`, chaining `0x636b1bf0 -> 0x636b08c4`, and returning `this`.
     - `0x636c694e` (6-byte PIC pre-prologue `0x636c6948`, `11 / 11` instructions): C++ derived destructor storing vtable `*(GOT + 0x46f0) + 8` into `[r0]`, chaining `0x636c6858`, and returning `this`.
     - `0x6375e3b6` (6-byte shrink-wrapped pre-prologue `0x6375e3b0`, `25 / 25` instructions, `4 / 4` conditional-branch arms covered): mode selector dispatching `r1 in {1, 2, 3, default}` across `0x63ccf506`, `0x63c01d7c` + `0x6375df9c`, and `0x6375e2fc`.
   - **`8` `UNMAPPED -> DECOMPILED` (`530` local instructions decoded with frame/field/callee contracts):** `0x63633a94` (pre-prologue `0x63633a90`, `41` insns), `0x636650aa` (`323` insns), `0x636846e6` (`20` insns), `0x636dc7fa` (`15` insns), `0x636dd6ba` (`29` insns), `0x63700c4a` (`8` insns), `0x63700cbe` (`8` insns), and `0x63723e06` (`86` insns).

## 3. `DECOMPILED -> SPEC_READY` Upgrades (`docs/avcam-map/s1-band-upgrades-1.jsonl`)

`8` prior `DECOMPILED` functions in `[0x635c6000, 0x63760000)` achieved `100%` local instruction and conditional-branch coverage (`409 / 409` instructions across `50` clean runs, `stub_hits == []`) and cold-verified in reverse order on a fresh `S1HarnessV13` instance:

- `0x635eea44` (pre-prologue `0x635eea40`, `22 / 22` insns, `8` clean runs)
- `0x635fb536` (pre-prologue `0x635fb534`, `29 / 29` insns, `8` clean runs)
- `0x63613456` (pre-prologue `0x63613454`, `17 / 17` insns, `6` clean runs)
- `0x63615dfc` (pre-prologue `0x63615df8`, `54 / 54` insns, `8` clean runs)
- `0x6362b838` (`40 / 40` insns, `2` clean runs)
- `0x6362b8a4` (`42 / 42` insns, `2` clean runs)
- `0x6362e31c` (`84 / 84` insns, `8` clean runs)
- `0x6362e68c` (`121 / 121` insns, `8` clean runs)

## 4. Shard `9R` Accounting & Boundaries

- `S9R_residue.json` `functions`: `unmapped: 1,465 -> 1,304` (`-161`), `located: 141 -> 291` (`+150`), `decompiled: 15,360 -> 15,360` (`+8 - 8`), `spec_ready: 39,816 -> 39,827` (`+3 + 8`), preserving `total == 56,782`.
- **Assumptions & what is NOT established:**
  - The `150` literal-pool words are graded `LOCATED` (exact PC-relative load instruction and constant word proven in `av-cam.bin`); they are embedded data rather than callable functions.
  - Hardware peripheral register semantics at `0x70000000+` uncached MMIO addresses are not claimed by function-level `S9R` replays.
  - Remaining cited `UNMAPPED` entries and the remaining `3,267` `DECOMPILED` functions in `[0x635c6000, 0x63760000)` remain open for subsequent `E3108+` concolic upgrade slices.
