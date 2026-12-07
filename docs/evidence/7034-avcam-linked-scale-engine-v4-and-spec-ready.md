# E7034: Linked Unicorn Function Scale Engine v4 (`TPIDRURO`, relocated `.data` C++ vtables, guided probing) and `1,730` `SPEC_READY` promotions (`639 UNMAPPED -> SPEC_READY`, `1,091 DECOMPILED -> SPEC_READY`)

- **Date:** 2026-11-30
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Tools, tests, and ledgers added:**
  - `tools/research/avcam_linked_v4_specs.py`
  - `tests/test_avcam_linked_v4_specs.py`
  - `docs/avcam-map/linked-v4-functions-1.jsonl` (`431,334` bytes, SHA-256: `01a113ecb81674fd6d11e08c8f5b5873607dedb03b48a4f7ae1b00a5303aed67`)
  - `docs/avcam-map/linked-v4-upgrades-1.jsonl` (`833,848` bytes, SHA-256: `5924dc44246b00b6ec5e6a14c53f6beb68db6919a6d4c24d0758a243796e5762`)

## 2. Scale Engine v4 Architecture

Profiling the `7,287` `no-clean-runs-or-stub` candidates and `11,621` partial-branch `DECOMPILED` functions from `E7027`/`E7031` identified three runtime and structural invariants implemented in `tools/research/avcam_linked_v4_specs.py`:

1. **Linux/RTOS thread-context parity (`TPIDRURO` + `addr_limit`):** Setting `UC_ARM_REG_C13_C0_3 = threads` (`0x00200000`) and `thread_info->addr_limit = 0x70000000` (`[threads + 8]`) alongside `[tasks + 8] = threads` lets `current_thread_info()`, `signal_pending(current)`, and user-access range checks in `osal_uipc.ko`, `liro.ko`, and `dmm.ko` execute unmodified without `0x00000000` dereferences.
2. **Relocated `-fPIC` `.data` C++ vtables:** Translates `av-cam.bin` `.data` LMA vtable addresses (`0x645acf00..0x6467bd64`) by `-0xd9b80` to their runtime VMA (`0x644d3380..0x645a21e4`) across both `pointer-table` and `indirect-table` witnesses.
3. **Dual-purpose low pointer/index scratch + dynamic `UC_HOOK_MEM_READ` probing:** Maps `0x00010000..0x000f0000` (keeping `0x0..0xffff` unmapped to catch real `NULL` dereferences), `0x20000000..0x21000000`, `.bss` `0x64a00000..0x65000000`, `kemco.txt` DRAM pools `0x80000000..0x86000000` & `0xa0000000..0xa2000000`, and SRAM `0xfe000000..0xff000000` (all non-executable and dirty-page tracked) so sub-fields at `0x00014000` work simultaneously as valid pointers and bounded array indices (`0x20010000 + idx * stride`), while seeding observed `NULL` `.bss` singletons and sweeping observed scalar RAM/MMIO/struct reads.

## 3. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v4_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v4-functions-1.jsonl `
  docs/avcam-map/linked-v4-upgrades-1.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl docs/avcam-map/linked-v3-functions-*.jsonl docs/avcam-map/linked-v3-decompiled-functions-*.jsonl `
  --jobs 12
```

## 4. Measured Results

- **Full `9R` v4 scan (`24,192` rows examined; `linked_v4_scan.json` SHA-256 `fe94224532fb45c6d7264b0e40a8ee1ad517ed78adab591032bda02f11e683ff`):**
  - **`641` `proven`** (`UNMAPPED -> SPEC_READY`)
  - **`1,098` `upgraded`** (`DECOMPILED -> SPEC_READY` across prior partial-branch ledgers)
  - **`6,811` `decompiled`** (`UNMAPPED -> DECOMPILED` with complete local CFG, stack-frame, field-access, and direct-callee decode)
- **Shipped `SPEC_READY` ledgers (`1,730` total rows verified with `0` diffs):**
  - `docs/avcam-map/linked-v4-functions-1.jsonl`: **`639` `UNMAPPED -> SPEC_READY`** (`25,480` local instructions covered `100%`)
  - `docs/avcam-map/linked-v4-upgrades-1.jsonl`: **`1,091` `DECOMPILED -> SPEC_READY`** (`39,257` local instructions covered `100%`)
  - Fresh re-verification: `verified 1730 linked_v4 ledger rows: {('9R', 'DECOMPILED', 'SPEC_READY'): 1091, ('9R', 'UNMAPPED', 'SPEC_READY'): 639}`
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `11,778 -> 11,139` (`-639`)
  - `located`: `141`
  - `decompiled`: `12,112 -> 11,021` (`-1,091`)
  - `spec_ready`: `32,751 -> 34,481` (`+1,730`)
  - `total`: `56,782`

## 5. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** All data, scratch, `.rodata`, `.bss`, DRAM pools, SRAM, and MMIO regions remain strictly non-executable (`UC_PROT_READ | UC_PROT_WRITE`), with `stub_hits == []` and `unhandled_ext_hits == []` enforced on every `SPEC_READY` promotion and upgrade.
- **Next steps:** Ship the `6,811` `UNMAPPED -> DECOMPILED` contracts from `linked_v4_scan.json` across `linked-v4-decompiled-1..3.jsonl` (`+2.11%` overall maturity -> **> 90.9% overall maturity**).
