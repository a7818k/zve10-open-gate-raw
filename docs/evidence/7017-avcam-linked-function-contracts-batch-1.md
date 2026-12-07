# E7017: 4-binary linked Unicorn Function Scale Engine and batch 1 (`linked-functions-1.jsonl`, 1,500 shard-9R contracts)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 4-binary linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Linked kernel modules and backup preset (extracted from the same Ver. 2.00 `firmware.tar`):**
  - `osal_uipc.ko` (`0x00100000`) — SHA-256: `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567`
  - `liro.ko` (`0x00120000`) — SHA-256: `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7`
  - `backup.ko` (`0x00160000`) — SHA-256: `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6`
  - `CX62600_UC2.bin` (`DEFAULT_PRESET_REL`, verified against `DEFAULT_PRESET_SHA256`)
- **Phase-0 index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions)
- **Tools and tests added:**
  - `tools/research/avcam_linked_specs.py` (`scan`, `select`, `verify`, `check_ledger`)
  - `tests/test_avcam_linked_specs.py`
  - `docs/avcam-map/linked-functions-1.jsonl` (`808,067` bytes, SHA-256: `07a1203083d61ec32fccd05485e9c707ba62299805a90447ff62867d62802771`)
- **Runtime:** Python `3.14.6`, Capstone `5.0.7`, Unicorn `2.1.4`, `pyelftools`

## 2. Linked Execution Contract and Determinism Guards

Pure symbolic path enumeration (`tools/research/thumb_dag_contract.py`, `E7001`/`E7010`/`E7015`) deliberately stops at functions that call RTOS/UIPC/backup service slots (`0x635c60d8 + 4*i`), read initialized C++ singletons populated by `.init_array`, or invoke `backup.ko` property accessors. `tools/research/avcam_linked_specs.py` builds a stateless, reproducible 4-binary Unicorn harness (`LinkedHarness`) that:

1. Maps `av-cam.bin` `.text` (`0x635c6000..0x63dd6000`) `UC_PROT_READ | UC_PROT_EXEC` and maps all data, `.rodata`, `.bss` (`0x63dd6000..0x64a00000`), module RAM/preset (`0x00200000..0x00890000`), scratch (`0x20000000..0x20080000`), and MMIO (`0xf0000000..0xf9000000`) **`UC_PROT_READ | UC_PROT_WRITE` (non-executable)** so any indirect call or jump into non-code traps immediately with `UC_ERR_FETCH_PROT`.
2. Relocates `osal_uipc.ko`, `liro.ko`, and `backup.ko`, wires the ORIL service table at `0x635c60d8` from `liro.ko`'s `.rel.init.data`, restores the `.data` LMA image (`0x645acf00 -> 0x644d3380`), and executes `k_uipc_init`, `Data_init(preset_va)`, `0x635dcb22` (`kernel_cfg` RTOS object creation), and 630 `.init_array` C++ global constructors (`0x63dca700`).
3. Restores all writable module sections (`0x00100000..0x00200000`), low RAM/stack/UIPC/kmalloc/preset (`0x00200000..0x00890000`), `av-cam.bin` `.data`/`.bss` (`0x63dd6000..0x64a00000`), `priv` (`0x20000000..0x20080000`), dirty 4 KiB MMIO pages tracked via `UC_HOOK_MEM_WRITE`, and `CPSR`/`FPSCR` before every profile run, making function verification completely stateless and chunk-order independent.
4. Accepts a function as `SPEC_READY` only when:
   - `WitnessBook` (`E7010`/`E7015`) proves a genuine caller/table entry witness (`entry_va` and `va` strictly disjoint from all prior `setting-functions.jsonl`, `leaf-functions.jsonl`, `dag-functions-*.jsonl`, and `linked-functions-*.jsonl` rows and all `0x63xxxxxx` VAs cited in `docs/avcam-map/shards/` and `docs/evidence/`);
   - `decode_local_cfg` confirms a clean bounded Thumb-2 body (`1..240` instructions, no `SVC`/`UDF`, no `TBB`/`TBH`);
   - at least `2` distinct input profiles complete cleanly at `PC == ret_base` with `SP` and `r4..r11` restored, **`stub_hits == []`** across all 209 ORIL service-table slots, and **`unhandled_ext_hits == []`** against the explicit Linux kernel primitive allowlist;
   - **100% of `local_pcs`** execute (`clean_visited == local_pcs`) and **both taken and fallthrough edges** of every local conditional branch execute across the clean runs.

## 3. Scan, Selection, and Verification Commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_specs scan `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  --out C:\temp\linked-scan-s5 `
  --cited-rev HEAD `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl `
  --jobs 12 `
  --shard 9R

.\venv\Scripts\python.exe -m tools.research.avcam_linked_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-functions-1.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl `
  --jobs 12
```

## 4. Measured Results

- **Full `9R` scan (`40,730` uncited rows examined):**
  - **`4,585` `proven`** (`SPEC_READY` under all 4-binary linked Unicorn gates; `linked_scan.json` SHA-256 `1740180ac8c29394a0023ee712ba6f015298dfb3bd69fc342f1ba362377b11c4`)
  - `21,454` `incomplete-coverage-or-stub`
  - `11,093` `no-entry-witness`
  - `2,795` `already-cited`
  - `803` `cfg-rejected`
- **Batch 1 (`docs/avcam-map/linked-functions-1.jsonl`):**
  - **`1,500` shard-`9R` functions** promoted `UNMAPPED -> SPEC_READY` (`0x635cb1b8 .. 0x63dc9744`)
  - Local body instructions covered: **`29,988`** (`100%` local instruction coverage across **`3,444`** clean profile executions)
  - Conditional-branch histogram: `0: 1,048`, `1: 349`, `2: 69`, `3: 18`, `4: 5`, `5: 6`, `6: 2`, `7: 2`, `10: 1` (`100%` both branch outcomes exercised)
  - Entry-witness breakdown: `949` `indexed-bl`, `194` `pointer-table`, `177` `pre-prologue-bl`, `134` `data-pointer`, `46` `switch-or-vfp-caller-bl`
  - Fresh re-verification: `verified 1500 linked ledger rows: {'9R': 1500}` (`0` receipt/profile/return diffs)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `43,869 -> 42,369` (`-1,500`)
  - `located`: `141`
  - `decompiled`: `491`
  - `spec_ready`: `12,281 -> 13,781` (`+1,500`)
  - `total`: `56,782`

## 5. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Kernel primitives (`__kmalloc`, `__memzero`, `memcpy`, `memset`, `__copy_to_user`, `__copy_from_user`, `wake_up_process`, etc.) are serviced by deterministic allowlisted handlers on `.ko` external imports; any unlinked ORIL service-table slot (`stub_hits != []`) or non-allowlisted kernel import (`unhandled_ext_hits != []`) rejects the candidate. No hardware peripheral timing or multi-core interrupt interleaving is claimed.
- **Next steps:** Ship the remaining `3,085` already-proven `9R` functions from `linked_scan.json` in `linked-functions-2.jsonl` and `linked-functions-3.jsonl`, then extend `avcam_linked_specs.py` with vtable-rooted `this` templates and `adrs_conv` physical-address translation for the `21,454` `incomplete-coverage-or-stub` candidates.
