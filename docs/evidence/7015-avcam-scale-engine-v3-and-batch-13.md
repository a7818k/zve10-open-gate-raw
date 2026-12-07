# E7015 - Call-DAG Scale Engine v3 (ARM `BLX #imm` execution & switch/VFP caller `BL` witnesses) and batch 13 (`490` shard-9R functions)

- **ID:** E7015
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive Thumb-2 + ARM32 symbolic call-DAG path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E7001](7001-avcam-call-dag-function-contracts-batch-1.md), [E7010](7010-avcam-scale-engine-v2-and-batch-8.md), [E7014](7014-avcam-call-dag-function-contracts-batch-12.md).

## Method upgrades (`Scale Engine v3`)

1. **Interworking ARM-mode `BLX #imm` execution (`thumb_dag_contract.py`):** Extends `_DagDeriver` and `_DagState` with exact ARM32 decoding (`CS_MODE_ARM`, bit-20 `S`-flag verification, ARM rotated-immediate shifter carry per ARM DDI 0406C A5.2.4, ARM 2-operand barrel-shift normalization, and AAPCS 4-byte `SP` alignment folding on `and`/`tst #1|#3`), enabling Thumb functions that invoke packaged ARM routines via `blx #imm` (such as `0x63ab877c` `memset` and `0x63ab8098` `memcpy`, including both aligned `ldm`/`stm` and unaligned byte-shift loops) to execute their exact original ARM bytes in Unicorn with zero stubs.
2. **Switch/VFP caller `BL` & `.text` literal-pool entry witnesses (`WitnessBook` in `avcam_dag_specs.py`):** Adds `_permissive_calls_of` so callers containing `TBB`/`TBH` jump tables, VFP/barrier instructions, or pre-prologues still confirm genuine `BL` call sites (`switch-or-vfp-caller-bl`) and PC-relative `.text` literal-pool function pointers (`code-literal-pointer`), while preserving v1/v2 resolution priority first so all `10,673` existing rows in `dag-functions-1..12.jsonl` remain byte-identical.

## Batch 13 selection & verification

Across the 624 Scale Engine v3 candidates (`dag-scan-v3b-s5/dag_scan.json`, SHA-256 `d2992cfa053cf28a1e4290c7db08aef15484bebc284650234aca47987c90ec4b`: **624 / 624** proven, **0** replay mismatches), [`docs/avcam-map/dag-functions-13.jsonl`](../avcam-map/dag-functions-13.jsonl) (`1,564,627` B) records all **490** clean (`<= 10,000`-char) uncited shard-`9R` contracts (`0x635fbe38..0x63dc518c`, call depths `0..6`):

- **Entry witnesses:** `229 switch-or-vfp-caller-bl, 124 indexed-bl, 46 pointer-table, 44 pre-prologue-bl, 39 data-pointer, 8 code-literal-pointer`
- **ARM `BLX #imm` callees exercised in Unicorn:** `117` functions
- **Scale:** `2,785` paths across `40,498` instructions; `66,473` Unicorn inputs and `3,135,727` memory accesses compared (`0` differences).

## Reproduction

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_dag_specs -v
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-13.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl docs\avcam-map\dag-functions-4.jsonl `
  docs\avcam-map\dag-functions-5.jsonl docs\avcam-map\dag-functions-6.jsonl `
  docs\avcam-map\dag-functions-7.jsonl docs\avcam-map\dag-functions-8.jsonl `
  docs\avcam-map\dag-functions-9.jsonl docs\avcam-map\dag-functions-10.jsonl `
  docs\avcam-map\dag-functions-11.jsonl docs\avcam-map\dag-functions-12.jsonl `
  --jobs 12
```

Overall `av-cam.bin` maturity advances from **`65.46647248%` -> `65.71929224%`** (`functions`: `21.0797% -> 21.9225%`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets remain open.
