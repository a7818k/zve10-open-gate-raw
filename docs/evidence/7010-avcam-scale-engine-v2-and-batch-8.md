# E7010 - Call-DAG Scale Engine v2 (`TBB`/`TBH` switches, pointer/vtable & pre-prologue entry witnesses) and batch 8 (`1,000` shard-9R functions)

- **ID:** E7010
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive symbolic call-DAG + switch-table path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, `tools.research.avcam_indirect`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E1882](1882-avcam-indirect-call-edges-and-missed-function-starts.md), [E1966](1966-avcam-leaf-function-contracts.md), [E7001](7001-avcam-call-dag-function-contracts-batch-1.md), [E7009](7009-avcam-call-dag-function-contracts-batch-7.md).

## Method upgrades (`Scale Engine v2`)

1. **Bounded Thumb-2 `TBB` / `TBH` switch tables (`thumb_dag_contract.py`):** When path constraints entail `ult(index, K)` (`1 <= K <= 32`) for `tbb [rn, rm]` or `tbh [rn, rm, lsl #1]` with a `.text` table base (`pc = insn + 4` or constant `rn`), `_explore_table_branch` records every reachable byte/halfword table slot in `contract.literals` (included in `literal_sha256` and mapped by `Replayer`) and enumerates all feasible switch arms in Unicorn without stubs.
2. **Verified ABI entry witnesses (`WitnessBook` in `avcam_dag_specs.py`):** Extends exact direct-`BL` entry checks with:
   - `.rodata`/`.data` 4-byte-aligned `(entry | 1)` Thumb function-pointer slots (`pointer-table` via `avcam_indirect.find_tables` and standalone `data-pointer` callback/vtable slots outside `.text`),
   - **GCC Thumb-2 pre-prologue-scheduled entries** (`entry_va = va - d`, `2 <= d <= 32`, even `d`, `entry_va > prev_indexed_va`), where Phase 0 indexed `push {..., lr}` at `va` while GCC scheduled `1..8` straight-line register/PIC setup instructions ahead of `push` at `entry_va`, `entry_va` is proven by a decoded `BL` (`pre-prologue-bl`) or `.rodata`/`.data` `(entry_va | 1)` pointer, `entry_va .. va` decodes contiguously with zero branches/calls/returns/`IT` blocks, and both symbolic derivation and Unicorn replay start at `entry_va | 1` (`check_ledger` enforces pairwise disjointness of both `va` and `entry_va` across all ledgers),
   - Uncited depth-`0` leaves outside `leaf-functions.jsonl` and `setting-functions.jsonl`, plus `DagLimits(max_instructions=512, max_steps=1280, max_events=320, max_call_depth=12, max_callees=24)`.

## Full-image scan & batch 8 selection

Scanning all `58,144` rows at `fa7efbe8` (`dag_scan.json` SHA-256 `3afcf72b942390424dd3c7518b5708e20f32f05b55aae0ab5bd190b82a7761a1`) proves **4,952** additional functions (`4,896` in shard `9R`, **0** replay mismatches: `3,435` `pre-prologue-bl`, `824` `pointer-table`, `378` `indexed-bl`, `315` `data-pointer`), on top of the `5,951` rows already recorded in `dag-functions-1..7.jsonl`.

[`docs/avcam-map/dag-functions-8.jsonl`](../avcam-map/dag-functions-8.jsonl) (`1,425,695` B) records the first **1,000** shard-`9R` contracts (`0x635e7832..0x63dca624`, call depths `0..5`: `542` `pre-prologue-bl`, `306` `pointer-table`, `76` `indexed-bl`, `76` `data-pointer`; `622` pre-prologue entries; `2,501` paths across `29,808` instructions; `82,578` Unicorn inputs and `1,218,955` memory accesses compared with `0` differences), bringing `dag-functions-1..8.jsonl` to **6,951** `SPEC_READY` functions.

## Reproduction

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_dag_specs -v
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-8.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl docs\avcam-map\dag-functions-4.jsonl `
  docs\avcam-map\dag-functions-5.jsonl docs\avcam-map\dag-functions-6.jsonl `
  docs\avcam-map\dag-functions-7.jsonl `
  --jobs 12
```

Overall `av-cam.bin` maturity advances from **`59.59776260%` -> `60.11372297%`** (`functions`: `12.7945% -> 14.5144%`; `S9R_residue.json` `spec_ready`: `6,992 -> 7,992`, `unmapped`: `49,171 -> 48,171`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets remain open.
