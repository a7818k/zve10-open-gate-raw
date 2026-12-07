# E7005 - Call-DAG function contracts batch 3 (`950` shard-9R functions)

- **ID:** E7005
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive symbolic call-DAG path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E1966](1966-avcam-leaf-function-contracts.md), [E7001](7001-avcam-call-dag-function-contracts-batch-1.md), [E7003](7003-avcam-call-dag-function-contracts-batch-2.md).

## Result

Selects and re-verifies **950** additional uncited shard-`9R` functions (`0x635e184c..0x63dc78d0`) in [`docs/avcam-map/dag-functions-3.jsonl`](../avcam-map/dag-functions-3.jsonl) (`1,278,377` bytes, strictly disjoint from `setting-functions.jsonl`, `leaf-functions.jsonl`, `dag-functions-1.jsonl`, `dag-functions-2.jsonl`, `0x639d35ee`, and all functions touched by concurrent in-flight PRs), bringing the combined `dag-functions-*.jsonl` total to **2,150** `SPEC_READY` functions:

| Metric | Batch 3 (`dag-functions-3.jsonl`) | Combined DAG (`1 + 2 + 3`) |
| --- | ---: | ---: |
| Proven `SPEC_READY` rows (`9R`) | `950` | `2,150` |
| VA span | `0x635e184c..0x63dc78d0` | `0x635de0c4..0x63dc90f8` |
| Call depth distribution (`0..5`) | `0: 16, 1: 701, 2: 177, 3: 42, 4: 11, 5: 3` | `0..5` |
| Shapes | `227 update+branch, 227 update, 227 getter+branch, 227 setter, 42 getter` | deterministic round-robin |
| Exhaustively enumerated paths | `1,917` | `4,104` |
| Reachable Thumb-2 instructions | `25,012` | `54,016` |
| Zero-stub Unicorn inputs replayed | `71,229` | `158,313` |
| Memory accesses compared (`0` diffs) | `1,102,510` | `2,377,507` |

## Reproduction

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-1.jsonl `
  docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  --jobs 12
```

Output: `verified 2150 ledger rows: {'9R': 2150}`.

Overall `av-cam.bin` maturity advances from **`44.49883173%` -> `44.98899412%`** (`functions`: `4.4670% -> 6.1009%`; `S9R_residue.json` `spec_ready`: `2,241 -> 3,191`, `unmapped`: `53,927 -> 52,977`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts (register outputs, memory reads/writes, call-DAG traversal, stack restoration) on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets are not claimed.
