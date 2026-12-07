# E7007 - Call-DAG function contracts batch 5 (`1,000` shard-9R functions)

- **ID:** E7007
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive symbolic call-DAG path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E7001](7001-avcam-call-dag-function-contracts-batch-1.md), [E7003](7003-avcam-call-dag-function-contracts-batch-2.md), [E7005](7005-avcam-call-dag-function-contracts-batch-3.md), [E7006](7006-avcam-call-dag-function-contracts-batch-4.md).

## Result

Selects and re-verifies **1,000** additional uncited shard-`9R` functions (`0x635e1898..0x63dc7106`, call depths `0..6`) in [`docs/avcam-map/dag-functions-5.jsonl`](../avcam-map/dag-functions-5.jsonl) (`1,313,553` bytes, strictly disjoint from `setting-functions.jsonl`, `leaf-functions.jsonl`, `dag-functions-1..4.jsonl`, all tracked evidence/test citations, and concurrent open PRs), bringing the combined `dag-functions-1..5.jsonl` total to **4,150** `SPEC_READY` functions:

| Metric | Batch 5 (`dag-functions-5.jsonl`) | Combined DAG (`1..5`) |
| --- | ---: | ---: |
| Proven `SPEC_READY` rows (`9R`) | `1,000` | `4,150` |
| VA span | `0x635e1898..0x63dc7106` | `0x635de0c4..0x63dc9466` |
| Call depth distribution (`0..6`) | `0: 32, 1: 615, 2: 262, 3: 61, 4: 25, 5: 4, 6: 1` | `0..6` |
| Shapes | `835 update, 165 update+branch` | deterministic round-robin |
| Exhaustively enumerated paths | `1,280` | `7,182` |
| Reachable Thumb-2 instructions | `30,685` | `113,673` |
| Zero-stub Unicorn inputs replayed | `68,072` | `299,024` |
| Memory accesses compared (`0` diffs) | `1,422,389` | `5,119,955` |

## Reproduction

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-5.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl docs\avcam-map\dag-functions-4.jsonl `
  --jobs 12
```

Overall `av-cam.bin` maturity advances from **`55.06050035%` -> `55.57646072%`** (`functions`: `7.9060% -> 9.6259%`; `S9R_residue.json` `spec_ready`: `4,191 -> 5,191`, `unmapped`: `51,972 -> 50,972`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets remain open.
