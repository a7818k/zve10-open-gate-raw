# E7008 - Call-DAG function contracts batch 6 (`1,000` shard-9R functions)

- **ID:** E7008
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive symbolic call-DAG path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E7001](7001-avcam-call-dag-function-contracts-batch-1.md), [E7003](7003-avcam-call-dag-function-contracts-batch-2.md), [E7005](7005-avcam-call-dag-function-contracts-batch-3.md), [E7006](7006-avcam-call-dag-function-contracts-batch-4.md), [E7007](7007-avcam-call-dag-function-contracts-batch-5.md).

## Result

Selects and re-verifies **1,000** additional uncited shard-`9R` functions (`0x635e1878..0x63dc70d4`, call depths `0..5`) in [`docs/avcam-map/dag-functions-6.jsonl`](../avcam-map/dag-functions-6.jsonl) (`1,301,343` bytes, strictly disjoint from `setting-functions.jsonl`, `leaf-functions.jsonl`, `dag-functions-1..5.jsonl`, all tracked evidence/test citations, and concurrent open PRs), bringing the combined `dag-functions-1..6.jsonl` total to **5,150** `SPEC_READY` functions:

| Metric | Batch 6 (`dag-functions-6.jsonl`) | Combined DAG (`1..6`) |
| --- | ---: | ---: |
| Proven `SPEC_READY` rows (`9R`) | `1,000` | `5,150` |
| VA span | `0x635e1878..0x63dc70d4` | `0x635de0c4..0x63dc9466` |
| Call depth distribution (`0..5`) | `0: 35, 1: 580, 2: 284, 3: 70, 4: 24, 5: 7` | `0..6` |
| Shapes | `1,000 update` | deterministic round-robin |
| Exhaustively enumerated paths | `1,000` | `8,182` |
| Reachable Thumb-2 instructions | `31,256` | `144,929` |
| Zero-stub Unicorn inputs replayed | `65,927` | `364,951` |
| Memory accesses compared (`0` diffs) | `1,548,149` | `6,668,104` |

## Reproduction

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-6.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl docs\avcam-map\dag-functions-4.jsonl `
  docs\avcam-map\dag-functions-5.jsonl `
  --jobs 12
```

Overall `av-cam.bin` maturity advances from **`55.57646072%` -> `56.09242109%`** (`functions`: `9.6258% -> 11.3457%`; `S9R_residue.json` `spec_ready`: `5,191 -> 6,191`, `unmapped`: `50,972 -> 49,972`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets remain open.
