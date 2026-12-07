# E7006 - Call-DAG function contracts batch 4 (`1,000` shard-9R functions)

- **ID:** E7006
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive symbolic call-DAG path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E7001](7001-avcam-call-dag-function-contracts-batch-1.md), [E7003](7003-avcam-call-dag-function-contracts-batch-2.md), [E7005](7005-avcam-call-dag-function-contracts-batch-3.md).

## Result

Selects and re-verifies **1,000** additional uncited shard-`9R` functions (`0x635e0f60..0x63dc9466`) in [`docs/avcam-map/dag-functions-4.jsonl`](../avcam-map/dag-functions-4.jsonl) (`1,363,515` bytes, strictly disjoint from `setting-functions.jsonl`, `leaf-functions.jsonl`, `dag-functions-1..3.jsonl`, all tracked evidence/test citations, and concurrent open PRs), bringing the combined `dag-functions-1..4.jsonl` total to **3,150** `SPEC_READY` functions:

| Metric | Batch 4 (`dag-functions-4.jsonl`) | Combined DAG (`1..4`) |
| --- | ---: | ---: |
| Proven `SPEC_READY` rows (`9R`) | `1,000` | `3,150` |
| VA span | `0x635e0f60..0x63dc9466` | `0x635de0c4..0x63dc9466` |
| Call depth distribution (`0..5`) | `0: 15, 1: 715, 2: 204, 3: 48, 4: 15, 5: 3` | `0..5` |
| Shapes | `347 update+branch, 347 update, 244 setter, 62 getter+branch` | deterministic round-robin |
| Exhaustively enumerated paths | `1,798` | `5,902` |
| Reachable Thumb-2 instructions | `28,972` | `82,988` |
| Zero-stub Unicorn inputs replayed | `72,639` | `230,952` |
| Memory accesses compared (`0` diffs) | `1,320,059` | `3,697,566` |

## Reproduction

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-1.jsonl `
  docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl `
  docs\avcam-map\dag-functions-4.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  --jobs 12
```

Output: `verified 3150 ledger rows: {'9R': 3150}`.

Overall `av-cam.bin` maturity advances from **`54.54453997%` -> `55.06050103%`** (`functions`: `6.1861% -> 7.9060%`; `S9R_residue.json` `spec_ready`: `3,191 -> 4,191`, `unmapped`: `52,972 -> 51,972`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets remain open.
