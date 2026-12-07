# E7013 - Call-DAG function contracts batch 11 (`1,000` shard-9R functions)

- **ID:** E7013
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive symbolic call-DAG path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E7010](7010-avcam-scale-engine-v2-and-batch-8.md), [E7012](7012-avcam-call-dag-function-contracts-batch-10.md).

## Result

Selects and re-verifies **1,000** additional uncited shard-`9R` functions (`0x635e40ca..0x63dc7a64`, call depths `0..6`) in [`docs/avcam-map/dag-functions-11.jsonl`](../avcam-map/dag-functions-11.jsonl) (`1,287,974` B, strictly disjoint in both `va` and `entry_va` from `setting-functions.jsonl`, `leaf-functions.jsonl`, `dag-functions-1..10.jsonl`, and concurrent open PRs), bringing the combined `dag-functions-1..11.jsonl` total to **9,951** `SPEC_READY` functions:

| Metric | Batch 11 (`dag-functions-11.jsonl`) |
| --- | ---: |
| Proven `SPEC_READY` rows (`9R`) | `1,000` |
| VA span | `0x635e40ca..0x63dc7a64` |
| Call depth distribution (`0..6`) | `0: 68, 1: 530, 2: 263, 3: 81, 4: 41, 5: 11, 6: 6` |
| Entry witness breakdown | `973 pre-prologue-bl, 27 indexed-bl` |
| Shapes | `1,000 update` |
| Exhaustively enumerated paths | `1,000` |
| Reachable Thumb-2 instructions | `31,070` |
| Zero-stub Unicorn inputs replayed | `65,169` |
| Memory accesses compared (`0` diffs) | `1,120,731` |

## Reproduction

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-11.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl docs\avcam-map\dag-functions-4.jsonl `
  docs\avcam-map\dag-functions-5.jsonl docs\avcam-map\dag-functions-6.jsonl `
  docs\avcam-map\dag-functions-7.jsonl docs\avcam-map\dag-functions-8.jsonl `
  docs\avcam-map\dag-functions-9.jsonl docs\avcam-map\dag-functions-10.jsonl `
  --jobs 12
```

Overall `av-cam.bin` maturity advances from **`61.14564373%` -> `61.66160410%`** (`functions`: `17.9541% -> 19.6740%`; `S9R_residue.json` `spec_ready`: `9,992 -> 10,992`, `unmapped`: `46,171 -> 45,171`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets remain open.
