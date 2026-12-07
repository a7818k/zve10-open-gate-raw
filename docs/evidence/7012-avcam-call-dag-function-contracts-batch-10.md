# E7012 - Call-DAG function contracts batch 10 (`1,000` shard-9R functions)

- **ID:** E7012
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive symbolic call-DAG + switch-table path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E7010](7010-avcam-scale-engine-v2-and-batch-8.md), [E7011](7011-avcam-call-dag-function-contracts-batch-9.md).

## Result

Selects and re-verifies **1,000** additional uncited shard-`9R` functions (`0x635e272a..0x63dca5fa`, call depths `0..6`) in [`docs/avcam-map/dag-functions-10.jsonl`](../avcam-map/dag-functions-10.jsonl) (`1,312,777` B, strictly disjoint in both `va` and `entry_va` from `setting-functions.jsonl`, `leaf-functions.jsonl`, `dag-functions-1..9.jsonl`, and concurrent open PRs), bringing the combined `dag-functions-1..10.jsonl` total to **8,951** `SPEC_READY` functions:

| Metric | Batch 10 (`dag-functions-10.jsonl`) |
| --- | ---: |
| Proven `SPEC_READY` rows (`9R`) | `1,000` |
| VA span | `0x635e272a..0x63dca5fa` |
| Call depth distribution (`0..6`) | `0: 152, 1: 510, 2: 214, 3: 67, 4: 36, 5: 15, 6: 6` |
| Entry witness breakdown | `787 pre-prologue-bl, 120 pointer-table, 59 data-pointer, 34 indexed-bl` (`856` pre-prologue entries) |
| Shapes | `958 update, 42 update+branch` |
| Exhaustively enumerated paths | `1,119` |
| Reachable Thumb-2 instructions | `31,584` |
| Zero-stub Unicorn inputs replayed | `66,823` |
| Memory accesses compared (`0` diffs) | `1,161,341` |

## Reproduction

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-10.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl docs\avcam-map\dag-functions-4.jsonl `
  docs\avcam-map\dag-functions-5.jsonl docs\avcam-map\dag-functions-6.jsonl `
  docs\avcam-map\dag-functions-7.jsonl docs\avcam-map\dag-functions-8.jsonl `
  docs\avcam-map\dag-functions-9.jsonl `
  --jobs 12
```

Overall `av-cam.bin` maturity advances from **`60.62968335%` -> `61.14564372%`** (`functions`: `16.2343% -> 17.9542%`; `S9R_residue.json` `spec_ready`: `8,992 -> 9,992`, `unmapped`: `47,171 -> 46,171`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets remain open.
