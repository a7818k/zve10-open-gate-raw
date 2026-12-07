# E7014 - Call-DAG function contracts batch 12 (`726` shard-9R functions)

- **ID:** E7014
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive symbolic call-DAG + switch-table path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E7010](7010-avcam-scale-engine-v2-and-batch-8.md), [E7013](7013-avcam-call-dag-function-contracts-batch-11.md).

## Result

Completes selection of the remaining **726** clean (`<= 3,500`-char) uncited shard-`9R` Scale Engine v2 contracts (`0x635e9746..0x63dc8e26`, call depths `0..6`) in [`docs/avcam-map/dag-functions-12.jsonl`](../avcam-map/dag-functions-12.jsonl) (`1,545,289` B, strictly disjoint in both `va` and `entry_va` from `setting-functions.jsonl`, `leaf-functions.jsonl`, `dag-functions-1..11.jsonl`, and concurrent open PRs), bringing the combined `dag-functions-1..12.jsonl` total to **10,677** `SPEC_READY` functions:

| Metric | Batch 12 (`dag-functions-12.jsonl`) |
| --- | ---: |
| Proven `SPEC_READY` rows (`9R`) | `726` |
| VA span | `0x635e9746..0x63dc8e26` |
| Call depth distribution (`0..6`) | `0: 154, 1: 316, 2: 138, 3: 54, 4: 43, 5: 12, 6: 9` |
| Entry witness breakdown | `509 pre-prologue-bl, 109 indexed-bl, 62 pointer-table, 46 data-pointer` (`564` pre-prologue entries) |
| Shapes | `509 update, 177 update+branch, 20 getter+branch, 16 setter, 3 setter+branch, 1 getter` |
| Exhaustively enumerated paths | `2,620` |
| Reachable Thumb-2 instructions | `49,295` |
| Zero-stub Unicorn inputs replayed | `75,099` |
| Memory accesses compared (`0` diffs) | `2,877,625` |

## Reproduction

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-12.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl docs\avcam-map\dag-functions-4.jsonl `
  docs\avcam-map\dag-functions-5.jsonl docs\avcam-map\dag-functions-6.jsonl `
  docs\avcam-map\dag-functions-7.jsonl docs\avcam-map\dag-functions-8.jsonl `
  docs\avcam-map\dag-functions-9.jsonl docs\avcam-map\dag-functions-10.jsonl `
  docs\avcam-map\dag-functions-11.jsonl `
  --jobs 12
```

Overall `av-cam.bin` maturity advances from **`61.66160410%` -> `62.03619533%`** (`functions`: `19.6740% -> 20.9226%`; `S9R_residue.json` `spec_ready`: `10,992 -> 11,718`, `unmapped`: `45,171 -> 44,445`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets remain open.
