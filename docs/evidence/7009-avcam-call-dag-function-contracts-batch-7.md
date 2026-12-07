# E7009 - Call-DAG function contracts batch 7 (`801` shard-9R functions)

- **ID:** E7009
- **Date:** 2026-11-29
- **Status:** verified offline (exhaustive symbolic call-DAG path enumeration + zero-stub Unicorn replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, ORIL base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`; Phase 0 index `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` function rows).
- **Tools:** `tools.research.thumb_dag_contract`, `tools.research.avcam_dag_specs`, Capstone 5.0.7, Unicorn 2.1.4.
- **Related:** [E7001](7001-avcam-call-dag-function-contracts-batch-1.md), [E7003](7003-avcam-call-dag-function-contracts-batch-2.md), [E7005](7005-avcam-call-dag-function-contracts-batch-3.md), [E7006](7006-avcam-call-dag-function-contracts-batch-4.md), [E7007](7007-avcam-call-dag-function-contracts-batch-5.md), [E7008](7008-avcam-call-dag-function-contracts-batch-6.md).

## Result

Completes selection of the remaining **801** clean (`<= 3,500`-char) uncited direct-call shard-`9R` functions (`0x635e1314..0x63dbe4e4`, call depths `0..8`) in [`docs/avcam-map/dag-functions-7.jsonl`](../avcam-map/dag-functions-7.jsonl) (`1,339,726` bytes, strictly disjoint from `setting-functions.jsonl`, `leaf-functions.jsonl`, `dag-functions-1..6.jsonl`, all tracked evidence/test citations, and concurrent open PRs), bringing the combined `dag-functions-1..7.jsonl` total to **5,951** `SPEC_READY` functions:

| Metric | Batch 7 (`dag-functions-7.jsonl`) | Combined DAG (`1..7`) |
| --- | ---: | ---: |
| Proven `SPEC_READY` rows (`9R`) | `801` | `5,951` |
| VA span | `0x635e1314..0x63dbe4e4` | `0x635de0c4..0x63dc9466` |
| Call depth distribution (`0..8`) | `0: 30, 1: 474, 2: 211, 3: 53, 4: 28, 5: 4, 8: 1` | `0..8` |
| Shapes | `651 update, 105 update+branch, 30 getter+branch, 13 setter, 1 setter+branch, 1 arithmetic+branch` | deterministic round-robin |
| Exhaustively enumerated paths | `2,125` | `10,307` |
| Reachable Thumb-2 instructions | `32,923` | `177,852` |
| Zero-stub Unicorn inputs replayed | `71,440` | `436,391` |
| Memory accesses compared (`0` diffs) | `2,025,036` | `8,693,140` |

## Reproduction

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs\avcam-map\dag-functions-7.jsonl `
  --prior docs\avcam-map\setting-functions.jsonl docs\avcam-map\leaf-functions.jsonl `
  docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl `
  docs\avcam-map\dag-functions-3.jsonl docs\avcam-map\dag-functions-4.jsonl `
  docs\avcam-map\dag-functions-5.jsonl docs\avcam-map\dag-functions-6.jsonl `
  --jobs 12
```

Overall `av-cam.bin` maturity advances from **`56.09242109%` -> `56.50570534%`** (`functions`: `11.3457% -> 12.7233%`; `S9R_residue.json` `spec_ready`: `6,191 -> 6,992`, `unmapped`: `49,972 -> 49,171`).

## Boundaries and non-claims

- Proves exact local instruction-semantics contracts on the packaged v2.00 image with zero synthesized returns; higher-level domain naming and hardware register side effects beyond the accessed offsets remain open.
