# E7003 - Complete local contracts of 900 more shard-9R call-DAG functions (batch 2)

2026-11-29. Offline static + Unicorn execution analysis of packaged ILCE-6400 2.00 `av-cam.bin`. No camera, USB or network access. This record extends the call-DAG function ledger introduced in [E7001](7001-avcam-call-dag-function-contracts-batch-1.md) with a second deterministic shard-`9R` batch (`docs/avcam-map/dag-functions-2.jsonl`, 900 rows), produced by the same `thumb_dag_contract` + `avcam_dag_specs` verifier and zero-stub Unicorn replay rules.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Phase 0 SQLite index (`avcam_indexer build`, E0759) | 58,144 function rows | image hash checked through its `meta` table |
| `dag_scan.json` (E7001 scan at `83b14e80`) | 6,034 proven rows | `1185d76cbd107b6a37fe3086442ca09eb96d9454a555215723de41d7e59cf95f` |
| Extra exclusions | `dag-functions-1.jsonl` (300 rows), E7002 (`0x63a77fa2`), and all 18 other open PR diffs | excluded via `select --exclude` |

Tools: Python 3.14.6, Capstone 5.0.7, Unicorn 2.1.4, `tools/research/thumb_dag_contract.py`, `tools/research/avcam_dag_specs.py`.

## The 900 recorded functions (`docs/avcam-map/dag-functions-2.jsonl`)

- All 900 rows (`0x635e1334`..`0x63dc90f8`) belong to shard `9R`, have `len(contract) <= 1200` and no raw carry/overflow terms (`cadd(`, `vadd(`, `_carry(`), and are strictly disjoint from `setting-functions.jsonl` (E0779), `leaf-functions.jsonl` (E1966/E2113/E7000, 573 rows), `dag-functions-1.jsonl` (E7001, 300 rows), E7002 (`0x63a77fa2`), and all concurrent open PR diffs.
- Call depths: depth 1: 663, depth 2: 189, depth 3: 29, depth 4: 7, depth 5: 4, cross-row `B`/`B.W` continuation (depth 0): 8.
- Shapes: `update` 215, `getter+branch` 155, `setter` 147, `update+branch` 140, `getter` 141, `arithmetic` 40, `constant` 35, `arithmetic+branch` 15, `setter+branch` 10, `no-op` 2.
- 1,635 paths, 21,384 reachable instructions; 65,462 Unicorn-replayed inputs (1,635 path witnesses, 5,756 boundary, 476 alias, 57,595 random); 958,484 memory accesses compared; 0 differences. The harness repaired Unicorn's stale ITSTATE 56 times (E0657 behaviour).
- `docs/avcam-map/dag-functions-2.jsonl` (`1,178,879` B) SHA-256 `a2768a66366ef865090284130691550642b610ebd520419e4a1c092a4ee45c9c`.
- Combined DAG ledgers (`dag-functions-1.jsonl` + `dag-functions-2.jsonl`): `1,200` `SPEC_READY` shard-`9R` rows, all re-verified from the raw image via `avcam_dag_specs verify`.
- Shard `9R` function totals (on top of E7002): `unmapped` `54,828 -> 53,928` (`-900`), `spec_ready` `1,340 -> 2,240` (`+900`). Overall `av-cam.bin` maturity moves `43.93641045% -> 44.40077478%` (`functions`: `2.9174% -> 4.4653%`).

## Reproduce

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify "$IMG" "$DB" `
    docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl --jobs 12
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs counts `
    docs\avcam-map\dag-functions-1.jsonl docs\avcam-map\dag-functions-2.jsonl
```

`verify` printed `verified 1200 ledger rows: {'9R': 1200}`; `counts` printed `9R: spec_ready +1200, unmapped -1200`.

## Not established

- Caller/subsystem domain semantics, field meanings, MMIO hardware side effects if device addresses are supplied as arguments, or equivalence on physical camera build `dd8f8d0c`.
