# E7000 - Complete local contracts of 119 more av-cam leaf functions in shard 9R (batch 3)

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 `av-cam.bin`. No camera, USB or network access. This record extends the leaf-function ledger of [E1966](1966-avcam-leaf-function-contracts-pilot.md) and [E2113](2113-avcam-leaf-function-contracts-batch-2.md) with the remaining 119 shard-`9R` direct-call leaf functions whose derived contract contains no raw carry or overflow term. It adds no new method.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Phase 0 SQLite index (`avcam_indexer build`, E0759) | 58,144 function rows | image hash checked through its `meta` table |
| Repository text used as the "already cited" set | commit `38459497ce2c6f565454852dc8d45acbaa41b9c8` | 2,857 text files, 31,925 cited code addresses |
| Extra cited text | open pull-request diffs (`#666`, `#668`) at scan time | 104 cited code addresses excluded |

Tools: Python 3.14.6, Capstone 5.0.7, Unicorn 2.1.4, `tools/research/avcam_leaf_specs.py` as merged with E1966.

## Method

Unchanged from E1966 and E2113: recursive-descent decode from the entry only, symbolic execution of every path, acceptance only when the body returns to the entry LR with SP and r4-r11 preserved, reads no entry flags and depends only on r0-r3, stack arguments and memory; then a Unicorn replay of the original bytes on path witnesses, comparison boundaries, pointer-alias cases and 64 random cases, comparing r0-r12, SP, LR, NZCV, the return target and state, every memory access in order and the final content of every mapped page. Admission requires a `BL` confirmed by recursive descent from the calling row. Relaxing `select --max-contract 10000` admits longer multi-field struct initializers and conditional record copies while still filtering out raw carry/overflow terms (`cadd(`, `vadd(`, `_carry(`) and excluding shard-`1C` row `0x6377d318` so only `S9R_residue.json` changes.

The 454 rows already in `docs/avcam-map/leaf-functions.jsonl` are cited at `38459497`, so the scan excludes them; the 119 new rows (`0x6363b1cc`..`0x63dc904a`) are disjoint from E1966, E2113 and `docs/avcam-map/setting-functions.jsonl` (E0779), and pairwise non-overlapping across instruction halfwords.

## Scan

All 58,144 rows were examined (budgets: 160 instructions, 320 steps, 32 paths, 96 accesses, 160 expression nodes). Main outcomes:

| Outcome | Rows |
| --- | ---: |
| contains a call | 53,493 |
| tail branch outside the row | 1,177 |
| proven, no confirmed direct call | 928 |
| indirect branch | 722 |
| proven and already cited (includes the 454 of E1966 + E2113) | 653 |
| proven and admissible | 130 |
| of which raw carry/overflow term (10) or shard `1C` row `0x6377d318` (1), left out | 11 |
| **recorded in this batch** | **119** |

`leaf_scan.json` SHA-256 `e5fea713dd41da88382b031cbcb3ca617c68cda98078c7ed60726d2ea0ce3b65`.

## The 119 recorded functions

- All 119 rows belong to shard `9R` (caller shards: `9R` only 105, `1C` 3, `1C,9R` 3, `2B` 3, `1A` 2, `1B` 1, `2D` 1, `2E,9R` 1).
- Shapes: `update+branch` 64, `update` 26, `getter+branch` 18, `update+loop` 8, `setter` 1, `setter+branch` 1, `getter+loop` 1.
- 723 paths, 4,614 instructions; 15,787 replayed inputs (723 path witnesses, 7,154 boundary, 294 alias, 7,616 random); 349,486 memory accesses compared; no difference. The harness repaired Unicorn's stale ITSTATE 1,816 times, as in E1966 and E2113 (E0657 behaviour).
- New-rows ledger SHA-256 `ee04e113e0cad46b3f5a41098a832ea3ed4569d9ede9d6ea0616a2b80465e380`; merged ledger (573 rows, sorted by address) SHA-256 `eb4c786ec0078b4d7579799e5883f26833fd2844f550f0a9ba39390f05360a8e`.
- Shard `9R` function totals: `unmapped` `55,248 -> 55,129` (`-119`), `spec_ready` `920 -> 1,039` (`+119`). Overall `av-cam` maturity moves `43.66250537% -> 43.72390466%`.

Example (last new row): `0x63dc904a` `in r0,r1,r3; if r3 != 0 { ret r0=r0 (clobbers r2) } else { if r0 == 0 { ret r0=r0 (clobbers r2) } else { if r1 == 0 { ret r0=r0 (clobbers r2) } else { u32[r0]=u32[r1]; u32[r0+4]=u32[r1+4]; ...; u16[r0+0x42]=t20; ret r0=t13, r1=t14 (clobbers r2,r3) } } }; stack 8; return by pop pc`.

## Reproduce

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_leaf_specs scan "$IMG" "$DB" --out "$OUT" --cited-rev 38459497 --jobs 12
.\venv\Scripts\python.exe -m tools.research.avcam_leaf_specs select "$OUT\leaf_scan.json" --count 500 --max-contract 10000 --exclude 0x6377d318 --ledger "$OUT\new-batch3.jsonl"
.\venv\Scripts\python.exe -m tools.research.avcam_leaf_specs verify "$IMG" "$DB" docs\avcam-map\leaf-functions.jsonl
.\venv\Scripts\python.exe -m tools.research.avcam_leaf_specs counts docs\avcam-map\leaf-functions.jsonl
```

`verify` printed `verified 573 ledger rows: {'1C': 1, '9R': 572}`; `counts` printed `1C: spec_ready +1, unmapped -1` and `9R: spec_ready +572, unmapped -572`.

## Not established

- Callers' domain semantics, the meaning of any object address or field offset, device side effects of an access, or behaviour on faults or with a pointer into the function's own stack frame.
- That the 928 proven rows without a confirmed direct `BL` call are function entries without independent vtable/pointer-table verification.
- The same contracts on the physical camera build `dd8f8d0c`.
- The model and Unicorn agree on every path over the tested inputs; that is bounded execution evidence, not a formal proof of ARMv7-M/A instruction semantics.
