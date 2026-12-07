# E2113 - Complete local contracts of 254 more av-cam leaf functions (batch 2)

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 `av-cam.bin`. No camera, USB or network access. This record extends the leaf-function ledger of [E1966](1966-avcam-leaf-function-contracts-pilot.md) with a second batch produced by the same tool and the same admission rules. It adds no new method.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Phase 0 SQLite index (`avcam_indexer build`, E0759) | 58,144 function rows | image hash checked through its `meta` table |
| Repository text used as the "already cited" set | commit `21ac1d48` | 2,441 text files, 21,926 cited code addresses |
| Extra cited text | open pull-request diffs and our unpublished branches at scan time | addresses in them excluded |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4, `tools/research/avcam_leaf_specs.py` as merged with E1966.

## Method

Unchanged from E1966: recursive-descent decode from the entry only, symbolic execution of every path, acceptance only when the body returns to the entry LR with SP and r4-r11 preserved, reads no entry flags and depends only on r0-r3, stack arguments and memory; then a Unicorn replay of the original bytes on path witnesses, comparison boundaries, pointer-alias cases and 64 random cases, comparing r0-r12, SP, LR, NZCV, the return target and state, every memory access in order and the final content of every mapped page. Admission still needs a BL confirmed by recursive descent from the calling row, and `select --max-contract 480` still leaves out rows whose contract line is longer than 480 characters or keeps a raw carry or overflow term.

The rows already in the ledger are cited in `docs/avcam-map/leaf-functions.jsonl` at `21ac1d48`, so the scan excludes them; the new rows are disjoint from the 200 of E1966.

## Scan

All 58,144 rows were examined (budgets: 160 instructions, 320 steps, 32 paths, 96 accesses, 160 expression nodes). Main outcomes:

| Outcome | Rows |
| --- | ---: |
| contains a call | 53,493 |
| tail branch outside the row | 1,177 |
| proven, no confirmed direct call | 945 |
| indirect branch | 722 |
| proven and already cited (includes the 200 of E1966) | 372 |
| proven and admissible | 394 |
| of which contract longer than 480 characters or with a raw carry term (left out) | 140 |
| **recorded in this batch** | **254** |

`leaf_scan.json` SHA-256 `996ddd45af8c049a60e94d07d6c9bbe4ea369098ba04bcd47afac45bcc0a872f`.

## The 254 recorded functions

- All in shard 9R, each called only from shard 9R code.
- Shapes: update 158, setter 74, update+branch 22.
- 319 paths, 2,759 instructions; 17,462 replayed inputs (319 path witnesses, 512 boundary, 375 alias, 16,256 random); 234,728 memory accesses compared; no difference. The harness repaired Unicorn's stale ITSTATE 846 times, as in E1966 (E0657 behaviour).
- New-rows ledger SHA-256 `78c92abfa9c6a112a40baece093edf728ed86ab436f2ab98c26684e81dd7f05c`; merged ledger (454 rows, sorted by address) SHA-256 `986dad0c841faf5a7c62bc58ad7112af40a2f74ca725eb7102a072dc858e41ab`.
- Shard 9R function totals: `unmapped` -254, `spec_ready` +254.

Example (first new row): `0x6363b940` `in r0,r1,r2,r3; t0=u32[0x645a7944]; u32[r0+4]=r1; u32[r0+8]=r2; u32[r0]=t0+8; u32[r0+0xc]=r3; ret r0=r0; stack 16; return by pop pc`.

## Reproduce

```sh
python -m tools.research.avcam_leaf_specs scan "$IMG" "$DB" --out "$OUT" --cited-rev 21ac1d48 --jobs 10
python -m tools.research.avcam_leaf_specs select "$OUT/leaf_scan.json" --count 394 --max-contract 480 --ledger "$OUT/new-rows.jsonl"
python -m tools.research.avcam_leaf_specs verify "$IMG" "$DB" docs/avcam-map/leaf-functions.jsonl
python -m tools.research.avcam_leaf_specs counts docs/avcam-map/leaf-functions.jsonl
```

The scan at scan time also excluded addresses found in open pull-request diffs and in our unpublished branches (`--also-cited`); without them a rerun can admit a few more rows, which `select` would then add. `verify` printed `verified 454 ledger rows: {'1C': 1, '9R': 453}`; `counts` printed `1C: spec_ready +1, unmapped -1` and `9R: spec_ready +453, unmapped -453`.

## Not established

- Callers, the meaning of any address or field, device side effects of an access, behaviour on faults or with a pointer into the function's own frame.
- That the 945 proven rows without a confirmed direct call are function entries.
- The same contracts on the camera build `dd8f8d0c`.
- Reproduction under Capstone 5.0.9 (run with 5.0.7 and Unicorn 2.1.4, as E1966).
- The model and Unicorn agree on every path over the tested inputs; that is evidence, not a formal proof of the instruction semantics.
