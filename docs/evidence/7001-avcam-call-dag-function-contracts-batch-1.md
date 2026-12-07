# E7001 - Bottom-up Thumb-2 call-DAG contract verifier and pilot batch of 300 shard-9R functions

2026-11-29. Offline static + Unicorn execution analysis of packaged ILCE-6400 2.00 `av-cam.bin`. No camera, USB or network access. This record introduces `tools/research/thumb_dag_contract.py` and `tools/research/avcam_dag_specs.py`, extending the exact symbolic-derivation + Unicorn original-byte replay method of [E1966](1966-avcam-leaf-function-contracts-pilot.md) across bounded, acyclic Thumb-2 call graphs, and records a pilot batch of 300 shard-`9R` call-DAG contracts in `docs/avcam-map/dag-functions-1.jsonl` as `SPEC_READY`.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Phase 0 SQLite index (`avcam_indexer build`, E0759) | 58,144 function rows | image hash checked through its `meta` table |
| Repository text used as the "already cited" set | commit `83b14e80` (E7000) | 2,858 text files, 32,202 cited code addresses |
| Extra cited text | all 10 other open PR diffs at selection time | excluded via `--also-cited` and `select --exclude` |

Tools: Python 3.14.6, Capstone 5.0.7, Unicorn 2.1.4, `tools/research/thumb_dag_contract.py`, `tools/research/avcam_dag_specs.py`, unit tests in `tests/test_avcam_dag_specs.py`.

## Method

`thumb_leaf_contract.py` (E1966) stops at the 53,493 Phase 0 rows containing a `BL` call and the 1,177 rows with a `B`/`B.W` target outside their Phase 0 span. `thumb_dag_contract.py` lifts both limits without relaxing any soundness or Unicorn verification rule:

1. **On-demand recursive-descent call-DAG decode inside `.text` (`0x635c6044..0x63dd6000`).** Every `IT` block is still decoded atomically from its `IT` header, and any non-fallthrough jump into an `IT` member is rejected (`target-inside-it-block`). Direct `BL #imm` calls push `insn.end` onto an explicit symbolic call stack (bounded by `max_call_depth = 8` and `max_callees = 16`, rejecting recursion with `call-depth`) and continue into the callee's original instructions with `LR = insn.end | 1`. `BX lr`, `MOV pc, lr` and `POP {..., pc}` return to the caller when the target matches `call_stack[-1] | 1`, and finish the contract only when `call_stack` is empty and the target is the entry `LR`.
2. **Private stack-frame pointer hygiene across helper calls.** Passing a private stack-local object `sp - k` (`0 < k <= 0x10000`) to a helper whose prologue tests `cbz rX` folds `(sp - k) == 0` (`sp == k`) to `0` under the E1966 private-frame assumption (`entry SP >= stack_bytes` without wrap-around), and dead caller-saved scratch registers `r2`, `r3`, `r12` may hold frame-derived values at top-level return (which Unicorn still checks for exact register equality), while returning a stack address in `r0` or `r1` or storing it to non-frame memory is rejected (`stack-address-escapes`).
3. **Zero-stub Unicorn replay (`thumb_leaf_replay.prove`).** Only the visited instruction bytes across the entry and its reachable callees plus their PC-relative `.text` literal words are mapped executable/readable; every non-code byte comes from the deterministic case seed. Unicorn executes the original bytes from `entry | 1` to `RETURN_ADDRESS` with **zero synthesized callee returns** across path witnesses, comparison boundaries, pointer-alias cases and 64 random cases, comparing `r0..r12`, `SP`, `LR`, `NZCV`, top-level return site/state, every memory access in order and final page contents.
4. **Strict admission.** Each admitted row must be a `code` row of `avcam_map.sqlite` with a confirmed `BL` entry witness reached by recursive descent from its calling row, must execute at least one `BL` callee or cross its Phase 0 row boundary (`crosses_row == True`, keeping pure single-row leaves in `leaf-functions.jsonl`), and must be disjoint from `setting-functions.jsonl`, `leaf-functions.jsonl` and all cited addresses at `--cited-rev`.

## Full-binary scan

All 58,144 rows were examined (`DagLimits`: 320 instructions, 640 steps, 32 paths, 160 events, 240 expression nodes, call depth 8, 16 callees). Main outcomes:

| Outcome | Rows |
| --- | ---: |
| indirect call (`BLX`) | 22,892 |
| proven symbolically, no confirmed direct `BL` witness | 10,140 |
| already cited at `83b14e80` + open PRs | 8,428 |
| **proven and admissible (with 64-random Unicorn replay)** | **6,034** (`9R`: 6,010; `2D`: 11; `1C`: 6; `1A`: 5; `1B`: 2) |
| indirect branch (`TBB`/`TBH`/computed PC) | 1,923 |
| step / path / call / event / instruction budgets | 4,677 |
| pure single-row leaf (handled by `avcam_leaf_specs`) | 986 |
| other rejections (`entry-flags-read` 800, `uninitialized-stack-read` 493, `stack-address-escapes` 449, `system-or-coprocessor` 306, …) | 3,064 |

`dag_scan.json` SHA-256 `1185d76cbd107b6a37fe3086442ca09eb96d9454a555215723de41d7e59cf95f`. Across all 6,034 proven functions (~575,000 Unicorn runs), 0 `replay-mismatch` errors occurred.

## Pilot batch (`docs/avcam-map/dag-functions-1.jsonl`, 300 rows)

- Selected deterministically via round-robin across `(shard, shape, caller_shards)` from the 5,784 shard-`9R` rows with `len(contract) <= 1200` and no raw carry/overflow terms (`0x635e1278`..`0x63dc33a0`), excluding all VAs cited in open PRs (`#666`, `#668`, `#671`, `#673`–`#679`).
- Call depths: depth 1: 221, depth 2: 65, depth 3: 10, depth 4: 2, cross-row `B`/`B.W` continuation (depth 0): 2.
- Shapes: `update` 89, `getter+branch` 48, `setter` 48, `update+branch` 38, `getter` 22, `setter+branch` 13, `arithmetic+branch` 12, `constant` 11, `arithmetic` 11, `no-op` 8.
- Caller shards span all 9 non-2A domains (`9R`, `1A`, `1B`, `1C`, `2B`, `2C`, `2D`, `2E`, `2F`).
- 590 paths, 7,564 reachable instructions; 22,355 Unicorn-replayed inputs (590 path witnesses, 2,500 boundary, 71 alias, 19,194 random); 315,214 memory accesses compared; 0 differences.
- `docs/avcam-map/dag-functions-1.jsonl` (397,741 B) SHA-256 `ffaebbbd2764a95a6af4ab69bddc284e4d3d41114e9ec6536c8e28125f1f049e`.
- Shard `9R` function totals (on top of E7000): `unmapped` `55,129 -> 54,829` (`-300`), `spec_ready` `1,039 -> 1,339` (`+300`). Overall `av-cam` maturity moves `43.72390466% -> 43.87869277%` (`functions`: `2.3997% -> 2.9157%`).

Example (depth-2 singleton initializer `0x635e1278`, callees `0x635e1240`, `0x635e1258`):
`in none; if (u32[0x6417cf18] & 1) != 0 { ret r0=0x6417cf1c (clobbers r3) } else { u32[0x6417cf1c]=u32[0x645a7130]+8; u32[0x6417cf1c]=u32[0x645aa6b0]+8; u32[0x6417cf18]=1; ret r0=0x6417cf1c (clobbers r2,r3,lr) }; stack 24; return by pop pc`.

## Reproduce

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_dag_specs -v
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs scan "$IMG" "$DB" --out "$OUT" --cited-rev 83b14e80 --jobs 12
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs select "$OUT\dag_scan.json" --count 300 --max-contract 1200 --shard 9R --ledger docs\avcam-map\dag-functions-1.jsonl
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs verify "$IMG" "$DB" docs\avcam-map\dag-functions-1.jsonl --jobs 12
.\venv\Scripts\python.exe -m tools.research.avcam_dag_specs counts docs\avcam-map\dag-functions-1.jsonl
```

`verify` printed `verified 300 ledger rows: {'9R': 300}`; `counts` printed `9R: spec_ready +300, unmapped -300`.

## Not established

- Domain/caller semantics of the touched globals, vptrs or object fields, hardware side effects of MMIO-range addresses if passed as arguments, or runtime behaviour on aborts/interrupts.
- Entry validity for the 10,140 symbolically proven rows lacking a direct `BL` caller (requires independent vtable / `pointer_table` entry-witness verification).
- Equivalence on the physical camera build `dd8f8d0c`.
