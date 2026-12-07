# E2754 - Tail-branch entry witnesses for the unwitnessed internal rows of libObj.so

2026-12-03. Offline analysis of shared objects from the packaged ILCE-6400 2.00 updater. No camera, USB or network access.

E2753 added the Thumb tail-branch witness for libmpr.so and listed libObj.so as not done. This record runs the same closure and the same grading on libObj.so. E2751 left 20,518 libObj.so internal (`.ARM.exidx`-only) rows `unmapped` with no entry witness.

| | libObj.so |
| --- | ---: |
| rows without a witness before (E2751) | 20,518 |
| rows witnessed here (closure, 16 levels) | **4,725** (2,432 `tail`, 2,293 `call`) |
| **DECOMPILED** | **1,544** |
| left `unmapped` | 3,181 (1,464 already cited, 1,658 fewer than two clean runs, 59 decode refused) |
| SPEC_READY | 0 (not attempted, as in E2753) |

Shard O9R: functions `unmapped 42,937 -> 41,393`, `decompiled 12,971 -> 14,515`. libObj.so overall maturity **37.46 % -> 37.92 %** (`.ARM.exidx` functions 18.69 % -> 20.22 %, O9R 18.70 % -> 20.19 %). No export, ABI item, tag, import or row already graded is changed. No row is lowered. libmpr.so (E2753) is unchanged: its ledger still verifies line for line.

## Inputs

| Input | SHA-256 |
| --- | --- |
| `nflasha15_unpacked/lib/libObj.so` (20,860,436 B) | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| the 42 files of the linked set | pinned in `elf_linked_specs.PINS` (E2749); set digests `42fe4979...` (symbolic layout) and `16c395a2...` (run layout), unchanged from E2751 |
| map index (`libobj_indexer build`) | 60,213 function rows, 58,362 of them internal (all in O9R) |
| cited set | E2745's set (commit `6935d039`, 10,812 addresses) and every tracked text file outside `docs/libmpr-map/` and `docs/libobj-map/` at `main` `36653406` (7,150 files, 61,145 addresses), plus the hand-written ledgers below: 67,259 distinct |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4. `tools/research/libmpr_tail_witnesses.py` (E2753) gains a `--library` option. Its closure, site check, grading and accounting are unchanged.

## Method

The witness, the closure, the fail-closed site check and the grading are E2753's, read with libObj.so as the target:

- Level 0 is E2745's Thumb-known set: 39,694 rows (exports with a Thumb `st_value` and a size, 21,742 `BL`-witnessed rows, 16,102 more with a pointer witness).
- A Thumb `B`/`B.W` from E2749's decode of a known row to an exact row start is a `tail` witness. From level 2 on, a `bl` from an admitted row is a `call` witness, and `BLX #imm` never is.
- E2751's tiers grade each admitted row with the witness in the pointer slot: DECOMPILED or `unmapped`, never SPEC_READY.

**One addition: hand-written ledgers in the map directory.** E2751's cited set leaves out the whole of `docs/libmpr-map/` and `docs/libobj-map/`, because its files are generated. libObj.so's map directory also holds 56 ledgers that other records wrote by hand to grade their items (`O1A-*`, `O1B-*`, `O1C-*`, `O2*-*`, `o2a-*`, `o2d-*`, `jpeg-conversion-info`, `movie-recorder-model-names`, `still-metadata-selectors`, ...). Every `.text` address in them (2,776; 1,013 not already in the cited set) is now treated as cited, read at the same base commit (`hand_ledger_cited`). Tool outputs stay out, as in E2751: E2741 providers, E2742 tag sites, E2744 orphans, E2746 ABI tables, E2752 process scope, E8518 PLT slots, the dashboards and the function ledgers (`GENERATED_MAP_FILES`). libmpr.so's map directory has no hand-written ledger, so E2753 does not change. In this run the addition excluded no row that the existing set did not already exclude: every such row also has an address in an evidence record. It is kept as a guard for the future.

| Level | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| new `tail` | 2,267 | 69 | 42 | 24 | 10 | 10 | 5 | 3 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| new `call` | 0 | 1,023 | 568 | 248 | 161 | 107 | 70 | 48 | 27 | 12 | 3 | 4 | 8 | 4 | 8 | 2 |

Level 17 finds nothing. As in libmpr.so, level 1 needs no `call` witness: E2745's walker and E2749's decode agree on direct calls from Thumb-known rows. Decodes refused over all levels: 1,344 `decode-indirect-branch`, 455 `decode-too-large`, 15 `decode-leaves-row`, 3 `undecodable`, 2 `decode-system-instruction`.

## Results

| Witness | DECOMPILED | left `unmapped` |
| --- | ---: | ---: |
| `tail` | 714 | 1,718 |
| `call` | 830 | 1,463 |
| **total** | **1,544** | **3,181** |

Reasons a witnessed row stays `unmapped`: `already-cited` 1,464, `clean-runs-0-of-4` 1,386, `clean-runs-1-of-4` 272, `decode-indirect-branch` 52, `decode-too-large` 6, `decode-leaves-row` 1.

DECOMPILED rows by level: 662, 275, 208, 112, 93, 67, 45, 27, 20, 7, 3, 4, 7, 4, 8, 2 (levels 1 to 16). Clean runs: 529 rows with 2, 770 with 3, 245 with 4.
- 842 rows execute every decoded own instruction in their clean runs. Over all of them, 20,416 of 32,469 decoded own instructions run (63 %).
- 335 rows are flagged `startup_state` (graded on the unconstructed path).
- 492 rows call through the PLT, and 217 have a clean run in another library of the set.

Run outcomes over 4,725 rows x 4 profiles: `fault` 4,736, `return` 4,620, `indirect-call` 1,462, `svc` 1,286, `instruction-budget` 232, `tls` 182, `indirect-branch` 171, `kuser-helper` 119.

### Ledger and accounting

`docs/libobj-map/linked-internal-tail.jsonl`: 1,544 lines, 427,818 B, SHA-256 (LF) `1cc0ad94d2a8e888de6e5a84491337a9b9b08f2f9814413cacc855d5c649268c`, pinned as `elf_leaf_specs.TAIL_WITNESS_SHA256["libobj"]`. The columns are E2753's. O9R now reads `unmapped == unnamed - E2745 rows - E2751 rows - E2754 rows`. E2753's changes to E2745's and E2751's apply and shard checks cover it, and E2751's tracked-ledger test checks it.

### Reproducibility

Two complete scans (9 and 7 workers) gave byte-identical scan files, SHA-256 `0010b38b5419a0cdfc837afefa8c8abd30a713638e2e0d2b74ae5ef1c4367c80`. `apply` moved O9R once (`{"decompiled": 1544}`). A second `apply` changed nothing. `verify` reproduced all 1,544 lines and the shard count. The libmpr.so `verify` (E2753, 462 lines) passed with the new cited rule.

## Spot checks

Read against Capstone disassembly of the pinned libObj.so (scratch script, not committed).

| Row | Witness | Observation |
| --- | --- | --- |
| `0x0017bfd8` | `tail 0x0017c134`, level 1, caller `0x0017c0f8` | site `b.w #0x17bfd8`; body starts `cmp r0, #3; push {r4, r5, r6, r7, lr}; sub sp, #0x2c`; 4 clean returns, 17 of 110 decoded instructions run |
| `0x0038c160` | `call 0x0038c78e`, level 10, caller `0x0038c778` | site `bl #0x38c160`; body `push {r7, lr}; mov r3, r1; add r7, sp, #0; cbz r1, ...`; 4 clean returns, 7 of 7 run |

## Reproduce

```bash
PY=venv/Scripts/python.exe
DEV=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev
OUT=artifacts/analysis/libobj-tail
REV=36653406a7d48e39b9d8664db1024a11df374c3b
$PY -m tools.research.libobj_indexer build "$DEV/nflasha15_unpacked/lib/libObj.so" --out "$OUT/idx-libobj"
T="$PY -m tools.research.libmpr_tail_witnesses --library libobj"
$T scan "$DEV" --db "$OUT/idx-libobj/libobj_map.sqlite" --jobs 9 --base-rev $REV --out "$OUT/run1"
$T ledger "$OUT/run1/libobj_tail_witness_scan.json"
$T apply --db "$OUT/idx-libobj/libobj_map.sqlite"
$T verify "$DEV" --db "$OUT/idx-libobj/libobj_map.sqlite" --jobs 9 --base-rev $REV
$PY -m tools.research.libobj_dashboard --out docs/libobj-map
LIBOBJ_MAP_DB="$OUT/idx-libobj/libobj_map.sqlite" $PY -m unittest tests.test_libmpr_tail_witnesses
```

## Not established

- **SPEC_READY for these rows**: E2753's open rule question, unchanged.
- **The remaining 15,793 rows without a witness** (registers, tables, refused decodes, `TBB`/`TBH`, A32 code).
- **The 3,181 witnessed rows left `unmapped`.** Their outcomes are in the scan file.
- **DECOMPILED is partial by definition** (E2751). Process scope, load-time state and the camera build are E2749's and E2751's open points, unchanged.

## Files

- `tools/research/libmpr_tail_witnesses.py`: `--library`, `hand_ledger_cited`, `GENERATED_MAP_FILES`
- `tools/research/elf_leaf_specs.py`: `TAIL_WITNESS_SHA256["libobj"]`
- `docs/libobj-map/linked-internal-tail.jsonl` (new), `docs/libobj-map/shards/O9R_residue.json`, `docs/libobj-map/libobj_progress.json`, `docs/libobj-map/libobj_progress.md`, `docs/images/libobj-status.svg`
- `tests/test_libmpr_tail_witnesses.py`: covers both libraries (14 tests; the firmware closure check runs for each library whose `LIBMPR_MAP_DB` / `LIBOBJ_MAP_DB` is set)
