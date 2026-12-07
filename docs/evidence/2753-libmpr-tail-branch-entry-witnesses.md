# E2753 - Tail-branch entry witnesses for the unwitnessed internal rows of libmpr.so

2026-12-03. Offline analysis of shared objects from the packaged ILCE-6400 2.00 updater. No camera, USB or network access.

E2751 graded the internal (`.ARM.exidx`-only) rows of libmpr.so that have an entry witness: a direct `BL` from Thumb-known code (E2745) or an `R_ARM_RELATIVE` Thumb pointer. It left 12,188 rows `unmapped` with no witness, "rows reached only through registers or tables, and possibly A32 code". This record adds one witness kind, the **Thumb tail branch**, follows it to a closure, and grades the newly witnessed rows with E2751's tiers, unchanged.

| | libmpr.so |
| --- | ---: |
| rows without a witness before (E2751) | 12,188 |
| rows witnessed here (closure) | **2,041** (1,128 `tail`, 913 `call`) |
| **DECOMPILED** | **462** |
| left `unmapped` | 1,579 (753 already cited in repository text, 802 fewer than two clean runs, 24 decode refused) |
| SPEC_READY | 0 (not attempted, see Grading) |

Shard M9R: functions `unmapped 27,603 -> 27,141`, `decompiled 6,185 -> 6,647`. libmpr.so overall maturity **30.03 % -> 30.25 %** (`.ARM.exidx` functions 15.46 % -> 16.20 %, M9R 13.86 % -> 14.62 %). No export, ABI item, tag, import or row already graded is changed. No row is lowered. libObj.so is not touched.

## Inputs

| Input | SHA-256 |
| --- | --- |
| `nflasha15_unpacked/lib/libmpr.so` (12,740,352 B) | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| the 17 files of the linked set | pinned in `elf_linked_specs.PINS` (E2749); set digests `cd300023...` (symbolic layout) and `ac5c0ea1...` (run layout), unchanged from E2751 |
| map index (`libmpr_indexer build`) | 37,576 function rows; image hash checked through the `meta` table |
| cited set | E2745's set (commit `6935d039`, 8,770 addresses) and every tracked text file outside `docs/libmpr-map/` and `docs/libobj-map/` at `main` `36653406` (7,150 files, 40,252 addresses): 45,454 distinct |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4. The new tool is `tools/research/libmpr_tail_witnesses.py` (`closure`, `scan`, `ledger`, `apply`, `verify`), tests in `tests/test_libmpr_tail_witnesses.py`. It reuses, unchanged, E2749/E2751's `LinkedImage`, `decode_row`, `examine_internal` (both tiers), `settle_internal`, `internal_cited`, `internal_line` and `summarize_internal`, and E2745's `BL` and pointer witness maps (`_witness_maps`).

## Method

### The witness

E2745's argument for a `BL` witness is that a Thumb `BL` stays in Thumb state, so its exact target is Thumb code, and an `.ARM.exidx` start is an exact function start. A Thumb `B` / `B.W` (conditional or not) does not change the instruction set either. When its target leaves the calling row and lands exactly on another row start, it is a tail call into that function, and the same argument holds.

- **Level 0 (Thumb-known rows):** E2745's: every exported row with a Thumb `st_value` and a symbol size, every internal row with a `BL` witness, and every internal row with an accepted pointer witness. 25,388 rows.
- **Each level:** every row of the previous level is decoded with E2749's recursive descent (`decode_row`, the decode E2751 grades on). A tail transfer (`tails`: a `b` whose target is outside the row) or a `BL` call (`calls`, keeping only sites that decode as `bl`; `BLX #imm`, which switches to A32, is never a witness) whose exact target is a row without a witness admits that row. The witness of a row is its lowest site at the first level that reaches it. A row whose decode is refused (indirect or table branch, too large) witnesses nothing.
- **Fail-closed site check:** every chosen site is decoded again on its own. It must be `b` (`tail`) or `bl` (`call`) with the row as its immediate target, or the run stops.

Level 1 admits rows by tail branch only. No level-1 row needs a `call` witness: E2745's walker already found every `BL` target that this decode sees from a Thumb-known row (a cross-check between the two walkers). From level 2 on, a `BL` from a row admitted here is a witness for the same reason as E2745's level `k+1`.

| Level | Callers | New `tail` | New `call` |
| ---: | ---: | ---: | ---: |
| 1 | 25,388 | 1,033 | 0 |
| 2 | 1,033 | 59 | 486 |
| 3 | 545 | 20 | 229 |
| 4 | 249 | 9 | 120 |
| 5 | 129 | 4 | 47 |
| 6 | 51 | 1 | 19 |
| 7 | 20 | 2 | 9 |
| 8 | 11 | 0 | 2 |
| 9 | 2 | 0 | 1 |
| 10 | 1 | 0 | 0 |

Decodes refused over all levels: 709 `decode-indirect-branch`, 250 `decode-too-large`, 1 `decode-leaves-row`.

### Grading

Each witnessed row goes through `examine_internal` exactly as in E2751: excluded if its range holds a cited address; otherwise E2751's concrete tier (complete own-row decode with the E7020 limits, four labelled profiles, original-code linked Unicorn runs, at least two clean returns, no executed instruction outside the decode) decides DECOMPILED. The row's witness is passed in E2751's pointer slot, so the symbolic tier is not attempted. E2751 keeps SPEC_READY for rows with a `BL` witness from code E2745 knows to be Thumb, and this record does not widen that rule: a tail-branch row can be DECOMPILED only. `settle_internal` then refuses any body that shares a halfword with a body recorded by E2743, E2745, E2749 or E2751. None did.

## Results

| Witness | DECOMPILED | left `unmapped` |
| --- | ---: | ---: |
| `tail` | 254 | 874 |
| `call` | 208 | 705 |
| **total** | **462** | **1,579** |

Reasons a witnessed row stays `unmapped`: `already-cited` 753, `clean-runs-0-of-4` 710, `clean-runs-1-of-4` 92, `decode-indirect-branch` 23, `decode-too-large` 1.

DECOMPILED rows by level: 232, 81, 65, 35, 31, 13, 5 (levels 1 to 7). Clean runs: 183 rows with 2, 169 with 3, 110 with 4. 166 rows execute every decoded own instruction in their clean runs. Over all of them, 6,600 of 13,474 decoded own instructions run (49 %). 89 rows are flagged `startup_state`: every clean run reads a zero word of libmpr.so's own writable segment that it never wrote, so they are graded on the unconstructed path, as in E2751. 26 rows call through the PLT, and 43 have a clean run that executes code in another library of the set.

Run outcomes over all 2,041 rows x 4 profiles: `fault` 2,555, `return` 1,405, `tls` 319, `unbound-import` 302, `indirect-call` 204, `svc` 126, `indirect-branch` 81, `instruction-budget` 38, `kuser-helper` 26.

### Ledger

`docs/libmpr-map/linked-internal-tail.jsonl`: 462 lines, 127,871 B, SHA-256 (LF) `74953cab22b15d2f7f025578039c6be1fff632a545a39d80edd8cf8843ec4c60`, pinned as `elf_leaf_specs.TAIL_WITNESS_SHA256["libmpr"]`. Each line has E2751's ten columns (`va`, `D`, witness `tail|call <site>`, decoded and executed own instructions, decode and body SHA-256, outcome codes, `startup_state`, receipt SHA-256), then the shard, the closure level and the calling row.

The shard accounting now reads `unmapped == unnamed - E2745 rows - E2751 rows - E2753 rows`. `elf_leaf_specs.apply_internal` (E2745), `elf_linked_specs.apply_internal` and `check_internal_shards` (E2751) accept the state after E2753 and read its rows only from the hash-pinned ledger (`elf_leaf_specs.tail_witness_rows`). Every earlier apply still passes on the tracked map, and E2751's tracked-ledger test now also checks the E2753 rows.

### Reproducibility

Two complete scans (9 and 7 workers) gave byte-identical scan files, SHA-256 `d49070d747404bc1061734bcbcb2f1415575220660f316018a187c5dfe88420f`. `apply` moved M9R once (`{"decompiled": 462}`). A second `apply` changed nothing. `verify` recomputes the closure, the cited set and both tiers for every witnessed row, and requires the tracked ledger line for line and the shard counts.

## Spot checks

Read against Capstone disassembly of the pinned libmpr.so (scratch script, not committed).

| Row | Witness | Observation |
| --- | --- | --- |
| `0x001a44c2` | `tail 0x001a22cc`, level 1, caller `0x001a22b2` | site `b.w #0x1a44c2`; body `push {r7, lr}; add r7, sp, #0; cbz r0, ...; adds r0, #0x1c; pop {r7, pc}`; 5 of 5 decoded instructions run, 4 clean returns |
| `0x001a4034` | `call 0x001a40fe`, level 6, caller `0x001a4064` | site `bl #0x1a4034`; Thumb prologue `push {r7, lr}; sub sp, #8; add r7, sp, #8`; outcomes `TFRR` (TLS stop, fault, two returns), 11 of 18 run |
| `0x00209526` | `call 0x00206864`, level 4, caller `0x00206710` | site `bl #0x209526`; prologue `push.w {r4-r11, lr}`; `startup_state` set (first unwritten zero read at `0x00c30620`); 27 of 90 run |

## Failures and negative results

- **Binding the process-scope imports does not raise E2749 rows.** E2749 lists "establishing the hosting process's global scope" as what would raise more rows, because 1,394 libmpr.so export rows stop first at an unbound import (all but four at `osal_valloc_msg_wait`). Before this record, a scratch run appended `libosal_uipc.so`, `libosal_utm.so`, `libmprctrl.so` and `libutil_date.so` to the linked set: the 18 providers the im.elf process scope adds (E2752, open PR #1187). Of 40 randomly chosen LOCATED rows whose four runs all stopped at the unbound import, all 40 then stopped at `svc` inside `libosal_uipc.so` in all four runs and stayed LOCATED. Of 60 other rows with an `unbound-import` first rejection, none changed state; their symbolic tiers now stop at `svc`. Under E2749's rules a `svc` ends a run without a clean return, so the scope change would grade nothing. No ledger was written for it. Measuring that took the place of a rerun.
- **Computed code pointers.** A pass over the same decodes for `LDR rX, [pc, #imm]` followed by `ADD rX, PC` that yields the Thumb address of an unwitnessed row found none. libmpr.so carries `DT_TEXTREL`, and its code addresses in literals are `R_ARM_RELATIVE` words, which are already E2751's pointer witnesses.
- A first closure measurement used every entry of `decode_row`'s `calls`, which also holds `BLX #imm` targets. The tool keeps only sites that decode as `bl`. The admitted count fell from 2,041 rows with 1,130 tail witnesses to 2,041 with 1,128, because two rows are first reached through a `bl` instead.

## Reproduce

```bash
PY=venv/Scripts/python.exe
DEV=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev
OUT=artifacts/analysis/libmpr-tail
$PY -m tools.research.libmpr_indexer build "$DEV/nflasha15_unpacked/lib/libmpr.so" --out "$OUT/idx-libmpr"
$PY -m tools.research.libmpr_tail_witnesses closure "$DEV" --db "$OUT/idx-libmpr/libmpr_map.sqlite" --jobs 9
$PY -m tools.research.libmpr_tail_witnesses scan "$DEV" --db "$OUT/idx-libmpr/libmpr_map.sqlite" --jobs 9 \
    --base-rev 36653406a7d48e39b9d8664db1024a11df374c3b --out "$OUT/run1"
$PY -m tools.research.libmpr_tail_witnesses ledger "$OUT/run1/libmpr_tail_witness_scan.json"
$PY -m tools.research.libmpr_tail_witnesses apply --db "$OUT/idx-libmpr/libmpr_map.sqlite"
$PY -m tools.research.libmpr_tail_witnesses verify "$DEV" --db "$OUT/idx-libmpr/libmpr_map.sqlite" --jobs 9 \
    --base-rev 36653406a7d48e39b9d8664db1024a11df374c3b
$PY -m tools.research.libmpr_dashboard --out docs/libmpr-map
LIBMPR_MAP_DB="$OUT/idx-libmpr/libmpr_map.sqlite" $PY -m unittest tests.test_libmpr_tail_witnesses
```

## Not established

- **SPEC_READY for these rows.** The symbolic tier is not run. Whether a tail-branch witness should admit E2745's SPEC_READY tier is a rule question this record leaves to the maintainers.
- **The remaining 10,147 rows without a witness.** They are reached, if at all, through registers, tables, rows whose decode is refused, or A32 code (`BLX #imm`). Table branches (`TBB`/`TBH`) are not followed.
- **The 1,579 witnessed rows left `unmapped`.** Their outcomes are in the scan file. The main stops are faults on the constructed profiles, TLS reads, unbound imports and `svc`, as in E2751.
- **DECOMPILED is partial by definition** (E2751): 49 % of the decoded own instructions of the graded rows run in clean runs, and paths behind faults, stops or unselected branches are decoded but not replayed. Process scope, load-time state and the camera build are E2749's and E2751's open points, unchanged.
- **libObj.so.** The same closure was not run on libObj.so.

## Files

- `tools/research/libmpr_tail_witnesses.py` (new)
- `tools/research/elf_leaf_specs.py`: `TAIL_WITNESS_LEDGER`, `TAIL_WITNESS_SHA256`, `tail_witness_rows`; E2745's `apply_internal` accepts the state after E2753
- `tools/research/elf_linked_specs.py`: E2751's `apply_internal` and `check_internal_shards` count the E2753 rows
- `docs/libmpr-map/linked-internal-tail.jsonl` (new), `docs/libmpr-map/shards/M9R_residue.json`, `docs/libmpr-map/libmpr_progress.json`, `docs/libmpr-map/libmpr_progress.md`, `docs/images/libmpr-status.svg`
- `tests/test_libmpr_tail_witnesses.py` (new, 13 tests: 12 need no firmware; the firmware closure check needs `LIBMPR_MAP_DB`)
