# E2745 - Internal leaf and call-DAG function contracts of libmpr.so and libObj.so

2026-11-29. Offline analysis of two shared objects from the packaged ILCE-6400 2.00 updater. No camera, USB or network access. This record extends [E2743](2743-libmpr-libobj-exported-leaf-function-contracts.md) in two steps:

1. **Internal leaves.** The E1966 leaf engine is applied to the `.ARM.exidx` function rows that are not exported. A row is admitted only with a confirmed direct `BL` entry witness.
2. **Call DAGs.** The E7001 call-DAG engine (`thumb_dag_contract`, unchanged) runs bottom-up, level by level. It starts from the proven leaves, exported (E2743) and internal (step 1).

Proven rows move the shards' `functions` totals by shard, using the index's own row-to-shard assignment. Proven exports also move `LOCATED -> SPEC_READY`.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libmpr.so` (ELF32 LE ARM, `ET_DYN`) | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libObj.so` (ELF32 LE ARM, `ET_DYN`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| Map indexes (`libmpr_indexer build`, `libobj_indexer build`) | 37,576 and 60,213 function rows | the same builds as E2743; the image hash is checked through the `meta` table |
| Repository text used as the "already cited" set | commit `6935d039` (E2743) | 3,017 tracked text files |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4. The engines are `thumb_leaf_contract.py`, `thumb_leaf_replay.py` (E1966) and `thumb_dag_contract.py` (E7001), all unchanged. They are driven by `tools/research/elf_leaf_specs.py` (extended) and by the new `tools/research/elf_dag_specs.py`. Unit tests: `tests/test_elf_dag_specs.py`.

## Method

### Rows and decode bounds

The index has one function row per `.ARM.exidx` start or exported address. A row is *internal* when no export sits on it (the `name` column is NULL). Every internal row is a residue row: domain `M9R` in libmpr.so (34,579 rows) and `O9R` in libObj.so (58,362 rows). In both residue shards the `unmapped` count was exactly the number of internal rows, so no internal row had been graded before this record.

- An exported row is bounded by its symbol size, as in E2743.
- An internal row is bounded by the next row, or by the end of `.text`. `.ARM.exidx` starts are exact function starts, so no function body runs past the next one.

### Entry witness of an internal row (E1966 rule, with a Thumb-state check)

E1966 admits a row only when it is the exact target of a `BL` that recursive descent from the calling row reaches (`thumb_leaf_contract.direct_call_sites`). In a shared object, a calling row decoded as Thumb must also be known to be Thumb code. `elf_leaf_specs.thumb_closure` establishes that breadth-first:

- **Level 0.** Two kinds of row:
  - every exported row with bit 0 of `st_value` set and a symbol size;
  - every internal row whose address with bit 0 set is the in-place value of an `R_ARM_RELATIVE` relocation. With `DT_REL` the addend is the word in place, so the loader turns it into an address, and bit 0 is the interworking mark of Thumb code.
- **Level k+1.** Every internal row that is the exact target of a confirmed `BL` reached by recursive descent from a level-k row. A Thumb `BL` stays in Thumb state. `BLX #imm` switches to A32 and is never a witness.

The witness recorded for an internal row is the lowest confirmed `BL` site over all Thumb-known callers. The record names the caller, its own Thumb evidence (`dynsym-export`, `relative-thumb-pointer` or `direct-bl`) and its level. A pointer alone never admits a row.

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| exported rows (level 0) | 2,997 | 1,850 |
| internal rows with an `R_ARM_RELATIVE` Thumb pointer (level 0) | 8,870 | 19,683 |
| internal rows reached by `BL` (levels 1..16 / 1..14) | 13,521 | 18,161 |
| internal rows with a confirmed `BL` entry witness | 14,324 | 21,742 |

### Already-cited exclusion

As in `avcam_leaf_specs --cited-rev`, an internal row is not admitted when any address in its row is written in a tracked text file at the cited commit (`6935d039`). The pattern is broader than the av-cam one, so the exclusion can only grow. It matches:

- `0x` followed by 1 to 8 hex digits;
- a bare 8-digit hex token;
- a 7- or 8-digit decimal.

The result is 8,770 cited addresses inside libmpr.so's `.text` and 10,812 inside libObj.so's. Exported rows are not tested against this set, because every export is already listed in the shards. Their rule is that every export item must be `LOCATED`.

### Step 1: internal leaves

The rules are exactly those of E2743 (`elf_leaf_specs.prove_leaf`, shared with the E2743 path):

- the E1966 derivation and budgets (160 instructions, 320 steps, 32 paths, 96 events, 160 expression nodes);
- Unicorn replay on path, boundary, alias and 64 random inputs, with the entry address as seed;
- the shared-object rules (`load-base-dependent`, `relocated-code`, `relocated-literal`, literal words in a non-writable segment);
- a contract line of at most 480 characters with no raw carry term;
- no body that shares a halfword with another proven body or with an E2743 body.

### Step 2: call DAGs, level by level

`elf_dag_specs` calls `thumb_dag_contract.derive_dag` and `thumb_leaf_replay.prove` exactly as `avcam_dag_specs` does. It uses the default `DagLimits` (512 instructions, 1,280 steps, 32 paths, 320 events, 240 expression nodes, call depth 12, 24 callees). The code range is `.text`. The engine is unchanged: it decodes, derives and replays the entry and every reachable callee instruction from the original bytes, with no synthesized callee return.

On top of the engine, the level rules are:

- **Level 0** is the set of recorded leaves: 256 + 777 = 1,033 rows in libmpr.so and 327 + 1,939 = 2,266 rows in libObj.so.
- **Level n** examines every candidate row whose `BL` targets (permissive walk of its own row) are all entries of lower-level functions. A row is admitted when all of these hold:
  - every `BL` callee the engine executes is such an entry (otherwise `callee-not-proven`);
  - every executed instruction outside its own row lies inside the row of such a function (a tail branch into a proven function; otherwise `branch-target-not-proven`);
  - it executes at least one callee or crosses its row (otherwise `pure-leaf`, which belongs to step 1);
  - it meets the shared-object rules over every executed instruction and literal;
  - it meets the 480-character and raw-carry rules;
  - its body inside its own row shares no halfword with another recorded body.
- A candidate is an exported row (Thumb `st_value`, symbol size, all export items `LOCATED`, all owned by one shard) or an internal row with the `BL` entry witness above that is not already cited.
- A row rejected for `callee-not-proven` or `branch-target-not-proven` is examined again at the next level. The iteration stops when a level admits nothing.
- **Imports.** A call to an import goes through the PLT, which lies outside `.text`. The engine rejects it: `BLX #imm` into `.plt` is an `indirect-call`. The adapter reports it as `plt-call`. Such a call blocks admission.

### Grading

The rules follow E2743's `apply`, and both steps are idempotent (a second `apply` changes nothing):

- **Exported DAG rows.** Each export item moves `LOCATED -> SPEC_READY` with evidence `["E2745"]`. The index must have a row at the address, in the same shard, under the first symbol name. The function row then moves `located -> spec_ready`, but only where the shard's `located` count equals its number of addresses whose items are all `LOCATED`. That holds for every shard touched here (M1B, M1C, M2F, O1C, O9R). It does not hold for M2D, where no row was proven.
- **Internal rows** (internal leaves and internal DAG rows). Each moves one row of its shard from `unmapped` to `spec_ready`. Every such row must be an unnamed index row of the recorded shard.

No item above `LOCATED` and no function row graded earlier is changed.

## Results

### Step 1: internal leaves

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| internal rows examined | 34,579 | 58,362 |
| rejected: call | 28,663 | 47,458 |
| rejected: target outside the row (tail branch or shared tail) | 2,760 | 4,308 |
| rejected: relocated literal word | 439 | 33 |
| rejected: load-base-dependent PC value | 2 | 693 |
| rejected: indirect branch | 278 | 543 |
| rejected: system or coprocessor instruction | 11 | 324 |
| rejected: step / path / event budget, body or expression too large | 210 / 126 / 0 / 17 / 8 | 93 / 70 / 8 / 43 / 4 |
| rejected: stack address escapes, variable stack address, uninitialized stack read | 28 / 2 / 1 | 5 / 0 / 0 |
| rejected: path not witnessed by any replayed input | 22 | 9 |
| rejected: unsupported instruction, non-argument input | 2 / 1 | 3 / 0 |
| proven but no confirmed `BL` entry witness (left out) | 1,116 | 2,720 |
| proven but already cited at `6935d039` (left out) | 31 | 51 |
| proven but contract longer than 480 characters / raw carry term (left out) | 81 / 4 | 57 / 1 |
| proven but body overlaps a recorded body (left out) | 0 | 0 |
| **proven and recorded** | **777** | **1,939** |
| caller's Thumb evidence: export / relocated pointer / `BL` | 26 / 242 / 509 | 75 / 417 / 1,447 |
| paths, all replayed | 1,328 | 2,426 |
| Unicorn inputs (path / boundary / alias / random) | 1,328 / 4,793 / 557 / 49,711 | 2,426 / 3,963 / 1,313 / 124,091 |
| memory accesses compared | 406,146 | 863,726 |
| rows with literal words (none relocated) | 59 | 41 |

Shapes, libmpr.so: setter 173, getter 156, update 94, getter+branch 83, update+branch 75, arithmetic+branch 53, setter+branch 46, no-op 43, arithmetic 27, constant 22, setter+loop 2, getter+loop 2, update+loop 1. libObj.so: setter 635, getter 471, update 218, arithmetic 194, no-op 131, update+branch 113, getter+branch 86, arithmetic+branch 45, constant 25, setter+branch 17, getter+loop 2, update+loop 2.

### Step 2: call DAGs, per level

A row is counted at every level at which it was examined.

| Level | Library | Examined | Admitted (exported + internal) | Main rejections |
| ---: | --- | ---: | ---: | --- |
| 1 | libmpr.so | 2,566 | 98 (4 + 94) | plt-call 1,187; pure-leaf 506; indirect-call 256; step-budget 206; path-budget 107; already-cited 88; branch-target-not-proven 37; stack-address-escapes 21; callee-not-proven 16; expression-too-large 16; longer than 480: 10; 18 others |
| 2 | libmpr.so | 64 | 7 (1 + 6) | branch-target-not-proven 35; callee-not-proven 16; longer than 480: 3; plt-call 2; already-cited 1 |
| 3 | libmpr.so | 51 | 0 | branch-target-not-proven 35; callee-not-proven 16 (stop) |
| 1 | libObj.so | 5,813 | 458 (11 + 447) | plt-call 3,504; indirect-call 502; pure-leaf 473; already-cited 325; step-budget 114; branch-target-not-proven 110; system-or-coprocessor 77; path-budget 66; call-depth 53; stack-address-escapes 51; callee-not-proven 32; load-base-dependent 11; longer than 480: 8; 29 others |
| 2 | libObj.so | 245 | 77 (1 + 76) | branch-target-not-proven 110; callee-not-proven 30; plt-call 11; indirect-call 4; longer than 480: 3; stack-address-escapes 3; 7 others |
| 3 | libObj.so | 159 | 3 (0 + 3) | branch-target-not-proven 109; callee-not-proven 30; plt-call 10; already-cited 3; load-base-dependent 2; 2 others |
| 4 | libObj.so | 139 | 0 | branch-target-not-proven 109; callee-not-proven 30 (stop) |

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| candidates (exported + internal) | 16,288 (2,741 + 13,547) | 21,326 (1,523 + 19,803) |
| never examined (a `BL` target never entered the proven set) | 13,711 | 15,391 |
| final outcome plt-call / indirect-call / pure-leaf / already-cited | 1,189 / 256 / 506 / 89 | 3,525 / 506 / 473 / 330 |
| **admitted call-DAG rows** | **105** (5 exported, 100 internal) | **538** (12 exported, 526 internal) |
| call depth 0 (tail branch only) / 1 / 2 / 3 | 22 / 79 / 4 / 0 | 41 / 422 / 74 / 1 |
| paths, all replayed | 188 | 661 |
| Unicorn inputs (path / boundary / alias / random) | 188 / 541 / 134 / 6,720 | 661 / 803 / 458 / 34,429 |
| memory accesses compared | 125,524 | 658,516 |
| executed instructions (own row) | 2,112 (1,150) | 9,685 (5,376) |

Shapes, libmpr.so: update 25, getter+branch 24, update+branch 20, setter 14, getter 7, no-op 5, setter+branch 4, arithmetic 4, constant 1, arithmetic+branch 1. libObj.so: setter 231, getter 153, getter+branch 60, update 35, arithmetic 31, update+branch 21, constant 4, setter+branch 1, no-op 1, arithmetic+branch 1.

No `replay-mismatch` occurred in either step.

### Grading and dashboards

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| export items `LOCATED -> SPEC_READY` (E2745) | 5 (M1B 1, M1C 3, M2F 1) | 12 (O1C 5, O9R 7) |
| function rows `located -> spec_ready` | 5 | 12 |
| function rows `unmapped -> spec_ready` (internal) | 877 in M9R (777 leaves + 100 DAG) | 2,465 in O9R (1,939 leaves + 526 DAG) |
| `functions` metric (dashboard) | 2.517 % -> 4.861 % | 1.178 % -> 5.287 % |
| overall maturity (dashboard, regenerated at `6935d039` -> this record) | 17.57 % -> 18.30 % | 20.08 % -> 21.41 % |

The progress files committed at `6935d039` show 15.19 % and 16.05 %. They predate the import-provider data of E2741 (`import-providers.json`, `imports` metric 0.31 % -> 12.21 % and 4.76 % -> 24.90 %). Regenerating the dashboards at `6935d039` without this record already gives 17.57 % and 20.08 %, and `--check` passes in both states. The change caused by this record alone is the `functions` and `exports` metric shown above.

Ledgers. Each holds addresses, sizes, contracts and digests, but no firmware bytes:

- `docs/libmpr-map/internal-leaf-functions.jsonl` and `docs/libobj-map/internal-leaf-functions.jsonl` hold the internal leaves. These are sibling files: the E2743 `leaf-functions.jsonl` files are unchanged. The fields are those of E2743, with `origins ["arm-exidx"]` and the `direct-bl` witness. The method string in `proof` is shorter than E2743's so that the libObj.so ledger (1,957,129 bytes) stays under the repository's 2 MiB limit for tracked files.
- `docs/libmpr-map/dag-functions.jsonl` and `docs/libobj-map/dag-functions.jsonl` hold the DAG rows, with `level`, `callees` and `max_call_depth`.

## Worked examples

| Library | Entry | Row, witness | Contract | Receipt |
| --- | --- | --- | --- | --- |
| libmpr | `0x0019481a` | internal leaf, 22-byte row; `BL` at `0x00195932` from `0x001958e8` (Thumb-known at level 2) | `in r1,r2; ret r0=r1 \| (r2*0x100); stack 8; return by pop pc` | `add1e030...` |
| libmpr | `0x001cfdb0` | internal leaf; `BL` at `0x0019c176` from `0x0019beac` | `in r0,r1; if r1 != 0x10 { if r1 <=s 0xf { ret r0=u32[r0+r1*4+4] } else { ret r0=0 } } else { ret r0=u32[r0+0x44] }; stack 8; return by pop pc` | `d88b62e0...` (3 paths) |
| libObj | `0x0012aafc` | internal leaf; `BL` at `0x0012abf8` from `0x0012ab18` | `in r1,r2,r3; if u16[r1+4] <u r2 { ret r0=0 } else { if u16[r1+6] <u r3 { ret r0=0 } else { ret r0=1 } }; stack 8; return by pop pc` | `46ab4d73...` (3 paths) |
| libmpr | `0x00195b94` | DAG level 1, internal; callee `0x0019481a` (the leaf above); caller `0x00195d58` is Thumb-known through a relocated pointer | `in r1; if sx16(u8[r1+1] \| (u8[r1]*0x100)) == 0xffff8000 { ret r0=0xffff8000, ... } else { if (((u8[r1+1] \| (u8[r1]*0x100))+0x270f) & 0xffff) <=u 0x4e1e { ret r0=sx16(...), ... } else { ret r0=0xffff8000, ... } }; stack 16` | `7e0f74f4...` (3 paths) |
| libmpr | `0x0020d4c4` | DAG level 2, export `smf_AviApi_SetThumbPictFileAccessFlag` (M1C); `cbz r0` then `b.w 0x00211738`, the level-1 export `smf_AviEn_SetThumbPictFileAccessFlag`, which calls the leaf `0x0022136a` | `in r0,r1; if r0 == 0 { ret r0=4 } else { if u8[r0] != 1 { ret r0=0x11 (clobbers r3) } else { u32[u32[r0+0x18]+0xc]=r1; u32[r0+0x14]=r1; ret r0=0 (clobbers r3,lr) } }; stack 24; return by pop pc` | `2d702da3...` |
| libmpr | `0x005423cc` | DAG level 1, export `FeaIf::NewDvdDcfMMgr(...)` (M1B); depth 0: `mov r0, r1; mov r1, r2; pop.w {r7, lr}; b.w 0x007a992c`, an E2743 exported leaf | `in r2; ret r0=5, r1=r2; stack 8; return by pop pc` | `4ba0fbb8...` |
| libObj | `0x00578fa4` | DAG level 1, export `TsDynamicArray_init` (O9R); callee `0x00578f28` | `in r0,r1,r2,r3; t0=u32[sp]; t1=u32[sp+4]; if r0 == 0 { ret r0=2, r1=0 ... } else { u32[r0]=0; u8[r0+0x14]=1; u32[r0+0x20]=r2; u32[r0+0xc]=0xa; ... u32[r0+0x2c]=t1; ret r0=0, r1=1 ... }; stack 48; return by pop pc` | `2a6c6aee...` (2 paths) |
| libObj | `0x00a23434` | DAG level 3, internal; callees `0x00a21cca`, `0x00a21cd6` (depth 2) | `in r0; t0=u32[r0]; t1=u32[r0+8]; u32[r0]=t0+4; if (t0-t1) != 0xfffffffc { ret r0=r0 (clobbers r2) } else { t2=u32[r0+0xc]; t3=u32[t2+4]; u32[r0+0xc]=t2+4; u32[r0+4]=t3; u32[r0+8]=t3+0x200; u32[r0]=u32[r0+4]; ret r0=r0, r1=t2+4 (clobbers r2,lr) }; stack 40; return by pop pc` | `ac88216f...` |

Contracts shortened with `...` above are complete in the ledgers. The C++ names are demangled for reading; the ledgers keep the mangled names.

Rejection examples, libmpr.so:

- `avi_sdk_SetThumbPictFileAccessFlag` (`0x001a5a34`) reaches `blx #0x19267c` at `0x001a5000`, a `.plt` entry, and is rejected as `plt-call`.
- `CS_AviAcsr::GetDCFDateValidFileAccessPathList` (`0x001b3e54`) reaches `blx #0x192210` at `0x00259a40`, and is rejected the same way.

## Reproduce

```
PY=python   # Python 3.14.5 with capstone 5.0.7, unicorn 2.1.4
LIB=<extracted updater>/0700_part_image/dev/nflasha15_unpacked/lib
OUT=<scratch dir outside the worktree>
$PY -m tools.research.libmpr_indexer build "$LIB/libmpr.so" --out "$OUT/idx-libmpr"
$PY -m tools.research.libobj_indexer build "$LIB/libObj.so" --out "$OUT/idx-libobj"
# from the parent commit 6935d039 (E2743), for each library (libmpr / libObj.so shown for libmpr):
$PY -m tools.research.elf_leaf_specs scan-internal libmpr "$LIB/libmpr.so" --db "$OUT/idx-libmpr/libmpr_map.sqlite" --out "$OUT/run1" --cited-rev 6935d039 --jobs 12
$PY -m tools.research.elf_leaf_specs ledger-internal libmpr "$OUT/run1/libmpr_internal_leaf_scan.json"
$PY -m tools.research.elf_dag_specs scan libmpr "$LIB/libmpr.so" --db "$OUT/idx-libmpr/libmpr_map.sqlite" --out "$OUT/run1" --cited-rev 6935d039 --jobs 12
$PY -m tools.research.elf_dag_specs ledger libmpr "$OUT/run1/libmpr_dag_scan.json"
$PY -m tools.research.elf_dag_specs apply libmpr --db "$OUT/idx-libmpr/libmpr_map.sqlite"
# (same five commands for libobj with $LIB/libObj.so and idx-libobj)
$PY -m tools.research.libmpr_dashboard --out docs/libmpr-map
$PY -m tools.research.libobj_dashboard --out docs/libobj-map
# at this commit, for each library:
$PY -m tools.research.elf_leaf_specs verify libmpr "$LIB/libmpr.so" --db "$OUT/idx-libmpr/libmpr_map.sqlite"
$PY -m tools.research.elf_leaf_specs verify-internal libmpr "$LIB/libmpr.so" --db "$OUT/idx-libmpr/libmpr_map.sqlite" --jobs 12
$PY -m tools.research.elf_dag_specs verify libmpr "$LIB/libmpr.so" --db "$OUT/idx-libmpr/libmpr_map.sqlite" --jobs 12
```

The DAG scan must run before `apply`, because it reads the export states of the shards. Each `verify` prints:

| Command | libmpr.so | libObj.so |
| --- | --- | --- |
| `elf_leaf_specs verify` (E2743, unchanged) | `verified 256 ledger rows: {...}` | `verified 327 ledger rows: {...}` |
| `elf_leaf_specs verify-internal` | `verified 777 internal leaf rows: {'M9R': 777}` | `verified 1939 internal leaf rows: {'O9R': 1939}` |
| `elf_dag_specs verify` | `verified 105 call-DAG rows: {'M1B': 1, 'M1C': 3, 'M2F': 1, 'M9R': 100}` | `verified 538 call-DAG rows: {'O1C': 5, 'O9R': 533}` |

What each verify does:

- `verify-internal` recomputes the Thumb closure and the witnesses from the image. It re-derives and replays every internal leaf and requires the fresh record to equal the tracked one field for field. It checks that every row is an unnamed index row of its shard and is counted out of `unmapped`.
- `elf_dag_specs verify` re-proves the DAG rows level by level, each level against level 0 plus the lower levels only. It requires equal records and disjoint own-row bodies. It checks every exported DAG item (`SPEC_READY`, `["E2745"]`, in the record's shard), the index rows and the internal shard counts.

Receipts, identical across two runs. Two complete runs (`run1`, `run2`) of both scans gave byte-identical scan files:

| | libmpr.so | libObj.so |
| --- | --- | --- |
| internal leaf scan file SHA-256 (run1 = run2) | `986ab7cabd2815c5f07bc6a4d8a0731ce9dd3ee6e7e6341c17c9c6c7ad4c0abc` | `0af0553e73cfa3986ab475357961a487c6ed2175444512ec9be91a85069acff8` |
| DAG scan file SHA-256 (run1 = run2) | `632826c074ff0d76ba0d937ad23272ace51c7d1d280418291372f025fe8fb857` | `afb56bebe3933663f2cdf427ea9c361585bf733315ca38724bb4ea169d725315` |
| SHA-256 of the `va receipt_sha256` list, internal leaves | `df8ac14deb2711310ef0871ea6995bea72bfb3a4f6a08d4b53c6dda57c490c43` | `0c607b0585ee030d2bc2522a2c1a23820727cfd35291cedb747113e229f41886` |
| SHA-256 of the `va receipt_sha256` list, DAG rows | `ad5271b5add1c34bcc6446a571640c7a63a2b1e9a5b0cbd9d2d648ecb3141de6` | `26f8898bbc6e383cf2ad45d5e1d035821f5b6942dd30b20ac6f4bec84b4aaf60` |
| `internal-leaf-functions.jsonl` SHA-256 | `70c6a8138f021f0fdf53b199cf62a2c8ea555323a9ca3234d34cd21b977c2699` | `1e58a7bfae1246281b52bed45f8dd6297e3c96b5003062d998e1668f2a21612c` |
| `dag-functions.jsonl` SHA-256 | `8fe4c0385a1fa4cda095a5245d21a7f5d78fd2d0a14255d34abcfd075d580409` | `6c3c5ce4d6c112820a0b4ac23548708fcc015a4b50a1efcb770d82c9fe4d8c33` |

## Not established

- **Thumb state of a caller.** A calling row counts as Thumb code when:
  - it is an exported Thumb symbol;
  - an `R_ARM_RELATIVE` word holds its address with bit 0 set;
  - or it is reached by `BL` from such a row.

  The pointer rule assumes the toolchain sets bit 0 only for Thumb code addresses. Data that happens to be relocated with an odd value equal to a row address would also count. Callers that are only called through computed pointers (`adr`, GOT-relative arithmetic) are not Thumb-known, so internal rows called only from such callers have no witness. A raw scan of every `BL` encoding in `.text` hits 21,096 internal rows of libmpr.so and 33,144 of libObj.so, which is 6,772 and 11,402 more than the witnessed rows. That raw scan is not used for admission.
- **Row bounds.** An internal row is bounded by the next `.ARM.exidx` row. A body that runs past the next start would be rejected, not mis-described. A body that ends before the next start leaves the rest of the row (literal pool, padding) unexamined; it is not graded as anything else.
- **Load base and imports.** As in E2743, every contract holds at load base 0 under the dynamic tables as read. Imports are never modelled. A row whose engine path reaches a `.plt` call is rejected, so no contract depends on another library.
- **Already-cited set.** Only text tracked at `6935d039` was read. Other open pull requests were not available offline, so an address described only in an unmerged pull request is not excluded.
- **Meaning.** Nothing is said about callers, object layout beyond the accessed offsets, or the meaning of constants and offsets. The symbol names are the exporter's names. The level structure says only which recorded functions a contract executes. The engine still replays every executed callee instruction, so a contract does not rely on the callees' recorded contracts.
- **Coverage.** Not examined or not admitted:
  - 33,802 libmpr.so and 56,423 libObj.so internal rows were not admitted as leaves;
  - 13,711 and 15,391 candidates were never examined as DAGs, because a `BL` target never entered the proven set;
  - rows proven but left out: no witness, already cited, longer than 480 characters, raw carry term.

  The M2D function rows (located/decompiled split not known row by row) were not touched.
- **Replay inputs.** Replay inputs exercise each path; completeness comes from the symbolic derivation, exactly as in E1966 and E7001.
