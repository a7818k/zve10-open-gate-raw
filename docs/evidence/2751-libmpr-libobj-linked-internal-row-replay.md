# E2751 - Linked replay of the internal function rows of libmpr.so and libObj.so

2026-11-30. Offline analysis of shared objects from the packaged ILCE-6400 2.00 updater. No camera, USB or network access.

E2745 graded internal (`.ARM.exidx`-only) function rows whose contract stays inside the library; E2749 graded the LOCATED exports with each library's `DT_NEEDED` closure linked. This record runs E2749's two tiers over every internal row that E2745 did not grade: 33,702 rows of libmpr.so (shard M9R) and 55,897 rows of libObj.so (shard O9R), all of them `unmapped` before this record. Every row was examined, in address order; there is no remaining prefix.

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| internal rows examined | 33,702 | 55,897 |
| **SPEC_READY** | **6** | **162** |
| **DECOMPILED** | **6,093** | **12,798** |
| left `unmapped` | 27,603 | 42,937 |

No export item, ABI item, tag, import or row already `DECOMPILED` or `SPEC_READY` is changed. No row is lowered.

## Inputs

| Input | SHA-256 |
| --- | --- |
| `nflasha15_unpacked/lib/libmpr.so` (12,740,352 B) | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libObj.so` (20,860,436 B) | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| the 17 / 42 files of the two linked sets | pinned in `elf_linked_specs.PINS`, listed in E2749; set digests `cd300023...` / `42fe4979...` (symbolic layout) and `ac5c0ea1...` / `16c395a2...` (run layout), unchanged |
| map indexes (`libmpr_indexer build`, `libobj_indexer build`) | 37,576 and 60,213 function rows; image hash checked through the `meta` table |
| provider table `docs/*-map/import-providers.json` (E2741) | every import's binding cross-checked again (586 and 1,919) |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4. The tool is `tools/research/elf_linked_specs.py`, extended with the subcommands `scan-internal`, `ledger-internal`, `apply-internal`, `decode-internal` and `verify-internal`. The E2749 code paths (`symbolic_tier`, `concrete_tier`, `Machine`, `decode_row`, the linked sets and the export subcommands) are unchanged, and the E2749 export verify still passes (Verification). New in the internal path: `pointer_witnesses` and `text_literal_load` (the pointer witness and its `.text` load check, below). Unit tests: `tests/test_elf_linked_internal.py` (15 tests).

## Method: deltas from E2749

Both tiers are E2749's, call for call: `symbolic_tier` (E7001 engine across the PLT, then the E1966 replay that must witness every path and execute every decoded instruction, which is the E2745 coverage rule) and `concrete_tier` (complete own-row decode with the E7020 limits, four labelled profiles, original-code linked Unicorn runs, at least two clean returns, every own instruction executed in a clean run is a decoded one, and the `startup_state` flag). The deltas are about which rows are examined and how a row is admitted.

### Rows, entries and bounds

- **Rows.** Every function row of the index with no export on it (`name` is NULL), minus the 877 and 2,465 rows E2745 graded (its `internal-leaf-functions.jsonl` and the `arm-exidx` rows of `dag-functions.jsonl`). In both residue shards this is exactly the `unmapped` count before this record (34,579 - 877 = 33,702; 58,362 - 2,465 = 55,897), and all of these rows are in M9R and O9R.
- **Entry.** The row address. The tool requires it to be an exact `.ARM.exidx` row start (`libmpr_image.decode_exidx_functions`, recomputed from the image); a row that is not would be left with `not-an-exidx-row-start`. All 89,599 rows are exact row starts.
- **Bound.** As E2745: the next function row (exidx start or export), or the end of `.text`. The decode may not leave `[entry, bound)`.
- **Merged unwind rows.** The linker merges adjacent `.ARM.exidx` entries with identical unwind data, so one row can cover several functions, and a function inside a row that does not start it has no index row of its own. Such a function is never graded here, because only index rows are examined. If the entry's own control flow reaches it inside the bound (fall-through or an in-row branch), its instructions are part of the entry's decode. If it is called (`BL` to an address inside a row that is not a row start), it is a direct callee: recorded in the decode and executed as original code in the runs, not graded. The graded rows' decodes call 1,207 (libmpr.so) and 2,205 (libObj.so) distinct `.text` addresses that are not index rows: functions inside merged rows, or other entry points inside a row; which of the two each is was not classified. 1 and 14 rows whose decode reaches past their bound are left `unmapped` (`decode-leaves-row`).

### Admission

| Rule | SPEC_READY tier | DECOMPILED tier |
| --- | --- | --- |
| entry witness | E2745 direct-`BL` witness: the exact target of a `BL` reached by recursive descent from a Thumb-known row (`elf_leaf_specs.thumb_closure`, unchanged) | the E2745 `BL` witness, or an `R_ARM_RELATIVE` word whose value is the row address with bit 0 set (`pointer_witnesses`, the places of `ElfImage.thumb_pointers`); a word inside `.text` counts only when an `LDR rX, [pc, #imm]` of its containing row loads it |
| already cited | no address of the row cited (below) | same |
| body overlap | no own-row halfword shared with an E2743/E2745 body, the range of an E2749-graded export, or another graded row | same |
| tier result | `symbolic_tier` proven (needs at least one PLT call, as E2749) | `concrete_tier` decompiled |

A row whose symbolic tier is proven but whose witness is a pointer only is not SPEC_READY. E2745's rule that a pointer alone never admits a row is kept for the SPEC_READY tier only; the DECOMPILED tier admits a pointer witness. Two records support that use:

- E2745 itself takes such a pointer as proof of Thumb state. In its `thumb_closure`, level 0 is the exported Thumb rows plus every internal row whose address with bit 0 set is the in-place value of an `R_ARM_RELATIVE` relocation; those rows are decoded as Thumb callers, and their `BL` targets become level 1. What E2745 does not do is admit the pointed-to row on that pointer alone.
- The av-cam DECOMPILED batch E7023 admits rows on the pointer witnesses of its `WitnessBook` (`tools/research/avcam_dag_specs.py`): 319 `pointer-table` and 173 `data-pointer` rows of that batch.

Here the pointer is a relocated word holding the Thumb-marked address of an exact `.ARM.exidx` start, so the entry is a function start in Thumb state. 1,780 libmpr.so and 3,952 libObj.so DECOMPILED rows rest on a pointer witness; all others and all SPEC_READY rows have a `BL` witness.

**Pointer witnesses by section.** The section of the witness word, from the `witness` field of the `decode-internal` output (Reproduce):

| Section of the relocated word | libmpr.so | libObj.so | av-cam witness kind |
| --- | ---: | ---: | --- |
| `.rodata` | 984 | 57 | data word: `pointer-table` or `data-pointer` |
| `.data.rel.ro` | - | 3,571 | data word: `pointer-table` or `data-pointer` |
| `.data` | 112 | 21 | data word: `pointer-table` or `data-pointer` |
| `.init_array` | 570 | 158 | data word: `pointer-table` or `data-pointer`; also a constructor the loader calls (E2746) |
| `.got` | - | 133 | data word: `pointer-table` or `data-pointer` |
| `.text` (literal pool) | 114 | 12 | `code-literal-pointer` |
| total | 1,780 | 3,952 | |

av-cam's `WitnessBook` calls a data word `pointer-table` when it lies in a table its table finder recognizes and `data-pointer` otherwise; this record does not run that finder, so it does not split the data words. Both libraries carry `DT_TEXTREL`, which is why `R_ARM_RELATIVE` words also sit in `.text`. Such a word is a literal-pool word, and av-cam's `code-literal-pointer` (`WitnessBook._code_pool_witness`) requires a PC-relative literal load of it from its containing row. That kind appears in E7020's batch (2 rows) and not in E7023's DECOMPILED batch.

**The `.text` load check.** The tool checks that condition (`text_literal_load`). The containing row is the index row whose `[start, bound)` holds all four bytes of the word. The row is swept linearly from its start, by the encoded width of each instruction. T1 `LDR Rt, [pc, #imm8*4]` and T2 `LDR.W Rt, [pc, #+/-imm12]` (Rt not `pc`) are read from the bytes; the loaded word `Align(site + 4, 4) +/- imm` must be the witness place, and Capstone must decode the site as `ldr` with base `pc`. A place that fails is refused and the row's next relocated place (address order) is tried; a row with no place left has no pointer witness. Result: every `.text` place the tool tried (the 579 libmpr.so and 122 libObj.so internal rows whose lowest pointer place is in `.text`) has such a load, 0 were refused, and the witness map, the scans and the ledger are unchanged. All 126 graded `.text` witnesses (114 + 12) pass, and none is dropped to `UNMAPPED`. Capstone prints 125 of the load instructions as `ldr` and one (libObj.so) as `ldr.w`. Each load site (containing row, site and instruction text) is written as `witness.load` in the `decode-internal` output, whose SHA-256 is quoted in Reproduce. `verify-internal` repeats the check and requires a load for every graded `.text` witness. The difference from av-cam: its walk is a recursive descent from the containing row that follows direct branches and `TBB`/`TBH` tables, while this sweep is linear. The sweep shows that the load instruction is in the row's instruction stream, not that it is reached from the row start. A scratch check (not committed) used a recursive descent from the row start that follows direct branches only, with no table. It misses 22 of the 126 load sites. The ones read were behind a `TBB` switch (libmpr.so places `0x5124b0`, `0x512570`) or in a later function of a merged unwind row (`0x7e8bac`..`0x7e8bb4`).

**Already-cited set.** E2745 excluded every row with an address written in tracked repository text at commit `6935d039`. This record keeps that set and adds every tracked text file at the base commit `0b720f9a` (E2749) outside `docs/libmpr-map/` and `docs/libobj-map/`: 8,770 + 4,558 cited addresses in libmpr.so's `.text` (10,351 distinct) and 10,812 + 6,549 in libObj.so's (13,275 distinct). The set is a superset of E2745's. The two map directories are left out at the base commit only. Since `6935d039` they gained generated files that write tens of thousands of decode, witness, return and cross-reference addresses: E2742 `tag-xrefs.jsonl`, E2745 `internal-leaf-functions.jsonl` and `dag-functions.jsonl`, E2746 `abi-tables.json` and E2749 `linked-functions.jsonl`. Taking all text at the base commit instead (measured once, not used) gives 67,257 and 86,108 cited addresses and excludes 6,333 and 7,691 witnessed rows instead of 1,491 and 2,411. Evidence records, the knowledge map and every other text stay in the set. 1,491 and 2,411 witnessed rows are left `unmapped` as `already-cited`.

This carve-out is wider than the av-cam precedent. E7020's tool (`avcam_linked_v2_specs.tracked_texts_excluding_ledgers`) leaves out only the per-function ledgers whose names start with `dag-functions`, `linked-functions`, `linked-v2-functions` or `linked-decompiled-functions` (`.jsonl`). In these maps at `0b720f9a` that is `dag-functions.jsonl` and `linked-functions.jsonl`; the other map files would stay in the cited set. The difference matters for graded rows. 1,021 libmpr.so and 1,203 libObj.so graded rows have an address inside their row that is written only in the left-out map text at `0b720f9a`. Under E7020's rule, 953 and 953 of them would have been excluded as `already-cited`. The carve-out is kept as applied, and no grade changes here. By file (graded rows; a row can be in several files; scratch check, not committed):

| File at `0b720f9a` | libmpr.so | libObj.so | What the mention is |
| --- | ---: | ---: | --- |
| `abi-tables.json` (E2746) | 570 | 160 | the row is an `init_array` target (`init.init_array.entries[]`: `word`, `target`, `exidx_row_start`) |
| `tag-xrefs.jsonl` (E2742) | 261 | 343 | the row holds a code reference to a tag string (`code_refs`; 2 libObj.so rows also in `unverified_sites`) |
| `internal-leaf-functions.jsonl` (E2745) | 129 | 461 | the row is the caller in an E2745 row's `BL` entry witness (`entry_witness.site`, `entry_witness.caller`) |
| `linked-functions.jsonl` (E2749) | 52 | 178 | the row is a direct callee (51 / 149), tail-branch target, run address or `spec_ready_blocker` of an E2749 export |
| `dag-functions.jsonl` (E2745) | 23 | 107 | the row is the caller in an E2745 DAG row's `BL` entry witness |
| any of them | 1,021 | 1,203 | |

None of these mentions grades the row, so grading it here does not conflict with those records. E2746 lists the `init_array` targets and states that their bodies are not graded there. E2742 raises `[TAG]` items to `LOCATED` and changes no function row. E2745's two ledgers do grade internal rows (877 + 2,465), but those rows are excluded here by row (Rows), not by citation; they name the rows graded here only as the caller holding a witness `BL` site. E2749's ledger grades exports, which are never examined here, and names these rows only as callees or run addresses.

### Grade application

The residue shards keep internal rows as counts only, as for E2745 (`functions.states` is empty). `apply-internal` moves `unmapped -> decompiled` and `unmapped -> spec_ready` by the ledger's counts. It acts only when the shard's `unmapped` count equals `unnamed rows - E2745 rows` (before) and does nothing when it already equals `before - E2751 rows` (after); any other value is refused. Every ledger address must be an unnamed function row of the index. A second `apply-internal` prints nothing.

E2745's own `apply_internal` (`elf_leaf_specs`) refused any `unmapped` count below `unnamed - E2745 rows`. Below that value it now accepts exactly one count, `unnamed - E2745 rows - E2751 rows` (after E2751), and leaves the shard alone. It reads the E2751 row counts from `linked-internal-index.json` only when the file's SHA-256 equals the pin for the index's library (`LINKED_INTERNAL_INDEX_SHA256`: `3b6ab2c5...` and `b1586ba2...`, the index hashes below). Any count in between and any index with another hash are refused. Its own range (from `unnamed - E2745 rows` up to `unnamed`, E2745's application) is unchanged, so re-running E2745's apply after E2751 is a no-op. Unit tests cover the before, after, in-between and out-of-range counts and a changed or unpinned index.

### Ledger format

Each map holds `linked-internal-index.json`, the ledger parts `linked-internal-<shard>-<nn>.jsonl` (5,000 lines each, in address order), and `linked-internal-spec-ready.jsonl`. The index lists each part with its row count, first and last address, byte size and SHA-256; `read_internal_ledger` refuses a part whose hash differs. A part line is a JSON array:

`[va, state D|S, witness "bl <site>"|"ptr <place>", decoded own instructions, own instructions executed in clean runs, decode_sha256, body_sha256, outcomes, startup_state, receipt_sha256]`

- `outcomes` has one character per profile, in the order `args-zero`, `this-object-zero`, `args-object-zero`, `args-object-self`: `R` return, `A` return with an ABI violation, `F` fault, `X` instruction budget, `S` svc, `T` tls, `K` kernel user helper, `U` unbound import, `I` indirect call, `B` indirect branch, `Z` unapplied relocation, `E` another exception.
- `startup_state` is `0` or `[clean runs, startup zero reads of the first clean run, first such address]` (E2749 semantics).
- For a `D` line, `receipt_sha256` is E2749's concrete receipt (entry, canonical decode, summary, every run with its trace digest, profiles, budget, run-layout digest).
- For an `S` line it is the symbolic receipt; the full E2749 SPEC_READY fields (contract, callees, PLT calls with providers, body and literal digests, proof) are in `linked-internal-spec-ready.jsonl`.

**Exact decode addresses.** The ledger carries digests only (`decode_sha256`, `body_sha256` and the receipt), not the callee, branch and return addresses. To recover them, run `decode-internal` (Reproduce: index build, then `decode-internal <library> "$DEV" --db ... --out ...`). For every graded row it recomputes the canonical own-row decode and requires its `decode_sha256` and `body_sha256` to equal the ledger line. It writes one JSON line per row, in address order, with:

- `va`, `state` and `index_size`;
- `witness`: `bl` with its site, or `ptr` with its place and section, plus, for a `.text` place, `load` (containing row, `LDR` site and instruction text);
- the two digests;
- the decode: `insns` (every instruction address and size), `conditional`, `branches` (in-row edges), `calls` (direct calls), `plt` (site, PLT entry, symbol, provider), `indirect_calls`, `tails` and `returns`.

Two runs gave byte-identical outputs, SHA-256 `31c883b733f521652187e41f2b26f25551ade9d53cd2c2d7dd0cc3efc4c95ba3` (libmpr.so, 6,099 lines) and `481928905ffeb96d6b4d2ae3cec09b686a1773b1a8400b1b794c4d563ef82b76` (libObj.so, 12,960 lines).

## Results

### Per library

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| rows examined (address range) | 33,702 (`0x00193578`..`0x0095dd5c`) | 55,897 (`0x00104928`..`0x00e39c74`) |
| witness: `BL` / pointer only / none | 13,447 / 8,067 / 12,188 | 19,277 / 16,102 / 20,518 |
| **SPEC_READY** (all `BL` witness) | **6** | **162** |
| **DECOMPILED** (`BL` / pointer witness) | **6,093** (4,313 / 1,780) | **12,798** (8,846 / 3,952) |
| left `unmapped`: no entry witness | 12,188 | 20,518 |
| left `unmapped`: already cited | 1,491 | 2,411 |
| left `unmapped`: decode complete, 0 of 4 clean runs | 12,333 | 16,921 |
| left `unmapped`: decode complete, 1 of 4 clean runs | 1,041 | 1,773 |
| left `unmapped`: decode has a register or table branch | 444 | 1,059 |
| left `unmapped`: decode longer than 480 instructions | 105 | 236 |
| left `unmapped`: decode leaves the row / system instruction / undecodable | 1 / 0 / 0 | 14 / 2 / 3 |
| body overlaps a recorded body | 0 | 0 |

The first symbolic rejection of the `BL`-witnessed rows (libmpr.so / libObj.so), the most frequent ones: `indirect-call` 3,584 / 6,856; `unbound-import` 2,371 / 0; `system-or-coprocessor` 2,032 / 990; `step-budget` 1,825 / 3,285; `relocated-literal` 771 / 99; `load-base-dependent` 0 / 2,490; `svc` 618 / 1,156; `no-plt-call` 348 / 1,064 (derived without crossing the PLT, E2745's domain); `path-budget` 317 / 209; `call-depth` 0 / 448; stack rules 341 / 787. Pointer-only rows are `no-direct-bl-witness` (7,523 / 15,168). The full tables are the `summary` of each `linked-internal-index.json`.

| Run outcomes (4 profiles per complete decode) | libmpr.so (77,892 runs) | libObj.so (126,616 runs) |
| --- | ---: | ---: |
| clean `return` | 19,046 | 38,562 |
| `fault` | 38,931 | 46,384 |
| `indirect-call` / `indirect-branch` | 4,368 / 1,722 | 20,305 / 1,369 |
| `unbound-import` | 5,422 | 2 |
| `svc` / `tls` / `kuser-helper` | 2,641 / 3,433 / 2,016 | 8,475 / 2,204 / 8,057 |
| `instruction-budget` / `unapplied-relocation` / other exception | 313 / 0 / 0 | 1,249 / 2 / 7 |

DECOMPILED rows in detail:

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| rows with 2 / 3 / 4 clean runs | 2,390 / 1,605 / 2,098 | 4,241 / 6,313 / 2,244 |
| own instructions executed in clean runs / decoded | 128,965 / 237,369 (54 %) | 170,670 / 312,803 (55 %) |
| rows with every decoded own instruction executed | 3,092 | 9,019 |
| rows whose own row calls the PLT | 474 | 3,455 |
| rows where a clean run executed code of another library | 609 | 2,885 |
| rows flagged `startup_state` | 1,319 | 1,387 |
| rows where at least one clean run has a startup zero read | 1,414 | 1,474 |
| rows where every clean run reads unwritten non-zero own data (not flagged) | 57 | 39 |

**startup_state.** 1,319 of 6,093 libmpr.so and 1,387 of 12,798 libObj.so DECOMPILED rows are flagged. Every clean run of a flagged row reads a zero word of the library's own writable segment that it never wrote, so the row is graded on the unconstructed-state path (E2749; it meets the E7023 partial-branch rule, and the flag changes no grade). The most frequent first reads are `.bss` words with no symbol: libmpr.so `0xca1588` (86 rows), `0xca6a30` (52), `0xce6864` (46); libObj.so `ux::core::ID::ZERO` at `0x13ef7c4` (169), `0x13ecfa8` (89) and `0x13ecf94` (88).

**SPEC_READY.** libmpr.so has 6 SPEC_READY rows. Their PLT calls bind to libc.so.6 (`memcpy` x3, `memset` x2) and libpthread.so.0 (`pthread_mutex_destroy`); they total 9 paths and 163 body instructions. libObj.so has 162, with 197 paths and 3,959 body instructions. Their PLT calls bind to libMWF.so (91 calls, mostly `MWF::ParamStd_Template<...>::GetValue`), libBizFw2.so (31, `AVBIZ::UNIVERSE::ULog_u16x5`), libc.so.6 (21, `memset`), libObj.so itself (19, default-visibility methods) and libmprctrl.so (1).

### Grading and dashboards

| Shard | `functions` before | after |
| --- | --- | --- |
| M9R | unmapped 33,702, located 148, decompiled 92, spec_ready 906 | unmapped 27,603, located 148, decompiled 6,185, spec_ready 912 |
| O9R | unmapped 55,897, located 354, decompiled 173, spec_ready 2,568 | unmapped 42,937, located 354, decompiled 12,971, spec_ready 2,730 |

Dashboards (`libmpr_dashboard`, `libobj_dashboard`); before is the base commit `0b720f9a` (E2749):

| Dashboard | libmpr.so before -> after | libObj.so before -> after |
| --- | --- | --- |
| functions metric | 5.71 % -> 15.46 % | 5.57 % -> 18.60 % |
| ABI, exports, tags, imports | unchanged (73.33, 42.43, 22.29, 12.82 %) | unchanged (65.00, 48.18, 24.55, 24.90 %) |
| overall maturity | 27.11 % -> 30.03 % | 29.72 % -> 33.63 % |

Ledgers:

| File | Lines | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| `docs/libmpr-map/linked-internal-M9R-01.jsonl` | 5,000 | 1,274,181 | `fcd47169b9ba1f88c8bec7ff26ef990140938572521508f01751735dffd802fe` |
| `docs/libmpr-map/linked-internal-M9R-02.jsonl` | 1,099 | 277,984 | `6cb9ef326556c7e1cb70833d1af2d426354457b0c885bead77094f6a9febfd1e` |
| `docs/libmpr-map/linked-internal-spec-ready.jsonl` | 6 | 8,017 | `7799de7c13ced365462f2102f8d92d71911be7f273544f2cc27342fb6147edb3` |
| `docs/libmpr-map/linked-internal-index.json` | - | 4,972 | `3b6ab2c5f513f105ffcd6646d1127c12d66de515aa6da67fcc0eee896842b12b` |
| `docs/libobj-map/linked-internal-O9R-01.jsonl` | 5,000 | 1,259,748 | `4febbce938bd0ae2791d57566612771af66b87524c9182965348fe38791395a5` |
| `docs/libobj-map/linked-internal-O9R-02.jsonl` | 5,000 | 1,268,560 | `6ba03947b32f6565f0867571f58823238b75e21f8ca4a2d629f9885975e63e91` |
| `docs/libobj-map/linked-internal-O9R-03.jsonl` | 2,960 | 744,379 | `01f3e06824abd21bb498290a19fc6054768120d5add1a928d296e4d1b0f41cb2` |
| `docs/libobj-map/linked-internal-spec-ready.jsonl` | 162 | 211,452 | `19552b4c0618512855c452c448bad66a73b70cb6232950db4166d7e8e2896808` |
| `docs/libobj-map/linked-internal-index.json` | - | 5,486 | `b1586ba25f0139b490090a76697100fef0493affbae7e215d9b78c2ce0120549` |

## Spot checks

Each row was read against Capstone disassembly of the pinned files (scratch scripts, not committed), and its witness was checked: the instruction at a `BL` site is `bl #<row>`, the word at a pointer place is `row | 1`. Run details come from a fresh `concrete_tier` run. Addresses are link-time addresses of the target, or `soname+offset`.

| # | Row, state, witness | Decoded code and observation |
| ---: | --- | --- |
| 1 | libmpr `0x0019a37e`, SPEC_READY, `bl` at `0x19a00c` | `push {r3, r4, r7, lr}`; `add.w r0, r0, #0x43`; `movs r2, #2`; `blx 0x192410` (`0x19a38a`; PLT `memcpy`, libc.so.6); `ldrb.w r3, [r4, #0x20]`; `cbnz r3` (`0x19a392`) to `pop {r3, r4, r7, pc}` (`0x19a39e`); otherwise `strb.w r3, [r4, #0x45]`, `adds r3, #1` and `strb.w r3, [r4, #0x20]`. The contract is `t1=u8[r1+1]; u8[r0+0x43]=u8[r1]; u8[r0+0x44]=t1`, then the two paths on `u8[r0+0x20]`, with `ret r0=r0+0x43` (memcpy returns its destination). 2 paths, replayed through libc. Concrete `FFRR`: both zero profiles fault in `libc.so.6+0x60284` reading 0x0 (a NULL source). |
| 2 | libmpr `0x0030687e`, SPEC_READY, `bl` at `0x3068c4` | `push {r3, r4, r7, lr}`; `mov r4, r0`; `blx 0x1928f4` (`0x306884`; PLT `pthread_mutex_destroy`, libpthread.so.0); `mov r0, r4`; `pop` (`0x30688a`). The contract has 3 paths: `if (u32[r0+0xc] & 0x10) != 0 { u32[r0+0xc]=0xffffffff; ... r1=0xffffffff }`, else, if `u32[r0+0x10] != 0`, it returns unchanged; otherwise it sets `u32[r0+0xc]=0xffffffff`. This is glibc's robust-flag and `__nusers` test before `__kind = -1`; the wrapper returns its argument. 3 paths; 76 inputs; 764 accesses compared. |
| 3 | libmpr `0x00339cc4`, DECOMPILED, `ptr` at `0x339d44` | `mov r1, r0`; `ldr r0, [pc, #8]` (the literal at `0x339cd4`); `bl 0x339c3c` (`0x339ccc`); `movs r0, #0`; `pop {r7, pc}` (`0x339cd2`). All four runs return 0 after 23 instructions, with 7/7 own instructions. Flagged `startup_state`: each run has 1 startup zero read, at `0xc37288`. |
| 4 | libmpr `0x001a426e`, DECOMPILED, `bl` at `0x1a4304` | `bl 0x1ca43c` with `(r1, 8, 0x7d)` (`0x1a427e`); `str r6, [r4]`; `str r1, [r4, #4]` with r1 = 0; `blx 0x192e10` (`0x1a428e`; PLT `memset`, libc.so.6) with `(r4 + 8, 0, 0x28)`; `str r5, [r4, #0x30]`; `pop` (`0x1a4294`). Concrete `FRRR`: `args-zero` faults at `0x1a4284` writing 0x0; the three object profiles return `r0 = this + 8` after 76 instructions, 40 of them in libc. 17/17 own instructions. Flagged: 1 zero read at `0xc30620`, inside the callee. |
| 5 | libmpr `0x0019ab10`, DECOMPILED, `ptr` at `0x95fc7c` | `ldrb r3, [r0, #0x14]`; `cbz r3` (`0x19ab16`) to `pop {r7, pc}` (`0x19ab2e`); otherwise `bl 0x1938ba` twice (`0x19ab1a`, `0x19ab20`) and a tail `b.w 0x1938ba` (`0x19ab2a`), each with a literal argument. `FRRF`: `args-zero` faults at the entry reading 0x14. The two zero-object profiles return after 5 instructions. `args-object-self` takes the call path and faults in `0x7ccfcc` reading 0x0. 5 of 12 own instructions run in clean runs, so the call path is decoded but not replayed. |
| 6 | libObj `0x00319f94`, SPEC_READY, `bl` at `0x32223a` | `ldrb r2, [r0, #8]`; `cmp r1, r2`; `beq` (`0x319fa2`) to `mov sp, r7; pop` (`0x319fb8`). Otherwise three zero stack words, then `bl 0x31e5f4` (`0x319fb2`) with `r0 = u32[r0+4]`, a literal and `r3 = r1`. `0x31e5f4` reaches the PLT entry `0x100c00` of `AVBIZ::UNIVERSE::ULog_u16x5` in libBizFw2.so. Then `strb r5, [r4, #8]`. The contract is `if r1 == u8[r0+8] { ret r0=r0 } else { t1=u32[r0+4]; u8[r0+8]=r1 & 0xff; ret r0=t1, r1=0x2003303 }`. 2 paths, 48 body instructions (15 in libBizFw2.so), 3,546 memory accesses compared. |
| 7 | libObj `0x0011fd48`, DECOMPILED, `ptr` at `0x13742d4` | PIC load of a global through the GOT (`ldr`, `ldr`, `add r3, pc`, `ldr r3, [r3, r2]`, `ldr r0, [r3]`, `0x11fd48`..`0x11fd54`); `cbz r0` (`0x11fd56`) skips `bl 0x11f8f2` (`0x11fd58`); `movs r0, #1`; `pop` (`0x11fd5e`). All four runs return 1 after 10 instructions; 10 of 11 own instructions run. Flagged: the pointer read at `0x13ec864` (`.bss`) is 0, so the call never runs. |
| 8 | libObj `0x001052bc`, DECOMPILED, `bl` at `0x1052e6` | A destructor body: the GOT-loaded address + 8 is stored to `[r0]` (`0x1052cc`, the vtable pointer), then `blx 0xfeb68` (`0x1052ce`; PLT `OBJAVBBCBASECLASS::State::~State()` (D2), libBizFw.so), `mov r0, r4`, `pop` (`0x1052d4`). `FRRR`: `args-zero` faults at `0x1052cc` writing 0x0; the three object profiles return `this` after 24 instructions, 9 in libBizFw.so. |
| 9 | libObj `0x0010cf50`, DECOMPILED, `ptr` at `0x131c460` | `bl 0x104e4c` (`0x10cf56`), a getter that returns the global `avbizPrintLevel` through its `R_ARM_GLOB_DAT` slot `0x136e5c8`, bound to libBizFw.so+0x55354. Then `cmp r0, #0`; `ble` (`0x10cf5c`) to `movw r0, #0x111`, `mov sp, r7`, `pop` (`0x10cf70`..`0x10cf76`). Otherwise `blx 0x104694` (`0x10cf6c`; PLT `OBJAVBBCBASECLASS::BizPrintf`, libBizFw.so) with `(0x35, 0, 3, 0x81, format)`. All four runs return 0x111 after 17 instructions; the print block is decoded and not run (9 of 17). Not flagged: the value read is libBizFw.so's startup data, not libObj.so's (Not established). |
| 10 | libObj `0x0012c9f4`, DECOMPILED, `bl` at `0x12cc42` | `add.w r0, r0, #0x90`; `blx 0x104060` (`0x12ca00`; PLT `MWF::ParamArray_Template<unsigned char, 37>::GetValue() const`, libMWF.so); `cbz r0` (`0x12ca06`) to `movs r0, #1; pop` (`0x12ca18`); otherwise `ldrb r2, [r0, u32[r4+0x50]]`, `r0 = u32[r4+0x5c]` and a tail `b.w 0x130c48` (`0x12ca14`). `FRRF`: the zero-object profiles return 1 after 17 instructions (4 in libMWF.so); `args-zero` faults in `libMWF.so+0x20ed8` reading 0x90; `args-object-self` faults at `0x12ca0e` reading 0x800100e0. 10 of 16 own instructions run. |

## Reproduce

```
PY=python   # Python 3.14.5 with capstone 5.0.7, unicorn 2.1.4
DEV=<extracted updater>/firmware.tar_unpacked/0700_part_image/dev
OUT=<scratch dir outside the worktree>
BASE=0b720f9a58181841ea45b8cad9c05987e7360ea8    # the base commit (E2749)
$PY -m tools.research.libmpr_indexer build "$DEV/nflasha15_unpacked/lib/libmpr.so" --out "$OUT/idx-libmpr"
$PY -m tools.research.libobj_indexer build "$DEV/nflasha15_unpacked/lib/libObj.so" --out "$OUT/idx-libobj"
for L in libmpr libobj; do
  DB="$OUT/idx-$L/${L}_map.sqlite"
  $PY -m tools.research.elf_linked_specs scan-internal $L "$DEV" --db "$DB" --out "$OUT/run1" --base-rev $BASE --jobs 12
  $PY -m tools.research.elf_linked_specs scan-internal $L "$DEV" --db "$DB" --out "$OUT/run2" --base-rev $BASE --jobs 7
  shasum -a 256 "$OUT/run1/${L}_linked_internal_scan.json" "$OUT/run2/${L}_linked_internal_scan.json"
  $PY -m tools.research.elf_linked_specs ledger-internal $L "$OUT/run1/${L}_linked_internal_scan.json"
  $PY -m tools.research.elf_linked_specs apply-internal $L --db "$DB"
  $PY -m tools.research.elf_linked_specs decode-internal $L "$DEV" --db "$DB" --out "$OUT/${L}_decode.jsonl"
  $PY -m tools.research.elf_linked_specs verify-internal $L "$DEV" --db "$DB" --jobs 12
done
$PY -m tools.research.libmpr_dashboard --out docs/libmpr-map
$PY -m tools.research.libobj_dashboard --out docs/libobj-map
```

`--base-rev` names the commit whose text (outside the generated map directories) joins E2745's cited set. `--limit N` examines only the first N rows in address order; the index then records the next row. `verify-internal` does the following:

- re-checks every part against the index;
- recomputes the witnesses, the cited set (from the `base_revision` stored in the index) and both tiers for every row of the recorded prefix;
- requires the graded lines, the SPEC_READY records, the prefix bounds and the next row to equal the tracked ones;
- checks the residue shard counts.

Expected output:

| Command | libmpr.so | libObj.so |
| --- | --- | --- |
| `scan-internal` | `33702 internal rows 0x00193578..0x0095dd5c (next None): {'DECOMPILED': 6093, 'SPEC_READY': 6, 'UNMAPPED': 27603}` | `55897 internal rows 0x00104928..0x00e39c74 (next None): {'DECOMPILED': 12798, 'SPEC_READY': 162, 'UNMAPPED': 42937}` |
| `ledger-internal` | `wrote 2 parts ... {'DECOMPILED': 6093, 'SPEC_READY': 6}` | `wrote 3 parts ... {'DECOMPILED': 12798, 'SPEC_READY': 162}` |
| `apply-internal` (first / second) | `M9R: {"decompiled": 6093, "spec_ready": 6}` / nothing | `O9R: {"decompiled": 12798, "spec_ready": 162}` / nothing |
| `decode-internal` | `wrote 6099 decodes to ... (sha256 31c883b7...); 114 .text literal witnesses with their LDR` | `wrote 12960 decodes to ... (sha256 48192890...); 12 .text literal witnesses with their LDR` |
| `verify-internal` | `verified 6099 internal ledger lines: {'DECOMPILED': 6093, 'SPEC_READY': 6}; 114 graded .text literal pointer witnesses, each loaded by an LDR of its row; 0 .text pointer places refused` | `verified 12960 internal ledger lines: {'DECOMPILED': 12798, 'SPEC_READY': 162}; 12 graded .text literal pointer witnesses, each loaded by an LDR of its row; 0 .text pointer places refused` |

Receipts. Two complete scans per library (`run1` with 12 workers, `run2` with 7) gave byte-identical files, and two `decode-internal` runs gave byte-identical outputs. The scans ran before the `.text` load check was added. The check leaves the pointer witness map unchanged (0 places refused), and `verify-internal`, which runs it, reproduces every ledger line. The `decode-internal` outputs are from the current tool, with the `witness` field:

| | libmpr.so | libObj.so |
| --- | --- | --- |
| scan file SHA-256 (run1 = run2) | `f21657d748b622ca3a4393c58c3fffe4001c9ea23e95e539366fa3fa738b05b3` | `30a87738901ebaaa2a8907cf75379963ebde32862e0873924216bc093292443a` |
| `decode-internal` output SHA-256 (two runs equal; 6,099 / 12,960 lines) | `31c883b733f521652187e41f2b26f25551ade9d53cd2c2d7dd0cc3efc4c95ba3` | `481928905ffeb96d6b4d2ae3cec09b686a1773b1a8400b1b794c4d563ef82b76` |
| SHA-256 of the `va receipt_sha256` lines of the graded rows (`"%s %s\n"`, address order) | `d285daf3372fc94105a300242a8a35e6e0ec565f5da0b044cf7eec266a6caee1` (6,099 rows) | `0b3b68ea400ed9ec20b007725b2f340e934b197d1526797e8b96d6926516c42d` (12,960 rows) |

A first pair of scans was replaced, because it labelled ungraded rows with E2749's kept state `LOCATED` instead of `UNMAPPED`. That pair was also byte-identical run to run (`1d288378f4318e1ff7f4b2dce648d1425f5a34e952814a44a293a4f3cb2b054f`, `bcdc9d9ba6bb2bb25252dcefd4fddc4ff29074a45eaf1a278b0f3983e4e47f80`), graded the same rows and wrote the same ledger parts; only the two index files changed.

Wall time on a 14-core host: one `scan-internal` took 3.8 to 4.4 min (libmpr.so) and 5.7 to 7.9 min (libObj.so) with 12 workers, and 4.0 to 6.5 and 7.8 to 10.6 min with 7.

## Verification

On the graded maps:

- `verify-internal`: `verified 6099 internal ledger lines: {'DECOMPILED': 6093, 'SPEC_READY': 6}; 114 graded .text literal pointer witnesses, each loaded by an LDR of its row; 0 .text pointer places refused` and `verified 12960 internal ledger lines: {'DECOMPILED': 12798, 'SPEC_READY': 162}; 12 graded .text literal pointer witnesses, each loaded by an LDR of its row; 0 .text pointer places refused`.
- `decode-internal`, run twice per library: byte-identical outputs `31c883b7...` (6,099 lines) and `48192890...` (12,960 lines), with 114 and 12 `.text` load sites.
- The earlier verifies still pass unchanged:
  - libmpr.so: `elf_leaf_specs verify` 256 rows, `verify-internal` 777, `elf_dag_specs verify` 105, `elf_linked_specs verify` `verified 2725 linked ledger rows: {'DECOMPILED': 914, 'LOCATED': 1811}`;
  - libObj.so: 327, 1,939, 538 and `verified 1507 linked ledger rows: {'DECOMPILED': 465, 'LOCATED': 1028, 'SPEC_READY': 14}`.
- `libmpr_dashboard --check` and `libobj_dashboard --check` pass (overall 30.03 % and 33.63 %).
- `tests/test_elf_linked_internal.py` (15 tests) checks the tier admission on the byte-built fixture, the line rules, part hashing, apply idempotence, E2745's `apply_internal` after E2751 (before and after counts accepted, in-between counts and an index with another hash refused), the `.text` literal load check on hand-encoded T1 and T2 loads, and the tracked parts against their index, the pinned index hashes and the shards.

## Not established

- **Process scope and load-time state.** These are E2749's. The lookup scope is the closure `[target] + BFS order`, not the hosting process's global scope. No constructor, `.init_array` entry or `DT_INIT` ran. Rows flagged `startup_state` (1,319 and 1,387) are graded on the unconstructed path; the paths a constructed library takes are decoded but not replayed.
- **Startup data of other libraries.** The flag covers only the target's own writable segment. A row can read another library's unconstructed data through a GOT slot and select its path on it without being flagged: in spot check 9, the libObj.so print gate reads libBizFw.so's `avbizPrintLevel`. How many rows do this is not counted.
- **DECOMPILED is partial by definition.** 54 % and 55 % of the decoded own instructions of the DECOMPILED rows run in their clean runs. Paths behind faults, stops or unselected branches are decoded, with exact addresses through `decode-internal`, but not replayed. SPEC_READY would need every path. The first symbolic rejection, per row, is in the scan file and summarized in the index; the main blockers are indirect calls, the TLS reads and `SVC` of libc and libpthread, `osal_valloc_msg_wait` (no provider in libmpr.so's closure), the E7001 step budget, and libObj.so's PC-relative global loads (`load-base-dependent`).
- **Pointer witnesses.** 1,780 and 3,952 DECOMPILED rows are admitted on an `R_ARM_RELATIVE` Thumb pointer at an exact `.ARM.exidx` start (E2745's level-0 Thumb proof, E7023's pointer witnesses for DECOMPILED rows). For the 126 `.text` literal words, the load by an `LDR` of the containing row is checked by a linear sweep; that the `LDR` is reached from the row start is not established for 22 of them. That the pointer is used as a call target (and not, for example, compared) is not established per row. E2745's `BL` rule keeps them out of SPEC_READY. A `BL` witness found later would make them eligible.
- **Rows left `unmapped`.** 12,188 and 20,518 rows have no entry witness: no `BL` from Thumb-known code and no relocated Thumb pointer. These include rows reached only through registers or tables, and possibly A32 code. 1,491 and 2,411 witnessed rows are cited in repository text. 13,374 and 18,694 have a complete decode but fewer than two clean runs; their outcomes are in the scan file. The decode refuses 550 and 1,314 (register or table branch, more than 480 instructions, leaving the row, system instruction or undecodable). What would raise more rows: a witness for indirectly reached rows (vtable slots resolved from relocated vtables), a reviewed exclusion list instead of the numeric citation filter, or a constructed-library state as labelled profiles.
- **Merged unwind rows.** Functions inside a merged `.ARM.exidx` row that do not start it have no index row and are not graded. The graded rows alone call 1,207 and 2,205 distinct `.text` addresses that are not row starts; how many of them start a function in a merged row is not established, and calls from ungraded rows were not counted.
- **Instruction support and camera build.** As E2749: Unicorn 2.1.4 semantics are trusted for provider A32 code, and the live camera's libmpr.so differs from the updater build (E0795). Nothing here was compared on the camera.
