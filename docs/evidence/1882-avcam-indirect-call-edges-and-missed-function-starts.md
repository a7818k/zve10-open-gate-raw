# E1882 — Indirect call edges in av-cam and the function starts that the catalogue misses

- **Date:** 2026-11-29
- **Scope:** Offline static analysis of both av-cam builds. No camera access.
- **Why:** 32,410 of the 58,144 Phase 0 candidate functions (E0759) have no direct caller in
  `call_edge`. They are reached through tables, vtables and registered callbacks. Shard workers
  cannot attribute such functions from their neighbours.

## Inputs and tools

| Item | Identity |
| --- | --- |
| Indexed build | `av-cam.bin` `90d515cf…125e` with `artifacts/analysis/avcam-map/avcam_map.sqlite` |
| Camera build | `av-cam-camera-original.bin` `dd8f8d0c…0209` with `artifacts/analysis/avcam-map-dd8f8d0c/avcam_map.sqlite` (E1881) |
| Resolver | `tools/research/avcam_indirect.py` (`52da3de6…80a4`), Python 3.14.6, Capstone 5.0.7 |
| Function pairs for the cross-check | `artifacts/analysis/avcam-xbuild/function_pairs.tsv` `fa3533c4…23a0` (E1881) |
| Outputs (not versioned) | `artifacts/analysis/avcam-indirect-{90d515cf,dd8f8d0c}/` `edges.tsv` (`b94bf681…`, `3119b87f…`), `tables.tsv`, `unindexed_targets.tsv`, `summary.json`, `checks.txt` |

Command for each build:
`python -m tools.research.avcam_indirect apply --db <db> --image <image> --out <dir>`.

## Method

1. **Tables.** The resolver looks for two shapes. The first is aligned runs of at least 3 words
   whose values are Thumb pointers into a measured code region, with at least 2 of them indexed
   function starts. The second is fixed-stride record columns (strides 8–32 bytes, at least 4 rows,
   every row an indexed start).
2. **Register tracking per function**, with the same bounded rules as `avcam_xrefs`. It follows
   literals, the PIC `ldr`+`add pc` idiom, `adr`, `movw`/`movt`, base+immediate, the sum of two
   known registers (`ldr rD,[rGOT,rK]`) and loads from known addresses (GOT slots). r0–r3 and r12
   are cleared at calls.
3. **Edges.** A function gets edges in three cases:
   - It forms an address inside a table: one edge to each indexed entry (`table`).
   - It forms an object address whose first word points into a table: one exact step (`via=object`).
   - It forms the exact Thumb address of an indexed function that it does not call directly
     (`address-taken`).
4. The results go to the new `indirect_edge` and `pointer_table` tables. `call_edge` (301,722 rows)
   stays as it was.

## Results (`90d515cf…`)

| Measure | Value |
| --- | ---: |
| Pointer tables | 2,274 (stride 4: 1,921; record columns: 353) |
| Indexed entries in tables | 9,148 |
| Tables that code references | 506 |
| Indirect edges | **19,058** (table 17,117, address-taken 1,941) |
| by formation: object / got / pic / literal / base / adr / sum | 9,976 / 3,240 / 3,224 / 1,528 / 633 / 439 / 18 |
| Functions with an indirect caller | 2,418 callers reach them |
| Functions with no direct caller that are now reached | **4,988** of 32,410 |
| Functions with any caller | 25,734 → **30,722** |
| Source-file attribution (10 rounds, all callers in one file) | 4,916 → **5,336** |

The camera build gives 2,287 tables, 20,072 edges and 5,013 of 32,623 orphans reached. Two runs
on `90d515cf…` gave the same `edges.tsv` hash.

### Anchors

- `entry(main)` `0x635dc9f4` (E0765 loop B, GOT slots `+0x689c`/`+0x64b8`) gets the init table
  `0x63dca700..0x63dcb0e0`. That is all 632 words: 439 indexed functions plus 193 code pointers that
  the catalogue does not index.
- The command table `0x645773c4..0x64578598` is found as a stride-8 record column with 571
  entries (handlers and checkers). It has four callers with 501 edges each (`0x63bdb174`,
  `0x63bdfbb0`, `0x63be0c88`, `0x63be0cd4`), which are candidates for the dispatcher and checker.

### Cross-build consistency

Each `90d515cf…` edge was translated with the E1881 function pairs and looked up in the
independent `dd8f8d0c…` scan:

| Kind | Present | Missing | Consistency |
| --- | ---: | ---: | ---: |
| table (formed directly) | 6,132 | 256 | 96.0 % |
| table (`via=object`) | 8,397 | 318 | 96.4 % |
| address-taken | 1,585 | 113 | 93.3 % |

Coincidental matches of data words would not repeat at translated addresses in a second build.
The edges are structural.

## Finding: the catalogue misses function starts

Inside pointer tables, **7,679** distinct Thumb code pointers are not indexed function starts.
All of them fall inside an indexed "function". Of these, **6,117 (79.7 %)** directly follow a
return, padding or an unconditional branch (`bx lr`, `pop {…,pc}`, `ldmia.w sp!`, `nop`, `0`,
`b.n`). For 3,000 random interior addresses of functions longer than 40 bytes (seed 1), the
rate is 7.6 %. So these targets are real function starts, mostly leaf functions without `push`,
which the prologue-based catalogue merged into the preceding entry. The denominator of the
`functions` metric is therefore wrong in both directions: missing starts, and inflated sizes for
the entries that absorbed them.

## Assumptions and limits

- 27,422 functions still have no caller. The resolver does not track stack slots, interprocedural
  arguments, offsets stored relative to something other than the PC, or objects whose table word
  is not at `+0`. 5,165 table entries remain unreferenced by code. Most of their tables are
  referenced from data words that code does not form exactly.
- A `table` edge from a generic dispatcher connects that dispatcher to every entry. That is correct
  reachability, but weak evidence for attribution. Consumers should weigh `table` callers that have
  hundreds of edges accordingly.
- 1,562 of the unindexed targets do not follow a return. They are unverified, either function starts
  after other instructions or false run members.

## Next boundary

- Feed the 6,117 return-preceded targets back into the Phase 0 catalogue as an opt-in
  `function` origin (`table-target`), with recorded evidence, and recompute the denominators. Do not
  change them silently.
- Let `avcam_shards`/attribution read `indirect_edge` as an opt-in source.
- Add stack-slot and argument tracking for the objects that data words reference.
