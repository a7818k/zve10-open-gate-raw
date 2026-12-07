# E4033 — Shard S1B `SDF`: the newline-terminated `[SDF][INT_ERROR]` band on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static derivation from the pinned image; no replay)
- **Slot:** Shard `S1B` (`docs/avcam-map/shards/S1B_liro_ipc_commands.json`), item tag `SDF` (state stays
  `SPEC_READY`; this band is additive to E1839/E3103)
- **Artifacts:** `docs/avcam-map/sdf-int-error-site-ledger.jsonl` (797 rows),
  `docs/avcam-map/sdf-int-error-consumers.jsonl` (69 rows: 1 stub, 1 macro, 67 source-table)

Both ledgers are new files and are deliberately not listed in `docs/avcam-map/README.md` (that file is shared with
other open pull requests), so this record is their index. The site ledger is sorted by `ldr_va`; the consumer ledger
by kind then `fn_va`.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` (VA − base = file offset) |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| PIC pair index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 `LDR`+`ADD(pc)` pairs) |
| Disassembler | capstone 5.0.7, Thumb |
| Predecessors | E4015 (extractor defect), E4026/E4031 (the `0x63c26e94` discard stub), E4032 (newline band method) |

## 2. Why the band is absent from the index, and what the band is

`tools/research/avcam_image.py` `extract_strings` accepts only bytes `0x20..0x7e`. Every text of this band ends in
`0x0a`, so the whole run is rejected and the map DB has no `string` row for any of its formats — neither by VA nor by
text with or without the newline (checked for all 50 formats). The 177 `[SDF]` strings the DB *does* hold at the same
addresses are the newline-free ones already mapped by E1839/E3103; the two sets are disjoint by construction (0 VA
overlap).

The `[SDF]` surface of the image is therefore two populations:

| Population | Formats | Sites | Where |
| --- | --- | --- | --- |
| newline-free, in the DB, already mapped | 177 | 803 reference sites (E1839) | `0x63edd6cc..` (tag `SDF`) |
| newline-terminated, **this record** | 311 | 1,261 | `0x63edd6e2..0x63ee3e4c` |

This slice maps the largest band of the second population: every text whose first bracket token is `[SDF][INT_ERROR]`,
**797 sites / 50 formats / 293 functions**.

## 3. Ledger shape

| Band | Sites | Functions | Formats |
| --- | --- | --- | --- |
| `assert-macro` (the shared 4-argument assert) | 725 | 293 | 1 |
| `develop-resize` | 33 | 8 | 29 |
| `jpeg-tanz-encode` | 16 | 2 | 16 |
| `jpeg-tanz-ready` | 11 | 2 | 11 |
| `jpeg-sort` | 7 | 2 | 7 |
| `split-encode` | 4 | 1 | 3 |
| `ccnr-encode` | 1 | 1 | 1 |

Every row records the `ldr_va`/`add_va` pair, the resolved format VA and text, the enclosing function (`fn_va`,
`fn_size`), the transfer (`transfer_va`/`transfer_kind`/`transfer_target`), the gate, and the operand provenance.
The 725 `assert-macro` rows additionally carry `code_src` (the chain that produces the `%x` argument), `fn_str`/
`fn_str_va`, `file_str`/`file_str_va` and `line`; the 72 one-shot rows carry an `args` list (register, text, writer)
and `stack_args`.

## 4. One sink, three transfer shapes

Every one of the 797 sites logs through the 8-byte variadic discard stub `0x63c26e94`
(`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`, bytes `0f b4 00 20 04 b0 70 47`; body contracted in E4026/E4031).
There is no other target and no in-image `[SDF]` log backend: the format in `r0` and the varargs are evaluated and
dropped, and the caller always sees `r0 = 0`.

| Transfer | Sites | Notes |
| --- | --- | --- |
| direct `bl #0x63c26e94` | 778 | 51 one-shot at `add+2`; 2 one-shot at `add+6` after `vmov r2,r3,d6` fills a `%4.6f` double |
| tail `b` into a block that `bl 0x63c26e94` | 19 | merge points `0x636dec92` (8), `0x636df19a` (5), `0x636def04` (4), `0x636df316` (2) |

At every transfer the register that the site resolved is `r0` = the row's format VA, including the 19 tail sites.

## 5. The shared assert macro

`0x63ede99d` `[SDF][INT_ERROR] IntErrCode: 0x%x in %s() [%s (line %d)]` + `0x0a`, 725 sites:

| Format arg | Register | Meaning | Evidence |
| --- | --- | --- | --- |
| 1 `%x` | `r1` | `IntErrCode` | 621 sites: return value of the checked call (`mov r1,r4/r5/r6/r7/r8/r0/sp` after a `bl`); 104 sites: a constant (`0x10`, `0x20`, `0x1000`, `0x8000`) |
| 2 `%s` | `r2` | function name | 293 distinct (VA, text) instances, one per host function; 127 distinct texts (`Exec` 48, `MainProcess` 38, `SetParam` 18, …) |
| 3 `%s` | `r3` | source file | 67 distinct `.cpp` strings |
| 4 `%d` | `[sp]` | line number | 554 distinct values, `25..3869` |

647 of the 725 sites log the companion prefix `0x63ede9ec` `[SDF][INT_ERROR] ` (no specifiers, no arguments) through
the same stub as a second statement: 578 by a direct `bl`, 67 by a `b` onto a shared `bl 0x63c26e94`, 2 by a `b.w`
to the stub. The prefix is a separate `string` row in the DB.

Gate shapes over the 725: 535 `cbz/cbnz` that skips the site, 56 fall-through of a `b<cond>` that skips it, 69 entered
by a conditional edge, 65 with no conditional branch between the function entry and the site (of which 5 enter only by
an unconditional `b`). All 72 one-shot sites are guarded; none is an unconditional entry-path log.

## 6. Recovered source attribution

Because `r2`/`r3` are string VAs, the band recovers the C++ origin of 293 functions. The 67 `source-table` rows carry,
per file string, its VA, the function-name strings seen with it, the number of host functions and the site count; the
site counts sum to 725 and every host function maps to exactly one name and one file (0 functions with two). Largest:

| Source file | Sites | Host functions |
| --- | --- | --- |
| `ModulePanoramaCcnrEncode.cpp` (0x63ee1eec) | 140 | 43 |
| `ModuleOnePassCcnrEncode.cpp` (0x63ee16c1) | 112 | 32 |
| `ModuleOnePassSplitEncode.cpp` (0x63ee1e8c) | 99 | 26 |
| `ModuleOnePassDevelopResize.cpp` (0x63ee1851) | 53 | 12 |
| `ModuleOnePassBase.cpp` (0x63ee15ab) | 51 | 37 |
| `WrapJpegTanzEncode.cpp` (0x63ee3745) | 18 | 3 |
| `ModuleJpegSort.cpp` (0x63ee152b) | 13 | 5 |
| `WrapJpegTanzReady.cpp` (0x63ee38f5) | 13 | 3 |
| `WrapRcBase.cpp` (0x63ee3a69) | 13 | 11 |

The 16 one-shot host functions are all members of this set, so the band's whole 293-function footprint is
source-attributed.

## 7. One-shot operand shapes

Of the 72 sites: 56 pass only `r0` (text without a conversion), 14 pass `%d` in `r1` (a field of the wrapper object,
`[r5+0xf0..0x144]` / `[r5+0x64..0x6c]`, or the converter handle), 2 pass a `%4.6f` double in `r2:r3` (`vmov r2,r3,d6`).
No text has more than one conversion, so `stack_args` is `[]` on all 72: the stack words that appear in the same block
belong to the following `bl 0x636d7c48`, not to the log.

## 8. Red-team corrections applied before commit

Three verifiers re-derived the ledgers independently (41 macro sites, all 72 one-shot rows, all 67 source rows, plus
counts from raw bytes). Corrections applied:

- merge-point counts were each +1 in the one-shot notes (9/6/5/3 → 8/5/4/2, total 19);
- 13 one-shot gates cited a non-dominating branch (e.g. `0x636cba3c` cited a `bne` that lies *after* its `ldr`);
  rewritten from the dominator tree;
- 27 macro `code_src` rows said the value was "left by the caller" when it is built in-function (e.g. `0x636c1660`:
  `orrs r4,r0` at `0x636c165a`, `r0` from `bl 0x63c78650` at `0x636c1656`);
- all 134 macro rows whose gate had been recorded as `none:` were rewritten with the real entering edge (69), the
  unconditional `b` (5) or "no conditional branch …" (60) — the earlier text wrongly called them unconditional;
- the ledger's `terminal` column of the band's working lists is the next `bl` target after the site, not the site's
  own transfer; the consumer record states this;
- the line span is 25..3869 (not 5..3869);
- the macro row now states 621 call-return / 104 constant `r1` values and the 578/67/2 prefix shapes.

The ledger checker (`loop/scratch/avcam/int-error/check.py`, scratch) re-derives pair arithmetic, string bytes, line
immediates, function containment and the `bl` at each `transfer_va` from raw bytes, and enforces one
`fn_str`/`file_str` per host function plus `fn_str_va` = the r2 pool target; it reports 0 failures on the committed
ledger and fails on tampered copies.

## 9. Next

The remaining 464 sites of the newline `[SDF]` population are free: `[SDF]` plain 254, `[SDF][ERROR]` 100,
`[SDF][DEBUG]` 98, and 12 across `[SDF][CCNR_ENCODE]`/`[SDF][ENCODE_JPEG_WITH_WORK]`/`[SDF][SCN_ENCODE]`. `[ADF]`
(1,122 sites / 987 formats) and `[VDF-ABT]` (282 / 2 formats) are untouched.
