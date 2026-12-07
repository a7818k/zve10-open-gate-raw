# E4053 — S2D: the newline-terminated IMOLA OPA/DMM error texts (`Copy OPA Error`, `Alloc OPA Error`, `opa*`, `dmm*`) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` for the ledger census, transfers and extents (verified by an independent verifier; offline static re-derivation from the pinned image, no replay). Consumer prose corrected after a re-check and not independently re-checked again; the unresolved items are listed in §9.
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), **untagged** newline band; it is not a shard item and the shard JSON
  is **not** touched. Every text of this band ends in `0x0a`, so `extract_strings` (which accepts `0x20..0x7e` only)
  never indexes it: there is no `string`, `string_tag` or `string_ref` row for any of the eleven texts.
- **Artifacts (new, all files below are new and described here because `docs/avcam-map/README.md` must stay untouched):**
  - `docs/avcam-map/imola-nl-opa-c-site-ledger.jsonl` — 39 rows, one per `LDR`+`ADD(pc)` pair, same keys as
    `docs/avcam-map/dechandler-nl-site-ledger.jsonl`.
  - `docs/avcam-map/imola-nl-opa-c-consumers.jsonl` — 12 rows, one contract per host function, same keys as
    `docs/avcam-map/dechandler-nl-consumers.jsonl`.
  - `tests/test_avcam_s2d_imola_nl_opa_c.py` — CI guard on the committed artifacts (no image access).

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` (VA − base = file offset) |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite`, table `pair` (109,599 rows) |
| Function extents | `loop/scratch/avcam-map/avcam_map.sqlite`, table `function` |

## 2. Scope and re-derived census

Scope (exact): every `LDR`+`ADD(pc)` pair in the **whole image** whose target is a printable text (`0x09`/`0x0a`/
`0x20..0x7e`) ending `0x0a` and whose text (leading blanks included) is one of `Copy OPA Error`, `Alloc OPA Error`,
`opa empty`, `opa[%d]     :0x%08X`, any other text whose first token is `opa`, `free dmm area error`,
`illegal unit_handle`, `fail to alloc …`, `inappropriate FieldPairFlag:%d`, `dmm alloc error` / ` dmm alloc err`
leading-blank variants. Texts of the `can't …` family (`can't release OPA`, `can't find OPA`, `can't push opa queue`),
`FieldPairFlag:0x%08X`, `FieldPairFlag :0x%08x`, `OPA size(%d) is larger …`, `vcd sw mem size …`,
`fail to Multi Buffer alloc dmm area` and the `[MEMMGR    ]DMM Alloc` / `free dmm hdl:` / `dmm_alloc_cnt` texts are
**outside** this slice and are claimed by nobody here.

Re-derived census (not copied; every pair decoded from the image bytes):

| Measure | Value |
| --- | --- |
| pair-index rows re-derived (`pool=align4(ldr+4)+imm*4`, `target=word+add+4`) | `109,599` |
| rows that disagree with the index on ldr/add/pool/word/target | **0** |
| newline-terminated printable texts reached by a pair (whole image) | `6,272` |
| sites of this band | **39** |
| distinct texts | **11** (`Copy OPA Error` 15, `Alloc OPA Error` 10, `inappropriate FieldPairFlag:%d` 2,
  `free dmm area error` 3, `illegal unit_handle` 2, ` dmm alloc error` 2, `opa empty` 1, `opa[%d]     :0x%08X` 1,
  `fail to alloc Frame Buffer dmm area` 1, `fail to alloc ES buffer dmm area` 1, `fail to alloc RIO MAP dmm area` 1) |
| distinct `string_va` | `11` (one VA per text as indexed; the byte search was run for ` dmm alloc error\n` and `illegal unit_handle\n`, one hit each) |
| host functions | **12** in `0x639c38dc..0x639cd520` (the last host extent ends at `0x639cdb24`, §8.3) |
| sites whose `LDR` is the 32-bit `ldr.w` form | 8 (`0x639c3c3c`, `0x639c3c60`, `0x639c3ca0`, `0x639c3d14`,
  `0x639c3d8a`, `0x639c83f4`, `0x639c8486`, `0x639c8506`) |

**Correction of the orchestrator's census** (37 sites / 10 texts / 11 functions): the true census is 39/11/12.
The two extra sites are the `inappropriate FieldPairFlag:%d` logs at `0x639c3c3c` and `0x639c3c60` (host
`0x639c3bcc`) — the text was listed in the scope but is missing from the 37; the extra text is therefore that one. The
twelfth function is `0x639ca17c` (236 B, mem_mgr queue fill); its single site `0x639ca1bc` (` dmm alloc error`) was
folded into `0x639c9eb4` by that census. The other eleven functions match the orchestrator's list exactly.

## 3. Method

1. Decoded every pair-index row independently (capstone, Thumb, a 4-byte window at `ldr_va` and at `add_va`), accepted
   both the 16-bit `ldr`+`add pc` and the 32-bit `ldr.w`+`add pc` forms, recomputed `pool = align4(ldr+4)+imm*4`, read
   the pool word, recomputed `target = word + add + 4`, read the bytes at `target` up to and including the first `0x0a`,
   and compared pool/word/target with the index row: **0 mismatches in 109,599 rows**.
2. Applied the text filter to the 6,272 newline-terminated targets: 39 sites.
3. Read the `LDR`/`ADD` bytes and the bytes at every `string_va`; each quoted text is byte-exact and ends `0x0a`.
4. For every site, disassembled the containing function body from `avdis.insns(fn, fn+size, detail=True)` and walked
   from the site's first control transfer after the `add` (`b`/`b.w` followed to its target, or straight-line code) to
   the first `bl`, so the transfer is traced through the shared tail blocks, not assumed to be the instruction after the `add`.
5. Recovered the argument contract from the last writer of every register and of every `[sp,#n]` slot on that path,
   where the bytes allowed it (§6 marks what was not traced).
6. Checked the sink: `0x63d6c784` is the live shim; `0x63c26e94` is the discard stub (`push {r0,r1,r2,r3};
   movs r0,#0; add sp,#0x10; bx lr`, `0x63c26e94..0x63c26e9b`).
7. Cross-file check of every `docs/avcam-map/*.jsonl` other than this band's two files, for the 39 `ldr_va`/`add_va`
   and the 11 `string_va` values, as substrings: **not** zero hits. Substring hits: `0x639c5d2c` (ldr of row 13) in
   `imola-nl-opa-b-consumers.jsonl`; `0x639ca1be` (add of row 36) in `s9r-tag-contracts.jsonl`; `0x639cd676` (ldr of
   row 39) in `linked-v5-decompiled-functions-1.jsonl`; `0x639c970c` (add of row 30) in twelve linked/dag/s3 files;
   `0x63f56a68`, `0x63f56a8a`, `0x63f56ab6` (string_va) in `imola-nl-opa-a-consumers.jsonl`. Whether each hit is a row
   key or free text was **not** checked file by file. The `opa-b` hit at `0x639c5d2c` is a shared-site overlap with
   `0x639c5cb4` for the orchestrator; this band does not edit that file.

## 4. Per-site table

`b->bl` = the site block ends in `b`/`b.w` to a shared tail that contains the `bl`; `ft->bl` = straight-line
fall-through into the `bl`. `transfer_va` is the final `bl 0x63d6c784`. Kinds were re-derived from the bytes (first
control transfer after the `add`): **31 × `b->bl`, 8 × `ft->bl`**.

| # | ldr_va | text | string_va | fn_va | fn_size | transfer_va | kind |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `0x639c394a` | Copy OPA Error | `0x63f56a68` | `0x639c38dc` | 752 | `0x639c3ae4` | b->bl |
| 2 | `0x639c39ba` | Alloc OPA Error | `0x63f56a8a` | `0x639c38dc` | 752 | `0x639c3ae4` | b->bl |
| 3 | `0x639c3a2a` | Alloc OPA Error | `0x63f56a8a` | `0x639c38dc` | 752 | `0x639c3ae4` | b->bl |
| 4 | `0x639c3a98` | Alloc OPA Error | `0x63f56a8a` | `0x639c38dc` | 752 | `0x639c3ae4` | b->bl |
| 5 | `0x639c3c3c` | inappropriate FieldPairFlag:%d | `0x63f56ab6` | `0x639c3bcc` | 1672 | `0x639c3e42` | b->bl |
| 6 | `0x639c3c60` | inappropriate FieldPairFlag:%d | `0x63f56ab6` | `0x639c3bcc` | 1672 | `0x639c3e42` | b->bl |
| 7 | `0x639c3ca0` | Copy OPA Error | `0x63f56a68` | `0x639c3bcc` | 1672 | `0x639c3e42` | b->bl |
| 8 | `0x639c3d14` | Alloc OPA Error | `0x63f56a8a` | `0x639c3bcc` | 1672 | `0x639c3e42` | b->bl |
| 9 | `0x639c3d8a` | Alloc OPA Error | `0x63f56a8a` | `0x639c3bcc` | 1672 | `0x639c3e42` | b->bl |
| 10 | `0x639c3df6` | Alloc OPA Error | `0x63f56a8a` | `0x639c3bcc` | 1672 | `0x639c3e42` | b->bl |
| 11 | `0x639c44e0` | Copy OPA Error | `0x63f56a68` | `0x639c4434` | **572** | `0x639c459c` | b->bl |
| 12 | `0x639c4552` | Copy OPA Error | `0x63f56a68` | `0x639c4434` | **572** | `0x639c459c` | b->bl |
| 13 | `0x639c5d2c` | Copy OPA Error | `0x63f56a68` | `0x639c5cb4` | 9936 | `0x639c5d38` | ft->bl |
| 14 | `0x639c5db4` | Copy OPA Error | `0x63f56a68` | `0x639c5cb4` | 9936 | `0x639c5d38` | b->bl |
| 15 | `0x639c5e28` | Copy OPA Error | `0x63f56a68` | `0x639c5cb4` | 9936 | `0x639c5d38` | b->bl |
| 16 | `0x639c5e9e` | Copy OPA Error | `0x63f56a68` | `0x639c5cb4` | 9936 | `0x639c5d38` | b->bl |
| 17 | `0x639c83f4` | Copy OPA Error | `0x63f56a68` | `0x639c8384` | 4712 | `0x639c8406` | ft->bl |
| 18 | `0x639c8486` | Copy OPA Error | `0x63f56a68` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 19 | `0x639c8506` | Copy OPA Error | `0x63f56a68` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 20 | `0x639c859a` | Copy OPA Error | `0x63f56a68` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 21 | `0x639c8618` | Copy OPA Error | `0x63f56a68` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 22 | `0x639c86a8` | Copy OPA Error | `0x63f56a68` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 23 | `0x639c8726` | Copy OPA Error | `0x63f56a68` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 24 | `0x639c8798` | Alloc OPA Error | `0x63f56a8a` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 25 | `0x639c880a` | Alloc OPA Error | `0x63f56a8a` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 26 | `0x639c887c` | Alloc OPA Error | `0x63f56a8a` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 27 | `0x639c88f4` | Alloc OPA Error | `0x63f56a8a` | `0x639c8384` | 4712 | `0x639c8406` | b->bl |
| 28 | `0x639c96aa` | free dmm area error | `0x63f595b4` | `0x639c9684` | 280 | `0x639c96e2` | b->bl |
| 29 | `0x639c96da` | free dmm area error | `0x63f595b4` | `0x639c9684` | 280 | `0x639c96e2` | ft->bl |
| 30 | `0x639c970a` | free dmm area error | `0x63f595b4` | `0x639c9684` | 280 | `0x639c96e2` | b->bl |
| 31 | `0x639c9830` | opa empty | `0x63f59649` | `0x639c979c` | 184 | `0x639c9838` | ft->bl |
| 32 | `0x639c9e30` | illegal unit_handle | `0x63f597e1` | `0x639c9df8` | 84 | `0x639c9e38` | ft->bl |
| 33 | `0x639c9e98` | illegal unit_handle | `0x63f597e1` | `0x639c9e60` | 84 | `0x639c9ea0` | ft->bl |
| 34 | `0x639c9ef4` | ` dmm alloc error` | `0x63f597f6` | `0x639c9eb4` | 712 | `0x639c9efc` | ft->bl |
| 35 | `0x639c9ffa` | opa[%d]     :0x%08X | `0x63f59844` | `0x639c9eb4` | 712 | `0x639ca008` | ft->bl |
| 36 | `0x639ca1bc` | ` dmm alloc error` | `0x63f597f6` | `0x639ca17c` | 236 | `0x639ca23c` | b->bl |
| 37 | `0x639cd588` | fail to alloc Frame Buffer dmm area | `0x63f5a37a` | `0x639cd520` | **1540** | `0x639cd63e` | b->bl |
| 38 | `0x639cd5ca` | fail to alloc ES buffer dmm area | `0x63f5a39f` | `0x639cd520` | **1540** | `0x639cd7f2` | b->bl |
| 39 | `0x639cd676` | fail to alloc RIO MAP dmm area | `0x63f5a3e6` | `0x639cd520` | **1540** | `0x639cd7f2` | b->bl |

Band counts (the ledger's `band` key): `dec-opa` 10, `enc-params-opa` 11, `enc-start-opa` 4, `dec-start-opa` 2,
`base-finalize` 3, `state-dmm-alloc` 3, `unit-get` 2, `mem-mgr-init` 2, `opa-copy` 1, `mem-mgr-queue` 1 = 39.

## 5. Transfer and sink

Every one of the 39 sites reaches the **live** wrapper `0x63d6c784` (the `transfer_va` is its `bl`); none reaches the
discard stub `0x63c26e94`.

- `0x639c38dc`/`0x639c3bcc`: the site's block ends in `b` to a shared error tail (`0x639c3adc`; `0x639c3e3a`/`0x639c3e3c`),
  which stores the format to `sp+0x10`, sets `r1 = 0x68`, `r2 = 0` and `r3 = 6` (`movs` at `0x639c3e3c`, `0x639c3e3e`,
  `0x639c3e40`) and calls the wrapper (`0x639c3ae4`, `0x639c3e42`). The tested blocks are the copy/allocation-failure paths.
- `0x639c4434`, `0x639c9684`, `0x639cd520`: tails at `0x639c4594`, `0x639c96e0`, `0x639cd636`/`0x639cd7ee`. For
  `0x639c9684`: `0x639c970e` stores the format, `0x639c9714 b 0x639c96e0` reaches the tail, and `bl 0x63d6c784` is at
  `0x639c96e2`.
- `0x639c5cb4` and `0x639c8384` (15 sites): **13 of them branch** (`b`) to a block that holds the `bl`; only rows 13
  (`0x639c5d2c`) and 17 (`0x639c83f4`) fall straight into their `bl` (`0x639c5d38`, `0x639c8406`).
- `0x639c979c` (row 31), `0x639c9df8` (row 32), `0x639c9e60` (row 33), `0x639c9eb4` (rows 34, 35): straight-line
  fall-through into their own `bl` (`0x639c9838`, `0x639c9e38`, `0x639c9ea0`, `0x639c9efc`, `0x639ca008`).
- `0x639ca17c` (row 36): `b 0x639ca238`, then the `bl` at `0x639ca23c`.

Sink shape: `0x63d6c784` is the live shim, 40 bytes of code (`0x63d6c784..0x63d6c7ab`, its pop at `0x63d6c7aa`). It
moves caller `sp+0x0` (`ldr r6,[sp,#0x30]`), the sign-extended channel byte `sp+0x4` (`ldrsb.w r5,[sp,#0x34]`) and the
caller's `sp+0x8..0x10` into its own frame; it stores the address of its `sp+0x44` (= caller `sp+0x14`, the vararg
pointer) at its `sp+0x14` and calls `0x639e2b60` at `0x63d6c7a4`. The function-table entry is 50 B and ends at the
next entry `0x63d6c7b6`, which holds a second caller of `0x639e2b60` (bl at `0x63d6c7e2`); the code extent is the 40 bytes.

`0x639e2b60` (table extent 492 B, `push.w` prologue) is the logger gate, not the formatter:

- `mov r5,r2` (`0x639e2b72`): the incoming `r2` is the index for the enable bytes.
- Exit to the epilogue `0x639e2c80` (`add.w sp,sp,#0x244`; `pop.w` at `0x639e2c84`) at **three** places: `0x639e2b7e`
  (`bne`, when the byte at `logger+0x1908` is non-zero), `0x639e2b8c` (`beq`, when the byte at `logger+0x1804+8*r2` is 0)
  and `0x639e2b9c` (`beq`, when the byte at `logger+0x186c+8*r2` is 0).
- Otherwise it calls the formatter `0x639e2b10` (`bl` at `0x639e2bce` and at `0x639e2c26`; the gating of `0x639e2c26` was
  not re-traced) and, at `0x639e2c70`, `0x639e2854`.

So the band is live only when the byte at `logger+0x1908` is 0 (loaded into `r1` at `0x639e2b6e`) and both enable bytes indexed by `r2` are non-zero; the sink is not
unconditional. The logger object is `0x643a1e44` (§6).

## 6. Argument contract

| Arg | Value |
| --- | --- |
| `r0` | the logger object `0x643a1e44`: the return of `bl 0x639e2ac4` at each site block. Its `ldr r0,[pc,#0x18]` is at `0x639e2af2` and the `add r0,pc` at `0x639e2af4` (pc = `0x639e2af8`), with literal `0x009bf34c` at `0x639e2b0c`, so `r0 = 0x643a1e44`. Both paths reach `0x639e2af2`: the guard-set path (`bne 0x639e2af2` at `0x639e2ad4`) and the first-call path (`0x639e2ada..0x639e2aee`). The static guard `0x643a3754` is addressed by `add r6,pc` at `0x639e2aca` with the literal `0x639e2af8` (word `0x009c0c86`); it is not the logger |
| `r1` | `movs r1, #0x68` at the rows whose writer was re-read in this pass (rows 5, 6, 28, 29, 31–36); the ledger gives the writer address for every row |
| `r2` | census of the 39 writers (`#` = immediate): **`#0` 19** (rows 1–4, 5–10, 11–12, 21, 26, 28, 30, 31, 34, 36), **`#1` 3** (rows 37–39), **`#2` 1** (row 35), **`r4` 2** (rows 32, 33), **`r5`/`r6`/`r7` 14** (rows 13–17, 18–20, 22–25, 27, 29; 0 on the path). |
| `r3` | `movs r3, #6` before the wrapper call, per the ledger's `r3` writer for every row |
| `sp+0x0` | `3` at every site (`movs r3,#3` then `str r3,[sp]`) |
| `sp+0x4` | the sign-extended channel byte `[handler+8]`/`[channel+8]`, or `0xffffffff` (`subs r3,#4` after `movs r3,#3`) where the routine has no channel |
| `sp+0x8` | the source-file string of the routine (see the consumer rows) |
| `sp+0xc` | the `__LINE__` immediate, one per site (e.g. `0x16b`, `0x84`, `0x8e`, `0x204`) |
| `sp+0x10` | the site's format (`string_va`); written by the tail for the `b->bl` sites |
| `sp+0x14`/`sp+0x18` | `inappropriate FieldPairFlag:%d` (rows 5, 6): `sp+0x14` is the byte `[r6+0x24]` (`ldrb.w r3,[r6,#0x24]` at `0x639c3c68`, stored by `str r3,[sp,#0x14]` at `0x639c3c6c`); the source of `sp+0x18` is not traced. `opa[%d]     :0x%08X` (row 35): `sp+0x14` = `r7`, the loop index, `0`, `1`, `2`, `3` over the four passes of `0x639c9fd2..0x639ca030` (`movs r7,#0` at `0x639c9fca`, `adds r7,#1` at `0x639ca02c`, `cmp r7,#4` at `0x639ca02e`, `bne 0x639c9fd2` at `0x639ca030`). `sp+0x18` = `r6`: `r8+0xfc000+0x1200` on the first pass (`mov r6,r8` at `0x639c9fd0`); the inner loop `0x639ca012..0x639ca02a` ends with `r6 = sl = r6+0x80000` (`add.w sl,r6,#0x80000` at `0x639c9ffc`, `cmp r6,sl` at `0x639ca028`), so the logged base rises by `0x80000` per pass |

The nine-argument shape `(logger, 0x68, error_code, 6, 3, channel_or_-1, file, line, fmt, …)` is what the shim's
`ldrsb` at `sp+0x4` and E4032's wrapper analysis imply; the ledger records the writers. The image carries no prototype
for `0x63d6c784`, so no field name is claimed beyond the numeric positions.

## 7. Class / file identity and reachability

`"common/imola_common_api_dec_handler.cpp"` (0x63f55f27) is the file argument of `0x639c38dc`, `0x639c3bcc`,
`0x639c4434`; `"common/imola_common_api_enc_handler.cpp"` (0x63f56cce) of `0x639c5cb4` and `0x639c8384`;
`"common/imola_common_enc_dec_base_handler.cpp"` (0x63f59576) of `0x639c9684` and `0x639c979c`;
`"common/imola_common_mem_mgr.cpp"` (0x63f596e8) of `0x639c9df8`, `0x639c9e60`, `0x639c9eb4`, `0x639ca17c`;
`"common/imola_common_state.cpp"` (resolved from each site's `sp+0x8` pair) of `0x639cd520`. The class RTTI names
`N5imola28imola_common_api_dec_handlerE` (0x63f69722) and `N5imola28imola_common_api_enc_handlerE` (0x63f69749) exist,
but none of the twelve routines is one of their vtable entries, so the attribution is file-string level only.

Reachability (the `bl`/`blx` call index in `avcam_map.sqlite`, `call_edge`, and the bytes for the `b.w` thunks, which that
index does not hold):

- `0x639c38dc` ← `bl 0x639d2f10` (containing entry `0x639d2dc8` per E4032, not re-verified here).
  `0x639c3bcc` ← `bl 0x639d5a7e` (in `0x639d5540`) ← `0x639d673c`; the entry `0x639d673c` is also the target of the
  `b.w` thunk `0x63d64cc0` (bytes verified).
- `0x639c4434` ← `bl 0x639d1c62` (containing entry `0x639d1c1c` per E4032, not re-verified here).
- `0x639c5cb4` ← `bl 0x639de820` (containing entry `0x639de3d4` per E4032, not re-verified here).
- `0x639c8384` ← `bl 0x639e0078` and `bl 0x639e0456` (the containing entries were not re-traced).
- `0x639c9684` ← `bl 0x639cd136` (in `0x639cd0d8`); the `b.w` thunk `0x63d613ce` jumps to `0x639cd0d8` (verified bytes).
- `0x639c979c` has **15** `bl` callers, all in the handler routines above (`0x639c3928`, `0x639c3c7e`, `0x639c44c0`,
  `0x639c4532`, `0x639c5d0c`, `0x639c5d94`, `0x639c5e08`, `0x639c5e7e`, `0x639c83d0`, `0x639c8462`, `0x639c84e2`,
  `0x639c8578`, `0x639c85f8`, `0x639c8686`, `0x639c8704`).
- `0x639c9eb4` and `0x639ca17c` ← `bl 0x639cc4a4` / `bl 0x639cc4ee` (in `0x639cc488`), which is reached from `0x63d62704`
  (E4032; not re-verified here).
- `0x639c9df8` and `0x639c9e60` are called by `bl 0x639c9df8` at `0x63d62802` and `bl 0x639c9e60` at `0x63d62824` (bytes verified).
- `0x639cd520` has **no** `bl`/`blx` caller. Three `b.w` thunks jump to it: `0x63d6353e`, `0x63d63542` and `0x63d63546`
  (bytes verified). The thunks at `0x63d6353e` and `0x63d63546` are reached from `b.w 0x63d613e6` and `b.w 0x63d613c8`;
  `0x63d63542` is reached from `b.w 0x63d613e0` (bytes verified). No absolute pointer word.
- `0x639c9b94` (the allocator of the 0x639cd520 sites and of the 0x639c9eb4 / 0x639ca17c sites) has five `bl` callers:
  `0x639c9ed2`, `0x639ca19a`, `0x639cd568`, `0x639cd5ac`, `0x639cd612`.

## 8. Corrections found

The independent verifier report (not kept in the repository) items 2–12 were each checked against the bytes:

1. **Census.** 39 sites / 11 texts / 12 functions, not 37/10/11 (see §2).
2. **Pair index.** The index is exact for the whole image: all 109,599 rows reproduce from the bytes (`0` mismatches).
   Eight of the 39 sites use the 32-bit `ldr.w` form, which a 16-bit-only scan would miss.
3. **`transfer_kind` (item 2).** Rows 6, 26, 30, 36 and 39 are `b->bl` (their `b` is at `0x639c3c6e`, `0x639c8886`,
   `0x639c9714`, `0x639ca1c2`, `0x639cd680`). Totals are **31 `b->bl` and 8 `ft->bl`**. §5 said four of the fifteen
   `0x639c5cb4`/`0x639c8384` sites fall through; the bytes show **two** (rows 13 and 17) and thirteen branch.
4. **`r1`/`r2` of rows 29, 31–36 (item 3).** They are not null. The writers are: row 29 `r1` `0x639c96cc`, `r2`
   `0x639c96d0 mov r2,r5`; row 31 `0x639c981a`/`0x639c9820 movs r2,#0`; row 32 `0x639c9e20`/`0x639c9e24 mov r2,r4`;
   row 33 `0x639c9e88`/`0x639c9e8c mov r2,r4`; row 34 `0x639c9ee6`/`0x639c9eea movs r2,#0`; row 35 `0x639c9fe6`/
   `0x639c9fea movs r2,#2`; row 36 `0x639ca1ae`/`0x639ca1b2 movs r2,#0`.
5. **The `r2` census (item 4).** The counts are `#0` 19, `r5`/`r6`/`r7` 14, `r4` 2, `#2` 1, `#1` 3 (39 in total). The
   earlier "copy/alloc status" reading is withdrawn: only row 29 (`cbnz r5` at `0x639c96b4` not taken) and rows 32/33 (the
   `cbz r4` that enters their block) are shown to hold zero. For the other 13 register rows (13–27) the value is 0 on the path.
6. **`opa[%d]` prints an index, not 0 (item 5).** `adds r7,#1` at `0x639ca02c`, `cmp r7,#4` and `bne 0x639c9fd2`
   (`0x639ca030`) make the logged index run `0..3`, with the base `r6` rising by `0x80000` per pass (§6). The earlier
   claim that `r7` was the constant 0 (`movs r7,#0` at `0x639c9fca`) was only the first pass.
7. **Returns of `0x639c979c` (item 6).** It returns `1` when the requested size exceeds the block (`0x639c97dc adds r6,#1`
   after `r6 = 0`), `1` on the `opa empty` path (`0x639c9822`), and `0` after a successful copy.
8. **Returns in `0x639c9684` (item 6).** The three `free dmm area error` paths (rows 28, 29, 30) leave through
   `0x639c96e6 b 0x639c976e` with `r4` = the `0x639c9d24` result (`mov r4,r0` at `0x639c9690` for row 28; at `0x639c96bc` / `0x639c96f0` for rows 29 and 30). The
   `movs r4,#1` at `0x639c976c` belongs to the `0x639c9760` tail, which carries texts outside this band.
9. **Extent of `0x639cd520` (item 8).** `0x639cdb24` is a separate entry (it has many `bl` callers and its prologue is not
   a `push`), so the extent is **1540** B (`0x639cd520 + 0x604 = 0x639cdb24`); the earlier table value is withdrawn. Rows 37–39 and the consumer use 1540.
10. **Consumer `0x639cd520` (item 7).** It has an epilogue (`mov r0,r7` at `0x639cdad0`, `pop.w` at `0x639cdad4`); the
    success value `r7 = 1` is set at `0x639cd52c`; `0x639cdb00 movs r7,#0` follows the log call at `0x639cdafc`. The
    allocations are three `0x639c9b94` calls (units: `0x36f` / `0x372` / `0` by the result of `0x63d60e98` at `0x639cd54c`;
    `0x371`; `0x370` / `0x373` / `0` by the result of `bl 0x63d60e98` at `0x639cd5ec`) plus the RIO MAP `0x639ca268` at `0x639cd656`.
11. **Consumer `0x639c5cb4` (item 9).** The return address `0x639c840a` belongs to `0x639c8384`. The return address of its
    own band-site `bl 0x63d6c784` at `0x639c5d38` is `0x639c5d3c` (`mov.w r0,#0x10000000`).
12. **`0x639c8384` calls (item 9).** Seven calls to `0x639c979c` (`0x639c83d0`, `0x639c8462`, `0x639c84e2`, `0x639c8578`,
    `0x639c85f8`, `0x639c8686`, `0x639c8704`) and four calls to `0x639c9854` (`0x639c8776`, `0x639c87e8`, `0x639c885c`,
    `0x639c88d4`); the earlier "four groups of four" wording is withdrawn.
13. **`0x639c3bcc` counter (item 9).** The join `0x639c4152` (`add.w r4,r4,#0x1d00`) is reached by `beq.w 0x639c4152` at
    `0x639c3e7c` (worker rc == 0) and by fall-through from the log with `bl` at `0x639c414e`. The counter is
    `[handler+0x1d08]` (`ldr r3,[r4+8]; adds r3,#1; str r3,[r4+8]`, `0x639c4156..0x639c415a`). The "queue-full" label is withdrawn.
14. **Logger chain (item 10).** `0x639e2aca` and `0x639e2af8` address the guard `0x643a3754`, not the logger; the logger
    value is the literal chain at `0x639e2af2`/`0x639e2af4` (§6).
15. **Gates (item 10).** Row 5: `0x639c3c14`, `0x639c3c1e` and `0x639c3c20` not taken. Row 6: `0x639c3c14` not taken; `0x639c3c1e` taken to
    `0x639c3c44`, which is not taken. Row 29: `0x639c9692` (`cbz r0`) taken to `0x639c96b0`, then `0x639c96b4` (`cbnz r5`) not taken. Row 30: entered at `0x639c96e8` from
    `0x639c96b4` (taken) or `0x639c96be` (taken), then `0x639c96f2` not taken. Row 35: the loop of §6.
16. **Sink (item 11).** Not every path reaches `0x639e2b10`: three exits, `0x639e2b7e`, `0x639e2b8c` and `0x639e2b9c`,
    branch to the epilogue `0x639e2c80` (§5).
17. **Thunks (item 12).** Added (§7): `0x63d613ce` → `0x639cd0d8`; `0x63d6353e`, `0x63d63542`, `0x63d63546` → `0x639cd520`
    (callers `0x63d613e6`, `0x63d613c8`); `0x63d64cc0` → `0x639d673c`.
18. **Counts in §10 (item 10).** Distinct `string_va` is 11, not 39; §3.7 "0 hits" is false for `string_va` (§3.7 now lists the hits).
19. **Host extent of `0x639c4434`: 578 → 572.** The index row ends at `0x639c4676`, but the last pool word ends at
    `0x639c4670`; `ldr r3` / `ldr r2` / `add r3,pc` there open the next routine (`push {r4, lr}` at `0x639c4676`, which
    uses both registers). The last return of `0x639c4434` is `pop {r4, r5, r6, r7, pc}` at `0x639c462a`.
20. **Leading blank (§2).** The ` dmm alloc error` text at `0x63f597f6` begins with `0x20`; the `illegal unit_handle`
    text at `0x63f597e1` does not. The newline-terminated short form ` dmm alloc err\n` occurs **0** times in the image;
    `dmm alloc err` without the newline occurs 3 times (the byte count was taken for both forms).

## 8.3 Host extents (checked against the entry and the epilogue)

Every host has a `push` prologue at its entry (`0x639c38dc`, `0x639c3bcc`, `0x639c4434`, `0x639c5cb4`, `0x639c8384`,
`0x639c9684`, `0x639c979c`, `0x639c9df8` (`add.w r0,r0,#0x6d00`, then `push {r4, lr}` at `0x639c9dfe`), `0x639c9e60` (`add.w`, then `push {r4, lr}` at `0x639c9e66`), `0x639c9eb4`, `0x639ca17c`,
`0x639cd520`). The extents end at the next function entry (for `0x639c4434` the entry is `0x639c4670`, not the index value):
`0x639c38dc+752=0x639c3bcc`, `0x639c3bcc+1672=0x639c4254`, `0x639c4434+572=0x639c4670`, `0x639c5cb4+9936=0x639c8384`,
`0x639c8384+4712=0x639c95ec`, `0x639c9684+280=0x639c979c`, `0x639c979c+184=0x639c9854`, `0x639c9df8+84=0x639c9e4c`,
`0x639c9e60+84=0x639c9eb4`, `0x639c9eb4+712=0x639ca17c`, `0x639ca17c+236=0x639ca268`, `0x639cd520+1540=0x639cdb24`.
The epilogue `pop` of each host lies inside its extent (`0x639c3b6e`, `0x639c416c`, `0x639c462a`, `0x639c8370`,
`0x639c94d6`, `0x639c9772`, `0x639c9840`, `0x639c9e40`, `0x639c9ea8`, `0x639ca136`, `0x639ca250`, `0x639cdad4`).

## 9. Unresolved

- The containing entries of the `bl` callers named in §7 (`0x639d2dc8`, `0x639d1c1c`, `0x639de3d4`, `0x639dfb7c`/`0x639e0808`
  of E4032) were not re-verified.
- The `bl` callers of the thunk `0x63d613c8`/`0x63d613e6`
  chains beyond the first step.
- `r2` of the 13 register-valued rows 13–27 (rows 21 and 26 are `#0`): 0 on the path.
- `sp+0x18` of rows 5 and 6 (source not traced).
- `0x639cd520`: the loop at `0x639cdabc`; the state-object fields `0x63d629b4`/`0x63d629be`.
- `0x639e2c26` (the second `bl 0x639e2b10`): its gating was not re-traced; `0x639e2bce` is treated as the
  unconditional call only as shown by the bytes read here (`bl` at `0x639e2bce`).
- The wrapper `0x63d6c784` has no prototype in the image: no field name beyond the numeric positions is claimed.
- Overlap for the orchestrator: `0x639c5d2c` (row 13) is cited by `imola-nl-opa-b-consumers.jsonl`, and `0x639cd676`
  by `linked-v5-decompiled-functions-1.jsonl`; this band did not edit those files.

## 10. Verification

- `imola-nl-opa-c-site-ledger.jsonl`: 39 rows sorted by `ldr_va`; 39 distinct `ldr_va` and 39 distinct `add_va`; 11
  distinct `string_va` and 11 distinct texts; every `text` ends `0x0a`; every `transfer_target` is `0x63d6c784`;
  `transfer_kind` distribution `b->bl` 31, `fallthrough->bl` 8 (the eight: rows 13, 17, 29, 31, 32, 33, 34, 35);
  `fn_size` distribution `9936×4, 4712×11, 1672×6, 1540×3, 752×4, 712×2, 572×2, 280×3, 236×1, 184×1, 104×1, 78×1`
  (sum 39).
- `imola-nl-opa-c-consumers.jsonl`: 12 rows, one per host function, `{fn_va}` = the 12 hosts; the extents are
  `0x639c4434` = 572 and `0x639cd520` = 1540.
- `tests/test_avcam_s2d_imola_nl_opa_c.py`: runs with `python3 -m unittest tests.test_avcam_s2d_imola_nl_opa_c`
  (10 tests, no image access). It pins the transfer counts, the 572/1540 extents and the absence of the refuted extent numbers.
- `python3 loop/tools/avcam.py verify`: run after the fix; the shard JSON, `docs/avcam-map/README.md`,
  `docs/evidence/README.md`, `docs/map/*`, `docs/images/*` and `loop/MAPPING-STATE.md` are untouched by this slice.
