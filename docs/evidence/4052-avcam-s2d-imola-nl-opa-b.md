# E4052 — S2D: the second half of the newline-terminated `can't …` OPA texts (Imola common-API handlers) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** ledger census, transfers, stack words and extents verified by an independent verifier; consumer prose corrected after a re-check and not independently re-checked again (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), **untagged newline band, not a shard item**: these texts all end
  `0x0a`, so `tools/research/avcam_image.py extract_strings` (which accepts only `0x20..0x7e`) never indexed them;
  there is no `string`/`string_tag`/`string_ref` row and the shard JSON stays untouched. The other half of the family
  (`ldr_va <= 0x639c5408`) is `imola-nl-opa-a-site-ledger.jsonl` (30 rows, max `0x639c5408`) from the sibling worker;
  no `ldr_va` of this record has a row in any `docs/avcam-map/*.json*` file, and none is claimed by that ledger
  (checked by hex and by decimal address over every `docs/avcam-map/*.json*`).
- **Artifacts (new):**
  - `docs/avcam-map/imola-nl-opa-b-site-ledger.jsonl` — 30 rows, one per `LDR`+`ADD` pc pair of this slice.
  - `docs/avcam-map/imola-nl-opa-b-consumers.jsonl` — 8 rows, one contract per host function.
  - `tests/test_avcam_s2d_imola_nl_opa_b.py` — CI guard on the two committed ledgers (no image access).
- **Same shape as:** `docs/avcam-map/dechandler-nl-site-ledger.jsonl` / `dechandler-nl-consumers.jsonl` (E4032), i.e.
  the site-row keys and contract keys of that record. Because `docs/avcam-map/README.md` must stay untouched, these
  files are described here only.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` (VA − base = file offset) |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite`, table `pair` (109,599 rows) |
| Function extents | `loop/scratch/avcam-map/avcam_map.sqlite`, table `function` |
| Log wrapper | `0x63d6c784` → `0x639e2b60` → `0x639e2b10` (logging path, reached only when three gates fall through, otherwise the epilogue `0x639e2c80`); discard stub `0x63c26e94` (not reached) |

## 2. Scope and the re-derived census

**Scope.** Every `LDR Rd,[pc,#imm]` + `ADD Rd,pc` pair of the image whose recomputed target is a printable text that
ends `0x0a`, whose text starts `can't ` (with the trailing space), and whose `ldr_va` is `>= 0x639c54b2`.

**Census, re-derived from the image bytes (not copied, not restricted to a VA window).** I decoded all 109,599 pair
index rows myself (capstone, one instruction at `ldr_va` and one at `add_va`), recomputed `pool = align4(ldr+4) +
imm8*4` and `target = word + add + 4`, read the word from the pool and the text bytes at the target, and filtered by
the three rules above:

| Measure | Value |
| --- | --- |
| pair-index rows | 109,599 |
| rows whose `ldr`/`add` decode as pc-relative (`ldr`+`add` 16-bit, or `ldr.w`+`add.w`) | 109,599 |
| printable, `>= 4`-byte, LF-terminated pair targets | 6,154 (allows `0x09`; E4032's 6,147 used `0x20..0x7e` only) |
| pair sites whose text starts `can't ` | 60 |
| … with `ldr_va <= 0x639c5408` (sibling ledger, not claimed here) | 30 |
| … with `ldr_va >= 0x639c54b2` (**this record**) | **30** |
| distinct texts in this slice | **6** |
| host functions | **8** |

The split is clean: the largest `ldr_va` below the cutoff is `0x639c5408` and the smallest at/above it is `0x639c54b2`
(one `can't ` site in `0x639c4f28` uses `ldr` at `0x639c5408` and belongs to the sibling). The six texts and their
site counts (all 30 rows are in the ledger):

| Text | Sites | Functions |
| --- | --- | --- |
| `can't release OPA\n` | 9 | `0x639c4f28` 5, `0x639c58b8` 4 |
| `can't insert map\n` | 17 | `0x639c5cb4` 4, `0x639c8384` 11, `0x639cd520` 2 |
| `can't push opa queue\n` | 1 | `0x639c98b0` |
| `can't find handler.\n` | 1 | `0x639cccb4` |
| `can't find roi map element\n` | 1 | `0x639cd0d8` |
| `can't release roi map element\n` | 1 | `0x639cd0d8` |

`fn_size` distribution of the 30 rows: `4712×11, 2448×5, 9936×4, 788×4, 1540×2, 1060×1, 620×2, 84×1`. Bands
(`band` key): `enc-change-map` 11, `opa-release` 9, `enc-start-map` 4, `state-insert-map` 2, `roi-map` 2, `opa-queue`
1, `state-handler` 1.

**Out-of-scope neighbours, stated so nothing is over-claimed.** The image holds 44 raw occurrences of the byte run
`can't `, but only the 60 pair-resolved LF-terminated ones above are in scope. The rest are NUL-terminated
(`can't acquire RC`, `can't get dma ch`, `can't find handle to be erased`, `can't find fatal error callback`, …), part
of longer strings (`can't find OPA seq_id:0x%08X`, `can't confirm container is empty when sequence end`), or have no
`LDR`+`ADD` pair row at all (e.g. `0x63f665fc 'can't free yc'`, which the index does not resolve, so it is reached
through a pointer table or base+offset and is not claimed). None of the `[IMLENCSTAT]`, `[IMLDECSTAT]`, `[ENCHANDLER]`,
`[DECHANDLER]`, `[CMNHANDLER]`, `[STATECACHE]` or `[CDiag Cd…]` bands is claimed.

## 3. Method

1. Re-derived every pair-index row from the raw bytes: `pool = align4(ldr+4) + imm*4`, pool word, `target = word +
   add_va + 4`. **0 disagreements**: `pool`, `word` and `target` match the index for all 109,599 rows (100,646 rows use
   the 16-bit `ldr`+`add` spelling, 8,953 the 32-bit `ldr.w`+`add.w` spelling — a first pass that accepted only the
   16-bit mnemonics wrongly reported 8,953 failures until both spellings were decoded).
2. Re-read the text at every recomputed target and applied the scope filter above; counted 60/30/6.
3. Read the transfer of every one of the 30 sites from the disassembly of the eight function bodies
   (`avdis.insns(a, b, detail=True)` on the function extents only, never a whole-image sweep), following every `b` /
   `b.w` tail to the real `bl`.
4. Read the wrapper and its callee to confirm the sink rather than assuming `bl`; confirmed the per-site argument
   sources by walking the block backwards (last writer of r0–r3 and of the five stored stack words).
5. Cross-checked the three entry points that have no BL caller with `rea xrefs` (evidence ids below), and checked the
   class/vtable context.

## 4. Transfer and sink

**Transfer classes.** 15 of the 30 sites end in a direct `bl 0x63d6c784`; the other 15 end in a `b`/`b.w` tail that
reaches the same `bl` (the ledger's `transfer_kind` is `b` for those and the chain is spelled out in `notes`):

| Tail target | Sites | Path to the sink |
| --- | --- | --- |
| `0x639c5d30` | 2 (`0x639c5d7e`, `0x639c5e68`) | `movs r1,#0x68; mov r2,r6; str r3,[sp,#0x10]` → `0x639c5d36 movs r3,#6; bl 0x63d6c784` |
| `0x639c5ee4` | 1 (`0x639c5df4`) | `str r3,[sp,#0x10]; movs r1,#0x68; mov r2,r5` → `b 0x639c5d36` → `bl` |
| `0x639c5d36` | 1 (`0x639c5ee0`) | `movs r3,#6; bl 0x63d6c784` |
| `0x639c83fa` | 4 (`0x639c844a`, `0x639c854c`, `0x639c86f0`, `0x639c87da`) | `movs r1,#0x68; mov r2,r7; str r3,[sp,#0x10]` → `0x639c8400` |
| `0x639c893e` | 6 (`0x639c84cc`, `0x639c85e0`, `0x639c8658`, `0x639c8768`, `0x639c884e`, `0x639c88c4`) | `str r3,[sp,#0x10]; movs r1,#0x68; mov r2,r6` → `b 0x639c8400` |
| `0x639c8400` | 1 (`0x639c893a`) | `movs r3,#6; mov.w r6,#0x10000000; bl 0x63d6c784` (`0x639c8406`) |

So all 30 sites reach `0x63d6c784`. **That is the live wrapper, not the discard stub:** `0x63d6c784` is a 40-byte shim
(`0x63d6c784 push {r4,r5,r6,lr}; sub sp,#0x20; …; 0x63d6c7a4 bl 0x639e2b60; 0x63d6c7aa pop`) that maps the caller's
`sp+0x0..0x10` into its own frame, sets the vararg pointer to caller `sp+0x14` (`0x63d6c796/0x63d6c79a`) and calls
`0x639e2b60`. It branches to its epilogue `0x639e2c80`, logging nothing, when any of three gates fails: `logger+0x1908` is non-zero (`0x639e2b7c` cmp, `0x639e2b7e` bne), the enable byte at `logger+(r2+0x300)*8+4` is zero (`0x639e2b8c` beq), or the byte at `logger+(r2+0x30d)*8+4` is zero (`0x639e2b9c` beq). Here `r2` is the wrapper's second argument, the site value; the wrapper writes only its own frame and passes r0–r3 through unchanged, so the index is not the category `0x68`. Only when all three gates fall through does it copy the header (0x63ac8054) and call `0x639e2b10` at `0x639e2bce`, the `'[file:%s][L:%d]'` + vsnprintf + queue routine that E4032 §5.4 established. So `0x639e2b10` is the logging path, not a terminal that every site reaches. No site of this band reaches `0x63c26e94`.

## 5. Argument contract

Every band block is a log record of the wrapper ABI (confirmed by reading the wrapper and by the decompiled call
shapes): `r0` = the log-module object, `r1` = the category `0x68`, `r2` = site-specific, `r3` = `6` in 29 sites and `0` in one (`0x639cce92`), and five stack words `sp+0x0..0x10`.

- `r0` is always the return of `bl 0x639e2ac4` in the same block (30/30); that routine loads and returns
  `0x643a1e44` (`0x639e2af2 ldr r0,[pc,#0x18]; 0x639e2af4 add r0,pc`, return at `0x639e2af6`), the shared
  log-module object.
- `sp+0x0` = the level word `3` (29 sites: `movs r3,#3` + `str r3,[sp]`). The exception is `0x639c5974`, where
  `str.w r8,[sp]` stores the message type byte `r8`, which the function has already compared with `3` at `0x639c58d0`,
  so the level is 3 there too.
- `sp+0x4` = the channel. In the `imola_common_api_enc_handler.cpp` sites it is `ldrsb.w r3,[obj+8]`, the handler's
  channel byte. In the six rows that store `-1` (the five `imola_common_state.cpp` sites `0x639cce92`, `0x639cd24e`, `0x639cd296`, `0x639cd7e8`, `0x639cd874`, and the `imola_common_enc_dec_base_handler.cpp` site `0x639c98e8`) it is **`-1`**, not a channel: the code does `movs r3,#3; str r3,[sp]; subs r3,#4; str r3,[sp,#4]` (e.g. `0x639cce7e`, `0x639cd23a`, `0x639cd7d4`, `0x639c98d6`).
- `sp+0x8` = the source-file string: `0x63f56cce 'common/imola_common_api_enc_handler.cpp'` (24 sites),
  `0x63f59576 'common/imola_common_enc_dec_base_handler.cpp'` (1), `0x63f59c63 'common/imola_common_state.cpp'` (5).
- `sp+0xc` = the `__LINE__` immediate (`movs`/`movw r3,#imm`), stored per site (e.g. `0x3d3` at `0x639c54ac`,
  `0x285` at `0x639cd86e`); the ledger quotes the exact instruction and value.
- `sp+0x10` = the format string (the site itself), and `sp+0x14` and above are **not** written by any band block: none
  of the six texts takes a conversion, so the wrapper finds no value argument.
- `r2` = the value the wrapper receives as its third argument, quoted per row with its last writer (a `mov r2, rX` copy). It is not a status word. On the nine `can't release OPA` rows and on `0x639cd296` it is the lookup result that a `cbz r0` right after the writer tests; that `cbz` is taken to the push path, so r2 = 0. On the other 19 rows it is a zero register or a status byte that the gate (cbz/cbnz/bne) tests. On `0x639cd24e` the only writer of r5 is `0x639cd1be`, and r5 = 0 on the path that reaches it (`cbz r0` at `0x639cd1c0` taken to `0x639cd1ee`).
- `r3` = `6` in 29 rows. The exception is `0x639cce92`: `mov r3, r5` at `0x639cce98`, where `r5` = 0 (`ldrb.w [sp,#0x1e4]` at `0x639ccd0e`), so r3 = 0 on its path.

## 6. The eight host functions

Entries and extents were re-read in the bytes (E4052 corrections S1 and S2 applied). Band sites per function as in the ledger.

| Function | Size | Subsystem (file string) | Role | Band sites |
| --- | --- | --- | --- | --- |
| `0x639c4f28` | 2448 | `common/imola_common_api_enc_handler.cpp` | encoder result/OPA release routine: straight-line code with no back-edge (checked in the bytes), one lookup or release on each of eleven OPA maps (key blocks built at handler+0x29d4, +0x3090, +0x3e08, +0x374c, +0x44c4 for the five sites here): lookup `0x63d6012c`/`0x63d6013a`, re-push element+0x10 through `0x639c98b0`, erase `0x63d602ec`; failed lookup logs `can't find OPA pic_id` | 5 |
| `0x639c58b8` | 788 | `common/imola_common_api_enc_handler.cpp` | the seq-id variant (no back-edge): only for type-3 messages it stores four fields of the caller's r1 (+0, +2, +4, +5; `0x639c58e8`..`0x639c58f6`) and releases four OPA queues (`handler+0x4c`, `+0x94`, `+0xdc`, `+0x124`) through `0x639c98b0`, logging this text when the push returns 1 and `can't find OPA seq_id` otherwise | 4 |
| `0x639c5cb4` | 9936 | `common/imola_common_api_enc_handler.cpp` | `IMOLA_ENC_START_PARAM` dump (E4032 §5.1): four OPA copies, and this text in each of the four map-insert status arms (`0x63d6061e`) (guards `0x639c5d64`, `0x639c5dda`, `0x639c5e4e`, `0x639c5ec6`); the arm returns `0x10000000`. Four back-edges in the body, not analysed for this band | 4 |
| `0x639c8384` | 4712 | `common/imola_common_api_enc_handler.cpp` | encoder change handler (E4032 §5.2): changed-field groups copied with `0x639c979c` (seven) or `0x639c9854` (four), keyed with `0x63d600b0`, inserted via `0x63d60708`, logging this text when the status byte is 0; the arm returns `0x10000000`. Back-edges present, not analysed for this band | 11 |
| `0x639c98b0` | 84 | `common/imola_common_enc_dec_base_handler.cpp` | the shared OPA-queue push helper: `0x63d60b72` asks for a slot, `0x63d60b80` pushes and it returns 0, or it logs `can't push opa queue` and returns 1 — the value the nine `can't release OPA` sites test | 1 |
| `0x639cccb4` | 1060 | `common/imola_common_state.cpp` | variadic state/interrupt message dispatcher (true entry `sub sp,#0x10` at 0x639cccb4; the index row 0x639cccb6 was 2 B late): `IMOLA_INIT_DONE` → ch command, otherwise a handler-map lookup at `param_1+0xd970` (`0x63d628f8`) and this text when it fails; calls `0x639c4f28` for the done message at `0x639ccffc` | 1 |
| `0x639cd0d8` | 620 | `common/imola_common_state.cpp` | finalize/unregister and ROI map lookup/release for one handler: it finds the handler in the state map at `param_1+0xd970`, logs `can't find handle to be erased` when absent, else erases it with `0x63d62e84` (`0x639cd1f4`); the ROI element is looked up at `+0xda80` (`0x63d62906`) and `0x639ca2cc` is called; the two texts are the failed lookup and the failed release | 2 |
| `0x639cd520` | **1540** (index row 1570 runs 30 B into `0x639cdb24`) | `common/imola_common_state.cpp` | enc-handler registration: walks the enc handler list (`0x63d629a8`, two back-edges), inserts the state at `+0xda00+0x1f8` and the entry at `+0xda00+0x80` through `0x63d63300`/`0x63d633e8`, logging this text when the status byte is 0 | 2 |

Class identity is **file-string level** everywhere: `0x63f69749 'N5imola28imola_common_api_enc_handlerE'`,
`0x63f69770 'N5imola33imola_common_enc_dec_base_handlerE'` and the `imola_common_sm` state-machine RTTI names exist,
but none of the eight functions is a virtual of the corresponding vtable (`0x6451c494` holds `0x639c4671`,
`0x63d60807`, `0x63d60819`, `0x63d607fd`; the dec-handler vtable `0x6451c478` holds `0x639c1b10`, `0x63d60000`,
`0x63d6004c`, `0x639c95ec`), so no method name is claimed.

## 7. Reachability

Call edges are from the call index `loop/scratch/avcam-map/avcam_map.sqlite` (table `call_edge`); veneer and xref results are `rea xrefs` runs with the evidence ids shown.

| Function | In-image entry |
| --- | --- |
| `0x639c4f28` | one BL caller, `0x639cccb4` at `0x639ccffc` (inside that function) |
| `0x639c58b8` | one BL caller, `0x639dd52c` at `0x639dd740` (no BL caller of its own) |
| `0x639c5cb4` | one BL caller, `0x639de3d4` at `0x639de820` (the `action_start_command` path of E4032) |
| `0x639c8384` | two BL callers, both in `0x639dfb7c` (`0x639e0078`, `0x639e0456`, E4032's picture loop) |
| `0x639c98b0` | 27 BL call sites in seven functions: `0x639c2c68` ×4, `0x639c30dc` ×2, `0x639c33b4` ×4, `0x639c4254`, `0x639c42f0`, `0x639c4f28` ×11, `0x639c58b8` ×4 |
| `0x639cccb4` | one BL caller, `0x63d60ede` in `0x63d60ea6` (92 B; `0x63d60ea6` has no BL caller and no pointer word, `rea xrefs` = `[]`, ev_1678a2bd554038cea901a1b30614bae2ceb64075c9bafa27b32d5252f9d34ccf); the caller's own entry is UNRESOLVED |
| `0x639cd0d8` | no BL caller and no pointer word; the only reference is the 6-byte thunk `0x63d613cc` (`ldr r0,[r0]; b.w 0x639cd0d8`, ev_7553aaaac9430ac9d2fd704fe6f3579783c83de5c5cd1667353ffa046e48e774), which is entered only by `b.w 0x63d61b42` (`rea xrefs` of `0x63d613cc` = `[0x63d61b42]`, ev_4be37cb9f36e786b73aa4b101afe8521b9f0f05794fca73c22b63f3372e18429); the caller of `0x63d61b42` is UNRESOLVED |
| `0x639cd520` | no BL caller and no pointer word; veneers `0x63d6353e` (`b.w 0x639cd520`, entered by `b.w` from `0x63d613e6` = `rea xrefs` of `0x63d6353e`, ev_7a1951f7e02a13665a6b434c03e7bf3093cd4306914727d51ed5d81a991dca89), `0x63d63546` (`b.w`, entered from `0x63d613c8`, ev_8f9c6a566e20b18299e80e669584e71473a812dbfc5a75c6bde1269fcfd518a3) and `0x63d63542` (`b.w`, no xref run). `rea xrefs` of `0x639cd520` = those three veneers (ev_32a62033bf89c0f6ec08f73856b8a9230d6ad2fdfbcd81a1cc26161991950b35). `0x63d613e6` has no xref (ev_8d77be3c5d3af5074cb782a53ba7bc41864f3ee3b549ab6ce8245a4416d4dbc4), so the dispatcher is UNRESOLVED |

## 8. Corrections found (the S1-S6 cross-band items, checked in the bytes)

1. **Extent of `0x639cd520` is 1540 B, not 1570 and not 1564.** The body ends with `b 0x639cdabc` at `0x639cdb02`
   (the `enc_handler empty` arm `0x639cdb00 movs r7,#0`), after the epilogue `0x639cdad0..0x639cdad4` (`mov r0,r7; pop`).
   Its two back-edges (`0x639cdacc` to `0x639cd532`, `0x639cdb02` to `0x639cdabc`) form the handler walk. `0x639cdb04..0x639cdb23`
   is its literal pool (read by the `ldr` at `0x639cdae4` → `0x639cdb1c` and `0x639cdaf0` → `0x639cdb20`). `0x639cdb24` starts a
   separate 14-byte routine (`ldr r3,[pc]; ldr r2,[pc]; add r3,pc; ldr r3,[r3,r2]; adds r3,#8; str r3,[r0]; bx lr`, the `bx lr` at
   `0x639cdb30`), called from 23 BL sites (among them `0x639cdb54`, `0x639cdb5e`, `0x639d6a2c`, `0x639d6a36`, `0x639eea9a`, `0x639eeaf2`, `0x639eec24`, `0x63d63556`, `0x63d73c0e`; not all enumerated here). E4052's 1564 counted that routine's `bx lr` as body; the index row 1570 runs over
   it. `0x639cdb3c` is the true entry of the next routine (entry word `0x639cdb3d` at `0x6451c630`), not mapped here.
   This is the 1540 the opa-c verifier gives (S2 settled).
2. **The other extents are exact** (each ends at the next row's start): `0x639c4f28` 2448, `0x639c58b8` 788, `0x639c5cb4` 9936,
   `0x639c8384` 4712, `0x639c98b0` 84, `0x639cd0d8` 620. The out-of-range `b`/`bmi`/`blo`/`bhs` decodes from 0x639c8984..0x639c89d8,
   0x639cd090..0x639cd0d4 and 0x639cd320..0x639cd340 start on literal-pool words (the pair index has an `ldr` pool at exactly those
   addresses), so they are data, not branches out of the function. `0x639c4f28` and `0x639c58b8` have no back-edge.
3. **`0x639cccb4` is the true entry (S1).** `sub sp,#0x10` at `0x639cccb4`, `push.w` at `0x639cccb6`, and `bl 0x63d60ede` targets
   `0x639cccb4`. The index row `0x639cccb6` (1058 B) and the predecessor row `0x639ccbec` (202 B, which runs 2 B into it) were
   wrong. The 1060-byte row now carries the true entry. The earlier "no reference" claim for it was false (its caller is in
   `0x63d60ea6`).
4. **Thunks and veneers (S3).** `0x63d613cc` (`ldr r0,[r0]; b.w 0x639cd0d8`) is entered by `b.w 0x63d61b42`. `0x63d6353e` is entered
   by `b.w` from `0x63d613e6`, which has no xref; `0x63d63546` by `b.w` from `0x63d613c8`; `0x63d63542` has no xref run.
   `0x63d64cc0 → 0x639d673c` is outside this band. The stubs `0x63d613b4`, `0x63d613d2`, `0x63d613da` were not checked.
5. **`r2` is not a status word (S5).** On the nine release rows (`0x639c54b2`..`0x639c5b58`) the `mov r2,rX` source is the OPA
   lookup result that a `cbz r0` right after its writer tests; the `cbz` is taken to the push path, so r2 = 0.
   `0x639cd296` is the same kind (`mov r4,r0` at `0x639cd22e`, `cbz r0` at `0x639cd230`). The other 19 rows read a zero register or a
   status byte that the gate tests. `0x639cd24e` has one writer of r5 (`0x639cd1be`), and r5 = 0 on its path (`cbz r0` at `0x639cd1c0`).
6. **Logger gates (S4), confirmed in the bytes.** `0x639e2b72 mov r5,r2` makes the enable indexes depend on r2, not on the category:
   `logger+(r2+0x300)*8+4` (`0x639e2b80..0x639e2b8c`, `beq 0x639e2c80`) and `logger+(r2+0x30d)*8+4` (`0x639e2b8e..0x639e2b9c`,
   `beq 0x639e2c80`), after `ldrb r1,[sb,#8]; cmp r1,#0; bne 0x639e2c80` at `0x639e2b7c..0x639e2b7e`. `0x639e2b10` is reached only
   when all three fall through. The `bl 0x639e2854` at `0x639e2c70` is the later call, not one of the band's paths. The format-call
   addresses `0x639e2bce`/`0x639e2c26` quoted in section 4 were not re-read here.
7. **Shared-function contracts (S6).** `0x639c4f28` is not a release loop (no back-edge): it is eleven single lookups and releases,
   of which five are this band's and six are `imola-nl-opa-a` (rows `0x639c5408` and below), so the consumer row no longer says
   loop. `0x639cccb4` calls `0x639c4f28` at `0x639ccffc` with r1 = sp+0x1c and r2 = sp+0x1e8, matching that function's
   message-block argument. The `0x639cd520` return contract (r7 = 1 at `0x639cd52c`, 0 on the enc_handler-empty arm) is unchanged.
8. **Index-row slips (earlier record, kept for the record).** The E4052 text "0x639cd520 1564" and "0x639cccb6 1058" were both
   wrong, as above; the consumer and ledger rows now carry 1540 and 1060 respectively.

## 9. Unresolved

- The meaning of the status byte behind the 18 `can't insert map`/`can't push opa queue` gates: the code logs when the
  byte written by `0x63d6061e`/`0x63d60708`/`0x63d63300`/`0x63d633e8`/`0x63d60b72` is **zero**, so the zero value is the
  failure state of those helpers; the helper bodies (PHK/HAL side) were not read, so the polarity is stated, not
  interpreted.
- The entry of `0x639cccb4`: its one BL caller `0x63d60ede` lies in `0x63d60ea6` (92 B) that has no BL caller and no pointer word.
- The entry of `0x639cd0d8`: its thunk `0x63d613cc` is entered by `b.w 0x63d61b42`; the caller of that is not resolved.
- The entry of `0x639cd520`: the veneer `0x63d613e6` (for `0x63d6353e`) has no xref; `0x63d613c8` (for `0x63d63546`) and the veneer
  `0x63d63542` were not chased further.
- The type names of the message blocks and handler records (`0x639c4f28`'s `param_3`, `0x639cd0d8`'s record, the
  `+0x4b00`/`+0xda00` state blocks). The image holds no reference tying an RTTI name to them.
- What the wrapper's fourth argument (`r3 = 6`) means; it is forwarded to `0x639e2b60` as `sl` and then to
  `0x639e2b10`. Its value is recorded, not interpreted.
- The routines at `0x639cdb24` (14 B, vtable-store helper) and the routine at `0x639cdb3c` are outside this band's eight functions and are not mapped here.

## 10. Verification

- Ledger: 30 rows sorted by `ldr_va`; 30 distinct `ldr_va`, 30 distinct `add_va`, 6 distinct `string_va`; 6 distinct
  texts; every `text` starts `can't ` and ends `0x0a` (no NUL); every `ldr_va >= 0x639c54b2`; every
  `transfer_target = 0x63d6c784`; `transfer_kind` 15 `bl` / 15 `b`; every row carries the 20 keys of
  `dechandler-nl-site-ledger.jsonl` with 5 stack args.
- Consumers: 8 rows, one per host function, the 10 keys of `dechandler-nl-consumers.jsonl`.
- Re-derivation: 109,599/109,599 pair rows reproduce (E4052 census, unchanged by this pass); the six texts read back byte-exact.
- Pass 2 (this record): entries, extents, thunks, `r2` writers and the logger gates re-read in the bytes with the disassembler and the call index.
  `tests/test_avcam_s2d_imola_nl_opa_b.py`: 9 tests, pass (`python3 -m unittest tests.test_avcam_s2d_imola_nl_opa_b`).
- Pass 3 (recheck corrections): the 15 `b` rows' `r0`/`r1`/`r2` were re-derived by script from the recheck values; each address was read in the bytes (`bl #0x639e2ac4`, `movs r1,#0x68`, `mov r2,rX`, and the `ldrb.w` writer of rX) with 15/15 matching. The `0x639ccd0e`, `0x639cd1c0`, `0x639c544a`, `0x639cd230`, `0x639c5060`, `0x639c58d4`, `0x639c581a`, `0x639cd308`, `0x639c8402`, `0x6451c630` claims were read in the bytes. `tests/test_avcam_s2d_imola_nl_opa_b.py`: 9 tests, pass.
- `python3 loop/tools/avcam.py checks` is not evidence for this band: it was not run.
- `python3 loop/tools/avcam.py verify`: 0 FAIL, 101 WARN (126 files, base 8951ffec, 0 shard entries changed); none of the WARN paths is one of the four files of this record (WARN lines are other workers' `_tmp/` scratch files).
- Ledger location: `docs/avcam-map/imola-nl-opa-b-site-ledger.jsonl` and `docs/avcam-map/imola-nl-opa-b-consumers.jsonl` (no README entry; `docs/avcam-map/README.md` is not edited).
