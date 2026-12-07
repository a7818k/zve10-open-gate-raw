# E4045 — Shard S2A `CDIAG`: the newline-terminated `[CDiag CdCtrlCore]` band (`cdiag-comp-core`) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2A` (`S2A`), item `CDIAG`; band `cdiag-comp-core` — 101 sites / 81 distinct texts / 29 functions
- **Artifacts:** `docs/avcam-map/cdiag-comp-core-site-ledger.jsonl` (101 rows),
  `docs/avcam-map/cdiag-comp-core-consumers.jsonl` (29 rows, `sites` sums to 101)
- **Same shape as:** `docs/avcam-map/cdiag-untagged-site-ledger.jsonl` (E4031). The three `cdiag-comp-*`
  bands (E4045/E4046/E4047) cut the mixed-case `[CDiag Cd…]` family of 261 newline-terminated sites;
  this record owns the `CdCtrlCore` component.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 LDR+ADD pairs) |
| Band membership | `cdiag-comp-core` = every `LDR`+`ADD pc` pair whose target text starts `[CDiag ` and ends `0x0a`, component token `CdCtrlCore` |

## 2. Scope and why the band is invisible to the tools

`tools/research/avcam_image.py extract_strings` accepts bytes `0x20..0x7e` only, so every format that
ends in `0x0a` gets no `string` row and no `string_tag`/`string_ref` row. The whole `[CDiag Cd…]`
family (261 sites / 225 texts / 95 functions, 15 component tokens) is of that class; the map DB's
only `[CDiag …]` rows are the 35 NUL-terminated `[CDiag Cd…]` strings (17 tagged `ERR`, 1
`SET_DIAG_MODE`, 17 untagged).

Two families sit next to each other and must not be confused:

- the already-shipped uppercase `[CDIAG]…\n` band of E4031 (53 sites / 35 texts / 16 functions), which
  is **compiled out** — all 53 transfers reach the discard stub `0x63c26e94`;
- the mixed-case `[CDiag Cd<Component>]…\n` family mapped here, which is **live**: no site in any of
  the three bands reaches `0x63c26e94`.

Six of this band's texts exist twice in the image: the mapped site points at the `0x0a` copy, and a
NUL-terminated twin is already indexed and tagged `ERR` in `err-site-ledger.jsonl` (E4028), referenced
from functions `0x6363b3e4`/`0x6363b3e8` (`0x63eb4298`, `0x63eb42c4`, `0x63eb42f4`, `0x63eb4327`,
`0x63eb4357`, `0x63eb4381`). The seven mapped sites use `0x63eb402a/4085/40e8/411d/414f` (twice) and
`0x63eb417e`; no site or text of this band is claimed by another ledger.

## 3. Method

1. The band was cut from the PIC pair index by target text (prefix + trailing `0x0a`), not by any map
   DB row; membership was frozen from that sweep (LDR site, pool word, text VA, component and the
   index function of every site).
2. Every row was re-derived from the image: decode `LDR`/`LDR.W` and its literal-pool offset, read the
   pool word, follow the same-register `ADD`/`ADD.W pc`, and accept only when the result is the exact
   start of the quoted text (`word + add_va + 4`, no alignment-byte arithmetic).
3. Each row records the transfer (`bl`/`b`), the last writer of `r0..r3` on that path, the stack words
   of the vararg list, the deciding conditional branch, the reachability path and the sink chain.
4. One red-team verifier re-decoded all 101 rows from the image, re-read the emitter and gate bodies,
   and checked the consumer coverage; section 8 lists what it refuted.

## 4. Census

- **101 sites**, **81 distinct texts**, **29 functions**, range `0x6363aa1c..0x63a0f390`.
- Every text ends `0x0a` and occurs exactly once in the image (no duplicate `string_va` in the band);
  44 texts carry `%` conversions, and each row's recorded stack-word count matches its conversion count.
- Per-function sites: `0x6363aa1c` 4, `0x63aab0` 4, `0x6363ab64` 3, `0x6363abe0` 8, `0x6363ad78` 3,
  `0x6363ae22` 4, `0x6363b0b4` 9, `0x6363b23c` 5, `0x6363b5c6` 1, `0x6363b624` 1, `0x6363b65c` 2,
  `0x6363b6ac` 6, `0x6363b7a4` 4, `0x6363b86c` 4, `0x6363b924` 4, `0x6363b9dc` 1, `0x6363ba28` 6,
  `0x6363bb68` 6, `0x63a0ecec` 1, `0x63a0ed50` 1, `0x63a0edac` 1, `0x63a0ee04` 1, `0x63a0ee68` 4,
  `0x63a0ef6c` 4, `0x63a0f090` 2, `0x63a0f0f4` 1, `0x63a0f1e4` 1, `0x63a0f248` 1, `0x63a0f390` 9.

## 5. Sinks and the emitter contract

Two sinks serve the band:

| Transfer | Rows | Chain |
| --- | ---: | --- |
| `bl 0x6363e408` | 72 | emitter → `0x63d6c718` (`[CODEC_DIAG]: %s`) → `0x639e2854` (queue `0x57`) → `0x635dd470` |
| `bl 0x6363e468` | 3 | same emitter body, embedded line 42 instead of 60 → `0x63d6c784` → `0x639e2b60` → `0x639e2854` → `0x635dd470` |
| `bl 0x63d7ac04` | 17 | JpegDiag copy: `0x63ace2fc` (0xec buffer) → `0x6364b63c` |
| `bl 0x63d7ac50` | 9 | same without the line word |

Five rows reach their `bl` through a shared `b` tail (`0x6363adbe→0x6363ae08`, `0x6363b10e` and
`0x6363b148→0x6363b1e2`, `0x63a0f44a→0x63a0f512`, `0x63a0f4c2→0x63a0f59c`); the transfer target of
those rows is the join, and the join is also another row's direct `bl` site.

Emitter family A (`0x6363e408`, `0x6363e468`): `push {r3}` keeps the caller's `r3` (the format) at
`[sp+0x12c]`; `r2` is the level; `r0`/`r1` are dead (r1 is overwritten with `0x100`, r0 is never read);
varargs start at `[sp+0x130]`. The text is formatted twice — `[CODEC_DIAG]: <text>` through
`0x63d6c718`, and `[file:CodecDiagLog.cpp][L:NN] <text>` through `0x63d6c784` — and both enqueue on
`0x639e2854`, which allocates (`0x635dd534`, slot `+0x1f0`) and pushes (`0x635dd470`, slot `+0x1d4`)
on the OSAL object at `*(0x646280fc)` (= table `0x645c1798` + `0x6964`), key `0x008f013a`. The gate is
`0x63c25e9a(r2)`: 0 for level 0 or 3, non-zero for 2. All 75 family-A rows pass level 2 (15 of them
inherit it from a `cmp r0,#2`-guarded register or `movs r7,#2`, they do not bake it).

Emitter family B (`0x63d7ac04`, `0x63d7ac50`, JpegDiag only): `r0` = diag object from `0x63a10b40`
(`[0x645c1798+0x3ae8]`), `r1` = flags (OR'd with `0x10000000` at `0x6364b648`), `r2` = level, `r3` =
format, `[sp+0]` = `__func__`, `[sp+4]` = line, `[sp+8..]` = varargs; gate `0x63d7abb4` (same 0/3 rule);
formats into an `0xec` buffer and queues through `0x6364b63c` (second path `0x63c288a6`). Four rows pass
level 0 (`0x63a0eeac`, `0x63a0eed2`, `0x63a0efba`, `0x63a0efec` — CmpData and RunCodec ENC/DEC): they
are compiled in but the gate suppresses them at run time.

No site writes a UART or an MMIO register. Whether the queue reaches a live terminal depends on the
OSAL service registered for `[0x645c1798+0x6964]`, which this image does not install; the queue side is
therefore recorded as `UNRESOLVED`, not as dead.

## 6. Consumers

The 29 consumer rows give identity, role, inputs, outputs and call list per function. The band is the
`JpegDiag::CdCtrlCore` side of the codec diagnostic: `ExecSensCmd` request paths, `SetMemArea` /
`RelMemArea` / `RunCodec` / `SetData` / `ConfirmSetDataArea` handlers, and the `0x63a0…` JpegDiag
specialisations. Identity strings recovered from `__func__` include `CdCtrlCore::SelectSeqInstance(__uint8_t)`
at the true entry `0x6363b5c4` (the index row says `0x6363b5c6`). Where a function is only reached by a
`b.w` join or a member thunk, the consumer row names that path instead of inventing a caller.

## 7. Extent corrections

- `0x6363e36c`: index row 158 B; the body ends at `0x6363e3d2` (`pop {pc}`), `0x6363e3d4..0x6363e3e4` is
  its cleanup island and `0x6363e3e8..0x6363e3f2` its pool. The row swallows the separate 12-B getter
  `0x6363e3f4` and the 2-B `push {r3}` of `0x6363e40a`; true extent **136 B** (`0x6363e36c..0x6363e3f4`).
  The index rows `0x6363e40a` (96 B) and `0x6363e46a` (94 B) are each 2 B late, missing that prologue.
- `0x6363ae22`: the row starts 6 B after the real second entry `0x6363ae1c` (`add.w r3,r0,#0x2b00`),
  reached by `b.w 0x6363be7e`; the tail of index row `0x6363ad78` (170 B) carries that 6-B prefix.
- `0x6363b5c6`: real entry `0x6363b5c4` (`cmp r1,#2`, called by `bl 0x6363b650`); starting at
  `0x6363b5c6` would lose the flags the following `beq` consumes.
- The other 26 consumer extents agree with the index; every recorded `fn_size` also contains the
  function's own literal pool, which is why the body and the row size differ.

## 8. Red-team

One independent verifier re-decoded all 101 rows and re-read the emitters. Upheld: the census, the
transfer classification (72/3/17/9 with the five `b` joins), the gate predicates, both emitter
contracts, the extent corrections and the twin-literal claim. Refuted and corrected before commit:
- the blanket "`[sp]=__func__`, `[sp+4]=line`" — it holds only for the 35 rows whose text starts
  `[%s],[%d]`; for nine rows `[sp]` is the first real argument (e.g. `0x6363adbe` `[sp]=[r4+0xc84]`,
  `0x6363b688` `[sp]=r5`, `0x6363abc0` `str r3,[sp]` at `0x6363abc2`, `0x63a0f4ae` `stm r6,r7` at
  `0x63a0f490`);
- "every family-A site bakes level 2" — 15 of 75 inherit the level from a guarded register;
- the twins are referenced from `0x6363b3e4`/`0x6363b3e8`, not from `0x6363b0b4`;
- two rows carried stack words from the wrong path (`0x63a0f4c2` listed six slots for a 0-specifier
  text; `0x63a0f44a` listed stores that happen after its `b`), now two slots each;
- the `-0x400` note conflated the null-message return (`0x639e28ea`) with the buffer-overflow text
  (`0x639e2bee`), now separated.

## 9. Open

- The queue drain/registration behind `[0x645c1798+0x6964]+0x14` and slots `+0x1f0`/`+0x1d4` is outside
  the image; terminal liveness needs the emulator.
- Entry of `0x6363bdf0`, `0x6363c548`, `0x63a0fa74`, `0x6363b0b4` and `0x6363b23c` has no `bl` caller, no
  `b`/`b.w` into it and no pointer word in the CdCtrlCore windows (same shape as E4026's `0x63a106f6`).
- Eight same-tag NUL-terminated `[CDiag CdCtrlCore]` sites in these functions are in no ledger
  (`0x6363aac6`, `0x6363b88a`, `0x6363b942`, `0x63a0f14a`, `0x63a0f170`, `0x63a0f1fc`, `0x63a0f29c`,
  `0x63a0f2c2`); they are residue for a later slice, not part of this band.

## 10. What this adds

The shard-2A `CDIAG` item keeps its `SPEC_READY` state, but the codec diagnostic is no longer only the
E4031 uppercase band that is compiled out: this record maps 101 live `CdCtrlCore` sites to the
`CodecDiagLog.cpp` queue, gives the emitter/gate contract (level 2 fires, level 0/3 is suppressed, both
emitter expansions enqueue twice) and corrects the emitter extents that the function index truncates.
