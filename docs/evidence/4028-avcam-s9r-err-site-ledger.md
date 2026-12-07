# E4028 — S9R `ERR` tag: per-site ledger and consumer contracts on `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `9R` (`S9R_residue.json`), item `ERR` (state stays `DECOMPILED`)
- **Artifacts:** `docs/avcam-map/err-site-ledger.jsonl`,
  `docs/avcam-map/err-consumers.jsonl`, `tests/test_avcam_s9r_err_ledger.py`

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| Disassembler | capstone 5.0.7, Thumb (`loop/tools/avdis.py`) |
| Ghidra reference table | `loop/scratch/avcam-map/ghidra-refs-dd8f8d0cc74a.sqlite` |

This record re-baselines the `ERR` tag from its E3012 census into a per-site
ledger with argument provenance and one consumer contract per function. It does
**not** claim `SPEC_READY`: `firmware/` is absent, so no linked replay of
`dd8f8d0c` was possible.

## 2. Tag universe and census

`string_tag.tag='ERR'` selects **191** strings (SVAs `0x63e9b279..0x63f7bcd5`).
`ERR` is a severity token, not a subsystem: every string also carries its
subsystem tag (`SFRS` 76, `ADF` 74, `CDiag …`, `SFR`, `TCUB`, `SFRA`, `SYSV`,
`ABB`, `CODEC`).

- **202** live `LDR`+`ADD(,pc)` sites reference **190** of the 191 strings in
  **135** functions (`0x635e7800..0x63a9fa70`).
- **One orphan:** `0x63efc720` `"[VEF][ERR] VefVfxEffectDrvAccessor::Exec err %d"`
  has no `string_ref` row, no absolute pointer word in the image, and no Ghidra
  reference (`ref` table empty). It is not counted.
- The phase-0 index `string_ref` records only **96** sites over 93 strings; the
  raw Thumb census behind E3012 supplies the remaining **106** sites. Every site
  in this ledger was re-derived from the image bytes, not taken from the index.

| Band | Consumer functions | Sites | Strings | Sites ending at the discard stub | Sites reaching a live logger |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 29 | 34 | 32 | 34 | 0 |
| 2 | 28 | 34 | 33 | 34 | 0 |
| 3 | 23 | 33 | 31 | 13 | 20 |
| 4 | 22 | 35 | 32 | 35 | 0 |
| 5 | 19 | 35 | 32 | 35 | 0 |
| 6 | 14 | 31 | 30 | 31 | 0 |
| **total** | **135** | **202** | **190** | **182** | **20** |

Transfers: 196 `bl`, 5 `b`, 1 `b.w`. 135 stack words are handed to the logger in
83 rows (0–5 per row). 25 rows carry a `sink_chain`.

## 3. Method

1. Six bands partition the tag by consumer-function address (29/28/23/22/19/14
   functions, 34/34/33/35/35/31 sites). Each band was mapped by one worker that
   re-derived every site from the image bytes: decode the `LDR`/`LDR.W` literal,
   read the pool word at `((LDR+4) & ~3) + imm`, follow the same-register
   `ADD`/`ADD.W` with the PC operand, and confirm the target is the exact start
   of an `ERR`-tagged string; then read the enclosing body in full (disassembly;
   decompiler output only as a reading aid).
2. Each row records the `LDR`/`ADD` VAs, the true consumer entry and extent, the
   transfer (`bl`/`b`/`b.w`) and target, the last writer of `r0..r3`, the stack
   words handed to the logger, and the gate (the controlling conditional branch
   and the condition under which the site runs).
3. One red-team verifier per band re-derived the rows with its own decoder,
   re-read the bodies, re-checked every gate VA and function entry against the
   disassembly, and checked the consumer contracts. Refuted prose was corrected
   before commit (section 7). The orchestrator then re-checked mechanically:
   every `LDR`/pool/`ADD` triple reproduces the row's string VA and text
   (202/202), every site lies inside its function extent, the 135 extents are
   disjoint, and each consumer's site set equals its function's ledger rows.
4. `tests/test_avcam_s9r_err_ledger.py` checks the counts, sorting, function
   containment, sink classification and chains, stack-word format,
   consumer/site agreement, the text-prefix census and the orphan rule.

## 4. Where the `ERR` records go

- **`0x63c26e94` is an 8-byte discard stub** (`push {r0-r3}; movs r0,#0;
  add sp,#0x10; bx lr`, ends `0x63c26e9c`): it returns 0, reads no argument and
  prints nothing. **182 of the 202** `ERR` texts therefore cannot be observed in
  this build; the numeric record that follows the site still runs (band 1 posts
  through `0x63c1ec94` / `0x63c1ec5c` with a per-site id word, band 5 through
  `0x63d96ee4`, which builds a 0x10-byte tuple and posts id `0x167` via
  `0x63a9c8ac`).
- **20 sites reach a live logger.** Eighteen go through `0x6363e408` and two
  through the codec-diag wrapper `0x63d6c784`; both chains end at the OSAL send
  `0x635dd470` (`0x63d6c784 -> 0x639e2b60 -> 0x639e2854 -> 0x635dd470`).
  `0x6363e408` and `0x6363e468` are standalone functions (`push {r3}`, own
  epilogue at `0x6363e458`/`0x6363e4b8`), not labels inside `0x6363e36c`; their
  index rows `0x6363e40a`/`0x6363e46a` start 2 B late.
- Local joins are recorded in `sink_chain`: `0x63a0f888`, `0x63a93b68` (three
  branches of `0x63a93b44`), and `0x63a99b86` (the `bl` of the
  `0x63f7ae2d` site).

## 5. Function-boundary corrections

The index's function table is 2–8 bytes late on 32 bodies this tag touches; the
ledger uses the address the image's own `bl` edges target:

- Band 1, 12 rows at +2: `0x635e8054`, `0x635e8090`, `0x635e82a8`, `0x635e82e4`,
  `0x635e87f0`, `0x635e8a28`, `0x635e9fa8`, `0x635ea018`, `0x635ea09c`,
  `0x635ea7ec`, `0x635eb480`, `0x635ecf4c`.
- Band 3: `0x6363b3e4` (`b.w` from `0x63c254d6`), `0x6363dcb8`, `0x63682e38`.
- Band 4: `0x639f7f48` (`bl` at `0x639f803a`), `0x63a8eacc`, `0x63a8edf0`
  (`0x63d94278`), `0x63a8f024`, `0x63a8f26c` (`0x63d94292`), `0x63a8f5bc`
  (`0x63d94210`), `0x63a93b44` (`0x63a93d3e`).
- Band 6: ten rows, e.g. `0x63a99370`, `0x63a9a938`, `0x63a9d4bc`, with the
  pre-prologue entries `0x63a9e1b8` (19 `bl` callers) and `0x63a9f9e0` (6).

Index extents also over-cover cold blocks and pools. Corrected sizes used here:
`0x63a8eacc` 212 B, `0x63a8edf0` 512 B, `0x63a8f26c` 508 B, `0x63a8f5bc` 232 B,
`0x63a93b44` 340 B, `0x63a0ffc4` 128 B (the six bytes at `0x63a10044` are the
next function's entry, `bl` at `0x63d7a924`), `0x63a1080c` 144 B, `0x63a8cc48`
228 B (220 B of code plus the 8 B pool `0x63a8cd24..0x63a8cd2b`). `0x63a99e0c` is not a function at all: it is a literal word loaded at
`0x63a99878`, followed by a shared epilogue.

## 6. ABI observations

- The 20 live sites use the CDiag convention: format pointer in `r3`, varargs on
  the stack (`0x6363e408` pushes `{r3}` before the frame).
- Band 4's `0x63a93b44` compares four halfwords of the object
  (`[arg0+0x298]`, `[arg0+0x118]`, `[arg0+0x7c]`, `[arg0+0xc8]`) with
  `r3 = 0xffff`; `r2` is the loaded halfword, not an argument.
- `0x639f7f48` tests `[arg1]` (`ldr r3,[r1]; cmp r3,#2`), and `0x63a8f5bc`
  overwrites `r0` with `r2` (`ldr r3,[r2]; mov r0,r2`).

## 7. Red team

Six verifiers, one per band, each with its own decoder:

- Band 1: one function row was actually 2 B late (`0x635e8a28`, 52 B), one
  consumer omitted three calls, and the stub was described as 10 B; corrected.
- Band 2: one extent was called padding (`0x63600bbc` is code), one gate was
  `bls` not `bhi`, seven consumer contracts were wrong (return sets `{0,1,2}`,
  event tuples `(0,0,arg)`, non-contiguous compare spans), and six more records
  lack the follow-up trace pair; corrected.
- Band 3: the duplicated `0x63eb4247` is cross-function (10 distinct texts) and
  `0x6363e408`/`0x6363e468` are standalone functions; corrected.
- Band 4: five pre-prologue entries were missed, four `0x63a93b44` gates and
  their argument contracts were wrong, and one "unreachable" block is a real
  function entry; corrected.
- Band 5: one consumer claimed a call it does not make (`0x63d95932`), one
  record's arguments were swapped, one gate load was 2 B off; corrected.
- Band 6: four consumer byte layouts were wrong (header `0xac`, offsets +9,
  seven not nine sites, 3+1 virtual calls); corrected.
- Second round (bands 2, 4, 5 re-checked after the first fixes): band 5's seven
  corrections all upheld; band 2 left four spots (a consumer still called
  `0x63600bbc` padding, one `.r3` said `arg4`, the summary event list mixed in
  non-ERR ids, and a compare-tree count); band 4 left two (the dead range is
  18 B, and `0x63a8cc48` is 228 B, not 252 B). All were applied.

Nothing was reverted: every site row survived re-derivation (202/202), and the
refuted items were prose, extents or consumer fields, fixed before commit.

## 8. Limits

- Static only: no linked replay, so the tag stays `DECOMPILED`.
- The ledger covers the 191 **tagged** `[ERR]` strings. Untagged siblings exist
  (e.g. `0x63ea08d5` at `0x63600102`, which
  `loop/scratch/avcam-map/s2a/extractor_gap.json` tags `[ADF,ERR]`); no untagged
  `ERR` census was made.
- Ten band-6 functions are dispatched dynamically (pointer tables or unindexed
  thunks); their registration is not enumerated here.
- The `0x2010xxxx`/`0x2012xxxx`/`0x2013xxxx` event id words still need the
  trace-decoder side to be named.

## 9. Reproduce

```sh
python3 loop/tools/avcam.py dossier ERR
python3 loop/tools/avdis.py range 0x63a93b44 0x63a93b58      # 0xffff gate example
python3 loop/tools/avdis.py func 0x6363e408                  # live CDiag print entry
python3 -m unittest tests.test_avcam_s9r_err_ledger
```
