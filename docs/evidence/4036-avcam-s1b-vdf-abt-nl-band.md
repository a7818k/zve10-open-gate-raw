# E4036 — Shard S1B `VDF`: the newline-terminated `[VDF-ABT]` band on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `1B` (`S1B_liro_ipc_commands.json`), tag `VDF` (state stays `SPEC_READY`)
- **Artifacts:** `docs/avcam-map/vdf-abt-nl-a-{site-ledger,consumers}.jsonl` (141 sites / 66 consumers),
  `docs/avcam-map/vdf-abt-nl-b-{site-ledger,consumers}.jsonl` (141 / 95),
  `tests/test_avcam_s1b_vdf_abt_nl_band.py`

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 LDR+ADD pairs) |

## 2. Scope

`[VDF-ABT]` is not a map-DB tag: a whole-image scan finds exactly **two**
`[VDF-ABT]` texts and both end `0x0a`, so `extract_strings` (which accepts
`0x20..0x7e`) has no `string` row for either and the map DB has 0 `string_tag`
rows for the name. No committed ledger cites either text or any of their sites.

| Text VA | Text | Sites |
| --- | --- | --- |
| `0x63ef0115` | `[VDF-ABT]%s %s %dcd:0x%x\n` | 277 |
| `0x63ef0cf5` | `[VDF-ABT]%s %s %dcd:0x%x,cid:%x,mid:%x\n` | 5 |
| **Total** | | **282** |

The family boundary is closed: the two raw occurrences are exactly these two
strings (no third occurrence, no zero-reference sibling), and the LDR+ADD pair
index holds exactly 282 sites for them — 277 + 5 — with no pair pointing into
either string from a second base. The sites are split by LDR address into two
disjoint artifacts of 141 sites each:

| Band | LDR range | Sites | Texts | Functions | `bl` | `b` | `b.w` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `vdf-abt-nl-a` | `0x637095d2..0x6372405a` | 141 | 2 | 66 | 140 | 1 | 0 |
| `vdf-abt-nl-b` | `0x63724e7c..0x63740778` | 141 | 2 | 95 | 137 | 3 | 1 |
| **Total** | `0x637095d2..0x63740778` | **282** | **2** | **161** | **277** | **4** | **1** |

No function carries sites of both bands (66 + 95 = 161 distinct consumers).
The population is disjoint from the `[VDF][RE]` family (E4023) — different texts,
different sites — and from the `[ADF]` newline band that PR #1067 owns; the other
newline bands named by E4032/E4033 (`SDF`, `jpg`, `STATECACHE`, `IMLENCSTAT`,
`IMLDECSTAT`) are untouched.

## 3. Method

1. The sites come from the independent LDR+ADD(pc) pair index, not from Ghidra's
   function table: `target in {0x63ef0115, 0x63ef0cf5}` yields 282 rows, sorted by
   `ldr_va` and cut into two consecutive 141-site bands. The cut is by site
   address, so the artifacts are disjoint by construction.
2. Every ledger row re-derives the pair from the image bytes: the `ldr`/`ldr.w`
   `[pc,#imm]` literal, its pool word, the same-register `add`/`add.w pc`
   (the LDR→ADD deltas measured across the band are 2, 6, 8, 10 and 12 B), and the
   NUL-terminated bytes at the target, which are exactly the quoted text.
3. Every transfer is read at its own address (`bl`, `b.w`, or a `b` into a local
   join) and followed to its terminal; the terminal's body is disassembled to
   decide whether the arguments reach a formatter.
4. Every host routine's index entry and extent is checked against the bytes and
   against the callers (see §6); consumers are then described from their bodies.

## 4. Transfers and sink

All 282 transfers end at **`0x63c26e94`**, which on this build is a discard stub,
not a logger:

```
0x63c26e94  push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr   (8 B, 4 instructions)
```

It drops the format pointer and the argument registers and returns 0, so every
`[VDF-ABT]` line is compiled out in this build. The transfer shapes are:

- **277 direct `bl 0x63c26e94`** (140 in band a, 137 in band b).
- **4 `b` into a local join** whose next instruction is `bl 0x63c26e94`:
  `0x6371c296 -> 0x6371c2ce` (a), `0x6372856a -> 0x63728688`,
  `0x6373398c -> 0x637339c0`, `0x63733a5c -> 0x63733a90` (b). The join address is
  recorded in `sink_chain`, the terminal remains `0x63c26e94`.
- **1 `b.w 0x63c26e94`** (`0x6372eed6`'s routine, tail transfer at `0x6372eee8`).

Because the stub is 8 B and takes no arguments, the family carries no live log
consumer to name: the interesting content is the caller-side contract (which
register or stack slot holds which field), which is what the ledgers record.

## 5. Argument contract

Both formats are `%s %s %d cd:0x%x` traces of a VDF routine: source file,
demangled routine signature, source line, and a status/error code.

| Slot | Meaning | Evidence |
| --- | --- | --- |
| `r0` | format pointer | the LDR+ADD pair |
| `r1` | source `.cpp` path (53 distinct texts) | e.g. `0x63ef0cd9 'VdfInputCmdUpdateYuvPin.cpp'` |
| `r2` | demangled VDF signature | e.g. `0x63ef3f83 'VDF::VDF_ERR VDF::VdfDisplayCmdSetPanelOut::VphSetHpeakingCall(...)'` |
| `r3` | source line (usually a literal, 37..2989) | two sites compute it: `0x63710292` / `0x63710a76` pass `(r2 & 0xf0e) + 0x2e` (`and.w` at `0x63710284`/`0x63710a68`, `adds` at `0x637102a0`/`0x63710a84`) |
| `[sp]` | status/error code | usually the return of the accessor call just before the log block |

The five 6-conversion sites (`0x6371d1ec` in band a; `0x6373b3c4`, `0x6373b422`,
`0x63740516`, `0x6374069a` in band b) add `[sp+4]` = `cid` and `[sp+8]` = `mid`,
each a halfword loaded from the accessor object (`ldrh` from `[r4+0x1c]`/`[r4+0x1e]`
or the corresponding fields) and stored to the outgoing slots. Every other site
stores only `[sp]`, so the stack slot count follows the format, not the block:
`stack_args` holds exactly `sp+0x0` on 277 rows and `sp+0x0`/`sp+0x4`/`sp+0x8` on
the five 6-conversion rows.

One site supplies a zero code deliberately: `0x6372eed6` is reached only on the
`cbz r0` path (r0 is zero) and stores that zero at `0x6372eed0 str r0, [sp, #0x28]`;
`add sp, #8` (`0x6372eee2`) and the `pop.w` restore make that slot `[sp]` at the
tail `b.w` (`0x6372eee8`).

## 6. Entry and extent corrections

**Correction:** 45 of the 161 index rows start 2 or 4 B after the true entry, 43 extents end at the next routine's lead-in, and 129 site rows plus 68 consumer rows were re-keyed.

The Ghidra index starts **45 of the 161** routines 2 or 4 B late. In each case
every caller `bl`s entry−2/−4 and none `bl`s the index entry, and the skipped
instructions are the dispatch lead-in that the body then reads — for example
`0x63724e18 ldr r3, [r0]` (`0x63724e1a` is the index entry) followed by
`push.w {…}`, `sub.w sp, sp, #0x224`, `ldr r3, [r3, #8]`, `blx r3`; or
`0x63709964 ldr r3, [r2]; mov r0, r2` before `push {r4, r5, r6, r7, lr}` and
`ldr.w r3, [r3, #0xc74]`. Starting at the index entry would leave `r3`
uninitialised, so the lead-in is the true entry.

| Correction | Band a | Band b | Total |
| --- | --- | --- | --- |
| Routines whose entry moves back 2 or 4 B | 16 | 29 | **45** |
| Routines whose end moves back to the next routine's lead-in | 19 | 24 | **43** |
| — of which also have a late entry (extent size unchanged) | 6 | 13 | **19** |
| Extents that grow / shrink / keep their size | 10 / 13 / 6 | 15 / 11 / 13 | 25 / 24 / 19 |

Every correction is written into the site rows (`fn_va`, `fn_size` and the
`Routine extent …` sentence) and into the consumer rows (`fn_va`, `fn_size`, the
`Entry …` clause where the artifact carries one): **129 site rows and 68 consumer
rows** were re-keyed. Example: `0x637098d0` keeps its entry but now ends at
`0x63709964` (the lead-in of `0x63709968`) instead of `0x63709968`; `0x63724e18`
starts 2 B earlier with size 502 instead of 500 at `0x63724e1a` and the same end
`0x6372500e`; a chain such as `0x6371afd4 → 0x6371b544 → …` keeps its size because
both boundaries move together. The extent sentence states the old index row, the
true entry/end and the arithmetic for every affected row.

## 7. Consumer contracts

The 161 host routines are VDF input/display command handlers, their `DrvCall`
bridges and the OSD map generators. `subsystem` is `[VDF-ABT]` for all rows; the
`identity` field carries the demangled class/function, e.g.
`VDF::VdfDisplayCmdSetPanelOut::VphSetPanelBrightnessCall` or the free
`VDF::VDF_ERR UpdateFaceFrameNormal(VDF::MsgAccessorIf*, VDF::SubsystemAccessorIf*)`.
The `r1` census recovers **53 distinct source files**; the busiest are
`VdfInputCmdUpdateYuvPin.cpp` (60 sites), `VdfInputVphDrvCall.cpp` (27),
`VdfDrawOsdProcessorBuildMapGenParam.cpp` (18), `VdfDisplayCmdSetPanelOut.cpp` (15),
`VdfSrvcDrawOsdUtility.cpp` (14) and `SystemCmdSysv.cpp` (14). Each consumer row
records the routine's inputs, outputs, calls, return path and site list; the
`calls` lists resolve the call-edge table, including the `0x63cbabc8` VDF error
builder taken by tail `b.w` in the routines that report a failing status.

## 8. Red-team

Three verifier passes (one per band, then a post-fix audit) on top of the two mapper derivations:

- Band **a** sites/transfers/functions upheld by an independent re-derivation
  (282 = 141 + 141, both texts re-derived from the pool words, 140 `bl` + 1 `b`,
  all gates and extents checked). Consumer prose was partly refuted and fixed:
  two `outputs` fields cited literal-pool bytes before the entry, two `roles`
  printed `0x2e` for a computed line, 43 `inputs` strings under-reported the
  first register reads, and three routines' `calls`/`returns` omitted their
  `0x63cbabc8` tail.
- Band **b** sites/cut/transfers/arg contract upheld; the refuted claims
  (29 late index entries, and `0x6372eed6`'s "fourth argument not passed") are
  the corrections in §5–§6.
- The audit pass re-derived the corrected entries/extents, the rewritten extent
  sentences and the corrected consumer fields from the image; no row was
  reverted.

## 9. What stays open

- What `VDF-ABT` abbreviates, and whether the guard byte at
  `0x645c1798 + 0x4dbc` (`0x645c6554`, static value `0xaf`) is the VDF debug level
  that gates every one of these sites, is not decidable statically: the texts are
  compiled out, so the level is never read by the stub.
- The `cid`/`mid` pair of the 6-conversion format names channel and message ids of
  the IMOLA message being processed; the producing object fields are recorded per
  site but the object identity is a runtime slot.
- The stub `0x63c26e94` has 7,050 call edges and no pointer word; which build flag
  removed the formatter is not established here.
