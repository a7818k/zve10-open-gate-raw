# E4038 — Shard S1B `jpg`: the newline-terminated `[jpg]` band, band b, on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `1B` (`S1B_liro_ipc_commands.json`); this band is not a shard item and is recorded here and in the
  ledgers only
- **Artifacts:** `docs/avcam-map/jpg-nl-b-site-ledger.jsonl` (165 site rows, one per invocation),
  `docs/avcam-map/jpg-nl-b-consumers.jsonl` (29 consumer rows). `docs/avcam-map/README.md` is not edited.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (table `pair`) |
| Ghidra xref evidence | `ev_4264f2f474629bceada5e7d143b14c74fcfebf27e1a31d323e99230082f27f99`, `ev_afac74093187858c475f1ebef5f8adc9fa21f89977dbb78d23576a08d04b7a95` |

## 2. Scope

`[jpg]` is not a map-DB tag: the image contains exactly **four** `[jpg]` texts and all four end `0x0a`, so
`extract_strings` (which accepts `0x20..0x7e` only) has no `string` row for any of them and the map DB has 0
`string_tag` rows for the name.

| Text VA | Text | LDR+ADD pair sites | Rows in this band |
| --- | --- | --- | --- |
| `0x63f7021f` | `[jpg][err]%s(%d): %s\n` | 147 | 72 pair + 2 reuse = **74** |
| `0x63f7024b` | `[jpg]%s: 0x%08X(%u)\n` | 148 | 73 pair + 3 reuse = **76** |
| `0x63f7030a` | `[jpg]%s\n` | 10 | 0 |
| `0x63f70489` | `[jpg][err][%s] %s(%d): %s\n` | 15 | **15** |
| **Total** | | **320** | **165** (160 pair + 5 reuse) |

The 320 pair rows were sorted by `ldr_va` and cut at row 160/161; band b is rows 161..320
(`ldr_va 0x63a092f0..0x63a1124a`, 29 functions, one text set: 72 + 73 + 15). No function carries sites of both bands.
The same Ghidra-union check on the 160 rows below `0x63a090f4` adds no invocation.

## 3. Method

1. The 160 pair rows come from the independent LDR+ADD(pc) pair index, not from Ghidra's function table:
   `target in {0x63f7021f, 0x63f7024b, 0x63f7030a, 0x63f70489}` yields 320 rows; band b is the upper 160 by
   `ldr_va`.
2. Every pair row re-derives the pair from the image bytes: the `ldr`/`ldr.w [pc,#imm]` literal, its pool word, the
   same-register `add pc`, and the bytes at the target, which are exactly the quoted text plus `0x0a`.
3. Every transfer was read at its own address and followed to its terminal; the terminal body was disassembled
   before the text was called compiled out.
4. The 10 pointer-reuse references come from the union with the Ghidra xref pass on the four texts
   (`ev_4264f2…`, `ev_afac74…`); each was re-derived from the image as a register reused inside the same block.
   Five of them feed the loading pair's own first invocation and are already the transfer of that pair row; the
   other five are additional invocations and are extra rows (section 5).
5. Every host routine's index entry and extent was checked against the bytes and against `call_edge`
   (section 6); consumers are described from their bodies.

## 4. Transfers and sink

All **165** transfers end at **`0x63c26e94`**, which on this build is a discard stub, not a logger:

```
0x63c26e94  push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr   (8 B, 4 instructions; 7,050 call edges, no pointer word)
```

It drops the format pointer and the argument registers and returns 0, so every `[jpg]` line of this band is
compiled out. The transfer shapes are:

- **153 direct `bl 0x63c26e94`**.
- **12 `b` into a local join** whose next instruction is `bl 0x63c26e94`: three
  `0x63a0dea6/0x63a0e122/0x63a0e138 -> 0x63a0dff4`, three `0x63a0e37c/0x63a0e494/0x63a0e4d0 -> 0x63a0e48c`,
  two `0x63a0e646/0x63a0e7ea -> 0x63a0e786`, two `0x63a0e840/0x63a0e8d2 -> 0x63a0ebea`, and two
  `0x63a111b8/0x63a11224 -> 0x63a11254` (the last join is `mov r3, r2; bl 0x63c26e94`, and both instructions are
  recorded in `sink_chain`). The terminal remains `0x63c26e94`.

Because the stub is 8 B and takes no arguments, the band has no live consumer to name: what the ledgers record is
the caller-side contract.

## 5. Scope correction: pointer reuse, and the five invocations without their own pair

The Ghidra xref pass on the four texts (`ev_4264f2…`, `ev_afac74…`) finds 10 references that reuse a pointer
already loaded by an earlier pair in the same block. All 10 were re-derived from the bytes. Five are the loading
pair's own first invocation (same `bl` as the pair row, marked `pair` below) and are not separate rows; the other
five are invocations the pair index cannot see and are extra rows in `jpg-nl-b-site-ledger.jsonl`, keyed by the
loading pair and carrying `reuse_of`:

| # | Loading pair (`ldr`/`add`) | Register | Feeds | `bl` | row |
| --- | --- | --- | --- | --- | --- |
| 1 | `0x63a0a7c0`/`0x63a0a7ca` | `r6` (`0x63f7021f`) | `0x63a0a7d6 mov r0, r6` | `0x63a0a7e0` | pair |
| 2 | `0x63a0a7c0`/`0x63a0a7ca` | `r6` | `0x63a0a7f8 mov r0, r6` | `0x63a0a7fe` | reuse |
| 3 | `0x63a0a7dc`/`0x63a0a7e8` | `fp` (`0x63f7024b`) | `0x63a0a7ec mov r0, fp` | `0x63a0a7f0` | pair |
| 4 | `0x63a0a7dc`/`0x63a0a7e8` | `fp` | `0x63a0a808 mov r0, fp` | `0x63a0a80c` | reuse |
| 5 | `0x63a0a85e`/`0x63a0a866` | `r4` (`0x63f7021f`) | `0x63a0a872 mov r0, r4` | `0x63a0a87c` | pair |
| 6 | `0x63a0a85e`/`0x63a0a866` | `r4` | `0x63a0a894 mov r0, r4` | `0x63a0a89a` | reuse |
| 7 | `0x63a0a878`/`0x63a0a884` | `sl` (`0x63f7024b`) | `0x63a0a888 mov r0, sl` | `0x63a0a88c` | pair |
| 8 | `0x63a0a878`/`0x63a0a884` | `sl` | `0x63a0a8a4 mov r0, sl` | `0x63a0a8a8` | reuse |
| 9 | `0x63a0ad72`/`0x63a0ad78` | `r4` (`0x63f7024b`) | `0x63a0ad7e mov r0, r4` | `0x63a0ad80` | pair |
| 10 | `0x63a0ad72`/`0x63a0ad78` | `r4` | `0x63a0ad88 mov r0, r4` | `0x63a0ad8e` | reuse |

Two notes on the union:

- **Address correction:** the Ghidra list gives `0x63a0a8aa` for row 8, but the branch instruction begins at
  `0x63a0a8a8` (`bl #0x63c26e94`, 4 B, next instruction `0x63a0a8ac`); `0x63a0a8aa` is its second halfword. The row
  uses the instruction address `0x63a0a8a8`.
- **Overlap with the pair rows:** for rows 1, 3, 5, 7 and 9 the loading pair's own transfer is the same `bl` as the
  reuse reference (the first consumer of the freshly loaded register). Only rows 2, 4, 6, 8 and 10 are additional
  invocations, so the ledger holds 165 rows for 165 distinct `bl` transfers: 160 pair rows plus 5 reuse rows, and
  the five shared transfers `0x63a0a7e0`, `0x63a0a7f0`, `0x63a0a87c`, `0x63a0a88c`, `0x63a0ad80` appear once each.

The pair index is short because these sites move the format pointer out of the pair register
(`mov r0, r6/fp/r4/sl`) instead of loading it again with a second `ldr [pc]` + `add pc`; the index only records the
latter. The other 143 pair-row `bl` sites consume their own pair directly; no other invocation in the band has this
shape (the two pair loads at `0x63a0a7c0/0x63a0a7dc` and the two at `0x63a0a85e/0x63a0a878` account for rows 1–8).

## 6. Entry and extent corrections

The Ghidra function index starts **6 of the 29** routines 2 or 4 B late, and **5** extents end at the next
routine's lead-in rather than at its index start. Every caller `bl`s the corrected entry and none `bl`s the index
entry; the skipped instructions are the lead-in the body reads.

| Index row | True entry | True end | Index size | Used size | Why |
| --- | --- | --- | --- | --- | --- |
| `0x63a0c010` | `0x63a0c00c` | `0x63a0c450` | 1088 | **1092** | `0x63a0c00c ldr r3,[pc]`, `0x63a0c00e adds r1,r0,#4`; body `0x63a0c014 add r3,pc` reads both |
| `0x63a0c5cc` | `0x63a0c5c8` | `0x63a0c830` | 612 | **616** | `0x63a0c5c8 ldr r3,[pc]`, `0x63a0c5ca adds r1,r0,#4` |
| `0x63a0c94a` | `0x63a0c948` | `0x63a0cb38` | 494 | **496** | `0x63a0c948 ldr r3,[r0,#8]` read by `0x63a0c94e cmp r3,#9` |
| `0x63a0cb78` | `0x63a0cb74` | `0x63a0cc28` | 176 | **180** | `0x63a0cb74 vmov s15,r1` read by `0x63a0cb7a vcmp.f32 s15,#0` |
| `0x63a0ce32` | `0x63a0ce30` | `0x63a0cee0` | 176 | **176** | `0x63a0ce30 ldr r3,[pc]`, `0x63a0ce34 add r3,pc`; both boundaries move 2 B |
| `0x63a0cee2` | `0x63a0cee0` | `0x63a0cf78` | 150 | **152** | `0x63a0cee0 ldr r3,[pc]`, `0x63a0cee4 add r3,pc` |

The five routines whose end moves back to the next lead-in are `0x63a0be7c` (400 B, index 404),
`0x63a0c450` (376, index 380), `0x63a0c830` (280, index 282), `0x63a0cd50` (224, index 226) and the entry/end
pair of `0x63a0ce32` above. The other 18 routines keep their index entry and end. A sixth neighbour row is
implicated by the corrected `0x63a0cb74` entry: the index row `0x63a0cb38`/64 B runs to `0x63a0cb78`, i.e. 4 B
past the true start of that routine; its body ends at `0x63a0cb74` (60 B), the `vmov s15,r1` lead-in plus the body
from `0x63a0cb38 push {r3,r4,r5,r6,r7,lr}` and the pool word at `0x63a0cb70`. No `[jpg]` site is hosted in
`0x63a0cb38`, so the ledger records the boundary here rather than re-keying a routine it does not describe.

Two boundary observations are recorded because they affect the extents:

- `0x63a0c94a`'s end is `0x63a0cb38`, the `push {r3,r4,r5,r6,r7,lr}` of an **unindexed helper** `0x63a0cb38-0x63a0cb70`
  (no `call_edge` row reaches it); its one-word literal pool is at `0x63a0cb70` (the target of its `0x63a0cb34 vldr s15,[pc,#0x38]`), i.e. `0x63a0cb70-0x63a0cb74`, immediately before the next lead-in.
- `0x63a0ac04` and `0x63a1112c` have no `call_edge` caller (indirect/tail only), but both start with a prologue at
  the index address (`0x63a0ac04 push.w {r0-r3,r4-r8,sb,sl,lr}`, `0x63a1112c push {r0,r1,r2,r4,r5,lr}`), so their
  entries are not corrected.

## 7. Argument contract

| Format | Conversions | Slots |
| --- | --- | --- |
| `[jpg][err]%s(%d): %s\n` | 3 | `r1` = source `.c` file, `r2` = source line, `r3` = failing-check label |
| `[jpg]%s: 0x%08X(%u)\n` | 3 | `r1` = value name, `r2` = value (hex), `r3` = value (unsigned) |
| `[jpg][err][%s] %s(%d): %s\n` | 4 | `r1` = tag, `r2` = source `.c` file, `r3` = source line, `[sp]` = failing-check label |

Examples re-derived from the bytes:

- `0x63a092f0` (err): `r1` = `0x63f70427 'src/dgi_jpeg_decode.c'`, `r2` = `mov.w r2,#0x146`,
  `r3` = `0x63f720df 'dgis_jpeg_decode_check_param'`.
- `0x63a0930e` (plain): `r1` = `0x63f70260 'iec'` (a three-character NUL-terminated fragment in the string blob),
  `r2` = `ldr r2,[sp,#0x294]`, `r3` = `mov r3,r2`.
- `0x63a0dfe2` (err-tag): `r1` = `0x63f705e6 'Input Param Check'`, `r2` = `0x63f705ce 'src/dgi_jpeg_tanz_enc.c'`,
  `r3` = `movs r3,#0x51`, `[sp]` = `0x63f72553 'dgi_jpeg_tanz_encode'` stored by `0x63a0dfec str r3,[sp]`.

All 15 four-conversion rows carry exactly one `stack_args` entry (`sp+0x0`); the 155 three-conversion rows carry
none (stack stores in their blocks belong to other calls and are not format slots). The plain `r3` always duplicates
or derives from `r2` (`mov r3, r2`) or is a second accessor value (`mov r3, r7/r8/r6`).

## 8. Consumer contracts

The 29 host routines are the JPEG decode/encode/estimate/open/queue/qtable/rotate/tanz handlers and the `tsk_jpeg`
dispatcher. `subsystem` is `[jpg]` for all rows; `identity` is the label the routine logs (the image has no symbol
for these addresses), and every consumer row records inputs, outputs, calls, return path and the site count.

| `fn_va` | Size | Sites | Identity |
| --- | --- | --- | --- |
| `0x63a09234` | 2072 | 14 | dgis_jpeg_decode_check_param (+ output_image_size, zima_rpt) |
| `0x63a09e4c` | 1632 | 10 | dgis_jpeg_encode_check_param (+ zima_rpt) |
| `0x63a0a4f0` | 1180 | **12** | dgis_jpeg_estimate_check_param (+ zima_rpt) |
| `0x63a0a98c` | 172 | 2 | dgi_jpeg_extent_pointer_set_addr |
| `0x63a0aa38` | 180 | 2 | dgis_jpeg_extent_pointer_chk_add |
| `0x63a0aaec` | 280 | 2 | dgis_jpeg_extent_pointer_chk_sub |
| `0x63a0ac04` | 468 | **3** | dgis_jpeg_fast_dec_sacb |
| `0x63a0b2c0` | 780 | 4 | dgis_jpeg_fast_enc_check_param_first |
| `0x63a0b7e4` | 928 | 6 | dgis_jpeg_fill_check_zima_rpt |
| `0x63a0bdb0` | 204 | 4 | dgi_jpeg_open_check_param |
| `0x63a0be7c` | 400 | 4 | dgi_jpeg_open_tskproc_sa_ack |
| `0x63a0c00c` | 1092 | 12 | dgi_jpeg_open_tskproc_sa_comp |
| `0x63a0c450` | 376 | 4 | dgi_jpeg_open_tskproc_sa_open_ack |
| `0x63a0c5c8` | 616 | 8 | dgi_jpeg_open_tskproc_sa_open_comp |
| `0x63a0c830` | 280 | 2 | dgi_jpeg_open_tskproc_sa |
| `0x63a0c948` | 496 | 2 | dgi_jpeg_open_tskproc |
| `0x63a0cb74` | 180 | 2 | dgi_jpeg_qtable_calc_qscale |
| `0x63a0cc28` | 208 | 2 | dgi_jpeg_qtable_conv_u4d82float |
| `0x63a0cd50` | 224 | 2 | dgi_jpeg_queue_init |
| `0x63a0ce30` | 176 | 2 | dgi_jpeg_queue_push |
| `0x63a0cee0` | 152 | 2 | dgi_jpeg_queue_pop |
| `0x63a0cfbc` | 604 | 8 | dgi_jpeg_rotate_check_image_size |
| `0x63a0d218` | 1176 | 8 | dgis_jpeg_rotate_check_param (+ zima_rpt) |
| `0x63a0d6b0` | 628 | 4 | dgis_jpeg_sa_setbw_check_sa_rslt |
| `0x63a0d924` | 916 | 6 | dgis_jpeg_sa_rotate_check_sa_rslt (+ check_param) |
| `0x63a0de34` | 1040 | 8 | dgi_jpeg_tanz_encode (+ enc_check_param) |
| `0x63a0e2a0` | 804 | 6 | dgi_jpeg_tanz_ready (+ ready_check_param) |
| `0x63a0e608` | 1596 | **18** | dgi_jpeg_tanz_sort (+ check_param, check_zima_rpt) |
| `0x63a1112c` | 422 | 6 | tsk_jpeg |

The busiest routines are `dgi_jpeg_tanz_sort` (18 sites), `dgis_jpeg_estimate_check_param` (12, because its two
format loads at `0x63a0a7c0/0x63a0a7dc` and `0x63a0a85e/0x63a0a878` are each reused for a second invocation),
`dgis_jpeg_decode_check_param` (14) and `dgi_jpeg_open_tskproc_sa_comp` (12). The shared error tail `0x63a0dff4`
is reached by the three tanz-encode sites, `0x63a0e48c` by the three tanz-ready sites, and `0x63a0ebea` by the
tanz-sort sites.

## 9. Red team

- Every one of the 165 rows was re-derived from the image bytes after the first draft: the pair literal/pool word,
  the `add pc` target, the text bytes, the transfer address and the terminal body. No row was kept from an
  unverified disassembly.
- The first pass transferred two sites to `0x63d79ffa` (a memset) because the format register was moved
  (`mov r0, r6/fp/r4/sl`) after passing through that call; register tracking over the whole block corrected them to
  the `bl 0x63c26e94` at `0x63a0a7e0/0x63a0a7f0/0x63a0a87c/0x63a0a88c`. The Ghidra-union pass found the same
  reuse sites independently.
- The Ghidra-listed `bl` address `0x63a0a8aa` for reuse row 8 was refuted by the bytes: the `bl` begins at
  `0x63a0a8a8`. The ledger uses the byte address.
- The apparent `bge #0x63a0c7b4` at `0x63a0c7dc` is decoded literal-pool data, not a branch; the `0x63a0c7b8` gate
  was rewritten accordingly.

## 10. What stays open

- Why the build replaced the formatter with the `0x63c26e94` stub is not established statically; the stub has 7,050
  call edges and no pointer word, so the build flag that removed formatting is not recoverable here.
- The `[jpg]` texts carry no level guard: the level byte that would gate them is never read by the stub. Whether
  another build formats them is not decidable from this image.
- `0x63a0ac04` and `0x63a1112c` have no `call_edge` caller (only indirect/tail entry); their callers are runtime
  dispatcher entries (pointer table / task message), not static edges.
- The unindexed helper `0x63a0cb38-0x63a0cb70` is outside this band and its caller was not established.
