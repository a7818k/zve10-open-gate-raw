# E4048 — S2D: the newline-terminated `[CMNHANDLER]` band a (`0x639c1024`, `0x639c1180`) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay, no Ghidra-only claim)
- **Slot:** Shard `S2D`. This is **not** a shard item: every one of its 21 formats ends in `0x0a`, so
  `tools/research/avcam_image.py extract_strings` (printable `0x20..0x7e` only) never made a `string` row,
  and `avcam.py dossier` shows the strip-LF text but no tag/`string_ref` entry. The band is attributed to
  shard `S2D` here and in the two new ledgers only. `docs/avcam-map/README.md`, the shard JSONs and every
  other worker's files are untouched. No new ledger entry was added to the README on purpose.
- **Files added:** `docs/avcam-map/cmnhandler-nl-a-site-ledger.jsonl` (21 rows),
  `docs/avcam-map/cmnhandler-nl-a-consumers.jsonl` (2 rows), the evidence record
  `docs/evidence/4048-avcam-s2d-cmnhandler-nl-band-a.md`, and
  `tests/test_avcam_s2d_cmnhandler_nl_band_a.py`.

## 1. Inputs

| Input | Detail |
| --- | --- |
| Firmware image | `artifacts/qemu-a6400/inputs-a/av-cam.bin`, SHA-256 `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`, ORIL base `0x635c6000`, 16,803,048 bytes (SHA-256 rechecked before analysis) |
| Pair index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite`, table `pair(ldr_va, add_va, pool_va, word, target)`, 109,599 rows; every row recomputed from image bytes in this analysis |
| Code index | `loop/scratch/avcam-map/avcam_map.sqlite`: `function`, `call_edge`; `python3 loop/tools/avcam.py dossier 0x639c1024 0x639c1180` |
| Disassembly | `python3 loop/tools/avdis.py range 0x639c1024 0x639c1400 --limit 0`, plus targeted `range` reads of the sink `0x63d6c784..0x63d6c7aa`, gate `0x639e2b60..0x639e2bd4`, terminal `0x639e2b10..0x639e2b58`, stub `0x63c26e94`, callers `0x63d62770..0x63d627d0` and veneers `0x63d61390..0x63d613d0` |
| Prior evidence | E4032 (`docs/evidence/4032-avcam-s2d-iml-handler-nl-bands.md`) for the shared live logger chain and the exact polarity/offset of its gates; this record re-checks the instructions it relies on |
| Live queries | `rea xrefs <image> 0x63d62786` → `ev_0cea1781624d09d0e19223b7ac7deba9c5620e42a6cf26459692115328c20576` (veneer `0x63d613ba`); `rea xrefs <image> 0x63d627b8` → `ev_219593018eeb90fe44352de851296fc3e0b167698ddde5aae254462bafb97201` (veneer `0x63d613aa`); `rea xrefs` on `0x63d613aa` → `ev_ff5e2b7a48d52616c94de983a1d1038fd8797dc5ec12c5178671c21d31141273` (`[]`), on `0x63d613ba` → `ev_1bda0bfcd5d5ab74f214176453ed8c164f229a72c2426ab5832c9ab59d40e832` (`0x63d61ad2`), on `0x63d61ad2` → `ev_2a993de91f7e0137d9a1c3ea317326d6f010bcab31fd9468ace53c8dc094f240` (`0x63d61ad6`), on `0x63d61ad6` → `ev_ff6ace2cde95773c69710286fb23f13e1ce1fcac5caf676d22132fe0c16157b5` (`[]`), on the two unpaired strings `0x63f55c86` / `0x63f55ca1` → `ev_93bd9ec733856064edf46206cbc5543750ee3fad1b1829219eac411d013545c6` / `ev_85a71389d6932431aea9e2f33b7fc2ee4dc20d9a739072c0e2e7472a34ac2541` (both `[]`) |
| Overlap check | `gh pr list --repo ivica00/bionz-x-research --state open --limit 200` (PRs #1078 IMOLA NL, #1081 CDiag, #1076 STATECACHE, #1073 jpg, libObj PRs): none covers `[CMNHANDLER]` band a or these two functions |

## 2. Scope and census (re-derived, not copied from the task description)

A decoder walked all 109,599 `pair` rows, decoded the four bytes at `ldr_va` and at `add_va` with capstone/Thumb,
recomputed `pool = ((ldr+4) & ~3) + disp`, read the literal word, recomputed
`target = word + add + 4`, and read the bytes at `target`. Results:

- The image holds **59** LF `[CMNHANDLER]` strings (a byte scan for `[CMNHANDLER]` up to the next NUL, keeping
  only `0x0a`-terminated hits; **59** distinct texts). **57** of them carry a PIC pair in the index (**57**
  paired, **0** non-LF paired, **0** disagreements with the stored `pool` / `word` / `target`, no false pair
  row, no missing one). The remaining **2** have no pair row and no xref: `0x63f55c86`
  `[CMNHANDLER]ImolaEchoBack\n` and `0x63f55ca1` `[CMNHANDLER]send_other_data_adr:0x%X\n` (REA xrefs for both
  return `[]`, evidence `ev_93bd9ec733856064edf46206cbc5543750ee3fad1b1829219eac411d013545c6` and
  `ev_85a71389d6932431aea9e2f33b7fc2ee4dc20d9a739072c0e2e7472a34ac2541`); they are unmapped, not band a.
- **21** of the **57** paired sites are inside the two slice functions: **7** in `0x639c1024` (text VAs
  `0x63f555c8..0x63f556b9`) and **14** in `0x639c1180` (`0x63f556e0..0x63f558b3`); site VAs
  `0x639c103a..0x639c1368`, all 21 distinct in `ldr_va`, `add_va` and `string_va`.
- The other **36** LF sites are outside the slice and were not modified: 25 in `0x639c1400`, 7 in
  `0x639c18e8`, 2 in `0x639c1844`, 1 in `0x639c18ac`, 1 in `0x639c1ad4`. The `[DECHANDLER]` region from
  `0x639c1b30` upward is E4032's, already shipped.

## 3. Functions and extents

| Function | Index size | Real extent checked in the image | Sites | Format family | Role | Sole caller |
| --- | --- | --- | --- | --- | --- | --- |
| `0x639c1024` | 348 B | body `0x639c1024..0x639c115a` (`pop.w`), nop `0x639c115e`, own 8-word pool `0x639c1160..0x639c117f`, next prologue `0x639c1180`; previous function ends at `0x639c1024` | 7 | `cmn-vcd-boot` (`ImolaVcdBoot` + six boot-resource fields) | logs VCD boot configuration, then hands six values to `0x639e15a4` | `0x63d627b8` (`bl` at `0x63d627c8`) |
| `0x639c1180` | 640 B | body `0x639c1180..0x639c13c2` (`pop`), own 15-word pool `0x639c13c4..0x639c13ff`, next prologue `0x639c1400` | 14 | `cmn-init` (`ImolaInit` + two buffer addresses/sizes + nine config fields: 8 bytes and the `ldrh` halfword at `+0x14`) | passes two request pointers through the identity path of `0x63c11654` and stores them back unchanged, logs the request, then calls `0x639e12a4` | `0x63d62786` (`bl` at `0x63d627a8`) |

Both index extents are **exact** — no `fn_size` correction is needed in this band (unlike E4032's
`0x639c4434`). Neither function is a thunk or a shared tail block: both have their own prologue, epilogue
and literal pool, and neither is a vtable slot identified in the image.

## 4. Transfers and sinks

| Item | Finding |
| --- | --- |
| Transfer | All 21 sites: `bl #0x63d6c784`, `transfer_kind = bl`; no `b` / `b.w` transfer in this band. Site transfer addresses are the 21 distinct `transfer_va` values in the ledger (`0x639c1054` … `0x639c137c`). |
| Live wrapper | `0x63d6c784`: `push {r4,r5,r6,lr}`; `sub sp,#0x20`; copies caller `sp+0x0..0x10` into its own frame and sets its vararg pointer to caller `sp+0x14` (`str r4,[sp,#0x14]` at `0x63d6c798`); `bl 0x639e2b60` at `0x63d6c7a4`; `pop` at `0x63d6c7aa`. `0x63d6c7ac` is a separate setter and is not part of the call. |
| Gate in the sink | `0x639e2b60`: `ldrb r1,[sb,#8]` with `sb = logger+0x1900` (`0x639e2b64` / `0x639e2b6e`), `cmp r1,#0` / `bne 0x639e2c80` at `0x639e2b7c` / `0x639e2b7e` (suppression byte `logger+0x1908` drops when non-zero); then `0x639e2b80 add.w r3,r5,#0x300` / `0x639e2b84 add.w r3,r0,r3,lsl #3` / `0x639e2b88 ldrb r3,[r3,#4]` / `beq 0x639e2c80` at `0x639e2b8c` (enable byte `logger+0x1814`), and `0x639e2b8e add.w r3,r5,#0x308` / `0x639e2b92 adds r3,#5` / `0x639e2b94 add.w r3,r0,r3,lsl #3` / `0x639e2b98 ldrb r3,[r3,#4]` / `beq 0x639e2c80` at `0x639e2b9c` (enable byte `logger+0x187c`). The index is `r5 = r2 = 2`, the sub-category (`0x639e2b72 mov r5,r2`), not `r1 = 0x68` (the category), so the offsets are `(2+0x300)*8+4 = +0x1814` and `(2+0x308+5)*8+4 = +0x187c`. `0x639e2c80` is the common stack-unwind/drop tail. The level word is not discarded either: `0x639e2b76 mov sl,r3` and `0x639e2bb2 str.w sl,[sp,#0x22c]` store it into the argument block passed to `0x639e2b10` at `0x639e2bbe`. |
| Terminal | `0x639e2b10`, called at `0x639e2bce`: prefixes `[file:%s][L:%d]` (`0x63f606a1` via `0x63ac97a4` at `0x639e2b3a`), formats with `0x63ace2fc` at `0x639e2b52` into a 0x200-byte buffer and queues the record. |
| Discard stub | `0x63c26e94` is `push {r0,r1,r2,r3}; movs r0,#0; add sp,#0x10; bx lr`: no site in this band calls it, so the text is live and recoverable at runtime. |
| Gate at the sites | Neither function contains a conditional branch, `cbz` or IT block; every site is reached on the straight-line call path. The banner sites are the first log call after the prologue (`0x639c1054`, `0x639c11c2`). |

## 5. Argument contract

| Slot | `0x639c1024` | `0x639c1180` |
| --- | --- | --- |
| `r0` | return of `bl 0x639e2ac4` (logger object); saved into `sl` for sites 2-3 because `0x63c11654` clobbers `r0`, restored by `mov r0,sl` at `0x639c1084` / `0x639c10b6` | return of `bl 0x639e2ac4` at the address named in each row; no later writer before the transfer |
| `r1` | `movs r1,#0x68`, category, seven distinct instruction addresses `0x639c1038..0x639c112a` | `movs r1,#0x68`, fourteen addresses `0x639c11b0..0x639c1366` |
| `r2` | `movs r2,#2`, sub-category, `0x639c103c..0x639c112e` | `movs r2,#2`, `0x639c11b4..0x639c136a` |
| `r3` | `movs r3,#0` at the banner (`0x639c1046`); elsewhere `mov r3,r4` with `r4 = 3` (`0x639c1040`) | `movs r3,#0` at the banner (`0x639c11be`); elsewhere `mov r3,r5` with `r5 = 3` (`0x639c1196`) |
| `sp+0x0` | 3, from `stm.w sp,{r4,r7}` (`r4 = 3`) | 3, from `stm.w sp,{r5,r7}` (`r5 = 3`) |
| `sp+0x4` | -1 (`mov.w r7,#-1` at `0x639c1048`) from the same `stm.w` | -1 (`mov.w r7,#-1` at `0x639c1198`) |
| `sp+0x8` | `0x63f5559d` `common/imola_common_api_common_handler.cpp`, `r6` made by `add r6,pc` at `0x639c104c` | same file string, `r6` made by `add r6,pc` at `0x639c119c` |
| `sp+0xc` | source line `0x24..0x2b` (36..43), immediate loaded just before each block | source line `0x3b..0x49` (59..73) |
| `sp+0x10` | format string made by the pair's `add r3,pc` and stored immediately after it | same |
| `sp+0x14` (+`0x18`) | banner has no values; sites 2-3 store `u32 [arg1+0]` / `u32 [arg1+4]` (`ldm.w r1,{r8,sb}` at `0x639c102c`) and the returns of `0x63c11654(r8, r1=0x12, r2=0)` / `0x63c11654(sb, r1=0x12, r2=0)`; sites 4-7 store `u32 [arg1+8/0xc/0x10/0x14]` (`r5 = r1` at `0x639c102a`) | banner has no values; sites 2-14 store the request words `+0`, `+4`, `+8`, `+0xc`, `+0x10`, `+0x11`, `+0x12`, `+0x13`, `ldrh +0x14`, `+0x16`, `+0x17`, `+0x18`, `+0x19` (`r4 = r1` at `0x639c1186`) |

Every `r0..r3` and `stack_args` entry in the ledger names the exact writer instruction; all 21 ledgers'
addresses and mnemonics were re-checked instruction by instruction against the disassembly. `r3` is not a
spare argument at the two banner sites: the sink reads it (`0x639e2b76 mov sl,r3`) and stores it into the
argument block it hands to `0x639e2b10` (`0x639e2bb2 str.w sl,[sp,#0x22c]`, block starting at `sp+0x228`
passed at `0x639e2bbe`).
`0x63c11654` is called twice with `(r1=0x12, r2=0)` in `0x639c1024` (`0x639c105c movs r1,#0x12` /
`0x639c105e movs r2,#0`; calls at `0x639c1064` and `0x639c1096`); that argument pair branches to `0x635dd8f4`
(`0x63c11658` / `0x63c11670` / `0x63c11676`), which dispatches through `[[*(0x645c80fc)+0x14]+0x30c]`
(`0x635dd8fe` / `0x635dd900`). The return is stored into the log frame only, at `sp+0x18`
(`0x639c1082` / `0x639c10b4`); no store writes `[arg1+0]` or `[arg1+4]`. In `0x639c1180` both calls take
`(r1=0x10, r2=1)` (`0x639c118a` / `0x639c1190`), which is the identity path (`0x63c11668 cmp r2,#1`; `it ne`;
`movne r0,#0`; `bx lr`): the pointers come back unchanged, so `0x639c119e` / `0x639c11a6` store the same values
back and no rewrite happens. `0x63c11654`'s other branches and the callees they tail-branch to are not claimed.
The init request is a 0x1c-byte copy (`0x63d62786` copies 7 words); the 0x2c-byte argument block of the final
call is a separate stack copy of request offsets `+8..+0x19` (`0x639c1380..0x639c13b6`), not the whole request.

## 6. Identity and reachability

The only identity anchor in the image is the file string `0x63f5559d` `common/imola_common_api_common_handler.cpp`
(the word at `0x639c1164` / `0x639c13c4`); `0x63f555b5` immediately before it is `vcMpeg2BootImpl`. No RTTI
name, vtable slot or method name for this class was found, so the `subsystem` values in the consumer rows are
file-string-level attributions, not method claims. `call_edge` has exactly one caller per function: the wrappers
`0x63d627b8` (32 B) and `0x63d62786` (50 B). They are reached by the 6-byte veneers `0x63d613aa`
(`ldr r0,[r0]; b.w 0x63d627b8`) and `0x63d613ba` (`ldr r0,[r0]; b.w 0x63d62786`), per the two REA xrefs
above. REA resolves one further hop for the init veneer only: `0x63d613ba` is branched to from `0x63d61ad2`
(`b.w 0x63d613ba`, `ev_1bda0bfcd5d5ab74f214176453ed8c164f229a72c2426ab5832c9ab59d40e832`), which is branched
to from `0x63d61ad6` (`ev_2a993de91f7e0137d9a1c3ea317326d6f010bcab31fd9468ace53c8dc094f240`); `0x63d61ad6`
itself has no xref (`ev_ff6ace2cde95773c69710286fb23f13e1ce1fcac5caf676d22132fe0c16157b5`). The boot veneer
`0x63d613aa` has no xref at all (`ev_ff5e2b7a48d52616c94de983a1d1038fd8797dc5ec12c5178671c21d31141273`).
Above that point neither entry is a BL caller or a pointer word, so both entry paths stay unresolved. The
wrappers compute `r0` as `add.w r0,r4,#8` (`0x63d627c4` / `0x63d627a4`), i.e. a pointer to obj+8, not a load
of the word at obj+8; `0x63d62786` additionally copies seven words from its own argument into `sp+4` and
passes that copy as `r1`. Each row's `reachable_by` records this chain.

## 7. Corrections and oddities

1. **Function extents:** no correction. Both index rows (348 B and 640 B) end exactly at the next real
   prologue; pools belong to their own function.
2. **Pair index:** no correction; 109,599 rows recomputed with zero field disagreements.
3. **Invisible strings:** the extractor's strip-LF means `dossier`, `tag` and `string_ref` cannot see these
   formats; the site census came from the pair index + raw bytes, not from the map DB.
4. **Wrapper BLs:** `0x63d627b8` calls `0x63d62626` and `0x63d62786` calls `0x63d62642`, both 2-byte
   `bx lr` no-ops that are not indexed functions. The copy bodies at `0x63d6262a` / `0x63d62644` are separate
   indexed functions and are **not** the BL targets. `0x63d62786` performs its 7-word copy inline instead.
5. **Logger wrapper extent:** the index row of `0x63d6c784` is 50 B because the separate 10 B setter
   `0x63d6c7ac` follows it; the wrapper's own body ends at `0x63d6c7aa`.
6. **Gate polarity and offsets:** the suppression byte `logger+0x1908` drops a record when non-zero. The two
   enable bytes are `logger+0x1814` and `logger+0x187c`, indexed by the sub-category `r2 = 2`
   (`(2+0x300)*8+4` and `(2+0x308+5)*8+4`); indexing by the category word `r1 = 0x68` would give `+0x1b44` /
   `+0x1bac`, which the gate code never computes. An earlier draft of sections 4 and 7 carried those two
   wrong offsets; corrected here from `0x639e2b80..0x639e2b9c`.
7. **`r3` at the banner sites:** not "unused". The sink copies it (`0x639e2b76`) and stores it into the
   terminal argument block (`0x639e2bb2`), so it is a live part of every record.
8. **No request rewrite:** the `0x63c11654(ptr,#0x10,1)` calls in `0x639c1180` are the identity path, and the
   `(0x12,0)` calls in `0x639c1024` only return a value into the log frame; neither function stores a changed
   value into the request. The `0x639c1396 ldm.w r4,{r0,r1}` words and the driver call's argument roles are
   left open in section 8.
9. **Census:** 59 LF `[CMNHANDLER]` strings, 57 paired, 2 unpaired and unmapped (`0x63f55c86`, `0x63f55ca1`);
   only the distinction matters here, none of the three counts is a claim about other bands.
10. No thunk/shared-tail attribution was invented for either function.

## 8. Open questions

- How `0x63d613aa` (boot) and `0x63d61ad6` (init) are entered: no BL caller, no pointer word and no xref was
  found for either (`ev_ff5e2b7a...`, `ev_ff6ace2c...`), so the chain stops there.
- Class/method identity beyond the file string: no RTTI name or vtable slot found for this common handler.
- Semantics of `0x63c11654` beyond the two argument pairs used here (its `0x12/0` branch into `0x635dd8f4` and
  its `0x10/1` identity path), and the callees `0x635dd8f4` dispatches to; also `0x639e15a4` and `0x639e12a4`.
- `0x639c1180`'s driver call `0x639e12a4` at `0x639c13bc`: `0x639c1396 ldm.w r4,{r0,r1}` loads
  `r0 = [req+0]` (a pointer) and `r1 = [req+4]` (the `enc_bin_buf` size, the same word `0x639c11fe ldr
  r3,[r4,#4]` feeds to the `[CMNHANDLER]enc_bin_buf size` text) with no writeback and no later writer before
  the call, while the 0x2c-byte stack block is assembled from request offsets `+8..+0x19`; what the driver
  does with either is not established.
- The C type and field names of the boot/init request structures are known only from the log labels.
- The other 36 LF `[CMNHANDLER]` sites are outside this slice and are deliberately left open.

## 9. Verification

- 21 ledger rows, 21 distinct `ldr_va` / `add_va` / `string_va`, sorted by `ldr_va`; bands `cmn-vcd-boot` 7,
  `cmn-init` 14; all texts start `[CMNHANDLER]` and end `0x0a`; all `tagged: false`; all transfer targets
  `0x63d6c784`, all sinks `logger`, all terminals `0x639e2b10`; every note ends with the full image SHA-256.
- Every row carries `reachable_by` with the caller chain from `call_edge` plus the `rea xrefs` evidence id
  (`ev_21959301...` for the 7 boot rows, `ev_0cea1781...` / `ev_1bda0bfc...` / `ev_2a993de9...` /
  `ev_ff6ace2c...` for the 14 init rows).
- The gate text in every row names `logger+0x1814` / `logger+0x187c` with the `(2+0x300)*8+4` /
  `(2+0x308+5)*8+4` derivation, and no row claims `r3` is unread.
- 2 consumer rows, one per indexed function, with extents 348 / 640 B.
- `python3 -m unittest tests.test_avcam_s2d_cmnhandler_nl_band_a -v` (CI guard, artifacts only) passes.
- `python3 loop/tools/avcam.py verify` reports 0 FAIL for these four files (no shard item or state changed); the
  remaining WARNs are untracked `_tmp/` scratch files of other band workers and are left alone.
- **Status: verified** for the 21 attributed sites; unresolved items are listed in section 8 only.
