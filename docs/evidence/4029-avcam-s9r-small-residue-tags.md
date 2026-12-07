# E4029 — S9R small residue tags (`HS`, `WARNING`, `TOP`, the two `ddl_jpeg` tags, `AFMAP`) re-baselined on `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `9R` (`docs/avcam-map/shards/S9R_residue.json`), items `HS`, `WARNING`, `TOP`,
  `ddl_jpeg_analyze_stream_info`, `ddl_jpeg_decode` (states stay `DECOMPILED`) and `AFMAP` (state stays `UNMAPPED`)
- **Artifacts:** `docs/avcam-map/s9r-smalltag-site-ledger.jsonl` (18 rows),
  `docs/avcam-map/s9r-smalltag-consumers.jsonl` (12 rows)

The two ledgers are new files: they are not listed in `docs/avcam-map/README.md` (that file is shared with other open
PRs on this shard), so this record is their index. The site ledger is grouped by tag in the order `HS` (12), `WARNING`
(2), `TOP` (2), `ddl_jpeg_analyze_stream_info` (1), `ddl_jpeg_decode` (1) and sorted by `site_ldr_va` inside a group;
the consumer ledger is sorted by `function`. Every row names the image SHA-256.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` (VA − base = file offset) |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| PIC pair index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 `LDR`+`ADD pc` pairs) |
| Disassembler | capstone 5.0.7, Thumb |

The six rows carried notes pinned to `90d515cf` (the ILCE-6400 2.00 updater build that is not on this server). Every
address in those notes is stale here: this slice re-derives the strings, sites, consumers, extents and gates from the
`dd8f8d0c` bytes. Tag string counts on this image: `HS` 10 strings / 12 sites / 7 consumers, `WARNING` 2 / 2 / 2,
`TOP` 2 / 2 / 2, `ddl_jpeg_analyze_stream_info` 1 / 1 / 1, `ddl_jpeg_decode` 1 / 1 / 1 (shared consumer), `AFMAP` 2
strings / 0 sites.

## 2. Method

1. For each of the 18 sites the `LDR Rd,[pc,#imm]` literal was decoded from the image bytes, the pool word read at
   `((LDR+4) & ~3) + imm`, the following same-register `ADD Rd,pc` resolved with `pc = ADD+4`, and the result compared
   with the exact start of the indexed string. All 18 targets reproduce independently of the pair index.
2. Each consumer body was read in full in the disassembly (decompiler output only as a reading aid); the true entry,
   the body end (last instruction plus its literal pool), the transfer kind, the last writer of every variadic
   argument, and the controlling conditional branch of each site were recorded.
3. `avdis.py tag`/`refs`, the `string`/`string_ref`/`string_pointer` tables and REA (`rea xrefs`, one query at a
   time) were used for caller and reference completeness. REA xref answers used here, with their `evidence_id`:
   `0x636e70d0` empty `ev_92fbe2574cba8adab9bc021c245c0a41bb10a04fb4dda4147af7e18f084e2387`;
   `0x636e6fd0` → `0x639e3db6` `ev_d69addf07a6db642bfe510fb08f0c84ddcd9a946616277784ccded55be85891f`;
   `0x6386b336` empty `ev_faa8fd730382c3257ae2b42a44476b57abf6af4933b5c80246c8fad25d656d6a`;
   `0x6386b50e` empty `ev_b13398a0d5ec29c5e746a889865a958c956ba8d08ddc08483bd26f4fcac41f30`;
   `0x63a93f00` empty `ev_66251c6ff137d90f718609945f17c9da845935d4c5c30d4e89efb18e09ef6037`;
   `0x63772d24` empty `ev_3026086375672821ebfedf49f6e81e4afb0a40cabca3a140ba0e70ab8bab9f86`;
   `0x63773480` → `0x63b50d42` `ev_953fc999ad44103a06b2fd9589fad6611934ddcb1b26cce704319a15202bdd8d`;
   `0x63f032d1` empty `ev_a6394a307d159757f732e0ea0936fb55a8031984cbdb886692b90cec1d031af7`;
   `0x63f032f8` empty `ev_ba88a3deb0fe67bff7c17539ff8153a6eafe65077be024ffcb86c5ca2ef31fc9`.
4. The index's `string_ref` table is not complete for this slice and was not used as the site list: it has no row at
   all for `0x63ee6f73` and `0x63ee6f98`, and for `0x63f1a1b6` it lists only the `0x6386b336` site although the pair
   index also has the `0x6386b5b6`/`0x6386b5ba` site in `0x6386b50e`. The ledger follows the pair index (the same
   source `avdis.py tag` uses).

## 3. Sink model

| sink | kind | sites | what it is |
| --- | --- | ---: | --- |
| `0x63c26e94` | discard stub | 12 | `push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr` — compiled out in this build |
| `0x6394ec5c` | live logger | 4 | `vsnprintf` `0x63ace2fc` into `0x81` bytes, then `0x6394e4e4(1, buf, len)`; entry inside `0x6394ec3c` |
| `0x63772bcc` | queue logger | 2 | `vsnprintf` `0x63ace2fc`, then channel 6 through `0x63772ab0`, which posts with `0x635dd534`/`0x635dd470` on handles `0x8f013a`/`0x8f0313` |

So the SYSHS `[SYSV][HS]` texts, the `[SFRA][WARNING]` text and both `ddl_jpeg` NG texts cannot be rendered by this
build; only the three LIF `[BL][HS]` sites, the YC `[WARNING]` text `0x63eff536` (live logger `0x6394ec5c`, row 13 of
the site ledger) and the two `[TOP]` texts reach a backend.

## 4. `HS` — 10 strings, 12 sites, 7 consumers

The tag covers two unrelated code areas.

**SYSHS service band (`0x636e6f2c..0x636e736c`).** `0x636e70d0` (648 B) is the `tsk_syshs` loop: it initialises
(`0x636e6ca4`, `0x636e6dd0(0,1,0x01234567,0x89abcdef)`), receives from the `0x00c20219` pool with `0x635dd4c4`
(timeout −1) into `sp+0x34`, and dispatches on message word 0 through the Thumb-2 `tbh [pc,r3,lsl #1]` at
`0x636e710c`. The 8-byte table at `0x636e7110` holds `0x0004 / 0x008a / 0x00bb / 0x00d9`, i.e. cases
0 → `0x636e7118` (send), 1 → `0x636e7224` (register), 2 → `0x636e7286` (unregister), 3 → `0x636e72c2` (exit, sets
`r4 = 1` so the loop ends). The register case stores `msg[4]` and `msg[8]` into the 20-entry, 8-byte-stride table at
`0x641ccff0` (base re-derived from `0x636e71e2`+`0x636e71e4`; the register case uses `0x636e724a`+`0x636e724e`), so
**the reg_id/unreg_id values are the message words `[r4+4]` (`0x636e7256`, `0x636e728c`) and `[r4+8]`**. The send case
builds a `0x1c`-byte record at `sp+8` from `msg[4..0x14]`, copies it to `0x641ccfd4`, posts `0x636e6dd0(0x80,1,msg[0x14])`
at `0x636e71d6` and then delivers the record to every non-empty table slot through `0x636e6f2c`.

The three error wrappers send event codes 1, 2 and 3 through `0x636e6f2c` and log a non-zero send result:
`0x636e7008` (code 1, called by `bl 0x6373c2dc` in `0x6373bf40`), `0x636e6fd0` (code 2, reached by the tail branch
`b.w 0x636e6fd0` at `0x639e3db6` in `0x639e3d74`, the lib_vfc `unregister_cb_i(SYSHS)`), and `0x636e7040` (code 3,
called by `bl 0x636e77fc` in the 36-byte init routine `0x636e77f4`). Code 3 is accepted by TBH case 3, which only sets
`r4 = 1` and frees the message.

Site gates: receive error on `cbz r0` at `0x636e70f8` (both paths still dispatch); `call syshs_send_msg` while the
counter word at `0x645c5c0c` (dereferenced through `0x645c1798+0x4474`) is ≤ 9 (`cmp` `0x636e71c2`); per-slot send
error on `cbz r0` at `0x636e71fc`; `reg_id` only when the id is absent and an empty slot exists; `unreg_id` only when
a slot holds the id (`cmp` at `0x636e7292`); `osal_free_msg %x` only when the message header word `[msg-4]` is not
`0x00c2021e` (`cmp` at `0x636e72cc`) and the free returns non-zero (`cbz` `0x636e72d8`).

**LIF power-sequence band.** `0x6386b1bc` (108 B) is the power-off sequence: `cmp r3,r2` at `0x6386b1f0` with
`0x1770` and `bls` `0x6386b204` select the text only when the counter at `0x6431b5dc` exceeds it. `0x6386b336`
(358 B) and `0x6386b50e` (286 B) are two variants of the power-sequence state machine; both print when the tick
counter (`0x6431b55c` / `0x6431b558`) is greater than the limit word (`0x64558710` / `0x64558718`),
`cmp`+`bls` at `0x6386b41c` / `0x6386b5b2`. All three sites reach the live logger `0x6394ec5c`. `0x6386b1bc` has 6
`bl` callers in `0x6386cdbc`; the two state machines have no caller and no Ghidra xref.

## 5. `WARNING` — 2 strings, 2 sites, 2 consumers

`0x63760e50` (292 B) is a port-id dispatcher: `r0` is a port id, `r1` a `0x18`-byte descriptor copied at
`0x63760e56..0x63760eb4`, `r2` an on/off flag that picks the channel constants `0x7d/0x7c/0x7b/0x57/0x56/0x55` versus
`0x7a/0x79/0x78/0x54/0x53/0x52`, `r3` a word forwarded to `0x63d5fc54`. `cmp r0,#0x12` at `0x63760eb8` returns for
`r0 > 0x12`; the `tbb` at `0x63760ebc` uses the 19-byte table at `0x63760ec0`, and only entry `0x12` (byte `0x52`)
reaches `0x63760f64` and the `YC: [WARNING] EN_APL_AIC_PORT_W2_DDR1 not available` text; entries 0..0x11 call
`0x63d5fc54`. The 13 indexed callers (`0x63ccb520` six times with `r0 = 0..5`, `0x63ccb578` six times with `r0 = 0..5`,
`0x63ccbcfc` once with `r0 = r4`) never pass 18, so **the print is unreachable from the mapped call graph** — not
dead by construction (the caller does not bound `r0`), but no mapped caller can produce it.

`0x63a93f00` (408 B) is the `ScalarInfraSequenceSaStage` retry: three gates — `[r1+0x2a] == 1` (`cmp` `0x63a93f0e`,
`bne` `0x63a93fc4`), the retry `0x63a8c7b8(r8,0,r4+0x294)` returning non-zero (`beq` `0x63a93fcc` is the success path),
and `r7 != 0` (`cbz` `0x63a93f60` suppresses the first failure) — select the text, printed with `r1` =
`0x63f78b05` `ScalarInfraSequenceSaStage.cpp` and `r2` = `0x136` (line 310). Each failed iteration waits 2 s through
`0x635dd4a8`; past `0x9c4` failures the `[SFRA][ERROR]` text `0x63f781f0` is printed and the function returns
`0x8000`. Sink is the discard stub: the warning is compiled out.

## 6. `TOP` — 2 strings, 2 sites, 2 consumers

`0x63772d24` (392 B) retries the receive `0x63772cc8(sp+0x1c)` forever; `cbnz r0` at `0x63772d34` sends a failed
receive to the `[TOP]: MESSAGE RECEIVE ERROR` text and then `b 0x63772d2e` retries. Gate polarity: **log when the
receive returns 0**, continue when it returns non-zero. `0x63773480` (40 B) is a one-shot MMU reporter: `bl 0x63ce785e`
gives the status in `r2` (`mov r2,r0` at `0x63773486`), `cbz` at `0x63773488` returns on 0, `cbnz` at `0x63773490`
skips when the latch byte at `0x6447afb4` is already set, so `[TOP]: mmu error detected!:0x%x` prints the **first**
non-zero status only, and the site latches the byte at `0x6377349c`. Both sites reach the queue logger `0x63772bcc`,
not a discard stub: the `[TOP]` texts are live, subject to that sink's own per-channel `0x200`-byte budget check
(`0x63772c0c..0x63772c30`). `0x63773480` is reached by the tail branch `b.w 0x63773480` at `0x63b50d42` at the end of
`0x63b50cf4`.

## 7. `ddl_jpeg_analyze_stream_info` and `ddl_jpeg_decode` — one consumer, `0x63a04a38` (284 B)

The function zeroes a `0x164`-byte request at `sp+4`, copies a `0x58`-byte parameter block from `0x63e40fbc`, takes a
geometry pair from that block when `r1 <= 0xa`, fills the request, logs `[%s] outputExtent.areaSize : 0x%x`
(`0x63f6fa03`, discarded) and then makes the two request/response calls:

| step | call | site | gate | text | printed `jpegErr` |
| --- | --- | --- | --- | --- | --- |
| analyze | `bl 0x63d7918c` (`r0 = r4`, `r1 = sp+4`, `r2 = 0x64`) at `0x63a04af0` | `0x63a04af8`/`0x63a04afc` | `cbz r0` at `0x63a04af6`, site when non-zero | `0x63f6fa25` | the call's return value (`mov r2,r0` at `0x63a04af4`) |
| decode | `bl 0x63d791e0` (`r0 = r4`, `r1 = sp+4`) at `0x63a04b06` | `0x63a04b0e`/`0x63a04b12` | analyze returned 0 **and** `cbz r0` at `0x63a04b0c` not taken | `0x63f6fa5b` | the decode call's return value (`mov r2,r0` at `0x63a04b0a`) |

Both NG sites share the `b 0x63a04b16` jump to the single `bl 0x63c26e94`; the all-zero path prints
`[%s] OK.` (`0x63f6f9df`) through the same stub. `%s` is always `0x63f71d46` `jpeg_debug_decode`. The consumer has
11 indexed `bl` callers: `0x63a050ce` in `0x63a0508c` plus ten sites `0x63d7971a..0x63d797bc` in ten 18-byte wrappers.

## 8. `AFMAP` — stays `UNMAPPED`

Both uppercase strings, `0x63f032d1` `[TRK]: [AFMAP] Get Message Alloc Error` and `0x63f032f8`
`[TRK]: [AFMAP] Free Message Alloc Error`, have **zero references of any kind** on `dd8f8d0c`: no `string_ref` row, no
`string_pointer` row, no `LDR`+`ADD pc` pair target anywhere in the 109,599-pair index, no raw 4-byte little-endian
pointer word in the whole 16.8 MB image, and empty Ghidra xrefs (`ev_a6394a30…`, `ev_ba88a3de…`). They are
unreferenced rodata. The three mixed-case siblings that follow them are live and are a different tag: `0x63f03320`
`[TRK]: [AFmap] Unexpected Interruption : %d`, `0x63f0334c` `[TRK]: [AFmap] CallBackFunc is NULL`,
`0x63f03370` `[TRK]: [AFmap] CB Message Alloc Error` (tag `AFmap`, 3/2/2 pair sites). The state therefore stays
`UNMAPPED` with a refreshed negative note.

## 9. Index corrections found while reading the consumers

| index row | index | true extent | reason |
| --- | ---: | --- | --- |
| `0x636e70d0` | 668 | 648 | body and pool end at `0x636e7358`, where an unindexed 16-byte toggle routine (`0x636e7358..0x636e7368`, own pool word at `0x636e7368`) sits before the next index row `0x636e736c` |
| `0x6386b336` | 360 | 358 | code ends at `0x6386b45a` and the 16-word pool at `0x6386b45c..0x6386b49c`; the index row `0x6386b49e` starts 2 bytes into the next routine's pre-push `ldr` at `0x6386b49c` |
| `0x63760e50` | 310 | 292 | code and its single pool word at `0x63760f70` end at `0x63760f74`; an unindexed 12-byte store accessor (`0x63760f74..0x63760f80`, own pool word `0x63760f80`) follows, and the index row `0x63760f86` starts 2 bytes into a pre-push load |

The other nine consumers tile exactly with the index: `0x636e6fd0` 56, `0x636e7008` 56, `0x636e7040` 144,
`0x6386b1bc` 108, `0x6386b50e` 286, `0x63a93f00` 408, `0x63772d24` 392, `0x63773480` 40, `0x63a04a38` 284. Every
consumer's true entry equals its index start (each row already begins with its `push`), so no pre-prologue entry
correction was needed in this slice.

## 10. Corrections against the stale `90d515cf` notes in the shard

| tag | stale note | on `dd8f8d0c` |
| --- | --- | --- |
| `HS` | SYSHS task `0x636d8348`, strings `0x63ecfa0d..0x63ecfb15`, register table `0x641b084c` | task `0x636e70d0`, strings `0x63ee6f73..0x63ee707b`, register table `0x641ccff0` |
| `HS` | LIF consumers `0x6385c454` / `0x6385c5ce`, strings `0x63f02c89` / `0x63f02cad`, counters `0x642fee34` / `0x642fedb4` / `0x64539630`, sink `0x6393ff0c` | consumers `0x6386b1bc` / `0x6386b336` / `0x6386b50e`, strings `0x63f1a192` / `0x63f1a1b6`, counters `0x6431b5dc` / `0x6431b55c` / `0x6431b558` plus limits `0x64558710` / `0x64558718`, sink `0x6394ec5c` |
| `WARNING` | `0x63ee802d` in `0x63752138`, TBB table `0x637521a8` | `0x63eff536` in `0x63760e50`, TBB table `0x63760ec0`, print at `0x63760f64` |
| `WARNING` | `0x63f616a2` in `0x63a84f7c`, gate `cbz` at `0x63a84fdc`, helper `0x63c154f4` | `0x63f78b6d` in `0x63a93f00`, gate `cbz` at `0x63a93f60`, sink `0x63c26e94` |
| `TOP` | `0x63eebdab` in `0x6376400c`, receive `0x63763fb0`, helper `0x63763eb4`, `cbnz` `0x6376401c` | `0x63f032b4` in `0x63772d24`, receive `0x63772cc8`, sink `0x63772bcc`, `cbnz` `0x63772d34` |
| `TOP` | `0x63eebea8` in `0x63764768`, status `0x63cd5e92`, flag `0x6445e2b2` | `0x63f033b1` in `0x63773480`, status `0x63ce785e`, flag `0x6447afb4` |
| `ddl_jpeg_*` | strings `0x63f5853b` / `0x63f58571`, consumer `0x639f5ab4`, calls `0x63d67732` / `0x63d67786`, name literal `0x63f5a85c` | strings `0x63f6fa25` / `0x63f6fa5b`, consumer `0x63a04a38`, calls `0x63d7918c` / `0x63d791e0`, name literal `0x63f71d46` |
| `AFMAP` | strings `0x63eebdc8` / `0x63eebdef`, mixed-case neighbour `0x63eebe17` | strings `0x63f032d1` / `0x63f032f8`, mixed-case neighbours `0x63f03320` / `0x63f0334c` / `0x63f03370` |

Two stale claims that survive in substance: the `[SFRA]` file/line pair is `ScalarInfraSequenceSaStage.cpp:0x136`,
and the two `ddl_jpeg` texts are printed from the same consumer with the step's return value as `jpegErr`. Everything
else (addresses, extents, sinks, gate addresses) is corrected above.

## 11. Why the states do not change

- `HS`, `WARNING`, `TOP`, `ddl_jpeg_analyze_stream_info`, `ddl_jpeg_decode` stay `DECOMPILED`: this is a static
  decode, and the linked 6-binary harness of `tools/research/avcam_linked_*` is bound to the `90d515cf` build (it
  verifies that SHA and relocates `liro.ko`/`backup.ko`/`dmm.ko` against it), so no replay of `dd8f8d0c` exists and
  `SPEC_READY` is not earned. 12 of the 18 sites end at the discard stub `0x63c26e94`.
- `AFMAP` stays `UNMAPPED`: both strings have zero references of any kind (section 8), so there is nothing to attribute;
  a "found" state would be a false positive.

## 12. What is not established

- The identity of `0x636e6dd0` (called with event codes 0, 1, 2, 0x80, 0xe1, 0xff and the `0x01234567`/`0x89abcdef`
  pair), of the receive/send/free family `0x635dd4c4` / `0x635dd550` / `0x636e6f2c`, of `0x63a8c7b8` (the SFRA retry
  wait), and of the two `ddl_jpeg` request/response functions `0x63d7918c` / `0x63d791e0`.
- The meaning of the SYSHS event codes 0..3, of the `0x00c20219` pool and of the counter at `0x645c5c0c`; the writer
  of `[r1+0x2a]`, `0x64558710` and `0x64558718`; who supplies the LIF state objects; what `0x63ce785e` reports and who
  else writes `0x6447afb4`.
- The port-id table behind `0x63760e50` (no mapped caller passes `r0 = 0x12`) and the meaning of
  `EN_APL_AIC_PORT_W2_DDR1`; the request layout at `sp+4` in `0x63a04a38` and the meaning of the `jpegErr` values.
- What `HS`, `TOP` and `WARNING` abbreviate, and whether the SYSHS `HS` and the LIF `[BL][HS]` token mean the same
  thing (the addresses show they do not share code).
- Nothing here was executed: no runtime evidence of rendering exists for the 12 discard-stub sites.

## 13. Reproducibility

- Site re-derivation needs only the image: read the pool word of each `LDR` in `docs/avcam-map/s9r-smalltag-site-ledger.jsonl`
  and check `ADD+4+word == string_va` (all 18 rows verified this way).
- Consumer facts can be re-read with `python3 loop/tools/avdis.py func <va>` for the 12 functions listed in
  `docs/avcam-map/s9r-smalltag-consumers.jsonl`.
- `python3 loop/tools/avcam.py verify` on this change reports 0 FAIL.

## 14. Cleanup

Generator scratch lived in `loop/scratch/avcam-map/_tmp/` and was removed with the pass. No firmware, binary or disk
image was added.
