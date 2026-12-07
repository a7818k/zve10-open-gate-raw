# E4050 — S2D: the newline-terminated `[CMNHANDLER]` band c on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), band c of the `[CMNHANDLER]` newline band. This band is **not a
  shard item and not a map-DB tag**: every one of its 11 formats ends in `0x0a`, so
  `tools/research/avcam_image.py extract_strings` (bytes `0x20..0x7e` only) created no `string` row, and `avcam.py
  dossier`, `avdis.py tag`, the map DB and the shard cannot see it. It is attributed here to shard `S2D` only.
- **Artifacts (new):** `docs/avcam-map/cmnhandler-nl-c-site-ledger.jsonl` (11 site rows),
  `docs/avcam-map/cmnhandler-nl-c-consumers.jsonl` (5 contract rows: 4 functions with sites plus the
  `0x639c1b10` D1 verdict), and this record. `docs/avcam-map/README.md`, the shard JSONs and all other map artifacts
  are untouched.
- **Same shape as:** `docs/avcam-map/adf-nl-c-site-ledger.jsonl` (site rows) and
  `docs/avcam-map/dechandler-nl-consumers.jsonl` (contracts). The ledger carries the keys `band`, `string_va`,
  `text`, `ldr_va`, `add_va`, `fn_va`, `fn_size`, `transfer_va`, `transfer_kind`, `transfer_target`, `sink`,
  `sink_chain`, `terminal_va`, `r0..r3`, `stack_args`, `gate`, `reachable_by`, `tagged`, `notes`.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` (VA − base = file offset) |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite`, table `pair(ldr_va, add_va, pool_va, word, target)` |
| Function/call index | `loop/scratch/avcam-map/avcam_map.sqlite`, tables `function`, `call_edge`, `string` |

## 2. Scope and census (re-derived, not copied)

- I found **59** raw `[CMNHANDLER]` byte sequences in the image (59 distinct VAs). **57** of them are the target of a
  PIC `LDR`+`ADD pc` pair in the index; the two raw strings `0x63f55c86` (`[CMNHANDLER]ImolaEchoBack\n`) and
  `0x63f55ca1` (`[CMNHANDLER]send_other_data_adr:0x%X\n`) have no pair row and remain unmapped (negative finding).
- Of the 57 pair-resolved texts, **11** lie in the five function bodies of this slice and **46** outside it (the
  earlier CMNHANDLER bands, text VAs `0x63f555c8..0x63f55bf5`, site VAs starting at `0x639c103a`). Those 46 are
  untouched here.
- Inside `0x639c1844..0x639c1b16` the index has **18** pair rows: 11 band-c formats, 6 source-file words
  (`0x63f5559d`, `common/imola_common_api_common_handler.cpp`, used as the log frame word at `sp+0x8`), and one pair
  at `0x639c1b10` whose target is the data address `0x645c1798`. Thus the band is exactly 11 sites / 11 distinct
  texts, site VAs `0x639c1852..0x639c1af2`, text VAs `0x63f55c39..0x63f55f0a`; every text ends `0x0a`, and none
  has a `string` row in the map DB.

## 3. Method

1. Recomputed each site from image bytes and the pair index: read the halfword at `ldr_va`, the literal at `pool_va`,
   and `target = word + add_va + 4`; checked the bytes at that VA are exactly the quoted NUL-terminated text. All 11
   rows agree with the index on `ldr_va`/`add_va`/`pool_va`/`word`/`target`; 0 false rows, 0 missing rows.
2. Read all four site-bearing bodies in full from the disassembly (`avdis.py range`, `avdis.insns`) and the C export
   only as a reading aid; for each site recorded the transfer, the last writer of `r0..r3`, each `sp` frame word, the
   gate and every value word.
3. Read the log wrapper `0x63d6c784` and its forwards, the discard stub `0x63c26e94`, the callers from `call_edge`
   and the surrounding disassembly, and checked the `0x639c1b10..0x639c1b30` boundary with live REA.

## 4. Per-function census and extents

| Function | Sites | Index extent | Ledger extent | Result |
| --- | --- | --- | --- | --- |
| `0x639c1844` | 2 | 104 B | 104 B | exact: body `0x639c1844..0x639c18a0` + own 3-word pool to `0x639c18ac` |
| `0x639c18ac` | 1 | 60 B | 60 B | exact: body to `0x639c18e0` (`b.w` + `nop`) + own 2-word pool |
| `0x639c18e8` | 7 | 492 B | 492 B | exact: body to `0x639c1aa8` (`pop` + `nop`) + own 11-word pool to `0x639c1ad4` |
| `0x639c1ad4` | 1 | 66 B | **60 B** | corrected: body ends `0x639c1b08`, own pool ends `0x639c1b10`; the 6 B at `0x639c1b10..0x639c1b16` are the next routine's prologue |
| `0x639c1b10` | 0 | 26 B (row starts at `0x639c1b16`) | 32 B (`0x639c1b10..0x639c1b30`) | D1 destructor; verdict row only; see section 7 |

The pool words are misdecoded as instructions by a linear sweep; the index sizes otherwise have no foreign code.

## 5. Transfer table

All 11 sites end in a direct `bl 0x63d6c784` (never `b`/`b.w`, never `0x63c26e94`):

| Site | Transfer | Text VA | Function | Gate |
| --- | --- | --- | --- | --- |
| `0x639c1852` | `0x639c186e` | `0x63f55c39` | `0x639c1844` | none (straight line) |
| `0x639c187c` | `0x639c1890` | `0x63f55c54` | `0x639c1844` | none (straight line) |
| `0x639c18c8` | `0x639c18d0` | `0x63f55c6c` | `0x639c18ac` | none (straight line) |
| `0x639c18f8` | `0x639c1918` | `0x63f55cc7` | `0x639c18e8` | none (entry banner) |
| `0x639c1936` | `0x639c1950` | `0x63f55ce4` | `0x639c18e8` | none |
| `0x639c197a` | `0x639c1998` | `0x63f55d13` | `0x639c18e8` | none |
| `0x639c19a6` | `0x639c19bc` | `0x63f55d53` | `0x639c18e8` | none |
| `0x639c19e6` | `0x639c19f6` | `0x63f55d82` | `0x639c18e8` | `[r5+4] != 0`, `[r5] != 0`, `sl != 0` (`0x639c19c4`/`0x639c19ca`/`0x639c19da`) |
| `0x639c1a58` | `0x639c1a6c` | `0x63f55db9` | `0x639c18e8` | `[r5+4] > 0x27` and `r4 + [sp+0x30] > [r5+4]` (`0x639c1a0a`/`0x639c1a28`) |
| `0x639c1a92` | `0x639c1a9a` | `0x63f55e12` | `0x639c18e8` | `[r5+4] == 0` or `[r5] == 0` (`0x639c19c4`/`0x639c19ca` take the branch) |
| `0x639c1af2` | `0x639c1afa` | `0x63f55f0a` | `0x639c1ad4` | none; the caller gates on `u8 [r5+1]` |

`0x63d6c784` is the live log wrapper, not the discard stub: `push {r4,r5,r6,lr}` / `sub sp,#0x20` /
`bl 0x639e2b60` at `0x63d6c7a4`. `0x639e2b60` gates on the logger bytes (`cmp`/`bne` `0x639e2b7c`/`0x639e2b7e`,
`beq` `0x639e2b8c`/`0x639e2b9c`), copies the header and calls `0x639e2b10` twice, at `0x639e2bce` and `0x639e2c26`.
`0x639e2b10` is 80 B (`0x639e2b10..0x639e2b60`): it prefixes `'[file:%s][L:%d]'` (`0x63f606a1` via `0x63ac97a4` at
`0x639e2b3a`), formats via `0x63ace2fc` at `0x639e2b52`, and returns with the tail `pop {r1,r2,r3,r4,r5,r6,r7,pc}` at
`0x639e2b58` (own pool word at `0x639e2b5c`); it never calls `0x639e2854`.
The queue routine `0x639e2854` is a **sibling edge of `0x639e2b10`, not its continuation**: `0x639e2b60` calls it
directly at `0x639e2c70` after both `0x639e2b10` calls. The ledger therefore uses `sink = "logger"`,
`sink_chain = ["0x63d6c784","0x639e2b60"]`, `terminal_va = "0x639e2b10"` (the same convention as
`docs/avcam-map/cmnhandler-nl-a-site-ledger.jsonl`), and this section records the `0x639e2854` sibling edge that the
ledger keys cannot express.
By contrast `0x63c26e94` is `push {r0,r1,r2,r3}; movs r0,#0; add sp,#0x10; bx lr` (discard).

## 6. Argument contract

Every frame has the same six words: `sp+0x0` log level (3 or -1 as written), `sp+0x4` `-1`, `sp+0x8` the source-file
word `0x63f5559d`, `sp+0xc` the source line (`0x89/0x8a/0x92/0xa2/0xa7/0xa8/0xa9/0xb5/0xd1/0xd8/0x118`),
`sp+0x10` this format, and `sp+0x14..` the format values. `r0` is always the return of the preceding
`bl 0x639e2ac4` (logger object `0x643a1e44`), `r1 = 0x68`, `r2 = 2` on the ordinary records; the three guarded
records differ: `0x639c19f6` uses `r2 = sb = 0`, `r3 = 6`; `0x639c1a6c` uses `r2 = 0`, `r3 = 6`; `0x639c1a9a`
uses `r2 = 1`, `r3 = 6`. `r3` is the level word 3 on the ordinary records (0 or `r5`/`r4` where noted).

Value chains: `channel:%d` prints `u8 [r6]` (`0x639c1888 ldrb` → `0x639c188c str`); `res` prints the
`0x639e1550` result twice; `src_addr` prints `r6 = [sp+0x34]` twice plus the two `0x63c11654(ptr,0x12,0,logger)`
results (`fp` at `0x639c196c`, `r0` at `0x639c1970`); `src_size` prints `[sp+0x30]` twice; `buffer size is NG`
prints `[r5+4]` twice and `[sp+0x30]` twice. The three remaining dump records have no conversion. The semantics of
`0x63c11654` are **unresolved**; only the returned words and their stores are established.

Reachability: `0x639c1844` is called once (`0x639cd202` in `0x639cd0d8`), `0x639c18ac` once (`0x639ccbf6` in
`0x639ccbec`), `0x639c1ad4` once (`0x639cd4b2` in `0x639cd438`), `0x639c18e8` twice (`0x639cd49a` in
`0x639cd438`, `0x63d62774` in the 34-byte wrapper `0x63d62764`); none of these four callers has a `call_edge`
caller. Their source file is `common/imola_common_state.cpp` (strings at `0x63f59c63`, `0x63f5a358`).

## 7. The `0x639c1b10` D1 verdict and corrections

1. **Not a thunk into `0x639c1b30`.** The routine entered at `0x639c1b10` (indexed from `0x639c1b16`) is a real
   routine: `push {r4,lr}`, `mov r4,r0`, `ldr r3,[r3,r2]`, `adds r3,#8`, `str r3,[r0]`, `bl 0x639c9628`,
   `mov r0,r4`, `pop {r4,pc}`. Its only call is `bl 0x639c9628` at `0x639c1b20`; there is no `bl`/`b`/`b.w` to
   `0x639c1b30` in the whole `0x639c1b10..0x639c1b30` range (`0x639c1b30` begins its own `push`). REA classifies both
   `0x639c1b16` and `0x639c1b10` as `thunk:false`, `thunk_target:null`
   (`ev_fa533e1a7ec7f2eb6c6416fbd5c297c8a9535d7a406c1c2235ef47f24f584f0a`,
   `ev_3867b89d40bf75f3ddc63f5cc961e5394fef1cc8abf468387c09ca2d07a42b11`).
2. **True extent.** The 6-byte prologue at `0x639c1b10` (`ldr r3,[pc]` → `0x645c1798`, `ldr r2,[pc]` → `0x1560`,
   `add r3,pc`) falls through into `0x639c1b16` and supplies `r3`/`r2`. The pool words at `0x639c1b28/0x639c1b2c`
   belong to those loads. So the entry is `0x639c1b10`, true extent `0x639c1b10..0x639c1b30` = 32 B, while the
   index starts at `0x639c1b16` and gives 26 B (code 18 B + pool 8 B). Ghidra splits the two pieces; the REA xrefs of
   `0x639c1b10` (`ev_8fa1032da3de1b4ff30591cf7a689064e0004a9e9973a30fabcbf90f1d4183ce`) return only `0x63d60004`
   and `0x63d6267c`; the third call site `0x63d63272` is established from the `call_edge` row (caller `0x63d63170`)
   and the disassembly, not from that REA record. The `call_edge` rows name the callers
   `0x63d60000`, `0x63d6266a`, `0x63d63170` at exactly those sites, and none point at `0x639c1b16`.
3. **What it does: D1, not construction.** The routine is the complete-object destructor **D1** of
   `imola::imola_common_api_dec_handler`. `0x6451c478` is that class's vtable (typeinfo `0x6456fbfc`, name
   `0x63f69722` = `N5imola28imola_common_api_dec_handlerE`); its slot0 is `0x6451c480` = `0x639c1b11` → this
   routine, and its slot1 is `0x6451c484` = `0x63d60001` → `0x63d60000`, the deleting destructor **D0**
   (`0x63d60004 bl 0x639c1b10`, then `bl 0x63ac2088`, the delete path, then `mov r0,r4`). The prologue reads the GOT
   word `0x645c2cf8` (= `0x6451c478`), adds 8 and stores `0x6451c480`, the first virtual slot, into `[r0]` as the vptr
   (`0x639c1b1e str r3,[r0]`); it then calls the base-class destructor `0x639c9628` with the same `r0`. That callee is
   slot0 of vtable `0x6451c4a8` (typeinfo `0x6456fc14` = `N5imola33imola_common_enc_dec_base_handlerE`): it
   overwrites `[r0]` with `0x6451c4b0` (`str r3,[r0],#4` at `0x639c9636`) and calls `0x63d6c9a4` (a bare `bx lr`) with
   `r0 = object+4`. One caller, `0x63d6266a`, uses the same D1 on the subobject at `obj+0x9bb4`
   (`0x63d62672`/`0x63d62676` `add.w r0,r0,#0x9a00` then `#0x1b4`). So the range `0x639c1b10..0x639c1b30` is the
   derived D1 (slot0) with D0 at `0x63d60000`, not the `ImolaDecStop` log routine at `0x639c1b30`.
4. **`0x639c1ad4` index correction.** The 66 B index row swallows the first 6 B of the routine above; ledger and
   consumer row carry 60 B. REA's body is `0x639c1ad4..0x639c1b07`
   (`ev_e8a71159101f801f477a301bbfe66e6e65209deea87a255f182e6626a9a16416`).
5. **No other correction:** all 11 pair rows reproduce from the image; all 11 transfers are `bl 0x63d6c784`;
   no fake `string`/tag row was added.

## 8. Unresolved

- The exact semantics of `0x63c11654` (the two address transforms) and of `0x639e1550`, `0x639e1448`,
  `0x639e1504`, `0x639e14e0` and `0x639e2ac4`; only their arguments, returns and call order are recorded.
- No `call_edge` caller exists for any of the four site-bearing functions or their callers, so how these state-machine
  entry points are reached at runtime is unresolved.
- The two orphan strings `0x63f55c86` and `0x63f55ca1` have no PIC pair row; they are reported negative, not mapped.
- The 46 pair-resolved CMNHANDLER texts in bands a/b are outside this slice and were not attributed here.

## 9. Verification

- 11 site rows sorted by `ldr_va`, 11 distinct `ldr_va`, `add_va`, `string_va` and `text`; every `text` starts
  `[CMNHANDLER]` and ends `0x0a`; every `transfer_target` = `0x63d6c784`, `transfer_kind` = `bl`, `sink` =
  `logger`, `tagged` = false; every `notes` ends with the full image SHA-256.
- 5 consumer rows: 4 with sites (2/1/7/1) and the `0x639c1b10` D1 verdict row; `fn_size` distribution among site rows
  `104×2, 60×1, 492×7, 60×1` (the last one corrected from the index's 66). The verdict row's `fn_va + fn_size` is
  `0x639c1b10 + 32 = 0x639c1b30`; `fn_va 0x639c1b16` with 32 B would have overrun that end and is not used.
- Census re-checked after review: 59 raw LF `[CMNHANDLER]` strings, 57 paired, 11 in this slice (2/1/7/1), 46 outside
  it, 2 orphan texts (`0x63f55c86`, `0x63f55ca1`); all 11 transfers `bl 0x63d6c784`, none to the `0x63c26e94` stub.
- Ledger `sink_chain` = `["0x63d6c784","0x639e2b60"]` with `terminal_va = "0x639e2b10"` on all 11 rows (the
  `0x639e2854` queue edge is a sibling of `0x639e2b10`, recorded in section 5); no doubled hex-prefix literal survives in
  either ledger, and each `sp` slot of the `0x639c18e8` frames appears once with its own `stm.w`/`str` writer.
- `python3 -m unittest tests.test_avcam_s2d_cmnhandler_nl_band_c -v` — 8/8.
- `python3 loop/tools/avcam.py verify` — 0 FAIL / 0 WARN on the new files; `docs/avcam-map/README.md` and the shard
  JSONs are unmodified.
