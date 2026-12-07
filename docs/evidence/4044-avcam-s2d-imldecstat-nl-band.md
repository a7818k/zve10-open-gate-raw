# E4044 — S2D: the newline-terminated `[IMLDECSTAT]` band on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), item `IMLDECSTAT`. The item already covers the two
  NUL-terminated strings (`0x63f5ab14`, `0x63f5aff6`) mapped by E5003; this record covers the second,
  map-DB-invisible family that the same tag token heads.
- **Artifacts (new):**
  - `docs/avcam-map/imldecstat-nl-site-ledger.jsonl` — 177 rows, one per `LDR`+`ADD` pc pair (156 formats).
  - `docs/avcam-map/imldecstat-nl-consumers.jsonl` — 53 rows, one contract per function.
  - `docs/avcam-map/imldecstat-nl-params.jsonl` — 55 rows naming the scalar field dumps.
- **Registration:** E4044 is not listed in any map area's `records` list yet. The orchestrator adds it to
  `docs/map/sources/qemu-a6400.toml` and regenerates `docs/map/qemu-a6400.md`, `docs/map/index.json`,
  `docs/images/research-status.svg` and the `README.md` cache buster from the merged tree; those generated files are
  not part of this slice's own edits.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 `LDR`+`ADD` pairs) |

Notes that cite `90d515cf…` describe a different image and are not used here.

## 2. Scope and census

`tools/research/avcam_image.py extract_strings` accepts bytes `0x20..0x7e` only, so any format that ends in `0x0a`
has no `string` row, no `string_tag` and no `string_ref` row. `avcam.py dossier`, `avdis.py tag` and `string_ref`
cannot see this band.

| Measure | Value |
| --- | --- |
| Raw `[IMLDECSTAT]` texts (all PIC-pair targets) | 158 |
| Texts that are NUL-terminated (E5003 family, out of scope) | 2 |
| **Formats in this band (end `0x0a`)** | **156** |
| **`LDR`+`ADD` sites** | **177** |
| Index functions reached | 53 (`0x639d00a8..0x639d673c`) |
| Real transfers (`bl 0x63d6c784`) | 172 direct + 5 through a local `b` join |
| Transfers to the `0x63c26e94` discard stub | 0 |

Band vocabulary used in the site ledger (`band` key): `param` 54, `error` 52, `result` 22, `send` 20,
`banner` 17, `callback` 12.

The five join sites are `0x639d283e`, `0x639d28fc`, `0x639d2c96` (all in `0x639d26f0`) and `0x639d339e`
(`0x639d327c`), `0x639d62c0` (`0x639d600c`). Each record keeps both the `b` and the joined `bl` VA in the
`transfer` object.

## 3. Method

1. Decoded every pair-index row independently (capstone, Thumb): the `ldr` at `ldr_va`, the `add` at `add_va`,
   `pool = ((ldr+4) & ~3) + imm`, word at `pool`, `target = word + add + 4`, text bytes at `target`.
   Retained rows whose text starts `[IMLDECSTAT]` and ends `0x0a`: 177 rows / 156 distinct texts, 0 decode
   disagreements, 0 missed pair.
2. Walked each site's straight-line block from the `add` to the first branch: 172 sites reach `bl 0x63d6c784`
   directly, 5 reach it through one local `b`. No site reaches `0x63c26e94`.
3. Read all 53 bodies from the disassembly and separated code from each function's own literal pool/padding;
   the `true_body.code_end` in the consumer rows is the last instruction byte, `index_size` the index extent.
4. Recovered the log block contract: `r0` is the logger singleton returned by `0x639e2ac4`; `r1 = 0x68`
   (category); `r2`/`r3` are per-site emitter metadata; the format pointer is stored at `[sp+0x10]`, the
   `.cpp` word `dec/imola_dec_state.cpp` (`0x63f5a7e3`) at `[sp+8]`, `__LINE__` at `[sp+0xc]`, the header
   `[sp] = 5` and `[sp+4]` = the sign-extended channel byte; printf varargs start at `[sp+0x14]`. The site
   ledger's `stack_args` records the producer chain for each vararg slot (for the 14 call-return values the chain
   names the call and its return register, not a load).
5. Classified each site's gate by the nearest dominating conditional branch that skips the log block; 9 sites
   sit on a `tbh` dispatch arm or a multi-gate success path and their gate text names the full predicate. The
   `tbh` at `0x639d1d6e` has table base `0x639d1d72` (entry 4 = msg 0x204).

## 4. Consumers

Largest consumers: `0x639d42bc` (23 sites, `start_command` parameter dump), `0x639d26f0` (21,
`DecVldDone`/`exec_dec_fmc_tx` dump), `0x639d37ee` (13), `0x639d327c` (8, parse-done result paths),
`0x639d4998` and `0x639d5540` (7 each).

| Function | Sites | Bands | Code end | Index size | Callers |
| --- | ---: | --- | --- | ---: | ---: |
| `0x639d00a8` | 1 | error 1 | `0x639d012c` | 140 | 5 |
| `0x639d0134` | 4 | result 4 | `0x639d0248` | 296 | 1 |
| `0x639d025c` | 4 | result 4 | `0x639d0370` | 296 | 2 |
| `0x639d0384` | 4 | result 4 | `0x639d0498` | 320 | 2 |
| `0x639d04c4` | 1 | error 1 | `0x639d0518` | 94 | 0 |
| `0x639d0764` | 1 | error 1 | `0x639d07bc` | 96 | 1 |
| `0x639d07c4` | 1 | error 1 | `0x639d084c` | 144 | 1 |
| `0x639d0a80` | 1 | error 1 | `0x639d0b04` | 140 | 2 |
| `0x639d0b0c` | 1 | error 1 | `0x639d0b90` | 150 | 1 |
| `0x639d0ba2` | 2 | banner 1, error 1 | `0x639d0c54` | 194 | 0 |
| `0x639d0c64` | 1 | banner 1 | `0x639d0ca4` | 72 | 1 |
| `0x639d1984` | 2 | banner 1, error 1 | `0x639d1a18` | 160 | 0 |
| `0x639d1a24` | 1 | banner 1 | `0x639d1a64` | 72 | 1 |
| `0x639d1a6c` | 2 | banner 1, param 1 | `0x639d1ad8` | 126 | 1 |
| `0x639d1aea` | 2 | banner 1, error 1 | `0x639d1bc0` | 230 | 0 |
| `0x639d1bd0` | 1 | banner 1 | `0x639d1c10` | 76 | 1 |
| `0x639d1c1c` | 2 | banner 1, error 1 | `0x639d1cb0` | 160 | 0 |
| `0x639d1cbc` | 1 | banner 1 | `0x639d1cfc` | 72 | 1 |
| `0x639d1d5e` | 3 | callback 1, error 1, send 1 | `0x639d2124` | 1058 | 0 |
| `0x639d2180` | 2 | callback 1, send 1 | `0x639d2204` | 148 | 0 |
| `0x639d2214` | 2 | callback 1, send 1 | `0x639d2294` | 144 | 0 |
| `0x639d237e` | 3 | error 2, send 1 | `0x639d2438` | 202 | 0 |
| `0x639d2448` | 1 | error 1 | `0x639d26e4` | 680 | 1 |
| `0x639d26f0` | 21 | error 12, param 9 | `0x639d2d98` | 1752 | 1 |
| `0x639d2dc8` | 1 | error 1 | `0x639d2f5c` | 436 | 0 |
| `0x639d2f7c` | 4 | param 1, result 3 | `0x639d30b4` | 348 | 3 |
| `0x639d30d8` | 5 | param 2, result 3 | `0x639d3250` | 420 | 2 |
| `0x639d327c` | 8 | error 1, param 3, result 4 | `0x639d3414` | 448 | 2 |
| `0x639d343c` | 1 | error 1 | `0x639d34f8` | 200 | 0 |
| `0x639d3504` | 1 | error 1 | `0x639d37a4` | 746 | 0 |
| `0x639d37ee` | 13 | banner 2, param 11 | `0x639d3a74` | 734 | 0 |
| `0x639d3acc` | 3 | error 3 | `0x639d3fe0` | 1374 | 1 |
| `0x639d402a` | 2 | callback 1, send 1 | `0x639d40c0` | 162 | 0 |
| `0x639d40cc` | 1 | callback 1 | `0x639d4118` | 86 | 1 |
| `0x639d4122` | 2 | callback 1, send 1 | `0x639d41b0` | 154 | 0 |
| `0x639d41bc` | 1 | callback 1 | `0x639d420c` | 88 | 1 |
| `0x639d4214` | 2 | callback 1, send 1 | `0x639d42b0` | 168 | 1 |
| `0x639d42bc` | 23 | banner 1, error 3, param 19 | `0x639d47d8` | 1434 | 1 |
| `0x639d4856` | 2 | callback 1, send 1 | `0x639d48fc` | 180 | 0 |
| `0x639d490a` | 2 | callback 1, send 1 | `0x639d498c` | 142 | 0 |
| `0x639d4998` | 7 | banner 1, error 1, param 4, send 1 | `0x639d4b20` | 434 | 1 |
| `0x639d4b4a` | 2 | callback 1, send 1 | `0x639d4bd8` | 154 | 0 |
| `0x639d4be4` | 6 | banner 1, error 1, param 4 | `0x639d4d8c` | 456 | 1 |
| `0x639d4dac` | 2 | callback 1, send 1 | `0x639d4e50` | 176 | 1 |
| `0x639d4e5c` | 1 | send 1 | `0x639d4f40` | 238 | 2 |
| `0x639d4f4a` | 1 | send 1 | `0x639d4fb0` | 114 | 0 |
| `0x639d4fbc` | 3 | send 3 | `0x639d51f4` | 592 | 2 |
| `0x639d52bc` | 1 | banner 1 | `0x639d5300` | 76 | 1 |
| `0x639d5540` | 7 | banner 1, error 6 | `0x639d5b34` | 1628 | 1 |
| `0x639d5b9c` | 4 | error 1, send 3 | `0x639d5f44` | 948 | 2 |
| `0x639d5f50` | 1 | error 1 | `0x639d6000` | 188 | 0 |
| `0x639d600c` | 5 | error 5 | `0x639d6730` | 1840 | 2 |
| `0x639d673c` | 2 | banner 1, error 1 | `0x639d6868` | 330 | 0 |

32 of the 53 functions have a direct `bl` caller in `call_edge`; the other 21 have no recorded caller at all
(tail calls are not in the graph), so the caller set is not closed. The 11 caller entries in
`0x63d64bb0..0x63d64c4c` are 12-byte callback trampolines (`0x63d64bb0 -> 0x63d64bbc -> ...`); the remaining
10 caller rows are
intra-family calls from `0x639d04c4`, `0x639d343c`, `0x639d3504`, `0x639d3acc`, `0x639d42bc`, `0x639d5308`,
`0x639d5540`, `0x639d5f50`, `0x639d600c`, `0x639d673c`.

## 5. Index corrections and boundaries

All 53 index entries are genuine `push`/`push.w` prologues: entry−2 and entry−4 do not decode as a prologue and
no entry starts late. No index extent contains a second prologue or a foreign routine; the tail of each range is
the function's own literal pool/padding, recorded as `true_body.pool_or_padding_bytes`. Unlike E4032's
`0x639c4434`, this band needs no entry or extent correction. `0x639d26f0` (1752 B) and `0x639d42bc` (1434 B) are
the two consumers the earlier shard note did not name; both are now read in full.

## 6. Parameter rows

55 `params` rows cover the scalar field/offset dumps: 45 4-byte, 7 2-byte and 3 1-byte fields, all zero-extended,
read from bases `r7` (20), `r5` (15), `r4` (8), `sp` (8), `r6` (3) and `r3` (1). They name the
`start_command` channel/stream/data block (`channel_id`, `notify_id`, `stream_type`, `es_buff_addr`/`_size`,
`meta_info_head`/`_size`, `augi_*`, `picture_info_*`, `frame_rate_clip`, `scan_mode`, `play_mode`, `bit_depth`,
`display_frame_rate`, `display_speed`, `update_interval_vfc`, `start_mode`), the `exec_dec_fmc_tx YC` geometry
block (`dmm0.size`/`dmm0_.size`/`dmm1.size` at `+4`/`+0xc`, `top_fld_buf_width` at `+0x18`,
`btm_fld_buf_width` at `+0x1c`, `v_size` at `+0x22`), the `DecVldDone`/`DecFmcTxDone` reason bytes
(`+0xa`/`+0xc`), and the per-message completion ids (`OPEN_COMP`, `CLOSE_COMP`, `START_COMP`, `STOP_COMP`,
`DECODE_AUGI_COMP`, `SET_PICTURE_COMP`, `RESET_COMP`). Each row names the base register, struct offset, width,
sign and the load→stack-store chain. Error/NG dumps that print a predicate rather than a struct field are left
in the site ledger (their vararg producer is recorded there), not duplicated as `params` rows.

## 7. Limitations

- Static reading only; nothing was replayed and no hardware effect is claimed.
- The channel byte at `[sp+4]` is read as sign-extended from the emitter; its live values are not enumerated.
- Whether the formatter's suppression gate (`logger+0x1908`, category-`0x68` enable byte, as in E4032) is clear
  at run time is not established; the contract recorded is the argument layout, not a print guarantee.
- Two VAs spell the same dump line differently: `0x63f5b429` is the malformed
  `...h_size:0x%08(%d)x` and `0x63f5b600` the corrected `...h_size:0x%08x(%d)`; both are distinct sites and
  are kept as found.

## 8. Verification

- `python3 loop/tools/avcam.py verify` on the merged tree: see the pull request body (0 FAIL).
- Guard test `tests/test_avcam_s2d_iml_nl_bands.py` checks the committed rows' counts, sort/uniqueness, prefix
  and `0x0a` termination, live sink, function set and evidence agreement without the firmware image.
- Red-team corrections folded into the ledgers: the 5 join rows' `line` now names their own-path `movw`
  (`0x639d283c -> 0x639d2836 #0x5ec`, `0x639d28fa -> 0x639d28f4 #0x5f5`, `0x639d2c94 -> 0x639d2c8e #0x64f`,
  `0x639d339c -> 0x639d3396 #0x23f`, `0x639d62be -> 0x639d62b8 #0x8d2`), which makes all 177 `__LINE__`
  values distinct; `0x639d1f0c`/`0x639d1f4e` are the msg 0x204 arm, not 0x205; 9 (not 10) sites carry
  special-gate prose; the callback trampolines are 12 bytes apart, not 8.
- One independent `avcam-verifier` re-derived the census, transfers and gate sentences from the pair index.
