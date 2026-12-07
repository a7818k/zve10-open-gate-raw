# E4015 - S2A `DBGCMD` string ledger closed to 122/122 strings and 136/136 sites

- **Date:** 2026-11-30
- **Status:** `verified` (offline static derivation; no runtime, no camera)
- **Slot:** Shard `2A` (`S2A_mode_sequencer.json`), item `DBGCMD`
- **Predecessor:** E4014 left the 33 untagged `[ADF][DBGCMD]` strings / 45 sites
  as an explicit coverage gap and next-slice candidate.
- **State change:** none. `DBGCMD` stays `DECOMPILED`.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| ORIL base | `0x635c6000` |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| Pair index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (`avdis.py index`) |
| Disassembler | capstone 5.0.7, Thumb |
| Committed ledger | [`../avcam-map/dbgcmd-site-ledger.jsonl`](../avcam-map/dbgcmd-site-ledger.jsonl) (136 rows) |

## 2. Question

E4014 recorded **89 tagged** `[ADF][DBGCMD]` strings at **91 sites** and stated that
the same census finds **122 distinct strings at 136 sites**, i.e. 33 strings / 45
sites were visible in the image but absent from `string`, `string_tag` and
`string_ref`. This record attributes those 33 strings and 45 sites, explains the
gap, and completes the tag ledger.

## 3. Method

1. **Raw string scan, not the tag table.** Every NUL-terminated run in the
   `data`/`rodata` regions was read from the image and kept when it starts with
   `[ADF][DBGCMD]`. Result: **122 distinct strings** (`0x63ea7674..0x63ea8bf2`),
   all inside the single ADF/DBGCMD rodata block; **33 end with `\n`** and the other 89
   are the E4014 set.
2. **Site census.** Every `LDR{,W} Rt,[pc,#imm]` + same-`Rt` `add{,w} pc` pair whose
   resolved target is a string start, from the cached `avdis` pair index over the
   code regions. Result: **136 sites**, **all 136 exact** (no mid-string target), and
   **0 absolute pointer words** for any of the 122 strings.
3. **Per-site re-decode.** Each site was re-disassembled from raw bytes
   (`avdis.py range <ldr-8> <add+0x20>`): `target = pool_word + add_va + 4` holds for
   all 136.
4. **Handler true entry.** The `adf` console table at `0x6452aecc` (12-byte entries
   `{name_ptr, usage_ptr, handler|1}`, registrar `0x6360e04c`, `BL 0x636427f8`) is used
   to recover the entry when the Phase-0 function row starts two bytes late, in this
   order: a row equal to `ldr|1` -> the LDR is the true entry; a row equal to
   `(index_fn-2)|1` -> the handler is `index_fn-2`; an LDR two bytes before the end of
   an index row with a function starting at the LDR -> the omitted first LDR of the
   next handler; otherwise the index function VA.
   This rule **reproduces E4014's 79 true handlers exactly** for the 89 old strings
   and the same 4 row-less handlers, which is the check that the rule is right.
5. **Consumer.** The first `bl`/`blx` after each ADD (within 0x80 bytes) is
   `0x63c26e94` for **all 136 sites**; that address holds
   `0f b4 00 20 04 b0 70 47` (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`), the
   discard stub from E4014.
6. **Workers and red team.** Four read-only workers (one per string group) re-derived
   strings, sites, pool words, true entries, console rows and body behavior from the
   raw image; four independent read-only verifiers re-decoded the same rows, re-queried
   the index, and checked the committed ledger, the shard note and this record for
   inflation. No site, handler or count was refuted; the only prose corrections were
   basis labels (`mid-body` vs `table-row-at-ldr`) where the console row points at the
   function entry rather than at the LDR.

## 4. Result

| Quantity | Value |
| --- | --- |
| distinct `[ADF][DBGCMD]` strings in the image | **122** (33 end with `\n`) |
| LDR+add sites | **136** (all targets exact string starts) |
| true handler entries | **101** (79 already recorded by E4014, 28 new) |
| handlers with a direct `adf` console row | **97** |
| handlers without a row | **4**: `0x6360c71c`, `0x6360cda8`, `0x6360e26c`, `0x6360e414` (same 4 as E4014) |
| sites whose first `BL` is `0x63c26e94` | **136 / 136** |
| strings / sites absent from the index | **33 / 45** |
| new handler entries / console commands | **28 / 27** |

The 33 new strings (text shown with the common `[ADF][DBGCMD]` prefix stripped):

| string VA | text | sites | handler (console name) |
| --- | --- | --- | --- |
| `0x63ea7a5b` | `System CountMSGQ MsgqNum = %d` | 1 | `0x6360b420` (countq) |
| `0x63ea7ab4` | `System BootExit` | 1 | `0x6360b548` (eboot) |
| `0x63ea7ad2` | `AdfBootExit` | 2 | `0x6360b548` (eboot) |
| `0x63ea7aec` | `AudioIpBootExit` | 2 | `0x6360b548` (eboot) |
| `0x63ea7b0a` | `arg err` | 1 | `0x6360b548` (eboot) |
| `0x63ea7b20` | `System ClearExecTime` | 1 | `0x6360b5d8` (ctime) |
| `0x63ea7b43` | `System GetMemMgrComm` | 1 | `0x6360b5f4` (gmem) |
| `0x63ea7b8b` | `INPUT GetShoeWaitMsComp() Err : %x ` | 1 | `0x6360b610` (shon) |
| `0x63ea7bde` | `INPUT GetShoeIdComp() Err : %x ` | 1 | `0x6360b6c8` (ghsid) |
| `0x63ea7c2d` | `INPUT SetShoeOnComp() Err : %x ` | 1 | `0x6360b770` (shson) |
| `0x63ea809b` | `ZOOM[0] (v,p,s,f) (%x,%x,%x,%x)` | 1 | `0x6360bb9c` (gzoom) |
| `0x63ea80c9` | `ZOOM[1] (v,p,s,f) (%x,%x,%x,%x)` | 1 | `0x6360bb9c` (gzoom) |
| `0x63ea80f7` | `ZOOM[2] (v,p,s,f) (%x,%x,%x,%x)` | 1 | `0x6360bb9c` (gzoom) |
| `0x63ea8125` | `Proc SetPath` | 1 | `0x6360bc34` (spath) |
| `0x63ea8140` | `Proc SetMixRatio` | 1 | `0x6360bcb8` (smix) |
| `0x63ea815f` | `Proc GetMixRatio` | 1 | `0x6360bd90` (gmix) |
| `0x63ea817e` | `Proc SetFader` | 1 | `0x6360bdfc` (sfade) |
| `0x63ea819a` | `illegal argument number` | 2 | `0x6360be88` (secho), `0x6360bf08` (speak) |
| `0x63ea8578` | `Output SetAntiClipping` | 1 | `0x6360cb2c` (santi) |
| `0x63ea8807` | `InputPro SetIntMicSens` | 1 | `0x6360d400` (sint) |
| `0x63ea882c` | `ILEGAL PARAM` | 9 | `0x6360d400` (sint), `0x6360d488` (stype), `0x6360d518` (strim), `0x6360d5a8` (source), `0x6360d638` (srlmode), `0x6360d6c8` (sagclink), `0x6360d750` (smanlink), `0x6360d7d8` (slimit), `0x6360d868` (sshoe) |
| `0x63ea8847` | `InputPro SetInputType` | 1 | `0x6360d488` (stype) |
| `0x63ea886b` | `InputPro SetInputTrim` | 1 | `0x6360d518` (strim) |
| `0x63ea888f` | `InputPro SetChSource` | 1 | `0x6360d5a8` (source) |
| `0x63ea88b2` | `InputPro SetRecLevelMode` | 1 | `0x6360d638` (srlmode) |
| `0x63ea88d9` | `InputPro SetAgcLink` | 1 | `0x6360d6c8` (sagclink) |
| `0x63ea88fb` | `InputPro SetManualGainLink` | 1 | `0x6360d750` (smanlink) |
| `0x63ea8924` | `InputPro SetRecLevelLimitter` | 1 | `0x6360d7d8` (slimit) |
| `0x63ea894f` | `InputPro SetShoeMic` | 1 | `0x6360d868` (sshoe) |
| `0x63ea8a73` | `SystemSound RequestPin underconstruction..` | 1 | `0x6360dcbc` (ssreqp) |
| `0x63ea8ad0` | `Cant Get Sds Sysnd Mem Area` | 2 | `0x6360dcbc` (ssreqp), `0x6360e414` (no row) |
| `0x63ea8afa` | `RequestPinConnetct` | 1 | `0x6360dee8` (rpinc) |
| `0x63ea8b1b` | `RequestPinDisConnetct` | 1 | `0x6360dfa8` (rpindc) |

The 27 console commands recovered by this slice are `countq`, `ctime`, `eboot`,
`ghsid`, `gmem`, `gmix`, `gzoom`, `rpinc`, `rpindc`, `sagclink`, `santi`, `secho`,
`sfade`, `shon`, `shson`, `sint`, `slimit`, `smanlink`, `smix`, `source`, `spath`,
`speak`, `srlmode`, `sshoe`, `ssreqp`, `strim`, `stype`; the 28th new entry,
`0x6360e414`, is the scenario wrapper E4014 already listed as row-less.

### 4.1 Handlers newly attributed by this record

Behavior is read from the local body; the full per-site rows (pool word, console
slot, sink) are in the committed ledger.

| handler | console name | sites | behavior read from the body |
| --- | --- | --- | --- |
| `0x6360b420` | `countq` | 1 | Calls `0x6360f514` and `0x63c1d466`, moves the second return into `r1` and unconditionally logs `System CountMSGQ MsgqNum = %d` through the discard stub, then returns 0. |
| `0x6360b548` | `eboot` | 6 | Logs `System BootExit` at entry; for `argc>1` it `uxtb`s the return of the `arg1` parser `0x63ac5f04` and switches with the TBB at `0x6360b566` (table bytes `03 0a 0d 1a 1f` at `0x6360b56a`): case 0 logs `AdfBootExit` then calls `0x63c1c3e6`; case 1 loads `AudioIpBootExit` at `0x6360b57e` and logs it at `0x6360b594` then calls `0x63d76fbe`; case 2 and the `>4` default log both `AdfBootExit` (`0x6360b584`) and `AudioIpBootExit` (`0x6360b590`/`0x6360b594`) with `0x63c1c3e6`/`0x63d76fbe`; cases 3 and 4 call `0x63613a6c` with `0x63c1e612`/`0x63c1e60e` and log nothing; `argc<=1` logs `arg err`; every path returns 0 via `0x6360b5ba`. |
| `0x6360b5d8` | `ctime` | 1 | True entry is the LDR (index row starts two bytes late at `0x6360b5da`); logs `System ClearExecTime`, calls `0x6360e860` and `0x63c1cdc8`, returns 0 unconditionally. |
| `0x6360b5f4` | `gmem` | 1 | True entry is the LDR (index row starts two bytes late at `0x6360b5f6`); logs `System GetMemMgrComm`, calls `0x6360f088` and `0x6360f0d4`, returns 0 unconditionally. |
| `0x6360b610` | `shon` | 1 | Logs `Input GetShoeWaitMsComp` at entry; when `0x63aa28b8` returns 0 it logs `INPUT GetShoeWaitMsComp() Err : %x ` on that error branch, then calls `0x63aa25e8` on `sp+0x124` and `0x63aa19e0` on `sp`, and returns 0. |
| `0x6360b6c8` | `ghsid` | 1 | Logs `Input GetShoeIdComp` at entry; when `0x63aa28b8` returns 0 it logs `INPUT GetShoeIdComp() Err : %x ` on that error branch, then calls `0x63aa25e8` on `sp+0x124` and `0x63aa19e0` on `sp`, and returns 0. |
| `0x6360b770` | `shson` | 1 | Logs `Input SetShoeOnComp` at entry; when `0x63aa28b8` returns 0 it logs `INPUT SetShoeOnComp() Err : %x ` on that error branch, then calls `0x63aa25e8` on `sp+0x11c` and `0x63aa19e0` on `sp`, and returns 0. |
| `0x6360bb9c` | `gzoom` | 3 | Logs `ProcGetZoomInfo` at entry, calls `0x63ac8054` and `0x6383cd10`, then emits the `ZOOM[0]`/`ZOOM[1]`/`ZOOM[2]` lines unconditionally and returns 0. |
| `0x6360bc34` | `spath` | 1 | Logs `Proc SetPath` in the prologue, reads up to two arguments only when `argc>2`, calls `0x63aa1b80` (length `0xc`) and `0x63aa28b8` (id `0x3f`), returns 0. |
| `0x6360bcb8` | `smix` | 1 | Logs `Proc SetMixRatio` in the prologue, fills four ratio bytes from the arguments (defaults `0x50`/`0x60`), calls `0x63aa1b80` (length `0xc`) and `0x63aa28b8` (id `0x3f`), returns 0. |
| `0x6360bd90` | `gmix` | 1 | First instruction loads and logs `Proc GetMixRatio`, zeroes a `0xc`-byte area, calls `0x63aa1b80` (length `0xc`) and `0x63aa28b8` (id `0x3f`), returns 0. |
| `0x6360bdfc` | `sfade` | 1 | Logs `Proc SetFader` in the prologue, reads type/time only when `argc>2` (else type byte 2), calls `0x63aa1b80` (length `0x10`) and `0x63aa28b8` (id `0x3f`), returns 0. |
| `0x6360be88` | `secho` | 1 | Logs `illegal argument number` only on the `argc<=1` error branch, then joins the common `0x63aa1b80`/`0x63aa28b8` path. |
| `0x6360bf08` | `speak` | 1 | Logs `illegal argument number` only on the `argc<=1` error branch, then joins the common `0x63aa1b80`/`0x63aa28b8` path. |
| `0x6360cb2c` | `santi` | 1 | Logs `Output SetAntiClipping` at entry; with `argc>1` converts `argv[1]` through `0x63ac5f04` into the byte at `sp+0x118` and applies it via `0x63aa1b80`/`0x63aa1b3c`/`0x63aa28b8`; no `ILEGAL PARAM` branch. |
| `0x6360d400` | `sint` | 2 | Logs `InputPro SetIntMicSens`; `argc>1` applies `argv[1]`, otherwise the `ILEGAL PARAM` else path; common apply through `0x63aa1b80`/`0x63aa1b3c`/`0x63aa28b8`. |
| `0x6360d488` | `stype` | 2 | Logs `InputPro SetInputType`; `argc>2` applies `argv[1]`/`argv[2]`, otherwise `ILEGAL PARAM`; same apply path. |
| `0x6360d518` | `strim` | 2 | Logs `InputPro SetInputTrim`; `argc>2` applies both arguments, otherwise `ILEGAL PARAM`; same apply path. |
| `0x6360d5a8` | `source` | 2 | Logs `InputPro SetChSource`; `argc>2` applies both arguments, otherwise `ILEGAL PARAM`; same apply path. |
| `0x6360d638` | `srlmode` | 2 | Logs `InputPro SetRecLevelMode`; `argc>2` applies both arguments, otherwise `ILEGAL PARAM`; same apply path. |
| `0x6360d6c8` | `sagclink` | 2 | Logs `InputPro SetAgcLink`; `argc>1` applies `argv[1]`, otherwise `ILEGAL PARAM`; same apply path. |
| `0x6360d750` | `smanlink` | 2 | Logs `InputPro SetManualGainLink`; `argc>1` applies `argv[1]`, otherwise `ILEGAL PARAM`; same apply path. |
| `0x6360d7d8` | `slimit` | 2 | Logs `InputPro SetRecLevelLimitter`; `argc>2` applies both arguments, otherwise `ILEGAL PARAM`; same apply path. |
| `0x6360d868` | `sshoe` | 2 | Logs `InputPro SetShoeMic`; `argc>1` applies `argv[1]`, otherwise `ILEGAL PARAM`; same apply path. |
| `0x6360dcbc` | `ssreqp` | 2 | Logs `SystemSound RequestPin underconstruction..` and `SystemSound RequestPin` at entry, calls `0x63c1d1ba` over the descriptor at `sp+0x444`/`sp+0x3a4`, and on a non-zero result logs `Cant Get Sds Sysnd Mem Area` and returns 0 via the `0x6360de92` epilogue. |
| `0x6360dee8` | `rpinc` | 1 | Logs `RequestPinConnetct` at entry; with `argc>8` sends a `0x28`-byte stack message with header `0x0058003f` through `0x63aa1b80`/`0x63aa1b3c`/`0x63aa28b8`, returns 0. |
| `0x6360dfa8` | `rpindc` | 1 | Logs `RequestPinDisConnetct` at entry; with `argc>4` sends a `0x14`-byte stack message with header `0x0058003f` through the same three callees, returns 0. |
| `0x6360e414` | (no row) | 1 | Loops over an entry array bounded by `sp+0x458` and `dword 0x641a5dbc`, calls `0x63c1d1ba`, and on a non-zero result logs `Cant Get Sds Sysnd Mem Area` and jumps to the `0x6360e5de` cleanup epilogue. |

## 5. Root cause: the Phase-0 string extractor drops newline-terminated runs

`tools/research/avcam_image.extract_strings` keeps a NUL-terminated run only when
**every** byte is `0x20..0x7e`. A log line that ends with `\n` (or `\t`/`\r`) is
therefore dropped from `string`, and consequently from `string_ref` and
`string_tag`; no tag item exists for it in any shard. All 33 strings above end with
`\n`, which is exactly the E4014 gap.

Measured with the same region scan over `data`/`rodata` (script and receipt in
`loop/scratch/avcam-map/s2a/extractor_gap.{py,json}`):

| Quantity | Value |
| --- | --- |
| runs the current rule accepts | **21,112** (equals `SELECT COUNT(*) FROM string`, so the scan is exact) |
| runs dropped although printable apart from trailing `\t\n\r` | **4,022** |
| dropped runs that carry at least one `[TAG]` token | **2,988** |
| dropped `[TAG]` occurrences | **3,689** |
| distinct tags affected | **148** |
| affected tags absent from the index denominator | **83** |

Largest affected tags (dropped occurrences): `ADF` 1,015, `ERR` 418, `SDF` 313,
`ENCHANDLER` 181 (index has 4), `IMLENCSTAT` 163, `IMLDECSTAT` 156, `ERROR` 134,
`STATECACHE` 129, `DECHANDLER` 62, `VDF` 60, `CMNHANDLER` 59 (index has 0), `RC` 59,
`TRK` 17 (index has 339), `DBGCMD` 33.

This record does **not** rebuild the index or the denominators: 83 new tag tokens
would need a tag-vs-message policy (some are bracketed message text such as
`[step.1]`), and the shard/denominator edits would collide with the shards owned by
open PRs. It is recorded as the next slice; until then every per-tag string count
in the index is a floor.

A second, separate index gap measured here: `string_ref` holds only **29**
`(function, string)` rows for the 89 already-tagged `DBGCMD` strings (28 functions),
although those 89 strings have **91** sites in **79** handlers. The 29 rows are
byte-exact; the other sites have no row. The 33 new strings have no rows at all (they
are absent from `string`).

## 6. Reconciliation with E4014

- The 79 true handler entries, the 89 tagged strings and the 91 sites of E4014 are
  reproduced exactly by the true-entry rule in §3.4; the 4 row-less handlers are the
  same `0x6360c71c`, `0x6360cda8`, `0x6360e26c`, `0x6360e414`.
- E4014's "33 strings / 45 sites" gap is confirmed and now fully attributed.
- E4014's `strings: 89` shard field is kept: it counts index `string_tag` rows, and
  the index is unchanged. The 122/136 surface is recorded in this record, in the
  shard note and in the committed ledger.

## 7. Why no `SPEC_READY`

The immediate consumer of every one of the 136 sites is the discard stub
`0x63c26e94`, which throws the format pointer away, so no downstream log backend is
reachable in-image. `SPEC_READY` also needs a linked replay with `stub_hits == []`
(E4001/E4005/E4010), and the linked VM binaries (`osal_uipc.ko`, `liro.ko`,
`backup.ko`, `dmm.ko`, `osal_utm.ko`, `utimer.ko`, `CX62600_UC2.bin`) are still
absent from this tree. `DBGCMD` stays `DECOMPILED`.

## 8. Checks

```bash
python3 -m tools.research.avcam_dashboard --check --out docs/avcam-map
python3 -m tools.research.render_avcam_status --write
python3 -m unittest tests.test_avcam_status_svg -q
python3 -m unittest tests.test_avcam_s2a_dbgcmd_ledger -q
python3 -m tools.research.knowledge_map check
python3 -m tools.research.ci_check --summary
```

## 9. Reproduction

Scratch (gitignored): `loop/scratch/avcam-map/s2a/`.

```bash
PYTHONPATH=tools/research python3 loop/scratch/avcam-map/s2a/extractor_gap.py     # 21,112 / 4,022 / 2,988 / 3,689 / 148 / 83
python3 loop/scratch/avcam-map/s2a/dbgcmd_ledger.py                                # 122 strings / 136 sites / 101 handlers
python3 loop/scratch/avcam-map/s2a/merge_ledger.py                                 # writes docs/avcam-map/dbgcmd-site-ledger.jsonl
python3 loop/tools/avdis.py refs 0x63ea7a5b                                        # any string VA -> its sites
```

Receipts: `extractor_gap.json`, `dbgcmd_ledger.json`, `g1..g4/facts.json`,
`g1..g4/verify.json`, `merge_ledger.py`.

## 10. Conclusion

On `dd8f8d0c` the `[ADF][DBGCMD]` surface is **122 distinct strings / 136 LDR+add
sites / 101 true handlers**, all 136 sites exact and all 136 reaching the discard stub
`0x63c26e94`; 97 handlers have an `adf` console row and the 4 row-less ones are the
known helpers/wrappers. The 33 strings / 45 sites left open by E4014 resolve to 28
handlers (27 console commands plus the `0x6360e414` wrapper), and their absence from
the index is explained by the extractor's printable-byte rule. No state changes; the
complete per-site ledger is committed as `docs/avcam-map/dbgcmd-site-ledger.jsonl`.
