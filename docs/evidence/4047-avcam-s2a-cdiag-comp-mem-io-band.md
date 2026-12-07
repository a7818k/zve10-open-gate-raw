# E4047 — Shard S2A `CDIAG`: the newline-terminated `[CDiag Cd<memory/pin>]` band (`cdiag-comp-mem-io`) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2A` (`S2A`), item `CDIAG`; band `cdiag-comp-mem-io` — 97 sites / 81 distinct texts / 33 functions
- **Artifacts:** `docs/avcam-map/cdiag-comp-mem-io-site-ledger.jsonl` (97 rows),
  `docs/avcam-map/cdiag-comp-mem-io-consumers.jsonl` (33 rows, `sites` sums to 97)
- **Same shape as:** `docs/avcam-map/cdiag-untagged-site-ledger.jsonl` (E4031); sibling bands E4045
  (`CdCtrlCore`) and E4046 (`CdSeqCtrl*`).

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 LDR+ADD pairs) |
| Band membership | every `LDR`+`ADD pc` pair whose target text starts `[CDiag ` and ends `0x0a`, component tokens `CdCtrlIf`, `CdMem*`, `CdUtil*`, `Cd*PinSender`, `CdMsgIf` |

## 2. Scope

The remaining nine components of the mixed-case `[CDiag Cd…]` family (261 newline-terminated sites in
all): `CdCtrlIf` 25 sites, `CdMemMgr` 18, `CdMemEnc` 12, `CdUtilCmpData` 12, `CdMemDec` 11,
`CdLpcmPinSender` 9, `CdYCPinSender` 7, `CdUtilSysvMsg` 2, `CdMsgIf` 1. All texts end `0x0a`, so the
extractor (`0x20..0x7e`) has no `string`/`string_tag`/`string_ref` row for them; the band is cut from the
image bytes. 10 texts carry more than one site and 57 sites (50 texts) carry `[ERR]`.

Independent whole-image sweep: 298 `[CDiag Cd…` sites exist, of which 261 are newline-terminated (the
three `cdiag-comp-*` bands). The remainder are NUL-terminated siblings: the `[ERR]` twins sit in
`err-site-ledger.jsonl` band 3 (E4028), and ten referenced siblings sit in no ledger — three of them in
these components (`0x6363bf96` `SEND MSG EXEC CMD cmd[…]`, `0x6363dc82` `reg cb ok [0x%08X]`,
`0x6363dcce` `unreg cb ok [0x%08X]`, the non-ERR twins of the E4028 rows), the rest in the
CdCtrlCore/CdSeqCtrl components or tagged `SET_DIAG_MODE`. They are not part of this band and are left
as residue.

## 3. Method

1. Cut from the PIC pair index by target text, membership frozen from that sweep; every row re-derived
   from the image (LDR encoding/offset, pool word, `add`, target = `pool_word + add_va + 4`, text byte
   for byte). 97/97 reproduce.
2. Per row: the real transfer (following `b`/`b.w` tails into the shared call blocks), `r0..r3` last
   writers, vararg stack words, deciding branch, reachability, sink chain and terminal.
3. One red-team verifier re-derived twelve spread-out rows and re-read the emitters, the shared blocks
   and the per-component semantics; section 8 lists the verdicts.

## 4. Census and transfers

- **97 sites / 81 texts / 33 functions**, range `0x6363bfac..0x63a1093c`; per-function sites:
  `0x6363bfac` 9, `0x6363c548` 16, `0x6363cfa0` 2, `0x6363d084` 4, `0x6363d170` 1, `0x6363d1c4` 2,
  `0x6363d21a` 1, `0x6363d252` 1, `0x6363d2d8` 1, `0x6363d31c` 2, `0x6363d388` 1, `0x6363d3f4` 5,
  `0x6363d544` 3, `0x6363d6dc` 2, `0x6363d748` 3, `0x6363d7ec` 1, `0x6363d838` 3, `0x6363d8c8` 1,
  `0x6363d938` 2, `0x6363d9d4` 4, `0x6363daa8` 2, `0x6363dc22` 1, `0x6363e13c` 6, `0x6363e2e8` 1,
  `0x6363e36c` 1, `0x6363e8b8` 2, `0x6363e940` 2, `0x6363e9c4` 1, `0x6363e9f8` 1, `0x6363ea4c` 3,
  `0x63641310` 1, `0x63641348` 6, `0x63a1093c` 6.
- Sinks: **91 logger** (47 `bl 0x6363e408`, 21 `bl 0x6363e468`, and 23 tail transfers into eight shared
  call blocks `0x6363c758`×9, `0x6363c336`×5, `0x6363c710`×3, `0x6363c34a`/`0x6363e19c`/`0x6363eb36`/
  `0x636414a2`/`0x63641556`×1 — 22 `b` branches plus the `b.w 0x6363e408` at `0x6363d246`) and
  **6 record** (`0x63d7ac04`×4, `0x63d7ac50`×1, one tail to `0x63a109b4`). **None** reaches the discard
  stub `0x63c26e94`; the stub only sits next to the legacy uppercase twins (`0x63a10948`, `0x63a10972`).

## 5. Emitter contract

`0x6363e408`/`0x6363e468`: `r3` = format, `[sp+0..]` = one word per conversion, `r0`/`r1` dead, `r2` only
the level read by `0x63c25e9a` (0 for 0/3, 1 otherwise); `0x63ace2fc` formats into a `0x100`-byte buffer,
`0x63d6c718` prints `[CODEC_DIAG]: %s`, `0x639e2854` queues (alloc `0x635dd534`, push `0x635dd470`), and a
second structured record goes through `0x63d6c784` → `0x639e2b60`. The stack-word count equals the `%`
count in all 97 rows.

`0x63d7ac04`/`0x63d7ac50` (JpegDiag copy only): `r0` = object from `0x63a10b40`
(`[0x645c1798+0x3ae8]`), `r1` = flags, `r2` = 2, `r3` = format, `[sp+0]` = func name, `[sp+4]` = line,
`[sp+8..]` = varargs; gate `0x63d7abb4`; `0x63ace2fc` (size `0xec`) then `0x6364b63c` (second path
`0x63c288a6`).

The chain is live behind the OSAL vtable `[0x645c1798+0x6964]+0x14` with slots `+0x1f0` (alloc) and
`+0x1d4` (send); nothing writes a UART or MMIO register. Terminal visibility depends on the registered
service, not on a build switch.

## 6. Per-component contracts

- **CdCtrlIf** (`0x6363bfac` ExecSensCmd, `0x6363c548` ExecSensComp): request/response dispatchers. The
  mode is `u8[msg+0]` and the command `u16[msg+0x1a]` (thunks `0x63c25cb8`/`0x63c25cde`); one `SENS_*`
  line is logged per command before the core call (`0x6363ab64`/`0x6363abe0`/`0x6363b9dc`/`0x6363ba28`),
  and the `Received SENS_MODE_*` sites resolve the mode sub-paths (1 = PROC_START, 4 = FIN_SEND_DATA,
  0x10 = FIN_RECV_DATA). These are a second, lower-case line after each uppercase `[DIAG][CDCTRLIF]`
  line of E4026/E4031 and name the mode those contracts leave implicit; they do not contradict them.
- **CdMemDec / CdMemEnc**: per-unit tables. `SetMemArea` reads 7 (dec) / 8 (enc) OSAL descriptors, stores
  handle/full-size/share per index, calls `CdMemMgr::SetMemArea` under busy flag `[obj+0x414]` and stores
  the rc in `[obj+0x418]`; `ConfirmSetDataArea`/`ConfirmRelDataArea` re-read those words (busy → `0x16`)
  and log; `SetData` resolves the big-endian file id through `GetMemIndex` and copies the unit;
  `GetMemParam` copies unit type/handle. `[MC:%d]` comes from `0x6363d2c4`.
- **CdMemMgr**: `SetMemArea`/`RelMemArea` walk the units at `[obj+0x3e0]`, set with `0x6363d744` and,
  when `[obj+0x3c0] == 1`, share with `0x6363d834` (`RelMemArea` zeroes 1000 bytes afterwards);
  `GetMemUnit`/`RelMemUnit` bounds-check, allocate/free one unit (`0x6363d6dc`/`0x6363d7ec`) and dump it;
  `CmpVideoData` compares two video units through `CompareByteData` and returns `0x12` on a difference.
- **CdUtilCmpData** (two copies): `CMPDATA = {src, src size, dst, dst size}`, verdicts 0/2/0xf/0x11. The
  codec copy logs through `0x6363e408`; the JpegDiag copy through `0x63d7ac04` and keeps the legacy
  uppercase lines on the discard stub.
- **CdLpcmPinSender / CdYCPinSender**: memory-share diagnostics for the audio and video pins. The pin
  descriptor is built from a 0x1000-byte size written at `0x6363ea74`/`0x6363ea8c` into `r7 = [0x645c8e4c]`
  (the getter `0x63c262ee` is only `ldr.w r0,[r0,#0x198]; bx lr` and its value goes to `[r7+0x24]`), the
  mapping goes through `0x6363edcc`/`0x6363ee64`/`0x6363eeec`, and each site tests bit 8 of the per-unit
  state word (set = alloc/share failure, reported with the state as `%x`). Member objects differ (Lpcm at
  `+0x248` via thunk `0x63c26956`, YC at `+0x7c` via `0x63c26920`); MC ids `0x6363e8a4` (Lpcm) and
  `0x636412fc` (YC).
- **CdUtilSysvMsg / CdMsgIf**: OSAL sysv message register/unregister banners (`0x0057026d` +
  `0x00c2019f`) and one forwarding site ("EXEC COMMAND TO CDCTRL!" when `r3 == r2`).

## 7. Extent correction

`0x6363e36c`: index row 158 B; the body ends at `0x6363e3d2`, `0x6363e3d4..0x6363e3e4` is its cleanup
island, `0x6363e3e8..0x6363e3f2` its pool, `0x6363e3f4` a separate 12-B getter (a `bl` target from 96
callers, 272 `bl` sites) with its own 8-B pool at `0x6363e400..0x6363e407`, and `0x6363e408` the emitter
prologue. True extent **136 B** (`0x6363e36c..0x6363e3f4`); the index rows `0x6363e40a` (96 B) and
`0x6363e46a` (94 B) are each 2 B late, missing the `push` byte. The one row inside the corrected body
(`ldr 0x6363e3b8`) carries 136 B, not 158. The other 32 consumer extents agree with the index and end
where the next function starts; their tails are their own literal pools.

## 8. Red-team

One verifier re-derived all 97 rows from its own halfword sweep, followed the shared `b` tails to their
real call blocks and re-read the emitters and the per-component semantics. Upheld: the 97/81/33 census
(its sweep reproduces the set and the 298 image-wide `[CDiag Cd…` sites), the transfer split
(91 logger / 6 record, none to `0x63c26e94`, all eight shared blocks real), the emitter contract
(identical bodies except line 0x3c/0x2a, gate 0/3 suppressed, stack-word count == `%` count), the
`CdCtrlIf` message layout (`(u8[msg]<<16)|u16[msg+0x1a]`, modes 1/4/0x10), the memory-manager unit
tables and verdicts, and the `0x6363e36c` 136-B extent. Refuted and corrected before commit:
- `0x63c262ee` is a getter, not the 0x1000-byte pin allocator (the size is written at
  `0x6363ea74`/`0x6363ea8c`); the Lpcm/YC consumer role was rewritten;
- "57 texts contain `[ERR]`" is 57 sites / 50 texts;
- the tail transfers reach **eight** shared blocks (22 `b` + one `b.w`), not ten;
- the sibling count outside the band was overstated: nine `[ERR]` twins are in E4028 band 3 and ten
  referenced NUL siblings are in no ledger, three of them in these components;
- the row at `ldr 0x6363e3b8` carried `fn_size` 158; it is 136 (the corrected body).
No site or consumer row was reverted; the cross-ledger check found no duplicate `ldr_va`, `string_va`
or text against any other `docs/avcam-map/*.jsonl`.

## 9. Open

- The final consumer of the diag queues (the OSAL service behind `[0x645c1798+0x6964]` and its
  `+0x1f0`/`+0x1d4` slots) and its drain path are outside the image.
- Entry of `0x6363d21a`, `0x6363d252`, `0x6363d748`, `0x6363d838`, `0x6363dc22`: no `bl` caller, no
  pointer word, empty `rea xrefs`. The pin senders and `CdMsgIf` are reached through 100-B member thunks
  at `0x63c269xx` (`adds r0,#0x7c` / `add.w r0,r0,#0x248` then `b.w`) taken from a table built at run
  time.
- Three rows are path-dependent on a loop index (`0x6363d03e`) or a compare cursor (`0x6363e220`,
  `0x63a10a6c`); the ledger says so instead of picking one path.
- The `[%s]` of `[CDiag CdMemMgr][ERR][%s],[%d]CDIAG_DIFF_VIDEO_ERR` is the fragment
  `"Data.src = %x,size = %d\n"` (`0x63eb5b2f`), not a function name, and carries its own conversions.
- The three unclaimed NUL-terminated siblings (`0x6363bf96`, `0x6363dc82`, `0x6363dcce`) stay residue.

## 10. What this adds

The memory-manager and pin-sender halves of the codec diagnostic are now attributed: which unit table,
state word and pin object each line reports, how the cmd/mode pair travels through `CdCtrlIf`, and that
these lines are live on the CodecDiagLog queue rather than compiled out. With E4045 and E4046 this closes
the mixed-case `[CDiag Cd…]` newline family (261 sites, 225 texts, 95 functions) at site level.
