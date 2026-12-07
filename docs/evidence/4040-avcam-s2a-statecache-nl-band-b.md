# E4040 — Shard S2A `STATECACHE`: the newline-terminated `[STATECACHE]` `avsc_start_param` dump, band b, on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `S2A`, tag `STATECACHE` (map-DB state unchanged: this band is an untagged newline family, not one of the 31 `STATECACHE` string rows)
- **Artifacts:** `docs/avcam-map/statecache-nl-b-site-ledger.jsonl` (24 sites),
  `docs/avcam-map/statecache-nl-b-params.jsonl` (46 specifier rows = 23 fields × `%x`/`%u`),
  `docs/avcam-map/statecache-nl-b-consumers.jsonl` (1 consumer)

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 LDR+ADD pairs) |
| Scope cut | `loop/scratch/avcam-map/statecache-nl/scope/b.jsonl` (24 rows, authoritative) |
| Sink image of the worked example | `docs/avcam-map/enchandler-nl-*.jsonl` (E4032), same sink `0x63d6c784` |

## 2. Scope

The band is the 24 newline-terminated `[STATECACHE]` texts of one function:

| | |
| --- | --- |
| Texts | 24 (1 banner + 23 field formats, all `…\n`) |
| Distinct text VAs | `0x63ecc089..0x63ecc527`, 24 of them; first gap `0x26` (`0x63ecc089`→`0x63ecc0af`), the other 22 `0x34` |
| Sites | 24, one per text |
| Host function | `0x6369c7e0`, index size 1412 B — a single function, no second host |
| LDR range | `0x6369c808..0x6369ccda` |
| Transfer | 24 × `bl 0x63d6c784` (no `b`, `b.w`, `blx` or local join) |
| Gate census | 1 gate (`0x6369c826 beq.w`), dominating the 23 field sites; the banner site is ungated |
| Tagged | none: the map DB has no `string`, `string_tag` or `string_ref` row for any of the 24 VAs, because `extract_strings` accepts `0x20..0x7e` and every text ends `0x0a` |

Boundary check: the family is closed against the mapped `[STATECACHE]` tag — the 31 map-DB `STATECACHE` strings
(`0x63ecb37b..0x63eccb4a`, e.g. `ENC_START_ACK`) are different VAs and a different emitter (`0x63ec...` state records), and
none of them is claimed or re-keyed here. The sibling `[STATE     ]=== avsc_start_param ===` family at `0x63ecd472..` is a
different tag and lives in `0x636a4258` (`enc/sfmc_enc_state_normal.cpp`); it is used in §7 only as independent
corroboration, never as a claimed site.

## 3. Method

1. The 24 rows are the pair-index rows whose `target` lies in `0x63ecc089..0x63ecc527`, sorted by `ldr_va`; the cut is by
   site address, and each row also appears in `scope/b.jsonl`.
2. Each row re-derives its pair from the image bytes: the pool address and word (`ldr` at `0x6369c808` reads
   `0x6369cd04 = 0x0082f875`), the same-register `add rX, pc`, `target = word + add_va + 4`, then the NUL-terminated bytes
   at the target. The LDR→ADD delta is 8 B for sites 0–4 and 6 B for sites 5–23. Eight rows share a pool word: six
   `ldr`s (`0x6369c9bc`, `0x6369c9f0`, `0x6369ca24`, `0x6369ca58`, `0x6369ca8c`, `0x6369cac0`; pool
   `0x6369cd24..0x6369cd38`) load the same word `0x82f855` for the 0-based sites 8–13, and two rows share `0x82f843`
   (sites 22–23); the ADD address, not the word, is the discriminator.
3. The function body `0x6369c7e0..0x6369cd64` (1412 B) was read as a whole with `avdis.insns`; the 24 blocks split at each
   `bl 0x63d6c784`, so every register/stack claim in a row is the last writer *inside that block*.
4. The sink chain was read at each hop (`0x63d6c784`, `0x639e2b60`, `0x639e2b10`, `0x639e2854`) and the drop edges are
   cited by address; the enchandler example (E4032) was only used for record shape.
5. Identity came from the strings a routine itself references: the source-file word at `[sp+8]`, the class RTTI, and the
   caller's own `__FUNCTION__` argument.

## 4. Transfers and sink

All 24 transfers are `bl 0x63d6c784`. Despite the shared facts, the wrapper is **40 B** on this image
(`0x63d6c784..0x63d6c7ac`): `push {r4,r5,r6,lr}`, `sub sp,#0x20`, `add r4, sp,#0x44`, `ldrsb.w r5,[sp,#0x34]`,
copy five caller words, `bl 0x639e2b60`, `add sp,#0x20`, `pop {r4,r5,r6,pc}`. `0x63d6c7ac` is a *separate* 10-B setter
(`add.w r0,r0,#0x1900; strb r1,[r0,#8]; bx lr`), which is why the Phase-0 50-B row over-covers by 10 B. In caller terms the
wrapper reads caller `[sp]`, `[sp+4]` (as a signed byte), `[sp+8]`, `[sp+0xc]`, `[sp+0x10]` and points the vararg list at
caller `[sp+0x14]`.

The chain is live — this band does **not** use the discard stub `0x63c26e94`:

| Hop | Address | What it does |
| --- | --- | --- |
| builder | `0x639e2b60` (492 B) | reads the copied header at `[sp+0x268]..[sp+0x27c]`; drops the record at `0x639e2c80` when `logger+0x1908 != 0` (`0x639e2b7e bne`) or when either level-2 enable byte is zero (`logger+0x1814`, built `0x639e2b80`, `beq 0x639e2b8c`; `logger+0x187c`, built `0x639e2b8e`, `beq 0x639e2b9c`) |
| header stores | `0x639e2bae`/`0x639e2bb0`/`0x639e2bb2` | build the three-word header at `sp+0x228` (`r2`, `r3`, caller `[sp]`); it is **not** copied by the next call |
| buffer clear | `0x639e2ba8 mov r0,r8=sp+0x14`; `0x639e2baa mov r2,#0x200`; `0x639e2bb6 blx 0x63ac8054` | clears the 0x200-byte message buffer at `sp+0x14` (`r1=0` at `0x639e2b7e`/`0x639e2b8e`) |
| formatter | `0x639e2b10` | `0x639e2b26 ldr r3,[header]`; `0x639e2b2a cbnz 0x639e2b46` skips the `'[file:%s][L:%d]'` prefix (`0x63f606a1`), so with `header[0] = r2 = 2` only `vsnprintf 0x63ace2fc` at `0x639e2b52` runs |
| enqueue | `0x639e2854` | queueing; the only hop that can be skipped by the drop edge |

The wrapper's `r0..r3` are not touched, so the site registers reach the builder unchanged: `r0` = logger, `r1 = 0x57`
(0x18-byte record-table index, used by `0x639e2bfe mla`), `r2 = 2` (level), `r3 = 2` (level copy).

## 5. Per-site contract

Every field block is the same 7-step shape; only the line, the format, the load and its offset change. For site *i* the
block is `bl 0x639e2ac4` → `[this+4]` → `ldr r0,[r3]` → `bl 0x63c277ea` → load → `movw/mov.w r2,#__LINE__` →
`ldr+add` the format → stores → `bl 0x63d6c784`.

| Stack word at the `bl` | Value | Note |
| --- | --- | --- |
| `[sp]` | `1` (`0x6369c7f4 movs r5,#1`) | record header word, copied to builder `[sp+0x228]` |
| `[sp+4]` | `sxtb` of the byte at `+4` of `*(this->[4])` (getter `0x63c277ea` = `ldr r0,[r0,#4]; bx lr`) | signed level byte; the wrapper re-reads it with `ldrsb`, the builder stores it at `[sp+0x234]` |
| `[sp+8]` | `0x63ecb337` `'enc/sfmc_enc_state_cacherec.cpp'` | same word in all 24 blocks |
| `[sp+0xc]` | `__LINE__` | `0x42d` for the banner, `0x432..0x448` for the fields |
| `[sp+0x10]` | the format pointer | never in r0 |
| `[sp+0x14]`, `[sp+0x18]` | the field value, stored twice | feed `%x` (va arg 1) and `%u` (va arg 2) |

Register contract at the transfer: `r0` = logger returned by `0x639e2ac4` (last writer `mov r0, r8`), `r1 = 0x57`,
`r2 = 2`, `r3 = 2` (a `mov r3, r2` copy). No printf argument travels in a register; the format is the stack word
`[sp+0x10]`, and `[sp+0x14]` is *not* a `__FUNCTION__` string in this family (it is the first vararg; the `__FUNCTION__`
pattern does occur in the caller, at `0x6369e092`).

Field order recovered from the disassembly (offsets are into the record pointed to by `arg1->[4]`):

| Text VA | Field | Off | Line | Site LDR |
| --- | --- | --- | --- | --- |
| `0x63ecc089` | *(banner, no specifier)* | – | `0x42d` | `0x6369c808` |
| `0x63ecc0af` | `videoInfoStartIndexNum` | `0xc` | `0x432` | `0x6369c840` |
| `0x63ecc0e3` | `audioInfoStartIndexNum` | `0x10` | `0x433` | `0x6369c876` |
| `0x63ecc117` | `stillPictureRec` | `0x1f` | `0x434` | `0x6369c8ac` |
| `0x63ecc14b` | `stillPictureTargetBitRate` | `0x20` | `0x435` | `0x6369c8e2` |
| `0x63ecc17f` | `seamlessRecord` | `0x28` | `0x436` | `0x6369c91a` |
| `0x63ecc1b3` | `seamlessVBRInfo` | `0x29` | `0x437` | `0x6369c950` |
| `0x63ecc1e7` | `videoPtsStartValueUpper` | `0x2a` | `0x438` | `0x6369c986` |
| `0x63ecc21b` | `audioPtsStartValueUpper` | `0x2b` | `0x439` | `0x6369c9bc` |
| `0x63ecc24f` | `videoPtsStartValueLower` | `0x2c` | `0x43a` | `0x6369c9f0` |
| `0x63ecc283` | `audioPtsStartValueLower` | `0x30` | `0x43b` | `0x6369ca24` |
| `0x63ecc2b7` | `seamlessVBVBufferValue` | `0x34` | `0x43c` | `0x6369ca58` |
| `0x63ecc2eb` | `seamlessGuaranteedVbrBuffer` | `0x38` | `0x43d` | `0x6369ca8c` |
| `0x63ecc31f` | `seamlessTargetVbrBuffer` | `0x3c` | `0x43e` | `0x6369cac0` |
| `0x63ecc353` | `seamlessSilentAauNum` | `0x40` | `0x43f` | `0x6369caf6` |
| `0x63ecc387` | `gpTotalNum` | `0x42` | `0x440` | `0x6369cb2c` |
| `0x63ecc3bb` | `isSyncFlag` | `0x43` | `0x441` | `0x6369cb62` |
| `0x63ecc3ef` | `thumbnailRec` | `0x44` | `0x442` | `0x6369cb98` |
| `0x63ecc423` | `sequenceEndCodeFlg` | `0x54` | `0x443` | `0x6369cbce` |
| `0x63ecc457` | `line21Record` | `0x55` | `0x444` | `0x6369cc04` |
| `0x63ecc48b` | `cacheRecBackTime` | `0x57` | `0x445` | `0x6369cc3a` |
| `0x63ecc4bf` | `startShotId` | `0x59` | `0x446` | `0x6369cc70` |
| `0x63ecc4f3` | `thumbnailID` | `0x5c` | `0x447` | `0x6369cca6` |
| `0x63ecc527` | `metaInfoStartIndexNum` | `0x64` | `0x448` | `0x6369ccda` |

Widths come from the load mnemonic: 9 fields are `ldr` (u32: `0xc, 0x10, 0x20, 0x2c, 0x30, 0x34, 0x38, 0x3c, 0x64`) and
14 are `ldrb`/`ldrb.w` (u8: `0x1f, 0x28, 0x29, 0x2a, 0x2b, 0x40, 0x42, 0x43, 0x44, 0x54, 0x55, 0x57, 0x59, 0x5c`). No
halfword and no signed load is used; the params file records `signed: false` for all 46 rows. Offsets `0x1c`, `0x41`,
`0x45..0x53`, `0x56`, `0x58`, `0x5a..0x5b` and `0x5d..0x63` are never read by this dump.

## 6. Entry and extent corrections

**None.** The index row `0x6369c7e0 / 1412 B` is exact on both sides:

- Entry: `0x6369c7e0 push.w {r4,r5,r6,r7,r8,lr}` is the true prologue; the only caller edge into the address is
  `bl` at `0x6369ddf6`, and the function table has no other edge to `0x6369c7dc/0x6369c7de/0x6369c7e2`.
- End: `0x6369c7e0 + 1412 = 0x6369cd64`, which is the next indexed entry (`0x6369cd64 push.w {r4,r5,r6,r7,r8,lr}`,
  called by `bl 0x6369cd64` at `0x6369e04e`) and itself a sibling dump. So the extent neither overlaps nor truncates.
  Last real instruction `0x6369ccfa pop.w {r4,r5,r6,r7,r8,pc}` (ends `0x6369ccfe`), a 2-byte alignment `nop` at
  `0x6369ccfe`, then the 25-word literal pool `0x6369cd00..0x6369cd63` — exactly 24 format words plus the source-file
  word, all redundant with the index end.

One caveat a linear sweep shows and the ledger does not hide: the pool word at `0x6369cd10` decodes as an
`ldr r0,[pc,…]` in a naive sweep; it is data, not a 26th reference.

## 7. Consumer contract

`0x6369c7e0` is the `[STATECACHE]` `avsc_start_param` dump of `sfmc_enc::sfmc_enc_state_cacherec`
(`enc/sfmc_enc_state_cacherec.cpp`, class RTTI `0x63edc1ab`). It has no method-name string; the operation is named by its
banner, the translation unit by the word every record stores at `[sp+8]`.

- **What it dumps.** `r1` is a 32-byte param block (the host message payload at `message+8`); its word 1 is the record
  pointer and the only thing the guard tests; the 23 logged fields are record offsets `0xc..0x64`. The caller then
  `memcpy`s `0x80` bytes of that record into `this+0x1a0` (`0x6369ddfc..0x6369de02`) and forwards the block through
  `0x63c502ba` / `0x63c5f09c`. So this is a pre-start snapshot of the cached encoder state, taken before the start command
  leaves the state machine.
- **Where the dump sits.** It is the first thing the ENC_START arm does after its `'[STATECACHE]ENC_START'` record: arm
  entry `0x6369dd8a`, log `0x6369ddee` (line `0x5c`), dump `0x6369ddf6`. The arm is selected by host command `0x201`,
  `[message+0x24] == 0x210`, and a 9-entry `tbh` at `0x6369dc44` indexed by `[message+0xa] == 1`.
- **Union?** No. The dump is flat: every call logs the same 23 fields regardless of codec, and no arm of the caller's
  `tbh` changes which field is read. The `audio*`/`video*` names are two sub-records of one struct, not alternative
  union members.
- **Independent corroboration.** The same dump is compiled into `0x636a4258` (`enc/sfmc_enc_state_normal.cpp`, banner
  `0x63ecd472 '[STATE     ]…'`) with the identical 23 load offsets, the identical `arg1->[4]` gate at `0x636a429a/0x636a429e`
  and the identical sink. That copy is a different tag and a different VA set and is not claimed here; it is evidence that
  the field layout is a shared type and not a per-site guess.

Cross-check on one quoted address: E0764 names `exec_host_msg` at `0x6368ee92` and quotes `0x63ec4bee` /
`0x63eb3dd1` as its name/file words, but E0764 §1 is the `90d515cf` image (16,674,456 B), not `dd8f8d0c`
(16,803,048 B), so non-resolution here is expected (E0144/E0415) and is not evidence of a stale row. On `dd8f8d0c` the function table has no row at `0x6368ee92`, and those two VAs read
`'t_pi_boundary_pts=0x%llX(=%llu)'` and `'CdCtrlCore] [ERR]SetCompSetData ENC Proxy!! \n'`. The `exec_host_msg` copy that
hosts this band is `0x6369dbfa` (1862 B), whose own unknown-cid log at `0x6369e09c` passes `0x63edc154
'virtual void sfmc_enc::sfmc_enc_state_cacherec::exec_host_msg(void*, OSAL_ID, OSAL_ID)'` as `__FUNCTION__`. Either that
E0764 row describes the older image, not a stale claim or a second instantiation; this band's derivation does not depend
on it.

## 8. Red-team

Independently re-derived by a second agent; the 24 pairs/texts, the 46 param rows, the
entry/extent and the single gate were upheld and no ledger row was reverted. Refuted and
corrected before commit: the "header copy" at `0x639e2bb6` (that call clears the
0x200-byte buffer at `sp+0x14` with `r1=0`/`r2=0x200`; the three-word header is built by
the stores at `0x639e2bae..0x639e2bb2`), the "10-byte setter" (8 B,
`0x63d6c7ac..0x63d6c7b4`, plus 2 B of the `0x63d6c7b4` logger), the claim that the
level byte becomes the queue key (it lands in header byte `[sp+0x234]` and is never
read; the queue byte comes from `0x639e2c60 ldrb r1,[r4,r2]`), the `[file:…]` prefix
(only when header[0] is 0, which these `r2=2` sites are not), the pool-word census
(six `ldr`s share `0x82f855`, eight rows share a word in total), the text-VA stride
(first gap 0x26, then 0x34), the unlogged offset list, the `mla` operand text, and the
`r0` identity (`0x639e2ac4` ignores `r0` and returns the global `0x643a1e44`). E0764
was also corrected: it describes the older `90d515cf` image, so its addresses not
resolving here is expected.

The claims a second verifier should attack, in order of value:

1. the 24/24 transfer count and the "one host function, one caller" statement (re-cut the pair index on
   `0x63ecc089..0x63ecc527`; re-check `call_edge` for `callee_va = 0x6369c7e0`);
2. the wrapper length (40 B) and the Phase-0 50-B row's extra 10-B setter;
3. the gate census: one conditional branch in the whole body, banner ungated, 23 sites under `0x6369c826`;
4. the record base: `arg1->[4]`, i.e. `message+0xc`, non-zero, and the caller's `memcpy` of `0x80` bytes from it;
5. every `(field, offset, width)` triple, especially the u8 `*PtsStartValueUpper` pair against the u32 `*Lower` pair;
6. the level-2 enable bytes `logger+0x1814` / `logger+0x187c` and the `0x639e2b60` drop edges.

## 9. What stays open

- The identity of `*(this->[4])` (whose byte `+4` becomes the record level) is not decidable statically; it is the same
  object the whole `sfmc_enc_state_cacherec` file logs through.
- `videoPtsStartValueUpper` / `audioPtsStartValueUpper` are logged as single bytes while the matching `…Lower` fields are
  32-bit. Either the "Upper" fields really are 8-bit flags in this struct or the dump truncates a 64-bit value; the
  disassembly alone cannot choose.
- The record's words 0 and 2..7 of the 32-byte param block, and record offsets `0x14..0x1e`, `0x21..0x27`, `0x31..0x33`
  and `0x45..0x53`, `0x56`, `0x58`, `0x5a..0x5b`, `0x5d..0x63` (the logged tail bytes are `0x54`, `0x55`, `0x57`, `0x59`,
  `0x5c`), are not logged by this band, so their meaning stays out of scope.
- **Stale neighbour claims (not re-claimed here).** `docs/avcam-map/s9r-tag-contracts.jsonl` (E7033, derived from the
  older `90d515cf` image) carries THM sites `0x6369c828` (declared function `0x6369c7e2`) and `0x6369cd28` (declared
  `0x6369cce0`), and CUT sites `0x6369c8f2`/`0x6369c8f4` (declared `0x6369c8b2`), all inside this body's extent on
  `dd8f8d0c`. On this image `0x6369c828` is inside the 4-B `beq.w` at `0x6369c826`, `0x6369cd28` is the pool word
  `0x82f855` and `0x6369c7e2`/`0x6369cce0` are not instruction boundaries; the prologue at `0x6369c7e0` and the next
  index row `0x6369cd64` settle the extent. Those rows belong to their own slice and are left untouched.
- Nothing here is `DECOMPILED` or `SPEC_READY`: the band is `LOCATED` to its host function and the struct offsets are
  `derived`, not proven against a header.

## 10. Artifact list

| File | Rows | Meaning |
| --- | --- | --- |
| `docs/avcam-map/statecache-nl-b-site-ledger.jsonl` | 24 | one row per site: pair re-derivation, `r0..r3` last writers, all seven stack words, gate, sink chain, terminal |
| `docs/avcam-map/statecache-nl-b-params.jsonl` | 46 | 23 fields × 2 specifiers (`%x` → `[sp+0x14]`, `%u` → `[sp+0x18]`) with block base, offset, width, provenance |
| `docs/avcam-map/statecache-nl-b-consumers.jsonl` | 1 | the host function: identity, role, inputs, outputs, calls, return, sink, 24 sites |

Reproduce with, from the main checkout:

```
python3 loop/tools/avdis.py func 0x6369c7e0
python3 loop/tools/avdis.py range 0x63d6c784 0x63d6c7ac
python3 loop/tools/avdis.py range 0x639e2b60 0x639e2c88
python3 loop/tools/avdis.py range 0x639e2b10 0x639e2b5a
```

and the pair index query `target between 0x63ecc089 and 0x63ecc527`.
