# E4032 — S2D: the newline-terminated IMOLA handler log bands (`ENCHANDLER`, `DECHANDLER`) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), item `ENCHANDLER` (tag exists, 4 non-LF strings, note appended)
  and the `[DECHANDLER]` band (which is **not** a shard item and not a map-DB tag at all: every one of its 63 formats
  ends in `0x0a` and the extractor never indexed it). The shard JSON carries only the `ENCHANDLER` note; the
  `DECHANDLER` band lives in the ledgers and this record. The six ledgers below are new files.
- **Artifacts (new):**
  - `docs/avcam-map/enchandler-nl-site-ledger.jsonl` — 235 rows, one per `LDR`+`ADD` pc pair of the ENC band.
  - `docs/avcam-map/enchandler-nl-consumers.jsonl` — 2 rows, one contract per function.
  - `docs/avcam-map/enchandler-nl-params.jsonl` — 234 rows naming the encoder start parameter blocks.
  - `docs/avcam-map/dechandler-nl-site-ledger.jsonl` — 63 rows, one per `LDR`+`ADD` pc pair of the DEC band.
  - `docs/avcam-map/dechandler-nl-consumers.jsonl` — 5 rows, one contract per function.
  - `docs/avcam-map/dechandler-nl-params.jsonl` — 51 rows naming the decoder stop/start/parse parameter blocks.
- **Same shape as:** `docs/avcam-map/cdiag-untagged-site-ledger.jsonl` (site rows) and
  `docs/avcam-map/cdiag-untagged-consumers.jsonl` (contracts), i.e. the untagged-band ledgers of E4031. Because
  `docs/avcam-map/README.md` must stay untouched, these files are described here only.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` (VA − base = file offset) |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 rows) |

## 2. Scope: the newline-terminated bands and why they are invisible to the tools

`tools/research/avcam_image.py extract_strings` accepts bytes `0x20..0x7e` only (`if len(run) >= MIN_STRING and all(0x20 <= b < 0x7F for b in run)`,
line 385). Any format string that ends in `0x0a` therefore fails the run and gets no `string` row. Both bands are of
that class: none of the 298 strings has a `string` row, and none matches any row by text either (`0 of 298`, checked
against every `string.text` of the map DB). `avcam.py dossier`, `avdis.py tag` and `string_ref` cannot see them; the
bands were enumerated from the image bytes and the PIC pair index, then every site was re-derived independently.

Whole-image census of the defect class (this record's measurement, from the same pair index):

| Measure | Value |
| --- | --- |
| `LDR`+`ADD pc` pairs in the index | 109,599 |
| pairs whose target text is printable (`0x09`/`0x0a`/`0x20..0x7e`), ≥ 4 bytes and ends `0x0a` | 6,147 sites |
| distinct such formats | 3,488 |
| distinct leading tokens (`[TAG]`, `NAME:`, `NAME`) | 361 |
| of those sites, cited in no `docs/avcam-map/*.json*` artifact before this record | 5,280 |

Largest bands by site count (`texts` / `sites`): `SDF` 311/1261, `ADF` 997/1132, `RC` 59/429, `jpg` 4/320, `VDF-ABT`
2/282, `ENCHANDLER` 181/235, `IMLENCSTAT` 160/190, `IMLDECSTAT` 156/177, `STATECACHE` 116/119, `CDIAG` 37/51,
`DECHANDLER` 63/63. This record closes the two IMOLA handler bands (`ENCHANDLER` 235 sites, `DECHANDLER` 63 sites,
298 sites / 244 formats in all) and leaves `SDF`, `ADF`, `jpg`, `VDF-ABT`, `STATECACHE`, `IMLENCSTAT` and `IMLDECSTAT`
as the next slices.

`[DECHANDLER]` census (re-derived, not copied):

- `63` raw occurrences of `[DECHANDLER]` in the whole image, `63` distinct texts, `0` not newline-terminated,
  `0` duplicated at a second VA, `0` without a pair-index row. So the band is closed: 63 texts = 63 sites.
- Five indexed functions: `0x639c1b30` (404 B, 5 sites), `0x639c1d8c` (2048 B, 43), `0x639c258c` (620 B, 13),
  `0x639c38dc` (752 B, 1), `0x639c4434` (index row 578 B, true body 572 B, 1). Nothing else in the image.
- Transfer: all 63 sites end in `bl 0x63d6c784`, the real log wrapper (it forwards the caller's `sp+0x0..0x10` and a
  pointer to `sp+0x14` to `0x639e2b60`), not the `0x63c26e94` discard stub. So this band is live, unlike most of the
  untagged `[ERROR]`/`[SDF]`/`[CDIAG]` bands.

`[ENCHANDLER]` census (re-derived, not copied):

- `239` `LDR`+`ADD pc` pairs in the whole image resolve a text starting `[ENCHANDLER]`; `235` of them end `0x0a` and
  are the band (`181` distinct formats), the other four are the NUL-terminated `ImolaEncStop` strings of the function
  at `0x639c4690` (`ldr 0x639c46b2/0x639c46d8/0x639c4700/0x639c4728`), which are outside this slice. No LF
  `[ENCHANDLER]` pair exists outside the two functions below.
- Two indexed functions: `0x639c5cb4` (9936 B, 201 sites) and `0x639c8384` (4712 B, 34 sites).
- Transfer: all 235 sites end in `bl 0x63d6c784` (same live wrapper), not the `0x63c26e94` discard stub.


Bands used in the ledger (`band` key): `dec-stop` 4, `error` 1, `dec-start` 44, `dec-parse` 14.

## 3. Method

1. Decoded every pair-index row myself (capstone, Thumb, 4-byte window at `ldr_va` and at `add_va`), recomputed
   `pool = ((ldr+4) & ~3) + imm`, read the pool word, recomputed `target = word + add + 4`, and read the bytes at
   `target`. Filter: starts with `[DECHANDLER]` (63 hits) or `[ENCHANDLER]` + ends `0x0a` (235 hits), **0**
   disagreement with the index on `ldr_va`/`add_va`/`pool_va`/`word`/`target` (no false pair rows, no missing ones).
2. Read all seven bodies in full from the disassembly (`avdis.insns`), not from the C export, and recorded for every
   site the transfer, the last writer of `r0..r3`, the six words of the log frame (`sp+0x0..0x14`), the gate and the
   value chain.
3. Re-derived the parameter blocks from the `memcpy` calls in the dumps (`0x63d6c8e6` is a thunk to `0x63dba238`):
   `0x80` B at `sp+0x18` and `0x40` B at `sp+0x98` in `0x639c1d8c`, `0x40` B at `sp+0x20` in `0x639c258c`; for the
   encoder band the four block copies through `0x639c979c` and the 34-change chain of `0x639c8384`.
4. Checked the callers and the class identity from the image's own tables (RTTI name pointers, vtables).

## 4. Findings: `[DECHANDLER]`

### 4.1 `ImolaDecStop` `0x639c1b30` (5 sites)

Guard (`0x63d6c9d8` acquire on `&handler+4`, `0x63d6c9b2` release) then the banner, `ChannelID` (byte at
`handler+8`), `SeqID` (byte at request `+0`) and `request_forced_stop` (byte at request `+1`), all at source lines
`0x108..0x10b`. Then: forced → set `[handler+0x1cc0+0x34] = 1`; else queue test `0x63d6001a` on
`[handler+0x1cc0+0x38]`, `IMOLA CMD QUEUE FULL` and `0x10000000` when full; otherwise `0x639e2058(channel, seq,
forced)` and, if that returns `0x10002001` after a forced stop, the `Ignore Forced Stop STATE ERROR` line
(`0x639c1c66`, the only `error` row) and `rc = 0`.

### 4.2 `ImolaDecStart` `0x639c4434` (banner) + its dump `0x639c1d8c` (43 sites)

The API function takes the start request at `r1`: `u8 seq +0`, `u8 total_chip_num +1`, a `0x80`-byte parameter block
at `+4` and a `0x40`-byte block at `+0x84`. It copies both into OPA descriptors (`0x639c979c` = alloc+copy, `0x40`/`0x80`
bytes), registers them in the maps at `handler+0x48` and `handler+0x90` (`0x63d600b0` + `0x63d6061e`), stores
`ScanMode` (`+4`) and `CodecType` (`+0x88`) into `handler+0x1cc0+0x28/+0x29`, the `+0x2c/+0x30` slots, clears the pending-forced-stop byte `+0x34` (`strb.w r3,[r6,#0x34]` at `0x639c44b2`, `r3 = 0`
from `0x639c44ae`, `r6 = r4+0x1cc0`), logs the banner
at line `0x6f`, calls the dump and then `0x639e1e70(channel, seq, 0, forced, block1, block2)`.
Return: the driver rc, or `0x10000000` on any of the six error paths.

The dump `0x639c1d8c` logs 4 arguments and then the whole parameter set: 30 fields of block 1 (`ScanMode` `+0x00` …
`OutputFormat` `+0x49`) and 9 fields of block 2 (`DecodeMode` `+0x00` … `EsFormat` `+0x0a`), source lines
`0x441..0x470`. It has **no conditional branch at all**, so all 43 sites are unconditional.

### 4.3 `ImolaDecParse` `0x639c38dc` (banner) + its dump `0x639c258c` (13 sites)

The API function allocates four OPA objects (the first filled with a copy of the `0x40`-byte parse block at
`request+4`), inserts them into the maps at `handler+0xd8/0x120/0x168/0x1b0`, rewrites `request+4` and `request+0xc`
with `0x63c11654(ptr, 0x10, 1)`, logs the banner at line `0x1ad`, calls the dump and then `0x639e21d0`.
The dump logs 9 fields of that `0x40`-byte block (`EsAddr +0x00` … `FieldPairFlag +0x20`) plus three further buffer
addresses passed as stack arguments (`DecSyntaxAddr`, `DetectImolaSeiAddr`, `DecUserDataAddr`); it also has no
conditional branch.

### 4.4 Parameter table

51 rows: 30 start block 1 + 9 start block 2 + 9 parse block + 2 stop request (`SeqID +0`, `request_forced_stop +1`)
= 50 request-structure fields, plus one row flagged `in_request_struct: false` for `ChannelID` of the stop path,
which reads `handler+0x08` and not the request. Every row carries `format_va`, `site_ldr_va`, the operand register,
the full instruction chain (load → store → frame copy → `memcpy` writer), the base, `struct_offset`, width and sign.
Eight further band formats log values that are **not** structure fields and are therefore not in the table (nine
value slots, because `ChannelID:%d SeqID:%d` carries two): the four
start-dump header arguments (`ChannelID`, `SeqID`, `CurrentChipID` = constant 0, `TotalChipNum`), the
`ChannelID:%d SeqID:%d` pair of the parse dump, and its three stack-argument addresses.

## 5. Findings: `[ENCHANDLER]`

### 5.1 The request dump `0x639c5cb4` (201 sites)

`0x639c5cb4` (9936 B) receives the channel object in `r0` and the `IMOLA_ENC_START_PARAM` in `r1` (built by
`create_imola_enc_start_param 0x639d6c98`; the sole caller is `bl 0x639de820` in `0x639de3d4`,
`enc/imola_enc_state.cpp`, the `action_start_command` banner `0x63f5ef11`). It OPA-copies four blocks with
`0x639c979c`: `msg+0x08` (0x80 B, call `0x639c5d0c`), `msg+0x88` (0x1c0 B, `0x639c5d94`), `msg+0x248` (0x40 B,
`0x639c5e08`) and `msg+0x288` (0x300 B, `0x639c5e7e`). After the queue-full check `0x639c5cd4` and four copy checks
(`0x639c5d12`, `0x639c5d9a`, `0x639c5e0e`, `0x639c5e84`) the dump is gated once by `0x639c5ec6 bne 0x639c5f34` on the
u8 at `[sp+0x28]` (the `+8` byte of the block-4 copy). It then switches on the CodecType byte:
`0x639c6672 ldrb.w r8,[r5]` with `r5` = block 2, i.e. `message+0x88`; arm 1 `0x639c667e`, arm 2 `0x639c6e4a`, arm 0
`0x639c75b0` (`bne.w` at `0x639c667a` / `0x639c6e46` / `0x639c75ac`), a common tail `0x639c7a32` and a final block
`0x639c82a0`. It finally calls the real start routine `0x639e1990` at `0x639c836a` with `r0 = u8 [arg0+8]`,
`r1 = u8 [msg+0]`, `r2 = 0`, `r3 = u8 [msg+1]`, `stack[0..2] = u8 [msg+2..4]` and the four block handles
(`0x639c833c..0x639c8366`).

Stores outside its frame: the block-4 copy status `fp` to `[arg0+0x4bac]` (`str.w fp,[r7,#0xac]` at `0x639c5f3a`,
`r7 = arg0+0x4b00`), and the u8 at `[msg+0x8a]` to `arg0+0xa8` (`0x639c5f3e`). Measured oddities: `chip_id` prints
`fp`, and the dump is only reached when the block-4 copy returned 0 (`0x639c5e84 cbz`), so `chip_id` is 0 on every
path that reaches the dump; `m_ch_id` prints `u8 [arg0+8]`, the same byte that fills the log-header word `[sp,#0x04]`
(sign-extended at `0x639c5f82`, which is why the ledger's `struct_offset` is null for that row); `TimeOffsetLen`
`0x639c6e32`, `DpbLen_1` `0x639c74b8` and `PictureCodingExtSetting` `0x639c7a1c` share the emit tail
`0x639c7a26..0x639c7a2e`. Emit arithmetic: this function has 199 distinct site emits (three rows share the emit at
`0x639c7a2e`) plus the non-band `Copy OPA Error` emit at `0x639c5d38`, i.e. the 200 `bl 0x63d6c784` of the index; the
210 calls to the getter `0x639e2ac4` are header setup, not emitter calls.

### 5.2 The change handler `0x639c8384` (34 sites)

Called twice from `encode_picture_loop 0x639dfb7c` (`0x639e0078`, `0x639e0456`) with a 0x20c-byte decoded change
block built by `0x63d68338` / `0x63d682f4`. For 34 fields it compares the requested value with the live value at
`arg0+0x4d00` and logs `<Name> :new <- old (pic_id: N)` only when they differ (`cmp`/`beq` per site, so the chain is
reached in order), then `memcpy`s the block to `arg0+0x4bc8` (`0x639c9452`) and calls `0x639c475c` when `0x639e1ae8`
returns non-zero. Queue-full and copy errors return `0x10000000` (`0x639c840a`).

### 5.3 Parameter table

234 rows, one per `[ENCHANDLER]` format that carries a specifier (235 sites minus the `ImolaEncStart` banner), 180
distinct formats. `struct_offset` = block base (`0x08`, `0x88`, `0x248`, `0x288`) + load offset for the request dump,
direct `r4` offset for the change handler; `null` exactly for `m_ch_id` (value is `arg0+8`, the channel object) and
`chip_id` (value is the block-4 copy status). Every chain is complete, so every row is `confidence: derived`.

### 5.4 The sink chain (both bands)

`bl 0x63d6c784` is not the discard stub `0x63c26e94`: it is a 40 B shim (`0x63d6c784..0x63d6c7aa`) that moves the
five caller stack words into its own frame, sets the vararg pointer to caller `sp+0x14` and calls `0x639e2b60`
(`0x63d6c7a4`). The index row is 50 B because `0x63d6c7ac` is a separate 10 B setter of `logger+0x1908`
(`add.w r0,r0,#0x1900; strb r1,[r0,#8]`). `0x639e2b60` drops the record at `0x639e2c80` when `logger+0x1908` is
non-zero (`cmp`/`bne` `0x639e2b7c`/`0x639e2b7e`) or when either per-category enable byte of category `0x68` is zero
(`logger+0x1b44 = (0x68+0x300)*8+4` and `logger+0x1bac = (0x68+0x30d)*8+4`, `beq` at `0x639e2b8c` / `0x639e2b9c`);
otherwise it copies the header block and calls `0x639e2b10`, which prefixes `'[file:%s][L:%d]'` (`0x63f606a1` via
`0x63ac97a4` at `0x639e2b3a`), formats with vsnprintf `0x63ace2fc` (`0x639e2b52`) into a 0x200-byte buffer and queues
the record through `0x639e2854`. So the band is live and can be recovered at runtime through the logger object.

## 6. Class identity

`common/imola_common_api_dec_handler.cpp` is the file-string argument of every log block in all five functions.
The image also carries the RTTI name `N5imola28imola_common_api_dec_handlerE` at `0x63f69722`
(`imola::imola_common_api_dec_handler`), whose type_info `0x6456fbfc` heads the vtable at `0x6451c478`
(`offset-to-top 0`, then the four virtuals `0x639c1b10`, `0x63d60000`, `0x63d6004c`, `0x639c95ec`). None of the five
band functions is one of them, so the class attribution is file-string + RTTI-name level and is stated as such.
The `[IMLDECSTAT]` callers live in `dec/imola_dec_state.cpp` (`0x639d0ba2` line `0xba9` "call dec_stop",
`0x639d1c1c` line `0xc54` "call dec_start", `0x639d2dc8` "dec_param.EsSize").

The encoder band is the mirror image: `common/imola_common_api_enc_handler.cpp` (`0x63f56cce`) is the file-string
argument of every one of its records, the class RTTI name is `N5imola28imola_common_api_enc_handlerE` (`0x63f69749`,
`imola::imola_common_api_enc_handler`), and none of the two band functions is a virtual of that class's vtable either
(the first virtual, `0x639c4671`, is the routine the `0x639c4434` index row overruns). So both bands are attributed at
file-string + RTTI-name level, never at method-name level.

## 7. Corrections found

1. **Index row extent.** `function 0x639c4434, 578 B` is 6 B too long: body`+`own pool end at `0x639c4670`, and
   `0x639c4670..0x639c4675` (`ldr r3,[pc,#0x14]` at `0x639c4670`, `ldr r2,[pc,#0x18]` at `0x639c4672`,
   `add r3,pc` at `0x639c4674`) are the three instructions of the next routine. That routine is the first virtual of `imola::imola_common_api_enc_handler`
   (vtable slot `0x6451c498` = `0x639c4671`), and the index also splits it, giving it only `0x639c4676..0x639c4690`.
   True extent of `0x639c4434`: 572 B. The other four rows are exact (body + landing pad/nop + own pool, no foreign
   code); the pool words are misdecoded as instructions by a linear sweep, which is what the row sizes hide.
2. **Pair index.** No false rows and no missing rows for this band: the 63 rows reproduce from the image bytes exactly.
3. **`0x63d6c8e6` is not a memcpy body** but a one-instruction thunk (`b.w 0x63dba238`); the copies in the dumps are
   thunk calls.
4. The `CurrentChipID` logged by the start dump is a constant `0` supplied by `ImolaDecStart` (`0x639c45fe movs r3,#0`),
   not an object field — worth knowing before someone models it as a chip id.
5. **The log wrapper's shape.** `0x63d6c784` is 40 B (`0x63d6c784..0x63d6c7aa pop`); the index row's 50 B includes
   the separate 10 B setter `0x63d6c7ac` of `logger+0x1908`.
6. **The log gate polarity.** The suppression byte `logger+0x1908` drops the record when it is **non-zero**
   (`cmp`/`bne` `0x639e2b7c`/`0x639e2b7e`), and the second per-category enable byte of category `0x68` is
   `logger+0x1bac`, not `0x1b8c`. The `[file:%s][L:%d]` + vsnprintf job belongs to `0x639e2b10`, called from
   `0x639e2b60` at `0x639e2bce`; `0x639e2b60` only gates, copies the header and queues.
7. **Block-4 status store.** The encoder dump stores `fp` to `arg0+0x4bac` (`str.w fp,[r7,#0xac]` at `0x639c5f3a`,
   `r7 = arg0+0x4b00`), not to a `0x4b00+0xbc+0xac` sum.
8. **Emit arithmetic.** `0x639c5cb4` has 199 distinct site emits (three rows share `0x639c7a2e`) plus the non-band
   `Copy OPA Error` emit at `0x639c5d38` = the 200 `bl 0x63d6c784`; the 210 calls to `0x639e2ac4` are header setup,
   not a "10 sites reuse the tail" gap.
9. **Line-number placement.** For the site at `0x639c6c14` the `__LINE__` immediate is stored at `0x639c6ae6`
   (`movs r3,#0xcd` at `0x639c6ae4`, `b 0x639c6c14` at `0x639c6ae8`); `0x639c6c14` is the branch target, not the store.
10. **The four NUL `ImolaEncStop` strings** of the tag belong to `0x639c4690` on this image
    (`ldr 0x639c46b2/0x639c46d8/0x639c4700/0x639c4728` -> `0x63f56cf6`/`…d0f`/`…d2f`/`…d4f`), not to the `0x639b58fc`
    of the older E2716 note, whose addresses are `90d515cf` build addresses.

## 8. Unresolved

- The method names of `0x639c5cb4` and `0x639c8384`: the image carries the class RTTI name
  `N5imola28imola_common_api_enc_handlerE` (`0x63f69749`) and the source-file word
  `common/imola_common_api_enc_handler.cpp` (`0x63f56cce`) but no method-name string; the ledger names the operation
  from the first log line (`ImolaEncStart`) and states the rest as unnamed.
- The caller of `0x639de3d4` (`action_start_command`): `call_edge` has no edge into it.
- The semantics of `0x639e1990` (encoder start) and `0x639e1ae8` (the change handler's acceptor), and the meaning of
  the request blocks beyond the field offsets named by the log labels.
- How the three `[IMLDECSTAT]` handlers are entered. `0x639d0ba2` and `0x639d1c1c` have no BL caller, no absolute
  pointer word in the image and `rea xrefs` returns `[]` (`ev_92723883a3463b064cbbd7da965665419b1deb019e905269a3e9d24f9a72e33e`,
  `ev_6ec282aa009ddb756092ec65d60622861b3b87f94217b40e6aec46e74754507c`). `0x639d2dc8` is only tail-called by the
  6-byte thunk `0x63d64cb2` (`ldr r0,[r0]; b.w 0x639d2dc8`, `ev_b103342d5d042fc9d87c79a6da34d3fefa244775bb667f136a3e53fee5186245`),
  which is the body of the 4-byte veneer `0x63d65a1c` (`b.w 0x63d64cb2`,
  `ev_6ec305b8f2478250d0c134e85b9b4b3322477d35f240a1a6350a47765224a2de`); the veneer sits in a run of one-instruction
  `B.W` entries, i.e. it is reached by index, not by pointer. Entry is therefore unresolved.
- `0x63c11654`, which rewrites the two parse pointers, switches on its size argument (`0x10/0x11/0x12`) and a mode
  (`1/2/3`); only the write-back is established, its semantics are not.
- `0x63d6c9d8`/`0x63d6c9b2` are described as a scoped guard acquire/release on `&handler+4`. They may be a mutex,
  but no lock primitive was read, so the ledger keeps the neutral wording.
- The stop/start request structures are named only by the log field labels. The image does hold mangled event-payload
  names for the DEC state machine (`…resource_video_dec_stop_param_t` `0x63f6a00e`, `…_start_param_t` `0x63f69f00`,
  `…decode_augi_param_t` `0x63f69f84`, and `N5imola15imola_dec_paramE` `0x63f6a6da` = `imola::imola_dec_param`), but no
  reference ties them to these two request structures, so no type name is claimed in the ledgers.

## 9. Verification

- 63 rows, sorted by `ldr_va`, 63 distinct `ldr_va`, `add_va` and `string_va`; every `text` starts `[DECHANDLER]` and
  ends `0x0a`; every `transfer_target` = `0x63d6c784`; `fn_size` distribution `2048×43, 620×13, 404×5, 752×1, 572×1`
  (the `0x639c4434` row carries the corrected 572, not the index row's 578).
- 235 ENC rows, sorted by `ldr_va`, 235 distinct `ldr_va` and `string_va`, 181 distinct texts; every `text` starts
  `[ENCHANDLER]` and ends `0x0a`; every `transfer_target` = `0x63d6c784`; `fn_size` distribution `9936×201, 4712×34`;
  bands `enc-start` 44, `enc-start-codec1` 42, `enc-start-codec2` 41, `enc-start-codec0` 27, `enc-start-tail` 47,
  `enc-params` 34. The six band counts sum to 235.
- Every `params` row points at a ledger site and its `format_va` equals that site's `string_va` (ENC 234 rows / 180
  formats, DEC 51 rows).
- `python3 loop/tools/avcam.py verify` — 0 FAIL / 0 WARN on the 12-file change (one shard entry changed, no state
  change). `python3 loop/tools/avcam.py checks` — 4/4 (dashboard, status svg, svg test, ci). `tests.test_avcam_s2d_iml_handler_nl_bands`
  7/7. `python3 -m tools.research.knowledge_map check` — clean with the new record registered in
  `docs/map/sources/qemu-a6400.toml`.
