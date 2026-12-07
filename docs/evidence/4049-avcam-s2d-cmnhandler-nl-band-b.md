# E4049 — S2D: the newline-terminated `[CMNHANDLER]` band b (`ImolaCreateCh`) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), band b of the `[CMNHANDLER]` newline band. This is **not**
  a shard item and not a map-DB tag: every format ends in `0x0a`, which
  `tools/research/avcam_image.py extract_strings` rejects (`0x20..0x7e` only), so there is no `string`,
  `string_tag` or `string_ref` row for any of these 25 texts (checked: `string` 0 rows at `0x63f558d8`
  and `string.text LIKE '[CMNHANDLER]%'` 0 rows). The band is attributed to shard `S2D` here; the shard
  JSON and `docs/avcam-map/README.md` are untouched.
- **Artifacts (new):**
  - `docs/avcam-map/cmnhandler-nl-b-site-ledger.jsonl` — 25 rows, one per PIC pair of the band.
  - `docs/avcam-map/cmnhandler-nl-b-consumers.jsonl` — 1 contract row for `0x639c1400`.
  - `tests/test_avcam_s2d_cmnhandler_nl_band_b.py` — CI guard on the committed artifacts (no image access).
- **Same shape as:** `docs/avcam-map/dechandler-nl-site-ledger.jsonl` (arguments/gates/reachability) with the
  `sink`/`sink_chain`/`terminal_va` keys used by the other untagged-band ledgers; the contract row follows
  `docs/avcam-map/dechandler-nl-consumers.jsonl`.

## 1. Inputs and identities

| Input | Value |
| --- | --- |
| Image | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| ORIL base | `0x635c6000` |
| Pair index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite`, table `pair(ldr_va, add_va, pool_va, word, target)` |
| Function table | `loop/scratch/avcam-map/avcam_map.sqlite`, table `function` (extent cross-check) |
| Disassembly | `python3 loop/tools/avdis.py func 0x639c1400` and `avdis.insns(0x639c1400, 0x639c17da)`; all 25 sites' argument blocks read in the disassembly; sink chain `range 0x63d6c784 0x63d6c7b0`, `func 0x639e2b60`, terminal `range 0x639e2b10 0x639e2b60`, stub `0x63c26e94` |
| REA | `rea xrefs … 0x639c1400` → `ev_ece653b8ec2c16d1c99b78ac617cd2d82c1df5bed4176e31671a70488803694a` (only `0x639cd798`); `rea decompile … 0x639e13ac` → `ev_ba4a89537beee1b6471478eff2618fc5b609af768fad3f6007fe72b154a69f46`; `rea decompile … 0x63ac7970` → `ev_22735589218aeb6fd2002e240c22869b7e2d1d00adcdd7db8d224c2a7bd50b11` (memcpy) |
| Identity | Source-file word `0x63f5559d` = `common/imola_common_api_common_handler.cpp`, loaded at `0x639c1410`, added at `0x639c1420` and passed as `[sp,#8]` at all 25 calls; banner `0x63f558d8` = `[CMNHANDLER]ImolaCreateCh`. No method-name string. |
| Caller | `0x639cd520` (`common/imola_common_state.cpp`), `bl` at `0x639cd798`; `call_edge` has no other caller, and `rea xrefs` agrees. |

## 2. Scope and census (re-derived, not copied)

- **26** `pair` rows have `ldr_va` inside the indexed body `0x639c1400..0x639c1843`. Recomputing each pair
  from the raw bytes (`pool = align4(ldr+4) + imm8*4`, `word = [pool]`, `target = word + add + 4`) gives
  **0 disagreements** on `ldr_va`, `add_va`, `pool_va`, `word` and `target`.
- Of those 26, **25** resolve to a text that starts `[CMNHANDLER]` and ends `0x0a`; **25 distinct site
  addresses, 25 distinct `add_va`, 25 distinct text VAs, 25 distinct texts**. Site range
  `0x639c1446..0x639c17c0`, text range `0x63f558d8..0x63f55c18`. The remaining pair is the NUL-terminated
  source-file word `0x63f5559d` at `0x639c1410` and is not a band site.
- Whole-image census (re-scanned over the raw image, not copied from an index): **59** byte strings start
  `[CMNHANDLER]`, all 59 distinct, all 59 **LF-terminated** (VAs `0x63f555c8..0x63f55f0a`, zero
  NUL-terminated ones). **57** of the 59 have a PIC `ldr`+`add` pair: **25** are this function, **32** are
  outside it (`ldr` at `0x639c103a..0x639c1af2`, hosted by the functions at `0x639c1024` (7), `0x639c1180`
  (14), `0x639c1844` (2), `0x639c18ac` (1), `0x639c18e8` (7) and `0x639c1ad4` (1)). Two LF texts have no
  pair and no pointer word at all: `0x63f55c86`
  `[CMNHANDLER]ImolaEchoBack` and `0x63f55ca1` `[CMNHANDLER]send_other_data_adr:0x%X`. Those 32 pair sites
  and the two pair-less strings stay `UNMAPPED` here (orphan/served elsewhere, not this band).
- Extent: index row `0x639c1400`, size `1092` → end `0x639c1844`. Real code ends at `0x639c17d8`
  (`pop.w {r4,r5,r6,r7,r8,sb,sl,fp,pc}`), literals occupy `0x639c17dc..0x639c1843`, and the next indexed
  prologue is `0x639c1844`. **No extent correction is needed.**

## 3. Bands and per-site table

| Band | Sites | Meaning |
| --- | --- | --- |
| `cmn-create` | 1 | `0x61` banner `ImolaCreateCh` |
| `cmn-mode` | 1 | `0x62` mode, printed from the incoming `r2`, not from the block |
| `cmn-params-fields` | 14 | `0x63..0x70` scalar fields of the create-channel block at `r1+0x00..+0x10` |
| `cmn-params-buffers` | 8 | `0x71..0x78` four pointer/size pairs at `r1+0x14..+0x30` |
| `cmn-error` | 1 | `0x81`, gated on `0x639e13ac` returning `0xff` |

The parameter block printed is the **ImolaCreateCh create-channel request at `r1`**, 0x34 bytes:
`es_free_alloc +0x00`, `Hsize +0x02`, `Vsize +0x04`, `BitDepth +0x06`, `ChromaFormat +0x07`,
`CodecType +0x08`, `PredMode +0x09`, `EbcModeLD +0x0a`, `EbcModeCD +0x0b`, `dpb_size +0x0c`,
`ScanMode +0x0d`, `EnableRoi +0x0e`, `EnableLongterm +0x0f`, `FrmBufMemMode +0x10`,
`FrmBuf adrs/size +0x14/+0x18`, `MultiBuf adrs/size +0x1c/+0x20`, `EsBuf adrs/size +0x24/+0x28`,
`RoiMapBuf adrs/size +0x2c/+0x30`.

| ldr | add | text VA | field | `__LINE__` | value source | transfer | band |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0x639c1446 | 0x639c144e | 0x63f558d8 | ImolaCreateCh | 0x61 | none (no conversion) | 0x639c1456 | cmn-create |
| 0x639c1464 | 0x639c146c | 0x63f558f3 | mode | 0x62 | incoming r2 (mode) | 0x639c1478 | cmn-mode |
| 0x639c1486 | 0x639c1490 | 0x63f55916 | es_free_alloc | 0x63 | ldrb r5+0x00 | 0x639c149a | cmn-params-fields |
| 0x639c14a8 | 0x639c14b2 | 0x63f55939 | Hsize | 0x64 | ldrh r5+0x2 | 0x639c14bc | cmn-params-fields |
| 0x639c14ca | 0x639c14d4 | 0x63f5595c | Vsize | 0x65 | ldrh r5+0x4 | 0x639c14de | cmn-params-fields |
| 0x639c14ec | 0x639c14f6 | 0x63f5597f | BitDepth | 0x66 | ldrb r5+0x6 | 0x639c1500 | cmn-params-fields |
| 0x639c150e | 0x639c1518 | 0x63f559a2 | ChromaFormat | 0x67 | ldrb r5+0x7 | 0x639c1522 | cmn-params-fields |
| 0x639c152a | 0x639c1534 | 0x63f559c5 | CodecType | 0x68 | ldrb r5+0x8 | 0x639c1544 | cmn-params-fields |
| 0x639c1552 | 0x639c155c | 0x63f559e8 | PredMode | 0x69 | ldrb r5+0x9 | 0x639c1566 | cmn-params-fields |
| 0x639c1574 | 0x639c157e | 0x63f55a0b | EbcModeLD | 0x6a | ldrb r5+0xa | 0x639c1588 | cmn-params-fields |
| 0x639c1596 | 0x639c15a0 | 0x63f55a2e | EbcModeCD | 0x6b | ldrb r5+0xb | 0x639c15aa | cmn-params-fields |
| 0x639c15b8 | 0x639c15c2 | 0x63f55a51 | dpb_size | 0x6c | ldrb r5+0xc | 0x639c15cc | cmn-params-fields |
| 0x639c15da | 0x639c15e4 | 0x63f55a74 | ScanMode | 0x6d | ldrb r5+0xd | 0x639c15ee | cmn-params-fields |
| 0x639c15fc | 0x639c1606 | 0x63f55a97 | EnableRoi | 0x6e | ldrb r5+0xe | 0x639c1610 | cmn-params-fields |
| 0x639c161e | 0x639c1628 | 0x63f55aba | EnableLongterm | 0x6f | ldrb r5+0xf | 0x639c1632 | cmn-params-fields |
| 0x639c1640 | 0x639c164a | 0x63f55add | FrmBufMemMode | 0x70 | ldrb r5+0x10 | 0x639c1654 | cmn-params-fields |
| 0x639c1662 | 0x639c166c | 0x63f55b00 | FrmBuf adrs | 0x71 | ldr r5+0x14 | 0x639c1676 | cmn-params-buffers |
| 0x639c1684 | 0x639c168e | 0x63f55b23 | FrmBuf size | 0x72 | ldr r5+0x18 | 0x639c1698 | cmn-params-buffers |
| 0x639c16a6 | 0x639c16b0 | 0x63f55b46 | MultiBuf adrs | 0x73 | ldr r5+0x1c | 0x639c16ba | cmn-params-buffers |
| 0x639c16c8 | 0x639c16d2 | 0x63f55b69 | MultiBuf size | 0x74 | ldr r5+0x20 | 0x639c16dc | cmn-params-buffers |
| 0x639c16ea | 0x639c16f4 | 0x63f55b8c | EsBuf adrs | 0x75 | ldr r5+0x24 | 0x639c16fe | cmn-params-buffers |
| 0x639c170c | 0x639c1716 | 0x63f55baf | EsBuf size | 0x76 | ldr r5+0x28 | 0x639c1720 | cmn-params-buffers |
| 0x639c172e | 0x639c1738 | 0x63f55bd2 | RoiMapBuf adrs | 0x77 | ldr r5+0x2c | 0x639c1742 | cmn-params-buffers |
| 0x639c1750 | 0x639c175a | 0x63f55bf5 | RoiMapBuf size | 0x78 | ldr r5+0x30 | 0x639c1764 | cmn-params-buffers |
| 0x639c17c0 | 0x639c17c8 | 0x63f55c18 | ImolaCreateCh Error | 0x81 | none (no conversion) | 0x639c17d0 | cmn-error |

## 4. Transfer and sink

| Sites | Transfer | Target | Sink | Terminal | Gate |
| --- | --- | --- | --- | --- | --- |
| 24 (banner + 23 fields) | `bl` | `0x63d6c784` | logger | `0x639e2b10` | none: straight-line from `0x639c1400` to `0x639c1764` |
| 1 (`ImolaCreateCh Error`) | `bl` | `0x63d6c784` | logger | `0x639e2b10` | `0x639c17b0 cmp r0,#0xff` / `0x639c17b4 bne 0x639c17d4` |

`0x63d6c784` is the live wrapper: `push {r4,r5,r6,lr}`, `sub sp,#0x20`, copies the caller's `sp+0x0..0x10`
and stores the address of `sp+0x14` at `[sp,#0x1c]`, then `bl 0x639e2b60` at `0x63d6c7a4`. The wrapper is **not**
the end of the trace: `0x639e2b60` gates on the logger bytes and calls the terminal routine `0x639e2b10` at
`0x639e2bce` (and again at `0x639e2c26` on its other path). `0x639e2b10` is 80 B (`0x639e2b10..0x639e2b60`): it
prefixes `'[file:%s][L:%d]'` (`0x63f606a1` via `0x63ac97a4` at `0x639e2b3a`, pool word `0x0057db67` at
`0x639e2b5c`), formats via `0x63ace2fc` at `0x639e2b52` and returns with `pop {r1,r2,r3,r4,r5,r6,r7,pc}` at
`0x639e2b58`. The ledger rows therefore record `sink_chain = ["0x63d6c784", "0x639e2b60"]` and
`terminal_va = "0x639e2b10"`, the same convention as the band a and band c ledgers. No site reaches the discard
stub `0x63c26e94` (`push {r0,r1,r2,r3}; movs r0,#0; add sp,#0x10; bx lr`).

## 5. Argument contract

- Frame: `0x639c1400 push.w` of 9 registers (`0x24` bytes) + `sub sp,#0x34`, so the log frame `sp+0x0..0x14`
  is entry `sp+0x58..0x6c`. `r4 = 3` (`0x639c141a`), `r7 = -1` (`0x639c141c`), `r8 = 0x68`
  (`0x639c1422`), `r6` = source-file string.
- `r0` = return of the immediately preceding `bl 0x639e2ac4` (log-module object); `r1` = `0x68`
  (`movs r1,#0x68` for the first seven sites, `mov r1,r8` thereafter); `r2` = `2` for the 24 unconditional
  sites and `0` for the error site (`0x639c17be`); `r3` = `0` for the banner (`0x639c1452 movs r3,#0`),
  `r4` (`3`) for the 23 fields (`mov r3,r4` at each site) and `0` for the error (`mov r3,r2` at
  `0x639c17cc`).
- `sp+0x0`/`sp+0x4` = `stm.w sp,{r4,r7}` at each site (3, -1); `sp+0x8` = `str r6,[sp,#8]` (source-file
  string, loaded by `0x639c1410 ldr r6,[pc,#0x3c8]` from pool `0x639c17dc`, not `#0x3c`);
  `sp+0xc` = `__LINE__` word (`0x61..0x78`, then `0x81`; CodecType uses `str.w r8,[sp,#0xc]`,
  `r8 = 0x68`); `sp+0x10` = format string built by that site's `ldr`/`add` pair; `sp+0x14` = the field value
  (`str r3,[sp,#0x14]`, `str.w sl,[sp,#0x14]` for mode). The **banner site has no writer** for the slot at
  all. The **error site also writes nothing** (`0x639c17b6..0x639c17d0` is store-free for `[sp,#0x14]`), so
  the slot still holds the word stored by `0x639c1760 str r3,[sp,#0x14]` — `r3 = 0x639c175e ldr r3,[r5,#0x30]`,
  the `RoiMapBuf size` value logged by the `0x78` line. Neither text has a conversion, so the pointer to
  `sp+0x14` that the wrapper forwards to `0x639e2b60` (`0x63d6c788 add r4, sp, #0x44` / `0x63d6c798 str r4,
  [sp, #0x14]`) is never dereferenced as a conversion argument. Every site's exact writer address is in the
  ledger's `stack_args` array.
- After the 24 logs the function rewrites three request pointer words through `0x63c11654(ptr,0x10,1)`
  (`0x639c1412/0x639c142a/0x639c1436`, stored at `+0x14/+0x24/+0x1c`), copies 8 bytes from `r1+0xa` to
  `sp+0x0` via the ARM memcpy `0x63ac7970` (`blx` at `0x639c17a0`), stores the byte `r1+0x00` to
  `[sp,#0x2c]` (`0x639c176e ldrb r3,[ip],#0x14` / `0x639c1772 str r3,[sp,#0x2c]`), and copies the 8 words
  `r1+0x14..+0x33` to `sp+0x8..+0x27` (the two `ldm`/`stm` pairs at `0x639c1774`/`0x639c1778` and
  `0x639c177c`/`0x639c1780`); `sp+0x28..sp+0x2b` is never written. The call at `0x639c17ac` is then
  register-only — `r0 = sl` (mode), `r1 = [sp,#0x2c]` (the byte `r1+0x00`), `r2 = fp = Hsize | Vsize<<16`
  (`0x639c178e`/`0x639c1788`/`0x639c1796`), `r3 = sb = BitDepth | ChromaFormat<<8 | CodecType<<16 |
  PredMode<<24` (`0x639c1792 ldrh [r5,#8]`, `0x639c179a ldrh [r5,#6]`, `0x639c179c orr.w sb,r3,sb,lsl #16`)
  — and passes **no stack argument**, so nothing points at the frame copy and the copied block is dead as
  far as `0x639e13ac` is concerned. The function returns that call's `r0`.

## 6. Corrections and unresolved

- Extent correction: **none**. The index row is right (1092 B); unlike E4032's `0x639c4434` row, no
  adjustment was needed. `__LINE__ = 0x68` for CodecType comes from `str.w r8,[sp,#0xc]`, not a
  `movs r3,#…` — recorded explicitly so a mechanical reading does not mistake it for the module id.
- The banner and error calls set log level `0`, not `3`; all 23 field calls use `3`.
- The C++ method name of `0x639c1400` is unresolved. The image carries the RTTI name
  `0x63f69770 N5imola33imola_common_enc_dec_base_handlerE` (name pointer at `0x6456fc18`) but no pointer
  ties that type_info/vtable to this entry; only the source file and the first log line name it.
- What `0x639e13ac` does with its four register arguments, and the internals of `0x63c11654` and
  `0x639e13ac`, are not established; REA output is an analysis aid, not proof. Nothing in the body points at
  the frame copy `sp+0x0..0x2c`, so its purpose (if any) is unresolved. `0x639cd520` has no indexed caller,
  so how the state machine enters it is open.
- Text census: all **59** `[CMNHANDLER]` byte strings in the image are LF-terminated; `0x639c197a` loads
  `0x63f55d13` `[CMNHANDLER][DUMP_LOG]: src_addr = 0x%08X(%d) phy = 0x%08X(%d)\n` (`add` at `0x639c1982`);
  the range `0x639c197a..0x639c1a92` is code, and the literal words follow in the pool at `0x639c1ab8..`,
  so no string bytes live at `0x639c19xx`.
  **57** of the 59 have a PIC pair (25 here, 32 outside); the two without one (`0x63f55c86`, `0x63f55ca1`)
  have no pointer word either and are recorded as unmapped.

## 7. Verification

- 25 ledger rows, 25 distinct `ldr_va`/`add_va`/`string_va`/texts, sorted by `ldr_va`; all texts start
  `[CMNHANDLER]` and end `0x0a`; all `transfer_target` = `0x63d6c784`, all `sink` = `logger`, all
  `sink_chain` = `["0x63d6c784", "0x639e2b60"]`, all `terminal_va` = `0x639e2b10` (the same chain and terminal
  as the band a and band c ledgers; the wrapper `bl 0x639e2b60` at `0x63d6c7a4` and the 80-byte terminal
  `0x639e2b10..0x639e2b60` were read in the disassembly), all `tagged` = false, all notes end with the full
  image SHA-256; bands 1/1/14/8/1 sum to 25.
- 1 consumer row with `fn_va` `0x639c1400`, `fn_size` 1092 and the five callees observed in the body.
- `python3 -m unittest tests.test_avcam_s2d_cmnhandler_nl_band_b -v` passes; `python3 loop/tools/avcam.py verify`
  reports 0 FAIL for the tree (no shard or README file changed).
