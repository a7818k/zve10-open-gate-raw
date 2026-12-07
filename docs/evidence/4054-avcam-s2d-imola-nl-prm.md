# E4054 — S2D: the newline-terminated `[IMLENCPRM ]` / `[IMLENCCTRL]` encoder-parameter band on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** ledger census, transfers and extents verified by an independent verifier; prose corrected after a re-check and not independently re-checked again (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), an **untagged newline band**: it is not a shard item and not a
  map-DB tag (the extractor accepts `0x20..0x7e` only, so a trailing `0x0a` kills every string of this band and
  there is no `string`/`string_tag`/`string_ref` row for it). The shard JSON is untouched.
- **Artifacts (new):**
  - `docs/avcam-map/imola-nl-prm-site-ledger.jsonl` — 41 rows, one per `LDR`+`ADD` pc pair of the band.
  - `docs/avcam-map/imola-nl-prm-consumers.jsonl` — 23 rows, one contract per host function.
  - `docs/avcam-map/imola-nl-prm-params.jsonl` — 14 rows naming the validated fields of the encoder start
    parameter block.
  - `tests/test_avcam_s2d_imola_nl_prm.py` — CI guard on the committed artifacts (no image access).
- **Shape:** `docs/avcam-map/dechandler-nl-site-ledger.jsonl`, `dechandler-nl-consumers.jsonl` and
  `enchandler-nl-params.jsonl` (E4032). `docs/avcam-map/README.md` stays untouched, so the three files are described
  here only.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| image | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| size | 16,803,048 bytes |
| base (ORIL) | `0x635c6000` |
| pair index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite`, table `pair` |
| function extents | `loop/scratch/avcam-map/avcam_map.sqlite`, table `function` |

| Text | VA | ASCII |
| --- | --- | --- |
| encoder-parameter file | `0x63f5cc6e` | `enc/imola_enc_param.cpp` |
| encoder-control file | `0x63f5cb9d` | `enc/imola_enc_ctrl.cpp` |
| live log wrapper | `0x63d6c784` | `push {r4,r5,r6,lr}; sub sp,#0x20; bl 0x639e2b60` |
| gated emitter / log formatter | `0x639e2b60` (epilogue `0x639e2c80` when a gate fails) / `0x639e2b10` | `bl 0x639e2b10` at `0x639e2bce` and `0x639e2c26`, logging path only |
| discard stub | `0x63c26e94` | `push {r0,r1,r2,r3}; movs r0,#0; add sp,#0x10; bx lr` |

## 2. Scope and re-derived census

Scope: every `LDR`+`ADD`(pc) pair whose target is a printable text that ends `0x0a` and starts `[IMLENCPRM ]` or
`[IMLENCCTRL]`. Census re-derived from the raw image bytes, **not** from the index:

1. every occurrence of `b'[IMLENCPRM '` / `b'[IMLENCCTRL]'` is read up to the first `0x00` or `0x0a`; a candidate is
   in scope only when the terminator is `0x0a` and every preceding byte is `0x20..0x7e` → **32 texts**
   (2 `[IMLENCCTRL]`, 30 `[IMLENCPRM ]`);
2. every `LDR`(pc) literal load is paired with an `ADD`(pc) of the same register: `LDR` `0x48xx` (16-bit) or
   `0xF8DF` (`LDR.W`), `ADD` `0x4478|Rd` (`add Rd, pc`), `0xA0xx` (`add Rd, pc, #imm8*4`) or the `ADD.W Rd, pc`
   form; the `ADD` may sit up to 12 bytes after the load with stores between (5 sites do);
3. pool `= align4(ldr+4) + imm` (align **down**), target `= u32(pool) + add_va + 4`, then membership in the text set.

Result: **41 sites / 32 texts / 23 host functions**. Every one of the 41 index rows
re-derives to the same `(ldr_va, add_va, pool_va, word, target)` tuple from the raw bytes, and the independent scan
finds exactly the same 41 pairs (no extra, no missing). Band counts: {'enc-ctrl': 2, 'enc-param-guard': 13, 'enc-param-cfg': 5, 'enc-queue': 21}.

The prompt's census range `0x63f5cc86..0x63f5d75a` covers the `[IMLENCPRM ]` texts only; the two `[IMLENCCTRL]`
texts sit **below** it at `0x63f5cbb4` and `0x63f5cbe1`. The full band is `0x63f5cbb4..0x63f5d75a`.

Host functions (23): `0x639d6a48`, `0x639d6c98`, `0x639d7854`, `0x639d8468`, `0x639d850c`, `0x639d856c`, `0x639d85cc`, `0x639d8630`, `0x639d86a4`, `0x639d8704`, `0x639d8774`, `0x639d87d4`, `0x639d8834`, `0x639d8898`, `0x639d8934`, `0x639d8a08`, `0x639d8a68`, `0x639d8ac8`, `0x639d8b2c`, `0x639d8b98`, `0x639d8bf8`, `0x639d8c58`, `0x639d8cbc`.

## 3. Method

`python3 loop/tools/avdis.py` for the disassembly, the `pair`/`function`/`call_edge` tables for the index, and
`avdis.insns(a, b, detail=True)` iterated over each of the 23 function bodies only (never a whole-image sweep: the
census in section 2 is a byte-level scan of the 4-byte-aligned image, not a disassembly). Per site the ledger records
the transfer, the reached `bl 0x63d6c784` call address, the last writer of `r0..r3` and of the outgoing stack slots.
Live `rea xrefs` (Ghidra) was run for three addresses. For `0x639d8704` it returns the two `bl` sites `0x639df114` and `0x639df16a` (ev_9297f395fa4908cc7b10a522650bcdc2cd499e3b75dad2b1303a8d92a609b5b3). For `0x639d8706` (ev_aee41a07663de26360d740b72d0b898afafb8fa684c654b3502aa3c8208f7a16) and `0x639d6a48` (ev_a1dd03e290a0607298ea393f55c51a0f557b56ac1da3fc00323142240b2b7685) it returned no xrefs; those empty answers are not relied on. The bl sites are decoded from the bytes, and the vtable word `0x639d6a49` is found by a byte search of the image.

## 4. Sites

| ldr | text | format | fn | transfer | host |
| --- | --- | --- | --- | --- | --- |
| `0x639d6ab8` | `0x63f5cbb4` | [IMLENCCTRL]execute_msg() unknown cateId:%d | `0x639d6a48` | b `0x639d6afe` | `imola_enc_ctrl::execute_msg (message-id dispatch of the encoder control queue)` |
| `0x639d6af8` | `0x63f5cbe1` | [IMLENCCTRL]execute_msg() unknown src_id:%d | `0x639d6a48` | bl `0x63d6c784` | `imola_enc_ctrl::execute_msg (message-id dispatch of the encoder control queue)` |
| `0x639d6cd6` | `0x63f5cc86` | [IMLENCPRM ]create_imola_enc_start_param() total_chip_num err | `0x639d6c98` | b.w `0x639d77be` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d6d08` | `0x63f5ccc5` | [IMLENCPRM ]create_imola_enc_start_param() ScanMode err | `0x639d6c98` | b `0x639d6e12` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d6d8a` | `0x63f5ccfe` | [IMLENCPRM ]create_imola_enc_start_param() InputFormat err | `0x639d6c98` | b `0x639d6dc6` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d6dc0` | `0x63f5ccfe` | [IMLENCPRM ]create_imola_enc_start_param() InputFormat err | `0x639d6c98` | bl `0x63d6c784` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d6e0c` | `0x63f5ccfe` | [IMLENCPRM ]create_imola_enc_start_param() InputFormat err | `0x639d6c98` | bl `0x63d6c784` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d6e48` | `0x63f5ccfe` | [IMLENCPRM ]create_imola_enc_start_param() InputFormat err | `0x639d6c98` | b `0x639d6dc6` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d6e70` | `0x63f5ccfe` | [IMLENCPRM ]create_imola_enc_start_param() InputFormat err | `0x639d6c98` | b `0x639d6e12` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d6e94` | `0x63f5ccfe` | [IMLENCPRM ]create_imola_enc_start_param() InputFormat err | `0x639d6c98` | b `0x639d6e12` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d6f8c` | `0x63f5cd8d` | [IMLENCPRM ]create_imola_enc_start_param() CodingStr err | `0x639d6c98` | b `0x639d6e12` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d714e` | `0x63f5cdc7` | [IMLENCPRM ]create_imola_enc_start_param() enc_30p_type err | `0x639d6c98` | b `0x639d6e12` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d7226` | `0x63f5ce04` | [IMLENCPRM ]create_imola_enc_start_param() VuiFlags err | `0x639d6c98` | b `0x639d77be` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d73ac` | `0x63f5ce3d` | [IMLENCPRM ]create_imola_enc_start_param() RcMethod err | `0x639d6c98` | b `0x639d77be` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d746e` | `0x63f5ce04` | [IMLENCPRM ]create_imola_enc_start_param() VuiFlags err | `0x639d6c98` | b `0x639d77be` | `create_imola_enc_start_param (parameter validation and conversion of the encoder start block)` |
| `0x639d7a8e` | `0x63f5cfb2` | [IMLENCPRM ]create_imola_enc_start_param() stream_type... err | `0x639d7854` | bl `0x63d6c784` | `config_start_param slot search/overwrite half of create_imola_enc_start_param` |
| `0x639d7d7c` | `0x63f5cfb2` | [IMLENCPRM ]create_imola_enc_start_param() stream_type... err | `0x639d7854` | bl `0x63d6c784` | `config_start_param slot search/overwrite half of create_imola_enc_start_param` |
| `0x639d804a` | `0x63f5cfb2` | [IMLENCPRM ]create_imola_enc_start_param() stream_type... err | `0x639d7854` | bl `0x63d6c784` | `config_start_param slot search/overwrite half of create_imola_enc_start_param` |
| `0x639d813e` | `0x63f5cfb2` | [IMLENCPRM ]create_imola_enc_start_param() stream_type... err | `0x639d7854` | bl `0x63d6c784` | `config_start_param slot search/overwrite half of create_imola_enc_start_param` |
| `0x639d8162` | `0x63f5d26e` | [IMLENCPRM ]unknown m_open_param.stream_type=%d | `0x639d7854` | bl `0x63d6c784` | `config_start_param slot search/overwrite half of create_imola_enc_start_param` |
| `0x639d84dc` | `0x63f5d342` | [IMLENCPRM ]notify_err() dataflow_infra_err:%d | `0x639d8468` | bl `0x63d6c784` | `queue/list helper notify_err()` |
| `0x639d853e` | `0x63f5d372` | [IMLENCPRM ]front_create_augi_info_queue() queue empty | `0x639d850c` | bl `0x63d6c784` | `queue/list helper front_create_augi_info_queue()` |
| `0x639d859e` | `0x63f5d3aa` | [IMLENCPRM ]m_create_augi_info_queue() queue empty | `0x639d856c` | bl `0x63d6c784` | `queue/list helper m_create_augi_info_queue()` |
| `0x639d8602` | `0x63f5d3de` | [IMLENCPRM ]push_create_augi_info_queue() queue full | `0x639d85cc` | bl `0x63d6c784` | `queue/list helper push_create_augi_info_queue()` |
| `0x639d8666` | `0x63f5d414` | [IMLENCPRM ]front_imola_set_gop_mode_queue() queue empty | `0x639d8630` | bl `0x63d6c784` | `queue/list helper front_imola_set_gop_mode_queue()` |
| `0x639d86d8` | `0x63f5d44e` | [IMLENCPRM ]pop_imola_set_gop_mode_queue() queue empty | `0x639d86a4` | bl `0x63d6c784` | `queue/list helper pop_imola_set_gop_mode_queue()` |
| `0x639d8742` | `0x63f5d486` | [IMLENCPRM ]push_imola_set_gop_mode_queue() queue full | `0x639d8704` | bl `0x63d6c784` | `queue/list helper push_imola_set_gop_mode_queue()` |
| `0x639d87a6` | `0x63f5d4be` | [IMLENCPRM ]front_infra_rel_es_queue() queue empty | `0x639d8774` | bl `0x63d6c784` | `queue/list helper front_infra_rel_es_queue()` |
| `0x639d8806` | `0x63f5d4f2` | [IMLENCPRM ]pop_infra_rel_es_queue() queue empty | `0x639d87d4` | bl `0x63d6c784` | `queue/list helper pop_infra_rel_es_queue()` |
| `0x639d886a` | `0x63f5d524` | [IMLENCPRM ]push_infra_rel_es_queue() queue full | `0x639d8834` | bl `0x63d6c784` | `queue/list helper push_infra_rel_es_queue()` |
| `0x639d88ce` | `0x63f5d556` | [IMLENCPRM ]erase_infra_get_es_list() list empty | `0x639d8898` | bl `0x63d6c784` | `queue/list helper erase_infra_get_es_list()` |
| `0x639d896a` | `0x63f5d588` | [IMLENCPRM ]find_infra_get_es_list() list empty | `0x639d8934` | bl `0x63d6c784` | `queue/list helper find_infra_get_es_list()` |
| `0x639d89ce` | `0x63f5d5b9` | [IMLENCPRM ]find_infra_get_es_list() list unmatch | `0x639d8934` | bl `0x63d6c784` | `queue/list helper find_infra_get_es_list()` |
| `0x639d8a3a` | `0x63f5d5ec` | [IMLENCPRM ]front_infra_rel_pic_queue() queue empty | `0x639d8a08` | bl `0x63d6c784` | `queue/list helper front_infra_rel_pic_queue()` |
| `0x639d8a9a` | `0x63f5d621` | [IMLENCPRM ]pop_infra_rel_pic_queue() queue empty | `0x639d8a68` | bl `0x63d6c784` | `queue/list helper pop_infra_rel_pic_queue()` |
| `0x639d8afe` | `0x63f5d654` | [IMLENCPRM ]push_infra_rel_pic_queue() queue full | `0x639d8ac8` | bl `0x63d6c784` | `queue/list helper push_infra_rel_pic_queue()` |
| `0x639d8b60` | `0x63f5d687` | [IMLENCPRM ]second_imola_enc_pic_list() list only 1 | `0x639d8b2c` | bl `0x63d6c784` | `queue/list helper second_imola_enc_pic_list()` |
| `0x639d8bcc` | `0x63f5d6bc` | [IMLENCPRM ]front_imola_enc_pic_list() list empty | `0x639d8b98` | bl `0x63d6c784` | `queue/list helper front_imola_enc_pic_list()` |
| `0x639d8c2c` | `0x63f5d6ef` | [IMLENCPRM ]popfront_imola_enc_pic_list() list empty | `0x639d8bf8` | bl `0x63d6c784` | `queue/list helper popfront_imola_enc_pic_list()` |
| `0x639d8c8e` | `0x63f5d725` | [IMLENCPRM ]pushback_imola_enc_pic_list() list full | `0x639d8c58` | bl `0x63d6c784` | `queue/list helper pushback_imola_enc_pic_list()` |
| `0x639d8cf2` | `0x63f5d75a` | [IMLENCPRM ]pushback_infra_get_es_list() list full | `0x639d8cbc` | bl `0x63d6c784` | `queue/list helper pushback_infra_get_es_list()` |

## 5. Transfer and sink

- 12 sites `b`/`b.w` a shared log block instead of calling the logger directly; the other 29 sites execute
  `bl 0x63d6c784` themselves. The blocks: `0x639d6e12` (5 sites; `str r3,[sp,#0x10]; movs r1,#0x68;
  mov r2,rX; movs r3,#6; bl 0x63d6c784` at `0x639d6e1a`), `0x639d6dc6` (2 sites; `bl` at `0x639d6dce`),
  the two-instruction thunk `0x639d77be` (4 sites; `str r3,[sp,#0x10]; b.w 0x639d6f3e`, whose target `0x639d6f3e`
  sets `r1=0x68, r2=0, r3=6, r6=0` and does `bl 0x63d6c784` at `0x639d6f46`) and `0x639d6afe` (1 site; `bl` at
  `0x639d6b04`). The `bl` in a block is therefore the real sink of a `b`/`b.w` site; the site itself calls nothing.
- All 41 sites reach `0x63d6c784`, the live wrapper: `push {r4,r5,r6,lr}; sub sp,#0x20; add r4,sp,#0x44; ...;
  bl 0x639e2b60` at `0x63d6c7a4`, then `add sp,#0x20; pop {r4,r5,r6,pc}`. `0x639e2b60` (300 bytes, `0x639e2b60..0x639e2c8c`) is the emitter;
  its two `bl 0x639e2b10` sites are `0x639e2bce` and `0x639e2c26`. `0x639e2bce` is unconditional on the logging path (no conditional branch between `0x639e2b9c` and it); `0x639e2c26` lies behind the conditional branches at `0x639e2bd6`, `0x639e2c06` and `0x639e2c10`. The enable bytes are indexed by the incoming r2 (`mov r5,r2` at `0x639e2b72`), not by the category 0x68 in r1. `0x639e2854` is called by `0x639e2b60` at `0x639e2c70`, not by `0x639e2b10`. `0x639e2b10` is reached only on the logging path: `0x639e2b7e` (`bne`, gate `[ctx+0x1908]`), `0x639e2b8c` (`beq`, flag `[ctx+(r2+0x300)*8+4]`, i.e. `logger+0x1804+r2*8`) and `0x639e2b9c` (`beq`, flag `[ctx+(r2+0x308+5)*8+4]`, i.e. `logger+0x186c+r2*8`) branch straight to the epilogue `0x639e2c80` without emitting (`0x639e2b7e` exits when `[ctx+0x1908]` is nonzero); the wrapper is not `-> 0x639e2b10` on every path. `0x639e2b10` (80 bytes) formats
  `'[file:%s][L:%d]'` (`0x63f606a1`, `bl 0x63ac97a4` at `0x639e2b3a`) after `bl 0x63d6c746` at `0x639e2b22`.
- The discard stub `0x63c26e94` is **not** on any of the 41 paths: none of the 23 bodies contains it as a call
  target, and neither does the wrapper chain. It is called 7,050 times elsewhere in the image (`call_edge`), i.e. it
  belongs to a different logging configuration, not to this band. Every site-ledger row says so in `notes`.

## 6. Argument contract at `0x63d6c784`

| argument | meaning | evidence |
| --- | --- | --- |
| `r0` | the log-module object returned by `bl 0x639e2ac4` (one-time singleton, the object whose `+0x1900+8` byte gates the emitter) | per-site `bl` address in `r0` |
| `r1` | constant `0x68` (category index into the 0x18-byte record table) | `movs r1,#0x68` in every block |
| `r2` | discriminator: `0` at all 39 PRM sites and `1` at the two CTRL sites; it indexes the logger enable bytes | `mov r2,r6/r7` or `movs r2,#0/#1` |
| `r3` | severity: `6` (error) at 39 sites, `0` at the two `[IMLENCCTRL]` sites | `movs r3,#6` / `movs r3,#0` |
| `[sp+0x0]` | `4` (record class) | `movs r3,#4; str r3,[sp]` |
| `[sp+0x4]` | `-1` (`movs r3,#4; subs r3,#5`) at the two `[IMLENCCTRL]` sites | per site |
| `[sp+0x8]` | source file string (`enc/imola_enc_param.cpp` `0x63f5cc6e`, or `enc/imola_enc_ctrl.cpp` `0x63f5cb9d`) | resolved from the `[sp,#8]` writer |
| `[sp+0xc]` | source line (e.g. `0x1c0`, `0x7eb`, `0x39`) | `movw r3,#line` before the store |
| `[sp+0x10]` | the band text itself | the site's `ADD` result |
| `[sp+0x14]` | one printf argument (`%d`/`%X` value or pointer) | the store before the call |

## 7. Parameter block

The validated object is the encoder channel context `r0`/`r5` of `0x639d6c98`; the debug text
`[IMLENCPRM ]unknown m_open_param.stream_type=%d` (`0x63f5d26e`, printed at `0x639d8168` as `[r4+0x6f8]`) names
`ctx+0x6f8` as `m_open_param.stream_type`, so the `m_open_param` member block starts at or before `0x6f8`. Offsets
below are absolute in that object (the exact struct base is not proven, section 10).

| site | field | offset | width | sign | rejected condition |
| --- | --- | --- | --- | --- | --- |
| `0x639d6cd6` | total_chip_num | `ctx+0x710` | 4 | unsigned | Rejected condition: value != 0 |
| `0x639d6d08` | ScanMode | `ctx+0x700` | 4 | unsigned | Rejected condition: value not in {0,1} |
| `0x639d6d8a` | InputFormat | `ctx+0x7ac` | 4 | unsigned | Rejected condition: discriminator [ctx+0x7b0]==0 and gate [ctx+0x7b4]==1 and value not in {0,1} |
| `0x639d6dc0` | gate_7b4 (InputFormat err text) | `ctx+0x7b4` | 4 | unsigned | Rejected condition: discriminator [ctx+0x7b0]==0 and [ctx+0x7b4] not in {0,1} (no `+0x7ac` load on this arm) |
| `0x639d6e0c` | InputFormat | `ctx+0x7ac` | 4 | unsigned | Rejected condition: discriminator [ctx+0x7b0]==2 and value not in {0,1} |
| `0x639d6e48` | InputFormat | `ctx+0x7ac` | 4 | unsigned | Rejected condition: discriminator [ctx+0x7b0]==3 and value == 0 |
| `0x639d6e70` | InputFormat | `ctx+0x7ac` | 4 | unsigned | Rejected condition: discriminator [ctx+0x7b0]==3 and value != 1 |
| `0x639d6e94` | discriminator | `ctx+0x7b0` | 4 | unsigned | Rejected condition: value not in {0,1,2,3} (message says InputFormat err, line 0x229) |
| `0x639d6f8c` | CodingStr | `ctx+0x708` | 4 | unsigned | Rejected condition: encoder-config creation returned 0 and value != 1 |
| `0x639d714e` | enc_30p_type | `ctx+0x78c` | 4 | unsigned | Rejected condition: value not in {1,2} |
| `0x639d7226` | VuiFlags | `ctx+0x7b8` | 4 | unsigned | Rejected condition: value not in {0,1} |
| `0x639d73ac` | RcMethod | `ctx+0x790` | 4 | unsigned | Rejected condition: value not in {0,1} |
| `0x639d746e` | VuiFlags | `ctx+0x7b8` | 4 | unsigned | Rejected condition: value not in {0,1} (bit 14 of the VUI flag word; second codec arm) |
| `0x639d8162` | stream_type (m_open_param.stream_type) | `ctx+0x6f8` | 4 | unsigned | Rejected condition: value not handled by the dispatch (default arm) |

## 8. Reachability

`call_edge` callers: `0x639d6a48` none. Its only reference is the imola_enc_ctrl vtable slot `0x6451c884`, which holds `0x639d6a49` (virtual dispatch); `0x639d8704` is called from `0x639df0b8` (`bl` at `0x639df114` and `0x639df16a`); `0x639d6c98` `0x639de3d4`;
`0x639d7854` `0x639dcffc`; the queue/list helpers are called from the encoder service paths (e.g. `0x639d850c`
from `0x639df688`, `0x639d8cbc` from `0x639dfb7c` (`bl` at `0x639e0284`, `0x639e06b2`, `0x639e0704`); see the per-row `reachable_by`). The band is an error/edge-case band: every
text reports a rejected parameter, an empty/full queue or an unmatched list entry, so reaching a site needs a driver
that drives the encoder into that state.

## 9. Corrections found

1. **Census text range.** The hand census said texts `0x63f5cc86..0x63f5d75a`; the two `[IMLENCCTRL]` texts are at
   `0x63f5cbb4`/`0x63f5cbe1`, i.e. the band starts at `0x63f5cbb4`. Site and function counts (41/32/23) are correct.
2. **Pool alignment.** For the 32-bit `LDR.W` form the pool is `align4(ldr+4)` with `align4` rounding **down**
   (e.g. `0x639d6cd6`: `align4(0x639d6cda)=0x639d6cd8`, `+0xaf0 = 0x639d77c8`); rounding up gives a wrong word.
   The pair index uses the correct rule, and all 41 rows re-derive exactly.
3. **Five non-adjacent pairs.** `0x639d7a8e`, `0x639d7d7c`, `0x639d804a`, `0x639d813e`, `0x639d84dc` have a store
   between the load and the `ADD` (`ldr.w r3,[pc,#…]; str r7,[sp]; add r3,pc`). A scanner that only accepts adjacent
   `LDR;ADD` misses them; they are in scope and counted.
4. **Entries and extents.** Two consumer entries started 2 bytes late and are corrected: `0x639d6a48` (not `..4a`; `ldr r3,[pc,#0xc0]` runs before the push, and vtable slot `0x6451c884` holds `0x639d6a49`; 236 B) and `0x639d8704` (not `..06`; `sub sp,#8` runs before the push, and the two bl sites above target it; 112 B; its predecessor `0x639d86a4` shrinks to 96 B). The other 21 entries start with `push`, and every `call_edge` site among the 23 decodes from its bytes to the listed entry. The 20 small helpers form a gapless chain from `0x639d8468` (`0x639d8468+164=0x639d850c`, `+96=0x639d856c`, ... `0x639d8704+112=0x639d8774`, ... `0x639d8cbc+100=0x639d8d20`); `0x639d6a48+236=0x639d6b34`, `0x639d6c98+3004=0x639d7854`, `0x639d7854+2640=0x639d82a4` close the other three.
5. **No re-claim.** No sibling ledger in `docs/avcam-map/*.jsonl` has a row for any of the 41 `ldr_va` or the 32
   string VAs. `0x639d8666` occurs once in `linked-functions-1.jsonl` as another record's `entry_witness.site`
   (a `bl` site), not as a claimed site of a newline band.

6. **Late entries (S1).** The two corrected entries above were the only late ones among the 23; the ldr/text pairs of the 41 site rows are unchanged. The earlier text gave `0x639d6a4a` "no reference" and `0x639d8706` "no callers"; both were wrong.

## 10. Unresolved

- The **struct base** of the `m_open_param` block: only `+0x6f8` is named by a debug text; the members at
  `+0x700`, `+0x708`, `+0x710`, `+0x78c`, `+0x790`, `+0x7ac`, `+0x7b0`, `0x7b4`, `0x7b8` are named in the params ledger
  by the guard message that rejects them (ScanMode, InputFormat, VuiFlags, RcMethod, enc_30p_type, CodingStr,
  total_chip_num), not by DWARF/RTTI.
- The accepted `stream_type` set of `0x639d7854`'s dispatch (site `0x639d8162` is the default arm) is not enumerated
  here; the row records the default arm only, confidence `derived`.
- `0x639d6e94`'s message is `InputFormat err` but its guard compares the local discriminator `[ctx+0x7b0]` against
  `3`; the message/field mismatch is reported as it is, not resolved.
- The two `[IMLENCCTRL]` sites check the message-header word `0x2103` at `[msg]` (only `0x639d6ab8` follows that check; a `[msg+2]` mismatch returns silently, `0x639d6ad2` to `0x639d6b08`; `0x639d6af8` logs an unmatched r2 source id); the header
  type they name (`cateId`, `src_id`) is taken from the text only.

- Index row `0x639d6a1a` (size 48, not in this band) ends at `0x639d6a4a`, so it covers the entry word `0x639d6a48`; not edited here.

## 11. Verification

- Census: independent whole-image byte scan == 41 pairs == pair index; all rows re-derive from raw bytes.
- `python3 -m unittest tests.test_avcam_s2d_imola_nl_prm` — passes (row counts, distinct sites/texts, prefixes,
  `0x0a` suffix, duplicate-free sites, required keys, transfer target, evidence cross-links).
- `python3 loop/tools/avcam.py verify` — no FAIL.
- Every text claimed here starts with `[IMLENCPRM ]` or `[IMLENCCTRL]`; no other band of the repository is claimed.
