# E4055 — S2D: the newline-terminated `[IMLCMNSTATE]` / `[IMLCMN    ]` / `[IMLADEC   ]` / `execute_msg` / `handler` texts of the Imola common state machine on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `revised` (ledger census, transfers, entries and extents verified by independent verifiers; prose corrected after a re-check and not independently re-checked again; offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), **untagged** newline band, **not a shard item**. The shard JSON
  stays untouched and so does `docs/avcam-map/README.md`; the two new ledgers are described here only.
- **Artifacts (new):**
  - `docs/avcam-map/imola-nl-state-site-ledger.jsonl` — 34 rows, one per `LDR`+`ADD(pc)` pair of the band.
  - `docs/avcam-map/imola-nl-state-consumers.jsonl` — 10 rows, one contract per host function.
  - `tests/test_avcam_s2d_imola_nl_state.py` — CI guard on the committed artifacts (no image access).
- **Same shape as:** `docs/avcam-map/dechandler-nl-site-ledger.jsonl` /
  `docs/avcam-map/dechandler-nl-consumers.jsonl` (E4032), i.e. the untagged newline bands of the Imola handler layer.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes (`0x10064e8`) |
| ORIL base | `0x635c6000` (VA − base = file offset) |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite`, table `pair`, 109,599 rows, built over the single code region `0x635c6000..0x63de6000` |
| Function extents | `loop/scratch/avcam-map/avcam_map.sqlite`, table `function` |
| Ghidra cross-references | `loop/scratch/avcam-map/ghidra-refs-dd8f8d0cc74a.sqlite`, table `ref` |

## 2. Scope and re-derived census

The band is defined as: every `LDR` literal + `ADD(pc)` pair whose computed target begins with one of
`[IMLCMNSTATE]`, `[IMLCMN    ]` (four spaces), `[IMLADEC   ]` (three spaces), `execute_msg`, or `handler`, and whose
run of printable bytes (`0x20..0x7e`) ends at `0x0a` followed by a non-printable byte (`0x00` for all 34).

Enumerated from the whole pair table **by target** (no VA window), then every row was re-derived from the raw image
bytes: `imm8` = low byte of the 16-bit `LDR` halfword, `pool = align4(ldr+4) + imm8*4`, `word = u32(pool)`,
`target = word + add + 4`. All 34 rows reproduce exactly (ldr/add/pool/word/target); no false row and no missing row.

| Measure | Value |
| --- | --- |
| Sites | 34 |
| Distinct texts | 34 (one site per text) |
| Host functions | 10 |
| `[IMLCMNSTATE]` texts | 22 |
| `[IMLCMN    ]` texts | 5 |
| `[IMLADEC   ]` texts | 3 |
| `execute_msg` texts | 2 |
| `handler` texts | 2 |

The texts are invisible to the map DB: `tools/research/avcam_image.py extract_strings` accepts `0x20..0x7e` only, so
the trailing `0x0a` kills the run and there is **no** `string`, `string_tag` or `string_ref` row. `dossier`, `tag`
and `refs` cannot see them. None of the 34 `string_va` values appears in any other `docs/avcam-map/*.jsonl`
(checked): no text of this band had been claimed before.

**Census correction (byte-start scan vs pair-target scan).** A scan that requires the prefix at the start of a
NUL-delimited printable run finds **33**, not 34: `handler empty\n` at `0x63f5a40a` is the suffix at file offset +4 of
the stored string `dec_handler empty\n` at `0x63f5a406`. The referenced VA does start with `handler` and does end
`0x0a`, so the pair-target definition is the correct one for "texts that start at the referenced address". The
delivered census (34 sites / 34 texts / 10 functions) is therefore confirmed, with that one clarification.

## 3. Method

1. Whole-table pair query by prefix, then byte re-derivation of each pair (above).
2. `avdis.insns(a, b, detail=False)` on the ten function bodies only (4,648 bytes total, 1,919 instructions); no
   whole-image sweep and no instruction list kept.
3. Per site, the instruction list of the **executed path** was assembled explicitly (case body + the shared tail it
   branches to), not a contiguous address window. This matters in three places: the 15 dispatcher cases share one
   `bl`, and two finalize sites reach a shared `bl` through a `b` that jumps backwards or forwards past unrelated
   code. A naive "window between consecutive `bl`s" would read the wrong argument block; the ledger's `gate`/`r2`
   fields for those sites are what make the difference visible.
4. For every site the last writer of `r0..r3` and of the register stored to each `sp` slot was derived from that
   instruction list (last writer in execution order, not by address).

The dispatcher's jump table is a `TBH [pc, r3, lsl #1]` at `0x639cc8c6`. Its base is the instruction address + 4
(`0x639cc8ca`), **not** aligned down to 4 (`0x639cc8c8`); entries are the 15 halfwords at `0x639cc8ca..0x639cc8e7`
(`0x0f,0x1e,0x2e,0x3e,0x4d,0x5c,0x6c,0x7b,0x8a,0x9a,0xa9,0xb8,0xc7,0xd7,0xeb`) and `target = 0x639cc8ca + 2*entry`.
A linear disassembler decodes those halfwords as instructions; the case starts below were derived from the bytes.

## 4. Sites

| `ldr_va` | `string_va` | text | `fn_va` | `transfer_va` | band |
| --- | --- | --- | --- | --- | --- |
| `0x639ca460` | `0x63f59986` | `[IMLCMN    ]create_ch\n` | `0x639ca448` | `0x639ca47a` | imola-common-create |
| `0x639ca488` | `0x63f5999d` | `[IMLCMN    ]mode:%d\n` | `0x639ca448` | `0x639ca4a0` | imola-common-create |
| `0x639ca654` | `0x63f599ed` | `[IMLCMN    ]remove_ch\n` | `0x639ca640` | `0x639ca66e` | imola-common-remove |
| `0x639ca688` | `0x63f59a04` | `[IMLCMN    ]ch:%d\n` | `0x639ca640` | `0x639ca69c` | imola-common-remove |
| `0x639ca726` | `0x63f5a40a` | `handler empty\n` | `0x639ca640` | `0x639ca72e` | imola-common-remove |
| `0x639ca8c6` | `0x63f59a7d` | `[IMLCMN    ]load_firmware_done\n` | `0x639ca8a4` | `0x639ca8ce` | imola-common-fw |
| `0x639cc65e` | `0x63f59d5a` | `[IMLCMNSTATE]pbl_clkctrl\n` | `0x639cc638` | `0x639cc66e` | imola-state-clk |
| `0x639cc67e` | `0x63f59d74` | `[IMLCMNSTATE]aclk:0x%X sclk:0x%X asp:0x%X amc:0x%X\n` | `0x639cc638` | `0x639cc69e` | imola-state-clk |
| `0x639cc830` | `0x63f59e48` | `[IMLCMNSTATE]pbl_clkctl_off\n` | `0x639cc820` | `0x639cc84a` | imola-state-clk |
| `0x639cc85a` | `0x63f59e65` | `[IMLCMNSTATE]PBL_CLCKRST_IP 0x%X\n` | `0x639cc820` | `0x639cc86e` | imola-state-clk |
| `0x639cc900` | `0x63f59e9d` | `[IMLCMNSTATE][Ch:%d]IMOLA_ENC_START_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cc920` | `0x63f59ec7` | `[IMLCMNSTATE][Ch:%d]IMOLA_FMCRX_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cc940` | `0x63f59eed` | `[IMLCMNSTATE][Ch:%d]IMOLA_ENC_BSO_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cc95e` | `0x63f59f15` | `[IMLCMNSTATE][Ch:%d]IMOLA_ENC_STOP_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cc97c` | `0x63f59f3e` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_START_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cc99c` | `0x63f59f68` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_VLD_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cc9ba` | `0x63f59f90` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_MPE_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cc9d8` | `0x63f59fb8` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_STOP_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cc9f8` | `0x63f59fe1` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_FMCTX_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cca16` | `0x63f5a00b` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_FMCTX_STOP_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cca34` | `0x63f5a03a` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_PAUSE_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cca52` | `0x63f5a064` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_ECHOBACK_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cca72` | `0x63f5a091` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_SEQ_UDATA_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639cca92` | `0x63f5a0bf` | `[IMLCMNSTATE][Ch:%d]IMOLA_ENC_CHANGE_PARAM_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639ccab8` | `0x63f5a0f0` | `[IMLCMNSTATE][Ch:%d]IMOLA_INIT_DONE\n` | `0x639cc8b8` | `0x639ccac8` | imola-state-event |
| `0x639ccdce` | `0x63f5a1de` | `[IMLCMNSTATE]IMOLA_INIT_DONE\n` | `0x639cccb4` | `0x639ccde8` | imola-state-init |
| `0x639cd158` | `0x63f5a2aa` | `handler finalize error\n` | `0x639cd0d8` | `0x639cd1e6` | imola-state-finalize |
| `0x639cd1de` | `0x63f5a2c2` | `[IMLCMNSTATE]can't find handle to be erased\n` | `0x639cd0d8` | `0x639cd1e6` | imola-state-finalize |
| `0x639cd2f4` | `0x63f5a32a` | `[IMLCMNSTATE]can't find fatal error callback\n` | `0x639cd0d8` | `0x639cd2a2` | imola-state-finalize |
| `0x639cdbdc` | `0x63f5a451` | `execute_msg() wrong cateId:0x%08X\n` | `0x639cdb70` | `0x639cdc0c` | imola-dec-exec |
| `0x639cdc00` | `0x63f5a474` | `execute_msg() wrong src_id:0x%08X\n` | `0x639cdb70` | `0x639cdc0c` | imola-dec-exec |
| `0x639cdc8c` | `0x63f5a4af` | `[IMLADEC   ][OPEN_PARAM] NG stream_type:0x%08x\n` | `0x639cdc34` | `0x639cdc98` | imola-dec-open |
| `0x639cdcbe` | `0x63f5a4df` | `[IMLADEC   ][OPEN_PARAM] NG es_buffer_addr:0x%08x\n` | `0x639cdc34` | `0x639cdcce` | imola-dec-open |
| `0x639cdce6` | `0x63f5a512` | `[IMLADEC   ][OPEN_PARAM] NG es_buffer_size:0x%08x(%d)\n` | `0x639cdc34` | `0x639cdcf6` | imola-dec-open |

Every transfer is `bl 0x63d6c784`; the three sites whose block ends in a `b` into that shared call are marked in
their `notes`/`gate` (see §6). `fn_size` carries the corrected extents: `0x639cc638` (184; the index row at `0x639cc63a` is 190 B and starts 2 bytes late), `0x639cccb4` (1060; index row `0x639cccb6`, 1058 B), `0x639cdb70` (196; index row `0x639cdb72`, 194 B) and `0x639cdc34` (316, not 346).

### 4.1 `0x639ca448` — channel create (2 sites)
`common/imola_common.cpp`. Logs `create_ch` and `mode:%d` on the entry path, then builds the channel-map object at
`arg0+0x6de0` and runs the allocate/proc_vsync/command handshake under the `0x63d6c9d8`/`0x63d6c9b2` guard. Two
band sites: `0x639ca460`, `0x639ca488` (the mode is `arg1`).

### 4.2 `0x639ca640` — channel remove (3 sites)
`common/imola_common.cpp`. Logs `remove_ch` and `ch:%d`, then drops the channel refcount and runs the remove /
remove-all / exit command sequence. `handler empty` is logged only when `0x63d60ea0(channel)` returns 0. Three band
sites: `0x639ca654`, `0x639ca688`, `0x639ca726`.

### 4.3 `0x639ca8a4` — firmware-load-done step (1 site)
`common/imola_common.cpp`. Banner `load_firmware_done` is the first log, before the guard at `0x639ca8d8`. One band
site: `0x639ca8c6`.

### 4.4 `0x639cc638` — PBL clock control (2 sites)
`common/imola_common_state.cpp`. Logs `pbl_clkctrl` and the four-value `aclk:0x%X sclk:0x%X asp:0x%X amc:0x%X` line,
then calls `0x63d78852(0x2b, &copy)`. The four values are the constants copied from the 16-byte table at
`0x63e3644c` (`0x000c0000`, `0x00300000`, `0x01000000`, `0x01000000`), not hardware reads. Two band sites:
`0x639cc65e`, `0x639cc67e`.

### 4.5 `0x639cc820` — PBL clock off (2 sites)
`common/imola_common_state.cpp`. Logs `pbl_clkctl_off` and `PBL_CLCKRST_IP 0x%X` for clock id `0x2b`, then calls
`0x63a01248(0x2b)`. Two band sites: `0x639cc830`, `0x639cc85a`.

### 4.6 `0x639cc8b8` — state-machine dispatcher (15 sites)
`common/imola_common_state.cpp`. Switches on the message event byte and logs exactly one line per event id 0..14.
This is the function that carries the per-state texts; its contract is §5. Fifteen band sites, one per case:
`0x639cc900`, `0x639cc920`, `0x639cc940`, `0x639cc95e`, `0x639cc97c`, `0x639cc99c`, `0x639cc9ba`, `0x639cc9d8`,
`0x639cc9f8`, `0x639cca16`, `0x639cca34`, `0x639cca52`, `0x639cca72`, `0x639cca92`, `0x639ccab8`.

### 4.7 `0x639cccb4` — common-state message handler (1 site)
`common/imola_common_state.cpp`. Classifies the incoming message record, logs `[IMLCMNSTATE]IMOLA_INIT_DONE` for
event `0xe` (behind four byte tests); the dispatcher call at `0x639ccee8` is on the non-`0xe` arm (`0x639ccdc0 bne 0x639cce4e`), and the INIT_DONE arm returns or goes to `0x639ccd84` without reaching it. One
band site: `0x639ccdce`.

### 4.8 `0x639cd0d8` — handler finalize (3 sites)
`common/imola_common_state.cpp`. Resolves the handler object from the container (`0x63d62662` -> `[r7+4]`), releases the ROI-map element and the fatal-error callback. Three
failure-path band sites: `0x639cd158`, `0x639cd1de`, `0x639cd2f4`; the last one shares the `bl` at `0x639cd2a2` via
`b 0x639cd29a`, and `0x639cd158` shares `0x639cd1e6` via `b 0x639cd1e6`.

### 4.9 `0x639cdb70` — `execute_msg` (2 sites)
`dec/imola_dec_ctrl.cpp`. Compares the source id `r2` with `0x00c2019f` (r3, loaded at entry), `0x00c20219` (r3+0x7a) and `0x018c04d5`, then with the special ids `0x005700f9` / `0x006800f5` (which require the u16 `[r1] == 0x2103`); tail-branches to `0x639d1910`, `0x639ca8a4` and `0x639d1d5c`, and logs the two `execute_msg() wrong ...:0x%08X` lines when no branch matches. Two band sites: `0x639cdbdc`, `0x639cdc00`.

### 4.10 `0x639cdc34` — DEC open-parameter validation (3 sites)
`dec/imola_dec_param.cpp`. Copies `0x2c` bytes from the request block, checks the stream type
(`[r1+0x10]` against `{3,9,10,11,12,13,16}`) and the `es_buffer_addr`/`es_buffer_size` pair, logs the three
`[IMLADEC   ][OPEN_PARAM] NG ...` lines, and finally derives `[r0+0x88]`/`[r0+0x89]`. Three band sites:
`0x639cdc8c`, `0x639cdcbe`, `0x639cdce6`.

## 5. State/event contract of `0x639cc8b8`

- Message pointer = `r1`; **byte +1 = channel** (`0x639ccac0` group A / `0x639cca9a` group B `ldrb r3,[r4,#1]`, `r4 = r1`, logged as `Ch:%d`), **byte +2 =
  event id** (`0x639cc8bc ldrb r3,[r1,#2]`). `r0` is not read by the dispatcher.
- Event id > `0xe` is dropped silently: `0x639cc8c0 cmp r3,#0xe` / `0x639cc8c2 bhi.w #0x639ccacc`.
- The `TBH` at `0x639cc8c6` selects one of 15 cases; every case ends in the single `bl 0x63d6c784` at `0x639ccac8`.
- The nine cases `0,3,4,6,7,9,10,11,14` use `r2 = 2` (`0x639ccac2`); the six cases `1,2,5,8,12,13` use `r2 = 3`
  (`movs r2,#3` before the case's `stm.w sp,{r2,r3}` with `r3 = -1`). The 15 dispatcher sites therefore have
  `r1 = 0x68`, `r3 = 0` (`0x639ccac6`), `sp+0 = 3`, `sp+4 = 0xffffffff`, `sp+8 =` file string, `sp+0xc = __LINE__`,
  `sp+0x10 =` format, `sp+0x14 =` channel. (Only these 15 sites share this block; all 34 have `r1 = 0x68`, see section 7.)

| event | text VA | text | TBH entry | case start | group |
| --- | --- | --- | --- | --- | --- |
| 0 | `0x63f59e9d` | `[IMLCMNSTATE][Ch:%d]IMOLA_ENC_START_DONE\n` | 0x0f | `0x639cc8e8` | A (r2=2) |
| 1 | `0x63f59ec7` | `[IMLCMNSTATE][Ch:%d]IMOLA_FMCRX_DONE\n` | 0x1e | `0x639cc906` | B (r2=3) |
| 2 | `0x63f59eed` | `[IMLCMNSTATE][Ch:%d]IMOLA_ENC_BSO_DONE\n` | 0x2e | `0x639cc926` | B (r2=3) |
| 3 | `0x63f59f15` | `[IMLCMNSTATE][Ch:%d]IMOLA_ENC_STOP_DONE\n` | 0x3e | `0x639cc946` | A (r2=2) |
| 4 | `0x63f59f3e` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_START_DONE\n` | 0x4d | `0x639cc964` | A (r2=2) |
| 5 | `0x63f59f68` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_VLD_DONE\n` | 0x5c | `0x639cc982` | B (r2=3) |
| 6 | `0x63f59f90` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_MPE_DONE\n` | 0x6c | `0x639cc9a2` | A (r2=2) |
| 7 | `0x63f59fb8` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_STOP_DONE\n` | 0x7b | `0x639cc9c0` | A (r2=2) |
| 8 | `0x63f59fe1` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_FMCTX_DONE\n` | 0x8a | `0x639cc9de` | B (r2=3) |
| 9 | `0x63f5a00b` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_FMCTX_STOP_DONE\n` | 0x9a | `0x639cc9fe` | A (r2=2) |
| 10 | `0x63f5a03a` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_PAUSE_DONE\n` | 0xa9 | `0x639cca1c` | A (r2=2) |
| 11 | `0x63f5a064` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_ECHOBACK_DONE\n` | 0xb8 | `0x639cca3a` | A (r2=2) |
| 12 | `0x63f5a091` | `[IMLCMNSTATE][Ch:%d]IMOLA_DEC_SEQ_UDATA_DONE\n` | 0xc7 | `0x639cca58` | B (r2=3) |
| 13 | `0x63f5a0bf` | `[IMLCMNSTATE][Ch:%d]IMOLA_ENC_CHANGE_PARAM_DONE\n` | 0xd7 | `0x639cca78` | B (r2=3) |
| 14 | `0x63f5a0f0` | `[IMLCMNSTATE][Ch:%d]IMOLA_INIT_DONE\n` | 0xeb | `0x639ccaa0` | A (r2=2) |

Where the event byte is read (three reads of the same record byte):

- `0x639ccdba` `ldrb.w r3,[sp,#0x1ea]` (entry+2), compared with `0xe` (`0x639ccdbe`) before the `IMOLA_INIT_DONE` line of `0x639cccb4`; and `0x639ccf3e` the same byte compared with `2` (`0x639ccf44`, `bne.w`).
- `0x639cc8bc` `ldrb r3,[r1,#2]`, the TBH selector.
- The caller passes the record at entry+0 (`0x639ccee6 add r1,sp,#0x1e8`, `0x639ccee8 bl 0x639cc8b8`), so the event byte is byte +2 of that record. The byte tests of `0x639cccb4` act on the by-value r3 (`sp+0x1e4..0x1e6` = entry-4..entry-2): `0x639ccccc` (`sp+0x1e6`), `0x639ccd14` (`sp+0x1e4`) and `0x639ccd8e` (`sp+0x1e5`).

The 15 labels (`ENC_START_DONE`, `FMCRX_DONE`, `ENC_BSO_DONE`, `ENC_STOP_DONE`, `DEC_START_DONE`, `DEC_VLD_DONE`,
`DEC_MPE_DONE`, `DEC_STOP_DONE`, `DEC_FMCTX_DONE`, `DEC_FMCTX_STOP_DONE`, `DEC_PAUSE_DONE`, `DEC_ECHOBACK_DONE`,
`DEC_SEQ_UDATA_DONE`, `ENC_CHANGE_PARAM_DONE`, `INIT_DONE`) are the event-notice names of this dispatcher; the state
machine transition each id performs is not in this function (it only logs), so no state-transition mapping is claimed.

## 6. Transfer and sink

All 34 rows transfer to `bl 0x63d6c784` with `r0` = the log-module object returned by `0x639e2ac4` (except
`0x639ca688`, where `r0` is `mov r0, sb` and `sb` is that object).

- `0x63d6c784` is the live wrapper, not the discard stub: its body `0x63d6c784..0x63d6c7aa` moves the five caller
  stack words into its own frame and forwards caller `sp+0x0..0x10` plus a pointer to caller `sp+0x14` to
  `0x639e2b60` (`0x63d6c7a4`). `0x639e2b60` calls the terminal `0x639e2b10` at `0x639e2bce` and `0x639e2c26`, which
  prefixes `[file:%s][L:%d]` (`0x63f606a1` via `0x63ac97a4`) and formats through `0x63ace2fc`.
- `0x63c26e94` is the discard stub (`push {r0,r1,r2,r3}; movs r0,#0; add sp,#0x10; bx lr`); it is on none of the
  34 paths.
- `0x639e2b60` still gates emission. It drops the record at `0x639e2c80` when the byte at `r0+0x1908` (`[sb,#8]`, `sb = r0+0x1900`) is non-zero (`0x639e2b6e ldrb.w r1,[sb,#8]`, `0x639e2b7c cmp`, `0x639e2b7e bne`); when the enable byte at `r0+0x1804+r5*8` is zero (`0x639e2b80..0x639e2b8c`, `beq`); or when the byte at `r0+0x186c+r5*8` is zero (`0x639e2b8e..0x639e2b9c`, `beq`). `r5` is a copy of the incoming `r2` (`mov r5, r2` at `0x639e2b72`), i.e. the level, not the category `0x68` in `r1`. E4032 section 5.4 words this gate the other way; this record does not copy that. The ledger claim is therefore "the record reaches the terminal `0x639e2b10` only if all three gates pass", not "a line is always emitted at runtime".
- Three sites reach their `bl` through a tail `b` rather than falling into it: `0x639cd160 -> 0x639cd1e6`,
  `0x639cd2f8 -> 0x639cd29a` (backwards, into `0x639cd2a2`), and `0x639cdbe6 -> 0x639cdc06`; the 15 dispatcher cases reach `0x639ccac8` by a branch to `0x639ccabc` (eight of the nine group-A cases) or `0x639cca96` (five of the six group-B cases); case 14 (group A) and case 13 (group B) fall through into those targets. The ledger records the shared
  `bl` address and the `b` in `notes`.

## 7. Argument contract

The `0x63d6c784` call has `r1 = 0x68` at all 34 sites. The other slots are uniform only within the 15 dispatcher sites (`sp+0 = 3`, `sp+4 = 0xffffffff`, `sp+8 =` the source-file string, `sp+0xc = __LINE__`, `sp+0x10 =` the format, `sp+0x14` = channel). Outside the dispatcher the stores differ by row: rows `0x639cdbdc`..`0x639cdce6` store 5 at `sp+0` in rows 30-34 (verified `movs r3,#5` before the store), and rows 32-34 store `ldrsb [r5,#4]` at `sp+4` (`0x639cdc80`, `0x639cdcb6`, `0x639cdce0`). The ledger `stack_args` and `r2`/`r3` fields are the per-row record. The variable parts are:

| function | `r2` | `r3` | varargs |
| --- | --- | --- | --- |
| `0x639ca448` | 2 | 0 / 2 | `mode` (`arg1`) on the second line; the first has none |
| `0x639ca640` | 2 / 0 | 0 / 2 | `ch:%d` = `0x63d60aa8(...)`; the other two have none |
| `0x639ca8a4` | 2 | 0 | none |
| `0x639cc638` | 2 | 0 / 2 | four clock constants from `0x63e3644c` |
| `0x639cc820` | 2 | 0 / 3 | `0x2b` (clock id) on the second line |
| `0x639cc8b8` | 2 (9 cases) / 3 (6 cases) | 0 | `Ch:%d` = message byte +1 |
| `0x639cccb4` | 2 | 0 (`r5` = byte 0 of the stored r3, zero on the INIT_DONE path) | none |
| `0x639cd0d8` | 0 / 0 / `r4` (= 0 on the path) | 0 / 6 / 6 | none (the three formats have no conversion) |
| `0x639cdb70` | 1 | 0 | `[r1]` (u16, cateId line) / `r2` = src_id (`%08X`, src_id line) |
| `0x639cdc34` | 0 | 6 | stream type / `[r1+0x18]` / `[r1+0x1c]` twice |

## 8. Reachability

- `0x639ca448`: bl from `0x639d1b78` (`0x639d1aea`) and `0x639dd298` (`0x639dcffc`); neither caller has an indexed BL caller.
- `0x639ca640`: bl from `0x639d19ce` (`0x639d1984`), `0x639dcb62` (`0x639dcb14`) and `0x639dcdee` (in `0x639dcdcc`, the true entry; not `0x639dcdd0`). `0x639d1984` and `0x639dcb14` have no indexed BL caller. `0x639dcdcc` is bl-called at `0x639dce74` (in `0x639dce40`) and `0x639dcebc` (in `0x639dce88`).
- `0x639ca8a4`: `b.w` from `0x639cdb9e` (inside `0x639cdb70`) and `0x639d6a7c` (inside `0x639d6a48`); jumps have no call_edge row, and neither containing function has an indexed BL caller. `0x639d6a48` is held as the word `0x639d6a49` at `0x6451c884`, slot 3 of the `imola::imola_enc_ctrl` vtable (base `0x6451c878`; typeinfo word `0x64570f3c`, name `N5imola14imola_enc_ctrlE`).
- `0x639cc638`: direct call `bl 0x639cc7f4` (call_edge; the containing function is indexed at `0x639cc6f8`, and its own entry is not traced). No absolute pointer word points at `0x639cc638` (avdis refs). The path above `0x639cc7f4` is not traced.
- `0x639cc820`: bl from `0x639ccc30` (`0x639ccbec`, a stub target `0x63d613d4`) and `0x639cd34a` (`0x639cd344`, called by `0x639cd438` at `0x639cd4be`, itself stub target `0x63d613b6`).
- `0x639cc8b8`: sole `bl` from `0x639ccee8` in `0x639cccb4` (r1 = `sp+0x1e8` = entry+0).
- `0x639cccb4`: its one call_edge caller is `bl 0x63d60ede` (in the function indexed at `0x63d60ea6`); no absolute pointer word points at it. The chain above `0x63d60ede` is not traced.
- `0x639cd0d8`: entered through the `b.w 0x639cd0d8` at `0x63d613ce` in the stub `0x63d613cc` (`ldr r0,[r0]`). `0x63d613cc` is the target of `b.w 0x63d613cc` at `0x63d61b42` (bytes checked). No bl caller of `0x639cd0d8` in the call index; the callers of the stubs beyond `0x63d61b42` are not traced.
- `0x639cdb70`: absolute word `0x639cdb71` (= `0x639cdb70` | 1) at `0x6451c63c`, slot 3 of the `imola::imola_dec_ctrl` vtable (base `0x6451c630`; typeinfo word `0x6451c62c` = `0x645701d0`, name `N5imola14imola_dec_ctrlE`). No bl caller in the call index; the dispatch through that slot is not traced.
- `0x639cdc34`: bl from `0x639d3a1e`, inside the function indexed at `0x639d37ee` (true entry `0x639d37ec`); `0x639d37ec` is bl-called at `0x63d64ba8` (call_edge).

## 9. Corrections found

1. **Census.** 34 texts, not 33: `handler empty\n` at `0x63f5a40a` is a suffix of the stored `dec_handler empty\n` at `0x63f5a406` (§2).
2. **Pair index.** No false and no missing rows for this band: all 34 rows reproduce from the image bytes.
3. **`function 0x639cc638`.** The index row starts at `0x639cc63a`, two bytes late, and is 190 B (to `0x639cc6f8`). The true entry is `0x639cc638` (`ldr r3,[pc,#0xa0]`, pool word `0x00469e0c` at `0x639cc6dc`), so the extent is 184 B, ending at `0x639cc6f0`. The index row also swallows the two-instruction alternate entry `0x639cc6f0..0x639cc6f7` (`add.w r3,r0,#0xd800; add.w r3,r3,#0x16c`) of the next function `0x639cc6f8`.
4. **`function 0x639cdc34`.** The index row is 346 B and ends at `0x639cdd8e`. It swallows the separate 14 B routine `0x639cdd70..0x639cdd7d` (seven halfword instructions: `ldr, ldr, add, ldr, adds, str, bx lr`) and its pool `0x639cdd80..0x639cdd87`; `0x639cdd88` starts further code. True extent: `0x639cdc34 + 316 = 0x639cdd70`.
5. **Withdrawn: s9r row at `0x639ca460`.** An earlier version said that `docs/avcam-map/s9r-tag-contracts.jsonl` line 74 (QoS, E7033) conflicts with this band. That claim is withdrawn: line 74 does not cite `dd8f8d0c`, and this record makes no claim about it.
6. **TBH base.** `0x639cc8ca` (instruction + 4), not `align4`; a linear sweep misreads the 15 halfwords as code.
7. **`aclk` values.** The four `%X` arguments are constants (`0x63e3644c`), not live clock rates.
8. **Dispatcher `r0`.** `0x639cc8b8` ignores its first argument; a caller-side model that expects the context in `r0` is wrong for this routine. The message is `r1`, channel at +1, event at +2.
9. **Shared `bl` sites.** `0x639cd158` and `0x639cd2f4` do not fall into their `bl`: the arguments live in their own block and the `b` jumps to/from the shared call. A "next `bl`" heuristic pairs the text with the wrong argument block (the continue code at `0x639cd162` even writes `r0 = r4`).
10. **Entry offsets.** The common-state handler `0x639cccb4` runs `sub sp,#0x10`, then `push.w {r4,r5,r6,r7,r8,sb,lr}` and `sub sp,#0x1bc`, so its record base `sp+0x1e8` is entry+0. The dispatcher call at `0x639ccee6..0x639ccee8` passes `r1 = sp+0x1e8`. The by-value r3 is stored at entry-4 (`stm.w r5,{r1,r2,r3}` at `0x639cccc2`). The "entry+N" offsets measured from `0x639cccb6` were two bytes off and are not used.
11. **`execute_msg` (`0x639cdb70`).** r3 is not an input: it is the literal `0x00c2019f` (pool word `0x639cdc14`). `r2` is the src_id (the "wrong src_id" line logs it); `[r1]` (u16) is the cateId. The third id `0x018c04d5` (tested at `0x639cdb90`) tail-branches to `0x639ca8a4`.
12. **Log gate of `0x639e2b60`.** The enable bytes are indexed by the incoming level, copied to `r5` at `0x639e2b72`: `r0+0x1804+r5*8` (`0x639e2b80..0x639e2b8c`) and `r0+0x186c+r5*8` (`0x639e2b8e..0x639e2b9c`). The category `0x68` in `r1` is not used. Three exits (`0x639e2b7e`, `0x639e2b8c`, `0x639e2b9c`) branch to `0x639e2c80`.
13. **Preconditions of rows 5 and 27.** The `handler empty` site `0x639ca726` (row 5) needs the `cbnz r0` at `0x639ca6b8` to be taken. The `handler finalize error` site `0x639cd158` (row 27) needs the `cbnz r4` at `0x639cd0ea` to be taken. Both were missing from the gate text.

## 10. Unresolved

- How `0x639cc638`, `0x639cccb4` and `0x639cdb70` are entered above the references listed in §8 (the callers in `0x639cc6f8` and `0x63d60ea6`, and the `imola::imola_dec_ctrl` vtable dispatch) is not traced. `0x639cd0d8` is reached only through the stub `0x63d613cc`, whose callers beyond `0x63d61b42` are not traced.
- The record beyond byte +1 (channel) and byte +2 (event id): the handler tests bytes 0..2 of its by-value r3 (`sp+0x1e4..0x1e6`). Byte 3 (`sp+0x1e7`) is loaded at `0x639cd060` and used as a multiplier (`mla r4,r2,r3,r4` with `r2 = 0x814`), not tested. No access to `sp+0x1eb` (entry+3) was found. The meaning of these bytes is not established.
- The state transitions behind the 15 event ids: the dispatcher only logs; no table in this band maps an id to a clone/transition.
- Method/class names: all identities are file-string level. The `imola_common_sm` RTTI names exist in the image; the `imola_dec_ctrl` and `imola_enc_ctrl` typeinfo words are cited in §8 only for the vtable slots named there.
- Runtime emission: the `0x639e2b60` gate was read at the level of its three exits and its enable-byte addresses. Whether a given build enables those bytes is a runtime property, not measured here.

## 11. Verification

- 34 ledger rows sorted by `ldr_va`; 34 distinct `ldr_va`, 34 distinct `add_va`, 34 distinct `string_va`;
  every `text` starts with one of the five prefixes and ends `0x0a`; every `transfer_target = 0x63d6c784`;
  `fn_size` distribution `656×15, 620×3, 612×3, 316×3, 504×2, 196×2, 184×2, 152×2, 348×1, 1060×1`; bands
  `imola-state-event` 15, `imola-state-clk` 4, `imola-common-remove` 3, `imola-state-finalize` 3, `imola-dec-open`
  3, `imola-common-create` 2, `imola-dec-exec` 2, `imola-common-fw` 1, `imola-state-init` 1 (sum 34).
- 10 consumer rows, one per host function, same keys as the E4032 consumer ledgers; the corrected entries (`0x639cc638`, `0x639cccb4`, `0x639cdb70`) and the extent of `0x639cdc34` are in `notes` and in the row `fn_size`.
- `tests/test_avcam_s2d_imola_nl_state.py` — runs on the committed artifacts only.
- `python3 loop/tools/avcam.py verify` — see the run log; the change adds three files under `docs/avcam-map/`,
  `docs/evidence/` and `tests/`, changes no shard entry and does not touch `docs/avcam-map/README.md`.
- The evidence record is **not** registered in `docs/map/sources/qemu-a6400.toml` in this change (that file is owned
  by the integration job).

**n.b.** The shard `2D` JSON (`S2D_codecs_raw_aif.json`) is untouched: this is an untagged band, not a shard item.
