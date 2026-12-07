# E4056 — S2D: the newline-terminated `[ENCSTATE_I]` process-event text and the bare `result_value` / `result_info` / `seq_id` result dumps on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` for the ledger census, the transfers and the wrapper tables, checked by an independent verifier (offline static re-derivation from the pinned image; no replay). The consumer prose was corrected after a re-check and has not been independently re-checked again.
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), **untagged newline band — not a shard item**. The shard JSON is
  untouched by this record; the band lives in the two ledgers below and here.
- **Artifacts (new):**
  - `docs/avcam-map/imola-nl-encstate-site-ledger.jsonl` — 42 rows, one per `LDR`+`ADD(pc)` pair.
  - `docs/avcam-map/imola-nl-encstate-consumers.jsonl` — 29 rows, one contract per host function (20 of them are
    the 88-byte `process event` wrappers).
  - `docs/evidence/4056-avcam-s2d-imola-nl-encstate.md` — this record.
  - `tests/test_avcam_s2d_imola_nl_encstate.py` — CI guard on the two committed ledgers (no image access).
- **Same shape as:** `docs/avcam-map/dechandler-nl-site-ledger.jsonl` / `dechandler-nl-consumers.jsonl` (E4032).
  `docs/avcam-map/README.md` is deliberately untouched (it conflicts with other pull requests); these new ledgers are
  described here only.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` (VA − base = file offset) |
| PIC pair index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` table `pair(ldr_va,add_va,pool_va,word,target)` |
| Function extents | `loop/scratch/avcam-map/avcam_map.sqlite` table `function(va,size,region,origins)` |
| Call index | `loop/scratch/avcam-map/avcam_map.sqlite` table `call_edge(site_va,caller_va,callee_va,kind)` |

Notes that cite `90d515cf...` in earlier records refer to a different image that is not on this server; nothing here is
carried over from it.

## 2. Scope and re-derived census

Scope, exactly: every `LDR`+`ADD(pc)` pair whose target bytes are printable, **end in `0x0a`**, and start with
`[ENCSTATE_I]`, `result_value:`, `result_info` or `seq_id`. These texts are invisible to the map DB:
`tools/research/avcam_image.py extract_strings` accepts `0x20..0x7e` only, so a trailing `0x0a` kills the run and no
`string`, `string_tag` or `string_ref` row exists for any of them. They were enumerated from the image bytes with my own
decoder and only then compared with the pair index.

Whole-image census (my decoder, not a VA window):

| Measure | Value |
| --- | --- |
| `LDR`-literal + `ADD(pc)` pairs decoded from the bytes (16-bit `ldr` and `ldr.w` forms, ADD immediately after the load) | 62,929 |
| … with a target that starts with one of the four prefixes and ends `0x0a` | **42** |
| distinct texts | **7** |
| distinct target VAs | **7** |
| distinct host functions | **29** (6 three-site dec dumps + 1 enc dump + 2 dec-state dumps + **20** wrappers) |
| rows in the pair index / rows whose five columns disagree with the bytes | 109,599 / **0** |
| band pairs missing from the index | 0 |

The 88-byte wrapper group is **20** functions, not 19: `0x639d9dc4 + 0x200*k` for k = 0..19, each with its own band site
at `+0x38` (`0x639d9dfc … 0x639dc3fc`). The other census numbers hold: 42 sites, 7 texts, 29 functions.

The 42 sites use only 7 of the prefix occurrences in the image. The bytes carry 26 occurrences of the four prefixes
(`[ENCSTATE_I]` 2, `result_value:` 7, `result_info` 8, `seq_id` 9), of which 22 are `0x0a`-terminated; the other
**15 LF-terminated occurrences are not the target of any `LDR`+`ADD(pc)` pair in this image** (for example
`result_value:0x%08x\n` at `0x63f5a89d/0x63f5a969/0x63f5aa45/0x63f5b7d1/0x63f5ba8b`, `result_info :0x%08x\n` at
`0x63f5a8d7/…`, and `seq_id` at `0x63f5f3a6`). Of the seven target VAs, **one** (`0x63f5713f`) starts a longer literal:
`result_value:0x%X result_info:0x%X seq_id:%d pic_id:%d\n`. The suffix VAs `0x63f57151` (`result_info:0x%X seq_id:%d pic_id:%d\n`)
and `0x63f57162` (`seq_id:%d pic_id:%d\n`) lie inside it and are **not** pair targets; they are not claimed by this record.

Bands used in the ledger (`band` key): `process-event-err` 20, `dec-event-result` 18, `enc-event-result` 1,
`dec-state-seq` 3 — sum 42.

## 3. Method

1. Decoded the whole image myself for the two literal-load forms (`0x4800`-mask `ldr Rd,[pc,#imm8]` and `0xF8DF`
   `ldr.w`), required the next instruction to be the 16-bit `add Rd,pc` (`h & 0xFF80 == 0x4400`, `Rm == 0xF`, `DN == 0`),
   recomputed `pool = align4(ldr+4) + imm*4`, read the pool word, recomputed `target = add + 4 + word` and read the bytes
   at the target. 62,929 pairs decoded; 42 hits for the four prefixes with the `0x0a` terminator.
2. For each of the 42 hits, compared `ldr_va/add_va/pool_va/word/target` with the pair index: 42/42 present and equal,
   **no false row and no missing row**. The index also stores pair shapes my strict decoder rejects (109,599 vs 62,929);
   that population difference is **not investigated** here and does not affect the 42 band rows.
3. Read every host body from the disassembly (`avdis.insns(a, b, detail=True)` on the function bodies only, never a
   whole-image sweep). Per site: the site's own transfer (the `bl`, or a `b` tail branch and the `bl` it reaches), the
   control-flow dominators of the site block (a CFG built from the body bytes), the register writers of `r1..r3` on the
   path that reaches the transfer, and the frame words `sp+0x0 .. sp+0x14`.
4. Re-derived the file string (`sp+0x8`), the source line (`sp+0xc`) and the format (`sp+0x10`) of every log block from the
   pool words and immediates of that block (`add rX,pc` + `ldr rX,[pc,#imm]`; `movw`/`mov.w` immediates).
5. Counted, for each host, the `bl` sites to `0x63d6c784`, the `bl 0x63d600d2` hand-off, and the stores whose base register
   is not `sp` (addresses only; their target objects were not resolved).

## 4. Per-site table

| site `ldr` / `add` | own transfer | text | `string_va` | host | line | value arg (last writer of the register stored at `sp+0x14`) |
| --- | --- | --- | --- | --- | --- | --- |
| `0x639c2860` / `0x639c2862` | `0x639c286c` (bl) | `result_value:0x%08x` | `0x63f5b8af` | `0x639c27f8` | 0x327 | `639c2866 ldrb r3, [r4, #3]` |
| `0x639c288c` / `0x639c288e` | `0x639c2898` (bl) | `result_info :0x%08x` | `0x63f5b8e7` | `0x639c27f8` | 0x328 | `639c2892 ldrh r3, [r4, #4]` |
| `0x639c28b8` / `0x639c28ba` | `0x639c28c4` (bl) | `seq_id      :0x%08x` | `0x63f56971` | `0x639c27f8` | 0x329 | `639c28be ldrb r3, [r4, #0xa]` |
| `0x639c2990` / `0x639c2992` | `0x639c299c` (bl) | `result_value:0x%08x` | `0x63f5b8af` | `0x639c2928` | 0x1f9 | `639c2996 ldrb r3, [r4, #3]` |
| `0x639c29bc` / `0x639c29be` | `0x639c29c8` (bl) | `result_info :0x%08x` | `0x63f5b8e7` | `0x639c2928` | 0x1fa | `639c29c2 ldrh r3, [r4, #4]` |
| `0x639c29e8` / `0x639c29ea` | `0x639c2ab4` (bl) | `seq_id      :0x%08x` | `0x63f56971` | `0x639c2928` | 0x1fb | `639c29ee ldrb r3, [r4, #0xa]` |
| `0x639c2b64` / `0x639c2b66` | `0x639c2b70` (bl) | `result_value:0x%08x` | `0x63f5b8af` | `0x639c2afc` | 0x1d4 | `639c2b6a ldrb r3, [r5, #3]` |
| `0x639c2b90` / `0x639c2b92` | `0x639c2b9c` (bl) | `result_info :0x%08x` | `0x63f5b8e7` | `0x639c2afc` | 0x1d5 | `639c2b96 ldrh r3, [r5, #4]` |
| `0x639c2bbc` / `0x639c2bbe` | `0x639c2c1e` (bl) | `seq_id      :0x%08x` | `0x63f56971` | `0x639c2afc` | 0x1d6 | `639c2bc2 ldrb r3, [r5, #0xa]` |
| `0x639c2cd0` / `0x639c2cd2` | `0x639c2cdc` (bl) | `result_value:0x%08x` | `0x63f5b8af` | `0x639c2c68` | 0x347 | `639c2cd6 ldrb r3, [r6, #3]` |
| `0x639c2cfc` / `0x639c2cfe` | `0x639c2d08` (bl) | `result_info :0x%08x` | `0x63f5b8e7` | `0x639c2c68` | 0x348 | `639c2d02 ldrh r3, [r6, #4]` |
| `0x639c2d28` / `0x639c2d2a` | `0x639c3056` (bl) | `seq_id      :0x%08x` | `0x63f56971` | `0x639c2c68` | 0x349 | `639c2d2e ldrb r3, [r6, #0xa]` |
| `0x639c3144` / `0x639c3146` | `0x639c3150` (bl) | `result_value:0x%08x` | `0x63f5b8af` | `0x639c30dc` | 0x235 | `639c314a ldrb r3, [r5, #3]` |
| `0x639c3170` / `0x639c3172` | `0x639c317c` (bl) | `result_info :0x%08x` | `0x63f5b8e7` | `0x639c30dc` | 0x236 | `639c3176 ldrh r3, [r5, #4]` |
| `0x639c319c` / `0x639c319e` | `0x639c3350` (bl) | `seq_id      :0x%08x` | `0x63f56971` | `0x639c30dc` | 0x237 | `639c31a2 ldrb r3, [r5, #0xa]` |
| `0x639c3420` / `0x639c3422` | `0x639c342c` (bl) | `result_value:0x%08x` | `0x63f5b8af` | `0x639c33b4` | 0x28d | `639c3426 ldrb r3, [r6, #3]` |
| `0x639c344c` / `0x639c344e` | `0x639c3458` (bl) | `result_info :0x%08x` | `0x63f5b8e7` | `0x639c33b4` | 0x28e | `639c3452 ldrh r3, [r6, #4]` |
| `0x639c3478` / `0x639c347a` | `0x639c37ac` (bl) | `seq_id      :0x%08x` | `0x63f56971` | `0x639c33b4` | 0x28f | `639c347e ldrb r3, [r6, #0xa]` |
| `0x639c4fbe` / `0x639c4fc0` | `0x639c4fd6` (bl) | `result_value:0x%X result_info:0x%X seq_id:%d pic_id:%d` (one line) | `0x63f5713f` | `0x639c4f28` | 0x343 | `639c4fc4 ldrb r3, [r6, #3]` |
| `0x639d58a4` / `0x639d58a6` | `0x639d58b2` (bl) | `seq_id        :0x%08x` | `0x63f5c7a5` | `0x639d5540` | 0x5a6 | `639d58aa ldrb.w r3, [sp, #0x1c]` |
| `0x639d6090` / `0x639d6092` | `0x639d609e` (bl) | `seq_id           :0x%08x` | `0x63f5b9ab` | `0x639d600c` | 0x8be | `639d6096 ldrb.w r3, [sp, #0x20]` |
| `0x639d63c8` / `0x639d63ca` | `0x639d63d6` (bl) | `seq_id           :0x%08x` | `0x63f5b9ab` | `0x639d600c` | 0x8e2 | `639d63ce ldrb.w r3, [sp, #0x20]` |
| `0x639d9dfc` / `0x639d9dfe` | `0x639d9e04` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639d9dc4` | 0x104 | `639d9dd6 mov r4, r0` |
| `0x639d9ffc` / `0x639d9ffe` | `0x639da004` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639d9fc4` | 0x104 | `639d9fd6 mov r4, r0` |
| `0x639da1fc` / `0x639da1fe` | `0x639da204` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639da1c4` | 0x104 | `639da1d6 mov r4, r0` |
| `0x639da3fc` / `0x639da3fe` | `0x639da404` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639da3c4` | 0x104 | `639da3d6 mov r4, r0` |
| `0x639da5fc` / `0x639da5fe` | `0x639da604` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639da5c4` | 0x104 | `639da5d6 mov r4, r0` |
| `0x639da7fc` / `0x639da7fe` | `0x639da804` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639da7c4` | 0x104 | `639da7d6 mov r4, r0` |
| `0x639da9fc` / `0x639da9fe` | `0x639daa04` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639da9c4` | 0x104 | `639da9d6 mov r4, r0` |
| `0x639dabfc` / `0x639dabfe` | `0x639dac04` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639dabc4` | 0x104 | `639dabd6 mov r4, r0` |
| `0x639dadfc` / `0x639dadfe` | `0x639dae04` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639dadc4` | 0x104 | `639dadd6 mov r4, r0` |
| `0x639daffc` / `0x639daffe` | `0x639db004` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639dafc4` | 0x104 | `639dafd6 mov r4, r0` |
| `0x639db1fc` / `0x639db1fe` | `0x639db204` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639db1c4` | 0x104 | `639db1d6 mov r4, r0` |
| `0x639db3fc` / `0x639db3fe` | `0x639db404` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639db3c4` | 0x104 | `639db3d6 mov r4, r0` |
| `0x639db5fc` / `0x639db5fe` | `0x639db604` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639db5c4` | 0x104 | `639db5d6 mov r4, r0` |
| `0x639db7fc` / `0x639db7fe` | `0x639db804` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639db7c4` | 0x104 | `639db7d6 mov r4, r0` |
| `0x639db9fc` / `0x639db9fe` | `0x639dba04` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639db9c4` | 0x104 | `639db9d6 mov r4, r0` |
| `0x639dbbfc` / `0x639dbbfe` | `0x639dbc04` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639dbbc4` | 0x104 | `639dbbd6 mov r4, r0` |
| `0x639dbdfc` / `0x639dbdfe` | `0x639dbe04` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639dbdc4` | 0x104 | `639dbdd6 mov r4, r0` |
| `0x639dbffc` / `0x639dbffe` | `0x639dc004` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639dbfc4` | 0x104 | `639dbfd6 mov r4, r0` |
| `0x639dc1fc` / `0x639dc1fe` | `0x639dc204` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639dc1c4` | 0x104 | `639dc1d6 mov r4, r0` |
| `0x639dc3fc` / `0x639dc3fe` | `0x639dc404` (bl) | `[ENCSTATE_I]process event err, result : 0x%X` | `0x63f5db2c` | `0x639dc3c4` | 0x104 | `639dc3d6 mov r4, r0` |

Every one of the 42 transfers reaches `0x63d6c784`; none reaches the `0x63c26e94` discard stub. Five sites
(`0x639c29e8`, `0x639c2bbc`, `0x639c2d28`, `0x639c319c`, `0x639c3478`) do not branch to the wrapper directly: their own
transfer is a `b`/`b.w` tail branch into a shared block that then executes the `bl 0x63d6c784`. Those five shared blocks
(`0x639c2ab4`, `0x639c2c1e`, `0x639c3056`, `0x639c3350`, `0x639c37ac`) are also reached by the fall-through of an
`IMOLA CMD QUEUE UNDERFLOW` block, so the frame at the `bl` is the band frame on the `b` path and the underflow frame on
the fall-through path (the fall-in was read for `0x639c2ab4` only; the other four carry the underflow frame words in the
code immediately above their `bl`). Each such row names both addresses in `notes`. The value-arg column of the ledger rows 20–22 is the
frame byte read from `[sp,#0x1c]` (row 20) or `[sp,#0x20]` (rows 21, 22); the origin of that byte is not followed (§11).

## 5. Transfer and sink

`0x63d6c784` is the live formatter shim (`0x63d6c784..0x63d6c7aa`, calls `0x639e2b60`; taken from E4032 §5.4, not re-read in
this pass). `0x639e2b60`, re-read from the bytes in this pass: it loads `logger+0x1908` (`ldrb [r0+0x1908]`, `cmp`, `bne`
to the epilogue `0x639e2c80`), then tests **two enable bytes indexed by the incoming `r2`** (`mov r5,r2` at `0x639e2b72`):
`logger + 0x1804 + r2*8` (`add.w r3,r5,#0x300` … `ldrb [r3,#4]` at `0x639e2b88`) and `logger + 0x186c + r2*8`
(`add.w r3,r5,#0x308` / `adds #5` … `ldrb [r3,#4]` at `0x639e2b98`). Either byte zero branches to `0x639e2c80`. The category
`0x68` (r1) is not an index of these bytes. Three exits (`0x639e2b7e`, `0x639e2b8c`, `0x639e2b9c`) reach the epilogue. The
formatting paths call `0x639e2b10` (`bl` at `0x639e2bce`, and at `0x639e2c26` under a condition), and `0x639e2854` is called
from `0x639e2b60` itself at `0x639e2c70`, not from `0x639e2b10`. The band is therefore live and recoverable at runtime
through the logger object, provided the enable bytes are set.

## 6. The 88-byte group: 20 per-event entries, not a shared veneer

Re-read from the bytes for all 20 wrappers (k = 0..19, `w = 0x639d9dc4 + 0x200*k`):

- **Body:** code `0x50` bytes (`w..w+0x4f`), then two pool words at `w+0x50` and `w+0x54` (the file and format
  literals), 88 bytes in total. The band `ldr` is at `w+0x38` (`0x639d9dfc` for k = 0). Sequence (k = 0): `push {r4,lr}`;
  `mov r4,r1`; `sub sp,#0x18`; `ldr r0,[r0]`; `bl 0x63d69548`; `mov r1,r4`; `bl 0x639d9c1c`; `mov r4,r0`; `cbz r0` at
  `w+0x14`; `cmp r0,#1` at `w+0x16`; `beq` at `w+0x18`; the log block (`movs r3,#4`/`str [sp]`, `subs r3,#5`/`str [sp,#4]`,
  file at `sp+8`, `mov.w r3,#0x104`/`str [sp,#0xc]`, format at `sp+0x10`, `str r4,[sp,#0x14]`, `movs r3,#1`) and
  `bl 0x63d6c784` at `w+0x40`; `movs r0,#0` at `w+0x44` (error); `movs r0,#1` at `w+0x48` (status 0 or 1);
  `add sp,#0x18` at `w+0x4c`; `pop {r4,pc}` at `w+0x4e`. The 20 bodies have the same shape at the same offsets.
- **Copy:** each wrapper calls its own copy at `w - 0x1a8` = `0x639d9c1c + 0x200*k` (the `bl` at `w+0xe`).
- **Transfer table:** each copy loads its table with `ldr r1,[pc,#imm]` at copy+0x80 and `add r1,pc` at copy+0x8a; the table is
  `0x645710dc + 0x9c*idx` with `idx` = 4, 17, 6, 3, 0, 13, 1, 12, 2, 8, 9, 15, 10, 11, 7, 18, 14, 16, 5, 19 for k = 0..19
  (for example `0x639d9dc4` → `0x6457134c`, `0x639dc3c4` → `0x64571c70`). The per-event identity lives in the instantiation (the table and the copy), not in a
  register.
- **Register contract.** `r0` = pointer to the state-machine object (the wrapper dereferences it: `ldr r0,[r0]`), `r1` =
  pointer to the event payload (moved to `r4` and forwarded). **No register carries the event id.**
- **Return contract (wrapper).** Status (the copy's `r0`) 0 or 1 → returns 1; any other value → the log block and `movs r0,#0`.
- **Leaf `0x63d69548`.** A separate 2-byte `bx lr` at `0x63d69548`. It is **not** the tail of `0x63d6953c`, which is
  `push {r3,lr}; ldr r0,[r0]; bl 0x63d6bc96; movs r0,#1; pop {r3,pc}` and ends at `0x63d69546`. `bx lr` returns `r0`
  unchanged. The call index has **21** `bl` sites to `0x63d69548`: the 20 wrappers and `0x63d699f2` (caller `0x63d699ec`).
- **Event id (dispatcher).** The dispatcher entry is `0x639e0cd4` (`ldr r3,[r0]`). It has **no `bl` caller** in the call index; its only in-image
  reference is the `b.w 0x639e0cd4` at `0x639d6adc`, a tail branch from the function whose row is `0x639d6a4a` (true entry
  `0x639d6a48` per S1; that function's name was not re-verified here). Inside the dispatcher: `ldr r2,[r3]` (state word
  `[[r0]]`), `ldr r3,[r1,#8]` (header) compared with `r2` (`bne.w` to `0x639e1082`), `ldrh r3,[r1,#2]` at `0x639e0ce8`
  (event id), then a compare tree. The cases, with the `bl` that calls each wrapper:
  - `0x100` → `0x639dc3c4` (`bl` at `0x639e0d7a`); `0x102` → `0x639dbbc4` (`0x639e0e52`); `0x104` → `0x639db9c4` (`0x639e0e88`);
    `0x105` → `0x639dbdc4` (`0x639e0e1c`); `0x106` → `0x639dc1c4` (`0x639e0db0`); `0x107` → `0x639db3c4` (`0x639e0f00`);
    `0x108` → `0x639dadc4` (`0x639e0fa2`); `0x109` → `0x639db1c4` (`0x639e0f36`); `0x10c` → `0x639dafc4` (`0x639e0f6c`).
  - `0x101` → `0x639dbfc4` (`0x639e0de6`).
  - `0x103` → `0x639db5c4` (`bl` at `0x639e0ee4`) when the byte `[r1+0x1c]` (`ldrb` at `0x639e0e9c`) is non-zero (`cbnz` at `0x639e0e9e`), else `0x639db7c4`
    (`bl` at `0x639e0ea6`).
  - `0x501` → `0x639da5c4` (`bl` at `0x639e1004`, reached by `b 0x639e0d48` → `0x639e0ff4`; no log line).
  - **`0x10a` and `0x10b` call no wrapper.** `0x10a` (`beq` at `0x639e0d1e`) logs at `0x639e0fa8` and branches to `0x639e0fe6`;
    `0x10b` (`blo` at `0x639e0d3a`) logs at `0x639e0fc8`; both reach `bl 0x63d6c784` at `0x639e0fee`, then `b 0x639e1082`.
  - Seven wrappers have no statically encoded id: `0x639d9dc4`, `0x639d9fc4`, `0x639da1c4`, `0x639da3c4`, `0x639da7c4`,
    `0x639da9c4`, `0x639dabc4`. `0x639d9dc4` has 38 `bl` sites in 18 callers (one of them the dispatcher, at `0x639e107e`);
    the others have 1 or 2 callers in the call index (listed per row in the consumers ledger).

## 7. The nine dec/enc/state result dumps

Each row was read from its own bytes: banner (first log of the function, format at `sp+0x10`), the status compare and the
branch that guards the band sites, the band lines (`sp+0xc`), the number of `bl 0x63d6c784` sites, the `bl 0x63d600d2`
hand-off where present, and the stores whose base is not `sp` (listed by address in the consumers ledger).

| fn | size | banner / first log | guard of the band sites | band lines | `bl 0x63d6c784` sites | `bl 0x63d600d2` hand-off |
| --- | --- | --- | --- | --- | --- | --- |
| `0x639c27f8` | 304 | `dec_fmc_tx_stop_done error` (L0x326) | `cmp r3,#9` @`0x639c2816`, `beq` @`0x639c2818` not taken | 0x327..0x329 | 4 | `0x639c28cc` |
| `0x639c2928` | 468 | `dec_vld_done error` (L0x1f8) | `cmp r3,#5` @`0x639c2946`, `beq` @`0x639c2948` | 0x1f9..0x1fb | 4 (one shared with underflow) | `0x639c29fc` |
| `0x639c2afc` | 364 | `dec_start_done error` (L0x1d3) | `cmp r3,#4` @`0x639c2b1a`, `beq` @`0x639c2b1c` | 0x1d4..0x1d6 | 4 (one shared with underflow) | `0x639c2bcc` |
| `0x639c2c68` | 1140 | `dec_parse_done error` (L0x346) | `cmp r3,#0xa` @`0x639c2c86`, `beq` @`0x639c2c88` | 0x347..0x349 | 12 (one shared with underflow) | `0x639c2d3c` |
| `0x639c30dc` | 728 | `dec_stop_done error` (L0x234) | `cmp r3,#7` @`0x639c30fa`, `beq` @`0x639c30fc` | 0x235..0x237 | 8 (one shared with underflow) | `0x639c31b0` |
| `0x639c33b4` | 1152 | `dec_fmc_tx_done error` (L0x28c) | `cmp r3,#8` @`0x639c33d6`, `beq` @`0x639c33d8` | 0x28d..0x28f | 12 (one shared with underflow) | `0x639c34ac` |
| `0x639c4f28` (enc) | 2448 | `bso_done error, reslut_id:0x%X` (L0x342) | `cmp r3,#2` @`0x639c4f72`, `beq` @`0x639c4f74` | 0x343 (one combined line) | 25 | none |
| `0x639d5540` | 1628 | first log `[IMLDECSTAT]insert_decoding_id_map(SECOND) NG` (L0x560) | UNRESOLVED | 0x5a6 (seq_id, sp+0x1c) | 19 | none |
| `0x639d600c` | 1840 | first log `seq_id           :0x%08x` (L0x8be) | `cmp.w r8,#0` @`0x639d6064`, `bne.w` @`0x639d6068` not taken; `cmp r3,#1` @`0x639d6378`, `bne.w` @`0x639d637a` not taken | 0x8be and 0x8e2 (seq_id, sp+0x20) | 29 | none |

What is established per function, and nothing beyond it:

- `0x639c27f8`: three band lines after the banner; the hand-off at `0x639c28cc` is followed by `strb r6+0`, `str (writeback) r1-0x10`,
  `strh r6+2`, `strb r6+4` (the three-field copy plus one unclassified store).
- `0x639c2928`, `0x639c2c68`, `0x639c30dc`, `0x639c33b4`: the hand-off is followed by stores through the caller's
  pointer at offsets beyond four, and by block writes (`stm` through `r7`; a 0x200-byte `bl` in `0x639c2c68`). The caller buffer's writes reach `+0x27b` in `0x639c2928`, `+0x2b3` in `0x639c2c68` and `+0xd` in `0x639c33b4`; the extent in `0x639c30dc` is UNRESOLVED.
- `0x639c2afc`: the hand-off at `0x639c2bcc` is followed by `strb r6+0`, `str (writeback) r1-0x10`, `strh r6+2`, `strb r6+4`.
- Shared underflow sinks: in `0x639c2928`, `0x639c2afc`, `0x639c2c68`, `0x639c30dc`, `0x639c33b4` one of the `bl` sites
  is the shared sink of an `IMOLA CMD QUEUE UNDERFLOW` block (fall-through frame, source lines 0x220, 0x1e5, 0x3b0, 0x278, 0x310).
- `0x639c4f28`: no `bl 0x63d600d2`; 25 `bl` sites, 10 stores through non-`sp` bases (listed by address).
- `0x639d5540`: `strd r2,r3,[r6]` at `0x639d5880` precedes the seq_id site (`bl` at `0x639d58b2`); the return paths were not read (`movs r0,#1` at `0x639d5868` is not a return site).
- `0x639d600c`: the two seq_id sites use frame bytes `sp+0x20` (`ldrb.w [sp,#0x20]` at `0x639d6096` and `0x639d63ce`);
  the return paths were not read (`movs r0,#1` at `0x639d6252` and `0x639d658a` are not return sites).
- Return contracts of `0x639c27f8`..`0x639c33b4` and `0x639c4f28` were **not read** and are unresolved.

## 8. Argument contract of the log frame

Every site fills the same six words: `sp+0x0` level word (for the rows read: `movs r5/r6,#3` in the dec dumps of
`0x639c27f8`..`0x639c33b4`; `mov.w r8,#5` for row 20, `movs r6,#5` for row 22, `4` for the wrappers via `movs r3,#4`),
`sp+0x4` the sign-extended channel byte (`ldrsb [[r4]]` in rows 20-22; the wrappers use the constant `-1`, from `subs r3,#5`),
`sp+0x8` the source-file string, `sp+0xc` `__LINE__` (a `movw`/`mov.w` immediate), `sp+0x10` the format string,
`sp+0x14` the value word. Registers at the `bl 0x63d6c784`: `r0` = the shared log-module object returned by `bl 0x639e2ac4`;
`r1` = `0x68` (movs at every site); `r2` = `0` (the dec dumps `0x639c27f8`..`0x639c4f28` and the wrappers) or `3`
(`0x639d5540` row 20 `movs r2,#3`, `0x639d600c` rows 21 and 22); `r3` = the fourth argument, which is **not** the `sp+0`
level word: `2` (all rows of `0x639c27f8`..`0x639c4f28`, including the five tail rows), `6` (rows 20 and 21, `movs r3,#6`
just before the `bl`), `3` (row 22, `mov r3,r2` with `r2 = 3`), `1` (the 20 wrappers, `movs r3,#1`).

The frame words of the 42 rows are listed in the site ledger (`stack_args`, `sp+0x0..0x14` only). Stores through non-`sp`
bases in the host functions are listed by address in the consumers ledger; their targets were not resolved.

## 9. Reachability

All 42 sites are in live, statically called functions, except the dispatcher's entry, which has no `bl` caller (§6): the
20 wrappers have 1..38 in-image `bl` call sites (`0x639d9dc4` 38, the rest 1 or 2), and the dispatcher `0x639e0cd4` is
reached from the `b.w` at `0x639d6adc` (§6). The dec dump trio of each event is reached from in-image `bl` callers (the
`reachable_by` key of each row). Nothing here was executed; the sink chain is established statically, as in E4032.

## 10. Corrections

Each item of the independent verifier list (not kept in the repository, items 2–11) was confirmed or refuted in
the bytes before this revision:

1. **Wrapper count.** 20 wrapper functions, not 19 (§2). Upheld.
2. **Dispatcher cases (verifier item 2).** Upheld: `0x10a` and `0x10b` call no wrapper; only `0x501` reaches
   `bl 0x639da5c4` (`0x639e0ff4..0x639e1004`), with no log. Ids with a wrapper: `0x100..0x109`, `0x10c`, `0x501`, with `0x103`
   selecting between two wrappers (§6). The sentence that every case calls a distinct wrapper is removed.
3. **Copy tables (item 3).** Upheld: the table is `0x645710dc + 0x9c*idx` with the index list of §6, not `+0x9c*k`. The
   copy address `wrapper-0x1a8 = 0x639d9c1c + 0x200*k` is correct.
4. **Dispatcher entry (item 4).** Upheld: the entry is `0x639e0cd4`; the `b.w` at `0x639d6adc` is a tail branch, not a `bl`.
5. **Dec dump shape (item 5).** Upheld: the shape is per function (§7). The success copies are not "four fields"; the
   hand-off is followed by stores through the caller's pointer (c1 and c3: three field stores plus one writeback store; block writes in `0x639c2928` and `0x639c2c68`).
6. **Log counts of the dec/enc dumps, item 6.** Upheld: `0x639c4f28` 25 sites, `0x639d5540` 19, `0x639d600c` 29; stores
   through non-`sp` bases exist in all three (c7, c8, c9), so "no store outside the frame" is removed.
7. **Ledger `stack_args` (item 7).** Upheld: only `sp+0x0..0x14` are kept for every row.
8. **`0x63d69548` (item 8).** Upheld: a separate `bx lr` leaf (§6), 21 `bl` sites; `0x639d9dc4` has 38 `bl` sites in 18
   callers, not one.
9. **Non-targeted examples, string count, code size (item 9).** Upheld: `0x63f5b8af` and `0x63f5b8e7` are targets and are
   removed from the non-targeted examples (§2); one of the seven targets (`0x63f5713f`) starts a combined literal (§2); the
   number of distinct `string_va` is 7; the wrapper code is `0x50` bytes plus 2 pool words (§6).
10. **Gates and writers (item 10).** Upheld: `r2` is `0` or `3` (never `2`); `r3` is `2`, `6`, `3` or `1` (§8); the ledger
    `gate` fields now name the guard of each row (cbz/cmp/beq for the wrappers; the `cmp`/`bne.w` of rows 20–22).
11. **Logger enable bytes (item 11).** Upheld: the enable bytes are indexed by the incoming `r2` (§5), and
    `0x639e2854` is called from `0x639e2b60` at `0x639e2c70`. The sibling claim "all reach `0x639e2b10`" is not present here.

## 11. Unresolved

- The event ids of the seven wrappers `0x639d9dc4`, `0x639d9fc4`, `0x639da1c4`, `0x639da3c4`, `0x639da7c4`, `0x639da9c4`,
  `0x639dabc4` (no dispatcher case calls them; the state-transition callers are listed in the consumers ledger).
- The owner name of the `b.w 0x639e0cd4` at `0x639d6adc` (row `0x639d6a4a`; the verifier's `[IMLENCCTRL]execute_msg` is
  not re-verified here).
- The origin of the row 21 and 22 frame byte `sp+0x20` was not followed. Row 20's `sp+0x1c` is `ldrb r3,[r3]` at `0x639d55dc` on `r4+0x44f60`, stored to `sp+0x1c` by `strb` at `0x639d55de`.
- The return contracts of `0x639c27f8`, `0x639c2928`, `0x639c2afc`, `0x639c2c68`, `0x639c30dc`, `0x639c33b4`, `0x639c4f28`,
  and the return paths of `0x639d5540` and `0x639d600c`.
- The targets of the non-`sp` stores in the host functions (consumers ledger, `outputs`); the success-buffer size.
- The frame at each shared underflow sink (`0x639c2ab4`, `0x639c2c1e`, `0x639c3056`, `0x639c3350`, `0x639c37ac`) on the
  underflow path is read as the fall-through frame only.
- The semantics of `0x63d600c8`/`0x63d600d2`/`0x63d600ec` and of the 39-word transition tables (`0x645710dc`, stride `0x9c`).
- The `0x9c` table contents and the body of each copy at `wrapper-0x1a8` were not read beyond the `add r1,pc` pair.

## 12. Verification

- 42 rows, sorted by `ldr_va`, 42 distinct `ldr_va`/`add_va`, 7 distinct `string_va`, 7 distinct texts, 29 distinct `fn_va`;
  every `text` starts with one of the four prefixes and ends `\n`; every `transfer_target` = `0x63d6c784`.
- 29 consumer rows, one per host function; the 20 wrapper rows carry `fn_size: 88`; the consumer `calls` lists equal the
  `bl`/`b` targets read from each body.
- Wrapper shape (`cbz r0` at `w+0x14`, `cmp r0,#1` at `w+0x16`, `beq` at `w+0x18`) checked for all 20 wrappers.
- Table indices and copy addresses computed from the `add r1,pc` pair of each copy (script in the working folder, not kept).
- `tests/test_avcam_s2d_imola_nl_encstate.py` — artifact-only checks (counts, uniqueness, prefixes, `0x0a` suffix, required
  keys, sink target, dispatcher ids, table indices, frame words).
- `python3 loop/tools/avcam.py verify` on this change.
