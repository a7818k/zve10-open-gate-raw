# E4039 — Shard S2A `STATECACHE`: the newline-terminated `[STATECACHE]` avsc_open_param band (`statecache-nl-a`) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2A` (`S2A`), band `statecache-nl-a` — 38 sites of one function
- **Artifacts:** `docs/avcam-map/statecache-nl-a-site-ledger.jsonl` (38 rows),
  `docs/avcam-map/statecache-nl-a-params.jsonl` (67 field rows), `docs/avcam-map/statecache-nl-a-consumers.jsonl` (1 row)
- **Registration:** these are four new files and E4039 is not yet listed in any map area's `records`
  list, so `python3 -m tools.research.ci_check --summary` fails `guardrail_tests` ("evidence file
  4039-… belongs to no map area") and `status_svg_sync` / the two dashboard tests (evidence count
  1803 vs 1804) until the parent registers E4039 in `docs/map/sources/qemu-a6400.toml` and regenerates
  the generated map pages and `docs/images/research-status.svg` (plus the README cache buster) — those
  are generated files this slice must not edit. `python3 loop/tools/avcam.py verify --tree
  loop/scratch/avcam-map/wt/nl-a` reports **0 FAIL, 0 WARN** (4 files); with this record absent the
  same tree passes `ci_check` 6/6, so the two failures are exactly the missing registration.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 LDR+ADD pairs) |
| Cut file | `loop/scratch/avcam-map/statecache-nl/scope/a.jsonl` (38 sites, authoritative) |

Notes that cite `90d515cf…` describe a different image and are not used here.

## 2. Scope

The band is the `[STATECACHE]` avsc_open_param dump of **one** function, `0x6369bf28` (index
row: size 2232), LDR range `0x6369bf50..0x6369c720`, all 38 transfers `bl 0x63d6c784`.

| Text VA | Text | Sites |
| --- | --- | --- |
| `0x63ecb96a` | `[STATECACHE]=== avsc_open_param ===\n` | 1 |
| `0x63ecb98f` … `0x63ecc058` | 37 `[STATECACHE]<field>= 0x%x\n` / `= 0x%x(%u)\n` lines | 37 |
| **Total** | | **38** |

Every text ends `0x0a`, so `tools/research/avcam_image.py extract_strings` (which accepts
`0x20..0x7e`) has no `string` row for it and the map DB has no `string_tag`/`string_ref` row
for any of the 38 VAs. The 31 `[STATECACHE]` rows the map DB *does* hold
(`0x63ecb37b..0x63eccb4a`, `ENC_OPEN`, `ENC_STOP_COMP`, …) are different, newline-free
strings; none of them is re-claimed here.

Specifier census: **7** texts carry one conversion (`0x%x`: videoEsBufferTopAddress,
audioEsBufferTopAddress, metaInfoTableTopAddress, videoInfoTableTopAddress,
audioInfoTableTopAddress, hostStatusAddress, avconStatusAddress) and **30** carry two
(`0x%x(%u)`), i.e. 67 format specifiers in total — one `params` row each.

Field names are taken verbatim from the format text, including the image's own spelling
`recordingDuraionGuaranteed`.

## 3. Method

1. The 38 sites come from the independent LDR+ADD(pc) pair index, not from Ghidra's function
   table; `scope/a.jsonl` is the cut.
2. Each ledger row re-derives its pair from the image bytes: the `ldr`/`ldr.w [pc,#imm]`
   literal, its pool word, the same-register `add`/`add.w pc`, and the target
   `word + add_va + 4`; the NUL-terminated bytes there are exactly the quoted text. The 38
   format pool words are consecutive, `0x6369c748..0x6369c7dc`, one per site, each used once.
3. Every transfer is read at its own address; r0–r3 and every stack word are resolved by a
   backward last-writer walk that stops at a call barrier for `r0..r3`/`ip`/`lr` and
   continues through it for the callee-saved `r4..r11` (the logger object lives in `r8` and
   the level value crosses the level getter, so a naive stop-at-`bl` scan mis-attributes
   both).
4. The sink is read from its own body, one level at a time (0x63d6c784 → 0x639e2b60 →
   {0x639e2b10, 0x639e2854}; the queueing `bl 0x639e2854` is at 0x639e2c70 inside
   0x639e2b60, not inside 0x639e2b10), and the frame offsets are recomputed rather than
   copied.
5. The consumer identity is re-derived from the strings the function itself stores, and the
   callee is read in the caller to place the dump in the routine.

## 4. Transfers and sink

All 38 transfers are direct `bl 0x63d6c784`; there is no `b`, `b.w` or tail join in the band,
and no second sink. `0x63d6c784` is a **live** logger wrapper (it does *not* contain the
`0x63c26e94` discard stub of the `[VDF-ABT]` band, E4036):

```
63d6c784 push {r4,r5,r6,lr}; sub sp,#0x20
63d6c78a ldrsb.w r5,[sp,#0x34]      ; caller [sp+4], the level
63d6c78e ldr r6,[sp,#0x30]          ; caller [sp]
...   caller [sp+8]/[sp+0xc]/[sp+0x10] -> [sp,#0x38]/[sp,#0x3c]/[sp,#0x40]
63d6c788 add r4,sp,#0x44            ; vararg list = caller [sp+0x14]
63d6c7a4 bl 0x639e2b60
```

so caller `[sp+k]` reaches the formatter as `[sp+0x30+k]`. `0x639e2b60` (296 B body,
`push.w` at `0x639e2b60` to the `pop.w` at `0x639e2c84`; the map-DB row says 492 B and
runs on into the unindexed routine at `0x639e2c8c`, a separate function that loads
`'ZIMA_AVC'`) is the suppression check plus header copy: it drops the record at `0x639e2c80` when
`logger+0x1908` (0x639e2b7c/0x639e2b7e) or either enable-table byte is zero. The enable
table is indexed by the *call's* `r2` (`0x639e2b72 mov r5,r2`), not by the category `r1`
(`0x639e2b6c mov r6,r1`): `logger+0x1814 = (2+0x300)*8+4` and
`logger+0x187c = (2+0x30d)*8+4` for this band (beq 0x639e2b8c/0x639e2b9c). The category
`0x57` only selects the 0x18-byte queue record (`0x639e2c56 movs r3,#0x18; muls r3,r6,r3`).
This differs from the numbers in E4032/E4036, which are derived from the category; they are
not repeated here. Otherwise it fills the header block at `[sp,#0x228]`
{`r2`, `r3`, caller `[sp]`} with the level byte at `[sp,#0x234]`, and calls `0x639e2b10`
with `(logger, header, caller [sp+8] file, caller [sp+0xc] line, caller [sp+0x10] format,
caller [sp+0x14] vararg list, buffer)`. `0x639e2b10` first tests the header's first word
(`0x639e2b26 ldr r3,[r5]`, `0x639e2b2a cbnz 0x639e2b46`): only when it is 0 does it emit the
`'[file:%s][L:%d]'` prefix (0x63f606a1). This band passes `r2 = 2` into the header's first word,
so the prefix is **skipped** and only `vsnprintf` (0x63ace2fc) runs into the 0x200-byte buffer
at `sp+0x14` (cleared by `0x639e2bb6 blx 0x63ac8054` with `r0=sp+0x14`, `r1=0`, `r2=0x200`); after it returns,
`0x639e2c70 bl 0x639e2854` (178 B) queues the record. `terminal_va` in the ledger is that
last routine, `0x639e2854`, and it is reached from `0x639e2b60`, not from `0x639e2b10`.

## 5. Argument contract

Every site has the same shape, and the whole function has exactly **one branch**
(`0x6369bf6e beq.w 0x6369c73e`), so there is no per-site control flow to reconstruct:

| Slot | Value | Evidence |
| --- | --- | --- |
| `r0` | logger object from `bl 0x639e2ac4`, moved down `r8` | 38 × `bl 0x639e2ac4` + `mov r8,r0` + `mov r0,r8` |
| `r1` | `0x57` (category index; `0x18*0x57` record) | `movs r1,#0x57`, all 38 blocks |
| `r2` | `2` (copied to the header at `[sp,#0x228]`, also the `cmp r5,#2` sub-index) | `movs r2,#2` |
| `r3` | `2` (`mov r3,r2`; header word `[sp,#0x22c]`) | `mov r3,r2` |
| `[sp]` | constant `1` (`r5`, set once at `0x6369bf3c`) → header word `[sp,#0x230]` | `str r5,[sp]` |
| `[sp+4]` | log level: `sxtb` of `[[arg0+4]+4]` (`ldr r3,[arg0,#4]`; `ldr r0,[r3]`; `0x63c277ea` = `ldr r0,[r0,#4]`) → header byte `[sp,#0x234]` | 38 × `str r0,[sp,#4]` |
| `[sp+8]` | source file `0x63ecb337` `'enc/sfmc_enc_state_cacherec.cpp'` | `ldr`+`add pc` at `0x6369bf36/0x6369bf3e` |
| `[sp+0xc]` | `__LINE__`: 1022 (banner), then 1027…1063 | `movw`/`mov` immediate, one per block |
| `[sp+0x10]` | format pointer (the LDR+ADD pair) | per site |
| `[sp+0x14]` | vararg 0 = the field | per site |
| `[sp+0x18]` | vararg 1 = the **same** register value, second conversion of `(%u)` | 30 sites |

**Gate.** Site 1 (the banner) has no gate: it is the first log block of the function,
immediately after `push.w`/`sub sp,#0x20`. The 37 field sites share one dominating gate,
`0x6369bf6c cmp r6,#0` / `0x6369bf6e beq.w 0x6369c73e`: `r6` is `*(arg1+4)` loaded at
`0x6369bf6a ldr r6,[r6,#4]`, and a null pointer jumps to the epilogue, so the banner is
logged and all 37 field lines are skipped. Nothing else branches.

**Where the field comes from.** `r6` is *one* dereference away from the argument:
`0x6369bf2e mov r6,r1` then `0x6369bf6a ldr r6,[r6,#4]`. All 37 loads are `[r6+#imm]`
(no second indirection), so `struct_offset == load_offset` for every row, and the base is
recorded as `*(arg1+4)`. Widths are the load widths (32 / 16 / 8, all zero-extending —
no `ldrsb`/`ldrsh` occurs in this function):

| Offset | Load | Field |
| --- | --- | --- |
| 0x00, 0x04 | `ldr` | videoEsBufferTopAddress, videoEsBufferSize |
| 0x08, 0x0c | `ldr` | audioEsBufferTopAddress, audioEsBufferSize |
| 0x10 / 0x14 | `ldr` / `ldrh` | metaInfoTableTopAddress, metaInfoTableIndexNum |
| 0x18 / 0x1c | `ldr` / `ldrh` | videoInfoTableTopAddress, videoInfoTableIndexNum |
| 0x20 / 0x24 | `ldr` / `ldrh` | audioInfoTableTopAddress, audioInfoTableIndexNum |
| 0x28, 0x2c | `ldr` | hostStatusAddress, avconStatusAddress |
| 0x34, 0x35, 0x36 | `ldrb.w` | ouCrankFlag, targetAudioFormat, targetVideoFormat |
| 0x38 / 0x3a | `ldrh` | pictureSizeH, pictureSizeV |
| 0x40, 0x41, 0x42 | `ldrb.w` | mcMode, view_num_minus1, usecase |
| 0x44…0x4a | `ldrb.w` | audioOutputNumOfCh, audioOutputBitLen, gpId, gpTotalNum, framePerSec, scanMode, pictureQuality |
| 0x4c, 0x4d | `ldrb.w` | recordingDuraionGuaranteed, audioMuteRec |
| 0x4e | `ldrh.w` | imagingFrameRate |
| 0x50…0x54 | `ldrb.w` | cacheRecFlag, intervalRecFlag, hsMovieRec, cacheMargin, resolutionConversionType |
| 0x58, 0x59 | `ldrb.w` | colorSpace, videoGamma |

Block bytes this band does **not** log: `0x30..0x33`, `0x37`, `0x39`, `0x3b..0x3f`, `0x43`,
`0x4b`, `0x4f`, `0x55..0x57`, `0x5a..0x5b`.

## 6. Entry and extent

**No correction to this row.** The true entry is `0x6369bf28` and the index row is exact:

- `0x6369bf28 push.w {r4,r5,r6,r7,r8,lr}` is the first byte after the previous routine's
  literal pool (`0x6369bf24` is the last pool word, used by `0x6369bedc ldr r3,[pc,#0x44]`),
  and the single caller `0x6369dcc2 bl #0x6369bf28` targets it.
- Size 2232 = `0x6369bf28..0x6369c7e0`; the last real instruction is
  `0x6369c740 pop.w {r4,r5,r6,r7,r8,pc}` and the trailing pool is
  `0x6369c744..0x6369c7df` (39 words = the file string `0x63ecb337` + the 38 format
  pointers). The highest referenced pool word is `0x6369c7dc` (`0x6369c720 ldr r2,[pc,#0xb8]`),
  i.e. the extent ends exactly at the last referenced word + 4. There is no other data
  island: a linear sweep of `0x6369bf28..0x6369c744` decodes entirely as code
  (`114 bl` + `1 beq.w` + data processing).

Context only, not a change to this band: the neighbouring row `0x6369be7c` (172 B =
`0x6369be7c..0x6369bf28`) is real and correct — its `push {r4,r5,lr}` is at the row VA,
`cmp r1,#9` at `0x6369be82`, `tbb [pc,r1]` at `0x6369be86` and the jump table at
`0x6369be8a`; the routine is the `convert_frame_rate_value` member the caller invokes. There
is no index row at `0x6369be94` (that address is inside this neighbour, not a boundary), and
no row boundary of this band needs a correction.

## 7. Consumer contract

`0x6369bf28` is a member of `sfmc_enc::sfmc_enc_state_cacherec` (source-file word
`0x63ecb337 'enc/sfmc_enc_state_cacherec.cpp'` at `[sp,#8]` of every block; class RTTI
`0x63edc1ab 'N8sfmc_enc23sfmc_enc_state_cacherecE'`, base `0x63edbf72
'N8sfmc_enc19sfmc_enc_state_baseE'`). The image holds no `__PRETTY_FUNCTION__` string for
this member (the class block `0x63edbf93..0x63edc1ab` names only `exec_callback`,
`send_postproc_comp`, `send_response`, `send_preproc_comp`, `convert_frame_rate_value` and
`exec_host_msg`), so the name in the consumer row is taken from the routine's own banner,
"avsc_open_param".

It is a pure reader/dumper: its three callees are `0x639e2ac4` (logger) ×38, `0x63c277ea`
(level getter) ×38 and `0x63d6c784` (the sink) ×38 = 114 `bl`, and no `str` targets
anything but its own frame. It returns the value the last logger call left in `r0`, which
its caller ignores.

The dump sits at the top of one message arm of `0x6369dbfa` (1862 B, same source file):
message id `0x201` (`0x6369dc10 adds r2,#0xf8; 0x6369dc12 cmp r3,r2; 0x6369dc14 beq
0x6369dc20`) with the length word `[r1+0x24] == 0x210` (`0x6369dc22`), payload copied
0x20 bytes from `r1+8` to `sp+0x60` (`0x6369dc2a..0x6369dc36`), then a `tbh` on the u16 at
payload+2 (`0x6369dc44`, table `0x6369dc48`, entry 0 = `0x0009` → `0x6369dc5a`) — that arm
logs `'[STATECACHE]ENC_OPEN\n'` (0x63ecc96f) and calls `0x6369bf28` at `0x6369dcc2` with
`r0 = the state object, r1 = sp+0x60`. Immediately after the return the caller
`memcpy(state+0x138, *(payload+4), 0x5c)` (`0x6369dccc..0x6369dcd4`, `0x63ac7970`), so the
dumped block is the 0x5c-byte parameter block that the state then keeps, and the caller goes
on to normalise it (`0x63c11654` on `state+0x148/0x150/0x158/0x160/0x164`, `[payload+0]`→
`state+0x198`, `[payload+8]`→`state+0x19c`, and `convert_frame_rate_value` `0x6369be7c` on
the byte at block+0x48, its result stored as u16 at `state+0x186`).

## 8. Red-team

Independently re-derived by a second agent from the image, the pair index and the
disassembly; the 38 pairs/texts, all 38 r0–r3/stack contracts, the 67 param rows, the
entry/extent, the consumer row and the gate census were upheld. Refuted and corrected
before commit: the sink order (the `bl 0x639e2854` is at `0x639e2c70` inside
`0x639e2b60`, not inside `0x639e2b10`), the neighbouring-row sentences of §6 (row
`0x6369be7c` is real: `push` at the row VA, `tbb` at `0x6369be86`, table at
`0x6369be8a`; no row at `0x6369be94`), the `[STATECACHE]ENC_OPEN\n` text VA
(`0x63ecc959`, not `0x63ecc96f`, which is the newline-free twin), and the
payload/block wording of §7 (the block base is `*(payload+4)`, so the normalised
fields are `block+0`/`block+8`). The verifier also found that `0x639e2b60`'s true
body is 296 B (the index row's 492 B runs into the unindexed routine at
`0x639e2c8c`), which is recorded in §4.

## 9. What stays open

- The type behind `*(arg1+4)` is not established: the caller copies 0x20 bytes of the
  `0x210`-byte message payload and memcpy's 0x5c bytes of the pointed block, but nothing here
  shows the block's full layout, only the 37 dumped fields and the untested gaps.
- The unlogged block bytes (`0x30..0x33`, `0x37`, `0x39`, `0x3b..0x3f`, `0x43`, `0x4b`,
  `0x4f`, `0x55..0x57`, `0x5a..0x5b`) are not attributed by this band.
- Whether the per-line level byte (`[[arg0+4]+4]`) is a per-object verbosity or a global
  build level is a runtime property: the value is read, not compared, in this function.
