# E4043 — S2D: the newline-terminated `[IMLENCSTAT]` band on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), item `IMLENCSTAT`. E5009 already maps the 26 NUL-terminated
  same-token strings; this record covers the second, map-DB-invisible family the tag token heads.
- **Artifacts (new):**
  - `docs/avcam-map/imlencstat-nl-site-ledger.jsonl` — 190 rows, one per `LDR`+`ADD` pc pair (160 formats).
  - `docs/avcam-map/imlencstat-nl-consumers.jsonl` — 36 rows, one contract per function.
- **Registration:** E4043 is not listed in any map area's `records` list yet. The orchestrator adds it to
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
has no `string`, `string_tag` or `string_ref` row. `avcam.py dossier`, `avdis.py tag` and `string_ref` cannot see it.

| Measure | Value |
| --- | --- |
| PIC pairs whose target text starts `[IMLENCSTAT]` | 223 |
| Distinct such texts | 186 |
| Texts that are NUL-terminated (E5009 family, out of scope) | 26 (33 sites) |
| **Formats in this band (end `0x0a`)** | **160** |
| **`LDR`+`ADD` sites** | **190** |
| Real transfers (`bl 0x63d6c784`) | 185 direct + 5 through a local `b` join |
| Transfers to the `0x63c26e94` discard stub | 0 |

The five join sites are `0x639df54e`/`0x639df578` (both `b` into `0x639df5ac`), `0x639e08e0` (`b 0x639e0940`
into the `bl 0x639e0942`), `0x639e090c` (same join), and `0x639e0fc2` (`b 0x639e0fe6` into `0x639e0fee`).
Each site row keeps the `b` and the joined `bl` VA in its `transfer` object.

The 36 index functions span `0x639dc77c..0x639e0cd4`; the largest arms are `0x639dfb7c` (26 sites),
`0x639de3d4` (22), `0x639ddd0c` (15), `0x639dd8a0` (14), `0x639e0cd4` (14) and `0x639e08b0` (12).
53 sites are unconditional; the others name their guarding edge(s) in the `gate` field (1-8 conditionals per site).

## 3. Method

1. Decoded every pair-index row independently (capstone, Thumb): `pool = ((ldr+4) & ~3) + imm`, word at `pool`,
   `target = word + add + 4`, bytes at `target`. Retained the 190 rows whose text starts `[IMLENCSTAT]` and ends
   `0x0a`; 0 decode disagreements, 0 missed pair, 0 duplicated text VA in the band.
2. Read all 36 bodies from the disassembly with each function's own `push`/`push.w` prologue as entry. The string is
   always stored to `sp+0x10` before the emit, so the emit is never the instruction after the pair: the measured
   site→emit distance is 3 halfwords minimum (110 sites) up to 48 halfwords (5 sites tail-branch into a local join).
3. Recovered the log frame from the store sequence in each site's straight-line block:
   `[sp]=4`, `[sp+4]` = sign-extended channel byte (`int8 [[arg0]]` or a variant chain),
   `[sp+8]` = `enc/imola_enc_state.cpp` (`0x63f5de56`), `[sp+0xc]` = `__LINE__`,
   `[sp+0x10]` = the site's own format, varargs from `[sp+0x14]`. 187 sites expose the file word in the decoded
   frame; the three hoisted-register cases (`0x639dda1e`, `0x639dda7a`, `0x639de794`) resolve to the same word by
   hand and are flagged `file_note` in the ledger.
4. Recorded `r1=0x68` at every emit; `r2 ∈ {0,1,2,3, a register}` and `r3 ∈ {0,1,2,3,6}` in `regs`.
5. Classified each site's gate from the dominating conditional(s) that skip its log block; sites inside the two
   `tbb`/`tbh` dispatches were resolved with base `insn+4` (`0x639dd602`, `0x639e094c`), not an aligned-down base
   (an aligned base makes 5 sites look unreachable).

## 4. Index and call-graph corrections

1. **`0x639e0cd6` → `0x639e0cd4`, 1058 → 1060 B.** The previous row's literal pool ends at `0x639e0cd4`
   (last referenced pool word at `0x639e0cd0`, used by `ldr r3,[pc,#0x78]` at `0x639e0c54`); the bytes at
   `0x639e0cd4` are `03 68 70 b5` = `ldr r3,[r0]; push {r4,r5,r6,lr}`, and a real tail branch `b.w 0x639e0cd4`
   at `0x639d6adc` (dispatcher matching message ids `0x00c2019f/0x018c04d5/0x005700f9/0x005720f9/0x0057060a/0x006800f3`)
   targets it. Ghidra/REA also carry `0x639e0cd6` and read the first instruction's `r3` as a fourth parameter.
2. **`0x639e08b0` 1062 → 1060 B.** Its body ends at the nop at `0x639e0c72`; the embedded literal pool starts at
   `0x639e09e8`, and the index row's extra 2 bytes belong to the `0x639e0cd4` prologue.
3. **Tail calls are invisible to `call_edge`** (it records only `bl`/`blx`). 28 of the 36 functions are also reached
   through `b.w` thunks: 25 distinct band targets at `0x63d69476..0x63d69526` (dispatched by the switch at
   `0x63d69cca..0x63d6a580`), plus three more `ldr r0,[r0,#imm]; b.w` thunks at `0x63d6baf0`, `0x63d6baf6` and
   `0x63d6bb02` (-> `0x639dc77c`, `0x639dc7e0`, `0x639dc8a4`). The 26th target in the first range, `0x639dce40`,
   belongs to the NUL-terminated E5009 family. No absolute or Thumb-tagged pointer word to any of the 36 exists anywhere in the image,
   so the callers field in the consumer rows is sparse by construction (`callers_note` says so).

## 5. Consumers

| Function | Sites | True size | Index size | `bl` callers |
| --- | ---: | ---: | ---: | ---: |
| `0x639dc77c` | 1 | 100 | 100 | 0 |
| `0x639dc7e0` | 1 | 100 | 100 | 0 |
| `0x639dc844` | 1 | 96 | 96 | 0 |
| `0x639dc8a4` | 3 | 304 | 304 | 0 |
| `0x639dc9d4` | 1 | 76 | 76 | 0 |
| `0x639dca20` | 2 | 244 | 244 | 0 |
| `0x639dcb14` | 2 | 160 | 160 | 0 |
| `0x639dcbb4` | 2 | 212 | 212 | 0 |
| `0x639dcc88` | 2 | 220 | 220 | 0 |
| `0x639dcdd0` | 1 | 112 | 112 | 0 |
| `0x639dce88` | 1 | 76 | 76 | 0 |
| `0x639dcf24` | 1 | 216 | 216 | 4 |
| `0x639dcffc` | 3 | 908 | 908 | 0 |
| `0x639dd52c` | 8 | 884 | 884 | 0 |
| `0x639dd8a0` | 14 | 1132 | 1132 | 1 |
| `0x639ddd0c` | 15 | 872 | 872 | 0 |
| `0x639de074` | 4 | 288 | 288 | 0 |
| `0x639de194` | 4 | 288 | 288 | 0 |
| `0x639de2b4` | 4 | 288 | 288 | 0 |
| `0x639de3d4` | 22 | 1780 | 1780 | 0 |
| `0x639deac8` | 5 | 340 | 340 | 0 |
| `0x639dec1c` | 6 | 424 | 424 | 0 |
| `0x639dedc4` | 2 | 228 | 228 | 0 |
| `0x639deea8` | 3 | 244 | 244 | 0 |
| `0x639def9c` | 3 | 284 | 284 | 0 |
| `0x639df0b8` | 6 | 544 | 544 | 0 |
| `0x639df2d8` | 4 | 292 | 292 | 0 |
| `0x639df3fc` | 4 | 288 | 288 | 1 |
| `0x639df51c` | 4 | 364 | 364 | 0 |
| `0x639df688` | 6 | 1056 | 1056 | 0 |
| `0x639dfaa8` | 1 | 212 | 212 | 4 |
| `0x639dfb7c` | 26 | 3212 | 3212 | 1 |
| `0x639e0808` | 1 | 88 | 88 | 0 |
| `0x639e0860` | 1 | 80 | 80 | 0 |
| `0x639e08b0` | 12 | 1060 | 1062 | 0 |
| `0x639e0cd4` | 14 | 1060 | 1058 | 0 |

## 6. Variadic fields

The band's `params`-style dumps (the `channel_id`/`m_value`/`n_value`/`nd_value`, `*_deadline`, bitrate and
`skip_*` blocks) are not split into a second table: each site's `stack_args` already names the exact stack slot
and the chain of defining instructions, which is the verifiable data. Error-style formats that print a predicate or
a return code rather than a struct field would need a naming convention that the disassembly does not supply.

## 7. Limitations

- Static reading only; nothing was replayed and no hardware effect is claimed.
- The live values of the channel byte and the formatter's suppression gate are not enumerated. The sink
  `0x63d6c784` (40 B) forwards `sp+0x0..0x10` and the vararg base `sp+0x14` to `0x639e2b60`, which drops the record
  when `logger+0x1908 != 0` or when the enable byte indexed by `r1` (`+0x1b44`) or `r2` (`+0x1bac`) is zero.
- Conditional classification uses the nearest dominating branch; a path that reaches the site from a loop back-edge
  is not distinguished from the fall-through path when both encode the same condition.
- The 26 NUL-terminated `[IMLENCSTAT]` strings remain E5009's rows and are not re-claimed.

## 8. Verification

- `python3 loop/tools/avcam.py verify` on the merged tree: see the pull request body (0 FAIL).
- Guard test `tests/test_avcam_s2d_iml_nl_bands.py` checks the committed rows' counts, sort/uniqueness, prefix and
  `0x0a` termination, live sink, function set and evidence agreement without the firmware image.
- Red-team corrections folded into the ledger: `0x639e0a44` (`bhi 0x639e0a24` taken), `0x639e0aa6` (`bne
  0x639e0ac4` fallthrough) and `0x639e0b62` (`bge.w 0x639e0c6a` fallthrough) were marked unconditional and now
  carry their real gates (53 unconditional, not 56); the thunk census is 28 functions, not 26.
- One independent `avcam-verifier` re-derived the census, the two index corrections and the transfer/gate data.
