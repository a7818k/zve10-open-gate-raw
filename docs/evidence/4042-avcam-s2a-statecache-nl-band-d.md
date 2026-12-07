# E4042 — Shard S2A `STATECACHE`: the newline-terminated band `d` on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay, no emulation)
- **Slot:** Shard `S2A`, tag `STATECACHE` (state unchanged here; this record maps a newline band, not a shard item)
- **Artifacts:**
  - `docs/avcam-map/statecache-nl-d-site-ledger.jsonl` — **33 rows** (one per site)
  - `docs/avcam-map/statecache-nl-d-consumers.jsonl` — **22 rows** (21 site hosts + the shared sender `0x6369aafc`)
  - cut file: `loop/scratch/avcam-map/statecache-nl/scope/d.jsonl` (33 sites / 31 texts / **21** distinct `fn_va`)

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 LDR+ADD pairs) |

> Addresses that cite `90d515cf…` belong to the other image (E4001 etc.), not to this one.

## 2. Scope

`[STATECACHE]` is a map-DB tag, but these texts end `0x0a`: `extract_strings` accepts `0x20..0x7e`, so none of the 31
texts of this band has a `string` row. The band is therefore invisible to the 31 already-mapped newline-free
`[STATECACHE]` strings of E0764/E4001 — different VAs, different sites, no overlap.

The 33 sites fall into five text families. The family boundary is closed: for every text the NUL-terminated bytes at the
pair target are exactly the quoted text, and the LDR+ADD pair index holds exactly the 33 sites listed, with no pair
pointing into these strings from a second base.

| Family | Texts | Sites | Hosts | LDR range |
| --- | --- | --- | --- | --- |
| `%s unknown …` (callback id / frame rate / cid / mid) | 4 | 4 | `0x6369a864`, `0x6369be7c`, `0x6369dbfa` | `0x6369aa9c..0x6369e276` |
| `ENC_*_ACK err = %x` | 6 (`0x63ecb74a` twice) | 7 | `0x6369b4b4`, `0x6369b594`, `0x6369b674`, `0x6369b754`, `0x6369b834`, `0x6369b988`, `0x6369badc` | `0x6369b52a..0x6369bb52` |
| `ENC_*_COMP err = %x` | 8 (`0x63ecb5e8` twice) | 9 | `0x6369ac1c`, `0x6369b230`, `0x6369b2d4`, `0x6369b374`, `0x6369b414`, `0x6369b834`, `0x6369b988`, `0x6369db44`, `0x6369e50c` | `0x6369ac52..0x6369e53e` |
| `exec_host_msg` banners (no conversion) | 9 | 9 | `0x6369dbfa` | `0x6369dc76..0x6369e1fa` |
| queue banners (no conversion) | 4 | 4 | `0x6369e340`, `0x6369e5c8`, `0x6369e634`, `0x6369e6bc` | `0x6369e36c..0x6369e6f4` |
| **Total** | **31** | **33** | **21** | `0x6369aa9c..0x6369e6f4` |

Every site is a `bl 0x63d6c784`; the LDR→ADD delta measured over the band is 2, 4, 6 or 8 bytes.

## 3. Method

1. The sites come from the LDR+ADD(pc) pair index, not from Ghidra's function table: `target ∈ {the 31 texts}` yields
   the 33 rows of the cut, and each row is re-derived here from the image bytes (pool word, `add pc` delta, target,
   NUL-terminated text).
2. Each host is disassembled from its entry (`python3 loop/tools/avdis.py func`) and the block around each site is read
   instruction by instruction, so the last writer of `r0..r3` and of every outgoing stack word is taken from the
   disassembly, never from the decompiler. A scripted re-check decodes every claimed store address and fails if the
   instruction there is not the store the row describes.
3. The transfer is followed through the wrapper `0x63d6c784`, the formatter `0x639e2b60`, the record builder
   `0x639e2b10` and the writer `0x63ace2fc`; the stack-word contract of §4 is read out of the frame arithmetic of
   those four routines.
4. The gates are the dominating compare/branch or the switch table (tbh at `0x6369dc44`, tbb at `0x6369be8a`,
   compare chain `0x6369a86c..0x6369aa70`) that must pass before the site; "no gate" means the block is straight-line
   from the entry.
5. Consumer identity comes from a real string only: a demangled method name when the image has one, otherwise the first
   (newline) log line plus the class thunk that calls the routine.

## 4. Transfers and sink

All 33 transfers are `bl 0x63d6c784`, which on this build is a **live** logger wrapper (not the `0x63c26e94` discard
stub of the `[VDF-ABT]`/`[ADF]` newline bands):

```
0x63d6c784  push {r4,r5,r6,lr}; sub sp,#0x20      ; frame 0x30, so [sp+0x30..0x44] = caller [sp..sp+0x14]
0x63d6c78a  ldrsb.w r5,[sp,#0x34]                 ; caller [sp+4] as a signed byte
0x63d6c790  str r4=[sp+0x44], [sp,#0x1c]          ; and the address of caller [sp+0x14]
0x63d6c7a4  bl 0x639e2b60
```

`0x639e2b60` (296 B body, `push.w` to the `pop.w` at `0x639e2c84`; the map-DB row says 492 B and runs on into the
unindexed routine at `0x639e2c8c`) pushes nine registers and subtracts `0x244`, so its `[sp+0x268..0x27c]` are the caller's
`[sp..sp+0x14]` (`s0..s5`). It returns early when the logger's enable byte `[logger+0x1908]` is set
(`0x639e2b6e`/`0x639e2b7e`; `logger = 0x643a1e44`, flag `0x643a3754`, both returned by `0x639e2ac4`), and two further
per-category enable bytes are tested at `0x639e2b80..0x639e2b9c`. When enabled it calls `0x639e2b10`
(80 B) with `(header, file=s2, line=s3, format=s4, &varargs=s5, va_buffer)`; `0x639e2b10` prefixes
`'[file:%s][L:%d]'` (`0x63f606a1`) only when the record category is 0 (`0x639e2b26 ldr r3,[r5]; cbnz` skips it) and
then calls `0x63ace2fc` (172 B, the vsnprintf-style writer) with `(dst, len, format, va_list)`. The finished record is
stored through `0x639e2854` at `0x639e2c70`. So every line of this band is a live log record.

## 5. Argument contract

The caller-side stack frame is the same at all 33 sites; `sink_chain` in each row records the path.

| Slot | Meaning | Evidence |
| --- | --- | --- |
| `[sp,#0x0]` | constant `1` (one of `r3/r5/r6/r7/r8`=1) | `s0`; stored into `header+0x230` at `0x639e2bb0` |
| `[sp,#0x4]` | sign-extended error byte (`sxtb` immediately before the store) | `s1`; `0x639e2b78 ldrb [sp,#0x26c]` → `header+0x234`. Not a printf operand: the va_list starts at `sp+0x14` (`[sp,#0x24]` at `0x639e2b4e`, `[sp,#0x27c]` at `0x639e2bc8`) |
| `[sp,#0x8]` | `0x63ecb337 'enc/sfmc_enc_state_cacherec.cpp'` | `s2` → `r2` of `0x639e2b10`, `%s` of the `[file:…]` prefix |
| `[sp,#0xc]` | source line | `s3` → `r3` of `0x639e2b10`, `%d` of the `[L:…]` prefix |
| `[sp,#0x10]` | the site's format pointer | `s4` → `r2` of `0x63ace2fc` |
| `[sp,#0x14]` | vararg 1 | first element of the va_list |
| `[sp,#0x18]` | vararg 2 (only `0x6369b262`) | second element of the va_list |

`r0` is the logger object returned by `0x639e2ac4`, `r1` is always `0x57`, `r2` the record category (0, 2 or 0xb) and
`r3` the record kind word (`0` or `6` on the sites of this band; `4` is not passed by any of them); none of
`r0..r3` is a printf operand.

**Which specifier each vararg feeds.** The varargs are positional from `sp+0x14`:

- `%s unknown callback id` (`0x6369aa9c`) → the literal demangled name `0x63edbf93`;
  `%s unknown frame rate` (`0x6369bed2`) → `0x63edc102`; `%s unknown cid` (`0x6369e084`) and `%s unknown mid`
  (`0x6369e276`) → `0x63edc154`. These four print a compile-time method name, not a message field.
- `ENC_*_COMP err = %x` → `[[msg]+4]`, the reply/error word of the message object `[msg]` (`0x63c619f2` =
  `ldr r0,[r0]`). `0x6369b262` adds a second `%x` fed by the byte `[[msg]+0xc]` (the thumbnail id).
- `ENC_*_ACK err = %x` and the two COMP records that reuse the ACK record (`0x6369b918`, `0x6369ba6c`) → `[sp,#0x1c]`,
  i.e. word 4 of the 16-byte reply record that `0x63ac8054` zero-fills and that nothing later writes. **The printed
  error is always 0 on these nine sites**; the real status travels as the sign-extended byte at `[sp,#4]`.
- The 13 banner sites (`exec_host_msg`, queue) have no conversion; `[sp,#0x14]` is not written on those paths and the
  va_list pointing at it is never read.

## 6. Consumer contracts

`subsystem` is `sfmc_enc::sfmc_enc_state_cacherec` for all 22 rows; the source-file word of every record is
`0x63ecb337`. The class RTTI is `0x63edc1ab 'N8sfmc_enc23sfmc_enc_state_cacherecE'`; the image carries exactly six
demangled method strings for it (`exec_callback` `0x63edbf93`, `send_response` `0x63edc047`, `send_postproc_comp`
`0x63edbff7`, `send_preproc_comp` `0x63edc0b3`, `convert_frame_rate_value` `0x63edc102`, `exec_host_msg` `0x63edc154`),
so the small handlers are identified by their first log line plus the class thunk that calls them
(`push {r3,lr}; ldr r0,[r0]; bl <handler>; movs r0,#1`).

**Event-id map** (the `r2` handed to `0x6369aafc`; `r1` is `0x4e0`), recovered from the tail transfers and checked
against the per-cid names of `exec_host_msg` (the six `avsc_*_param` dump bodies are not called from these arms; only
their banner names agree with the cid mapping):

| id | reply | produced by | tail/call |
| --- | --- | --- | --- |
| `0x0` | `ENC_OPEN_ACK` | `0x6369b988`, `0x6369badc` | `0x6369ba52`, `0x6369bba6` |
| `0x1` | `ENC_OPEN_COMP` | `0x6369b414`, `0x6369b988` | `0x6369b4a2`, `0x6369bac0` |
| `0x2` | `ENC_START_ACK` | `0x6369b834` | `0x6369b8fe` |
| `0x3` | `ENC_START_COMP` | `0x6369b834` | `0x6369b96c` |
| `0x6` | `ENC_STOP_ACK` | `0x6369b754` | `0x6369b81e` |
| `0x7` | `ENC_STOP_COMP` | `0x6369b374` | `0x6369b402` |
| `0x8` | `ENC_CLOSE_ACK` | `0x6369b674` | `0x6369b73e` |
| `0x9` | `ENC_CLOSE_COMP` | `0x6369e50c` | `0x6369e5a4` |
| `0xa` | `ENC_UNIT_COMP` | `0x6369db44` | `0x6369dbaa` |
| `0x27` | `ENC_SA_CONFIRM_EVENT` | `0x6369ac1c` | `0x6369ac7a` |
| `0x84` | `ENC_THM_ACK` | `0x6369b4b4` | `0x6369b57e` |
| `0x85` | `ENC_THM_COMP` | `0x6369b230` | `0x6369b2c2` |
| `0x86` | `ENC_CUT_ACK` | `0x6369b594` | `0x6369b65e` |
| `0x87` | `ENC_CUT_COMP` | `0x6369b2d4` | `0x6369b362` |

**State fields.** The error byte is `[[[this+4]]+4]` (the state object behind `this+4`) in every record. The ACK
builders read `[this+0xc]` (the encoder callback object) and dispatch through its vtable slots `+0x08` (OPEN),
`+0x18` (CLOSE), `+0x2c` (CUT), `+0x30` (THM), `+0x5c` (START), `+0x64` (STOP), `+0x68` (OPEN) and build a 0x10-byte
reply record from the request object. `exec_host_msg` writes `[this+0x138]` (block copy), `[this+0x148/0x150/0x158/
0x160/0x164]`, `[this+0x186]` (`convert_frame_rate_value`), `[this+0x194]` (`1`), `[this+0x198]`/`[this+0x19c]`, and
`[this+0x1a0]`/`[this+0x220]`/`[this+0x230]`; FACE_SET replies with `0x8001` and `0x4001`. The three queue callbacks
only move data into `0x63c5a95e(this+0x90, …)`, `0x63c61cfe(this+0x64, …)`, `0x63c5f152(*(this+8), …)` and
`0x63c5efe6(*(this+8), …)` — the `r0` is the pointer loaded from `this+8` (`0x6369e692`/`0x6369e71a ldr r4,[r4,#8]`),
not `this+8` itself.

**`exec_host_msg` dispatch.** `r3` = command id: `0x109` → POSTPROC, `0x108` → PREPROC, `0x201` → the sub-type word
`[msg+0x24]`: `0x210` enters the nine-entry `tbh` at `0x6369dc44` whose offsets `9,0xa1,0x210,0x14b,0xed,0x210,0x210,
0x1d2,0x194` (halfwords at `0x6369dc48`, first entry `0x0009`) map cid `0→OPEN, 1→START, 2/5/6→unknown cid,
3→STOP, 4→CLOSE, 7→THM, 8→CUT`, the same six cid names as the `avsc_open/start/close/stop/cut/thm_param` dump
banners (those dump bodies are referenced from `0x636a76ee`'s twin arms, not from `0x6369dbfa`), and `0x440` enters FACE_SET when
`u16 msg[0xa] == 1`. Any other command id logs `%s unknown mid`.

## 7. Entry and extent corrections

**No correction.** All 21 index rows have an exact entry (the prologue) and an exact extent (the end equals the next
routine's entry; trailing literal pools belong to the routine):

| Index row | Size | End | First instruction |
| --- | --- | --- | --- |
| `0x6369a864` | 664 | `0x6369aafc` | `push {r4,r5,lr}` |
| `0x6369ac1c` | 108 | `0x6369ac88` | `push {r4,r5,r6,r7,lr}` |
| `0x6369b230` | 164 | `0x6369b2d4` | `push.w {r4,r5,r6,r7,r8,lr}` |
| `0x6369b2d4` | 160 | `0x6369b374` | `push.w {r4,r5,r6,r7,r8,lr}` |
| `0x6369b374` | 160 | `0x6369b414` | `push.w {r4,r5,r6,r7,r8,lr}` |
| `0x6369b414` | 160 | `0x6369b4b4` | `push.w {r4,r5,r6,r7,r8,lr}` |
| `0x6369b4b4` | 224 | `0x6369b594` | `push {r4,r5,r6,r7,lr}` |
| `0x6369b594` | 224 | `0x6369b674` | `push {r4,r5,r6,r7,lr}` |
| `0x6369b674` | 224 | `0x6369b754` | `push {r4,r5,r6,r7,lr}` |
| `0x6369b754` | 224 | `0x6369b834` | `push {r4,r5,r6,r7,lr}` |
| `0x6369b834` | 340 | `0x6369b988` | `push {r4,r5,r6,r7,lr}` |
| `0x6369b988` | 340 | `0x6369badc` | `push {r4,r5,r6,r7,lr}` |
| `0x6369badc` | 224 | `0x6369bbbc` | `push {r4,r5,r6,r7,lr}` |
| `0x6369be7c` | 172 | `0x6369bf28` | `push {r4,r5,lr}` |
| `0x6369db44` | 122 | `0x6369dbbe` | `push {r4,r5,r6,r7,lr}` |
| `0x6369dbfa` | 1862 | `0x6369e340` | `push.w {r4,r5,r6,r7,r8,sb,lr}` |
| `0x6369e340` | 124 | `0x6369e3bc` | `push {r4,r5,r6,r7,lr}` |
| `0x6369e50c` | 188 | `0x6369e5c8` | `push.w {r4,r5,r6,r7,r8,lr}` |
| `0x6369e5c8` | 108 | `0x6369e634` | `push {r4,r5,r6,lr}` |
| `0x6369e634` | 136 | `0x6369e6bc` | `push {r4,r5,r6,r7,lr}` |
| `0x6369e6bc` | 136 | `0x6369e744` | `push {r4,r5,r6,r7,lr}` |

**Scope reconciliation (21 vs 22).** The cut file names **21** distinct site hosts, not 22. The 22nd consumer row is
`0x6369aafc send_response` (288 B), the shared reply sender that 30 call edges in this neighbourhood — including every
ACK/COMP handler of the band — transfer into; it hosts no newline `[STATECACHE]` site of its own (its two text
references are newline-free and were already mapped). It is recorded as a consumer row with `sites: []` and a note that
says so, rather than inventing a site.

## 8. Red-team

Independently re-derived by a second agent; the 33 pairs/texts, the sink chain, the
argument contract, the ACK `err = 0` reading, the event-id and cid tables, the 21
extents and all 22 consumer rows were upheld. Refuted and corrected before commit: two
source-line immediates (`0x6369e084` is line `0x9a` and `0x6369e276` is `0xd0`; each is
`movs r3,#1` + `adds r3,#imm`), the `tbh` first offset (9, table halfwords at
`0x6369dc48`, so six rows' offset list was fixed), the claim that the six `avsc_*_param`
dump bodies are called from `exec_host_msg`'s arms (they are not; only the cid names
agree), `0x63c5f152`/`0x63c5efe6`'s `r0` (`*(this+8)`, not `this+8`), the wrapper extent
(40 B, not 50) and the record kind word (`0`/`6` here, not `0`/`4`/`6`). The
"companion newline-free record prints the real status" sentence was withdrawn: that
record has no conversion.

Remaining claims a second verifier should attack: (a) the 33/31/21 counts and the family cut; (b) the wrapper →
formatter → builder → writer chain and the `s0..s5` mapping of §4–§5; (c) that `[sp,#4]` is a record byte and not the
`%x` operand; (d) that the nine ACK-family `%x` sites print the constant 0; (e) the `tbh` cid map and the resulting
gates of the 11 `exec_host_msg` sites; (f) the event-id table of §6; (g) that no entry or extent needs correcting.

## 9. What stays open

- Whether the ACK-family `err = 0` is intended (the reply record's word 4 is never filled) or a defect of the ACK
  builders cannot be decided statically. The companion newline-free records are no help: they carry no conversion at
  all (`0x6369b184` is the bare text `[STATECACHE]ENC_THM_ACK`), so the status is only in `[sp+4]`.
- The exact meaning of the logger's `r1 = 0x57`, the category (`0`/`2`/`0xb`) and the kind word (`0`/`4`/`6`) is only
  established at the record level (they index/annotate the record header), not as a documented log level.
- `0x63ac8054`, `0x63ac7970` and `0x63ace2fc` live in a library region where a linear Thumb sweep decodes garbage
  after the first instructions; "zero-fill / copy / vsnprintf-style writer" is from the call convention at all call
  sites, not from a full body read.
- The runtime objects behind `[this+0xc]` (the encoder callback vtable whose slots `+0x08..+0x68` the ACK builders call)
  and the FACE_SET ids `0x8001`/`0x4001` are not identified by a static initialiser here.
- Why cid `2`, `5` and `6` have no arm in `exec_host_msg` (they alias to the unknown-cid path) is not visible in the
  code.

## 10. Artifacts

| File | Rows | Content |
| --- | --- | --- |
| `docs/avcam-map/statecache-nl-d-site-ledger.jsonl` | 33 | one row per site: pair re-derivation, fn/entry/extent, transfer, sink chain, `r0..r3`, every outgoing stack word, gate, notes |
| `docs/avcam-map/statecache-nl-d-consumers.jsonl` | 22 | one row per function: identity, role, inputs, outputs, calls, returns, sites, notes |
| `docs/evidence/4042-avcam-s2a-statecache-nl-band-d.md` | — | this record |
