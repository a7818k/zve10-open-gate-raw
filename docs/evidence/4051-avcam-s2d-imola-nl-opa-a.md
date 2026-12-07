# E4051 — S2D: the `can't …` OPA texts, first half (`ldr_va` ≤ `0x639c5408`) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** ledger census, transfers and extents verified by an independent verifier; consumer prose corrected after a re-check and not independently re-checked again.
- **Slot:** Shard `2D` (`S2D_codecs_raw_aif.json`), untagged newline band, **not** a shard item: the shard JSON is
  untouched by this record and no tag, string row or shard entry changes.
- **Artifacts (new):**
  - `docs/avcam-map/imola-nl-opa-a-site-ledger.jsonl` — 30 rows, one per `LDR`+`ADD` pc pair of the slice.
  - `docs/avcam-map/imola-nl-opa-a-consumers.jsonl` — 10 rows, one contract per host function.
  - `tests/test_avcam_s2d_imola_nl_opa_a.py` — CI guard on the two ledgers (no image access).
- **Same shape as:** `docs/avcam-map/dechandler-nl-site-ledger.jsonl` / `dechandler-nl-consumers.jsonl` (E4032), plus
  the `sink` / `sink_chain` / `terminal_va` columns of `docs/avcam-map/err-site-ledger.jsonl`. Because
  `docs/avcam-map/README.md` must stay untouched, these files are described here only.
- **Sibling slice:** the other half of the `can't …` family (`ldr_va` ≥ `0x639c54b2`) is a different worker's claim and
  is **not** in this ledger; its 30 sites are counted in the §2 census and split by text in §8 item 5, and not listed, to prove the partition.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` (VA − base = file offset) |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (`pair`, 109,599 rows) |
| Function extents | `loop/scratch/avcam-map/avcam_map.sqlite` (`function`), one correction in §8 |

## 2. Scope and the re-derived census

The slice is: **every `LDR`+`ADD(pc)` pair whose target is a printable text that ends `0x0a` and whose text starts
`can't ` (with the trailing space), and whose `ldr_va` ≤ `0x639c5408`.** The census was recomputed over the whole image
(not over a VA window), from the raw bytes and the pair index:

| Measure | Value |
| --- | --- |
| raw occurrences of the bytes `can't ` in the image | 44 |
| of those, at a text that starts exactly `can't ` and ends `0x0a` (LF) | 9 distinct texts (NUL before the text, `0x0a` after) |
| `LDR`+`ADD pc` pairs resolving any of those 9 texts (whole image) | 60 |
| pairs with `ldr_va` ≤ `0x639c5408` (**this ledger**) | **30** sites / **4** texts / **10** functions |
| pairs with `ldr_va` ≥ `0x639c54b2` (the sibling slice, not claimed here) | 30 sites, minimum `ldr_va` `0x639c54b2` |

In-slice texts and site counts (all sites listed in §4): `can't release OPA\n` **18**, `can't insert map\n` **10**,
`can't find OPA\n` **1**, `can't push dma330 info queue\n` **1**. Per function:

| `fn_va` | `fn_size` (used) | sites | band |
| --- | --- | --- | --- |
| `0x639c2c68` | 1140 | 5 | `dec-parse-done` |
| `0x639c30dc` | 728 | 2 | `dec-stop-done` |
| `0x639c33b4` | 1152 | 4 | `dec-fmc-tx-done` |
| `0x639c38dc` | 752 | 4 | `dec-parse` |
| `0x639c3bcc` | 1672 | 4 | `dec-a-picture` |
| `0x639c4254` | 156 | 1 | `finalize-forced-stop` |
| `0x639c42f0` | 156 | 1 | `finalize-forced-stop` |
| `0x639c4434` | 572 (index says 578, §8) | 2 | `dec-start` |
| `0x639c4ec8` | 96 | 1 | `enc-dma330` |
| `0x639c4f28` | 2448 | 6 | `enc-bso-done` |

The 10-function census therefore matches the briefing exactly (30 sites / 4 texts / 10 functions, same function
list); only the per-function distribution was re-derived, not copied.

Whole-image class check: 9 LF-terminated `can't ` occurrences start a string (a NUL byte before, `0x0a` after): 8 of them are referenced by at least one `LDR`+`ADD` pair and 1 is not (`can't confirm container is empty when sequence end`, 0x63f56c47). Five more LF-terminated occurrences are tails of longer texts and are not string starts: `can't push queue` (0x63f598e2, preceded by a space), `can't free yc` (0x63f665fc, preceded by a space), `can't find handle to be erased` and `can't find fatal error callback` (preceded by `]`), and `can't find pts map au_id:0x%08X` (0x63f5bd47, preceded by `]`, LF-terminated, not NUL). None of the nine texts has a `string` row in `avcam_map.sqlite`: `tools/research/avcam_image.py extract_strings` accepts
`0x20..0x7e` only, so the trailing `0x0a` kills the run. `avcam.py dossier`, `avdis.py tag` and `string_ref` cannot
see them; `tagged` is `false` for every row and no `string_tag` exists.

## 3. Method

1. For all 109,599 index rows I recomputed the pair from the image bytes myself:
   - 16-bit `LDR` literal (`(hw & 0xf800) == 0x4800`): `pool = align4(ldr+4) + (hw & 0xff)*4`, `add = ldr+2`.
   - 32-bit `LDR.W` literal (`hw == 0xf8df`): `pool = align4(ldr+4) + (hw2 & 0xfff)` (the imm12 is a **byte** offset),
     `add = ldr+4`.
   - `word = image[pool]`, `target = word + add + 4` (mod 2³²), then the bytes at `target` were read and the run
     filtered for `can't ` … `0x0a`.
   Result: **0 disagreements** with the index on `ldr_va`/`add_va`/`pool_va`/`word`/`target` over the 60 hits (no false
   rows, no missing ones). The five `LDR.W` sites in this slice (`0x639c3ce2`, `0x639c520c`, `0x639c52b6`,
   `0x639c535e`, `0x639c5408`) are exactly the ones whose `add_va − ldr_va` is 4 instead of 2; the `imm8*4` form of
   the briefing would mis-place their pools, so the width was checked per site.
2. Read the ten function bodies from the disassembly (`avdis.insns` over each extent, `avdis.py func`/`range` for the
   tails, the shim and the terminal), never from the C export, and recorded for every site: the transfer (following
   `b`/`b.w` to the shared error tail), the last writer of `r0..r3` before the transfer, the five log-frame words
   `sp+0x0..0x10`, the controlling conditional branch, the source line, the map base and the caller chain.
3. Checked every `ldr_va` against `docs/avcam-map/*.jsonl`: **0** of the 30 is already claimed, and none of the four
   texts is cited anywhere in that directory (they are outside the `[IMLENCSTAT]`, `[IMLDECSTAT]`, `[ENCHANDLER]`,
   `[DECHANDLER]`, `[CMNHANDLER]`, `[STATECACHE]`, `[CDiag …]` bands claimed by other records).
4. `rea xrefs 0x639c4ec8` was run once (evidence `ev_cd5422c375556251a0ca961200b08b4279f2e2a382ef4a1230fa7efc369b06c7`,
   empty result) to confirm the one reachability gap in §7; no other REA query was needed.

## 4. The sites (all 30)

| # | `ldr_va` | `add_va` | pool word | `string_va` | text | `fn_va` | line | map | transfer | gate |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `0x639c2dfa` | `0x639c2dfc` | `0x593bfd` | `0x63f569fd` | `can't release OPA` | `0x639c2c68` | `0x365` | +0xd8 | bl `0x63d6c784` | fall-through of `bne` at `0x639c2dda` |
| 2 | `0x639c2ea4` | `0x639c2ea6` | `0x593b53` | `0x63f569fd` | `can't release OPA` | `0x639c2c68` | `0x37a` | +0x120 | bl `0x63d6c784` | fall-through of `bne` at `0x639c2e84` |
| 3 | `0x639c2f0a` | `0x639c2f0c` | `0x593b00` | `0x63f56a10` | `can't find OPA` | `0x639c2c68` | `0x387` | +0x168 | bl `0x63d6c784` | fall-through of `cbz` at `0x639c2eea` |
| 4 | `0x639c2f4a` | `0x639c2f4c` | `0x593aad` | `0x63f569fd` | `can't release OPA` | `0x639c2c68` | `0x38f` | +0x168 | bl `0x63d6c784` | fall-through of `bne` at `0x639c2f2a` |
| 5 | `0x639c2ff8` | `0x639c2ffa` | `0x5939ff` | `0x63f569fd` | `can't release OPA` | `0x639c2c68` | `0x3a4` | +0x1b0 | bl `0x63d6c784` | fall-through of `bne` at `0x639c2fd8` |
| 6 | `0x639c324c` | `0x639c324e` | `0x5937ab` | `0x63f569fd` | `can't release OPA` | `0x639c30dc` | `0x252` | +0x48 | bl `0x63d6c784` | fall-through of `bne` at `0x639c322c` |
| 7 | `0x639c32ec` | `0x639c32ee` | `0x59370b` | `0x63f569fd` | `can't release OPA` | `0x639c30dc` | `0x266` | +0x90 | bl `0x63d6c784` | fall-through of `bne` at `0x639c32cc` |
| 8 | `0x639c355a` | `0x639c355c` | `0x59349d` | `0x63f569fd` | `can't release OPA` | `0x639c33b4` | `0x2bc` | +0x1f8 | bl `0x63d6c784` | fall-through of `bne` at `0x639c353a` |
| 9 | `0x639c35f8` | `0x639c35fa` | `0x5933ff` | `0x63f569fd` | `can't release OPA` | `0x639c33b4` | `0x2d1` | +0xf70 | bl `0x63d6c784` | fall-through of `bne` at `0x639c35d8` |
| 10 | `0x639c3698` | `0x639c369a` | `0x59335f` | `0x63f569fd` | `can't release OPA` | `0x639c33b4` | `0x2e6` | +0x162c | bl `0x63d6c784` | fall-through of `bne` at `0x639c3678` |
| 11 | `0x639c373a` | `0x639c373c` | `0x5932bd` | `0x63f569fd` | `can't release OPA` | `0x639c33b4` | `0x2fb` | +0x8b4 | bl `0x63d6c784` | fall-through of `bne` at `0x639c371a` |
| 12 | `0x639c398a` | `0x639c398c` | `0x5930e8` | `0x63f56a78` | `can't insert map` | `0x639c38dc` | `0x173` | +0xd8 | b `0x639c3adc` | fall-through of `cbnz` at `0x639c396e` |
| 13 | `0x639c39fa` | `0x639c39fc` | `0x593078` | `0x63f56a78` | `can't insert map` | `0x639c38dc` | `0x184` | +0x120 | b `0x639c3adc` | fall-through of `cbnz` at `0x639c39de` |
| 14 | `0x639c3a6a` | `0x639c3a6c` | `0x593008` | `0x63f56a78` | `can't insert map` | `0x639c38dc` | `0x195` | +0x168 | b `0x639c3adc` | fall-through of `cbnz` at `0x639c3a4e` |
| 15 | `0x639c3ad8` | `0x639c3ada` | `0x592f9a` | `0x63f56a78` | `can't insert map` | `0x639c38dc` | `0x1a6` | +0x1b0 | bl `0x63d6c784` | fall-through of `cbnz` at `0x639c3abc` |
| 16 | `0x639c3ce2` | `0x639c3ce6` | `0x592d8e` | `0x63f56a78` | `can't insert map` | `0x639c3bcc` | `0xa9` | +0x1f8 | b `0x639c3e3a` | fall-through of `cbnz` at `0x639c3cc6` |
| 17 | `0x639c3d58` | `0x639c3d5c` | `0x592d18` | `0x63f56a78` | `can't insert map` | `0x639c3bcc` | `0xba` | +0x8b4 | b `0x639c3e3a` | fall-through of `cbnz` at `0x639c3d3c` |
| 18 | `0x639c3dca` | `0x639c3dcc` | `0x592ca8` | `0x63f56a78` | `can't insert map` | `0x639c3bcc` | `0xcb` | +0xf70 | b `0x639c3e3a` | fall-through of `cbnz` at `0x639c3db0` |
| 19 | `0x639c3e36` | `0x639c3e38` | `0x592c3c` | `0x63f56a78` | `can't insert map` | `0x639c3bcc` | `0xdc` | +0x162c | bl `0x63d6c784` | fall-through of `cbnz` at `0x639c3e1c` |
| 20 | `0x639c42ae` | `0x639c42b0` | `0x592749` | `0x63f569fd` | `can't release OPA` | `0x639c4254` | `0x41b` | caller's r1 | bl `0x63d6c784` | fall-through of `bne` at `0x639c428e` |
| 21 | `0x639c434a` | `0x639c434c` | `0x5926ad` | `0x63f569fd` | `can't release OPA` | `0x639c42f0` | `0x41b` | caller's r1 | bl `0x63d6c784` | fall-through of `bne` at `0x639c432a` |
| 22 | `0x639c451e` | `0x639c4520` | `0x592554` | `0x63f56a78` | `can't insert map` | `0x639c4434` | `0x53` | +0x48 | b `0x639c4594` | fall-through of `cbnz` at `0x639c4504` |
| 23 | `0x639c4590` | `0x639c4592` | `0x5924e2` | `0x63f56a78` | `can't insert map` | `0x639c4434` | `0x64` | +0x90 | bl `0x63d6c784` | fall-through of `cbnz` at `0x639c4576` |
| 24 | `0x639c4f0c` | `0x639c4f0e` | `0x5921ef` | `0x63f57101` | `can't push dma330 info queue` | `0x639c4ec8` | `0x4f3` | arg3+0xa4 | bl `0x63d6c784` | taken `cbz` at `0x639c4ee0` |
| 25 | `0x639c508c` | `0x639c508e` | `0x59196b` | `0x63f569fd` | `can't release OPA` | `0x639c4f28` | `0x361` | +0x16c | bl `0x63d6c784` | fall-through of `bne` at `0x639c506c` |
| 26 | `0x639c512e` | `0x639c5130` | `0x5918c9` | `0x63f569fd` | `can't release OPA` | `0x639c4f28` | `0x374` | +0x828 | bl `0x63d6c784` | fall-through of `bne` at `0x639c510e` |
| 27 | `0x639c520c` | `0x639c5210` | `0x5917e9` | `0x63f569fd` | `can't release OPA` | `0x639c4f28` | `0x387` | +0xee4 | bl `0x63d6c784` | fall-through of `bne` at `0x639c51ea` |
| 28 | `0x639c52b6` | `0x639c52ba` | `0x59173f` | `0x63f569fd` | `can't release OPA` | `0x639c4f28` | `0x39a` | +0x1c5c | bl `0x63d6c784` | fall-through of `bne` at `0x639c5294` |
| 29 | `0x639c535e` | `0x639c5362` | `0x591697` | `0x63f569fd` | `can't release OPA` | `0x639c4f28` | `0x3ad` | +0x15a0 | bl `0x63d6c784` | fall-through of `bne` at `0x639c533c` |
| 30 | `0x639c5408` | `0x639c540c` | `0x5915ed` | `0x63f569fd` | `can't release OPA` | `0x639c4f28` | `0x3c0` | +0x2318 | bl `0x63d6c784` | fall-through of `bne` at `0x639c53e6` |

Every row of the ledger carries the same facts at the same depth as E4032 (transfer, `r0..r3` last writers, the five
frame words with their last writer, gate, reachability, source line, map base), and `sink` / `sink_chain` /
`terminal_va`.

Notes per function (all ten bodies read from the disassembly):

- **`0x639c2c68`** (5 sites, maps +0xd8/+0x120/+0x168/+0x1b0): DEC *parse done* result handler; guard on
  `&handler+4` at `0x639c2c76`, then the type test `[msg+2] == 0xa` (`0x639c2c86`), then per map: find(key)
  `0x63d60184`, end() `0x63d60174`, test `0x63d6011a`, element `0x63d60128`, free
  `0x639c98b0(handler, &element+0x10)` (returns 1 on failure), erase `0x63d6024c`, payload copy `0x63d6c8e6`.
  Site 3 is the `test`-failed line (`can't find OPA`), the others the `free`-failed line.
- **`0x639c30dc`** (2 sites, +0x48/+0x90): same shape for the *stop done* result (`[msg+2] == 7`).
- **`0x639c33b4`** (4 sites, +0x1f8/+0x8b4/+0xf70/+0x162c): same shape for the *fmc tx done* result (`[msg+2] == 8`),
  keyed by au_id.
- **`0x639c38dc`** (4 sites): ImolaDecParse (`[DECHANDLER]ImolaDecParse\n` at `0x63f56a9b`, line `0x1ad`); the three
  insert failures at lines `0x173/0x184/0x195` branch to the shared tail `0x639c3adc`, the fourth (line `0x1a6`) falls
  into it; `0x639c3ae4 bl 0x63d6c784` then `b #0x639c3b60` which sets `r4 = 0x10000000` (the API error return).
- **`0x639c3bcc`** (4 sites): the *dec_a_picture* entry (it logs `DecAPicture res:0x%08X cnt:0x%08X(%d)` after
  `0x639e1f4c`); insert failures at lines `0xa9/0xba/0xcb` branch to `0x639c3e3a`, the fourth (line `0xdc`) falls into
  it; `0x639c3e42 bl 0x63d6c784` then `b #0x639c415e` which sets `r7 = 0x10000000`.
- **`0x639c4254` / `0x639c42f0`** (1 site each, line `0x41b`): two single-map OPA release loops, called only from
  `0x639c438c` ("finalize for forced stop", line `0x425`), which `ImolaDecStart` calls on its forced-stop branch
  (`0x639c448a`). `0x639c438c` drains ten maps: six through `0x639c4254` (+0x48/+0x90/+0xd8/+0x120/+0x168/+0x1b0) and
  four through `0x639c42f0` (+0x1f8/+0x8b4/+0xf70 by `bl`, +0x162c by the tail `b.w` at `0x639c4426`).
- **`0x639c4434`** (2 sites, +0x48/+0x90, lines `0x53`/`0x64`): ImolaDecStart; site 22 branches to the shared error
  tail `0x639c4594`, site 23 falls into it; the tail's `0x639c459c bl 0x63d6c784` is the emit and `b #0x639c461c` sets
  `r4 = 0x10000000`.
- **`0x639c4ec8`** (1 site, line `0x4f3`): ENC *dma330 info queue* push helper; `0x63d608e4` is a room check (it returns 1 while the count is <= 0x63, else 0); `0x639c4ee0 cbz r0, #0x639c4eee` takes the logging arm on 0 and the routine then returns 1; otherwise `0x63d608f0` pushes the pair into the ring (no store at count 0x64) and increments the count, and the routine returns 0.
- **`0x639c4f28`** (6 sites, +0x16c/+0x828/+0xee4/+0x1c5c/+0x15a0/+0x2318): ENC *bso done* handler; each site is one find (`0x63d601da`) and end test (`0x63d6012c`, its equality result is r8), free and erase block (not a loop); its release arm is reached only with `r8` = 0 (`cbz`/`beq` on `r8`), so `r2` = 0; `0x63d602ec` erases the entry.

## 5. Transfer and sink

- **23 of 30 sites** end in a direct `bl 0x63d6c784`.
- **7 sites** end in a tail branch to a shared error tail and reach the same wrapper there (the ledger records them as
  `transfer_kind: "b"`, not `bl`): `0x639c398a`, `0x639c39fa`, `0x639c3a6a` → `b #0x639c3adc` (`bl` at
  `0x639c3ae4`); `0x639c3ce2`, `0x639c3d58`, `0x639c3dca` → `b #0x639c3e3a` (`bl` at `0x639c3e42`); `0x639c451e` →
  `b #0x639c4594` (`bl` at `0x639c459c`). The chain is kept in `sink_chain` (tail, `0x63d6c784`, `0x639e2b60`); the
  sites that fall into the
  same tail (`0x639c3ad8`, `0x639c3e36`, `0x639c4590`) carry the direct `bl` address.
- `0x63d6c784` is **not** the `0x63c26e94` discard stub. It is a 40-byte shim
  (`0x63d6c784..0x63d6c7aa`, `push {r4,r5,r6,lr}; sub sp,#0x20`) that moves the caller's `sp+0x0..0x10` and a pointer to
  caller `sp+0x14` into its own frame and calls `0x639e2b60` at `0x63d6c7a4`. `0x639e2b60` drops the record at `0x639e2c80` when `logger+0x1908` is non-zero (`0x639e2b7c/0x639e2b7e`) or when an enable byte is zero: the bytes at `logger+0x1804+r2*8` (`0x639e2b80..0x639e2b8c`) and `logger+0x186c+r2*8` (`0x639e2b8e..0x639e2b9c`), where `r2` is the caller's r2 (`mov r5,r2` at `0x639e2b72`), not the category `0x68` in r1. Otherwise it reaches the unconditional format call `bl 0x639e2b10` at `0x639e2bce`; a second call `bl 0x639e2b10` at `0x639e2c26` is on a later arm. `0x639e2b10` prefixes `'[file:%s][L:%d]'` (`0x63f606a1` via `0x63ac97a4` at `0x639e2b3a`) and calls `0x63d6c746` and `0x63ace2fc`, but not `0x639e2854`; the only `bl 0x639e2854` in this area is at `0x639e2c70` inside `0x639e2b60`, and whether either call queues the record is not established here (unresolved). The discarded-stub variant `0x63c26e94` (`push {r0-r3}; movs r0,#0;
  add sp,#0x10; bx lr`) is not involved anywhere in this slice.
- `sink: "logger"`, `terminal_va: "0x639e2b10"` for every row (the formatter; the queueing call is unresolved, see above).

## 6. Argument contract (the same shape at every site)

`r0` = the return of `0x639e2ac4` (`bl` immediately after the guard in each block), i.e. the address of the shared
log-module object `0x643a1e44` (`0x639e2af2 ldr r0,[pc,#0x18]` + `pop`). `r1 = 0x68` (category). `r2` is `0` at all 30 sites: `movs r2, #0` at the DEC sites; at the `0x639c4f28` sites `mov r2, r8` runs only on the release arm, reached with `r8` = 0 (`cbz`/`beq`), and at `0x639c4ec8` `mov r2, r6` runs on the logging arm, reached with `r6` = 0. `r3 = 6` at every
site (`movs r3,#6` right before the transfer).

Frame: `sp+0x0 = 3` (level word), `sp+0x4 = ldrsb [handler+8]` (channel), `sp+0x8 = the file string` (dec or enc
handler `.cpp`), `sp+0xc = the source line`, `sp+0x10 = the format`. None of the four texts carries a conversion, so
no value word at `sp+0x14` is read: `len(stack_args) == 5` for all 30 rows.

## 7. Reachability

| `fn_va` | sole in-image caller | entry |
| --- | --- | --- |
| `0x639c2c68` | `0x639d327c` (`bl 0x639d32a2`, dec/imola_dec_state.cpp, `[IMLDECSTAT]Get DecParseDone result`) | two more levels (`0x639d343c`, `0x639d3504`) have no `BL` caller and no pointer word → **UNRESOLVED** |
| `0x639c30dc` | `0x639d025c` (`bl 0x639d0282`, `Get DecStopDone result`) | callers `0x639d343c`, `0x639d5f50` likewise → **UNRESOLVED** |
| `0x639c33b4` | `0x639d2f7c` (`bl 0x639d2f9c`, `get_result_dec_fmc_tx_done`) | callers `0x639d343c`, `0x639d5f50`, `0x639d673c` likewise → **UNRESOLVED** |
| `0x639c38dc` | `0x639d2dc8` (`bl 0x639d2f10`, `[IMLDECSTAT]DecParse NG`) | no BL/B.W into the thunks `0x63d64cb4`/`cba`/`cc0`/`cc6`/`ccc` (`b.w` to `0x639d2dc8`, `0x639d3504`, `0x639d673c`, `0x639d5f50`, `0x639d343c`) was found → **UNRESOLVED** |
| `0x639c3bcc` | `0x639d5540` (`bl 0x639d5a7e`, `[IMLDECSTAT]call dec_a_picture res`) | `0x639d5540` ← `0x639d673c` only → **UNRESOLVED** |
| `0x639c4254`, `0x639c42f0` | `0x639c438c` (6 + 4 call sites) | `0x639c438c` ← `0x639c4434` (`bl 0x639c448a`) |
| `0x639c4434` | `0x639d1c1c` (`bl 0x639d1c62`, `[IMLDECSTAT]call dec_start`) | `0x639d1c1c` has no caller/pointer → **UNRESOLVED** (as in E4032) |
| `0x639c4ec8` | **none** | no `BL` caller in the index, no absolute or `|1` pointer word in the image, `rea xrefs` returns `[]` → **UNRESOLVED** (dead or computed entry) |
| `0x639c4f28` | `0x639cccb4` (`bl 0x639ccffc`, common/imola_common_state.cpp, BSO_DONE arm) | `0x639cccb4` ← `bl 0x63d60ede` (E4055); callers above that → **UNRESOLVED** |

Both `DEC` functions receive the handler object from `[ctx+0x17eb8]` (`add.w r3, ctx, #0x17c00; add r3, #0x2b8;
ldr r0, [r3]`), the same object E4032 identified for `ImolaDecStop`/`Start`/`Parse`. For the `[IMLDECSTAT]` state
routines marked UNRESOLVED above, this record established no further `BL` caller or pointer word; that gap is inherited
from E4032 and is not closed here.

## 8. Corrections and disagreements

1. **Function extent `0x639c4434`: 578 → 572.** The index row includes 6 B of the next routine (code resumes at
   `0x639c4670` with `ldr r3,[pc,#0x14]`); the true end is `0x639c466e` (last pool word). This is the same correction
   E4032 recorded for `ImolaDecStart`; the ledger uses `fn_size: 572` and the consumer row says so in its `notes`.
   All other nine extents match the index exactly (each row ends on the next prologue).
2. **Per-function distribution.** The briefing's function list is right, but the sites are not spread as listed:
   `0x639c4434` (not `0x639c42f0`) owns the two `+0x48`/`+0x90` insert sites, and `0x639c4254` / `0x639c42f0` own one
   site each (the two survivors of the `0x639c438c` drain). Verified from the function table and the prologues.
3. **Pair re-derivation: 0 disagreements** with the index over the 60 `can't `-LF hits. The only trap is the width:
   five sites use `LDR.W` (4-byte instruction, imm12 byte offset, `add` two bytes later than the `LDR` form), so the
   `pool = align4(ldr+4)+imm8*4` rule of the briefing does not apply to them; the index's `pool_va`/`word`/`target`
   for those five are nevertheless correct.
4. **No text row, as expected.** None of the four texts has a `string`/`string_tag` row; `tagged: false` everywhere.
   The texts live at `0x63f569fd`, `0x63f56a10`, `0x63f56a78`, `0x63f57101`, each appearing exactly once in the image.
5. **Not claimed:** the other 30 `can't `-LF sites (`ldr_va` ≥ `0x639c54b2`, 26 of them share these texts: 9 `can't release OPA` and 17 `can't insert map`; the other 4 use `can't push opa queue`, `can't find handler.`, `can't find roi map element` and `can't release roi map element`), the
   bands `[IMLENCSTAT]`, `[IMLDECSTAT]`, `[ENCHANDLER]`, `[DECHANDLER]`, `[CMNHANDLER]`, `[STATECACHE]`, `[CDiag …]`,
   and every `ldr_va` already present in `docs/avcam-map/*.jsonl` (0 of 30 overlap).

6. **Corrections after the cross-check (verifier items 2-11, re-read from the bytes).** (a) Map base of sites 26 and 27 is +0x828 and +0xee4 (`adds r7,#8` at 0x639c50aa, `adds r7,#4` at 0x639c514c). (b) The 2c68 request copies are at +0xc (0x40 B), +0x4c (0x40 B) and +0xb4 (0x200 B). The consumer returns of 0x639c2c68, 0x639c30dc and 0x639c33b4 are the last release status in r5/r6/r5 plus a few writes, not 'any failure'. (c) 0x639c4254 and 0x639c42f0 log and return at once on a failing free (0x639c42ba, 0x639c4356): no clear of the entry and no further element. (d) 0x63d608e4 is a room check and 0x63d608f0 is the push, so 0x639c4ec8 logs when there is no room and pushes otherwise. (e) 0x639c4f28 has single find/end-test/free/erase blocks, not loops; its six sites have r8 = 0 on the release arm; 0x639c581a is an epilogue; 0x639c4fda is the [msg+2] != 2 error arm; sb == 0 skips seven release blocks (0x639c5002): the six of this slice and the +0x29d4 block (log 0x639c54ba); 0x639c54f4 and 0x639c5670 skip the other four; pic_id is the u16 at request+6. (f) 0x639c3bcc uses r0+0x1cc0+0x38 for its queue test (0x639c3be8). (g) 0x639c4486 is cbz; after a successful drain (0x639c448e) the inserts still run at 0x639c44ae. (h) The whole-image census has 9 LF-terminated string starts (not 13); 0x63f5bd47 is LF-terminated and preceded by `]`. (i) The sibling slice has 26 sites on the shared texts and 4 on other texts. (j) The logger enable bytes are indexed by r2 (mov r5,r2 at 0x639e2b72), the unconditional format call is 0x639e2bce, and 0x639e2b10 does not call 0x639e2854; the queueing call is unresolved.

## 9. What could not be resolved

- How any of the ten routines is entered from the IMOLA message loop (no `BL` caller, no pointer word for the
  level above `[IMLDECSTAT]`) — the same open question as E4032. In particular `0x639c4ec8` has **no** caller at all
  (`rea xrefs` empty, evidence `ev_cd5422c375556251a0ca961200b08b4279f2e2a382ef4a1230fa7efc369b06c7`), so it may be
  dead code in this image.
- Whether the r2-indexed (r2 = 0) enable bytes are on at runtime: the sites are statically live (they call the real
  formatter `0x63d6c784` -> `0x639e2b60`), but `0x639e2b60` can still drop every record. No replay was run for this record.
