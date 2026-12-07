# E4037 — Shard S1B `jpg`: the newline-terminated `[jpg]` band (lower half) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `1B` (`S1B_liro_ipc_commands.json`), tag family `jpg` (no shard item; recorded here and in the ledgers)
- **Artifacts:** `docs/avcam-map/jpg-nl-a-{site-ledger,consumers}.jsonl` (160 sites / 29 consumers)

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (`pair`, 109,599 rows) |

## 2. Scope

`[jpg]` is not a map-DB tag: `extract_strings` accepts `0x20..0x7e`, so the four
texts, which all end `0x0a`, have no `string` or `string_tag` row. A whole-image
scan finds exactly these four texts, and the LDR+ADD pair index holds exactly 320
sites for them — 147 on `0x63f7021f`, 148 on `0x63f7024b`, 10 on `0x63f7030a`, 15
on `0x63f70489` — with no pair into any of them from a second base. (The task
brief lists 148/147 for the first two; the index word is the transposed pair, and
band a is 75/75 either way.)

The 320 sites are cut by LDR address into two disjoint artifacts of 160. This
record covers **band a** only: sites `0x63a053a4..0x63a090f4`, 29 host functions.

| Text VA | Text | Band-a sites |
| --- | --- | --- |
| `0x63f7021f` | `[jpg][err]%s(%d): %s\n` | 75 |
| `0x63f7024b` | `[jpg]%s: 0x%08X(%u)\n` | 75 |
| `0x63f7030a` | `[jpg]%s\n` | 10 |
| `0x63f70489` | `[jpg][err][%s] %s(%d): %s\n` | 0 |
| **Total** | | **160** |

No function carries sites above the cut; the band is closed by construction
(sorted by site address) and by the union check below. The `0x63f70489` text has
no site in band a.

**Closure (union).** Besides the pair index, the REA/Ghidra xref union over the
four texts was checked at the same time (evidence ids
`ev_4264f2f474629bceada5e7d143b14c74fcfebf27e1a31d323e99230082f27f99` and
`ev_afac74093187858c475f1ebef5f8adc9fa21f89977dbb78d23576a08d04b7a95` for
`0x63f7021f`/`0x63f7024b`, and
`ev_175de2bf825e752b87a3a942eb13a1d8b31437eb6bbfb0a063efbe5ac7f907d3` and
`ev_b9ce81b63d475d9259b00a5c6aca9d9294ae5d6f3ac6b87d951d6e24f3e82b5d` for
`0x63f7030a`/`0x63f70489`). Every Ghidra reference to the four texts inside the
band-a LDR range `0x63a053a4..0x63a090f4` is an LDR+ADD pair add-site: no band-a
function reuses an already-loaded `[jpg]` pointer. The ten pointer-reuse
invocations the xref union reports lie outside that range and are not part of
this record. The pair index and the Ghidra xrefs therefore agree on band a's
population.

## 3. Method

1. The sites come from the independent LDR+ADD(pc) pair index, not Ghidra's
   function table: `target in {0x63f7021f,0x63f7024b,0x63f7030a,0x63f70489}`
   yields 320 rows; sorted by `ldr_va`, band a is rows 1..160.
2. Every ledger row re-derives the pair from the image bytes: the `ldr`/`ldr.w`
   `[pc,#imm]` literal, its pool word, the same-register `add pc`, and the
   NUL-terminated bytes at `word + add_va + 4`. All 160 rows reproduce the
   quoted text byte-for-byte; the measured LDR→ADD deltas are 4, 6, 8, 10, 14 and 16 B
   because the block loads more than one literal.
3. Every transfer is read at its own address (`bl`, `b` or `b.w`) and followed
   to its terminal; each local join and the terminal stub are disassembled.
4. Every host body is disassembled and read: entry, epilogue, call list, and the
   register state at each transfer (including stack slots and the values written
   by a join).

## 4. Transfers and sink

All 160 transfers end at **`0x63c26e94`**, a discard stub, not a formatter:

```
0x63c26e94  push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr   (8 B, 4 instructions)
```

It saves and drops `r0..r3`, returns 0 and stores nothing, so every `[jpg]` line
in band a is **compiled out** in this build: the format pointers and the argument
registers are dead. The transfer shapes are:

- **148 direct**: 147 `bl 0x63c26e94` and 1 `b.w 0x63c26e94` (tail transfer at
  `0x63a07b3a`).
- **12 `b` into a local join**, in four distinct joins, each of which then runs
  `bl 0x63c26e94`:
  `0x63a07b36` (`pop.w {r4,lr}; b.w 0x63c26e94`, 9 sites),
  `0x63a05518` (`mov r3,r2; bl 0x63c26e94`, 1), `0x63a057e4`
  (`mov r3,r2; bl 0x63c26e94`, 1), and `0x63a0906e`
  (`ldr r2,[sp,#0x74]; mov r3,r2; bl 0x63c26e94`, 1).
  The join address is recorded in `sink_chain`; the terminal remains `0x63c26e94`.

Because the stub takes no arguments, the interesting content is the caller-side
contract, which is what the ledger records.

## 5. Argument contract

- `[jpg][err]%s(%d): %s\n` (75): `r0` format, `r1` source `.c` path, `r2` source
  line, `r3` routine name.
- `[jpg]%s: 0x%08X(%u)\n` (75): `r0` format, `r1` a short field label, `r2` the
  value (`%08X`/`%u`), `r3` the same value (`mov r3,r2`). `r1` is one of six
  labels: `iec` (66), `saDrvErr` (2), `msg->result_common.unique_id` (2),
  `errNum` (2), `jpegErr` (2), `unit_id` (1).
- `[jpg]%s\n` (10): `r0` format, `r1` a fixed message `Err: call ddl_sa*`.

The `%08X` / `%u` pair reads 32 bits, while several sites load a narrower field:
`ldrb` for `unique_id`, `[sp,#…]` halfword/word slots otherwise. The line
immediates span `0x55..0x96a` (85..2410). When the value comes from a stack slot
it is listed in `stack_args`; the 021f line is always an immediate (`movs`,
`mov.w` or `movw`).

## 6. Entry and extent corrections

The call-edge table was checked for calls to `index_entry-2` / `index_entry-4`.
**Five** of the 29 hosts are late index entries: every caller `bl`s entry−2/−4,
and **no** call (any kind) targets the index entry:

| Index entry | True entry | Δ | Callers | Index size | True size |
| --- | --- | --- | --- | --- | --- |
| `0x63a05a6c` | `0x63a05a68` | −4 | 11 `bl` | 184 | 184 (end also −4) |
| `0x63a05b24` | `0x63a05b20` | −4 | 1 `bl` | 178 | 180 |
| `0x63a05bd6` | `0x63a05bd4` | −2 | 17 `bl` | 192 | 194 |
| `0x63a073a6` | `0x63a073a4` | −2 | 7 `bl` | 254 | 256 |
| `0x63a07a56` | `0x63a07a54` | −2 | 18 `bl` | 450 | 452 |

The skipped instruction is the dispatch lead-in the body reads:
`0x63a05a68 ldr r3,[pc,#0x9c]; movs r2,#0` then `0x63a05a6c push`; likewise
`0x63a05b20`, `0x63a05bd4`, `0x63a073a4`, and `0x63a07a54 cmp r1,#0x21` before
`0x63a07a56 push`. Two further extents end at the next routine's lead-in rather
than at the index end: `0x63a059ba` ends `0x63a05a68` (178→174 B) and
`0x63a06f54` ends `0x63a073a4` (1106→1104 B). The inter-function gaps elsewhere
are other indexed routines that carry no `[jpg]` site (e.g. `0x63a05968`, an
82-byte memset/init wrapper), not padding, so those extents are unchanged.

**Seven routines were re-keyed** (`fn_va` / `fn_size`) in the site rows and the
consumers, and each affected row states the old index row and the correction.
`fn_va` now never exceeds a site's `ldr_va`, and `ldr_va < fn_va + fn_size` holds
on all 160 rows.

## 7. Consumer contracts

The 29 hosts are the JPEG driver's cancel/close/cmdbuffer/common/RSL builders and
the decode header validators, plus one unnamed `ddl_sa*` command dispatcher
(`0x63a07a54`). `subsystem` is `[jpg]`. Identities are recovered from the logged
`(source file, routine)` strings: **6 source files** (`dgi_jpeg_common_make_rsl_musashi.c`
33, `dgi_jpeg_decode.c` 19, `dgi_jpeg_common.c` 8, `dgi_jpeg_cmdbuff.c` 7,
`dgi_jpeg_close.c` 6, `dgi_jpeg_cancel.c` 2) and **33 routine names**. Two index
routines log more than one name — `0x63a08280` logs the five
`dgis_jpeg_decode_check_{dht,dqt,sof,sos}` / `scan_marker` routines and
`0x63a08c1c` logs `analyze_header` and `check_eoi` — i.e. the compiler merged that
many inlined source routines into one body, and the consumer rows say so. The
`0x63a07a54` dispatcher logs no source file: it switches on `r1` and, on a
non-zero return, logs `Err: call ddl_sa*` (`CodecOpen`, `CodecOpenConfirm`,
`CodeOpenConfig`, `CodecClose`, `JpegCalcStart`, `JpegCalcCancel`, `Open`,
`Close`, `CalcStart`, `SetBandWidth`).

Each consumer row carries inputs (first read of `r0..r3`), outputs (nearest `r0`
writer before the return), the resolved `calls`, the return instruction, the site
count and the identity sources.

## 8. Checks

- All 160 pairs and texts re-derived from the image bytes; 160/160 match.
- Band split 160/160 by sorted `ldr_va`; band a is 75/75/10 for the three texts.
- All 160 transfers resolved to `0x63c26e94`; the stub body re-read and confirmed
  side-effect free.
- All 29 host bodies disassembled and read; entries, returns, calls and the
  per-site register/stack state checked.
- Entry/extent re-derivation against the call-edge table (five late entries, two
  end corrections).
- `python3 loop/tools/avcam.py verify` run on the branch: **0 FAIL, 0 WARN**
  (3 files, 0 shard entries changed).
- `python3 loop/tools/avcam.py checks` passes dashboard, status svg and svg test;
  its `ci` step reports the expected follow-up that this record belongs to no map
  area. Registering it means adding `E4037` to the `records` list in
  `docs/map/sources/qemu-a6400.toml` and regenerating `docs/map/index.json`, the
  status SVG and its README cache buster. This slice is limited to the three new
  files, so that registration is left to the orchestrator (the same files were
  regenerated for E4036).

## 9. What stays open

- What `[jpg]` abbreviates (it is the JPEG driver's log prefix) and why the four
  texts use different field contracts (error trace vs labelled value) is not
  documented in the image.
- The stub `0x63c26e94` is shared by many families; which build flag removed the
  formatter is not established here.
- The band-a functions' role in the live JPEG pipeline is named only by the
  logged source/routine strings; no symbols exist for these addresses.
