# E4035 — Shard S1B `ADF`: the newline-terminated `[ADF]` log band on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `1B` (`S1B_liro_ipc_commands.json`), tag `ADF` (state stays `SPEC_READY`)
- **Artifacts:** `docs/avcam-map/adf-nl-a-{site-ledger,consumers}.jsonl` (271 sites / 186 consumers),
  `docs/avcam-map/adf-nl-b-{site-ledger,consumers}.jsonl` (272 / 189),
  `docs/avcam-map/adf-nl-c-{site-ledger,consumers}.jsonl` (272 / 196),
  `docs/avcam-map/adf-nl-d-{site-ledger,consumers}.jsonl` (272 / 159),
  `tests/test_avcam_s1b_adf_nl_band.py`

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 LDR+ADD pairs) |

## 2. Scope

`dossier ADF` and the 506 tag rows (488 distinct strings, E0528/E0529/E3004/E3006/E3103)
cover only the newline-free `[ADF]` texts. Every `[ADF]` text of this build that ends
`0x0a` is invisible to the map DB: `extract_strings` accepts `0x20..0x7e` only, so no
newline-terminated text has a `string` row, a `string_tag` row or a `string_ref` row.
This record maps that whole family.

Boundary census (whole-image scan of NUL-terminated printable runs; the run is allowed
to cross the heuristic `data`/`rodata` boundary at `0x63ea6000`, which is not a container
boundary):

| Group | Texts | Sites |
| --- | --- | --- |
| `[ADF]` texts, newline-free | 488 | 527 (the map DB's `ADF` tag, E0528/E3103) |
| `[ADF]` texts, newline-terminated | 1,027 | 1,132 |
| — of which with at least one LDR+ADD(pc) site | 997 | 1,132 |
| — of which zero-reference (no LDR+ADD pair, no 4-byte pointer word anywhere) | 30 | 0 |

The 527 plain sites are not re-claimed. The 1,027 newline texts are entirely new to the
map: no committed ledger names any of them, and 0 of them has a `string` row.

Two exclusions keep this record disjoint from what is already mapped:

1. **`[ADF][DBGCMD]` 45 sites / 33 texts** are rows of `docs/avcam-map/dbgcmd-site-ledger.jsonl`
   (E4015). An overlap scan on `ldr_va`, `add_va` and `string_va` finds exactly those 45
   sites (33 texts) shared with the 1,132, and nothing else shared with any of the 116
   merged `docs/avcam-map/*.jsonl` ledgers. They are not re-claimed here.
2. **30 zero-reference texts** carry no site of any kind: no LDR+ADD pair, no 4-byte
   pointer word anywhere in the 16.8 MB image, and Ghidra's reference query returns an
   empty set for each of the 30 (e.g. `0x63e9eab5` `[ADF]ZOOM[0] (v,p,s,f)=...`,
   ev_6454fd49c633e74c1b0207ad1c9b1a740cb97d9e876aef213d7197ad56b3859c;
   `0x63ea04b1` `[ADF]ProcBuffMgrBase::GetInstance err`,
   ev_df5cbdd2fda8e6bfb60b900409efff4bf0bdacd4e9f15bdba79ae604297e737c;
   `0x63eaac4a` `[ADF]INIT Resend Err %x`,
   ev_ba2370b3e9fdca27e0ac7f2941456c08f30e60efa401bc3448c103bdcf78da2e).
   They stay unmapped; `docs/avcam-map/README.md` is not edited.

**Subject of this record: 1,087 sites / 964 texts / 718 consumer functions / 730 consumer
rows**, in four text-VA bands of roughly equal size. A function appears in two bands when
its sites carry texts of both (12 such functions, 730 = 718 + 12).

| Band | Text VAs | Sites | Texts | Functions | `bl` | `b.w` | `b` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `adf-nl-a` | `0x63e99d9b..0x63e9d914` | 271 | 213 | 186 | 267 | 2 | 2 |
| `adf-nl-b` | `0x63e9d92e..0x63ea1a5d` | 272 | 241 | 189 | 260 | 10 | 2 |
| `adf-nl-c` | `0x63ea1a8e..0x63ea5dc6` | 272 | 245 | 196 | 271 | 1 | 0 |
| `adf-nl-d` | `0x63ea5e34..0x63ead248` | 272 | 265 | 159 | 264 | 5 | 3 |
| **Total** | `0x63e99d9b..0x63ead248` | **1,087** | **964** | **718** | **1,062** | **18** | **7** |

## 3. Method

1. A census over all 109,599 LDR+ADD(pc) pairs selected targets whose bytes start `[ADF]`
   and end `0x0a` (1,132 sites / 997 texts), sorted by text VA and cut into four
   consecutive bands of 271/272/272/272 sites. The cut is by text VA, so the bands are
   disjoint by construction; each band was mapped by its own worker into its own pair of
   files.
2. Every row was re-derived from the image: the `ldr`/`ldr.w` `[pc,#imm]` literal, the pool
   word, the same-register `add`/`add.w pc` (also the `+2`/`+6` shifted forms) and the exact
   bytes at the resulting address, accepted only when the sum is the start of the quoted
   text. All 1,087 rows reproduce.
3. Every row records the pair VAs, the true consumer entry and extent, the transfer
   (`bl`/`b`/`b.w`), its target, the last writer of `r0..r3`, the follow-up stack words, the
   sink chain and the gate (the decisive branch, its address, condition and direction).
4. Every consumer row is one function of one band: identity (from the `[ADF]` labels the
   routine logs, since the image carries no symbols for these addresses), role, inputs,
   outputs, calls, return paths, its site count and the sink, recovered from the body.
5. Four independent verifiers re-derived the site rows with their own decoder and re-read
   the consumer rows against the disassembly; the refuted prose is listed in section 6.

## 4. Census

- **Sinks: 1,087 of 1,087** transfers end at the 8-byte discard stub `0x63c26e94`
  (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`), so every text and operand of this
  family is compiled out in this build — the same shape E4030/E4033/E4034 found for the
  newline `[SDF]` family. The 7 `b` rows jump to a one-entry local join that then `bl`s the
  stub, and each carries that join in `sink_chain`.
- **Texts**: 901 of the 964 are a bare `[ADF] <message>`. The bracketed families are
  `[ADF][ERR]` 65, `[ADF][ADJ]` 27, `[ADF][SYSND]` 22, `[ADF][SAN]` 16, `[ADF][OUT]` 15,
  `[ADF][IN STATE]` 12, `[ADF][adf]` 11, `[ADF][CH SRC]` 6, `[ADF][SET ANA]` 4,
  `[ADF][SYS]` 3, `[ADF][GS]` 2 and one each of three further tokens (14 distinct).
- **Sites per function**: 493 functions host one site, 160 host two, 41 host three, 11 host
  four, 4 host five and 4 host six; the largest are `0x636127ce` (28 sites, `ADJ_CMD_AVBB_ADF`),
  `0x6360b26c` (10, LPCM PB start), `0x635e5540` (9, `SET_INPUT SetInt2MicConfigParamTypeCh`)
  and `0x635e53b0` (8).
- **Operands**: the format is in `r0` at every transfer. `r1` is written by a `mov`/`movs`
  or loaded from a field or a literal at most sites; `r2`/`r3` are written at a minority and
  are named as "not an argument" where the format has fewer than 2/3 conversions. Exactly
  40 rows pass stack words, for the fourth and later conversions: the ledger lists one word
  per conversion beyond the third, at `sp+0x0`, `sp+0x4`, ... in call order, with the store
  instruction that wrote it (9 words on two rows, 7 on two, 5 on nine, 4 on three, 2 on
  eleven, 1 on eleven). The count is fixed by the format itself (`len(stack_args) ==
  conversions - 3`), and the other 1,047 rows pass none.
- **Gates**: 361 rows are straight-line from the routine's entry; the other 726 sit behind at
  least one branch, and each row names that branch, its condition and the taken/not-taken
  direction that reaches the log call. Two rows (`0x635fed5e`, `0x635fed6c`) are `tbb`
  case targets of the dispatch at `0x635fed56`, bounded by `cmp r4,#3` / `bhi`, and one row
  reaches the call through a four-way merge chain.
- **Call graph**: the 730 consumer rows name 4,254 callee instances. The `[ADF]` newline
  band is the audio-driver framework's dispatch/PTM/`Proc*` trace layer: `AdfBackUpCtrl`,
  `ProcPin*`, `ProcTimeKeeper*`, `ProcBuffMgr*`, `AdfCmdInputCtrl`, `AdfExec*Monitor`,
  `ProcLpCmdExecuter*` and the `SET_*`/`PROC_*`/`MSG_*` command completions.

## 5. Entry and extent corrections

Of the 718 functions, 518 use the index extent unchanged. The other 200 are corrected,
each against the call graph and the bytes, never by assumption:

- **56 true entries are not an index row.** 51 rows start 2 B late (on the `push`/`push.w`
  after the routine's first `ldr r0,[pc]`, `cmp r1,#N`, `ldrb` or `ldrh`), one starts 4 B
  late (`0x6360ae88`: `mov r0, r1; mov r1, r2` before the `push {r3, lr}`), and four are
  entries the index does not have at all: three Ghidra-only 36-byte getters
  (`0x635fee64`, `0x635fef40`, `0x63601328`, each with a real `bl` caller, a literal pool
  and a cold log-only fragment after it) and `0x635eafd8`, a routine that the index rolled
  into the previous function's row and that a `bl` at `0x635eb1c4` reaches. In every case a
  real `bl` reaches the corrected entry and none reaches the index row (the three band-a
  entries `0x635e9018`, `0x635e90b8`, `0x635ec024` have no caller at all and say so in their
  `gate`); the ledger keeps `fn_va <= ldr_va` for every row.
- **144 extents are shortened.** 143 end exactly at another routine's entry that a
  `bl`/`blx` reaches and that the index has no row for, so the index row over-covered a
  nested routine (this was the largest defect the red-team found: 112 functions, three of
  the four bands). One more, `0x635e8f58`, ends at the next row's corrected entry
  `0x635e9018`. A function's extent may include its own literal pool but never the next
  routine's first instruction.
- The three Ghidra-only getters' sites (`0x635fee7c`, `0x635fef58`, `0x63601340`) are cold
  log-only fragments (`ldr r0,[pc]; add r0,pc; b.w 0x63c26e94`) that follow the getter's
  pool, have no caller of their own (`rea xrefs` returns `[]`; the preceding `bx lr` cannot
  fall through) and end at the next true entry; the ledger attributes each to its getter and
  says so in the row's `gate`.
- Two index rows cover two routines each; both second routines are recorded at their own
  true entry with a 184-byte extent: `0x63616710` and `0x63616c48`.

## 6. Red-team

Four independent verifiers, one per band, re-decoded the site rows with their own decoder
and re-read the consumer rows against the disassembly. Every band's site rows, transfers,
sinks and (after the fixes below) extents were upheld; the refuted items were:

- **Band a (271).** The derivation of all 271 rows, the 267 `bl` / 2 `b` / 2 `b.w`, the 31
  entry corrections and all `calls` lists held. Refuted: one site misattributed by an
  over-covering extent (`0x635eafec`, really entry `0x635eafd8`), 43 extents that reached a
  nested entry, and 18 consumer rows whose `returns`/`outputs` described the swallowed
  routine (e.g. `0x635e4a9c`, real body ends at `0x635e4ad6`; the cited returns
  `0x635e4ae8`/`0x635e4b06` are getters at `0x635e4adc`/`0x635e4af4`).
- **Band b (272).** The derivations, the 260 `bl` / 10 `b.w` / 2 `b`, all 16 entry
  corrections and 34 trims, and the three Ghidra-only getters (pool and empty tail xrefs
  confirmed) held. Refuted: three `gate`s that claimed a `bx lr` falls through (impossible;
  the following bytes are the routine's pool — they now read "unreachable cold log tail"),
  nine `gate`s that claimed pointer reach where the reach is really a `b.w` tail
  (`0x63c16a94 -> 0x635f7a2c`, `0x63600bea -> 0x63600b4c`), and seven consumer `calls` lists
  that omitted the shared callee `0x63d9b74a`.
- **Band c (272).** The derivations, the 271 `bl` / 1 `b.w`, all 196 extents as claimed and
  the register/gate/consumer facts (261 register cites re-checked) held. Refuted: two rows
  with an empty `stack_args` although the format takes six and five stack words
  (`0x635c75fe`, `0x635c76b8`), and the "no write … carried in from the caller" `r2`/`r3`
  prose on loop rows where the register is not an argument at all.
- **Band d (272).** The derivations, the 264 `bl` / 5 `b.w` / 3 `b`, the nine entry
  corrections and the consumer rows held. Refuted: eight "no write" register fields; only
  one was substantive (`0x6360ae46`: `r1` is the returned status, moved into `r1` at
  `0x6360ae4a`), the others were registers the format does not read.

Integration corrections, all re-derived from the image:

1. **Extents.** The 112 functions whose extent reached a nested entry are trimmed at it
   (43 in band a, 43 in band c, 26 in band d), and the consumer `role`/`inputs`/`outputs`/
   `returns`/`calls` of the affected rows were re-derived from the trimmed body
   (42 in a, 18 in c, 26 in d changed materially). `0x635eafec` moved to `0x635eafd8`.
2. **Stack words.** `stack_args` was recomputed for all 1,087 rows from the stores between
   the routine entry and the transfer: exactly `conversions - 3` words at `sp+0x0`,
   `sp+0x4`, … in call order. 40 rows pass them (1..9 words); 59 rows had previously
   carried stores of unrelated variables and now carry none; the two band-c rows were
   missing theirs.
3. **Registers.** The 1,693 `r2`/`r3` fields on registers the format does not read now say
   "not an argument at this transfer: the format has N conversion(s), so the call reads
   …"; the one false `r1` writer and the one false `r2` writer found by the verifiers are
   corrected (`0x6360ae46`, `0x635e5798`).
4. **Call lists.** 31 consumers (7 in b, 24 in d) gained `0x63d9b74a`, which the trimmed
   extent really calls; every consumer's `calls` now equals the set of `bl`/`blx` targets
   inside its extent.

A second verifier pass over the merged files re-derived the corrected extents, the stack
words and the register fields (section 6.1).

## 7. Checks and ship

- `python3 loop/tools/avcam.py verify` on the committed tree: **0 FAIL / 0 WARN** (16 files; the one changed
  shard entry is the `ADF` note, which keeps the state `SPEC_READY` and cites E4035).
- `python3 loop/tools/avcam.py checks --tree <tree>`: **4/4** (dashboard, status svg, svg test,
  `ci_check` 6/6 including the knowledge-map freshness test).
- `tests.test_avcam_s1b_adf_nl_band`: **6/6** — band counts, band partition, per-row invariants
  (`fn_va <= ldr_va`, `ldr < add`, `transfer < fn_va+fn_size`, `sink == discard-stub`, stack-word
  count `conversions - 3`), the no-re-claim guard against E4015's `[ADF][DBGCMD]` sites, and the
  consumer/site partition.
- An independent orchestrator pass re-derived every row again after the second verifier round:
  1,087/1,087 census triples, exact bytes, transfer kind and target, extent containment, no extent
  reaching a live nested entry, stack words, consumer partition and `calls` sets — 0 problems.
- The generated pages (`docs/map/*`, `docs/images/*`, `README.md` pin) were rebuilt with the repo
  tools, never hand-edited.
- One commit from `origin/main` `f12ccea8`.
