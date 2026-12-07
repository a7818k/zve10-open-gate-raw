# E4030 — S9R `ERROR`: the untagged `[ERROR]`-severity band below the `[RC]` family on `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `9R` (`S9R_residue.json`), item `ERROR` (state stays `DECOMPILED`)
- **Artifacts:** `docs/avcam-map/error-untagged-site-ledger.jsonl`,
  `docs/avcam-map/error-untagged-consumers.jsonl`,
  `tests/test_avcam_s9r_error_untagged_ledger.py`

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` |

## 2. Scope

E4027 closed the 98 indexed `[ERROR]` strings (270 sites, 126 consumers) and left
`docs/avcam-map/error-untagged-census.jsonl` (140 strings, 551 sites) as the next
slice. The census spans two unrelated families:

- **`[RC]` (424 sites)** — the Resize/Copy/Fill/Distortion driver logs already
  attributed as the shard-2D tag `RC` by E2184 (570 sites in 142 functions on the
  same image). Not re-claimed here.
- **everything below `0x63a00000` (126 sites, 84 strings, 58 functions)** — the
  subject of this record: `[SDF]` 100 sites, `[ERROR]` 16, `[VDF]` 4 and six
  `FW: ... ERROR!` RawDevelop/NotifyStillInfo texts.

The 84 strings have no `string_tag` row of any kind: the extractor rejects their
trailing control bytes (`0x0a` in most), so the census is their only index. They
are read here from the image bytes.

## 3. Method

1. Two bands partitioned by consumer-function address: `USDF` (100 sites /
   53 functions, `0x636b2da4..0x636e3548`) and `UTAIL` (26 sites / 5 functions,
   `0x6372fde0..0x639d0d76`). Each was mapped by its own worker.
2. Every site was re-derived from the image: decode the `LDR`/`LDR.W` literal,
   read the pool word, follow the same-register `ADD`/`ADD.W` with the PC operand,
   and accept only when the result is the exact start of the quoted text.
3. Each row records the `LDR`/`ADD` VAs, the true consumer entry and extent, the
   transfer (`bl`/`b`/`b.w`) and target, the last writer of `r0..r3`, the stack
   words of the follow-up report, the sink chain and the gate (the decisive
   conditional branch and the condition under which the site runs).
4. One red-team verifier per band re-derived the pairs with its own decoder,
   re-read every body, checked every gate against the real branch, the stack
   words, the sink chains and the extent claims. Refuted prose was corrected
   before commit (section 6). No site or consumer row had to be removed.

## 4. Census

- 126 sites, 126 distinct `add_va`, 84 distinct strings, 58 consumers.
- By text prefix: `[SDF]` 100, `[ERROR]` 16, `[VDF]` 4, `FW:` 6.
- By sink: **104** sites end at the discard stub `0x63c26e94`
  (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`) and are compiled out in this
  build; **22** reach live terminals — `0x6394ec5c` (6 sites, message builder
  into `0x6394e4e4`) and `0x63d6c784` (16 sites, tail branch to `0x639e2b60`,
  which writes the `ERR LOG BUF FULL!!`-guarded log buffer).
- Transfers: `bl` 92, `b` 31, `b.w` 3. 31 rows carry a `sink_chain` (the local
  join between the site and its terminal). 292 formatter stack words are
  recorded across the rows.

## 5. Findings

### 5.1 `[SDF]` band (100 sites, 53 functions)

- The band is the API-base/Boot error reporting of the SDF service
  (`ApiBase.cpp`, `ApiInstanceManager.cpp`, `SdfMsgAnalyzerRcvBase.cpp`,
  `SdfSequence*.cpp` file strings, `GetUtilityInstance`, `GetEventFlgId`,
  `ExecInternalQueueCmd`, `ExecDataflowMsgParallel`, `Release` as the routines'
  own `%s()` arguments). All 100 sites are compiled out: each ends at
  `0x63c26e94`.
- Three dominant consumers: `0x636d80d0` (18 sites) maps DMM return codes to
  `[SDF][ERROR]` texts through a TBB at `0x636d80d6` (table `0x636d80da`;
  index 0 → `ERR_RESTORE` `0x636d814c`, index 8 → `ERR_UNIT_TYPE`, index 11 →
  OK `0x636d80ec`); `0x636daad4` `ExecDataflowMsgParallel` and `0x636db094`
  `ExecInternalQueueCmd` are queue/dispatch report paths.
- Extent correction: index row `0x636d808c` (280 B) covers two routines —
  `0x636d808c` (68 B, no `[ERROR]` site) and `0x636d80d0` (212 B,
  `0x636d80d0..0x636d81a4`), called from `0x636d81f0`, `0x636d851c`,
  `0x636d8910`, `0x636d8c8c`, `0x636d90ac`, `0x636d94bc`. The 18 rows are keyed
  to `0x636d80d0`. All other 52 extents match the index.

### 5.2 Tail band (26 sites, 5 functions)

- `0x6372fde0` (3 sites) and `0x6372ff80` (1) are EVF parallax path/status
  checks; all four are compiled out (`0x63c26e94`).
- `0x638dfe44` (1) and `0x638e47bc` (5) are the six `FW: ... ERROR!` RawPlay /
  NotifyStillInfo handle-open and tag-pointer reports, printed through
  `0x6394ec5c`; `0x638e47bc` passes `Stage_RawPlayInit` (`0x63f33218`) at four
  of its five sites, the fifth passes `r1=r6`. Both functions are reached by
  `b.w` tail callers (`0x63d3f790` → `0x638dfe44`, `0x63d3f140` →
  `0x638e47bc`), which the call index and the literal scan do not show. The
  `Stage_RawPlay.cpp` string at `0x638e489c` belongs to a non-census FATAL site,
  not to these six rows.
- `0x639d0d76` (16 sites, 2970 B) is the `imola_dec_state` STOP/RESET
  counter/error dump, the only live-print consumer of the band: 8 STOP sites are
  entered by `beq.w 0x639d1034` (caller Z set, `r1` unread) and gated by the
  mismatch at `0x639d12ba`; 8 RESET sites are entered by `beq.w 0x639d1494`
  (Z clear, `r1 == 3`) and gated by `0x639d171a`. All 16 print through
  `0x63d6c784` → `0x639e2b60`. The `r1 == 1` block
  (`0x639d0d8e..0x639d0fd0`) is a debug print with no `[ERROR]` site.
- The `0x639d0d76` dump is the only consumer of the band whose texts are live;
  every other tail site is compiled out or a `FW:` report through `0x6394ec5c`.

## 6. Red-team corrections

- Tail band: the `0x6372fde0` gate's `bne` target is `0x6372fe16`; the eight
  STOP gates were re-stated as Z-set entry plus the `0x639d12ba` mismatch with
  `r1` unread; the consumer role's `1 = STOP` mode table was wrong and removed;
  the two `b.w` callers were added; `Stage_RawPlay.cpp` (`0x63f248fa`) belongs to
  the non-census site at `0x638e4896`, not to the five `[ERROR]` sites.
- `[SDF]` band: the DMM TBB case table was rebuilt from the table bytes
  (`0x636d80da`); 19 `stack_args` sources where a `bl` return was mistaken for a
  `.data` word were corrected; three secondary gate citations were narrowed
  (`0x636dc84a`, `0x636dac5e`, `0x636db178`); the `0x636db384` loop counter is
  `r5`, not `r0`; `0x636e35c6`'s quoted `r1..r3` are clobbered by the preceding
  calls; the `0x636dc778` family is a retry loop, not a proven periodic printer.
- No row was reverted: the site inventory, pairs, extents, terminals, transfers
  and consumer counts were upheld by both verifiers.

## 7. Checks

- `python3 loop/tools/avcam.py verify`: 0 FAIL on the commit.
- `python3 loop/tools/avcam.py checks`: see the pull request; the only expected
  local failure is the pre-existing E0219 record check.
- `tests/test_avcam_s9r_error_untagged_ledger.py` checks the committed counts,
  sorting, function containment, sink chains, stack-word format, consumer/site
  agreement, the prefix census, the no-overlap rule against the tagged ledger
  and the exact census-band coverage.

## 8. Limitations and next

- Static only: the linked replay harness is bound to `90d515cf`, so none of these
  consumers is replayed on `dd8f8d0c`.
- Not established: the live object/vtable behind `0x6372fde0`'s virtual calls,
  what `0x639d0d76` receives from, and which subsystem drains the `[SDF]`
  records (the texts are compiled out, so no runtime consumer exists).
- The `[RC]` part of the census (424 sites) stays with the shard-2D `RC` item and
  E2184; do not re-claim it here.
