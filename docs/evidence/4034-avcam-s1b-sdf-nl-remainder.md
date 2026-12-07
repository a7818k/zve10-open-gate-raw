# E4034 — Shard S1B `SDF`: the remaining newline-terminated `[SDF]` bands on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `1B` (`S1B_liro_ipc_commands.json`), tag `SDF` (state stays `SPEC_READY`)
- **Artifacts:** `docs/avcam-map/sdf-nl-plain-site-ledger.jsonl`,
  `docs/avcam-map/sdf-nl-plain-consumers.jsonl`,
  `docs/avcam-map/sdf-nl-debug-site-ledger.jsonl`,
  `docs/avcam-map/sdf-nl-debug-consumers.jsonl`,
  `tests/test_avcam_s1b_sdf_nl_remainder.py`

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 LDR+ADD pairs) |

## 2. Scope

E4033 (PR #1057) closed the largest newline-terminated `[SDF]` band,
every `[SDF][INT_ERROR]` text (797 sites / 50 formats / 293 functions), and left
the rest of the family open: 254 plain, 100 `[SDF][ERROR]`, 98 `[SDF][DEBUG]`
and 12 elsewhere.
This record closes all of them except the 100 `[SDF][ERROR]` sites, which are
already mapped: an overlap check proved that all 100 ldr_va values of that band
are rows of the merged `docs/avcam-map/error-untagged-site-ledger.jsonl`
(E4030, band `USDF`, 100 sites / 53 functions; same `string_va` for 100/100 and
the same text with E4030's `text` field trimmed of the trailing `0x0a`). They are
not re-claimed here.

The subject of this record is therefore the remaining **364 sites / 196 strings /
108 consumer functions** in six groups:

| Band slug (artifact) | Sites | Strings | Functions | Text VAs |
| --- | --- | --- | --- | --- |
| `plain` — `[SDF] <message>` | 254 | 184 | 65 | `0x63edd6e2..0x63ee354b` |
| `debug` — `[SDF][DEBUG] ...` | 98 | 3 | 36 | `0x63edfa7f..0x63edfad1` |
| `ccnr-encode` — `[SDF][CCNR_ENCODE] ...` | 6 | 4 | 4 | `0x63ee1790..0x63ee1827` |
| `encode-jpeg-with-work` — `[SDF][ENCODE_JPEG_WITH_WORK] ...` | 3 | 3 | 2 | `0x63edec95..0x63ee14e7` |
| `scn-encode` — `[SDF][SCN_ENCODE] ...` | 2 | 1 | 2 | `0x63ee1d54` |
| `elsewhere` — `[SDF][   OK] SA intfct: finished` | 1 | 1 | 1 | `0x63ee3dac` |
| **Total** | **364** | **196** | **108** | `0x63edd6e2..0x63ee3dac` |

Every string of the family ends with `0x0a`, so the map DB's `string` table
cannot hold any of them: `extract_strings` accepts `0x20..0x7e` only. Their
reference sites come from the independent LDR+ADD pair index, and the three
`[SDF][DEBUG]` formats repeat across 36 functions, which is why 196 strings
carry 364 sites.

Boundary of the family: a raw scan of the whole image finds 490 NUL-terminated
printable texts that begin `[SDF]` — 177 newline-free (the map DB's 177 `SDF`
strings, E1839/E3103) and 313 newline-terminated. 311 of the 313 carry at least
one pair site (1,261 sites, the whole surface of this family) and two are
zero-reference .rodata texts with no site of any kind:

- `0x63ee01c0` `[SDF] CMP MSG makerNoteSize : %#x \n`
- `0x63ee3d66` `[SDF][ERROR] [%s][%d] %s() JpegDriverErrorCode = %#x \n`

Ghidra's reference query agrees on both: `rea xrefs` returns an empty set for
`0x63ee01c0` (ev_8b97d5d7b8009cffe1a145677a349a1de757b712b606b397e78a9015543f4355)
and for `0x63ee3d66` (ev_46daf6b0959f16a9a104e0a21a92951162e962db1afcfa4227cd10f067dc80e7).

The 364 sites of this record are disjoint from the 797 `[SDF][INT_ERROR]` sites
of E4033 and from the 100 `[SDF][ERROR]` sites of E4030, so the three records
together attribute 1,261 of 1,261 pair sites.

## 3. Method

1. A census over all 109,599 LDR+ADD(pc) pairs selected targets whose bytes start
   `[SDF]` and end `0x0a` (1,261 sites, equal to E4033's independent count),
   partitioned by the exact bracket token into the six groups above. The one
   `[SDF][   OK]` text is the site E4033 counted as "elsewhere"; its token holds
   spaces and is not a code word.
2. Two workers (one per artifact pair) re-derived every site from the image:
   the `LDR`/`LDR.W` literal, the pool word, the same-register `ADD`/`ADD.W` with
   the PC operand, and accepted only when the sum is the exact start of the quoted
   text. Every row records the pair VAs, the true consumer entry and extent, the
   transfer (`bl`/`b`/`b.w`, including the `+2`/`+6` shifted forms), the target,
   the last writer of `r0..r3`, the follow-up stack words, the sink chain and the
   gate (the decisive branch, its address and direction).
3. Every consumer row is one function of one band: role, inputs, outputs, calls,
   return values, its site count and the sink, recovered from the body and from
   the `%s()`/file-name literals the same routine passes.
4. One red-team verifier per artifact pair re-derived a sample of sites with its
   own decoder and re-read every consumer row against the disassembly. Refuted
   prose was corrected before commit (section 6); no site or consumer row was
   removed.
5. An overlap scan compared every site VA and string VA of the slice with all
   116 merged `docs/avcam-map/*.jsonl` ledgers: no ledger claims any site, string
   or pair of the 364. Eight `ldr_va` and 11 `add_va` values also occur in
   `linked-*`/`dag-*`/`camera-build-xrefs.jsonl`, but there as
   `va`/`callees`/`entry_witness` metadata for other records, never as a
   `[SDF]` log site.

## 4. Census

- 364 sites, 364 distinct `ldr_va`/`add_va` pairs, 196 distinct strings, 108
  consumer functions. 88 of the 108 functions host more than one site; the
  largest is the true entry `0x636b1b08` (25 sites, index row `0x636b1b0a`),
  then `0x636b24d0` (20), `0x636bcedc` (18) and `0x636b7ca4` (16).
- **Plain** (`plain`, 254 sites / 184 formats / 65 functions): 146 of the 184
  formats appear once. The repeated ones are the CAM-core state dumps —
  `[SDF] CMP MSG error : %#x` (13), `[SDF] vfc main: %ld , sub: %ld` (7) and the
  `[SDF] CMP MSG output*` / `input*` unit fields (5 each) — plus
  `[SDF] streamUnitType : %#x` and the `ptm_32` / `ptm_31_0` probes.
- **Debug** (`debug`, 98 sites / 3 formats / 36 functions): every site is one of
  `[SDF][DEBUG]%s: 0x%08x(%u)` (47), `[SDF][DEBUG]%s(%d): %s` (42) and
  `[SDF][DEBUG]%s` (9), i.e. a shared tracing macro: the `%s` fields carry the
  call site's own `.cpp` file and function name (r1/r2/r3 = file, line
  `0x3e..0xd4e`, function for the three-argument form; r1/r2/r3 = function name,
  address and the unsigned for the value form), so the band carries no per-site
  text of its own.
- **Small bands**: `ccnr-encode` 6 sites / 4 formats / 4 functions
  (`[SDF][CCNR_ENCODE] jpegOverLimit (...going to ENCODE RETRY)` 3, the three
  `SDF_RECMODE_*_DUAL_REC`/`STILL_REC` texts 1 each); `encode-jpeg-with-work`
  3/3/2 (`qParam : %d`, `ResizeWorkArea is acquired from UnitHandle`, `... inside
  SDF`); `scn-encode` 2/1/2 (`[SDF][SCN_ENCODE] Jpeg Timeout! (...going to whole
  module RETRY)` twice); `elsewhere` 1/1/1
  (`[SDF][   OK] SA intfct: finished`, in `0x636e3548`, which E4030 already maps
  as a consumer with four `[SDF][ERROR]` sites). Six plain consumers are also
  E4030 consumers with one `[SDF][ERROR]` site each — `0x636d81f0`, `0x636d851c`,
  `0x636d8910`, `0x636d8c8c`, `0x636d90ac`, `0x636d94bc` (the DMM unit-handle
  dump cluster); this record counts only their plain site.
- **Sinks**: all 364 sites end at the 8-byte discard stub `0x63c26e94`
  (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`), so every text and operand of
  this family is compiled out in this build. Transfers: `bl` 326 (direct to the
  stub), `b.w` 21 (direct), `b` 17 (to one of 13 local joins —
  `0x636b7e9a`, `0x636b7faa`, `0x636bcc34`, `0x636bd2ea`, `0x636bd6ea`,
  `0x636bdc3c`, `0x636bdec6`, `0x636bdf22`, `0x636c155c`, `0x636c223e`,
  `0x636c9820`, `0x636d3334`, `0x636d5a70` — each of which then `bl`s the stub),
  so exactly the 17 `b` rows carry a one-entry `sink_chain`.
- **Operands**: the format is in `r0` at every transfer, `r1..r3` and the stack
  words are the field/variable arguments (the only stack words are the fourth
  conversion of the four `[SDF] COPY_IMAGE : StateN : %x %x %x %x` rows, one
  each; no debug site passes a stack word, because its three formats fit in
  `r1..r3`). 353 sites load the text straight into
  `r0`; at 11 sites the `ldr` targets `r4`/`r5`/`r6`/`r7` and the routine does a
  `mov r0, rX` before the transfer (e.g. `0x636b19f0`, where the three
  `inputYcSdsUnit*` texts are loaded into `r7`/`r6`/`r5` first). The `[SDF]`
  texts are the CAM-core state dumps (`CMP MSG *`, `streamUnit*`,
  `input*/outputYcSds*`), the encode retry/timeout texts and the JPEG work-area
  acquisition texts.

## 5. Entry and extent corrections

Twenty-two of the 108 consumers have an index row that starts after the routine's
true entry. The ledger and consumer rows use the true entry, so `fn_va <= ldr_va`
holds for every row and the first format load is inside the routine.

Six plain rows start 2 B late, on the `push` after the routine's first
`ldr r0,[pc,#imm]` (which loads the first format). The `call_edge` table has `bl`
callers only to entry-2 and none to the indexed entry, which settles the
direction:

| Indexed entry | True entry | Index size | True size | Caller `bl` site |
| --- | --- | --- | --- | --- |
| `0x636b1b0a` | `0x636b1b08` | 374 | 376 | `0x63c6c6cc`, `0x63c6c8b2` |
| `0x636b20e2` | `0x636b20e0` | 34 | 36 | `0x63c6c8ba` |
| `0x636b24d2` | `0x636b24d0` | 304 | 306 | `0x63c6f8f2` |
| `0x636b49ba` | `0x636b49b8` | 152 | 154 | `0x63c71b94` |
| `0x636b709a` | `0x636b7098` | 34 | 36 | `0x63c72352` |
| `0x636b7ca6` | `0x636b7ca4` | 236 | 238 | `0x63c725de` |

One more plain row starts 2 B late: `0x636b564e -> 0x636b564c` (430 -> 432), on
the `push.w` after `0x636b564c sub sp, #8`; three `bl` callers reach it
(`0x636b601c`, `0x636b620e`, `0x636b67c8`).

Fourteen debug rows start 2 B late, on the `push` after a `cmp r2, #N` at the
true entry — `N` = 1 at eight of them and 3, 4, 6, 9, 0xc, 0x1c at the other six.
That `cmp` sets the flags the routine's first branch tests, so the gates name it
as the flag source instead of a caller; each function has 1..34 real `bl`
callers to entry-2 and none to the index row (e.g. `0x636be89e bl 0x636bd470`,
`0x636b8996 bl 0x636bd4c8`).

One debug row starts 4 B late: `0x636bd39c -> 0x636bd398` (188 -> 192), where
`subs r2, #8` / `cmp r2, #1` feed the `bls` at `0x636bd3a4` (accepted value 8 or
9). Ghidra's reference query returns 26 code references to `0x636bd398`
(ev_ea70b690b9a0c1dd151b8c298b4230de6b49c1d350338431bebeed9bed6e0d5a, e.g.
`0x636b8986 bl 0x636bd398`), which settles the start that the index row missed.

The plain artifact keeps the index extent for the other 58 functions, except
`0x636b6cd0` (970 -> 968), whose row would otherwise run into the 2 B-late start
of `0x636b709a`.

The debug artifact records each routine's true code end instead: a `pop {pc}` /
`bx lr` / `nop` closes the body and the trailing literal pool is not code, so 44
of its 45 index rows over-cover by 2..120 bytes (largest: `0x636bddb8` 536 -> 416,
`0x636bdb60` 376 -> 312, `0x636c85f8` 1096 -> 980, `0x636d00bc` 980 -> 896). The
clearest case is `0x636e3548`, where E4030's merged consumer row keeps the 430-byte
index extent; its body ends at `0x636e369a` (`pop {pc}`) and
`0x636e369c..0x636e36f6` is the routine's literal pool, so the extent is 340
bytes. Both conventions are stated per row in the artifacts' `notes`.

## 6. Red-team

Each artifact pair was reviewed by an independent verifier that re-derived the
sites with its own decoder and re-read the consumer rows against the
disassembly. Both verdicts were "site rows upheld, prose refuted": every site,
pair, transfer, sink, chain and `calls` list was upheld, and the refuted prose
was corrected before commit.

**Plain (254 rows).** Upheld: all 254 LDR/pool/ADD/text/transfer derivations, the
six true entries and their +2 sizes, the six `b` joins, `0x636b6cd0` = 968, all
65 `calls` lists and 276 input/return/output instruction claims. Refuted and
fixed: the TBH table base in three gates (`0x636b71a8`, `0x636b71f0`,
`0x636b722a`: `0x636b70f0` -> `0x636b70f2`, because the `tbh [pc, r3, lsl #1]` is
at `0x636b70ee`); the `outputs`/`returns` of `0x636d6f64` (a literal-pool word
was read as `lsls`, and a landing-pad `bx lr` was counted as a return); the
"writes through a pointer argument" claim of `0x636b9910`, `0x636b99a8` and
`0x636b9a20` (pool words decode as `str`); the "2 return paths" of `0x636b70bc`
(six `pop.w {r4,r5,r6,lr}; b.w` exits); and two role instructions (`bhs` at
`0x636b5984`, `bne.w` at `0x636b6486`).

**Debug (110 rows).** Upheld: all 110 derivations, the 99 `bl` / 11 `b`
transfers, the 11 one-entry chains, the four-word stub, every gate branch
address/condition/target and 289 register-writer checks. Refuted and fixed: the
accepted command-id sets in ten gates (`{1,2,3,4,5,6,7,0x401}` for
`0x636b8820`/`0x636b97f2`; `{0x201,0x202,0x204,0x209,0x20b,0x302}` for the
`0x636bcbd4` chain; `1/0/2/0x102` for the `0x636be778`/`0x636bebb0` chains);
`0x636d00bc` 894 -> 896 with its pool at `0x636d043c..0x636d0490`; the `returns`
of `0x636bcbd4` (log paths return `0xffff`, success returns `0x63aa1b80`'s r0)
and `0x636bd26c` (r4); three roles.

**Entry offsets.** The entry correction of section 5 came out of the integration
pass (not the verifier): 22 index rows start after the true entry, proven by real
`bl` callers to entry-2/entry-4. Before the fix, fourteen debug gates claimed
their flags were inherited from the caller; the flags are set by the `cmp` at the
true entry.

A second independent pass over the corrected debug rows upheld all 15 entry
corrections (a full code-region sweep found the stated numbers of raw `bl`
encodings to every new entry and none to any old push entry) and the six fixes.

The integration pass also normalised four schema/prose defects before the
verifiers read the final files: `sink_chain` was a string with an instruction,
plain consumer `sink`/`calls` were sentences instead of a token and a list, three
plain rows said `add r0, pc` for an ADD into r7/r6/r5 plus a later `mov`, and six
plain rows carried the preceding message-builder call's stack words as their own
`stack_args`.
