# E4026 - S2A `CDIAG` site ledger and codec-control contracts on `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static decode; no runtime, no camera, no linked replay)
- **Slot:** Shard `2A` (`S2A_mode_sequencer.json`), tag `CDIAG`
- **Predecessor:** E4014 (pinned re-baseline of `CDIAG`/`DBGCMD`) and E4015 (the `DBGCMD`
  per-site ledger this record follows in method)

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| ORIL base | `0x635c6000` |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| Pair table | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 resolved `LDR`+`add(,pc)` pairs) |
| Disassembler | capstone 5.0.7, Thumb |

The `90d515cf` notes still attached to some `2A` rows describe another image that is not on
this server; every address below is on `dd8f8d0c`.

## 2. Method and receipts

1. **Four independent band workers** (`avcam-mapper`), one per code band of the 44 tagged
   sites: `core-ops` (16 sites, 8 functions), `ctrlif` (7 sites, 4 functions), `jpegdec`
   (10 sites, 8 functions), `jpegenc` (11 sites, 9 functions). Each re-derived its own
   `LDR`/`LDR.W` + same-register `add(,pc)` sites from raw bytes, read every enclosing
   body end to end, and wrote a per-site ledger plus a per-function contract in its own
   file; the orchestrator merged them into the committed artifacts.
2. **One follow-up pass** recorded the `[CDIAG]` sites that the map DB does not tag, for the
   functions the workers had already read (5 rows).
3. **Five independent red-teams** (`avcam-verifier`), one per band plus one for the untagged
   census: every row was re-derived, every `LDR`/`ADD` pair, pool word, target text,
   enclosing body, transfer and register provenance re-checked. Verdicts are summarised in
   §6; the orchestrator applied every correction before committing.
4. **Orchestrator census.** A whole-image scan of the 109,599 resolved pairs for a target
   whose bytes begin `[CDIAG]` gives **64 distinct strings / 95 sites**, of which the Phase-0
   tag table covers only 27 strings (34 sites). The same scan over the two dead strings and
   the map DB `string` table produced the coverage gap in §5.

Committed artifacts:

- `docs/avcam-map/cdiag-site-ledger.jsonl` - 49 rows, one per site (44 tagged + 5 untagged),
  over 39 distinct strings in 29 functions.
- `docs/avcam-map/cdiag-consumers.jsonl` - 29 rows, one per function: identity, role,
  inputs/outputs with struct offsets, callees, return codes.
- `docs/avcam-map/cdiag-untagged-census.jsonl` - 46 rows / 33 strings: the untagged remainder,
  site- and function-attributed but not yet body-read (next slice, §5).
- `tests/test_avcam_s2a_cdiag_ledger.py` - committed-row guards (runs without the image).

## 3. The control path the sites sit in

`[CDIAG]` is the JPEG codec diagnostic of the `JpegDiag` C++ classes. The identities below
come from function-name and source-file strings that these bodies load; those strings are
themselves passed to the discard stub, so they are **source-level assertions, not runtime
proof** - the store/post/return behaviour is what the rows prove.

- **Two objects.** The core object is the global `0x643aa2f8`, obtained from the getter
  `0x63a0eca0` (constructor `0x63ac209c`); the `CdCtrlIf` singleton is `0x643aa5ec`
  (`getInstance` `0x63a0f68c`). Every `CdCtrlCore::` delegation reloads `r0` with the core
  object, every `CdCtrlIf::` method keeps the singleton.
- **Core fields.** `+4` = mode `u8`, `+5` = func `u8`, `+6` = `mode | func<<8` `u16`,
  `+0x14c`/`+0x2ac` = the two per-unit table bases, `+0x150`/`+0x2b0` = the per-unit entries,
  `+0x2c8`/`+0x2cc`/`+0x2d0`/`+0x2d4` = the staged data-area words (base, unit, size, addr),
  `+0x2d8` = status.
- **Message.** `MSG_SENS_COMMAND` is 12 B: `u16 cmd` at `+0`, `u8 mode` at `+2`, `u8 func`
  at `+3`, `u32 prm` at `+4`. The builder `0x63a0f830` memsets it and writes cmd from
  `u16@[pkt+0x1a]`, mode/func from `pkt+0x1c`/`pkt+0x1d`; **`prm` is never written**, only
  zeroed, so the `prm[%d]` operand is always 0.
- **Receive path.** `0x63a0f89c` (`CdCtrlIf::ExecSensCmd`) builds `cmdMode = u8@[pkt]<<16 |
  u16@[pkt+0x1a]` and dispatches: cmd 1 -> `0x63a0f334`; 0x21/0x22 with kind 1 ->
  `0x63a0f390`; 2/3/0x11 -> the builder `0x63a0f830` (post via `0x63a0f7c4`, key
  `0x006406a6`, returns 0/6/7/9); 0x12 -> `0x63a0ee68`; 0x32 -> `0x63a0f1e4`; 0x33 ->
  `0x63a0f090`; 0x41 -> `0x63d7a8c0`; anything else returns 1. A NULL packet returns 2.
- **Consumer.** `0x63a0f6d8` (`CdCtrlIf::ExecCmd`) reads the posted message and routes cmd 2
  -> `0x63a0f248` (SetMemArea), 3 -> `0x63a0f0f4` (RelMemArea), 0x11 -> `0x63a0ef6c`
  (RunCodec). `0x63a0fa74` (`CdCtrlIf::ExecSensComp`) is the response path: its cmds
  converge on one log block at `0x63a0fb00` and the `SetComp*` acknowledgement composers
  `0x63a0ecec`/`0x63a0ed50`/`0x63a0edac`/`0x63a0ee04`.
- **Mode encoding.** `execMode = mode | func<<8`; `0x103` is the JPEG **enc** path (func 1)
  and `0x203` the JPEG **dec** path (func 2). `0x63a0f390` (`CdCtrlCore::SetData`) branches
  on those two values, resolves the unit id from the four payload bytes and writes the four
  staged words; any other execMode logs "No Support EXEC MODE" and returns 0.
- **Diag-mode setter.** `0x63a0f334` stores `mode`/`func` into the core object and clears
  `+0x2d8` with no range check on either byte, then always returns 0.

## 4. Per-site ledger results

- 49 sites, 49 distinct `ADD` VAs, 39 strings, 29 functions; rows sorted by `ADD` VA.
- **Every row passes the string in `r0` and reaches `0x63c26e94`**, the 8-byte discard stub
  (`0f b4 00 20 04 b0 70 47` = `push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`), by `bl`
  (46) or through a short `b` into a shared `bl` (3: `0x63a0f878`, `0x63a0fc92`,
  `0x63a10086`). No downstream log destination exists in-image.
- Register/stack provenance is recorded per row (last writer and source, or "unset
  (stale)"), together with the gate that reaches the site and the call chain that reaches
  the function.
- **Function-boundary corrections** (all re-verified): `0x63a0f334` = 78 B (index 92),
  `0x63a0f390` = 622 B (index 764), `0x63a0f830` = 98 B (index 108), `0x63a0f89c` = 398 B
  (index 472); four functions start two bytes before their index row and are recorded at the
  true pre-prologue `cmp r1,#2`: `0x63a0fcb4` (116 B, index `0x63a0fcb6`/114), `0x63a0fd9c`
  (72 B, index `0x63a0fd9e`/70), `0x63a100a8` (116 B, index `0x63a100aa`/114), `0x63a10190`
  (72 B, index `0x63a10192`/70); `0x63a10068` is 64 B (the index 66 runs into the next
  entry's `cmp`); `0x63a0ff70` is the real entry of the DEC Run-Codec init leaf (index row
  `0x63a0ff78` is 8 B late); `0x63d7a944` is a separately called leaf right after the
  `0x63d7a936` function and has **no** index row.
- **E4014 corrections.** The `0x63a0f390` literal pool is `0x63a0f600..0x63a0f65b` (23 words)
  followed by two distinct identical 16-B `vptr`-setter helpers at `0x63a0f65c` (used at
  `0x63d7a8ee`) and `0x63a0f674` (used at `0x63a0f6a4`); E4014's "pool at `0x63a0f684`" is
  wrong, that pool belongs to the second helper, and the trailing `nop` is at `0x63a0f5fe`.
  All three `SetData` sites lie inside the 622-B body.
- **Dead branch in the `SetComp*` composers.** The four acknowledgement composers contain
  one `[CDIAG]` site each behind `cbnz r1` (site reached only with a NULL response pointer).
  Every caller in this image passes a packet (the response path rejects a NULL packet at its
  own entry), so those four log sites are dead here. The bodies' real work is unconditional.
- **Structural result: encoder/decoder mirror.** Seven of the nine encoder functions are
  instruction-identical to their decoder twins (only branch displacements, pool words and the
  per-line constants differ; strings differ by `+0x2b9`, the file-ID pair by `+0x2b8`, the
  two line constants by `0x53` vs `0x54` and `0x6d` vs `0x6e`). The Run-Codec pair is **not**
  a mirror: DEC `0x63a0ffc4` passes 10 arguments (6 stack words) to `0x63a10d78`, returns
  `0xe` and logs `w[%d] h[%d]`; ENC `0x63a10364` passes 8 (4 stack words) to `0x63a10f48`,
  returns `0xd` and logs a bit count. The unit table is `0x63e41128` on DEC and `0x63e4114c`
  on ENC, and the two tables' entries differ.
- **DIAGINFO layout** shared by both codec blocks: entry = base + index*0x6c with `[0]` unit,
  `[0x16]` handle `u16`, `[0x18]` alloc count `u16`, `[0x1c]` addr, `[0x20]` size; `fsize`
  comes from `0x63e41128 + index*12 + 8`. Return codes: alloc failure 3, free failure 5,
  invalid file id `0xeeee`, codec failure `0xe` (DEC) / `0xd` (ENC).

## 5. Coverage gap: 37 untagged `[CDIAG]` strings / 51 sites

The Phase-0 index does not tag the whole family. Measured on this image:

- 44 tagged sites over 35 strings (two tagged strings are dead: `0x63f71365`
  `[CDIAG][CTRLJPGDEC]MEM SHARE err [0x%08X]` and `0x63f7161e`
  `[CDIAG][CTRLJPGENC]MEM SHARE err [0x%08X]` have zero `LDR`/`ADD` sites, zero pointer
  words and no `rea` xrefs - no MEM-SHARE branch exists in either block).
- 51 further sites over 37 further strings whose text begins with `[CDIAG]` but which have
  **no row at all in the map DB `string` table** (measured: no row at the VA and no row
  carrying the same text at any other VA). The `LDR`/`ADD` pairs *are* in the pair index, so
  the defect is in the map DB's `string`/`string_tag`/`string_ref` tables, not in the pair
  scan. Consequently those strings can never appear as tag sites.
- 5 of those 51 sites (4 strings) sit in functions this record already read and are in the
  ledger with `"tagged": false`: `0x63a0f346` (`SetDiagMode !!`), and `0x63a10126`,
  `0x63a101e2`, `0x63a1028a`, `0x63a103ba` in the encoder block.
- The remaining **46 sites / 33 strings** are listed, site- and function-attributed, in
  `cdiag-untagged-census.jsonl` and left for the next slice. Three functions hold 29 of them:
  `0x63a0f89c` (8), `0x63a0fa74` `CdCtrlIf::ExecSensComp` (15) and `0x63a1093c` (6, the
  `[CDIAG][CMPDATA]` body); the rest are the mirror wrappers already read here.

The whole family is therefore **95 sites over 72 strings**, not 44/35; the shard's tag row
keeps its 37-string count, since the tag table is not rewritten by this record.

## 6. Red-team verdicts applied

| Band | Verdict | Corrections applied |
| --- | --- | --- |
| core-ops (16) | all 16 rows upheld | The NULL-response branch of the four `SetComp*` composers is dead; the gate text and four consumer notes now say so. |
| ctrlif (7) | all 7 rows upheld | Nop is `0x63a0f5fe` (not `0x63a0f5fc`); pool ends `0x63a0f65b`; `0x63a0f37e` is `mov r0,r4`, the `pop` is `0x63a0f380`; the untagged row's "second log" VA corrected to `0x63a0f35a`. |
| jpegdec (10) | all 10 rows upheld | Two rows re-keyed to the true pre-prologue entries `0x63a0fcb4`/`0x63a0fd9c`; the unchecked `[ERR]`/dead-log statements were already phrased as gates. |
| jpegenc (11) | all 11 rows upheld | Two provenance fixes (`0x63a10180` `r3` is the incoming arg, not a stale write; `0x63a103a8` `r1` is `r4+0x184`, the status is in `r5`); ENC unit table is not the DEC one; `[desc+8]` is loaded into `r1`, not stored at `sp+8`; `0x63d7a944` is a missing entry, not an early one; the END string is `[%d]bits`. |
| untagged | 4 rows upheld; census 46 rows/33 strings upheld | Completeness re-run found 51 untagged sites / 37 strings, exactly the union of the ledger's 5 and the census's 46. |

## 7. Why no `SPEC_READY` promotion

`SPEC_READY` requires replaying the body through real callees with `stub_hits == []`
(E4001/E4005/E4010 pattern). The linked VM binaries are absent from this tree, and the only
in-image consumer of every one of these sites is the 8-byte return-0 discard stub, so even a
fully linked run would not reach a log backend. `CDIAG` stays `DECOMPILED`; this record adds
the per-site and per-function contracts, it does not claim runtime behaviour.

## 8. Reproduction

```bash
# tagged surface, per site
python3 loop/tools/avdis.py tag CDIAG
# whole-[CDIAG] family census (64 strings / 95 sites) from the pair table
python3 - <<'PY'
import sqlite3
db = sqlite3.connect("file:loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite?mode=ro", uri=True)
img = open("artifacts/qemu-a6400/inputs-a/av-cam.bin", "rb").read()
base = 0x635c6000
hits = {t for _, t in db.execute("select ldr_va, target from pair")
        if base <= t < base + len(img) and img[t - base:t - base + 7] == b"[CDIAG]"}
print(len(hits))
PY
# committed-row guards (no image needed)
python3 -m unittest tests.test_avcam_s2a_cdiag_ledger -q
```

Worker/verifier receipts: the six band files were merged into the two committed ledgers; the
red-team reports are the pass's subagent transcripts, and every correction they forced is
listed in §6.

## 9. Conclusion

On `dd8f8d0c`, `CDIAG` is a two-object JPEG-codec diagnostic whose receive path
(`0x63a0f89c`), posted-message consumer (`0x63a0f6d8`), response path (`0x63a0fa74`), diag-mode
setter (`0x63a0f334`), data-area stager (`0x63a0f390`) and encoder/decoder memory and codec
wrappers are now contracted function by function and site by site: 49 rows over 39 strings in
29 functions, all reaching the discard stub. The tag's real log surface is 95 sites over 72
strings; the 46-site third of it that the map DB does not index is censused for the next
slice. The tag stays `DECOMPILED`.
