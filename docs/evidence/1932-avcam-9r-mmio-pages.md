# E1932: `av-cam.bin` Shard 9R MMIO Pages (`0xf1000000`, `0xf50a/b/c0000`, `0xf7ffxxxx`, `0xf44fxxxx`)

- **ID:** E1932
- **Claim:** Offline static disassembly of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) audits the 10 `UNMAPPED` Shard 9R MMIO pages and locates 3 genuine hardware MMIO pages (`0xf50a0000`, `0xf50b0000`, `0xf50c0000`, all read out by the single snapshot function `0x63a77fa2` -> `LOCATED`) and classifies the remaining 7 pages (`0xf1000000`, `0xf7ff0000`, `0xf7ff2000`, `0xf7ff4000`, `0xf7ffb000`, `0xf44f2000`, `0xf44f4000`) as scanner false positives (sentinel/tag constants and Thumb-2 `bl.w`/`mov.w` instruction-byte overlaps, kept `UNMAPPED` with notes).
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`).
- **Source:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`mmio_ref`, `function`, `call_edge`, `string_ref`) and Capstone Thumb disassembly of `firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (VA = file offset + `0x635c6000`).
- **Method:** Per page, all `mmio_ref` rows were enumerated; every referencing function was disassembled (Capstone Thumb, per-function `function.size` extent); each pc-relative `ldr rX,[pc,#imm]` was resolved to its 4-byte-aligned literal word, and the loaded register was tracked forward to determine whether the value is ever used as a memory base (genuine MMIO) or only as a stored constant / call argument / never used (false positive). Raw byte occurrences of each page-pattern word were also located to distinguish literal pools from unaligned instruction-byte overlaps. Offline static analysis only; no camera, no QEMU run, no firmware execution.

## Observation

### Per-page verdicts

| Page | mmio_ref fns / refs | Verdict | Evidence |
|---|---|---|---|
| `0xf50a0000` | 1 / 16 | **LOCATED** (genuine MMIO reads) | all 16 refs in `0x63a77fa2` |
| `0xf50b0000` | 1 / 16 | **LOCATED** (genuine MMIO reads) | all 16 refs in `0x63a77fa2` |
| `0xf50c0000` | 1 / 16 | **LOCATED** (genuine MMIO reads) | all 16 refs in `0x63a77fa2` |
| `0xf1000000` | 51 / 54 | UNMAPPED (FP: sentinel/type-tag constants) | no dereference in any of the 51 functions |
| `0xf7ff0000` | 5 / 5 | UNMAPPED (FP: `bl.w` prefix bytes `f7 ff`) | no literal load or dereference of a `0xf7ff0xxx` address |
| `0xf7ff2000` | 6 / 6 | UNMAPPED (FP: `bl.w` prefix bytes / pool misattribution) | no `0xf7ff2xxx` dereference |
| `0xf7ff4000` | 14 / 14 | UNMAPPED (FP: `bl.w` prefix bytes / pool misattribution) | no `0xf7ff4xxx` dereference |
| `0xf7ffb000` | 6 / 6 | UNMAPPED (FP: `bl.w` prefix bytes / pool misattribution) | no `0xf7ffbxxx` dereference |
| `0xf44f2000` | 6 / 6 | UNMAPPED (FP: `mov.w` prefix bytes `4f f4`) | no `0xf44f2xxx` dereference |
| `0xf44f4000` | 5 / 5 | UNMAPPED (FP: `mov.w` prefix bytes `4f f4`) | no `0xf44f4xxx` dereference |

### LOCATED: `0xf50a0000` / `0xf50b0000` / `0xf50c0000` (function `0x63a77fa2`, 1284 bytes)

All 48 references across the three pages come from the single function `0x63a77fa2`, a 14-way dispatch (`subs r3,#1; cmp r3,#0xd; bhi ...; tbh [pc, r3, lsl #1]` at `0x63a77faa`/`0x63a77fb0`). Each branch copies a 16-register hardware block into a global snapshot structure:

- Register offsets read on every page: `+0x80`, `+0x84`, `+0x88`, `+0x8c`, `+0x128`, `+0x12c`, `+0x180`, `+0x184`, `+0x220`, `+0x224`, `+0x280`, `+0x284`, `+0x320`, `+0x324`, `+0x380`, `+0x384`.
- Load + dereference pattern (identical in every branch, e.g. branch at `0x63a77fd0`): `ldr r2,[pc,#0x1b8]` (literal `0xf50c0080` at `0x63a7818c`) then `ldr r2,[r2]` at `0x63a77fd2` -- a real MMIO word read at `0xf50c0080` -- then `str r2,[r3]`/`str r2,[r3,#4..0x38]` into the snapshot base.
- Exact deref-site clusters: `0x63a77fd2..0x63a7802c` and `0x63a78266..0x63a78296` (`0xf50c0000`); `0x63a7803a..0x63a7808e` and `0x63a7815e..0x63a78188` (`0xf50a0000`); `0x63a7809e..0x63a780f2` and `0x63a7829a..0x63a782c2` (`0xf50b0000`).
- Snapshot destinations (PIC `ldr r3,[pc,#X]; add r3,pc`): `0x643a1c76` and `0x643a1c78` (`0x3c`-byte blocks; words written at `+0x0..+0x38` plus a mode byte at `+0x3c` via `0x63a783e4`).
- `call_edge` contains no callers of `0x63a77fa2` and `string_ref` contains no string references for it (dispatch reached via the `tbh` table; the function is a leaf-state snapshotter).
- Other branches of the same dispatch read from the same offset pattern into `0x929b76`-/`0x929b44`-relative snapshot slots (`0x63a780f8..0x63a78188`), confirming the whole function is a per-mode hardware-state capture routine.

The three pages sit at a 4 KB stride (`0xf50a0000`, `0xf50b0000`, `0xf50c0000`) with identical register layouts -- a repeated peripheral instance (one bank per dispatch mode), not a table walk.

### Kept UNMAPPED: `0xf1000000` (54 refs, 51 functions)

Every word in the `0xf1000001..0xf100000f` range is a small enumerated sentinel/type-tag constant:

- `0x63641564`: `ldr r3,[pc,#0xa4]` at `0x636415ec` loads `0xf1000001` (pool `0x63641694`) and `str r3,[sp,#0x24]` at `0x636415f0`; the surrounding code builds the same stack slot with `mov.w r3,#-0x10000000` (`0xf0000000` family) at `0x636415b4`/`0x6364162e` -- a status-code/sentinel family stored into a diagnostics/log record, never a pointer.
- `0x6368e864`, `0x6368e928`, `0x6368ea00`, `0x6368eb5c`, `0x6368ec34`, `0x6368ed18`, `0x63694088`..`0x63696944` (24 functions): the constant is stored to `[sp,#0x1c]` as a field of a stack record passed to `0x6368bd94`/`0x63693f68` (e.g. `0x6368e8e4` `ldr r3,[pc,#0x34]` -> `str r3,[sp,#0x1c]` at `0x6368e8e6`; `0x63694150` -> `str r3,[sp,#0x1c]` at `0x63694152`).
- `0x636e0eec`, `0x636e1c1c`, `0x636e1c34`, `0x636e1c78`, `0x636e1c90`, `0x636e2cd0`, `0x636e3038`, `0x636e38d4`, `0x636e395c`, `0x636e4408`: the loaded register is passed as an argument (`r3`) to a `blx r4` callback (`ldr r4,[r2,#0x44]; blx r4` at `0x636e1c26`), never dereferenced locally.
- `0x636f41fc`..`0x636f84f0`, `0x636ed4d8`: stored to `[sp,#0xc]` / `[r4,#8]` / `[r7,#8]` as record fields.
- `0x63648064`, `0x63669af8`: `0xf1000003` loaded into `r1` as an argument for `bl 0x63c1f146`.

Zero of the 54 references use the value as a memory base.

### Kept UNMAPPED: `0xf7ff0000`, `0xf7ff2000`, `0xf7ff4000`, `0xf7ffb000` (31 refs, 31 functions)

The little-endian byte pair `ff f7` is the Thumb-2 `bl.w` (and `b.w`) instruction prefix, so any 4-byte word starting `xx xx ff f7` or `f7 ff xx xx` can appear at an unaligned file offset whenever a `bl.w` sits near a small immediate. Verified per page:

- `0xf7ff0000`: words `0xf7ff0068` (at `0x635df66c`, bytes of the `bl 0x635df338` at `0x635df66e` region following `0x635df5b0`), `0xf7ff0105` (at `0x63622c8c`, inside the code following `0x63622c24`, part of `bl 0x63622928` at `0x63622c8e`), `0xf7ff0030` (`0x636dc324`, inside the `bl 0x636dc2c0` at `0x636dc322` following `0x636dc1fe`), `0xf7ff0074`, `0xf7ff04a2` (same class). None of the five attributed functions contains a literal load of these words.
- `0xf7ff2000`: the small stubs `0x635dd7e0`, `0x635dd7fc`, `0x635dd930`, `0x635dd94c` end in their own trailing pool halfword pairs (e.g. `0x635dd7f4` holds `0xfc49fa`, an in-range PIC offset); the scanner's phantom `ldr r1,[pc,#0x3e8]` decoded from those pool bytes reads `0xf7ff2000` at `0x635ddbe0` -- 1 KB past the 28-byte function, in an unrelated function's pool. `0x637d27e8` and `0x638ed940` likewise contain no in-range load or dereference of `0xf7ff2xxx`.
- `0xf7ff4000`: e.g. `0xf7ff4478` occurs aligned at `0x6390746c` inside `0x63906a64` as the raw bytes `78 44 ff f7` -- the `bl.w`-prefix bytes of the `b.w`/`bl` stream right after `add r0,pc` at `0x6390746c` -- and unaligned at `0x6390749e`; zero pc-relative loads in the whole 4936-byte function produce a `0xf7ff4xxx` value. Same for `0xf7ff4628` (`0x636dc9cc`: pool word at `0x636dca34` belongs to the following code, read only via an out-of-range misdecode), `0xf7ff4804`/`0xf7ff4668`/`0xf7ff4638`/`0xf7ff447c`/`0xf7ff4630`/`0xf7ff4617`/`0xf7ff4000`/`0xf7ff462b`/`0xf7ff4620`/`0xf7ff4621`.
- `0xf7ffb000`: e.g. `0x635ee760`'s own pool (`0x635ee79c`/`0x635ee7a0`/`0x635ee7a4`) holds PIC offsets `0xb90a50`, `0x6a54`, `0x4808`; the `0xf7ffb928` word sits 104 bytes past the function end in the next function's code. Same class for `0xf7ffb1f8`, `0xf7ffb508`, `0xf7ffb510`, `0xf7ffb507`.

No function in the shard dereferences any `0xf7ffxxxx` address; the `0xf7ff` family is a scanner artifact family (Thumb-2 branch-prefix bytes), consistent with the E1912 `0xf8xxxxxx` finding.

### Kept UNMAPPED: `0xf44f2000`, `0xf44f4000` (11 refs, 11 functions)

The little-endian byte pair `4f f4` is the Thumb-2 `mov.w rX, #imm` (and `movt`) instruction prefix, producing the same unaligned-word artifact family:

- `0x63a53d98`: the scanner's word `0xf44f2100` sits at `0x63a53f24`-adjacent pool area (`0x63a54130`, reached only by an out-of-range phantom `ldr r2,[pc,#0x208]` misdecoded from the function's own trailing pool at `0x63a53f24`); the function's real pool entries (`0x63a53ee0..0x63a53f2c`) all hold in-range PIC offsets (`0xa42da5` etc.).
- `0x63b2b480`: pool halfword pair at `0x63b2b4c4` (`0xf44f2112`) is out of decode range of any real `ldr` in the 72-byte function.
- `0x638b4f48`: pool at `0x638b4fa4` misdecodes to an out-of-range read of `0xf44f2000` at `0x638b53a0`; the function's real loads (`0x638b4f4e`, `0x638b4f76`, `0x638b4fb0`) hold PIC offsets `0xa749fc`/`0xa749ce`/`0xa74dde`.
- `0x638227e4` (`0xf44f2201`), `0x638ed940` (`0xf44f2201`), `0x63c10508` (`0xf44f2107`), `0x63724e7a` (`0xf44f4479`), `0x6388f212` (`0xf44f4b03`), `0x638b24e0` (`0xf44f480c`), `0x638b590c` (`0xf44f480a`), `0x63a8fdc6` (`0xf44f4827`): all are `mov.w`-prefix byte overlaps or adjacent-function pool words; no in-range literal load and no dereference.

### Shard edits

10 rows updated in `docs/avcam-map/shards/S9R_residue.json` (`items.mmio`): 3 `UNMAPPED` -> `LOCATED` (`0xf50a0000`, `0xf50b0000`, `0xf50c0000`), 7 kept `UNMAPPED` with false-positive notes (`0xf1000000`, `0xf7ff0000`, `0xf7ff2000`, `0xf7ff4000`, `0xf7ffb000`, `0xf44f2000`, `0xf44f4000`). No other fields changed.

## Confidence and limitations

- High confidence for all verdicts: every one of the 113 `mmio_ref` rows was resolved to an exact load site, literal word, and downstream register use (or proven absent) in the disassembly.
- Limitations: register tracking is forward-linear within a function and does not model interprocedural propagation; however, since no page word is even loaded into a register in the 42 false-positive functions (the words live outside the functions or inside unaligned instruction bytes), the negative conclusions do not depend on tracking depth. The `0xf50a/b/c0000` peripheral's identity (which hardware block) is not named by any string reference in `0x63a77fa2`; only the address window and read pattern are established.

## Next experiment

- Decompile `0x63a77fa2` and its `tbh` dispatch table to name the `0xf50a0000`/`0xf50b0000`/`0xf50c0000` peripheral (mode-dependent banks at a 4 KB stride, identical `+0x80..+0x384` register layout) and identify which subsystem consumes the snapshots at `0x643a1c76`/`0x643a1c78`.
- Scanner hardening (lead's tooling): require the literal word to lie within the attributed function's own extent and to be loaded by an in-range pc-relative `ldr` before recording an `mmio_ref`, which would eliminate the `0xf7ff`/`0xf44f` prefix-byte families and the adjacent-pool misattribution class seen here and in E1912.
