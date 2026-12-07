# E4019 - S2B `IDT` string ledger re-baselined on `dd8f8d0c`: 407 formats, 452 sites, 163 consumers

- **Date:** 2026-11-30
- **Status:** `verified` (offline static decode + independent red-team per band; no runtime, no camera)
- **Slot:** Shard `2B` (`S2B_sensor_readout.json`), item `IDT`
- **Scope:** the `[IDT]` diagnostic formats of `av-cam.bin` and the functions that emit them.
  No state change: the tag stays `DECOMPILED` (see section 8).

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size / base | `16,803,048` bytes (`0x10064e8`), base `0x635c6000` |
| Code region | `0x635c6000..0x63de6000` (`region` table, 3.34M instructions) |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` |
| PIC index | `avdis.build_index()` (`pair` table: `ldr [pc]` -> `word`, `add Rd,pc`, `target = word + add + 4`) |
| Disassembler | capstone 5.0.7, Thumb (`loop/tools/avdis.py`) |

The `IDT` note shipped by E4009/E4011 describes the older `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
build and counts "218 strings across 115 functions". That text is superseded; this record re-derives the
ledger on the pinned `dd8f8d0c` image.

## 2. Question

For every `[IDT]` format in the image: where is it materialised (`ldr [pc]` + `add Rd,pc`), which function
contains that site, and what does that function do with the message? Six strings had no reference site and
had to be decided: consumed somewhere the PIC decode misses, or dead rodata.

## 3. Method

**Denominator.** The `string_tag` table yields 391 `[IDT]` strings. A raw scan for every `[IDT]` run
(printable plus `\n`, at least 8 bytes) finds **407** runs: 16 formats that contain `\n` are absent from
`string` and `string_tag` (the extractor truncates at the newline, so the tag never received them).
Both sets are used; the 16 are marked `"tagged": false` in the ledger.

**Sites.** Every string VA is resolved with the live `pair` index, not the stale `string_ref` table: 436
sites for the 391 tagged strings (the SQLite `string_ref` rows hold only 221 of those, 0 index-only rows)
plus 16 sites for the untagged strings = **452 sites in 163 functions**. A site is counted only when the
decoded target equals the string start (`word + add + 4 == string_va`).

**Attribution.** Each site was read in its function: the enclosing body (decoded from the indexed start),
the branch predicate that selects that message, the callee that receives it, and a one-sentence statement of
what the function validates or dumps. 163/163 functions carry such a statement in
`docs/avcam-map/idt-consumers.jsonl`.

**Negative census.** For the six site-less strings every byte of the string (start and each interior offset)
is a probe: 0 `ldr`+`add(pc)` sites, 0 aligned or unaligned pointer words, 0 Ghidra references (832,154-row
refs table), 0 `rea xrefs`, 0 of 25,768 `movw`/`movt` forming the span, 0 base+offset reach from the 315
live cluster sites. Six live neighbours in the same rodata cluster are the control and resolve normally.

**Index defects.** The `function` table was checked against the real entry of every consumer: 28 rows start
after the real entry (2-10 bytes, the pre-push PC-relative setup is dropped), 3 rows end past the real
return, and 4 rows swallow separately `bl`-called entries. All are listed in
`docs/avcam-map/idt-real-entries.jsonl`.

## 4. Result: the ledger

| Band | Functions | Sites |
| --- | --- | --- |
| `0x63777138`, `0x6377832a` (outside the IDT cluster) | 2 | 2 |
| `0x63b35000..0x63b3c000` (AF/IE/AFmap validation) | 37 | 98 |
| `0x63b3c000..0x63b46000` (LC/OPD geometry, FOPD kick) | 36 | 137 |
| `0x63b46000..0x63b4a000` (FOPD/SA/RCRAW/OPD) | 28 | 88 |
| `0x63b4a000..0x63b52000` (VATR/DET/GLE/HIST/CAE/TOP) | 60 | 127 |
| **Total** | **163** | **452** |

Counts by consumer size: 78 functions carry 1 site, 46 carry 2-3, 31 carry 4-7, 8 carry 8 or more.
Densest consumers (site count, function):

| Function | Sites | What it does with the messages |
| --- | --- | --- |
| `0x63b41180` | 28 | validates the OPD/LC work buffers and geometry (7 pointers, offset/imgwidth/imgheight <= `0x1c0`, aspect, x/y tables), sets `0x4000000` |
| `0x63b3b164` | 23 | validates the IE parameter block (pointers, `tar_num`, spect/map flags, r/g/b ranges, offsets), returns `0x800`/`0x4000000` |
| `0x63b49450` | 18 | debug dump of the IDT/OPD map block at `0x643edd14` (then `0x643edf1c` after `0x63b494a2`), 18 `name:%X` lines |
| `0x63b3c2e2` | 15 | validates the LC waku/geometry block (ideal vs actual size, pointers, `0x1c0` limit), ORs `0x800`/`0x4000000` |
| `0x63b397da` | 8 | `KickSaOrReleaseUnusedMap`: aspect/map state, `CheckAfmapsaParam`/`SetAfmapsaMmuParam` errors, dump, kick/release |
| `0x63b40faa` | 8 | validates `face_use_cc`, three `kido_th`/`ratio_wak` entries and the `sel_waku` range |
| `0x63b462a8` | 8 | `A_KickFOPD`: cap/module/FRM checks, split-cap FOPD call type, sync mode, driver kick |
| `0x63b4f17c` | 8 | VATR setup: rcout/arc/det windows and the DET/GLE/HIST/CAE sub-checks, dumps gated by the debug mask |

`0x63777138` is called from `0x63b45f1e`, `0x63b462a8`, `0x63b47898` and `0x63b47dce`; it prints
`[NSX_OPD]` strings `0x63f0467f..0x63f04909` and `[IDT]` `0x63f04836` at `0x637772cc`.
`0x6377832a` (real entry `0x63778328`, size 214) clamps 99 16-bit OPD data-set entries and reports the
accumulated clamp mask; it is reached through `0x637781d8`, itself called from `0x63b3e564`, `0x63b3e7bc`
and `0x63b3ea00`.

41 strings have more than one site (for example `0x63f8bd3d` and `0x63f8bd55` three times each in
`0x63b3b164`, `0x63f8b19d` twice in `0x63b35aac`).

**Report shape.** 421 of the 452 sites reach `FUN_637732f8` as the first call on the fall-through/one-branch
path; the logger calls `vsnprintf` at `0x63ace2fc` (size `0x81`). Band B (134 sites) and band C1 (82 sites)
were independently re-checked: every site there reaches `0x637732f8` either directly or by `b.w` after `pop`
(the four `b.w` egresses are `0x63b493d8`, `0x63b4941e`, `0x63b49526`, `0x63b495d6`).

## 5. The 16 strings the extractor drops

All 16 start `[IDT]`, end in `\n`, have exactly one site each, and are missing from `string`/`string_tag`:

| String VA | Site (ldr/add) | Function | Text |
| --- | --- | --- | --- |
| `0x63f8b2ca` | `0x63b375fa`/`0x63b375fe` | `0x63b37490` | `[IDT]: Not support Disp KK monitor` |
| `0x63f8b6eb` | `0x63b38efc`/`0x63b38f00` | `0x63b38ed2` | `[IDT]:  SearchReady Error %d` |
| `0x63f8bf51` | `0x63b3cd3e`/`0x63b3cd40` | `0x63b3cd08` | `[IDT]: LC SEM ERR TMOUT %x` |
| `0x63f8bf6d` | `0x63b3cd4a`/`0x63b3cd4c` | `0x63b3cd08` | `[IDT]: LC SEM ERR %x` |
| `0x63f8bf83` | `0x63b3cd84`/`0x63b3cd86` | `0x63b3cd74` | `[IDT]: LC OSAL SEM ERR %x` |
| `0x63f8d258` | `0x63b4854c`/`0x63b48550` | `0x63b48530` | `[IDT]: SemID%x startERR tmout %x` |
| `0x63f8d27a` | `0x63b4855a`/`0x63b4855e` | `0x63b48530` | `[IDT]: SemID%x startERR  %x` |
| `0x63f8d297` | `0x63b48580`/`0x63b48584` | `0x63b48530` | `[IDT]: SemID%x ASYNC ERR %x` |
| `0x63f8d2b4` | `0x63b486a2`/`0x63b486a6` | `0x63b4868c` | `[IDT]: SemEnd%x ERR %x` |
| `0x63f8d75b` | `0x63b49b32`/`0x63b49b34` | `0x63b49b22` | `[IDT]: SGC must change w %d %d` |
| `0x63f8d77b` | `0x63b49b4a`/`0x63b49b4c` | `0x63b49b22` | `[IDT]: SGC must change h %d %d` |
| `0x63f8d900` | `0x63b4a6c2`/`0x63b4a6c6` | `0x63b4a6b0` | `[IDT]: IDT SIG ERR %x %x` |
| `0x63f8d99e` | `0x63b4a9d8`/`0x63b4a9da` | `0x63b4a9be` | `[IDT]: IDT LC_SEM SIG ERR %x` |
| `0x63f8dc11` | `0x63b4b622`/`0x63b4b626` | `0x63b4b5f6` | `[IDT]: [idt_opdtop_set_intn_capdat] Invalid aspect: %d` |
| `0x63f8dc6f` | `0x63b4b818`/`0x63b4b81c` | `0x63b4b7d6` | `[IDT]: [idt_opdtop_set_intn_strob_dat] Invalid aspect: %d` |
| `0x63f8e19d` | `0x63b4ecbc`/`0x63b4ecc0` | `0x63b4ec68` | `[IDT]: VATR HW-CHECK ERROR width=%d height=%d rate=%d` |

The defect is in the tag extractor, not in the binary: the 16 runs are byte-identical `[IDT]:` formats in the
same rodata ranges. Shard tags other than `IDT` should be expected to undercount the same way (not measured
here).

One of the 16 sites cannot fire: in `0x63b38ed2` the `0x63f8b6eb` print at `0x63b38efc` is guarded by
`r3 = r4 - 3`, `cmn r3,#5`, `bhi 0x63b38f0a`, and `r4` is only `0`, `1`, `2` or `0xFFFFFFFF` on both paths, so
the branch needs `r4 >= 3`. The dead arm also skips the `bl 0x63b38e20` at `0x63b38ef6`. The string is live
rodata with no reachable consumer.

## 6. The six site-less strings are dead

| String VA | Text |
| --- | --- |
| `0x63f8cfd1` | `[IDT]: Can't use sync release CB!` |
| `0x63f8cff3` | `[IDT]: Fast FOPD can't acquire %d %d` |
| `0x63f8d018` | `[IDT]: Fast can't start %d %d` |
| `0x63f8d036` | `[IDT]: No time for 2imager` |
| `0x63f8dd8f` | `[IDT]: ResetIntStatus unknown input %d` |
| `0x63f8e102` | `[IDT]: SIDT_OPD_SA_WakeUpCore2Sync unknown type %d` |

For `0x63f8cff3` the only word hit, `0x63f8cff4` at `0x63933673`, is not a literal: it is the middle of
`bl #0x635dd814` at `0x63933672` (`f4 cf f8 63`, address offset 3). `0x63f8e102` matches the
`idt_opdtop` source switch at `0x63b4eb04` (`ldrb [..+0xcf]`, `lsrs #4`, `cmp #5`, `bhi 0x63b4eb5e`, `tbb`):
the default arm at `0x63b4eb5e` clears `r0/r3/r4` and tail-calls `0x63773364` without logging. The printed
message for that default was compiled out; the other five are orphan formats of the `Fast`/`2imager`
family whose producer is not linked into this image.

Method controls: `0x63f8d2e9` -> `0x63b488de`/`0x63b488e4`, `0x63f8d30e` -> `0x63b48904`/`0x63b4890a`,
`0x63f8dd44` -> `0x63b4c42c`/`0x63b4c430`, `0x63f8dd69` -> `0x63b4c508`/`0x63b4c50c`, `0x63f8e135` ->
`0x63b4ec36`/`0x63b4ec38`, `0x63f8d05e` -> `0x63b4732a`/`0x63b4732c`.

## 7. Index defects found while attributing (all in `idt-real-entries.jsonl`)

- **28 late starts** (2-10 bytes): the indexed row begins at the `push`/`push.w`, dropping the pre-push
  `ldr [pc]`/`cmp` setup. Examples: `0x63b3a43e` -> `0x63b3a43c` (`ldr r3,[pc,#0x6c]` feeds `add r3,pc` at
  `0x63b3a440`, `bl` caller `0x63b3a540`), `0x63b382c8` -> `0x63b382c0` (`cmp` at `0x63b382c4`, `bhi` at
  `0x63b382ca`, `bl` caller `0x63b39974`), `0x6377832a` -> `0x63778328`.
- **3 end overruns**: `0x63b3cd74` ends `0x63b3cd9c`, `0x63b49b22` ends `0x63b49b70`, `0x63b4b5f6` ends
  `0x63b4b7d4`.
- **4 merged bodies**: `0x63b38af8` (returns at `0x63b38b22`, row swallows entries `0x63b38b34`, `0x63b38b70`,
  `0x63b38b84`, `0x63b38bbc`), `0x63b49594` (row ends `0x63b495da`, swallows `0x63b495f8`, `0x63b49604`,
  `0x63b49610`, `0x63b4961c`, `0x63b49634`), `0x63b46a94` (swallows `0x63b46e00`, called from `0x63af2eb6`),
  `0x63b4a9be` (real 68-byte function plus eight accessor thunks at `0x63b4a9fc..0x63b4aa50`; `0x63b4aa20` is
  a `bl` target of `0x63b37490`).

These explain why several consumer rows no longer match the index: the ledger keys sites by the `function`
row (`function_va`), and each affected row carries an `index_start_late:true_entry_0x...` flag.

## 8. Why the tag stays `DECOMPILED`

The string ledger is now complete and every site is attributed to a function whose behaviour was read, but
promotion needs replay of the consumers. The S2B closure receipt (E4011) covers
`0x63b28224..0x63b415f8`: 53 of the 163 consumers (172 sites) fall inside it; **110 functions / 280 sites
lie above `0x63b415f8`** (up to `0x63b510b4`), and none of them appears in `dag-functions-*`,
`linked-*-functions-*`, `setting-functions` or `leaf-functions` on `origin/main`. There is also no per-message
replay: the strings are arguments to a variadic logger, so a stub-free replay must synthesise the format
arguments rather than compare a return value.

## 9. Reproduce

```
python3 loop/tools/avcam.py dossier IDT --full                 # tagged string set and its sites
python3 - <<'PY'                                               # 407-run census incl. \n
import re, sys; sys.path.insert(0, "loop/tools"); import avdis
data = avdis.load(avdis.IMAGE)
print(sum(1 for m in re.finditer(rb"\[IDT\]", data)))
PY
python3 -c "import json;[print(json.loads(l)['function_va']) for l in open('docs/avcam-map/idt-consumers.jsonl')]"
```

Files: `docs/avcam-map/idt-site-ledger.jsonl` (452 rows), `docs/avcam-map/idt-consumers.jsonl` (163 rows),
`docs/avcam-map/idt-real-entries.jsonl` (35 rows).

## 10. Red-team record

Five band verifiers plus one for the newline set ran independently; their corrections are applied here:

- band A: count was 98/37, not 96/36 (the two newline sites); `0x63b3a43c` and `0x63b382c0` are real entries,
  not insane `bl` targets; the "13 boundary flags" are 6 rows; the helper entries are real.
- band B: the logger is its own entry `FUN_637732f8` (it calls `0x637731bc` at `0x6377333a`); five functions
  carry 7+ sites; 26 detail lines are continuation lines; the debug gate of `0x63b41180` is at `0x63b411b2`
  and siblings.
- band C1: the band really holds 88 sites in 28 functions (the newline strings); `0x63b47256`, `0x63b47dce`,
  `0x63b48372`, `0x63b48b8e` do have callers at their real entries; `0x63b47620` logs when `ptr != 0`;
  `0x63b4b152`/`0x63b4b386` are in `call_edge`.
- band C2: `0x63778328` is the entry and is reachable through `0x637781d8`; the clamp is 99 entries.
- zero-site set: all six upheld dead; the control `0x63f8dd0f` belongs to `0x63b4c3b8`, not `0x63b4c3d4`.
- newline set: 16/16 upheld (census, pairs, body extents, late starts, thunks, overruns, tail caller), with the
  `0x63f8b6eb` guard proved unsatisfiable for every `r4` the caller can present.
