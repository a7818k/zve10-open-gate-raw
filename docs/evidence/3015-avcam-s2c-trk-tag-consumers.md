# E3015 - S2C `TRK` tag consumers on `dd8f8d0c`

2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No
camera, USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`,
16,803,048 bytes, base `0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`. Index
`loop/scratch/avcam-map/avcam_map.sqlite` (image SHA in `meta`). capstone 5.0.7.

This record changes shard `S2C_isp_imaging` item `TRK` from `LOCATED` to
`DECOMPILED`. Five read-only workers read disjoint site ranges and re-read each
consumer body; five independent read-only verifiers re-decoded every cited site,
pool word and branch from the image bytes and re-queried the index. All five
verifications passed with zero site errors; the minor prose corrections they
raised are folded in below. No item state other than `TRK` changed.

The earlier note ("Six formats locate tracking geometry reports...", E1813)
covered only six strings. This record maps the whole tag: 332 of 338 distinct
strings resolve to 582 load sites in 167 functions.

## Method

1. **Independent whole-code census of the `TRK` string set.** The tag's string
   VAs come from `string_tag WHERE tag='TRK'`, not from `string_ref`. For every
   even Thumb halfword in the code region the census matches a 16-bit
   `LDR Rt,[pc,#imm]` (`0x48xx`) or 32-bit `LDR.W` (`0xF8DF`) with the next
   same-`Rt` `ADD/ADD.W Rd,pc` within 60 bytes. The pool word is read from
   `((LDR+4)&~3)+disp`; the target is `word + (ADD+4)` (PC **not** rounded
   down) with the `&~3` variant accepted. A target is kept only if it is one of
   the tag's string VAs.
2. **Attribution and body read.** Each site is attributed to the enclosing
   `function` extent from the index and the worker disassembles that function to
   read what happens to the format pointer: the register it is loaded into, the
   `add(,pc)`, and the next direct `BL`/`B`/`B.W` (or in-function shared tail).
3. **Independent verification.** A separate read-only verifier per worker
   re-decoded every row (LDR PC-relative, pool word, same-register `add(,pc)`,
   resolved target, string text, `TRK` membership, function containment, next
   branch), recomputed the totals and the sink counts, re-queried `string_ref`,
   and checked that no tracked file changed. Verdicts: all PASS.

## String set and index coverage

| Index relation | Rows |
| --- | ---: |
| `string_tag` rows with `tag='TRK'` | 339 |
| distinct string VAs | 338 (one duplicate row: `0x63f0507c`) |
| distinct strings with >= 1 accepted site | 332 |
| distinct strings with no static consumer | 6 |
| `string_ref` rows for `TRK` strings | 289 |
| `string_pointer` rows for `TRK` strings | 0 |

The six tagged strings with no accepted site are negative evidence, not mapped
consumers: `0x63f032d1` `[TRK]: [AFMAP] Get Message Alloc Error`,
`0x63f032f8` `[TRK]: [AFMAP] Free Message Alloc Error`,
`0x63f05b13` `[TRK]: [CF] abort error_code: %d, %d`,
`0x63f05b38` `[TRK]: [CF] abort error_status: %d, %d`,
`0x63f06d3a` `[TRK]: [SEG] Message Alloc Error`,
`0x63f0808b` `[TRK]: [%s] STATE ERROR : %d`.

## Site census

- **582** accepted `LDR`/`LDR.W` + `add(,pc)` sites, all `add` (no `add.w`).
- **167** distinct enclosing functions; every site attributed `inside` an
  indexed function extent.
- Forms: 549 `ldr` + 33 `ldr.w`.
- Site VAs `0x63772fac..0x63784850`.
- Busiest strings: `0x63f0521d` (117 sites, shared prefix), `0x63f06649` (12),
  `0x63f066dd` (9), `0x63f062b5` (6), `0x63f0538e` (5).
- Busiest functions: `0x637838d6` (57), `0x63779ea8` (38), `0x6377ad68` (27),
  `0x6377cb58` (22), `0x6377da38` (22), `0x6377e910` (22), `0x637739d8` (16).

### Direct branch after the `add(,pc)`

| mnemonic | target | sites |
| --- | --- | ---: |
| `bl` | `0x63772bcc` | 439 |
| `b.w` | `0x63772bcc` | 24 |
| `bl` | `0x6394ec5c` | 6 |
| `bl` | `0x63ce4b44` | 3 |
| `b` | in-function shared tails (targets `0x6378458a` 20, `0x6377a5ee` 13, `0x63773c7e` 7, `0x6377b02e` 7, `0x63784512` 7, ... 1-5 each) | 110 |

All 582 sites reach the `TRK` log/format helper `0x63772bcc`: 463 directly
(439 `bl`, 24 `b.w`), 9 through the helpers `0x6394ec5c` (6) and `0x63ce4b44`
(3), and 110 through an in-function `b`/`b.w` shared tail that itself branches
to the sink. The helper formats with `0x63ace2fc` and emits via `0x63772ab0`
(worker W1/W2 body read).

## Per-worker shards

| Worker | Site range (LDR VA, half-open) | Sites | Functions | Strings (in range) | Red-team |
| --- | --- | ---: | ---: | ---: | --- |
| W1 | `[0x63772fac, 0x6377a2a0)` | 116 | 44 | 105 | PASS |
| W2 | `[0x6377a2a0, 0x6377cf76)` | 116 | 26 | 91 | PASS |
| W3 | `[0x6377cf76, 0x6377f454)` | 117 | 33 | 26 | PASS |
| W4 | `[0x6377f454, 0x63782254)` | 116 | 42 | 44 | PASS |
| W5 | `[0x63782254, 0x63784852)` | 117 | 26 | 100 | PASS |

The in-range string counts sum above 332 because a string may be referenced from
more than one range; the union is 332. The per-worker site totals sum exactly to
582 with no duplicate `(ldr, add, target)` row.

## Index overlap and corrections

The index stores `string_ref.site_va` as the **ADD** address, not the LDR. Of the
582 `add_va` sites, **287** have an index `string_ref` row (all `via='base'`);
the remaining 295 are census-only (the index records one row per
(function, string) and is not exhaustive here). An independent scan found no
in-range `TRK` `string_ref` row outside the accepted `add_va` set.

Recorded index anomalies (do not change the site set):

- Duplicate tag row: `0x63f0507c` carries two `TRK` `string_tag` rows, so 339
  rows are 338 distinct strings.
- `0x6377b0e6` is listed for `0x63f05cf2` but the bytes there are
  `ldr r3,[r1,#0x30]` (non-PC-relative); the real reference is LDR
  `0x6377b132` / ADD `0x6377b138`.
- Function-start off by 4 at `0x63779908`, `0x63781b80`, `0x63782670` and
  `0x637831c4`: an LDR at a true prologue is attributed to the previous index
  extent, or its ADD/pool fall a few bytes past the indexed end. The sites
  themselves are real; the index boundaries are the stale part.
- Corrected prose from the red-team: the target formula is
  `word + (ADD+4)` unaligned (54/117 W3 rows would differ if `(ADD+4)&~3` were
  forced); W3's "all next branches are bl" holds for W3 only; W5's secondary
  `0x63772b54`/`0x63772c54` counts are 11/12 (not 12/11); W4's `0x6394ec5c`
  helper ends with `pop.w {r4,r5,lr}; add sp,#0x10; bx lr`, and its cited
  `pop {r1,r2,r3,pc}` at `0x6394ec56` belongs to the preceding function.

## Conclusion

`TRK` is `DECOMPILED` on `dd8f8d0c`: 332 of 338 distinct tagged strings are
attributed to 582 load sites in 167 functions whose bodies were read, and every
site feeds the same log/format helper path. The six orphan strings and the index
anomalies above are recorded as negative/corrective evidence. `SPEC_READY` is
not claimed (no ABI/state-machine/test-vector closure for the tag).

## Shard evidence

Scratch sources (gitignored): `loop/scratch/avcam-map/trk/` (`plan.json`,
`partition.json`, `w{1..5}.json`, `w{1..5}.md`, `w{1..5}.verify.json`,
`rt{1..5}.json`, `rt{1..5}.md`, `consolidated.json`, `verify_shard.py`).
