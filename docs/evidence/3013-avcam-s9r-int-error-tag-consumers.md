# E3013 - S9R `INT_ERROR` tag consumers on `dd8f8d0c`

2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No
camera, USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`,
16,803,048 bytes, base `0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`. Index
`loop/scratch/avcam-map/avcam_map.sqlite` (image SHA in `meta`). capstone 5.0.7.

This record changes shard `S9R_residue` item `INT_ERROR` from `LOCATED` to
`DECOMPILED`. It does **not** claim `SPEC_READY`: `firmware/` is absent in this
checkout, so no linked Unicorn replay was possible. `DECOMPILED` here means every
tagged string's static reference site and enclosing consumer body were decoded
from the raw image, and every cited branch target was re-disassembled.

## Method

1. The `INT_ERROR` string set is exactly the 3 `string_tag` rows with
   `tag = 'INT_ERROR'`:
   `0x63ede9ec` `[SDF][INT_ERROR] `,
   `0x63ee16dd` `[SDF][INT_ERROR] [CCNR TimeOut] SetPblAifIibNum`,
   `0x63ee1731` `[SDF][INT_ERROR] [CCNR TimeOut] twai_flg`.
   The 653 accepted sites were split into four disjoint half-open LDR-address
   shards (`163/163/163/164`) so no two workers wrote the same file.
2. A boundary-free raw Thumb census decodes every even halfword in the code
   region `[0x635c6000, 0x63de2000)`. Each 16-bit `LDR Rt,[pc,#imm]` (`0x48xx`)
   and 32-bit `LDR.W` literal (`0xF8DF`) is paired with the next same-`Rt`
   `ADD`/`ADD.W Rd,pc` within 60 bytes. The pool word is `W` at
   `((LDR+4)&~3)+imm` (or the `.W` offset); the target is `W + (ADD+4)` with the
   `ADD` PC operand **not** rounded down.
3. The census is unioned with the index `string_ref` rows for the same strings
   and deduplicated by `(ldr_va, add_va, target)`. A site outside every
   `function` row is rejected; the enclosing function is
   `max(function.va) <= site < va+size`. No accepted site fell outside an indexed
   function.
4. Each accepted site was re-disassembled with capstone to confirm the literal
   load, the `ADD`, the exact resolved string VA, and the next direct branch after
   the `ADD`. Only instructions and bytes are reported; no runtime field value is
   invented.
5. A string with no reference after the full census is recorded as an orphan with
   negative evidence (aligned words, unaligned words, PIC sites, index rows).
   There are **no orphans** in this tag on `dd8f8d0c`.

## Summary

| Metric | Value |
| --- | ---: |
| Indexed `INT_ERROR` strings | 3 |
| Strings with a verified static consumer | 3 |
| Orphan strings (no static reference) | 0 |
| Verified `LDR`/`LDR.W` + `ADD(PC)` sites | 653 (607 `ldr`, 46 `ldr.w`) |
| Consumer functions | 283 |
| Consumer function range | `0x635c7c70..0x636e4b70` |
| Site address range | `0x635c7caa..0x636e4bce` |
| Index `string_ref` rows (via `base`) | 189, all on `0x63ede9ec` |
| Unindexed accepted sites | 464 |

The index is incomplete for this tag: 464 of the 653 accepted sites are absent
from `string_ref` and were found only by the raw census. The index also records
0 rows for the two CCNR TimeOut strings, which the census proves are referenced
(see below). All 189 index rows reproduce in the census; none was rejected.

## Per-string sites

| String | Text | Sites | Representative verified site |
| --- | --- | ---: | --- |
| `0x63ede9ec` | `[SDF][INT_ERROR] ` | 651 | `0x635c7caa` LDR, pool `0x635c7d50=0x00916d3c`, `0x635c7cac` ADD -> `0x63ede9ec`, next `BL 0x63c26e94` |
| `0x63ee16dd` | `[SDF][INT_ERROR] [CCNR TimeOut] SetPblAifIibNum` | 1 | `0x636c77e4` LDR, pool `0x636c78e0=0x00819ef3`, `0x636c77e6` ADD -> `0x63ee16dd`, next `B 0x636c78c0` (shared tail) |
| `0x63ee1731` | `[SDF][INT_ERROR] [CCNR TimeOut] twai_flg` | 1 | `0x636c78bc` LDR, pool `0x636c7900=0x00819e6f`, `0x636c78be` ADD -> `0x63ee1731`, next `BL 0x63c26e94` |

Both CCNR TimeOut strings are referenced from function `0x636c774c`: the
SetPblAifIibNum load branches into the shared `bl 0x63c26e94` tail at
`0x636c78c0`, which the twai_flg load at `0x636c78bc` then falls through to.

## Branch target after the string `ADD`

| Target | Sites | Role |
| --- | ---: | --- |
| `0x63c26e94` | 584 | variadic no-op sink; 582 direct `bl` plus 2 `b.w` (also the sink for S9R `ERR`/VEF, E3007/E3008/E3012) |
| in-function shared tail | 69 | all 69 are a `B` that stays inside the same function and reaches `BL 0x63c26e94` one hop later; none leaves the function |

The 49 distinct in-function tail targets and their site counts (all resolve to
`0x63ede9ec` unless noted):

`0x636d5166` 11, `0x636c1650` 3, `0x636c17f4` 3, `0x636c325c` 2, `0x636d11dc` 2,
`0x636d2060` 2, `0x636ddeae` 2, `0x636e1c96` 2, `0x636e4724` 2; then 1 each:
`0x636b4ce8`, `0x636b4e28`, `0x636c1678`, `0x636c181c`, `0x636c1d6c`, `0x636c1ec4`,
`0x636c3362`, `0x636c3728`, `0x636c38d4`, `0x636c3ffc`, `0x636c47e8`,
`0x636c78c0` (the CCNR SetPblAifIibNum branch), `0x636d15de`, `0x636d429e`,
`0x636d4a94`, `0x636dd68c`, `0x636deb88`, `0x636df0d6`, `0x636df48a`,
`0x636e07c0`, `0x636e0932`, `0x636e0a6c`, `0x636e0e6c`, `0x636e13a0`,
`0x636e17e8`, `0x636e210a`, `0x636e2422`, `0x636e256a`, `0x636e2698`,
`0x636e28b2`, `0x636e2a1c`, `0x636e2b58`, `0x636e415a`, `0x636e425e`,
`0x636e431e`, `0x636e4434`, `0x636e4912`, `0x636e4a16`, `0x636e4ad6`,
`0x636e4bd2`.

## Heaviest consumers

| Function | Sites | Function | Sites |
| --- | ---: | --- | ---: |
| `0x636c8c98` | 21 | `0x636d2844` | 11 |
| `0x636d4c14` | 20 | `0x636c57b0` | 9 |
| `0x636cf748` | 18 | `0x636c6fd8` | 8 |
| `0x636d4178` | 18 | `0x636c9798` | 8 |
| `0x636cef34` | 15 | `0x636c85f8` | 7 |

152 of the 283 consumer functions have a single site; 131 have more than one.

## Shard evidence

| Worker | LDR range | Sites | Functions | Indexed |
| --- | --- | ---: | ---: | ---: |
| W1 | `0x635c7caa..0x636c733e` | 163 | 81 | 51 |
| W2 | `0x636c733e..0x636cfbe6` | 163 | 52 | 33 |
| W3 | `0x636cfbe6..0x636d635e` | 163 | 48 | 38 |
| W4 | `0x636d635e..0x636e4bd0` | 164 | 105 | 67 |

W4's last site is `ldr 0x636e4bce` / `add 0x636e4bd0` (the ADD address is exactly
on the shard boundary); inclusive matching gives W4 67 indexed rows and a total of
189, equal to the index row count.

## Correction of the earlier `LOCATED` note

The pre-existing note was derived from the older `90d515cf` body and reported the
tag string at `0x63ec7486`, 189 sites, and the two CCNR TimeOut strings as
unreferenced. On `dd8f8d0c` the prefix string is `0x63ede9ec`, the raw census
finds 653 sites over 283 functions (189 of them indexed), and both CCNR TimeOut
strings are referenced from `0x636c774c`. The old `0x63c154f4` stub-logger
address is likewise from `90d515cf`; on `dd8f8d0c` the format string is passed to
the no-op sink `0x63c26e94`.

## Negative evidence

- False positives: 0. Every accepted `(ldr, add)` pair reproduces its string VA
  exactly from the raw pool word and `ADD.addr+4`; no index row was rejected.
- Orphans: 0. Both CCNR TimeOut strings, previously reported unreferenced, have a
  verified static consumer.
- No `SPEC_READY`: linked replay is impossible without `firmware/`.

## Verification

Four workers each owned one LDR-address shard and wrote a site JSON plus a
summary. Four independent read-only verifiers then re-ran the census from raw
bytes, compared the site sets keyed by `(ldr_va, add_va)`, re-queried the index,
checked function attribution and scope, and re-disassembled at least 20 rows per
shard. Results: 163/163, 163/163, 163/163 and 164/164 rows reproduced; 0 invented,
0 omitted, 0 field mismatches, 0 attribution errors, 0 inflation refutations; all
four verdicts PASS.
