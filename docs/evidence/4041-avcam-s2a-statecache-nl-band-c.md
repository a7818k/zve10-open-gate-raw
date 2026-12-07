# E4041 — Shard S2A `[STATECACHE]`: newline-terminated band c (`avsc_*_param` dumps + wp/rp ring) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay). The red-team section
  (§11) is left for an independent verifier.
- **Slot:** Shard `2A`, tag `STATECACHE` (map state unchanged: the three artifacts are new ledgers, not shard rows)
- **Artifacts:** `docs/avcam-map/statecache-nl-c-{site-ledger,params,consumers}.jsonl`
  (24 sites / 30 parameter rows / 5 consumers)
- **Sibling records:** the band family is being split by LDR range; this record covers the slice
  `0x6369cd64..0x6369d360` only. E4036 is the structural template used here.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` |
| Map DB | `loop/scratch/avcam-map/avcam_map.sqlite` |

## 2. Scope and closure

Five consecutive indexed routines dump the `sfmc_enc_state_cacherec` parameter blocks. All five log through the
same source-file literal `0x63ecb337 'enc/sfmc_enc_state_cacherec.cpp'` and the same shim `0x63d6c784`.

| Function | Size | Sites | Texts | Parameter block |
| --- | --- | --- | --- | --- |
| `0x6369cd64` | 532 B | 9 | 9 | `avsc_thm_param` (banner + 8 fields) |
| `0x6369cf78` | 364 B | 6 | 6 | `avsc_cut_param` (banner + 5 fields) |
| `0x6369d0e4` | 308 B | 5 | 5 | `avsc_stop_param` (banner + 4 fields) |
| `0x6369d218` | 136 B | 2 | 2 | `avsc_close_param` (banner + 1 field) |
| `0x6369d2a0` | 192 B | 2 | 1 | v/a/m wp-rp ring line (two paths, categories `0x0` and `0xb`) |
| **Total** | 1532 B | **24** | **23** | |

**Closure of the LDR+ADD window `0x6369cd64..0x6369d360`.** The pair index holds exactly **30** LDR+ADD(pc) pairs
with `ldr_va` in the window: **6** point at the source-file literal `0x63ecb337` (one per routine, plus a second
copy in the ring routine), leaving exactly the **24** band sites. Per text: the 23 texts have one pair each and the
ring text `0x63ecc8ad` has two. Every pair re-derives in the image as `target = pool_word + add_va + 4`; the literal
word was re-read from the pool slot for all 30 pairs. All 23 texts occur exactly once in the image (NUL-terminated
match) and end `0x0a`.

The map DB has **no** `string`, `string_tag`, `string_ref` or `string_pointer` row for any of the 23 text VAs:
`extract_strings` accepts `0x20..0x7e` and the newline excludes them. The DB's newline-free `[STATECACHE]` strings
(31 of them, different VAs, no trailing `0x0a`) are a separate population and are not touched here.

| Text VA | Text | Sites |
| --- | --- | --- |
| `0x63ecc55b` | `[STATECACHE]=== avsc_thm_param ===\n` | 1 |
| `0x63ecc57f`, `0x63ecc5aa`, `0x63ecc5d5`, `0x63ecc600`, `0x63ecc62b`, `0x63ecc656`, `0x63ecc681`, `0x63ecc6ac` | thm fields | 8 |
| `0x63ecc6d7` | `[STATECACHE]=== avsc_cut_param ===\n` | 1 |
| `0x63ecc6fb`, `0x63ecc720`, `0x63ecc745`, `0x63ecc76a`, `0x63ecc78f` | cut fields | 5 |
| `0x63ecc7b4` | `[STATECACHE]=== avsc_stop_param ===\n` | 1 |
| `0x63ecc7d9`, `0x63ecc7fc`, `0x63ecc81f`, `0x63ecc842` | stop fields | 4 |
| `0x63ecc865` | `[STATECACHE]=== avsc_close_param ===\n` | 1 |
| `0x63ecc88b` | close field | 1 |
| `0x63ecc8ad` | `[STATECACHE]v:wp=%04u,rp=%04u / a:wp=%04u,rp=%04u / m:wp=%04u,rp=%04u\n` | 2 |

## 3. Method

1. The sites come from the independent LDR+ADD pair index, not from Ghidra's function table: all pairs with
   `ldr_va` in `0x6369cd64..0x6369d360` are enumerated, the six source-file pairs are removed, and the remaining 24
   are sorted by `ldr_va`.
2. Every ledger row re-derives the pair from the image bytes (pool word, `add rX, pc`, NUL-terminated text at the
   target, single occurrence, terminating `0x0a`) and re-checks the map-DB absence.
3. Every transfer is read at its own address and followed: the first `bl`/`b` after the `add` is the transfer. For
   the one `b` the join block is disassembled and the real call is taken from the join.
4. The argument registers and the five outgoing stack words are traced backwards inside the routine (last write
   before the call for `r0`-`r3`; the last store to `sp+0..sp+0x10` for the stack words). For the join-row site the
   register state is read at the `b` and the overridden `r3` at the join.
5. The shim `0x63d6c784` and its callee `0x639e2b60` are disassembled to decide live vs. compiled-out (see §5).

## 4. Transfers

**23** sites transfer with `bl 0x63d6c784`. **1** site (the ring line's `r1 != 0` path) transfers with
`b 0x6369d346`, a join inside `0x6369d2a0`:

| Site | LDR | Transfer | Kind | Target | Join body | Join recorded in `sink_chain` |
| --- | --- | --- | --- | --- | --- | --- |
| `v:wp=...` (`r1 != 0`) | `0x6369d2d2` | `0x6369d2fa` | `b` | `0x6369d346` | `0x6369d346 movs r3,#6`; `0x6369d348 bl 0x63d6c784` | yes (`0x6369d346`) |
| `v:wp=...` (`r1 == 0`) | `0x6369d31e` | `0x6369d348` | `bl` | `0x63d6c784` | — | no (direct `bl`) |

The join is **not** a tail call: it is a shared epilogue-internal block that reloads `r3 = 6` and then calls the
shim, so the `sink_chain` records the join and `terminal_va` is the queueing routine `0x639e2854` for all 24 rows
(reached by `0x639e2c70 bl 0x639e2854` inside `0x639e2b60`, never by the shim directly).

## 5. Sink: live formatter, and the shim-extent correction

`0x63d6c784` is a **live** 40-byte forwarding shim, not the `0x63c26e94` discard stub:

```
0x63d6c784 push {r4, r5, r6, lr}; sub sp,#0x20
0x63d6c786.. add/str: rebuilds the vararg block
0x63d6c7a4 bl 0x639e2b60        <- the real formatter
0x63d6c7a8 add sp,#0x20; pop {r4, r5, r6, pc}
```

It forwards `r0`-`r3` unchanged (`r0` = formatter handle from `0x639e2ac4`, `r1` = `0x57`, `r2` = category,
`r3` = record selector) and copies the caller stack words `[sp]`, `[sp+8]`, `[sp+0xc]`, `[sp+0x10]` to its own
`[sp]`, `[sp+8]`, `[sp+0xc]`, `[sp+0x10]`, `ldrsb`s the caller `[sp+4]` (the `sxtb` of the `0x63c277ea` accessor
result) and copies the caller `[sp+0x14]` to both `[sp+0x14]` and `[sp+0x1c]`.

**Correction:** the map DB row for `0x63d6c784` says **50 B**; the true extent is **40 B**
(`0x63d6c784..0x63d6c7ac`). The next **8 bytes** at `0x63d6c7ac` are a separate setter
(`0x63d6c7ac add.w r0, r0, #0x1900`; `0x63d6c7b0 strb r1, [r0, #8]`; `0x63d6c7b2 bx lr`, i.e. `0x63d6c7ac..0x63d6c7b4`)
that the shim never reaches, and the next routine starts at `0x63d6c7b4` (`push {r2, r3}`; `push {r4, r5, r6, lr}`; …).
So the DB 50 B = the 40 B body + this 8-byte setter + the first 2 B of the `0x63d6c7b4` logger; the row must not be
used as the shim extent.

`0x63c277ea`, the second callee, is a 2-instruction accessor (`ldr r0,[r0,#4]`; `bx lr`) that sits 0x12 B inside the
indexed 40-byte routine at `0x63c277d8` (`0x63c277d8..0x63c27800`; `0x63c277e8` is that routine's `pop {r4,pc}` and is
not an index entry); callers reach it directly with `bl 0x63c277ea` after
`ldr r0,[[r7,#4]]`.

## 6. Gate census

| Gate | Sites | Detail |
| --- | --- | --- |
| ungated | 4 | the four banners, emitted on every call |
| `ldr rX,[rX,#4]; cmp rX,#0; beq` | 17 | thm 8, cut 5, stop 4 — block runs when the branch is **not** taken |
| `ldr r7,[r7,#4]; cbz r7` | 1 | close; block runs when `r7 != 0` |
| `cbz r1` | 2 | the two ring sites; site 1 is the **not-taken** path, site 2 the **taken** path |
| **Total** | **24** | 18 field sites = 17 `beq` + 1 `cbz` |

Gate sources: `0x6369cda2-0x6369cda6 beq.w 0x6369cf4a` (thm), `0x6369cfb6-0x6369cfba beq.w 0x6369d0c2` (cut),
`0x6369d122-0x6369d126 beq 0x6369d1f8` (stop), `0x6369d256 ldr r7,[r7,#4]; 0x6369d258 cbz 0x6369d28e` (close),
`0x6369d2ae cbz r1,0x6369d2fc` (ring). The tested word is the block pointer `[arg1+4]` for the 18 field sites; the
two ring sites are the exception — `0x6369d2ae cbz r1,…` tests `arg1` itself and the ring has no parameter block
(`0x6369d2b4 ldr r3,[r6,#4]` feeds only the `0x63c277ea` level accessor).

## 7. Argument contract

| Slot | Meaning | Evidence (example) |
| --- | --- | --- |
| `r0` | formatter handle = return of `0x639e2ac4` | `0x6369cdaa bl`; `0x6369cdb0 mov r8,r0`; `0x6369cdd8 mov r0,r8` |
| `r1` | `0x57` (the 0x18-byte class record) | `movs r1,#0x57` at every site |
| `r2` | category | `2` at all 22 `avsc_*` sites; `0` / `0xb` on the ring's two paths |
| `r3` | record selector | `2` at all 22 `avsc_*` sites; `6` at the ring join `0x6369d346` |
| `[sp+0x0]` | `1` (constant, `movs r5,#1` / `movs r3,#1`) | `0x6369cd76`, ring `0x6369d2be`/`0x6369d30a` |
| `[sp+0x4]` | `sxtb` of the `0x63c277ea` accessor result | `bl 0x63c277ea`; `sxtb r0,r0`; `str r0,[sp,#4]` |
| `[sp+0x8]` | source file `0x63ecb337 'enc/sfmc_enc_state_cacherec.cpp'` | `ldr`/`add r4,pc` at each routine head |
| `[sp+0xc]` | source line | `movw` literal per site (§8) |
| `[sp+0x10]` | format text VA | the LDR+ADD pair of the row |

Field arguments are the zero-extended bytes: each is read once with `ldrb` and stored twice (`sp+0x14` for `%x`,
`sp+0x18` for `%u`).

## 8. Field offsets and source lines

| Function | Offsets (`ldrb`) | Lines |
| --- | --- | --- |
| `avsc_thm_param` | `+0, +1, +2, +3, +4, +0x14, +0x15, +0x16` | banner `0x44e`; fields `0x453..0x45a` |
| `avsc_cut_param` | `+0, +1, +3, +0x15, +0x16` | banner `0x460`; fields `0x465..0x469` |
| `avsc_stop_param` | `+0, +1, +2, +3` | banner `0x46f`; fields `0x474..0x477` |
| `avsc_close_param` | `+0` | banner `0x47d`; field `0x482` |
| ring | `r5+4, r4+0, r5+8, r4+4, r5+0x29c, r4+0x290` | `0x48e` / `0x494` |

The ring arguments are six words (`v.wp, v.rp, a.wp, a.rp, m.wp, m.rp` in format order), with
`r4 = [r0+0x160]` and `r5 = [r0+0x164]` read at `0x6369d2a6`/`0x6369d2aa` before the branch.

## 9. Entry and extent

All five index rows are **exact**: entry size `532/364/308/136/192` B, each body starts with its indexed entry
(`push.w {r4, r5, r6, r7, r8, lr}`; the ring with `push {r4, r5, r6, r7, lr}`), and the next indexed routine starts
exactly at entry + size (`0x6369cf78`, `0x6369d0e4`, `0x6369d218`, `0x6369d2a0`, `0x6369d360`). No entry or extent
correction was needed for these five.

**No pointer or vtable word holds any of the five addresses.** `avdis.py refs` reports `0 ldr+add site(s), 0
pointer word(s)` for each of `0x6369cd64`, `0x6369cf78`, `0x6369d0e4`, `0x6369d218`, `0x6369d2a0`: they are reached
only by direct `bl` and have no `__func__`/demangled-name string, so the consumers' identity is taken from the
source-file literal and the banner.

## 10. Cross-band check

The `[STATE]`-tagged twins in `enc/sfmc_enc_state_normal.cpp` use the **same** parameter offsets:
`0x636a47dc` (532 B, thm: `ldrb` at `+0,+1,+2,+3,+4,+0x14,+0x15,+0x16`) and `0x636a4d18` (192 B, ring: the six
inner offsets `+4, +0, +8, +4, +0x29c, +0x290`; only the object members that hold the ring bases differ,
`+0x1d0/+0x1d4` vs. `+0x160/+0x164`). The two files therefore dump the same struct from two state machines, which
confirms the offsets are a real structure layout rather than call-site coincidence.

## 11. Red team (left for an independent verifier)

Independently re-derived by a second agent from the image and the pair index. Upheld:
the 24 pairs (closure `30 - 6 = 24`), all 24 register/stack contracts, all 30 param rows,
the five extents, the join chain of the two ring sites and the consumer rows; no ledger
row was reverted. Refuted and corrected before commit: the setter size (8 B, not 10),
the address of the `0x63c277ea` accessor inside its own routine (`0x12` B into the
40-byte row at `0x63c277d8`, not `0x63c277e8`), the gate sentence that made the block
pointer the tested word for all sites (the two ring sites test `arg1` itself), and the
two ring rows' `stack_args` (the six `%04u` words at `sp+0x14..sp+0x28` are now listed).

Suggested checks, each independent of this analysis:

1. Pick 5 rows at random (including both ring sites) and re-derive the pair from raw bytes with a different tool
   (e.g. `objdump -D -b binary -marmv7` around the `ldr`, or REA `instructions`) — no reading of the ledgers.
2. Confirm `0x63d6c784`'s extent by disassembling `0x63d6c784..0x63d6c7b8` and checking that no branch from the
   shim enters `0x63d6c7ac..0x63d6c7b4` (the 8-byte setter).
3. Re-check that the 24 `sink_chain`/`terminal_va` claims hold for the one `b` row by following `0x6369d2fa` into
   `0x6369d346` and reading `r3` there.
4. Confirm the gate census by counting the `beq`/`cbz` between the block pointer load and each field site.
5. Confirm the `[STATE]` twin offsets at `0x636a47dc` / `0x636a4d18` and that neither twin is in this band's
   site set.
