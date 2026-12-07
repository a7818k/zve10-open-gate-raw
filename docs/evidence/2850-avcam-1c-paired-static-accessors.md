# E2850 - `av-cam.bin` shard 1C: 19 two-object static accessors with no index caller

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:**
  - 37 shard-1C index functions share one 44-instruction body. It is a two-object
    version of the E2840 accessor:
    - build a static object `A` once;
    - build a static object `B` once from `(argument, &A)`;
    - register both destructors through `0x63ab27c4`;
    - return `B`.
  - E4008 already grades 18 of the 37: 14 `SPEC_READY` and 4 `DECOMPILED`, listed in
    `LV2_SR_ROWS` and `LV2_DEC_ROWS` of
    `tests/test_avcam_s2_s1c_dmm_linked_tags_and_contracts.py`.
  - This record grades the other 19. None of them has an index caller.
  - The objects' classes have no vtable and no nearby strings, so they are not named.
  - Shard 1C: 19 functions `UNMAPPED` -> `DECOMPILED` (unmapped 140 -> 121, decompiled
    89 -> 108, on top of E2845). The pinned 1C counts in the E4008 test are updated to
    match.
- **Related:** E2840 and E2845 (the single-object accessor, `0x63ab27c4`, `0x63ab6450`,
  and the stale shard totals), E4008 (the 18 graded members of this family).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. `0x645a21e4` is the pointer table, as in E2840.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The method:

1. The 1C functions not already graded were grouped by their first 16 instructions.
2. One group of 38 was found. 37 have the same 44 instructions up to their final `pop`.
   The 38th (`0x63a1d79c`, 88 bytes, 28 instructions) shares only the start and is not
   included.
3. Each of the 37 was disassembled in full, and its literals and pointer-table slots
   were resolved.
4. The 37 were checked against every VA in the E4008 test, and against the whole tree
   at the base commit (section 4).

## 3. Findings

### 3.1 The common body

For `0x6363f750` (literal values differ per function):

```
push  {r3, r4, r5, r6, r7, lr}
mov   r7, r0                           ; keep the argument
r6 = guardA ; r4 = table 0x645a21e4
if ((*guardA & 1) == 0) {
    r5 = &A ; ctorA(&A) ; *guardA = 1
    0x63ab27c4(&A, [table + slotA], [table + 0x4808])   ; register dtorA
}
r6 = guardB
if ((*guardB & 1) == 0) {
    r5 = &B ; ctorB(&B, r7, &A) ; *guardB = 1
    0x63ab27c4(&B, [table + slotB], [table + 0x4808])   ; register dtorB
}
return &B
pop   {r3, r4, r5, r6, r7, pc}
```

In all 37:

- the `dso` slot `0x645a69ec` holds `0x6455e7a0`;
- the third argument of `ctorB` is the address of `A`;
- the return value is the address of `B`.

The argument is used only on the first call, when `B` is constructed.

### 3.2 The constructors and destructors

The 19 accessors use 10 constructor pairs: 9 pairs serve two accessors each, and 1
(`0x639bf4e8`) serves one. Each pair has the same shape:

- **`ctorA(obj)`:** `push {r4, lr}; mov r4, r0; bl initA; mov r0, r4; pop`. For the
  first pair, `initA` is `0x63c17dce`, which builds sub-objects at `+0x108`, `+0x178`,
  `+0x1E8`, `+0x21C`, `+0x250`, ...
- **`ctorB(obj, arg, a)`:** `push {r4, lr}; mov r4, r0; str r2, [r0]; bl initB; mov r0,
  r4; pop`. So `B[0] = &A`, and then `initB(B, arg)`. In all 10 pairs, `initB` is the
  function 0x20 bytes before `ctorB`. The first one, `0x63c1818c`:
  1. calls `0x63c17ca6(a)`;
  2. calls `0x63c17d36`;
  3. calls `0x63c17c60(..., arg)`;
  4. calls `0x63c1810c`;
  5. returns 1.
- **`dtorA`:** `push {r4, lr}; mov r4, r0; bl cleanupA; mov r0, r4; pop`.
- **`dtorB`:** `bx lr`.

| Accessor(s) | `A` | `B` | `ctorA` / `dtorA` | `ctorB` / `dtorB` |
| --- | --- | --- | --- | --- |
| `0x6363f750`, `0x6363f7dc` | `0x640b27d0`, `0x640b2480` | `0x6419751c`, `0x64197510` | `0x63c17e66` / `0x63c17d20` | `0x63c181ac` / `0x63c1749e` |
| `0x63643900`, `0x6364398c` | `0x640b2de8`, `0x640b30b0` | `0x64197528`, `0x64197538` | `0x63c1a846` / `0x63c1a708` | `0x63c1abc6` / `0x63c19f48` |
| `0x63645fd4`, `0x63646060` | `0x641978c0`, `0x64197c20` | `0x64197550`, `0x6419754c` | `0x63c1d48e` / `0x63c1d340` | `0x63c1d7b6` / `0x63c1cae2` |
| `0x6364a72c`, `0x6364a7b8` | `0x6419835c`, `0x6419871c` | `0x64198718`, `0x64198714` | `0x63c20926` / `0x63c207d0` | `0x63c20bf6` / `0x63c2003e` |
| `0x6364e4f8`, `0x6364e584` | `0x64198ad4`, `0x64198d14` | `0x64198e34`, `0x64198e3c` | `0x63c2294a` / `0x63c2283e` | `0x63c22aac` / `0x63c22622` |
| `0x6365e678`, `0x6365e704` | `0x640b4410`, `0x640b4f30` | `0x64198e68`, `0x64198e74` | `0x63c29fe2` / `0x63c29e54` | `0x63c2a5ac` / `0x63c289ee` |
| `0x636675ec`, `0x63667678` | `0x64199780`, `0x64199300` | `0x64199778`, `0x64198e88` | `0x63c3040e` / `0x63c302ac` | `0x63c307e6` / `0x63c2f768` |
| `0x6366dab8`, `0x6366db44` | `0x64199c10`, `0x6419a20c` | `0x6419ae10`, `0x64199c04` | `0x63c353a0` / `0x63c3522c` | `0x63c359b2` / `0x63c34082` |
| `0x639bf4e8` | `0x640d5860` | `0x64385660` | `0x63d53472` / `0x63d53336` | `0x63d537ca` / `0x63d5297c` |
| `0x639cad1c`, `0x639cada8` | `0x640d5b88`, `0x640d6638` | `0x64385690`, `0x64385670` | `0x63d57d46` / `0x63d57bd2` | `0x63d57fe0` / `0x63d57198` |

The two accessors of a pair build two separate instances of the same two classes.

### 3.3 Why these are in shard 1C, and why E4008 did not reach them

**Shard 1C.** The E0759 index lists one "MMIO" address for each of the 37, always
`0xF0136833`. That word is at body offset `+0xC`. It is not a literal: it is the two
instructions `ldr r3, [r6]` (`0x6833`) and the first halfword of `tst.w r3, #1`
(`0xF013`), read as one aligned word.

The index was rebuilt with the indexer on main (E4000 scanner), as in E2840 3.5. In it,
none of the 37 has an `mmio_ref` row, and all 37 are owned by 9R.

**E4008.** None of the 19 has an index caller. The 18 that E4008 grades are exactly the
members of this family that have one, which is the same split as in E2845.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 1C | the 19 accessors of 3.2 | `UNMAPPED` -> `DECOMPILED` (read in full) |
| 1C | function counts | unmapped 140 -> 121, decompiled 89 -> 108 (after E2845) |
| test | `tests/test_avcam_s2_s1c_dmm_linked_tags_and_contracts.py` | pinned 1C counts `(140, 4, 89, 103)` -> `(121, 4, 108, 103)` |

Before promoting, `git grep` searched the whole tree, including `tests/`, for the 19
addresses at the E2845 branch head (base `f798ddf9`). It found them only in
`docs/avcam-map/linked-*.jsonl`, `linked-v2-*.jsonl` and `linked-v3-functions-4.jsonl`:
20 times as the `caller` of an `entry_witness`, and 8 times in `direct_callees`. No row
has any of the 19 as its own `va`. No VA in the E4008 test is one of the 19. No open
pull request mentions any of them at the time of writing.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s1c_dmm_linked_tags_and_contracts tests.test_avcam_s2_s1c_mmio_and_leaves tests.test_avcam_dma_coherency_abi -q
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every instruction, literal, slot value, constructor and destructor shape,
  and grep result above.
- Inferred: the C++ reading, as in E2840.
- Not read: the bodies of `initA`, `initB` (except `0x63c1818c`) and `cleanupA`.
- Not established:
  - what the classes are;
  - who calls the 19 accessors, if anyone does. Without an index caller they may be
    reached through computed calls or be dead code.

## 7. Next boundary

Name the class pairs from their `initA` bodies, and look for computed or table calls
that reach these accessors.
