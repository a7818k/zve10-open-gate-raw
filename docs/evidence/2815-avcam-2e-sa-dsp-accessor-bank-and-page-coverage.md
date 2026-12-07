# E2815 - `av-cam.bin` shard 2E: the SA DSP accessor bank, read in full, and a literal scan of its five pages

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:**
  - The four 2E index functions `0x63a6c62c`, `0x63a6cd3e`, `0x63a6cf56` and
    `0x63a6d1ae` are read in full. Their spans hold 56 functions:
    - 16 at the head of the first span, which write pages `0xF3400000`, `0xF3402000`,
      `0xF340B000` and two 1A GPIO pages;
    - the 39-accessor SA DSP bank at `0x63a6c804..0x63a6d238`;
    - a message sender at `0x63a6d278`.
  - The bank's register map agrees with the existing S2E page note (PR #194) for every
    accessor; this record does not claim it as new.
  - New here is a whole-image literal scan of the five SA DSP pages (`0xF34A0000`,
    `0xF34B0000`, `0xF34C0000`, `0xF35C0000`, `0xF35D0000`). It shows that every
    PC-relative load of an address on them lies in these four spans.
  - Shard 2E: the five pages `LOCATED` -> `DECOMPILED`; 4 functions `UNMAPPED` ->
    `DECOMPILED` (unmapped 32 -> 28).
- **Related:** the S2E page notes for `0xF34A0000..0xF35D0000` (PR #194), E0532 and
  E0699 (QEMU SA DSP IDs and core-4 window), E1910 (1A audit, which lists `0x63a6c62c`
  for `0xF2910000`), E2810 (the same scan method for AudioIp), E1840 (load-site false
  positives).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. "Core base" `Bc` is `0xF34B0000` for core index 1, `0xF34C0000`
for 2, `0xF35C0000` for 3, `0xF35D0000` for 4, and `0xF34A0000` for any other value.
"RMW" means read, `bfi` the argument into the named bits, write back.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The spans were split into functions as in E2075: decode to a return with no later
branch target, skip the literal pool the function loads, continue. Every instruction
of every function was disassembled. For the 39 bank accessors, a script listed the
base literals, the memory operations on the selected base, and the field operations.
The irregular ones (base-plus-index loads, the span head, the sender) were read by hand.

The literal scan read every 4-byte-aligned word of the image in each page and searched
for a Thumb PC-relative `ldr` that loads it. Each candidate was kept only if it starts
on an instruction boundary when the owning index function is decoded from its start.
Unloaded words were also checked for ARM-mode loaders within ±4 KiB.

## 3. Findings

### 3.1 Entries

Three index starts are 2 bytes late, and the first is 4 bytes late (an `ldr` before the
`push`). The true entries are `0x63a6c628`, `0x63a6cd3c`, `0x63a6cf54` and `0x63a6d1ac`.
Call edges go to the true entries, for example `0x63d7cf70 -> 0x63a6c628`. 55 of the
56 functions have an index caller; the exception is `0x63a6c7d8`.

### 3.2 The SA DSP accessor bank (`0x63a6c804..0x63a6d238`, 39 functions)

Every accessor first selects `Bc` from `r0` with the same compare chain, then does one
access:

| Offset from `Bc` | Access (function) |
| --- | --- |
| `+0x000` | bit 0 RMW (`0x63a6c804`) |
| `+0x004` | read (`0x63a6c848`); bit 0 RMW (`0x63a6c888`) |
| `+0x008` | write (`0x63a6c8cc`) |
| `+0x00C` | bits 0..7 RMW (`0x63a6c908`); bits 16..23 RMW (`0x63a6c97c`); write (`0x63a6c9f0`) |
| `+0x01C` | bits 0..1 RMW (`0x63a6ca2c`) |
| `+0x030` | write (`0x63a6ca70`) |
| `+0x080`, `+0x084`, `+0x088` | read low byte, read, read (`0x63a6caac`, `0x63a6caec`, `0x63a6cb2c`) |
| `+0x0F0 + 4*(n & 3)` | read (`0x63a6cb6c`) |
| `+0x100` | read low byte (`0x63a6cbb0`) |
| `+0x104`, `+0x108` | read low byte (`0x63a6cbf0`, `0x63a6cc74`); bits 0..7 RMW (`0x63a6cc30`, `0x63a6ccb4`) |
| `+0x110 + 4*(n & 3)` | read (`0x63a6ccf8`); write (`0x63a6cd3c`) |
| `+0x120 + 4*(n & 3)` | read (`0x63a6cd84`) |
| `+0x140` | read low byte (`0x63a6cdc8`) |
| `+0x144`, `+0x148` | read low byte (`0x63a6ce08`, `0x63a6ce8c`); bits 0..7 RMW (`0x63a6ce48`, `0x63a6cecc`) |
| `+0x150 + 4*(n & 3)` | read (`0x63a6cf10`); write (`0x63a6cf54`) |
| `+0x160 + 4*(n & 3)` | read (`0x63a6cf9c`) |
| `+0x180` | read (`0x63a6cfe0`) |
| `+0x200` | read low byte (`0x63a6d020`) |
| `+0x204`, `+0x208` | read low byte (`0x63a6d060`, `0x63a6d0e4`); bits 0..7 RMW (`0x63a6d0a0`, `0x63a6d124`) |
| `+0x210 + 4*(n & 3)` | read (`0x63a6d168`); write (`0x63a6d1ac`) |
| `+0x220 + 4*(n & 3)` | read (`0x63a6d1f4`) |
| `+0x280` | read (`0x63a6d238`) |

The accessors for `+0x100` and above load the literals `Bc + 0x100` or `Bc + 0x200`
and add the offset below that. This table agrees with the existing page note on every
row. The note counts 40 accessors over `0x63a6c804..0x63a6d27c`; by the boundaries used
here, that range holds 39 accessors and the start of `0x63a6d278`. The note also records the ID check at `0x63a6fdcc`, which reads `+0x0F0..+0x0FC`
of all five cores through `0x63a6cb6c` and compares them with `ZMA0V1.0SA5_V1.0`.

### 3.3 The head of the first span (`0x63a6c628..0x63a6c7f6`)

| Function | Behaviour |
| --- | --- |
| `0x63a6c628` | calls `0x635dd5c4(0x28001c, 0x643a0128, 4)` and `0x635dd5c4(0x28001b, 0x644977c8, 1000)`; unless they return 4 and 1000, clears the word at `0x643a0128` |
| `0x63a6c670`, `0x63a6c6ac` | per-core write to `0xF34000C0 / 0xF3400130 / 0xF34004E0 / 0xF3400810` for cores 1..4, else `0xF34000B0`; `+0` and `+4` of that address |
| `0x63a6c6e8`, `0x63a6c724` | the same at `0xF34002C0 / 0xF3400330 / 0xF34006E0 / 0xF3400A10`, else `0xF34002B0`; `+4` and `+0` |
| `0x63a6c760..0x63a6c7cc` (10 functions) | `0xF340211C, 2120, 2124, 2128, 2144, 2148, 21B0, 21B4, 220C, 2210 = argument` |
| `0x63a6c7d8` | `0xF340B000 = argument`; `0xF2910238 = 0x30000`; `0xF2912204 = 0x20000`; `0xF2912214 = 0x10000` |

`0x63a6c7d8` is the function E1910 lists for the `0xF2910000` controller, as the
`0x63a6c62c` span. Pages `0xF3400000` and `0xF3402000` are not graded here: other
functions also write them.

### 3.4 `0x63a6d278`

`0x63a6d278(arg)` works through functions on the ID `0x101`:

1. It calls `0x635dd4ac(0x101, &p, 8)`.
2. It copies 8 bytes from `arg` into the buffer, with the word `0x930101` stored just
   before it.
3. It calls `0x635dd3e8(0x101, p)`.

On a failure it calls `0x63a6f8d0` if the byte at `0x64497bb0` is set, then
`0x63d7e996(0x800)` or `0x63d7e996(0x1800)`. It returns 1 on failure and 0 on success.
The roles of the `0x635dd...` functions were not read (compare E2075 3.2).

### 3.5 Literal scan of the five SA DSP pages

| Page | Words | PC-relative loads, by index function | Words not loaded |
| --- | ---: | --- | ---: |
| `0xF34A0000` | 40 | `0x63a6c62c` (21), `0x63a6cd3e` (8), `0x63a6cf56` (9), `0x63a6d1ae` (3) | 1 |
| `0xF34B0000` | 39 | the same | 0 |
| `0xF34C0000` | 39 | the same | 0 |
| `0xF35C0000` | 40 | the same | 1 |
| `0xF35D0000` | 41 | the same | 2 |

No candidate load was rejected as a mid-instruction artifact. No instruction loads the
following four word positions, which hold three distinct values:

- `0xF34A0006` at `0x6376d7ac`
- `0xF35C010C` at `0x63a132c8`
- `0xF35D0118` at `0x63a10700` and `0x63a10728`

All four positions were decoded in context. Each spans the end of one Thumb-2 instruction
(`add.w`, or `ldr.w r0, [r4, #0x118]`) and the start of a `bl`/`blx`. No Thumb or ARM
PC-relative `ldr` within ±4 KiB loads them. They are instruction bytes, the false
positive E1840 describes.

So every function that loads an address on these five pages is in the four spans read
here. Accesses through computed addresses other than the core selection are not
covered by the scan.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2E | `0x63a6c62c`, `0x63a6cd3e`, `0x63a6cf56`, `0x63a6d1ae` | `UNMAPPED` -> `DECOMPILED` (index spans read in full) |
| 2E | pages `0xF34A0000`, `0xF34B0000`, `0xF34C0000`, `0xF35C0000`, `0xF35D0000` | `LOCATED` -> `DECOMPILED` (all loaders read, 3.5) |
| 2E | function counts | unmapped 32 -> 28, decompiled 15 -> 19 |

Before promoting, `git grep` over the whole tree at the base commit (`9d0aa32`, E2810) found:

- `0x63a6c62c` in `docs/AVCAM_RESEARCH_MAP.md`, `docs/avcam-map/shards/S1A_oril_boot_rtos.json`,
  `docs/avcam-map/shards/S2E_display_audio.json` and E1910;
- `0x63a6cf56` in the S2E shard;
- `0x63a6cd3e` and `0x63a6d1ae` nowhere;
- the true entries `0x63a6cd3c`, `0x63a6cf54` and `0x63a6d1ac` in the S2E page notes
  (as accessor addresses), and `0x63a6c628` nowhere.

The shard hits are generated function lists, and the research-map hit is its list of
measured entry points. E1910 names `0x63a6c62c` only as the `0xF2910000` accessor
(3.3). The existing page notes describe the bank accessors by address but do not
promote these index functions.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every base literal, offset, bit field, call and literal scan result above.
- Inferred: that the four unloaded words are instruction bytes (decoded in context; no
  loader exists).
- Not established:
  - the meaning of any SA DSP register other than the ID words (see the page note and
    E0532).
  - what `0x635dd5c4`, `0x635dd4ac` and `0x635dd3e8` do.
  - the purpose of the `0xF3400000` per-core registers in 3.3.
  - accesses through other computed addresses.

## 7. Next boundary

Read the bank's callers (`0x63a7a098`, `0x63a7a728`, `0x63a72b60`, `0x63a74fcc`,
`0x63d807a4` and others) to name the SA DSP fields, and finish the other writers of
pages `0xF3400000` and `0xF3402000`.

## Red-team correction

Wording note from the review of PR #662 (upheld): section 3.5 first called these "the
four words that no instruction loads". They are four load-site positions holding three
distinct values (`0xF35D0118` occurs at both `0x63a10700` and `0x63a10728`), as the
table's per-page counts (1 + 0 + 0 + 1 + 2) already show. The wording of 3.5 is
corrected. No count, grade or address changes.
