# E1830 - `av-cam.bin` shard 1A: page `0xF0000000` is not MMIO, and the `[SYS]` console table

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the busiest `UNMAPPED` MMIO page of shard 1A, `0xF0000000` (104 literal
  loads, 76 functions), holds message and packet constants, not register addresses.
  It stays `UNMAPPED`; its notes now say so. The `[SYS]`/`[SYSTEM]` strings are a
  20-command debug-console table. Shard 1A: tags `SYS`, `SYSTEM`, `DBG`, `CTRLCORE`
  `UNMAPPED` -> `LOCATED`. Shard 9R: 18 functions `UNMAPPED` -> `LOCATED`.
- **Related:** E0759 (the MMIO literal rule), E0640 (the posted-write helper
  `0x635DC708`), E0764 (`CDIAG`/`CTRLCORE` JPEG diagnostic), E1825 (the `[GENLOCK][DBG]`
  console, PR #231).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. All addresses are virtual addresses in the ORIL mapping.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200_fixed\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map-lens
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages in 77.3 s
```

Tool revision: `main` at `c72af3f`; `ec44286`, the base of this change, has no change
under `tools/research/` or `src/` since then.

The use check (3.2) is a scratch script, not added to the repository. For every
`mmio_ref` row of a page it finds each `ldr rX, [pc, #imm]` in the function whose
literal equals the value, then walks forward linearly from it for up to 80
instructions with a set of tainted registers: a register copied or combined from a
tainted one becomes tainted, a tainted register that is overwritten is dropped, and
the walk stops at a branch, `pop` or `bx`. A load site counts as **memory-base** if a
tainted register appears as the base of any memory operand, or, at a direct `bl`/`blx`
with a tainted `r0..r3`, if that register is a memory base within the callee's first
`0x100` bytes. Otherwise it counts as **never-a-base**.

## 3. Findings

### 3.1 The index rule

`avcam_image.scan_image` (`tools/research/avcam_image.py` lines 458-462) records every
literal-pool value in `0xF0000000..0xFFFFFFFF` as an MMIO reference, and the page
denominator keeps pages `<= 0xFCFFFFFF`. A 32-bit constant in that range is therefore
counted as an MMIO page whether or not it is ever used as an address.

### 3.2 The check on known pages

| Page | Functions | Load sites | memory-base | never-a-base |
| --- | ---: | ---: | ---: | ---: |
| `0xF2405000` (SIO, E0526) | 12 | 53 | 15 | 38 |
| `0xF0102000` (work DMA, E0640) | 7 | 25 | 14 | 11 |
| `0xF2932000` | 6 | 36 | 35 | 1 |
| **`0xF0000000`** | **76** | **203** | **0** | **203** |

On the three control pages the check finds direct accesses such as `ldr r1, [r2, r0]`
at `0x63a5b7b2` and `str r1, [r2, #8]` at `0x63a5b9a0`, and accesses inside the
helpers `0x635dc708` (`str r1, [r0]`, E0640), `0x63c01d50` (`ldr r0, [r0]`),
`0x63d87804` and `0x63d877ec`. On `0xF0000000` no load site reaches a memory base.

### 3.3 What the `0xF0000000` values are

The page's 16 distinct values are `0xF0000001..0xF000000F` (except `5..8`, `0xB`,
`0xE`), `0xF0000020`, `0xF0000030`, `0xF0000040`, `0xF0000050`, `0xF0000404`,
`0xF0000F01` and `0xF0000F04`; `0xF0000001` (27 rows) and `0xF0000404` (23 rows)
dominate. Examples of their use:

- `0x635df6b4` builds a `0x40`-byte message on the stack: `+0x04 = 3`,
  `+0x08 = 0x80000001`, `+0x0C = 0xF0000001`; on the `[r4 + 0x24] != 0` path it
  overwrites `+0x0C` with `0xF0000002` and passes the message to `0x635df338`. Across the page, `0xF0000002`, `0xF0000003` and
  `0xF0000004` are stored as data at 25, 13 and 13 of their sites.
- In the `[PNL]` panel driver (`0x63a956f8..0x63a9bd44`, 23 functions), `0xF0000404`
  is passed in `r0` to `0x63d89086` (with `0x62, 0, 0xFF`) and to `0x63a95608` (with
  `0x80, 1, 0x51`). `0x63d89086` splits `r0` into four bytes and stores them at
  `+0x0C..+0x0F` of a packet it builds; `0x63a95608` overwrites `r0` without reading it.
- Other sites return the value in `r0` (18) or compare it (3, e.g. `0xF000000F` at
  `0x636415d4`).

The values are message codes and packet words. Page `0xF0000000` is not an MMIO page
of this image.

### 3.4 Wider pass over shard 1A (lead, not a finding)

The same check over all 121 MMIO pages of shard 1A:

- **36 pages** have at least one memory-base use, including `0xF2801000` (18),
  `0xF2802000` (12), `0xF2900000` (21), `0xF292A000` (24), `0xF2932000` (35),
  `0xF2A01000` (24), `0xF2A11000` (27), `0xF2A12000` (21), `0xF2A21000` (17) and
  `0xF2A22000` (16).
- **85 pages** have none. This is not evidence that they are not MMIO: two of them are
  already `LOCATED` from earlier evidence (`0xF2402000`, watchdog; `0xF2407000`, ADC
  unit 1), so the linear check misses at least some real accesses (for example a base
  address stored to a table and loaded later). 41 of the 85 contain an odd value, which
  is more consistent with constants or misdecoded literals than with word registers.

No page other than `0xF0000000` is reclassified here.

### 3.5 `[SYS]` and `[SYSTEM]` console table (20 commands)

The 18 `[SYS]` and 2 `[SYSTEM]` strings have no `string_ref` rows; each is the long
name of a 12-byte `{short name, long name, handler}` entry:

| Entry | Short | Long name | Handler |
| --- | --- | --- | --- |
| `0x6450d5fc` | `gmem` | `GetMemMgrComm` | `0x6360b56c` |
| `0x6450d608` | `gtime` | `GetExecTime` | `0x63c0cbac` |
| `0x6450d614` | `ctime` | `ClearExecTime` | `0x6360b550` |
| `0x6450d620` | `gcnt` | `GetExecCount` | `0x63c0cb9e` |
| `0x6450d62c` | `gpinfo` | `GetPinConnetInfo` | `0x63c0cb90` |
| `0x6450d638` | `rpinc` | `RequestPinConnet` | `0x6360de60` |
| `0x6450d644` | `rpindc` | `RequestPinDisConnet` | `0x6360df20` |
| `0x6450d650` | `eboot` | `BootExit` | `0x6360b4c0` |
| `0x6450d704` | `getqv` | `GetMsgqV` | `0x6360b13c` |
| `0x6450d710` | `getq` | `GetMsgq` | `0x6360e170` |
| `0x6450d71c` | `countq` | `CountMsgq` | `0x6360b398` |
| `0x6450d728` | `clearq` | `ClearMsgq` | `0x6360b37c` |
| `0x6450d734` | `clearCompq` | `ClearAllMsgq` | `0x6360b360` |
| `0x6450d758` | `sapinv` | `SendAudioPin` | `0x6360e268` |
| `0x6450d860` | `sypin` | `SetYcPinV` | `0x6360c020` |
| `0x6450d8c0` | `gapinv` | `GetPinV` | `0x6360b0cc` |
| `0x6450d8cc` | `lpcmbuf` | `lpcmBuffer` | `0x6360b1e4` |
| `0x6450d8e4` | `cframe` | `ChkframeEdge` | `0x6360b15c` |
| `0x6450dadc` | `getime` | `[SYSTEM]GetExecTime` | `0x6360b050` |
| `0x6450dae8` | `cetime` | `[SYSTEM]ClearExecTime` | `0x6360b02c` |

The table has further entries between `0x6450d65c` and `0x6450d700` and after
`0x6450d8f0` whose long names do not carry `[SYS]`; they were not listed. Six
handlers sit 2 bytes before the index's function start (`0x6360b56c`, `0x6360b550`,
`0x6360b13c`, `0x6360b37c`, `0x6360b360`, `0x6360b02c` and their `+2` starts).

### 3.6 `DBG` and `CTRLCORE`

- `DBG` (19 strings): every string is `[GENLOCK][DBG]...`, the GENLOCK console of
  E1825; its 9 functions are counted there (shard 9R, PR #231), not again here.
- `CTRLCORE` (14 strings): 13 strings are `[CDIAG][CTRLCORE]` in the `JpegDiag`
  `CdCtrlCore` functions of E0764 (`0x639ffd68..`); one is
  `[ERR][MCSENS][CTRLCORE]p_prm is NULL` at `0x63ea4a29`, referenced from `0x63639f74`
  and `0x63639fb4`. No function counts change for this tag.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 1A | page `0xF0000000` | stays `UNMAPPED`; notes: message/packet constants, not MMIO |
| 1A | tags `SYS`, `SYSTEM` | `UNMAPPED` -> `LOCATED` (3.5) |
| 1A | tags `DBG`, `CTRLCORE` | `UNMAPPED` -> `LOCATED` (3.6) |
| 9R | 18 handlers of 3.5 (all but `0x6360e268` and `0x6360c020`) | `UNMAPPED` -> `LOCATED` |

Function ownership was taken from `avcam_shards._own_domains` and `_propagate`: 18
handlers are in 9R; `0x6360e268` (`sapinv`) and `0x6360c020` (`sypin`) are owned by 1B
and are named here but not counted, to leave shard 1B's counts to its active
contributors. Before promoting, `git grep` on `ec44286` found none of the handler or
table addresses in any evidence record, shard or `docs/avcam-map/*.jsonl`.
`SYS_SENSER_CA_PUTS` (1 string, data pointer only) stays `UNMAPPED`.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: the index rule, every load-site count, the stores, arguments and byte
  splits above, and the console table entries.
- Inferred: that the `0xF0000000` values are message and packet codes (from how they
  are stored and passed; their individual meanings are not named).
- Limits of the check: it is linear and intraprocedural apart from one level of direct
  callees; it does not follow values through memory, tables, indirect calls or more
  than one call level. A **memory-base** result is positive evidence; a
  **never-a-base** result alone is not. `0xF0000000` is reclassified only because its
  uses are also positively data (3.3).
- Not established: whether the page denominator should drop `0xF0000000` (and any
  other constant-only page). That changes `denominators.json` for every contributor and
  is left to the maintainers; this record keeps the item and its count.

## 7. Next boundary

Decide whether `avcam_image` should exclude constant-only values from the MMIO page
set; decode the 36 confirmed 1A pages (clock/reset `0xF28xx`, `0xF29xx`, and the
`0xF2Axx` clock/reset group, see E1835); decode the `[SYS]` handlers, starting with `eboot` (`0x6360b4c0`) and the
message-queue commands.

## Correction

Corrected after merge: section 3.5 first said "Seven handlers"; the list and the index
have six (`0x6360b56c`, `0x6360b550`, `0x6360b13c`, `0x6360b37c`, `0x6360b360`,
`0x6360b02c`, each 2 bytes before its index start). Section 7 first called the `0xF2Axx`
pages timers; E1835 shows they are the clock/reset group. No shard count depended on
either statement.
