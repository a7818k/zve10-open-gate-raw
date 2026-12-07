# E1980 - `av-cam.bin` shard 2E: AudioIp page `0xF3428000` is the ABB `RSW` routing switch

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the original code that writes AudioIp page `0xF3428000` is read from the
  `EXEC_SET_RSW_CONFIG` handler down to every register store. The page is the register
  block of the ABB routing switch (`[ABB][RSW]` strings). It has 27 one-hot output-select
  registers at `+0x800..+0x868`, each checked against a per-output guard mask, plus
  narrow control fields at `+0x100..+0x118`, `+0x200`, `+0x300`, `+0x480`, `+0x580`,
  `+0x600..+0x614`, `+0x700..+0x708`, `+0x900` and a packed word at `+0x000`. Two
  built-in presets are decoded. Shard 2E: page `0xF3428000` `LOCATED` -> `DECOMPILED`;
  4 functions `UNMAPPED` -> `DECOMPILED` (unmapped 42 -> 38).
- **Related:** E0700 (QEMU AudioIp model; it names `0x639e93f6` accessing
  `0xF3428000..0xF3428038`), E0529 (AudioIp boot trace), the S9R `ABB` and `RSW` tag
  notes (`[ABB][RSW][ERR][SetRswConfigExecGard] Err Param` at `0x639e9150`), E1975 and
  E0784 (other 2E/2F audio records).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. All addresses are virtual addresses in the ORIL mapping. Register
offsets such as `+0x800` are relative to `0xF3428000`.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The 2E function list was taken from `avcam_shards._own_domains` and `_propagate` on that
index. Every function named below was disassembled in full with Capstone, and literal-pool
words were read from the image. The register values in 3.5 were computed from the preset
bytes in the image with the field extractions in 3.3.

## 3. Findings

### 3.1 Register access helpers and per-register stubs

`0x63d6358e` is `str r1, [r0]; bx lr` and `0x63d63592` is `ldr r0, [r0]; bx lr`. The index
function `0x639e92f8` (368 bytes) covers the end of a table search (3.6) and a run of
12-byte setter stubs. Each stub is `mov r1, r0; ldr r0, =REG; b.w 0x63d6358e`, so it
writes its argument to one register:

| Stub | Register | Stub | Register |
| --- | --- | --- | --- |
| `0x639e9334` | `+0x200` | `0x639e93a0` | `+0x600` |
| `0x639e9340` | `+0x300` | `0x639e93ac` | `+0x604` |
| `0x639e934c` | `+0x100` | `0x639e93b8` | `+0x608` |
| `0x639e9358` | `+0x104` | `0x639e93c4` | `+0x60c` |
| `0x639e9364` | `+0x108` | `0x639e93d0` | `+0x610` |
| `0x639e9370` | `+0x10c` | `0x639e93dc` | `+0x614` |
| `0x639e937c` | `+0x110` | `0x639e9420` | `+0x700` |
| `0x639e9388` | `+0x114` | `0x639e942c` | `+0x704` |
| `0x639e9394` | `+0x118` | `0x639e9438` | `+0x708` |
| `0x639e9444` | `+0x900` | `0x639e9450` | `+0x580` |
| `0x639e945c` | `+0x480` | | |

`0x639e93e8` (true start; the index lists no function there) reads `+0x000`, inserts
bytes of a 5-byte record with `bfi` (byte 0 -> bits 0..1, byte 1 -> bits 4..5,
byte 2 -> bit 8, byte 3 -> bit 9, byte 4 -> bit 12) and writes the word back.

### 3.2 The output-select bank `+0x800..+0x868`

- `0x639e94c8` writes 0 to the 27 words `+0x800 + 4*i`, `i = 0..26`.
- `0x639e9468(sel)` takes 27 bytes. For each `i`:
  - If `sel[i] == 0xFF`, it writes 0.
  - Otherwise it forms `bit = 1 << sel[i]` and tests it against the guard word
    `guard[i]` from a 27-word table at `0x63e2b5c4`.
  - A set bit is written to `+0x800 + 4*i`.
  - A clear bit makes it print `[ABB][RSW_SSW][ERR] GUARD ROUTE, OselReg %08X, guard %08X,
    osel %08X` (`0x63f5580b`, via `0x63c154f4`) with the register address and the guard
    word, write 0 and set the return flag.
  - It returns 1 if any route was refused, else 0.

So each of the 27 registers selects one source by a one-hot bit, and the guard table
lists which sources each output may take. The guard words are:

`0x04284803 0x01409002 0x00080804 0x00001008 0x00002010 0x00fb0061 0x106202c2 0x04390864
0x00421088 0x04052130 0x047b04c0 0x00420080 0x00050100 0x05690017 0x0042000a 0x08000012
0x00000844 0x00001088 0x00002110 0x10000000 0x00200020 0x04710070 0x04480010 0x00400025
0x0020003a 0x00010002 0x001d0034`

### 3.3 The API layer `0x63d635xx`

| Function | Argument fields -> stubs |
| --- | --- |
| `0x63d63512(v)` | bit 0 -> `+0x100`, bit 1 -> `+0x104`, bit 2 -> `+0x108`, bit 3 -> `+0x10c`, bits 4..5 -> `+0x110`, bits 6..7 -> `+0x114`, bits 8..9 -> `+0x118` |
| `0x63d63552(v)` | bits 0..1, 2..3, 4..5, 6..7, 8..9, 10..11 -> `+0x600`, `+0x604`, `+0x608`, `+0x60c`, `+0x610`, `+0x614` |
| `0x63d63596(v)` | bits 0..1 -> `+0x700`, bit 2 -> `+0x704`, bit 3 -> `+0x708` |
| `0x63d635c6(v)` | bit 0 of bytes 0, 1, 2, 3 -> `+0x200`, `+0x300`, `+0x480`, `+0x580` |
| `0x63d635c2` | `b.w 0x639e9444` (`+0x900` = argument) |
| `0x63d635f6`, `0x63d635fa` | `b.w 0x639e9468`, `b.w 0x639e94c8` |
| `0x63d63504` | calls `0x63d635fa` (clear all 27 selects), returns 0 |

`0x63d635b6`, `0x63d635ba` and `0x63d635be` are `b.w` veneers to `0x63d63512`,
`0x63d63596` and `0x63d63552`.

### 3.4 Applying a preset and the `EXEC_SET_RSW_CONFIG` handler

`0x639e92b4(idx)` takes the 0x30-byte record `idx` of a table at `0x645544cc` and calls,
in order: `0x63d635b6(+0x0)`, `0x63d635ba(+0x8)`, `0x63d635be(+0x4)`, `0x63d635c2(+0xc)`,
`0x63d635c6(+0x10)`, then tail-calls `0x63d635f6(&record[0x14])` (27 select bytes). It
returns the guard flag of 3.2.

`0x639e9190(ctx)` dispatches on the state word `ctx[8]` (`tbb` cases 0 and 4 ->
`0x639e91a8`, 1 -> `0x639e91b6`, 2 and 3 -> `0x639e91bc`):

- State 0 or 4: if the config `ctx[0x10]` is at most 2 it clears all selects
  (`0x63d63504`); in both cases it sets the state to 3.
- State 1: sets the state to 0.
- State 2 or 3: config 1 applies preset 0 and sets the state to 1; config 2 applies
  preset 1 and sets the state to 1; config 0 sets the state to 2; any other config
  changes nothing. If a preset call reports a refused route, it logs `[ABB][RSW][ERR]
  EXEC_SET_RSW_CONFIG config %08X, status %08X` (`0x63f557cd`). This branch then calls
  `0x63d634b0(ctx, 0)`.
- On exit, in state 0 or 2 it sends a message through `0x639eb7d0` and `0x63d65414`
  (not read).

`0x639e923c` calls the parameter check `0x639e9150` (which rejects a config value above 2
with `[ABB][RSW][ERR][SetRswConfigExecGard] Err Param` and code `0x1001`) and then
`0x639e9190`. Its index caller is `0x63d645b2`. The meaning of the states and of configs
0..2 is not established.

### 3.5 The two presets

The table at `0x645544cc` holds exactly two records; the next 0x30 bytes hold pointers,
not a third record. Applying them writes these nonzero values (all other listed
registers are written 0):

| Register | Preset 0 | Preset 1 |
| --- | --- | --- |
| `+0x108` | 0 | 1 |
| `+0x10c` | 1 | 1 |
| `+0x610`, `+0x614` | 1, 1 | 1, 1 |
| `+0x900` | 1 | 1 |
| output selects | `+0x800..+0x828`: sources 0, 1, 2, 3, 4, 5, 9, 6, 7, 8, 10 (11 outputs) | `+0x808..+0x818`: sources 11, 12, 13, 16, 17; `+0x834`, `+0x838`: 0, 1; `+0x840..+0x848`: 6, 7, 8 (10 outputs) |

Every route in both presets passes its guard word (checked for all 27 entries).

### 3.6 `+0x000` caller

`0x639e92f0` (true start; reached from `0x63d6349c`, called by `0x639eb0e8`) scans a
table of 0x254 entries of 12 bytes (through GOT offset `0x440c`) for the first word
`0x0069021d`. It adds the entry's second word (low 2 bits cleared) to its argument and
passes the result to `0x639e93e8` through the veneer `0x63d635fe`. It returns 0. The
meaning of the `0x0069021d` key and of the `+0x000` bit fields is not established.

### 3.7 `0x639e4d7e` (page `0xF3422000`)

The function is entered at `0x639e4d78`, 6 bytes (three 16-bit instructions) before the
index start. That is where its call sites branch: `0x639e5348` in `0x639e4e44` and
`0x63d630c0` in `0x63d630aa`. It stores `*arg` in a global:

- If that value is 0, it calls `0x639e4e44` and clears the global.
- Otherwise it indexes five halfword tables with it. It writes `-(b << 19)` to
  `0xF34221D4` and `0xF34221F4`, and the bytes to `0xF34221F8` and `0xF3422224`. It
  writes the result of `0x639e4c28(a, b)` to `0xF342227C`.
- It then tail-calls `0x639e4888`.

`0x639e4c28` and `0x639e4888` were not read.

### 3.8 Comparison with E0700 and E0529

E0700 names `0x639e93f6` (inside the `+0x000` packer of 3.1) as accessing
`0xF3428000..0xF3428038`. The code shows the page's registers reach `+0x900`; E0700's
model label "AudioIp DMA rings" is not supported for this page by the code read here.
E0529's list of boot writes gives offsets without a base, and its trace file is not in
the tree, so the `+0x800/+0x810 = 1` writes cannot be matched to this page from the
record alone. Separately, `0x63d638c4(sel, out)` (an unindexed function after
`0x63d638ba`) fills 16 words starting `0x3F85, 0x39F2, 0x3E99, 0x3FF9` for `sel == 0`,
the table E0529 reports from its trace.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2E | page `0xF3428000` | `LOCATED` -> `DECOMPILED` (register map from code, 3.1 to 3.5) |
| 2E | `0x639e92f8`, `0x639e9468`, `0x639e94c8`, `0x639e4d7e` | `UNMAPPED` -> `DECOMPILED` (read in full) |
| 2E | function counts | unmapped 42 -> 38, decompiled 5 -> 9 |

Before promoting, `git grep` on the base commit found none of these function addresses
in any evidence record. `0x639e92f8` and `0x639e4d7e` appear only as generated
`entry_points` in the S2E shard and in the research map's list of measured entry
points. The API functions `0x63d635xx`, the handlers
`0x639e9150`/`0x639e9190`/`0x639e923c`, `0x639e92b4` and `0x63d638c4` are described but
not counted: they are not owned by 2E.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every address, register offset, bit field, guard word, preset byte, string,
  comparison and call order above.
- Inferred: that page `0xF3428000` is the routing switch named by the `[ABB][RSW]`
  strings (the only code paths found that write it are those handlers), and that each
  select register picks one source (one-hot values checked against a mask).
- Not established: what the 27 outputs and the source numbers are; the meaning of the
  control fields, the configs 0..2 and the handler states; who sends
  `EXEC_SET_RSW_CONFIG`; whether other paths write the page (computed addresses).

## 7. Next boundary

Name the routing outputs and sources: follow the callers of `0x639e923c` and the
`[ABB]` tags in S9R, then read the other AudioIp pages (`0xF3420000..0xF3423000`) from
`0x639e4e44` and `0x639e9e64` the same way.
