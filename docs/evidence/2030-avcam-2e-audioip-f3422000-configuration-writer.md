# E2030 - `av-cam.bin` shard 2E: the AudioIp `0xF3422000` configuration writer `0x639e4e44`

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the two index functions `0x639e4e44` (1674 bytes) and `0x639e54ce`
  (404 bytes) are read in full, including the small functions packed into their index
  spans. `0x639e4e44` is the research map's measured entry point. It builds a 9-word
  configuration record and writes about 150 registers of AudioIp page `0xF3422000` from
  that record and from a byte block behind the pointer at `0x64389320`. The table below
  gives every register it writes and the source of each value. Shard 2E: 2 functions
  `UNMAPPED` -> `DECOMPILED` (unmapped 38 -> 36). Page `0xF3422000` stays `LOCATED`,
  because three other writers (`0x639e488e`, `0x639e5982`, `0x639e442a`) are not read.
- **Related:** E1980 (page `0xF3428000`, and `0x639e4d78`, which calls `0x639e4e44`),
  E0700 and E0529 (QEMU AudioIp model and boot trace).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. Register offsets such as `+0x060` are relative to `0xF3422000`.
In the tables below:

- `cfg[k]` is word `k` of the record at `0x6438932c`.
- `adj[n]` is byte `n` of the block whose address is stored at `0x64389320`. `s16`/`u16`
  mark halfword reads.
- `F` is the word at `0x64389324`. Its meaning is not established.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

Both index spans were disassembled with Capstone. Where a literal pool interrupts the
linear decode, decoding was restarted at the next instruction, and each restart point
is named below. Tables were read from the image as words, halfwords and bytes.

## 3. Findings

### 3.1 Entry and record build

`0x639e4e44(arg)` has four index callers: `0x639e4d7e` (site `0x639e4d88`, the mode-0
path of E1980 3.7), `0x639e78bc`, `0x639e8008` and `0x63d630d8`. Its first loop
(`0x639e4e5a..0x639e4eca`) builds `cfg[0..8]` from the nine argument words, using a
descriptor table at `0x63e2b340`: 9 entries of 6 words (mask, shift, `adj` word offset,
`adj` byte offset, field count, mode). For mode 0 every field comes from the argument
word. Otherwise each field is taken from either the argument word or `adj`, chosen per
field by the bits of an `adj`-derived selector. The descriptors are:

| k | mask | shift | adj word | adj byte | count | mode |
| ---: | --- | ---: | --- | --- | ---: | ---: |
| 0 | `0xff` | 8 | `0x54` | `0x44` | 4 | 1 |
| 1 | `0x1` | 1 | `0x58` | `0x45` | 30 | 2 |
| 2 | `0xff` | 8 | `0x5c` | `0x49` | 4 | 2 |
| 3..6 | `0xff` | 8 | `0x60`..`0x6c` | `0x49` | 4 | 0 |
| 7 | `0xf` | 4 | `0x70` | `0x4c` | 8 | 1 |
| 8 | `0x1` | 1 | `0x74` | `0x4d` | 32 | 2 |

### 3.2 Registers written by `0x639e4e44`

| Register | Value |
| --- | --- |
| `+0x060`, `+0x064`, `+0x068`, `+0x06c` | bytes 0..3 of `cfg[0]` |
| `+0x070`, `+0x074`, `+0x078` | `cfg[1]` bits 2, 1, 0 |
| `+0x094` | NOT `cfg[1]` bit 3 |
| `+0x098`, `+0x09c` | `0x80`, `0` (only when `cfg[1]` bit 0 is set) |
| `+0x100` and the 8 groups at `+0x104`, `+0x114`, `+0x124`, `+0x134`, `+0x144`, `+0x160`, `+0x17c`, `+0x198` (pointer list `0x63e2b450`) | `+0x100` is read once and rewritten after a loop over 8 descriptors at `0x63e2b470` (8 words each: bit mask `0xf << 4k` for groups 0..3 and `1 << (16 + k')` for groups 4..7, its inverse, a flag, a count of 4 or 7, then `adj` offsets `0x8c, 0x90, 0x94, 0x98` or `0x9c, 0xa4`). A group with the flag set is skipped when `F != 0`. If `cfg[1]` bit `4 + k` is set, or nibble `k` of `cfg[7]` is 0, the group's mask bits are set. Otherwise they are cleared, and `count` bytes `adj[off_n + i]` (with `n` that nibble) are written to the group's consecutive registers |
| `+0x1c4`, `+0x1c8`, `+0x1cc`, `+0x1d0` | per nibble `n = (cfg[1] >> (12 + 4i)) & 0xf`: `0x300` if `n == 1`, else `((b & 0x1f) | 0x20 | (b & 0xe0) << 1) << 3` with `b = adj[0xaa + n]`; not written if `n == 0` |
| `+0x1c0` | bit `i` set for each nonzero nibble above |
| bank A (9 registers, list `0x63e2b570`): `+0x1d4`, `+0x224`, `+0x1f4`, `+0x1f8`, `+0x1fc`, `+0x200`, `+0x20c`, `+0x210`, `+0x21c` | `±(adj[a + i] << s)`, `a` = halfword `0x63e68798[(cfg[8] >> 4) & 3]` (176, 185, 194, 203); (sign, shift) pairs at `0x63f55637`: `-<<19, +<<0, -<<19, +<<0, -<<19, +<<0, -<<20, +<<0, +<<20`. Only when `F == 0` |
| `+0x220` | 0 (with bank A) |
| bank B (11 registers, list `0x63e2b418`): `+0x1d8..+0x1f0`, `+0x204`, `+0x208`, `+0x214`, `+0x218` | `adj[b + i] << s`, `b` = halfword `0x63e68860[cfg[8] & 1]` (212, 224); shifts at `0x63f55600`: 16, 9, 3, 0, 0, 14, 11, 6, 3, 3, 3; all positive |
| `+0x240` | `cfg[1]` bit 29 |
| `+0x248` | 0 if `cfg[8]` bit 12, else `adj[0xed]` |
| `+0x258`, `+0x264`, `+0x270` | 0 if `cfg[8]` bit 8, else `adj[0xf9]`, `adj[0xfa]`, `adj[0xfb]` |
| `+0x250`, `+0x25c`, `+0x268` | `adj[c]`, `adj[c+1]`, `adj[c+2]`, `c` = halfword `0x63e6889c[cfg[8] bit 8]` (240, 243) |
| `+0x27c` | `0x639e4c28(0x17c + n, 0xfc + n)`, `n = (cfg[8] >> 19) & 6` (3.4) |
| `+0x274`, `+0x278`, `+0x280` | `adj[j+0x104]`, `adj[j+0x105]`, `s16 adj[j+0x106]`, `j` = halfword `0x63e688d0[cfg[8] bit 16]` (0, 14) |
| `+0x284`, `+0x288`, `+0x28c`, `+0x290` | `u16 adj[j+0x108]`, `[j+0x10a]`, `[j+0x10c]`, `[j+0x10e]` |
| `+0x294` | `s16 adj[j+0x110]` |
| `+0x298`, `+0x29c` | `adj[0x120]`, `adj[0x121] & 1` |
| `+0x2a0` | `(adj[0x121] >> 1) & 1` if `cfg[1]` bit 0, else 0 |
| `+0x2c0` | `cfg[1]` bit 28 |
| `+0x2c4`, `+0x2c8`, `+0x2cc`, `+0x2d0`, `+0x2d4`, `+0x2d8` | `0x80`, `0x80`, `0x80`, 0, 0, 0 via `0x639e47fc` (only when `F == 0`) |
| `+0x2dc..+0x338` (24 registers) | from a halfword list chosen by `cfg[8]` bits 24..26 (pointer table `0x64554214`, entries 0..5 set, 6..7 null): a value up to `0xff` is written as is, a larger one as `adj[value]` |
| `+0x360..+0x36c`, `+0x370..`, `+0x380..`, `+0x390..`, `+0x3a0..+0x3ac` | bytes 0..3 of `cfg[2]`, `cfg[3]`, `cfg[4]`, `cfg[5]`, `cfg[6]` |
| `+0x1d8`, `+0x1dc`, `+0x1e8`, `+0x204`, `+0x208`, `+0x214`, `+0x218` | rewritten to 0 if `+0x060..+0x06c` all read back as 8 |
| `+0x000`, `+0x004` | 0, then `0x83` |
| `+0x008`, `+0x00c` | `0x639e478c` applied to `+0x374` and `+0x38c` (3.4) |
| `+0x018` | `adj[0x188]` |
| `+0x010`, `+0x014` | if `cfg[8]` bit 28: `+0x010` in 0..3 from `adj[0x188]` and `+0x060`, `+0x014` = 0 (`adj[0x188] <= 1`), 3 (`== 2`) or `0x83`; else `+0x010 = 3`, `+0x014 = 0` |

Between the coefficient writes and `+0x000`, it also sets the global `0x64389328` (to 1,
or to 0 when `adj[0x40] == 0` and `(cfg[8] & 0x30) <= 0x10`). If `F` is set and that
global changed, it calls `0x639e4d78` (E1980 3.7).

### 3.3 Small functions in the same index spans

| Function | Behaviour | Index caller |
| --- | --- | --- |
| `0x639e5484` | `*(0x64389358) = *arg & 0x3ff0`; if `F`, tail-call `0x639e4888` | `0x63d6307a` |
| `0x639e54ac` | `+0x33c = *arg` | `0x63d6304c` |
| `0x639e54b8` | `+0x098 = 0x80 - *arg`, `+0x09c = *arg` | `0x63d6301e` |
| `0x639e54cc` (entry 2 bytes before the index start) | unless `adj[0x51]` bit 0: `+0x020 = v * 0x01010101` style byte replication of `arg[1]` (`v | v<<8 | v<<16 | v<<24`), `+0x024 = v | v<<8`; unless bit 1: the same for `arg[0]` into `+0x028`, `+0x02c` | `0x63d62f74` |
| `0x639e552c` | `+0x020, +0x024, +0x028, +0x02c = arg[2], arg[3], arg[0], arg[1]` | `0x63d62e20` |
| `0x639e554c` | `+0x3e0 = *arg` | `0x63d62f42` |
| `0x639e5564` | stores the byte argument in a global; unless it is 2, clears two globals and, if `F == 0`, writes `+0x2cc = 0x80`, `+0x2d8 = 0` | `0x639e7a98` |
| `0x639e5558`, `0x639e55a8`, `0x639e55c0`, `0x639e5634..0x639e565a` | store or return bytes in globals only (no register access) | various |

Restart points used for decoding: `0x639e54b8`, `0x639e554c`, `0x639e5558`, `0x639e5634`.
`0x639e5614..0x639e5633` is a literal pool.

### 3.4 Helpers (not 2E-owned)

- `0x639e478c(p)` reads `*p` (here the registers `+0x374` and `+0x38c`) and returns 3
  for `0x14`, 2 for `0x0e..0x13`, 1 for `0x04..0x07` and `0x15..0x1a`, and for other
  values a result from two globals.
- `0x639e4c28(a, b)` reads `s16` values `x = adj[a]` and `y = max(adj[b], 1)` and returns
  `(y << 16) | clamp(x + y, 1, 0x7fff)`.
- `0x639e47fc` writes the six words of `+0x2c4..+0x2d8` listed above.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2E | `0x639e4e44`, `0x639e54ce` | `UNMAPPED` -> `DECOMPILED` (index spans read in full) |
| 2E | page `0xF3422000` | stays `LOCATED`; note extended with this register map |
| 2E | function counts | unmapped 38 -> 36, decompiled 9 -> 11 |

Before promoting, `git grep` on the base commit found neither function address in any
evidence record. `0x639e4e44` appears only as a generated `entry_points` value in the
S2E shard and in the research map's list of measured entry points. The helpers in 3.4
and the API callers `0x63d62e20..0x63d630d8` are described but not counted.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every register offset, value expression, table address and content, branch
  condition and call above.
- Not established:
  - what the AudioIp block at `0xF3422000` does. No string is referenced in these spans.
  - what `cfg`, `adj` and `F` stand for, and who fills `adj`.
  - whether the signed `<<19`/`<<20` values are filter coefficients. Their table
    layout suggests it, but this is not shown.
  - the exact field selection in the 8-group loop (`+0x104..+0x198`) beyond the source
    tables named.
  - the three other writers of this page (`0x639e488e`, `0x639e5982`, `0x639e442a`).
- E0529 reports IIR coefficient writes `0x18B7, 0xCA4A, ...` without register
  offsets. They are not matched to bank A or B here.

## 7. Next boundary

Read `0x639e4888` (`0x639e488e`), `0x639e5980` and `0x639e4428`. With all writers read,
the page can be graded `DECOMPILED`. Then name the block from its callers
(`0x639e78bc`, `0x639e8008`) and the API layer `0x63d62e20..0x63d630d8`.
