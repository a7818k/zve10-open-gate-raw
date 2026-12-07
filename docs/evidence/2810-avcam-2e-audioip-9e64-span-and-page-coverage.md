# E2810 - `av-cam.bin` shard 2E: the AudioIp `0x639e9e64` span and a full literal scan of the AudioIp pages

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:**
  - The index function `0x639e9e64` (1528 bytes), the last unread 2E function on the
    AudioIp pages, is read in full. Its span holds 49 functions. The first is the
    `[AIP][SYSND] UPDATE_SP` command check; the rest are register setters and getters on
    pages `0xF3420000`, `0xF3421000`, `0xF3422000` and `0xF3423000`.
  - A scan of the whole image for literal words in `0xF3420000..0xF3423FFF` shows that
    every PC-relative load of such a word lies in a function read by E2075, E2030, E1980
    or this record.
  - Shard 2E: pages `0xF3420000`, `0xF3421000` and `0xF3423000` `LOCATED` ->
    `DECOMPILED`; 1 function `UNMAPPED` -> `DECOMPILED` (unmapped 33 -> 32).
- **Related:** E1980, E2030, E2075 (the other AudioIp spans), E0700 and E0529 (QEMU
  AudioIp model and boot trace), E1840 (load-site false positives).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. Register addresses are given in full. "RMW" means the setter
reads the register, inserts its argument into the named bits with `bfi`, and writes the
word back (through a stack copy).

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The span was split into functions as in E2075 (decode to a return with no later
branch target, skip the literal pool the function loads, continue). 37 of the 49
functions have an index caller that branches to their first instruction. The literal
scan in 3.4 read every 4-byte-aligned word of the image. For each word in the range, it
then searched for a Thumb or ARM PC-relative `ldr` that loads that address.

## 3. Findings

### 3.1 `0x639e9e64`: `[AIP][SYSND] UPDATE_SP`

`0x639e9e64(cmd, arg)` prints `[AIP][SYSND] UPDATE_SP start: %d, preStart: %d,  stop: %d`
(`0x63f56050`, via `0x63c154f4`) with `cmd[0x14]`, `cmd[0x10]` and `cmd[0x18]`.

- If `start == 1`, `preStart == 2` and `stop == 0`, it calls `0x63d639cc(*arg)` and
  returns 0.
- Otherwise it returns `0x1004`.

`0x63d639cc` was not read. The function has no index caller.

### 3.2 Setters and getters

| Function(s) | Register and operation |
| --- | --- |
| `0x639e9ea4`, `0x639e9ec0`, `0x639e9edc` | `0xF3423C0C`, `0xF3423C20`, `0xF3423C14` bit 0, RMW |
| `0x639e9ef8` | `0xF3422C00` bit 4, RMW |
| `0x639e9f14`, `0x639e9f30` | `0xF3423900` bit 0 / bit 8, RMW |
| `0x639e9f4c`, `0x639e9f68`, `0x639e9f84`, `0x639e9fd0` | `0xF3423904` bit 0 / 4 / 20 / 24, RMW |
| `0x639e9fa0` | `0xF3423904` bits 12..14, RMW; then copies `0xF3423400` to the global `0x64389a98` |
| `0x639e9fec` | `0xF3423908` bit 0, RMW; then copies `0xF3423908` to `0x64389a98` |
| `0x639ea014` | returns `0xF3423908` bit 0 |
| `0x639ea02c..0x639ea1d0` (16 functions) | `0xF3423800, 3804, ..., 383C` bits 0..13, RMW (one register each, stride 4) |
| `0x639ea1ec`, `0x639ea204`, `0x639ea21c`, `0x639ea234` | `0xF3421C00`, `0xF3421C04`, `0xF3421C0C`, `0xF3421C18` = argument (the old value is read and discarded) |
| `0x639ea24c`, `0x639ea274` | `0xF3421C2C`, `0xF3421C08` bit 0, RMW; then copies the register to `0x64389a98` |
| `0x639ea29c` | `0xF3421C30` bits 0..7 = low byte of argument, RMW |
| `0x639ea2bc`, `0x639ea2d8` | `0xF3421C60` bit 0 / bit 16, RMW (`0x639ea2d8` also copies it to `0x64389a98`) |
| `0x639ea300(rec)` | `0xF3423400`: 11 fields from the 11 words of `rec`, at bits 0, 1, 2, 3..4, 5..6, 7..9, 10, 11..12, 13, 14, 15; then copies the register to `0x64389a98` |
| `0x639ea390` | `0xF3420C00` bit 0, RMW |
| `0x639ea3ac` | `0xF3420C50` bits 0..3, RMW |
| `0x639ea3c8` | `0xF3422C08` bit 0, RMW |
| `0x639ea3e4` | returns `0xF3421C14` |
| `0x639ea3f8`, `0x639ea410` | return `0xF3421C1C & 3`, `0xF3421C34 & 7` |
| `0x639ea428(rec)` | fills an 11-word default record for `0x639ea300`: `{1, 0, 0, *0x6455453c, 3, *0x64554540, 0, 1, 0, 1, 1}` |

The index callers are in the API layer `0x63d639e8..0x63d63b56`. For example,
`0x63d639e8` calls the six `0xF3423900/0xF3423904` setters in sequence, and
`0x63d63a48` calls the 16 `0xF3423800..` setters. `0x639ea428` is called from
`0x639ea45c`, the function after this span.

Here `0xF3420C50` is written as a 4-bit field (`0x639ea3ac`). E2075 lists a direct
writer of the same register, `0x639e5d00`, which the init sequence calls with 6.

### 3.3 Two `0xF3422000` writers the index does not list

The index's `mmio_ref` table lists seven `0xF34xxxxx` values for `0x639e9e64`, none of
them on page `0xF3422000`. The span does write that page, through `0x639e9ef8`
(`0xF3422C00` bit 4) and `0x639ea3c8` (`0xF3422C08` bit 0). The `mmio_ref` table
therefore under-reports this span. 3.4 checks the pages without relying on it.

### 3.4 Literal scan of `0xF3420000..0xF3423FFF`

Every 4-byte-aligned word of the image in that range, and the code that loads it:

| Page | Words | PC-relative loads, by function (a word can have several) | Words not loaded |
| --- | ---: | --- | ---: |
| `0xF3420000` | 30 | `0x639e442a` (9), `0x639e5982` (19), `0x639e9e64` (2) | 0 |
| `0xF3421000` | 13 | `0x639e9e64` (12) | 1 |
| `0xF3422000` | 135 | `0x639e442a` (13), `0x639e488e` (18), `0x639e4d7e` (5), `0x639e4e44` (45), `0x639e54ce` (5), `0x639e5982` (13), `0x639e9e64` (2) | 41 |
| `0xF3423000` | 49 | `0x639e442a` (16), `0x639e9e64` (30) | 5 |

One apparent load inside `0x639e40b8` (at `0x639e41f8`) is a decode artifact. It falls
in the middle of the 4-byte `vcvt.f32.s32` at `0x639e41f6`, and the literal it would
load (`0xF3423C10` at `0x639e450c`) is the one loaded by the setter `0x639e4504`.

The 47 words that no instruction loads were checked:

- 28 are E2030's register-pointer tables: `0x63e2b418..0x63e2b440`, `0x63e2b450..0x63e2b46c`
  and `0x63e2b570..0x63e2b590`. Code reads them as data.
- The other 19 lie inside function code, at `0x635ca81c`, `0x635ca83c`,
  `0x6376d200..0x6376d310` and `0x63a34bf0..0x63a360a4`. None is loaded by any Thumb
  or ARM PC-relative `ldr` within ±4 KiB. Four of them (`0x635ca81c`, `0x6376d200`,
  `0x63a35dec`, `0x63a35e6c`) were decoded in context. In each, the low halfword is the
  end of the preceding instruction and the high halfword `0xf342` begins a Thumb `bl`
  (for example `adds r0, #4` then `bl` at `0x6376d200`), the kind of false positive
  E1840 describes. The other 15 were not decoded one by one.

So every function that loads an address on these four pages has now been read.
Registers reached only through computed addresses (for example
`0xF3421000 + ch*0x400` in E2075's `0x639e466c`) are not covered by this scan.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2E | `0x639e9e64` | `UNMAPPED` -> `DECOMPILED` (index span read in full) |
| 2E | pages `0xF3420000`, `0xF3421000`, `0xF3423000` | `LOCATED` -> `DECOMPILED` (all loaders read, 3.4) |
| 2E | page `0xF3422000` | stays `DECOMPILED`; note adds the two writers of 3.3 and the scan |
| 2E | function counts | unmapped 33 -> 32, decompiled 14 -> 15 |

Before promoting, `git grep` over the whole tree at the base commit found `0x639e9e64`
in the S2E shard (as a listed function address), in E1980 and in E2075 (both as not
read). No evidence record describes the function.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every register address, bit field, string, comparison, call and literal
  scan result above.
- Inferred: that the 19 in-code words are instruction bytes and not data (four decoded
  in context; for all 19, no loader exists).
- Not established:
  - what the AudioIp sub-blocks and fields do.
  - what `0x63d639cc` does for `UPDATE_SP`.
  - the meaning of the global `0x64389a98`, which several setters update with the
    register they just wrote.
  - accesses through computed addresses.

## 7. Next boundary

Read the API layer `0x63d639e8..0x63d63b56`, and the callers of the `0x63d62xxx`
API from E2075, to name the AudioIp sub-blocks. Then trace the caller of `0x639e8b78`
(E2075) for the coefficient table.
