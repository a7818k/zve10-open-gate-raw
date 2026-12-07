# E1825 - `av-cam.bin` shard 2B tags: the `GENLOCK` console interface and the `[MC][SENS]` Senser packet

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the three `UNMAPPED` multi-string tags of shard 2B are located.
  `GENLOCK` is a debug-console command family that sends coded messages to OSAL ID
  `0x02330662`; `SENS` and `SENSER` are the `[MC]` Senser service-packet handler from
  `resource_senser.cpp`, not the IMX284 image sensor. Shard 2B: tags `GENLOCK`, `SENS`,
  `SENSER` `UNMAPPED` -> `LOCATED`. Shard 9R: 6 functions `UNMAPPED` -> `DECOMPILED`,
  13 `UNMAPPED` -> `LOCATED`. `idt_SetAF_sync` stays `UNMAPPED`.
- **Related:** E0578, E0599 and E0754 already record the 19 IMX284 readout modes; this
  record does not touch them.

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
under `tools/research/` or `src/` since then. Attribution used the index tables
`string_tag`, `string`, `string_ref`, `string_pointer`, `function` and `call_edge`,
Capstone disassembly, and a scripted pass over the eight message-sending console
handlers that records each one's strings, call sequence, the constant stored at
`[sp, #0xf8]` and the argument stores into that request.

## 3. Findings

### 3.1 `GENLOCK` (30 strings): console command table

Strings `0x63ea3748..0x63ea3b81`. Only five have a `string_ref` row; the eleven
`[GENLOCK]<Name>` strings are reached through a table at `0x6450e464..0x6450e550` whose
entries are `{short name, long name, handler}`, optionally followed by argument
descriptors `{0x63ed8aa6, help text, 0}`. The class name string `15GenlockExecutor`
follows the table at `0x6450e564`.

| Short name | Long name | Handler | Arguments (help text) |
| --- | --- | --- | --- |
| `ginit` | `SetInitialize` | `0x63634d0c` | |
| `gena` | `SetGenlockEnable` | `0x63634ca0` | `Select` |
| `gvset` | `SetVideoFormat` | `0x63634c24` | `Frequency`, `Resolution` |
| `ghp` | `SetVideoHorizontal` | `0x63634bb8` | `H_phase` |
| `gfinal` | `SetFinalize` | `0x63634b70` | |
| `gclk` | `ClkCtrlStart` | `0x63634b00` | `Frequency` |
| `gcb` | `CallbackRegister` | `0x63634a90` | `CallbackType` |
| `gsts` | `SetStatus` | `0x63634a24` | `Select` |
| `gsstart` | `SetSyncStart` | `0x63634968` | |
| `gsend` | `SetSyncEnd` | `0x63634928` | `Result` |
| `gclkf` | `CLK_FORMAT` | `0x63634860` | `0:60 1:50 2:24` |

Handlers (table entries carry the Thumb bit). Four of them start 2 bytes before the
index's function start: `0x63634d0c`/`0x63634d0e`, `0x63634b70`/`0x63634b72`,
`0x63634968`/`0x6363496a`, `0x636349bc`/`0x636349be`.

### 3.2 `GENLOCK` message interface

Eight handlers log their `[GENLOCK][DBG]genlock_debug_*` name, parse up to two decimal
arguments with `0x63ab662c` (only when `argc > 1`), build a request on the stack at
`sp + 0xf8` and call the sender `0x636349bc(0x02330662, w0, w1, w2)`, where `w0..w2`
are the request's first three words and the remaining `0xf4` bytes are copied from
`sp + 0x104`. On a non-zero return they log `[GENLOCK][DBG]Err : %x` and return -1.

| Code (word 0) | Handler | Word 1 (`+4`) | Word 2 (`+8`) |
| ---: | --- | --- | --- |
| 0 | `gclk` | | Frequency |
| 1 | `ginit` | | |
| 2 | `gena` | Select | |
| 3 | `gvset` | Frequency | Resolution |
| 4 | `ghp` | H_phase | |
| 5 | `gcb` | CallbackType | |
| 8 | `gfinal` | | |
| 9 | `gsts` | Select | |

The sender `0x636349bc` allocates a `0x100`-byte message with `0x635dd4ac(&msg, 0x100,
1)`, copies `0x100` bytes into it (the three register words `w0..w2`, spilled next to
the caller's stacked `0xf4` bytes), calls `0x63634984` on it (which stores `0x02330662`
in the word before `msg`) and sends it with `0x635dd3e8(dest, msg)`. If the
allocation fails it logs and returns 3; if the send fails it releases the message with
`0x635dd4c8`, logs and returns 3; otherwise it returns 0.

`gsstart` and `gsend` do not send a message: they call `0x63634d84` and then the
methods `0x63635068` (`gsstart`) or `0x63635098(obj, result)` (`gsend`) directly. `gcb`
logs the string `genlock_debug_clkctrl_start`, the same as `gclk`. `gclkf` takes a
different path (`0x63a92a6c`, `0x63a93674`, `0x63a92bfc`, `0x63a92bb8`, `0x63d872ee`,
`0x63a93934`) that was not followed.

### 3.3 `SENS` (34 strings) and `SENSER` (2 strings): Senser service packets

All strings are prefixed `[MC][SENS]` or `[MC][SENSER]`. The not-supported path of
`0x639df414` loads the source file name `resource_senser.cpp`. The six `SENS`
functions are `0x639df414` (dispatch and packet dump), `0x639df0d8`, `0x639df204`,
`0x639def54` (`regist_cb`), `0x639defc8` (allocation error) and `0x639df018` (free
error); the `SENSER` function is `0x639def98` (unregister error).

`0x639df414` prints the request header at `obj + 0x270` field by field:

| Offset | Size | Field |
| --- | --- | --- |
| `+0x00` | u8 | Mode |
| `+0x01` | u8 | ResponseCode |
| `+0x02` | u16 | StepNumber |
| `+0x04` | u32 | BodySize |
| `+0x08` | u16 | FunctionCode |
| `+0x0C` | u8 | TransType |
| `+0x0E` | u16 | Handle |
| `+0x10` | u32 | Address |
| `+0x14` | u32 | DataSize |
| `+0x18` | u16 | Block |
| `+0x1A` | u16 | CommandCode |
| `+0x1C..+0x1F` | u8 x 4 | Data[0..3] |

It then dispatches on `CommandCode`: `0x10` calls `0x639df0d8(obj, obj + 0x270,
obj + 0x3b0)` (strings `EXEC_ECHO_BACK`), `0x20` calls `0x639df204` with the same
arguments (strings `GET_HW_LOG`, `get hw log from enc`), and any other value logs
`not supported command`. `obj + 0x3b0` is therefore the response buffer.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 2B | tag `GENLOCK` | `UNMAPPED` -> `LOCATED` |
| 2B | tags `SENS`, `SENSER` | `UNMAPPED` -> `LOCATED`; notes say Senser service protocol, not the image sensor |
| 9R | `0x63634ca0`, `0x63634d0e`, `0x63634b72`, `0x63634928`, `0x6363496a`, `0x636349be` | `UNMAPPED` -> `DECOMPILED` (`gena`, `ginit`, `gfinal`, `gsend`, `gsstart` and the sender, read in full) |
| 9R | `0x63634c24`, `0x63634bb8`, `0x63634b00`, `0x63634a90`, `0x63634a24`, `0x63634860` | `UNMAPPED` -> `LOCATED` (`gvset`, `ghp`, `gclk`, `gcb`, `gsts` characterised by the scripted pass, `gclkf` partly) |
| 9R | `0x639df414`, `0x639df0d8`, `0x639df204`, `0x639def54`, `0x639defc8`, `0x639df018`, `0x639def98` | `UNMAPPED` -> `LOCATED` |

Function ownership was taken from `avcam_shards._own_domains` and `_propagate`: all
nineteen are in 9R. Before promoting, `git grep` on `ec44286` found none of these
addresses, nor `0x02330662`, in any evidence record or shard.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every address, string, table entry, constant, offset and branch above.
- Inferred: that `0x02330662` is the OSAL ID of the genlock task (it is the destination
  argument of the send call); that `0x635dd4ac`/`0x635dd3e8`/`0x635dd4c8` are the
  `osal_valloc_msg`/`osal_snd_msg`/release calls (from the adjacent
  `[GENLOCK][DBG]osal_valloc_msg Error` and `osal_snd_msg Error` strings); that `SENS`
  is the same Senser protocol the a6400A acquisition work uses (from
  `resource_senser.cpp` and the field names; the packet layout was not compared with
  those records).
- Not established: the receiver of `0x02330662` messages and what each code does to
  the hardware; whether codes 6 and 7 are used; whether genlock relates to the sensor
  readout or only to video output timing. The `GENLOCK`, `SENS` and `SENSER` tags are
  assigned to 2B by name; by content `SENS`/`SENSER` belong with a service or
  diagnostic area. They are not moved here (shard rule 3).

## 7. Next boundary

Find the `GenlockExecutor` message receiver for OSAL ID `0x02330662` and decode codes
0..9; follow `gclkf`; decode `EXEC_ECHO_BACK` and `GET_HW_LOG` (`0x639df0d8`,
`0x639df204`) and compare the packet header with the a6400A Senser records.
