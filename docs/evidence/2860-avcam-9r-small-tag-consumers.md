# E2860 - `av-cam.bin` shard 9R: every reference and consumer of 11 small `LOCATED` tags

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater (SHA-256 `90d515cf...125e`), using the E0759 SQLite
  index and Capstone 5.0.9 Thumb disassembly. No camera, USB, `/dev/mem`, SD or
  emulator operation was performed.
- **Status:**
  - 11 shard-9R tags with 1 to 7 strings each (32 strings in total) were checked with a
    whole-image census:
    - code loads, including loads that point into the middle of a string;
    - aligned 32-bit data words that point anywhere inside a string.
  - Every string has at least one reference: 29 PC-relative code loads, 3 absolute
    literal loads, and 18 debug-command table rows.
  - **Code loads:** each one passes the format to a logger. 20 go to the stub
    `0x63c154f4` (`SCALAR_INFRA-ABT`, `TSKCORE`, `PANELEVF`), 5 to the common logger
    `0x6393ff0c` (`DST`, three `Warning`), and 3 to the `[TRK]` helper `0x63763eb4`
    (`TOP`, one `Warning`).
  - **Table rows:** each `MAGIC`, `WRAP`, `SND` and `volume` string is the long name of a
    `{short name, long name, handler}` row. Every row's handler is identified and read
    or graded.
  - Shard 9R: 10 tags `LOCATED` -> `DECOMPILED`: `MAGIC`, `SND`, `Warning`, `WRAP`,
    `PANELEVF`, `SCALAR_INFRA-ABT`, `TOP`, `TSKCORE`, `volume`, `DST`. The 11th, `ms`,
    stays `LOCATED`: its only reference is a help row with no handler, and the code that
    walks that table was not read.
- **Related:**
  - E1930 (three of the four `Warning` loads);
  - E2715 and E4005 (the `srl` / `volume` handler);
  - E1830 and E3100, open as #816 (the `0x6450d5fc` console table that holds the `SND`
    rows);
  - E2820 (`DST`);
  - E2855, unopened (the same census method);
  - E0788 (the stub logger).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The census:

1. **Code.** Every Thumb `add rd, pc` halfword in the image was taken as a candidate. For
   each one, the nearest preceding `ldr rd, [pc, #imm]` (16- or 32-bit, within 1 KiB)
   was found, and `literal + add_address + 4` was computed. A pair was kept when that
   value falls anywhere inside one of the 32 strings (start or interior). It also had to
   decode from the `ldr` to the `add` on instruction boundaries with no write to `rd`
   in between.
2. **Data.** Every aligned 32-bit word in the image whose value falls inside one of the
   strings was listed.
3. **Consumers.** From each `add`, the register was followed to its first call or
   branch. Absolute literals were traced to their `ldr` and the call after it. Each
   table row's third word was taken as the handler.

## 3. Findings

### 3.1 Code-loaded tags

| Tag | Strings | Loads | Sink (format register) | Functions (index) |
| --- | ---: | ---: | --- | --- |
| `SCALAR_INFRA-ABT` | 3 | 21 | stub `0x63c154f4` (`r0`) | 15 loads of `0x63f6415b` (`%s %s %dcd:0x%x`), 4 of `0x63f64365` (`...,cid:%x,mid:%x`) and 2 of `0x63f647e0` (`%s %s %d`), in 16 index functions: `0x63a8c02c`, `0x63a8c096`, `0x63a8dcc8`, `0x63a8dee8`, `0x63a8df9c`, `0x63a8e000`, `0x63a8edb6`, `0x63a8ee76`, `0x63a8efd2`, `0x63a8f0f2`, `0x63a8fdc6`, `0x63a90d3e`, `0x63a91a4e`, `0x63a91ab6`, `0x63a91be6`, `0x63a91caa`. Three loads reach the stub through a shared `bl` (`0x63a8e26c`, `0x63a8ddc6`) |
| `TSKCORE` | 1 | 1 | stub (`r0`) | `0x63a018bc` in `0x63a01888`: `DataflowInfraMsgErr [0x%08X]`, after `0x63a93500` returns nonzero |
| `DST` | 1 | 1 | common logger `0x6393ff0c` (`r0`) | `0x638f4024` in `0x638f3f2c`: `SyncResMgr::Get: [DST] unexpected timing`, after `0x638f3450` returns nonzero |
| `Warning` | 4 | 4 | `0x6393ff0c` (`r0`) for 3; `[TRK]` helper `0x63763eb4` (`r1`) for 1 | `0x6376b004` in `0x6376af98` (`[TRK]: [Warning][BT] int_factor`); `0x638eac08` in `0x638eab06` (`unknown message in ExecModeHandler`); `0x638f399e` in `0x638f34d4` and `0x638f4972` in `0x638f3f2c` (the two `SyncResMgr ... IDT_TOP_ERR:NOT_GETSEM` messages) |
| `TOP` | 2 | 2 | `[TRK]` helper `0x63763eb4` (`r1`) | `0x63764020` in `0x6376400c` (`MESSAGE RECEIVE ERROR`); `0x6376477c` in `0x63764768` (`mmu error detected!:0x%x`) |

None of the 29 code loads points into the middle of a string. The index's `string_ref`
table has no entry for the two `Warning` strings `0x63f132b4` and `0x63f1345c`; the
census finds one load for each.

### 3.2 `PANELEVF`: three absolute literals

The three strings are referenced only by the aligned words `0x635d5290`, `0x635d5294`
and `0x635d5298`. Those words are loaded by the `ldr r0, [pc, #imm]` at `0x635d501e`,
`0x635d503e` and `0x635d5056`, all inside index function `0x635d4628`. Each load is
followed by `bl 0x63c154f4` with:

- `r1` = byte `+0x1C` of the record in `r5` for `ADJ  senserData %x`;
- `r1` = a masked byte for `ADJ masked caldac %x`;
- `r1` = a table byte for `ADJ reg caldac before set %x`.

### 3.3 Table-referenced tags

| Tag | Row (short / long / handler) | Handler state |
| --- | --- | --- |
| `MAGIC` (7) | `0x645558ac` `siv` / `SetiVoice` / `0x639eccd0` | read here: logs, parses `arg1` (`0x63ab662c`), logs ON/OFF, calls `0x63d63d46` |
| | `0x645558b8` `smvc` / `SetMyvoiceCanceling` / `0x639ecc64` | `DECOMPILED` (`linked-v3-decompiled-functions-2.jsonl`) |
| | `0x645558c4` `spcv` / `SetPremiumCloserVoice` / `0x639ecbf8` | `DECOMPILED` (same ledger) |
| | `0x645558d0` `snwnr` / `SetNwnr` / `0x639ecb8c` | `DECOMPILED` (same ledger) |
| | `0x645558dc` `gmid` / `GetMagIndicateData` / `0x639ecb4c` | `SPEC_READY` (`linked-v3-functions-4.jsonl`) |
| | `0x645558e8` `gdly` / `GetEeDlyV` / `0x639ecb0c` | read here: logs, calls `0x63d63d46`, logs the result |
| | `0x645558f4` `stws` / `SetTestWindStage` / `0x639ecf7c` | read here: checks `argc == 1`, parses `arg1`, range-checks it against 3, calls `0x639e6db4` and `0x639e6dcc`, logs |
| `WRAP` (3) | `0x645559e4` `smc` / `SetMicConfig` / `0x639ec9a4` | `DECOMPILED` (`linked-v3-decompiled-functions-2.jsonl`) |
| | `0x645559fc` `smd` / `SetMode` / `0x639ec83c` | `DECOMPILED` (same ledger) |
| | `0x64555a20` `swp` / `SetLpcmWritePath` / `0x639ec7f8` | `SPEC_READY` (`linked-v3-functions-4.jsonl`) |
| `volume` (1) | `0x645558a0` `srl` / `[RecLevel]SetRecLevel [volume]` / `0x639ecd3c` | replayed by E2715 and E4005 |
| `SND` (6) | `0x6450d740` `sspath` / `SystemSoundSetPath` / `0x6360c440` | `SPEC_READY` (`linked-v3-functions-4.jsonl`) |
| | `0x6450d8fc` `sstab` / `SystemSoundSetTable` / `0x6360c358` | `SPEC_READY` (same) |
| | `0x6450d950` `ssreq` / `SystemSoundRequest` / `0x6360c4c0` | `SPEC_READY` (same) |
| | `0x6450d98c` `ssvol` / `SystemSoundSetVol` / `0x6360c568` | `SPEC_READY` (same) |
| | `0x6450d9b0` `ssntfy` / `SystemSoundSetNotify` / `0x6360c5f8` | `SPEC_READY` (same) |
| | `0x6450d9e0` `ssreqp` / `SystemSoundRequestPin` / `0x6360dc34` | `DECOMPILED` (`linked-v3-decompiled-functions-2.jsonl`) |

Notes:

- **The `MAGIC`, `WRAP` and `volume` rows** belong to the `audioip` debug-command table
  at `0x645558a0..0x64555a4f`. The S2A and S9R shard notes and E2715 locate it; its start
  is loaded at `0x639ecfda`.
- **The `SND` rows** lie inside the `adf` console table `0x6450d5fc..0x6450dad4` (E1830).
  Open PR #816 replays that table's `[SYS]` handlers.
- **Handler naming:** the existing S9R tag notes already decode each handler's printed
  text. Each listed handler is the function at the row's Thumb address minus 1.

### 3.4 `ms` (kept `LOCATED`)

The string ` - arg2:Time[ms] [ 0, 2700-]` (`0x63e92186`) has no code load. Its only data
reference is word 2 of the help row `{"", text, 0}` at `0x6450cfb4`. A help row has no
handler, and the code that walks this table and prints help rows was not read. So the
string's consumer is not established, and the tag is not promoted.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 9R | tags `MAGIC`, `SND`, `Warning`, `WRAP`, `PANELEVF`, `SCALAR_INFRA-ABT`, `TOP`, `TSKCORE`, `volume`, `DST` | `LOCATED` -> `DECOMPILED`; each note gains a one-line summary of 3.1 to 3.3 |
| 9R | tag `ms` | stays `LOCATED`; note gains 3.4 |

No function counts change.

**Tests.** No test under `tests/` names any of these tags. The 9R tag tests pin only the
tags they promoted themselves.

**Earlier work.** `git grep` over the whole tree at `f798ddf9`, including `tests/`,
found:

- E1930, which located three of the four `Warning` loads;
- E1969, which mentions `[PANELEVF]` strings loaded in an ADJ case;
- E2715, which replays the `srl` row and handler;
- the existing shard notes, which locate the tables and decode the handlers' printed
  text.

No record lists every reference and consumer for these tags. No open pull request
changes any of the 11 tags at the time of writing.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every load, literal, table row, handler address, sink and argument above,
  and the bodies of the three handlers read here.
- Relied on:
  - the existing ledgers' grades for 13 handlers;
  - E2715/E4005 for `0x639ecd3c`.
- Not read:
  - the callees `0x63d63d46`, `0x63ab662c`, `0x639e6db4`, `0x639e6dcc`, `0x63a93500` and
    `0x638f3450`;
  - the large function `0x635d4628` beyond the three `PANELEVF` sites;
  - the help-row walker of 3.4.
- Not established: the meaning of the `SCALAR_INFRA-ABT` `cd`/`cid`/`mid` fields.

## 7. Next boundary

Read the help-row walker of the `0x6450cfb4` table to settle `ms`. Then apply the census
to the larger 9R tags (`PRC`, `BR`, `d`).
