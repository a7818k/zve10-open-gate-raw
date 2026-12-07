# E0784 - `av-cam.bin` shard 2F: the `Glee` tags are an `[AVIO]` audio driver, located

- **Date:** 2026-11-28
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** 5 of the 6 `Glee` tags in shard 2F promoted from `UNMAPPED` to `LOCATED`
  (`glee_drv`, `Glee`, `GleeInput`, `GleeOutput`, `GleePower`). `glee_reg` stays
  `UNMAPPED`. Nothing was decompiled; no item is promoted beyond `LOCATED`.
- **Deliverables:** item `state`/`notes` for those five tags in
  [S2F_peripherals_lens.json](../avcam-map/shards/S2F_peripherals_lens.json). The shard
  `status` was already `LOCATED`. `docs/avcam-map/denominators.json` is unchanged.

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

This is the same image as E0759 and E0764. ORIL base `0x635c6000`. All addresses below
are virtual addresses in the ORIL mapping.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -c "from tools.research.unpack_firmware import unpack; unpack('firmware/Update_ILCE6400V200.exe', 'firmware/extracted_Update_ILCE6400V200_fixed')"
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200_fixed\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map-e0771
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages in 125.5 s
```

Tool revision: `main` at `4b7665d`; `82cb596`, the base of this change, has no change
under `tools/research/` or `src/` since then. `unpack_firmware` unpacks the `.exe` directly since
the chunk-walk fix in PR #179. The queries were first run on an index built with the
unmerged command checker/flag fix (PR #180 / #183); their output is byte-identical on
the `main`-built index above, as that fix only changes the `command` table.
Attribution used the index tables `string_tag`, `string`, `string_ref`,
`string_pointer`, `function`, `call_edge` and `mmio_ref`, for example:

```sql
SELECT s.va, s.text, r.function_va, r.via, r.site_va
FROM string_tag t JOIN string s ON s.va = t.string_va
LEFT JOIN string_ref r ON r.string_va = s.va
WHERE t.tag IN ('glee_drv','Glee','GleeInput','GleeOutput','GleePower','glee_reg');
```

followed by Capstone Thumb disassembly of the referencing functions and their most
shared callees, and a 4-byte-aligned scan of the whole image for words equal to a
referencing function's address with the Thumb bit set.

## 3. Findings

### 3.1 Every `Glee` string is an `[AVIO]` audio message

92 of the 93 strings begin with the `[AVIO]` tag in front of the `Glee` tag (for
example `[AVIO][glee_drv]glee_drv_input_shoe_stereo(): Error:0x%x, Line:%d`); the
exception is `[glee_drv]GLEE Register:` (`0x63e9978b`). The function names in them
describe audio routing only:

| Tag | Strings | Names in the strings |
| --- | ---: | --- |
| `glee_drv` | 33 | `initialize`, `init`, `after_init`, `finalize`, `set_freq`, `output_reset`; inputs `input_off`, `input_int_2ch`, `input_int_3ch`, `input_shoe_stereo`, `input_shoe_surround`, `input_zoom`, `input_wireless`, `input_ext`, `input_line`, `input_xlr_box`; `recvolume_int`/`_ext`, `ref_level_int`/`_ext`; outputs `output_sp_on`/`_off`, `output_lineout_on`/`_off`, `output_hp_on`/`_off`, `output_sysnd_on`/`_off`; `set_volume`, `sp_swap`, `sp_mute_on`/`_off`; `GLEE Register:` |
| `GleePower` | 19 | `msleep`, `CheckFlushComp`, `FinalFlush`, `SetFreqParam`, `SetOutputResetParam`, `AfterInitParam`, `InitParam`, `Finalize`, `SetFreq`, `SetOutputReset`, `AfterInitialize`, `Initialize`, `ProcVsync` |
| `GleeInput` | 15 | `SetRefLevelParam`, `SetFreqParam`, `SetRecVolumeParam`, `SetInputParam`, `ProcVsync`, `SetFreq`, `SetRecVolume`, `SetRefLevel`, `SetInput` (`QUEUE_ERR_OVF`, `Queue Push Err`, `input->cb(ERR_NG)`) |
| `GleeOutput` | 15 | `SetFreqParam`, `SetSpMuteParam`, `SetSpSwapParam`, `SetOutputParam`, `SetVolume`, `ProcVsync`, `SetFreq`, `SetSpMute`, `SetSpSwap`, `SetOutput` |
| `Glee` | 10 | `ProcCommand` (`id:0x%x`), `GetErr`, `Finalize`, `Initialize` (`cb:0x%x`), `BootExit`, `ProcVsync` |
| `glee_reg` | 1 | `[AVIO][glee_reg]GLEE Register:` |

Strings span `0x63e98fea..0x63e9a74f`.

### 3.2 Code location

47 functions reference these strings. They sit in one contiguous block, in the order of
the tag families:

| Tag | Referencing functions | Range |
| --- | ---: | --- |
| `glee_drv` | 16 | `0x6361de00..0x636211b0` |
| `GleeInput` | 8 | `0x63621384..0x63621e10` |
| `Glee` | 5 | `0x63622100..0x636226e0` |
| `GleeOutput` | 8 | `0x63622850..0x63623124` |
| `GleePower` | 10 | `0x63623334..0x63623a08` |

Named entry points (from the string each function loads): `glee_drv_initialize`
`0x6361de00`, `glee_drv_init` `0x6361dedc`, `glee_drv_input_int_3ch` `0x6361eaa8`,
`glee_drv_input_line` `0x6361fc54`, `glee_drv_output_sp_on` `0x636202c8`,
`glee_drv_output_lineout_on` `0x636208d0`, `glee_drv_set_volume` `0x63620e74`,
`Glee::ProcCommand` `0x63622100`, `Glee::Initialize` `0x63622488`, `Glee::BootExit`
`0x63622590`, `Glee::ProcVsync` `0x636226e0`. 35 of the 93 strings have no indexed
reference, including both `GLEE Register:` strings (`0x63e9978b`, `0x63e9a74f`), which
also have no `string_pointer` row.

### 3.3 `Glee` method table in initialised RW data

The only aligned words in the image that point at a referencing function are four
entries of one table in the initialised data region:

| VA | Word | Target |
| --- | --- | --- |
| `0x644e5dac` | `0x6450dcbc` | data pointer |
| `0x644e5db0` | `0x636220e1` | not named |
| `0x644e5db4` | `0x63c11817` | not named |
| `0x644e5db8` | `0x63622411` | not named |
| `0x644e5dbc` | `0x63622489` | `Glee::Initialize` |
| `0x644e5dc0` | `0x6362242d` | not named |
| `0x644e5dc4` | `0x636223e9` | 2 bytes before the indexed `Glee::GetErr` start `0x636223ea` |
| `0x644e5dc8` | `0x636226e1` | `Glee::ProcVsync` |
| `0x644e5dcc` | `0x63622101` | `Glee::ProcCommand` |
| `0x644e5dd0` | `0x63622591` | `Glee::BootExit` |

The five words before it (`0x644e5d90..0x644e5da0`) all hold `0x63ab26c5`. A second
group follows at `0x644e5ddc` (`0x6450dcd4`, `0x636227c1`, `0x63c1184d`). The five
`Glee` functions have no direct `BL` callers in the index, which is consistent with
calls through this table.

### 3.4 Shared helpers

Callees shared by the 47 functions (count of Glee callers / all callers in the index):

- `0x63c154f4` (47 / 2,846): called on the error paths with a format string, a small
  integer and a line number (e.g. `r1 = 1`, `r2 = 0xb9d` in `0x63620b8c`); the log call.
- `0x63c11ae6` (44 / 70): `if (code >> 28) call 0x63c11cf2(code, 0, line, ...)`, e.g.
  code `0x10018205` with line `0xb9e` in `0x63620b8c`; an error-record helper. The
  same function ends by passing `0x10018204` and line `0xba3` to the sibling
  `0x63c11b12` (14 / 31).
- `0x63624104` and `0x63624770` (5 and 15 callers in the index, all `glee_drv`
  functions in `0x6361dedc..0x63620fd6` among them): bit-field setters on RAM,
  computed by PIC (`ldr` + `add pc`):

  | Setter | Field | Bitmap A (set if the field changes) | Bitmap B (always set) |
  | --- | --- | --- | --- |
  | `0x63624104` | `0x6445cf75 + 0x08`, bit 6 | `0x6445cf59 + 1`, bit 0 | `0x6445cf67 + 1`, bit 0 |
  | `0x63624770` | `0x6445cf75 + 0x13`, bit 1 | `0x6445cf59 + 2`, bit 3 | `0x6445cf67 + 2`, bit 3 |

  In both, the bitmap bit index equals the field's byte offset (8 and 19). All three
  bases are in `.bss` (`0x64046000..0x644c6000`), 14 bytes apart.

### 3.5 Index corrections found on the way

- The only `mmio_ref` row of a Glee function (`0xF003601C` in
  `glee_drv_output_lineout_off` `0x63620b8c`) is a misdecode. `0x63620b96` is
  `tbb [pc, r0]` with `r0 <= 4`, so `0x63620b9a..0x63620b9f` is its byte table; the
  "`ldr r1, [pc, #0xc]`" decoded at `0x63620b9a` is table bytes, not an instruction.
  No Glee function has a real MMIO literal. The page `0xF0036000` is in shard 1A; it is
  not edited here.
- The index treats `0x63623b5c` as one function of 13,574 bytes, but `glee_drv`
  functions call `0x636240c0`, `0x63624104`, `0x63624148`, `0x63624770`, `0x63624c38`,
  `0x63625430` and `0x63625474` inside it. Its prologue-based start list misses these setters.

## 4. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 5. Inference and limits

- `LOCATED` means the strings and functions are found and attributed. No control flow,
  structure layout or parameter list is claimed as decompiled.
- Observed: every address, string, table word and setter operation above. Inferred:
  that Glee drives an external audio codec (from the input/output names and the
  absence of direct MMIO); that `0x644e5dac` is a method table of a `Glee` object
  (from its contents); that `0x6445cf75` is a RAM shadow of the codec's register file
  and the two bitmaps mark registers to flush (from the setters and the `GleePower`
  `CheckFlushComp`/`FinalFlush` names). The chip, its bus and the flush path are not
  identified.
- The tags are assigned to 2F by the `Glee.*` pattern in `avcam_domains.py`, while 2E
  owns `AVIO`, `AUDIO` and `SYSND`. By content, Glee belongs with the 2E audio work.
  The items are not moved here (shard rule 3); the notes record it.
- `glee_reg` stays `UNMAPPED`: its only string has no resolved reference, so no function
  is attributed to it.

## 6. Next boundary

Decompile `Glee::ProcCommand` (`0x63622100`) to map command ids to `GleeInput`/
`GleeOutput`/`GleePower` calls; follow the bitmap consumers from `GleePower::FinalFlush`
(`0x63623414`) to the bus transfer that writes the shadow file; give the setters inside
`0x63623b5c` their own function starts; decide with the 2E owner whether the `Glee`
tags move to 2E.
