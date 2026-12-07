# E1850 - `av-cam.bin` shard 1C: static contract of the `0xF30A` fill engine

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** E0642 identified `0xF30A` as a memory-fill engine from a QEMU MMIO trace.
  This record reads the original code that programs it and confirms the trace register
  by register, adds the address conversion and the poll condition, and shows that
  `0x635DC810` is the only function in the image that programs the engine, with
  constant zero fill words. Shard 1C: page `0xF30A1000` `UNMAPPED` -> `DECOMPILED`,
  page `0xF30AD000` `UNMAPPED` -> `LOCATED`, function `0x635DC810` `UNMAPPED` ->
  `DECOMPILED`. Shard 9R: 2 functions `UNMAPPED` -> `LOCATED`.
- **Related:** E0640 (work-DMA routine inside `0x635DC810`), E0642 (QEMU trace of the
  fill engine), E0644, E0765 (`entry_pre` stub `0x635C6044` -> `0x635DC810`), E1830
  (the load-site check).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `firmware/extracted_Update_ILCE6400V200/.../nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. All addresses are virtual addresses in the ORIL mapping.

## 2. Exact commands

The contributor setup, run as written:

```powershell
.\venv\Scripts\python.exe -m tools.research.unpack_firmware firmware\Update_ILCE6400V200.exe
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
[*] Extracting DAT container (304,833,928 bytes) -> ...\firmware_extracted.dat...
[+] Firmware unpacked and decrypted successfully!
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages in 75.0 s
```

Tool revision: `main` at `633c008`; the base of this change is `2dd26d4`. The access sites were collected with the scratch
script described in E1835 (linear register tracking, one level into direct helpers);
every instruction quoted below was then read in Capstone.

## 3. Findings

### 3.1 Every static reference to the block

The index has `mmio_ref` rows for the `0xF30A0000..0xF30AFFFF` range in exactly two
functions:

| Function | Addresses |
| --- | --- |
| `0x635DC810` (484 bytes, shard 1C) | `0xF30A1200`, `+0x1280`, `+0x1284`, `+0x128C`, `+0x12A0`, `+0x12A4`, `+0x12AC`, `+0x12B4`, `+0x12BC`, `+0x12C4` |
| `0x639EFF08` (840 bytes, shard 9R) | `0xF30AD000` (5 loads) |

Page `0xF30A0000` has no `mmio_ref` row. The ten registers are the ones E0642's trace
recorded.

### 3.2 Programming sequence in `0x635DC810`

All writes go through the posted-write helper `0x635DC708` (E0640) and the read through
`0x63C01D50` (`ldr r0, [r0]`).

| Site | Write | Value in the code |
| --- | --- | --- |
| `0x635DC824`, `0x635DC82C` | `0xF3400260`, `0xF3400060` | `0x15` |
| `0x635DC834` | `0xF30A1280` | `0x20` |
| `0x635DC83C` | `0xF30A128C` | `0` |
| `0x635DC852` | `0xF30A12A0` | `0x63C01D7C(GOT[+0x6BC4], 0x12, 0)` |
| `0x635DC85E` | `0xF30A12A4` | `GOT[+0x940] - GOT[+0x6BC4]` |
| `0x635DC866`, `0x635DC86E`, `0x635DC876`, `0x635DC87E` | `0xF30A12AC`, `+0x12B4`, `+0x12BC`, `+0x12C4` | `0` (`movs r1, #0`) |
| `0x635DC886` | `0xF30A1280` | `0x21` |
| `0x635DC88A..0x635DC93E` | work-DMA copy on `0xF0102000` (E0640) | |
| `0x635DC946` | call `0x635DC770(0xF1, 0xAE)` | |
| `0x635DC94A..0x635DC952` | read `0xF30A1284`, `cmp r0, #0`, `blt` back | wait while bit 31 is set |
| `0x635DC958` | `0xF30A1200` | `0x10` |
| `0x635DC95E` onward | `0xF3400064`, `0xF3400264` | `0x15` |

E0642's trace values match: `+0x12A0 = 0x0403A000` is the physical address of GOT
symbol `+0x6BC4` (`0x6403A000`), which here is produced by `0x63C01D7C(.., 0x12, 0)`;
`+0x12A4 = 0x00497A26` is the difference of the two GOT words. The code adds two details
the trace did not show: the poll on `+0x1284` runs only after the work-DMA copy and the
call to `0x635DC770`, and the four fill-word registers are spaced 8 bytes apart, so
`+0x12B0`, `+0x12B8` and `+0x12C0` are never written.

### 3.3 Only zero fill in this image

`0x635DC810` is the only function with a reference into `0xF30A1000`, and it loads each
fill word from `movs r1, #0`. This image therefore only fills with zero. E0642 left the
behaviour for non-zero fill words open; that remains open for the hardware, but no code
path in this firmware exercises it.

### 3.4 `0xF30AD000` is read by a register dump

`0x639EFF08` passes `0xF30AD000` (and, at `0x639EFF7E`, `0xF3442000`) as the first
argument to `0x639EFE88(base, 0x50)`. `0x639EFE88` converts `base` with
`0x63C01D7C(base, 0x11, 3)` and then reads words with `ldr r3, [r5], #4` and formats
each with `0x63AB9ECC`. In the part read (`0x639EFE88..0x639EFECC`) it only loads from
the converted base; no store to it was seen. This is why
E1830's check finds no memory base for `0xF30AD000`: the base is used inside the
helper's loop, after the conversion call.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 1C | page `0xF30A1000` | `UNMAPPED` -> `DECOMPILED` (E0642 roles confirmed in code, 3.2) |
| 1C | page `0xF30AD000` | `UNMAPPED` -> `LOCATED` (read by the dump, 3.4) |
| 1C | function `0x635DC810` | `UNMAPPED` -> `DECOMPILED` (whole body covered by E0640 and 3.2; functions: unmapped 324 -> 323, decompiled 6 -> 7) |
| 9R | `0x639EFF08`, `0x639EFE88` | `UNMAPPED` -> `LOCATED` |

Function ownership was taken from `avcam_shards._own_domains` and `_propagate`.
`0x635DC810` is in 1C's automatic `entry_points` list, which is not a promotion; 1C's six
earlier `DECOMPILED` functions are command handlers from
`docs/avcam-map/setting-functions.jsonl`, which does not contain it; and E0640, E0642,
E0644 and E0765 describe it without promoting it. `0x639EFF08`/`0x639EFE88` appear in no
evidence record or shard. The helpers `0x635DC708`, `0x63C01D50` and `0x63C01D7C` are
not index function starts and are not counted. `0xF3442000` belongs to shard 2E and is
not changed.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every address, value, call and branch in 3.2 to 3.4.
- Inferred: the register roles (base, length, fill words, control, busy) follow E0642,
  which inferred them from the trace plus the CPU fallback `0x635DCA88`; this record
  confirms the code writes exactly those registers in that order, not their hardware
  meaning; `0x63C01D7C` as a virtual-to-physical conversion (from E0642's observed value).
- Not established: what `0x635DC770(0xF1, 0xAE)` and the `0xF3400xxx = 0x15` writes do
  (E0642 suggests clock or reset gates); the role of `+0x1200 = 0x10` after completion;
  whether the engine raises an interrupt.

## 7. Next boundary

Decode `0x635DC770` and the `0xF34000xx` writes around the fill; check whether
`0x63C01D7C`'s second argument (`0x11`, `0x12`) selects a mapping; then use the same
approach on 1C's next confirmed page, `0xF0136000`.
