# E1820 - `av-cam.bin` `pbl_dmac` driver: 16 channels on two PL080-layout units

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the general-purpose DMA driver behind the `pbl_dmac_*` debug commands is
  decoded down to its register writes. Driver channels 0..15 split onto two register
  blocks, `0xF0102000` and `0xF0103000`, with the PL080 channel layout. Shard 1C: page
  `0xF0103000` `UNMAPPED` -> `DECOMPILED`; page `0xF0102000` stays `DECOMPILED` with
  extended notes; 6 functions `UNMAPPED` -> `LOCATED`. Shard 9R: 7 functions
  `UNMAPPED` -> `DECOMPILED`, 2 `UNMAPPED` -> `LOCATED`.
- **Related:** E0640 (the work-DMA routine on `0xF0102000` channel registers `+0x1C0`),
  E0734 (QEMU model of `0xF0103000`), E1808 (BL lens transmit path that uses driver
  channel 1, PR #220).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. All addresses are virtual addresses in the ORIL mapping. Offsets
such as `+0x110` are relative to a unit base.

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
`function`, `call_edge` and `mmio_ref`, Capstone disassembly of every function named
below, and the debug-command table found in E1808 (a 4-byte-aligned word scan for
handler addresses with the Thumb bit set).

## 3. Findings

### 3.1 Debug-command table names the driver

`0x645594b0..0x64559524` holds 12-byte entries `{name, help, handler}`. The DMA entries
are `pbl_dmac_open` (`0x63a5a4ad`), `pbl_dmac_close` (`0x63a5a46d`),
`pbl_dmac_set_func` (`0x63a5a38d`), `pbl_dmac_set_start` (`0x63a5a2ad`),
`pbl_dmac_set_sc_start` (`0x63a5a219`) and `pbl_dmac_check_status` (`0x63a5a125`), next
to `ddr_init`, `ddr_cpy` and `tdmemcpy`. The handlers call the driver:

| Handler | Driver calls |
| --- | --- |
| `set_func` | `0x63a5a844`, `0x63a5a198` |
| `set_start` | `0x63a5a9d8`, `0x63a5a198` |
| `set_sc_start` | `0x63a5acb4`, `0x63a5a198`, `0x63a6b1cc` |
| `check_status` | `0x63a5a9d8`, `0x63c01d7c`, `0x63d7a07e` |
| `close` | `0x63a5a808`, `0x63a5a73c`, `0x63a5a198`, `0x63c01d7c`, `0x63d79fb2` |

`set_func` loads the literals `0xF0102004..0xF0102010` and `0xF0103004..0xF0103010`;
`close` loads `0xF0102030`/`0xF0102034` and `0xF0103030`/`0xF0103034`. The only other
static reference to `0xF0103000` in the index is `0x63a10ae6`, which loads both unit
bases; it was not followed.

The driver entry points the callers branch to sit before the index's function start:
`0x63a5a73c`, `0x63a5a844`, `0x63a5a9d8` and `0x63a5acb4` by 2 bytes (`0x63a5a73e`,
`0x63a5a846`, `0x63a5a9da`, `0x63a5acb6`), and `0x63a5a808` by 6 bytes (`0x63a5a80e`).
See the red-team correction below.

### 3.2 Channel split `0x63d79f0c`

`0x63d79f0c(&unit, &ch)` rewrites a driver channel in place:

| Driver channel | `unit` | local `ch` |
| --- | ---: | --- |
| 0..7 | 0 | unchanged |
| 8..15 | 1 | `ch - 8` |
| below 0 or above 15 | 0 | 6 |

Every register helper below calls it first and then computes the unit base as
`(unit + 0xF0102) << 12`, that is **`0xF0102000` for unit 0 and `0xF0103000` for
unit 1**, and a channel block at `base + 0x100 + ch * 0x20`. The out-of-range fallback
lands on unit 0 channel 6, the channel E0640's work-DMA routine uses; the public entry
points reject channels above 15 before they reach it (3.4).

### 3.3 Register helpers

Each helper writes, reads the same register back and stores the value in a global
(`*(PIC + 0x2d34)`), the posted-write pattern E0640 saw in `0x635DC708`.

| Function | Register access | PL080 name of that offset |
| --- | --- | --- |
| `0x63a59e70(ch)` | `+0x008 = 1 << ch`, `+0x010 = 1 << ch` | `DMACIntTCClear`, `DMACIntErrClr` |
| `0x63a59de4(ch, d)` | `+0x100+ch*0x20 = d[4]`, `+0x104+ch*0x20 = d[0]`, `+0x10C+ch*0x20 = d[8]` | `SrcAddr`, `DestAddr`, `Control` |
| `0x63a59da4(ch, p)` | `+0x108+ch*0x20 = *p` | `LLI` |
| `0x63a5a050(ch, e)` | `+0x110+ch*0x20` bit 0 = `e` | `Configuration.E` |
| `0x63a59f34(ch)` | returns `+0x10C+ch*0x20` bit 31 | `Control.I` |
| `0x63a5a094(ch)` | returns 1 if `+0x110` bit 18 is set, else 3 if bit 0 is set, else 0 | `Configuration.H` (halt), `.E` |
| `0x63a59c9c(ch, c)` | `+0x110`: bit 24 = `c[0]` bit 0; clear bit 18; bit 16 = `c[0]` bit 1; bits 11..13 = `c[0]` bits 2..4; bits 1..4 = `c[1] >> 4`; bits 6..9 = `c[1] & 0xF` | bit 24 (not a PL080 field), `H`, `L`, `FlowCntrl`, `SrcPeripheral`, `DestPeripheral` |
| `0x63a59d30(ch, out)` | reads `+0x110` bits 24, 16 and 11..13 back into `out[0]` | |

The offsets and field widths match the ARM PL080 register map at every point checked.
Bit 24 is written and read by the driver but is reserved in the PL080 specification.

### 3.4 Start and configure

- `0x63a5a9d8(ch, desc)` (start): rejects `ch > 15` (`-9`) and a channel whose open flag
  is clear (`-2`), and returns `-3` when `0x63a5a094` reports 3 (enabled). It then clears
  the channel's interrupts (`0x63a59e70`), copies the caller's `{dst, src, ctrl}`
  descriptor into `{dst, src, ctrl'}`, builds `Control` from it with the transfer size
  in bits 0..11 (capped below `0x1000`) and burst/width fields taken from per-channel
  tables (a 7-way `tbb` on the configured flow type, halfwords at `table + ch * 4`,
  3-byte entries), and finally calls `0x63a59de4` (addresses and `Control`),
  `0x63a59da4` with `LLI = 0` (one transfer, no linked list) and `0x63a5a050(ch, 1)`
  (enable). It returns 0.
- `0x63a5a844(ch, cfg, callback)` (configure): rejects `ch > 15`; compares the two
  peripheral selectors `cfg[1]` and `cfg[2]` against `0x15` and table bytes against
  `0xFF`, then packs table bytes into the two nibbles of a byte passed to `0x63a59c9c`,
  together with `cfg[0]` bits 0..4. The exact acceptance rule was not reduced. It then calls `0x63a59e70`, `0x63a59eec`, `0x63a59f5c`,
  `0x63a59fa4` and `0x63a5a094`. The selector-to-nibble tables were not decoded.

### 3.5 What this gives the BL lens path (E1808)

E1808 left open how driver channel 1 maps to hardware. By 3.2, driver channel 1 is
**unit 0 (`0xF0102000`) channel 1**, registers `0xF0102120..0xF0102130`. The lens kick
passes `cfg[0]` with bits 2..4 = 1, so `FlowCntrl = 1`, which in the PL080 encoding is
memory-to-peripheral with the DMAC as flow controller, consistent with a transmit into
UART1. E0700's QEMU lens model places the lens bus on unit 0 but does not name a
channel.

### 3.6 Note on E0734

E0734 models `0xF0103000` channel 4 as `+0x18C` "CFG" and `+0x190` "CTRL" with
"`BIT(18)` busy". By 3.2 and 3.3, the driver uses `+0x18C` as channel 4 `Control` and
`+0x190` as channel 4 `Configuration`, and treats bit 18 of `Configuration` as a state
separate from "enabled" (`0x63a5a094` returns 1, not 3). E0734 is an emulator model
record, so this is a naming note for its model, not a claim about its test results.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 1C | page `0xF0103000` | `UNMAPPED` -> `DECOMPILED` (unit 1 register map, 3.2 to 3.3) |
| 1C | page `0xF0102000` | stays `DECOMPILED`; notes add the driver channel map |
| 1C | `0x63a5a846`, `0x63a5a124`, `0x63a5a218`, `0x63a5a2ac`, `0x63a5a38c`, `0x63a5a46c` | `UNMAPPED` -> `LOCATED` (functions: unmapped 330 -> 324, located 0 -> 6) |
| 9R | `0x63a59e70`, `0x63a59f34`, `0x63a5a094`, `0x63a59de4`, `0x63a59da4`, `0x63a5a050`, `0x63a59c9c` | `UNMAPPED` -> `DECOMPILED` (read in full) |
| 9R | `0x63a59d30`, `0x63a5a9da` | `UNMAPPED` -> `LOCATED` (read in part) |

Function ownership was taken from `avcam_shards._own_domains` and `_propagate`. Before
promoting, `git grep` on `ec44286` found none of these function addresses in any
evidence record or shard. `0x63d79f0c` is described but not counted: it is not an
index function start.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every address, offset, bit field, comparison and call order above.
- Inferred: that both units are PL080 instances or close derivatives (from the matching
  register map; the PrimeCell ID registers at `+0xFE0..+0xFFC` were not read on
  hardware); that `FlowCntrl = 1` means memory-to-peripheral (PL080 encoding).
- Not established: the peripheral-selector tables in `0x63a5a844`, so the hardware
  request line behind the lens's selector `0x0d` is unknown; the meaning of
  `Configuration` bit 24; the interrupt lines of unit 1; what `pbl_dmac_open` does
  (`0x63a5a4ac` has no callees in the index); which other callers use units 0 and 1.

## 7. Next boundary

Decode the selector tables in `0x63a5a844` to map request numbers to peripherals; list
every caller of `0x63a5a844`/`0x63a5a9d8` to build a channel-allocation table (lens,
work DMA, others); then compare the result with the QEMU models in E0640 and E0734.

## Red-team correction

Upheld with correction (review on PR #227): section 3.1 first said that all five driver
entry points sit 2 bytes before the index's function start. That holds for four of them;
the close entry is 6 bytes before. In Capstone Thumb disassembly `0x63a5a808` is
`cmp r0, #0xf` (2 bytes) followed by `mov.w r3, #-1` (4 bytes), and the `push
{r0, r1, r4, lr}` at `0x63a5a80e` is where the index starts the function. The index has
8 call edges to `0x63a5a808` and none to `0x63a5a80e`. No other finding or shard change
in this record depends on the offset.
