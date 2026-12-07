# E8109 — Stock DFE channel start routine `0x6377f1d0` and the order it arms the DFE units (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Offline original-code Unicorn replays on the original DFE object graph. The channel unit mask is a test fixture. Not `SPEC_READY`.
- **Domain / Shards:** `O2E` ([`O2E_preview_arming_sequence.json`](../dfeout-map/shards/O2E_preview_arming_sequence.json)); Phase 4 (arming order) in [DFEOUT_RESEARCH_MAP.md](../DFEOUT_RESEARCH_MAP.md)
- **Related:** `E2865` (DFE driver API error strings), `E4003`, `E8100`, `E8101`, `E8104`, `E8108` (#1102)

## 1. Question

`O2E` asks for the stock order in which the DFE path is armed, so that a standalone
bring-up (where `bof` latches and RdcW0 never advances) can be compared against it.
This record covers the **start leg**: what the driver API `Start` does, and in what
order it starts the DFE units.

Prior work used here:

- `E2865` names the DFE driver API entries by their error strings. `0x63d1fc4e` is
  `Start`, `0x63d1fc34` is `SetParam`, `0x63d1fff2` is `SetSyncParam` and
  `0x63d1fba8` is `GetDfeDrvParam`. It also records that `0x638d4394` calls `SetParam`
  (through `0x638dbe70`), then `GetDfeDrvParam`, then `Start`.
- `E8104` replays `Aif` type 3 vtable[2] `0x637800bc` writing `0xFC0A9200 = 1`.
  `E8100` gives the `Ofmt_OutSgc` `+0x10` bit 0 enable. Both are unit starts that
  this record places in order.
- On the ZV-E10 image, [SENSOR_PIPELINE.md](../../research/zve10/docs/hardware/SENSOR_PIPELINE.md)
  §2.17 already observed that the forced RAW resource `0x2f` "starts RdcW0 before the
  link and receive formatters". This record adds the a6400 routine that produces
  that order, and the order for every unit.

## 2. Inputs and provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 2.00, ORIL base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Replay suite | [`tests/test_dfeout_o2e_channel_start_replay.py`](../../tests/test_dfeout_o2e_channel_start_replay.py) | tracked | Unicorn 2.1.4 `UC_CPU_ARM_CORTEX_A9`, Thumb, VFP enabled; harness of `E8100` |

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_dfeout_o2e_channel_start_replay -v
```

Result: 7 tests, OK. The suite skips without `av-cam.bin` and fails on any other SHA-256.

## 3. The DFE object graph

`0x63780ed4` (2,828 B, no direct caller) is the static initializer that calls all 37
DFECore constructors. It is the a6400 counterpart of the ZV-E10 object setup
`0x6379d44c` that the ZV-E10 movie audit runs. The replay runs it unchanged. Its only
interception is the `atexit` registration `0x63ab27c4`, and it makes no device
access. The higher-level unit objects (`Ifmt`, `IfmtSub`, `Img`, `Nr`, `Ofmt`,
`Ofmt_Swrap`, `CamAif`) are static `.data` objects; their RTTI names come from the
vtables that their methods sit in.

## 4. Call chain

```text
Start 0x63d1fc4e(id, flags, x)
  -> 0x63d2036c                         (returns at once)
  -> 0x63d20090 -> 0x63cd65de           (only if flags[0] != 0; reaches 0x6377ef40)
  -> 0x63d20078 -> 0x63cd65b0(id, x)
       -> 0x6377fbe8(id)                (channel lookup in the static table 0x6452c244, 26 entries)
       -> 0x6377d2c4                    (global state check on 0x64040240)
       -> 0x6377f1d0(ch, id, x)         (channel start)
```

The stock caller `0x638d4394` passes `x = 0`, so the `x != 0` branch at the top of
`0x6377f1d0` (`0x63cd698e`, `0x63782720`) is not taken. The replay does not cover it.

## 5. `0x6377f1d0`: units started in a fixed order

`0x6377f1d0` tests one bit of the channel unit mask `ch+0x28` per unit. For each bit
that is set, it calls that unit's method [2] (Start). The order is fixed in the code:

| Step | Unit (method [2]) | Mask bit(s) | Register written (bit 0 set) |
| ---: | --- | --- | --- |
| 1 | `Ofmt_Swrap` `0x63cd9c3c` → `Ofmt_OutSgc` [2] | 11, 12 | `0xFC0A7C10`, `0xFC0A7D10` |
| 2 | `Ofmt` `0x63cd99e4` → `Ofmt_OfSgc` [2] | 8, 9, 10 | `0xFC0AD610`, `0xFC0AE610`, `0xFC0AF610` |
| 3 | `CamAif` `0x63cd7db4` → `Aif` [2] (RdcW0 AIF) | 21, 22 | `0xFC0A9200`, `0xFC0A9280` |
| 4 | `Nr` `0x63cd96d6` → `Nr_nrSgc` [2] | 6 | `0xFC0A1810` |
| 5 | `Img` `0x63cd932e` → `Img_imgSgc` [2] | 4, 5 | `0xFC0A1410`, `0xFC0A2410` |
| 6 | `IfmtSub` `0x63cd9178` → `Ifmt_LnkSgcSub` [2] | 2, 3 | `0xFC0A1910`, `0xFC0A2910` |
| 7 | `Ifmt` `0x63cd8a42` → `Ifmt_LnkSgc` [2], then `Ifmt_RcvSgc` [2] | 0, 1 | `0xFC0A1310` then `0xFC0A1210` (unit 0); `0xFC0A2310` then `0xFC0A2210` (unit 1) |
| 8 | `CamAif` → `Aif` [2] (type 4) | 25, 26 | `0xFC0AC300`, `0xFC0AC380` |
| 9 | `TrsSgc` [2] `0x637871d8` (skipped when `0x63cdaa7e` returns nonzero) | 17, 18, 19 | `0xFC0A1510`, `0xFC0A2510`, `0xFC0AB510` |

After the units, it calls `0x6377d354` and `0x6377e860`, which make no device access.
Each unit Start reads its control register and writes it back with bit 0 set.

Replay results:

- With every bit set and an all-zero read fill, the 21 writes come out exactly in
  this order, all with value 1. Calling the driver API `Start` instead of
  `0x6377f1d0` gives the same sequence.
- Each single mask bit arms exactly the unit in the table. Bits 7, 13..16, 20, 23,
  24 and 27..31 arm nothing. A zero mask makes no device access.
- With an all-ones read fill, the read-modify-write units write `0xFFFFFFFF`. `CamAif`
  and `TrsSgc` first read a status word and skip their write.

## 6. What this means for `O2E`

- **The output side is armed before the input side.** The order is: OutSgc and OfSgc
  outputs, then the RdcW0 AIF channel (`0xFC0A9200`), then `Nr` and `Img`, and only
  then the input formatter (`IfmtSub`, `Ifmt_LnkSgc` `0xFC0A1310`, `Ifmt_RcvSgc`
  `0xFC0A1210`). The ZV-E10 audit names bit 0 of `0xFC0A13DC` `bof`, and that register
  sits in the same `Ifmt_LnkSgc` block. So in the stock start path, the receiving DMA
  channel is started before the formatter whose block holds `bof`. This agrees with the
  ZV-E10 resource `0x2f` observation in SENSOR_PIPELINE.md §2.17.
- **Mwrap is not started here.** Neither the `Ofmt_Mwrap` start (DfeTop
  `0xFC0A0200 = 1 << (4 + id)` and Mwrap `+0x00`, `E8100`) nor the header register
  scripts (`E8101`, `E8108`) are written by `0x6377f1d0`. They must run on another
  path.
- **The mode-set writes nothing.** Run through `SetSyncParam` with its header-lookup
  branch enabled (`sync[4] = 1`), the mode-set `0x6377d57c` calls the lookup
  `0x637899bc` and returns without device access. With a zeroed parameter block, the
  drive ID it passes is `0xaf`, which selects the default header.

## 7. dfeout map

The `O2E` contract `preview-call-chain` is `LOCATED` with this record, because the
start leg of the chain is established. `per-mode-arm-order` and
`standalone-diff-checklist` stay `UNMAPPED`. No registers or functions change: every
register in §5 is reached through objects, not through accessors the scan indexes.
Overall maturity: 24.81 % → 25.05 % (rebased on #1102).

## 8. Not established

- **The channel unit mask the camera uses in each mode.** The mode-set fills
  `ch+0x28` from sensor-driver parameters (`SetParam`'s caller fills the block through
  `0x63755f2c`), and those are not replayed. Which units start in a given mode is
  therefore unknown.
- **Where the header scripts are played.** Each higher-level unit's slot [3]
  forwards to its Sgc's slot [3] through `[this+0xc]` (for example `IfmtSub`
  `0x63cd91a0`), but the caller of the higher-level slot [3] was not found. It is a
  virtual call.
- Where and when `Ofmt_Mwrap` and the DfeTop enables are started, relative to this
  routine.
- The `flags[0] != 0` branch of `Start` (`0x63cd65de` → `0x6377ef40`), and the
  `x != 0` branch of `0x6377f1d0`.
- Whether the stock order is *required*, rather than just being the order the
  firmware happens to use.
