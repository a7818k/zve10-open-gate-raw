# E6004: Shard 2F — Original-Code Unicorn Replays Closing All 22 MMIO Pages (`0xF2405000`, `0xF3800000..0xF3980000`) and 13 `2F` Functions to `SPEC_READY`

- **Date:** 2026-11-29
- **Status:** `SPEC_READY` (all 22 MMIO pages in `S2F_peripherals_lens.json` promoted `LOCATED -> SPEC_READY`, completing `22/22` = **100%** of `2F` MMIO pages; 13 `2F` functions promoted `UNMAPPED -> SPEC_READY`; 1 `2F` function `0x637570ec` promoted `UNMAPPED -> DECOMPILED`)
- **Domain:** `2F` (`docs/avcam-map/shards/S2F_peripherals_lens.json`)

## Inputs and Tool Provenance

- **Firmware image:** ILCE-6400 v2.00 `av-cam.bin`, `16,674,456` B, ORIL v4 load base `0x635c6000`, `SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Live-camera MMIO captures (offline cross-check, no live camera accessed):** `docs/avcam-map/live-mmio-msc-vs-liveview.jsonl` (`E2291`, `0xf3881000` Live View transitions at `+0x200..+0x25c`)
- **Static & dynamic tools:** Python 3, `capstone 5.0.7` (`CS_ARCH_ARM`, `CS_MODE_THUMB` / `CS_MODE_ARM`), `unicorn 2.1.4` (`UC_ARCH_ARM`, `UC_MODE_THUMB`)
- **Verification suite:** `tests/test_avcam_s2f_mmio_replay.py` (`.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2f_mmio_replay -v`)

## Prior Map State and Whole-Image Scan

`knowledge_map query` checked `0xf2405000` (`C17`/`E0526:qemu`), `0xf3850000` (shard notes cite `E0775`, `E0728`), `0xf3880000` (`C11`/`E0618`), and `0xf3810000` (shard notes cite `E1843`). A whole-image Thumb-2 `MOVT` scan across code `0x635c6000..0x63e66000` finds **zero** `MOVT` instructions targeting `0xF240`, `0xF380`, `0xF381`, `0xF385`, `0xF388`, `0xF390`, `0xF391`, `0xF395`, or `0xF398`, confirming all register bases come from literal pools or `.rodata` base tables (`0x63e2374c`, `0x63e2e494`, `0x63e2e514`, `0x63e2ea84..0x63e2edd4`, `0x63dfb778`). Two stale auto-appended sentences on `0xf3800000` and `0xf3900000` (`"Not an MMIO page"` left behind below `E1843`'s own five-channel AIF proof; also on `0xf388e000`) are corrected.

## Bounded Original-Code Unicorn Replays Across All 6 Hardware Families

Every replay in `RealImageS2FMmioTests` executes unmodified `av-cam.bin` instructions with **zero** synthesized callee returns on all 22 graded MMIO pages and all 13 `SPEC_READY` `2F` functions:

### 1. `0xF2405000` (`SIO` 5-Channel Sub-Micro / Peripheral Serial Controller) + 4 `2F` Functions (`0x63a5b6ec`, `0x63a5b72c`, `0x63a5b85e`, `0x63a5b91a`)

- Channels `0..4` occupy `0xF2405000 + ch * 0x200` (`lsls r0, r0, #9`).
- All **15** pure-MMIO sub-functions in `0x63a5b6ec..0x63a5baaa` (covering the entire extents of `2F` functions `0x63a5b6ec`, `0x63a5b72c` [true entry `0x63a5b728`], `0x63a5b85e` [true entry `0x63a5b85c`], and `0x63a5b91a` [true entry `0x63a5b918`]) execute across all 5 channels `ch = 0..4`:
  - `0x63a5b6ec`: packs `bfi [base+4], cfg[0], #28, #2`, stores `((u16)cfg[4]-1)<<24` to `+0x0C` and `((u16)cfg[6]-1)<<24` to `+0x40` with posted readback.
  - `0x63a5b728`: unpacks `+0x00`, `+0x04`, `+0x08`, `+0x0C`, `+0x14`, `+0x18` into caller status struct.
  - `0x63a5b7ac` / `0x63a5b7d4`: set / clear bit 29 (`0x20000000`) of `+0x00`; `0x63a5b7fc` / `0x63a5b81c`: status & error checks on `+0x00` bits `25`/`29` and `+0x04` bit `31` (all 4 branch outcomes replayed).
  - `0x63a5b85c` (TX FIFO copy to `0xF2405040 + ch*0x200`) and `0x63a5b918` (RX FIFO copy from `0xF2405040 + ch*0x200`): replayed across aligned and unaligned pointers, tail remainders `0, 1, 2, 3`, multi-word lengths, and over-limit rejection (`-1`).
  - `0x63a5b994` (`+0x08 = 0`), `0x63a5b9b8` (`+0x00 |= 0x80000000`), `0x63a5b9e0` (`+0x00 |= 0x40000000`), and `0x63a5ba08`/`0x63a5ba34`/`0x63a5ba60`/`0x63a5ba8c` (`+0x04` / `+0x30` = `flag ? 0x01000000 : 0`).

### 2. `0xF3800000`, `0xF3801000`, `0xF3900000`, `0xF3901000` (5-Channel `AIF` Units 0/1 & Two-Unit Config Block)

- **`0xF3800000` & `0xF3900000`:** `aif_drv` table `0x63e2374c` records `0x41..0x45` (`0xF3800000`, windows `0xF3800200..0xF3800400`) and `0x46..0x4A` (`0xF3900000`, windows `0xF3900200..0xF3900400`), status readers `0x63a20b08` / `0x63a20b54`, window `+0x000` readers `0x63a20a34`/`0x63a20a78`/`0x63a20abc` (indexing `0x64556620`/`0x64556634` -> `.rodata` `0x63e2f6d4`), and callers `0x63d72232` / `0x63d722f8` (confirming `+0x000` is written directly as `(val & 0xF) << 4n` by `0x639afb4c`, leaving `0xE0000` after channel `n = 4`).
- **`0xF3801000` & `0xF3901000`:** All 21 leaf setters `0x63a1fb88..0x63a209ec` and callers `0x63d71ef6`, `0x63d71f5e`, `0x63d71f80` replayed across `unit = 0` (`0xF3801000`/`+0x100`), `unit = 1` (`0xF3901000`/`+0x100`), and out-of-range `unit = 2` (skipping stores).

### 3. `0xF3802000`, `0xF388C000`, `0xF388D000`, `0xF388E000` (`pbl_dce` Units 4, 5, 10 & `pbl_dcd` Unit 2)

- **`pbl_dce` (`0x63e2e514`):** Entry `4 = 0xF388C000`, entry `5 = 0xF388E000`, entry `10 = 0xF3802000` (`0xF3802000..+0x00C` is also logged by `0x636b1c30` as `"[SDF] COPY_IMAGE : State4 : %x %x %x %x\n"` at `0x63ec9bac`). All 5 pure-MMIO accessors `0x639f0198` (`+0x08`), `0x639f01c0` (`+0x00` read), `0x639f01d4` (`+0x00` write), `0x639f01fc` (`+0x1C/+0x20/+0x10` enable/disable), and `0x639f0238` (`+0x0C != 0`) replayed on units `4`, `5`, `10`, and null entry `6`.
- **`pbl_dcd` (`0x63e2e494`):** Entry `2 = 0xF388D000` replayed through `0x639efd0c` and `0x639efd58` (confirming `+0x48 == 0` on unit `2` vs `1` on units `10..13`).

### 4. `0xF3810000`, `0xF3811000`, `0xF3817000`, `0xF3910000`, `0xF3911000`, `0xF3917000` (`SPICA` 2D Bivariate Polynomial Engine Units 0 & 1) + `2F` Function `0x63a1b9f4`

- **Hardware function identified (`0x63d709c4`):** `0x63d709e2..0x63d70b2a` computes Q11 fixed-point 2D cubic bivariate polynomial monomials (`x`, `x^2 >> 11`, `x^3`, `x^2 y`, `x y`, `x y^2`, `y^2`, `y^3`) from 12-bit coordinates `(cfg[3], cfg[5])` and writes them into `+0x100..+0x148` of `0xF3810000` / `0xF3910000`, while `+0x34` (`0x1E`/`0x1F`) and `+0x38` (`0x27`/`0x28`) select `pbl_clkctl` (`0x63d66df8`) and `SYSV` (`0x63d671aa`) slots in `0x63a1ba50`.
- **`2F` function `0x63a1b9f4` (`SpicaHwAccess` init):** Replayed end-to-end across `unit = 0` (`0xF3810000`, `0xF3817000`, `0xF3811200..300`), `unit = 1` (`0xF3910000`, `0xF3917000`, `0xF3911200..300`), and invalid `unit = 2` (clearing `this+0x2C` and executing `0x63a1c234` with stock quiet `[0x64556594] = 0`) -> **`SPEC_READY`**.
- **Register methods replayed across both units:** `0x63a1ba50` (modes `0..3` up to pre-IRQ boundary `0x63a1baf6`), `0x63a1bba8`, `0x63a1bc7c`, `0x63a1bcec` (modes `1, 2`), `0x63a1bd70`, `0x63a1bddc`, `0x63a1be30` (`+0xF8 = 0, 1` with physical-address mode `+0x60 = +0x64 = 2` routing through pure leaf `0x63d708dc`), `0x63d709c4` (up to `0x63d70b42`), `0x63d70b4c`, `0x63d70b8a`, `0x63d70bb0` (`this` in `r0`), `0x63a1b638`, and direct `aif_drv` window writers `0x639afb84` / `0x639afbd0` on channels `0x33..0x38`.

### 5. `0xF3850000`, `0xF3851000`, `0xF3950000`, `0xF3951000` (`APL` Units 0 & 1) + 8 `2F` Functions (`0x63751296..0x6375160a`)

- Enumerates and replays **all 64 sub-functions** in `0x63751294..0x63751ff4` (covering 100% of `2F` functions `0x63751296`, `0x6375144a`, `0x63751492`, `0x637514de`, `0x6375152a`, `0x63751572`, `0x637515be`, and `0x6375160a` through original ARM `memcpy` `0x63ab8098` and `.rodata` table `0x63dfb778`) plus `0x6374f904` across all 4 selector branches `sel = 0` (`0xF3850000`/`0xF3851000`), `sel = 1` (`0xF3950000`/`0xF3951000`), `sel = 2` (`0xF3A50000`/`0xF3A51000`), and out-of-range `sel = 3` -> **4 MMIO pages and 8 `2F` functions `SPEC_READY`**.

### 6. `0xF3880000`, `0xF3881000`, `0xF3980000` (`RC0`/`RC2` `HV`/`H`/`V` & `AIF` Channels `25..28`) + `2F` Function `0x637570ec`

- **`0xF3880000` (`RC0`) & `0xF3980000` (`RC2`):** `.rodata` descriptors `0x63e2ec78` (`RC0_HV` `+0x2000`), `0x63e2ec2c` (`RC0_H` `+0x3000`), `0x63e2ecc4` (`RC0_V` `+0x6000`), `0x63e2eba4` (`RC2_HV` `+0x2000`), `0x63e2ea84` (`RC2_H` `+0x3000`), and `0x63e2eb58` (`RC2_V` `+0x6000`) use the same constructors `0x63a10a20`/`0x63a0fc5c`/`0x63a0fe2c` and 18-leaf bank `0x63d6e45a..0x63d6ea18` as `DST` (`E6003`), indexed by 14-entry selector `0x63a11060` (`0x63e2ed94`: indices `5..7 -> 0xF3880000`, `8..10 -> 0xF3980000`, `11..13 -> 0xF3500000`). Diagnostic dump `0x637570ec` is replayed up to `0x6393ff0c` -> **`DECOMPILED`**.
- **`0xF3881000`:** `aif_drv` channels `0x19..0x1C` (`25..28`: windows `0xF3881200`, `0xF3881300`, `0xF3881280`, `0xF3881380`), matching Live View transitions at `0xF3881200..0xF388125C` in `live-mmio-msc-vs-liveview.jsonl` (`E2291`), plus `0x636b5b76` and `0x636b5c5a` replayed end-to-end through `0x636c8f34`.

## Assumptions, Boundaries, and What Is Not Established

- **Boundaries:** `0x63a1ba50` is bounded at `0x63a1baf6` (before OSAL IRQ registration `0x63d7088a -> 0x635dcfa4`), `0x63d709c4` at `0x63d70b42` (before `arch_va_to_phys` `0x63c01d7c`), and `0x637570ec` at `0x6393ff0c` (`DECOMPILED`). None of the 13 `2F` functions promoted to `SPEC_READY` uses an intermediate stop or synthesized return.
- **Not established:** Optical/ISP meaning of individual `APL` coefficient tables, exact `RC0`/`RC2` vs `DST` pipeline stage wiring, and `arch_va_to_phys` translation when `SpicaEtcDriverWrapper` `address_mode != 2`.
