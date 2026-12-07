# E8104 — DFE output path O2C: `Camera::DFECore::RdcW0`/`RdcW1` contracts and `0xfc0e1000` negative finding (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Verified (offline original-code Unicorn Cortex-A9 execution on `av-cam.bin`, `stub_hits == []` for `RdcW0`/`RdcW1` ctors, `vtable[0]`, `vtable[1]`, `vtable[10]`, `vtable[11]`, and `Aif` type 3; `vtable[7]` stopped at logger `0x6393ff0c`)
- **Domain / Shard:** `O2C` ([`docs/dfeout-map/shards/O2C_rdcw0_aif_dma.json`](../dfeout-map/shards/O2C_rdcw0_aif_dma.json))
- **Related:** `E0757:dfe`, `E4003`, `E8103`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| E8104 replay suite | [`tests/test_dfeout_o2c_rdcw0_replay.py`](../../tests/test_dfeout_o2c_rdcw0_replay.py) | tracked | Unicorn `UC_CPU_ARM_CORTEX_A9` (`UC_MODE_THUMB`) |

Exact commands run:

```bash
python -m unittest tests.test_dfeout_o2c_rdcw0_replay -v
python -m tools.research.knowledge_map build
python -m tools.research.knowledge_map check
python -m tools.research.dfeout_dashboard --check --out docs/dfeout-map
python -m tools.research.dfeout_dashboard --out docs/dfeout-map
python -m tools.research.render_dfeout_status --write
python -m unittest tests.test_dfeout_phase0 -q
python -m tools.research.ci_check --summary
```

- `tests.test_dfeout_o2c_rdcw0_replay` passed (`5/5` tests in `0.251s`), executing original `av-cam.bin` instructions at `0x635c6000` with `stub_hits == []`.

## 2. Negative Finding for `0xfc0e1000` (`0xFC0E1100`)

- Full-image 32-bit literal scan and Thumb-2 `MOVT Rd, #0xfc0e` scan of `ILCE-6400 2.00 av-cam.bin` (`90d515cf...`) and `nflasha15_unpacked/kmod/*.ko` found **0** references to `0xFC0E1000..0xFC0E1FFF` (`0xFC0E1000` and `0xFC0E1100` absent).
- `docs/dfeout-map/live-mmio-m-mode.jsonl` also records `nonzero_count: 0` across `0xfc0e1000 + 0x100` (256 B) during live M-mode liveview.
- Therefore, page `0xfc0e1000` remains `UNMAPPED` (it cannot be promoted to `SPEC_READY` from `ILCE-6400` `av-cam.bin` replays). Instead, `Camera::DFECore::RdcW0` (`0x63786fb0`) programs **`0xFC0A8000`** (`0xFC000000 + 0xA8xxx`) and `Camera::DFECore::Aif` type 3 (`0x637801cc(3, 0)`) programs **`0xFC0A9000`** (`+0x200 = 0xFC0A9200`).

## 3. Verified `O2C` Contracts (`3` Contracts -> `SPEC_READY`)

### 3.1 `rdcw0-arm-sequence` (`SPEC_READY`)

Replayed `Camera::DFECore::RdcW0` (`0x63786fb0`, vtable `0x644fb0d8`), `RdcW1` (`0x63786fd0`, vtable `0x644fb148`), and `Aif` type 3 (`0x637801cc(3, 0)`, vtable `0x644fac30`) with `stub_hits == []`:

- **`RdcW0` (`[this+4] = 0xFC000000`)**:
  1. `vtable[11]` (`0x63cda33e`, called first by `vtable[10]` `0x63786b80`) disables inactive sub-blocks (`0xFC0A8704 = 1`, `0xFC0A8804 = 1`, `0xFC0A8900 = 1`), programs the DfeTop crossbar (`0xFC0A0504`, `0xFC0A0564`, `0xFC0A0560`, `0xFC0A0500`), and clears the active sub-block disable bit (`0`).
  2. `vtable[10]` (`0x63786b80(this, cfg)` where `cfg = {u32 mode, u32 w, u32 h}`) writes `0xFC0A8014[1:0]` (`0` for mode `0`, `1` for modes `2/7`, `2` for modes `1/4/5/6`, `3` for mode `3`) and configures:
     - **Modes `1, 4, 5, 6` (`0xFC0A8800` sub-block):** `0xFC0A8810 = ((h - 1) << 16) | ((w >> 2) - 1)` (`0x01DF0437` for `1920x1080`), 7 `.rodata` words to `0xFC0A8828..0xFC0A8840`, and RMW `0xFC0A8800[16] = 1` (`0x10000`).
     - **Modes `2, 7` (`0xFC0A8700` sub-block):** `0xFC0A8714 = ((w * h) >> 5) - 1` (`0xFD1F` for `1920x1080`), `0xFC0A8700 = (mode == 7 ? 0x100 : 0)`, `0xFC0A8734 = 0x28A0` (mode `7` only), and `0xFC0A8720..0xFC0A8730` (`0x0C8007D0`, `0x1FA41644`, `0x1C200FA0`, `0x2F2B2742`, `0x00030000`).
     - **Mode `3` (`0xFC0A8900` sub-block):** `0xFC0A890C = 1`, `0xFC0A8910 = ((h - 1) << 16) | ((w >> 4) - 1)` (`0x00770437` for `1920x1080`).
  3. `vtable[0]` (`0x63cda2d4`) starts/arms by writing `0xFC0A8700 = 0x100` (`RdcW1` `0x63cda314` writes `0xFC0A8A00 = 0x100`).
  4. `vtable[1]` (`0x63cd9cba`) stops by calling `vtable[11](this, 0)` (setting `0xFC0A8704 = 1`, `0xFC0A8804 = 1`, `0xFC0A8900 = 1`, `0xFC0A0504 = 0x1C0`, `0xFC0A0564 = 0x1C0`; `RdcW1` sets `0xFC0A8A04 = 1`, `0xFC0A8B04 = 1`, `0xFC0A0504 = 0xE00`, `0xFC0A0564 = 0xE00`).
- **`Aif` type 3 (`[this+4] = 0xFC0A9000`, channel `0` at `0xFC0A9200`)**:
  - `vtable[0]` (`0x63cd6b94`) writes `0xFC0A9000 = 4`, then `2`.
  - `vtable[1]` (`0x63cd6da2`) RMW-clears `0xFC0A9204` and `0xFC0A9200`, writes `0xFC0A9204 = 0x40000000`, and reads `0xFC0A9204`, `0xFC0A9208`, `0xFC0A9210`.
  - `vtable[2]` (`0x637800bc`) polls `0xFC0A9204`/`0xFC0A9200`/`0xFC0A9208` and writes `0xFC0A9200 = 1` (start).

### 3.2 `rdcw0-wp-advance-condition` (`SPEC_READY`)

From the replayed `RdcW0` (`0xFC0A8000`) and `Aif` type 3 (`0xFC0A9200`) sequences:

- **`RdcW0` (`0xFC0A8000`):** DfeTop crossbar `0xFC0A0504` / `0xFC0A0564` must be routed away from the stop value (`0x1C0`), the matching `0xFC0A0500` / `0xFC0A0560` enable bit must be set (`0x40` for modes `2/7`, `0x80` for modes `1/4/5/6`, `0x100` for mode `3`), the active sub-block disable bit (`0xFC0A8704` / `0xFC0A8804` / `0xFC0A8900`) must be `0`, `0xFC0A8014[1:0]` must match the active sub-block (`1`, `2`, or `3`), and the arm bit (`0xFC0A8700` bit 8 `0x100` or `0xFC0A8800` bit 16 `0x10000`) must be asserted.
- **`Aif` type 3 (`0xFC0A9200`):** `0xFC0A9000` must be initialized (`4 -> 2` via `vtable[0]`), `0xFC0A9204` set (`0x40000000` via `vtable[1]`), and `0xFC0A9200` started (`0x1` via `vtable[2]`).

### 3.3 `rdcw0-writer-select` (`SPEC_READY`)

- In `ILCE-6400 2.00 av-cam.bin`, `0xFC0E1100` (`0xfc0e1000`) is absent; `0x63780ed4` (`0x63781520..0x637815be`) constructs both `Aif` (`0x637801cc`) and `RdcW0` (`0x63786fb0`, `0xFC0A8000`) / `RdcW1` (`0x63786fd0`, `0xFC0A8000`) and passes `RdcW0` to `0x63781cb4`.
- Within `RdcW0`, `mode` (`0..7` at `[cfg+0]`) selects the active sub-writer and DfeTop crossbar (`0xFC0A0500/04/60/64`):
  - `mode == 0` (or `> 7`): all disabled (`0xFC0A0504 = 0x1C0`, `0xFC0A0564 = 0x1C0`, `0xFC0A8014[1:0] = 0`).
  - `mode in {1, 4, 5, 6}`: `0xFC0A8800` sub-writer (`0xFC0A0504 = 0x140`, `0xFC0A0500 = 0x80`, `0xFC0A8014[1:0] = 2`).
  - `mode in {2, 7}`: `0xFC0A8700` sub-writer (`0xFC0A0504 = 0x180`, `0xFC0A0500 = 0x40`, `0xFC0A8014[1:0] = 1`).
  - `mode == 3`: `0xFC0A8900` sub-writer (`0xFC0A0504 = 0xC0`, `0xFC0A0500 = 0x100`, `0xFC0A8014[1:0] = 3`).

## 4. `vtable[7]` Status Loggers (`2` Strings -> `DECOMPILED`)

- `RdcW0::vtable[7]` (`0x63786568`) reads `0xFC0A8014 & 3` via `0x63cd9e18` and tail-calls `0x6393ff0c(0x63ef42a3, val & 3)`.
- `RdcW1::vtable[7]` (`0x63786588`) reads `0xFC0A8018 & 3` via `0x63cd9e32` and tail-calls `0x6393ff0c(0x63ef42b0, val & 3)`.
- Because `0x6393ff0c -> 0x6393f794` calls `osal_uipc.ko` (`0x635dd4ac`), Unicorn execution stopped at logger entry `0x6393ff0c`; strings `0x63ef42a3` and `0x63ef42b0` are graded `DECOMPILED` (not `SPEC_READY`).

## 5. Assumptions and What Remains Open in `O2C`

- **Assumptions / fixtures:** MMIO pages `0xFC0A0000`, `0xFC0A8000`, `0xFC0A9000` are backed by zero-initialized Unicorn RAM; `RdcW0`/`RdcW1` `vtable[10]` was replayed with synthetic `(mode, 1920, 1080)` structs across `mode = 0..8`.
- **Open in `O2C`:**
  - `0xfc0e1000` (`RdcW0 standalone writer 0xFC0E1100`, from `ZV-E10`/`E0757:dfe`) remains `UNMAPPED` in `ILCE-6400 2.00 av-cam.bin`.
  - Remaining `95` `O2C` DFE-path strings remain `UNMAPPED`.
