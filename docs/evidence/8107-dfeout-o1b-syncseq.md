# E8107 — DFE output path O1B: `syncseq-frame-boundary` (`0xFC080000` SyncSeq) (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Verified (offline original-code Unicorn Cortex-A9 execution on `av-cam.bin`, `stub_hits == []` across all replayed paths: `0x635c85f0`, `0x63787104`, `0x63787180`, `0x63cda80e`, `0x63cda826`, `0x63cda83a`, `0x63786fd0..0x63786fe6`, `0x63786ff0..0x63787100`, and 4-binary linked `0x639a79c8`)
- **Domain / Shard:** `O1B` ([`docs/dfeout-map/shards/O1B_sensor_timing.json`](../dfeout-map/shards/O1B_sensor_timing.json))
- **Related:** `E0757:dfe`, `E4006`, `E8104`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` (ILCE-6400 v2.00) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `38,940` B | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` (ILCE-6400 v2.00) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `65,276` B | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` (ILCE-6400 v2.00) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `73,860` B | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| E8107 replay suite | [`tests/test_dfeout_o1b_syncseq_replay.py`](../../tests/test_dfeout_o1b_syncseq_replay.py) | tracked | Unicorn `UC_CPU_ARM_CORTEX_A9` (`UC_MODE_THUMB`) |

Exact verification commands:

```bash
python -m unittest tests.test_dfeout_o1b_syncseq_replay -v
python -m tools.research.knowledge_map build
python -m tools.research.knowledge_map check
python -m tools.research.render_research_status --write
python -m tools.research.dfeout_dashboard --check --out docs/dfeout-map
python -m tools.research.dfeout_dashboard --out docs/dfeout-map
python -m tools.research.render_dfeout_status --write
python -m tools.research.render_dfeout_status --check
python -m unittest tests.test_dfeout_phase0 -q
python -m tools.research.ci_check --summary
```

## 2. SyncSeq Setup (`0x635c85f0`), Pure-MMIO Helpers, and 23 Leaf Accessors (`stub_hits == []`)

- **`SyncSeq_Setup` (`0x635c85f0(r0, r1)`):**
  - Looks up mode descriptor `sb = 0x637897c8([r1+0], 0)` and writes `0x00fffffc` to `0xFC080028` via `0x63787014`.
  - Computes frame interval ticks `H_total` (`[r0+0x38] * [r0+0x3c]` when `[r0+0x40] == 0`, scaled by `[r0+0x18]`) and compares against `floor([0x641e411c] * [r1+0x10] * 1000.0)` (`0x63ab4448`), writing `0xFC080038 = H_total` (`0x00125430` for `3120 * 385` @ `72 MHz`, `1000/59.94 ms`) via `0x63cda7b6`.
  - **Ext-trig enabled (`[r1+4] == 1`):**
    - Single-frame (`[r0+0xa4] == 1`): sets `sl = 0`, `fp = 0`, `r8 = 0`, `0xFC0800F4 = 0x00012B58` (`H_total - [r1+0xc] * [0x641e411c]`, clamped to `[0x11 .. H_total - 0x12]`), `0xFC080024 = 0`, `0xFC080040..0x0FC = 0`.
    - Multi-burst (`[r0+0xa4] == 3` with `[r0+0xa4] * H_total > [r1+0xc] * clk`): sets `sl = [r0+0xa4] - 1 = 2` in `[0x641e4118]`, writes `1` across `0xFC080040, 058, 070, 088, 0B8, 0C8, 0D8, 0E8`, `0xFC0800F8 = 3`, `0xFC0800FC = 1`, and `0xFC0800F4` to the remainder from `0x635d9d84`.
    - With `[sb+0x14]` pointing to `{1, 2, 3}`, writes `0xFC08006C = 3120`, `0xFC080084 = 6240`, `0xFC08009C = 9360` (clamped `>= 0x11`; defaults to `0x10` when `[sb+0x14] == 0`).
  - **Ext-trig disabled (`[r1+4] != 1`):** clears `0xFC080024`, `0xFC080040..0x0FC`, and `0xFC0800F4..0x0FC` to `0`.
- **Pure-MMIO helpers (`stub_hits == []`):**
  - `0x63787104(val)`: writes `0x10` to `+0x03C, +0x054, +0x06C, +0x084, +0x09C, +0x0B4, +0x0C4, +0x0D4, +0x0E4, +0x0F4`, clears bits `[23:16]` of `+0x01C`, and writes `0x00FFFFF0` to `+0x020`.
  - `0x63787180()`: writes `[0x641e4118]` to `+0x024`.
  - `0x63cda80e()`: pulses `+0x014 = 1`, `+0x028 = 0x40`, `+0x014 = 0`.
  - `0x63cda826()` / `0x63cda83a()`: read-and-write-back W1C helpers on `+0x104` / `+0x110`.
- **`RdcW1` constructor (`0x63786fd0..0x63786fe6`) and 23 SyncSeq leaf accessors (`0x63786ff0..0x63787100`):**
  - `0x63786fd0(obj)` initializes `[obj+0] = 0x644fb148` and `[obj+4] = 0xFC000000`.
  - All 23 12-byte-stride leaf accessors (`21` writers across `+0x014..+0x114` and `2` readers `0x637870d4` for `+0x108` and `0x637870f8` for `+0x114`) read/write their exact `0xFC080014..0xFC080114` registers.

## 3. Diagnostic Ring Capture (`0x639a79c8`, 4-Binary Linked, `stub_hits == []`)

- Under 4-binary linked execution (`av-cam.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko`), `0x639a79c8(0, 0)` with ring level `5` captures all `13` MMIO words (`0xFC080100..0xFC080114` -> tags `0x0100a007..0x0114a007`, `0xFC01E000..0xFC01E018` -> tags `0xe000a107..0xe018a107`, `0xFC020028` -> tag `0x0028a207`), and with ring level `0` emits zero records (`stub_hits == []`).

## 4. Shard State Transitions (`O1B_sensor_timing.json`)

- **Promoted to `SPEC_READY` (`evidence: ["E8107"]`):**
  - Contract `syncseq-frame-boundary`: `UNMAPPED -> SPEC_READY`.
  - Page `0xfc080000`: `UNMAPPED -> SPEC_READY`.
  - Functions `0x63786fd0` and `0x639a79c8`: `UNMAPPED -> SPEC_READY`.
  - All `23` `0xfc080014..0xfc080114` registers: `UNMAPPED -> SPEC_READY`.
