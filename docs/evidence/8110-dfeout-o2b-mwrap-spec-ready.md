# E8110 — DFE output path O2B: `Ofmt_Mwrap` zero-stub 4-binary linked replay (`O2B_formatter_output_mwrap.json`) (ILCE-6400 2.00)

- **Date:** 2026-12-02
- **Status:** Verified (offline 4-binary linked Unicorn Cortex-A9 execution on `av-cam.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko`, `stub_hits == []` across all replayed paths)
- **Domain / Shard:** `O2B` ([`docs/dfeout-map/shards/O2B_formatter_output_mwrap.json`](../dfeout-map/shards/O2B_formatter_output_mwrap.json))
- **Related:** `E8100`, `E8101`, `E4003`, `E4006`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `25,380` B | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `78,764` B | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `51,384` B | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| E8110 replay suite | [`tests/test_dfeout_o2b_mwrap_linked_replay.py`](../../tests/test_dfeout_o2b_mwrap_linked_replay.py) | tracked | Unicorn `UC_CPU_ARM_CORTEX_A9` via `OriginalFirmwareS2bLiroLinkedTests._build_vm()` |

Exact verification commands:

```bash
python -m unittest tests.test_dfeout_o2b_mwrap_linked_replay -v
python -m tools.research.knowledge_map build
python -m tools.research.dfeout_dashboard --out docs/dfeout-map
python -m tools.research.dfeout_dashboard --check --out docs/dfeout-map
python -m tools.research.render_dfeout_status --write
python -m tools.research.render_research_status --write
python -m unittest tests.test_dfeout_phase0 -q
python -m tools.research.ci_check --summary
```

## 2. Original-Code Unicorn Replays (`stub_hits == []`, Zero Stubbed Calls)

Using the 4-binary linked Unicorn VM (`OriginalFirmwareS2bLiroLinkedTests._build_vm()`), all three `E8100` interceptions (`0x6393ff0c` logger, `0x635dcfa4`/`0x635dcfc0` `liro.ko` lock/unlock, and `0x637856c8` Mwrap pre-check) are eliminated and execute natively (`stub_hits == []` on every real-firmware test):

- **Manager sub-object initialization for native `0x637856c8`:** Initializing `[0x641e3c04 + 0x0c..0x13]` (instance `0`) and `[0x641e3cac + 0x0c..0x13]` (instance `1`) to scratch sub-objects allows `0x637856c8` to run natively on both `precheck=1` (`[sub+0x10]=1`) and `precheck=0` (`[sub+0x10]=0` -> native `0x6393ff0c` logger).
- **All 6 `Ofmt_Mwrap` functions replayed across instances `0..1` (`0xFC0A7000`/`0xFC0A7400`) and sub-IDs `0..1`:**
  - `0x63785d98` (constructor): sets vtable `0x644fafa0`, `[this+4]` = `0xFC0A7000`/`0xFC0A7400`, `[this+8..9]` = `(inst, sub)`.
  - `0x63785c64` (slot `[0]` start): writes `0xFC0A0200 = 1 << (4 + inst)`, increments `0x64483b4e`/`0x64483b4f`, and writes `+0x00 = 1` (`sub=0`) or RMWs `+0x04 = 1` (`sub=1`).
  - `0x63cd9988` (slot `[6]` status): reads `+0x4c` (`sub=0`) or `+0x5c` (`sub=1`) bit 0.
  - `0x63785bd8` (slot `[7]` dump): reads `+0x14, +0x40, +0x50, +0x44, +0x54, +0x4c, +0x5c` and calls native `0x6393ff0c` with format string `0x63ef4061`.
  - `0x63785ddc` (stop): clears `+0x00 = 0` (`sub=0`), polls `+0x4c`/`+0x5c` bit 0 (also verified 1,001-read timeout logging `0x63ef40bf` natively), decrements `0x64483b4e`/`0x64483b4f`, writes `0xFC0A0204 = 1 << (4 + inst)` on `1 -> 0` transition, and logs `0x63ef40f3` natively when called at counter `0`.
  - `0x63785d28` (slot `[10]` force): writes `0xFC0A0200 = 1 << (4 + inst)`, sets counter to `1`, and writes `+0x00 = 1`, `+0x04 = 1`.
- **Slot `[3]` (`0x63cd9906`) across all 13 `0x637899bc` headers:** Replayed on `(inst=0, sub=0)` with `[arg+4]` set to each of the 13 `0x637899bc` headers (`0x6452c680..0x6452d1c0`), playing each header's `+0x38` 25-entry register script via `0x63789740` (`stub_hits == []`).
- **Registers and strings exercised:** All `38` `0xfc0a7000..0xfc0a70ec` (`29`) and `0xfc0a7400..0xfc0a745c` (`9`) registers in `O2B_formatter_output_mwrap.json` and all `3` Mwrap log format strings (`0x63ef4061`, `0x63ef40bf`, `0x63ef40f3`) were genuinely reached during the zero-stub replays.

## 3. Assumptions and Open Items

- MMIO reads use RAM-backed fixtures (`0`, `1`, or test-preset status bits), not live hardware captures.
- `Ofmt_OutSgc` (`outsgc-routing`, `0xfc0a7000` shared page, `8` functions, `0xfc0a7c00..0xfc0a7d20` registers) and `TrsSgc` (`0xfc00a000`, `10` functions, `30` registers, `5` strings) remain out of scope for Slice 7 (`E8110`).

## 4. Shard State Transitions (`O2B_formatter_output_mwrap.json`)

- **Promoted to `SPEC_READY` (with `"E8110"` added to `"evidence"`):**
  - Contracts (`2`): `mwrap-enable-sequence`, `mwrap-counter-semantics` (`LOCATED -> SPEC_READY`).
  - Functions (`6`): `0x63785d98` (`DECOMPILED -> SPEC_READY`), `0x63785bd8`, `0x63785c64`, `0x63785d28`, `0x63785ddc`, `0x63cd9988` (`LOCATED -> SPEC_READY`).
  - Registers (`38`): all `29` `0xfc0a7000..0xfc0a70ec` and `9` `0xfc0a7400..0xfc0a745c` registers (`LOCATED -> SPEC_READY`).
  - Strings (`3`): `0x63ef4061`, `0x63ef40bf`, `0x63ef40f3` (`LOCATED -> SPEC_READY`).
