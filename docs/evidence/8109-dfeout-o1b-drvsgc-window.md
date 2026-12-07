# E8109 — DFE output path O1B: `drvsgc-window-per-mode` (`0xFC0A1000`, `0x63789740`, and 144 `0xfc0a1304..0xfc0a1ed0` registers) (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Verified (offline original-code Unicorn Cortex-A9 execution on `av-cam.bin`, `stub_hits == []` across all replayed paths: `0x637899bc`, `0x63789740`, `Ifmt_LnkSgc` slot [3] `0x63783ca4`, `Img_imgSgc` slot [3] `0x63784c9c`, and DrvSGC window accessors `0x63cda926`/`0x63cda9a6`)
- **Domain / Shard:** `O1B` ([`docs/dfeout-map/shards/O1B_sensor_timing.json`](../dfeout-map/shards/O1B_sensor_timing.json))
- **Related:** `E8100`, `E8101`, `E8102`, `E4004`, `E0757:dfe`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| E8109 replay suite | [`tests/test_dfeout_o1b_drvsgc_window_replay.py`](../../tests/test_dfeout_o1b_drvsgc_window_replay.py) | tracked | Unicorn `UC_CPU_ARM_CORTEX_A9`, `UC_MODE_THUMB` |

Exact verification commands:

```bash
python -m unittest tests.test_dfeout_o1b_drvsgc_window_replay -v
python -m tools.research.knowledge_map build
python -m tools.research.knowledge_map check
python -m tools.research.render_research_status --write
python -m tools.research.render_research_status --check
python -m tools.research.dfeout_dashboard --check --out docs/dfeout-map
python -m tools.research.dfeout_dashboard --out docs/dfeout-map
python -m tools.research.render_dfeout_status --write
python -m tools.research.render_dfeout_status --check
python -m unittest tests.test_dfeout_phase0 -q
python -m tools.research.ci_check --summary
```

## 2. Original-Code Unicorn Replays (`stub_hits == []`, No Stubbed Logger)

All replays execute original `av-cam.bin` Thumb-2 instructions under `UC_CPU_ARM_CORTEX_A9` (`UC_MODE_THUMB`), hooking `0x635dc000..0x635e0000` and out-of-image addresses with zero stubbed calls (`stub_hits == []`, including unstubbed internal logger `0x6393ff0c`):

- **Drive-mode header lookup `0x637899bc(_, drive)`:** Replayed across all 256 drive IDs `0..255`, returning the exact 13 header records (`0x6452c680..0x6452d1c0`; 239 IDs map to default `0x6452c9dc`) with `stub_hits == []`.
- **Table-driven register script player `0x63789740(script_ptr)`:** Replayed directly on all 13 headers' `+0x08` (13 unit-0 scripts), `+0x0c` (`0x6452d1c0` unit-1 script), and `+0x18` (7 `Img_imgSgc` scripts) tables. Every `(addr, val)` pair executes in exact table order (`stub_hits == []`), covering all **144** distinct `0xfc0a1xxx` (`0xfc0a1304..0xfc0a1ed0`) registers on page `0xfc0a1000`.
- **`Ifmt_LnkSgc` slot [3] (`0x63783ca4`) clean completion:** With `[ARG+0]` and `[ARG+8]` populated (`[struct+0xc] == 0`), `0x63783ca4` plays each header's `+0x08` (unit 0, all 13 headers) or `+0x0c` (unit 1, `0x6452d1c0`) script in table order and returns cleanly at `0x63783dfc -> 0x63783e1c` without the `E8101` null-dereference fault (`stub_hits == []`).
- **`Img_imgSgc` slot [3] (`0x63784c9c`) clean completion:** Replayed on all 7 headers with non-null `+0x18` scripts (`0x6452c748`, `0x6452c914`, `0x6452cb58`, `0x6452cc48`, `0x6452cdec`, `0x6452cf7c`, `0x6452d0d0`), playing each `+0x18` script in table order and returning cleanly (`stub_hits == []`, unstubbed `0x6393ff0c`).
- **DrvSGC window accessors `0x63cda926` and `0x63cda9a6`:**
  - `0x63cda926(0xFC000000, 0x00000001)` writes `0x00000001` to `0xFC0A1500` (`stub_hits == []`).
  - `0x63cda9a6(0xFC000000, 0x00005678)` updates bits `[13:0]` (`bfi r3, r1, #0, #14`) of `0xFC0A1520` (`0xABCD0000 -> 0xABCD1678`, `stub_hits == []`).

## 3. Shard State Transitions (`O1B_sensor_timing.json`)

- **Promoted to `SPEC_READY`:**
  - Contract `drvsgc-window-per-mode`: `UNMAPPED -> SPEC_READY` (`evidence: ["E8109"]`).
  - Page `0xfc0a1000`: `UNMAPPED -> SPEC_READY` (`evidence: ["E8109"]`).
  - Function `0x63789740`: `LOCATED -> SPEC_READY` (`evidence: ["E8100", "E8101", "E8109"]`).
  - All `144` `0xfc0a1xxx` (`0xfc0a1304..0xfc0a1ed0`) registers: `LOCATED -> SPEC_READY` (`evidence: ["E8101", "E8109"]`).
