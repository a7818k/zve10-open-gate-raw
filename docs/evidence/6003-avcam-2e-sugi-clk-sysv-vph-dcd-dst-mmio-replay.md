# E6003: Shard 2E — Original-Code Unicorn Replays Closing All 10 Remaining MMIO Pages (`0xF3400000`, `0xF3402000`, `0xF3440000..0xF3445000`, `0xF3502000..0xF3506000`) to `SPEC_READY`

- **Date:** 2026-11-29
- **Status:** `SPEC_READY` (10 MMIO pages in `S2E_display_audio.json` promoted `LOCATED -> SPEC_READY`, completing `26/26` = **100%** of `2E` MMIO pages) and `DECOMPILED` (`2E` function `0x6375704c` promoted `UNMAPPED -> DECOMPILED`)
- **Domain:** `2E` (`docs/avcam-map/shards/S2E_display_audio.json`)

## Inputs and Tool Provenance

- **Firmware image:** ILCE-6400 v2.00 `av-cam.bin`, `16,674,456` B, ORIL v4 load base `0x635c6000`, `SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Live-camera MMIO captures (offline cross-check, no live camera accessed in this slice):** `docs/avcam-map/live-mmio-msc.jsonl` and `docs/avcam-map/live-mmio-msc-vs-liveview.jsonl` (`E2291`, `0xf3402000` and `0xf3440000`)
- **Static & dynamic tools:** Python 3, `capstone 5.0.7` (`CS_ARCH_ARM`, `CS_MODE_THUMB`), `unicorn 2.1.4` (`UC_ARCH_ARM`, `UC_MODE_THUMB`)
- **Verification suite:** `tests/test_avcam_s2e_remaining_mmio_replay.py` (`.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2e_remaining_mmio_replay -v`)

## Prior Map State and Scope

`knowledge_map query` checked `0xf3400000` (`C24`/`E0757:dfe`, `C211`/`E1918` ORIL `entry(pre)`), `0xf3440000` (no map entry; shard notes cite `E1807`), and `0xf3502000` (no map entry). Prior shard notes also cite `E0778` (`0xF3402000`), `E1787`/`E0715`/`E0755` (`0xF3441000`), and `E1843` (`0xF3400000`, `0xF3442000`, `0xF3443000`). No claim was retracted; one manual immediate misread in `E1843`'s note on `0x639f2de8` case `1` (`0x1000` written to `0xF3400010`, previously transcribed as `0x400`) was caught and refined by Unicorn execution.

## Whole-Image Reference Audit & Bounded Original-Code Unicorn Replays

Every replay in `RealImageS2ERemainingMmioTests` executes unmodified `av-cam.bin` Thumb-2 instructions with **zero** synthesized or stubbed callee returns on the 10 graded MMIO contracts:

### 1. `0xF3400000` (`SUGI_CLK` / `pbl_clkctl`) and `0xF3402000` (`SYSV` master frame clock)

- **Offset-accessor bank (`0x63d66a38..0x63d66a78`):** `0x63d66a3c` (`sub.w r0, r0, #0xcc00000` -> `0xF3400000 + offset`) reads via `0x63d66a38` (`ldr r0, [r0]; bx lr`); `0x63d66a44`, `0x63d66a4c` and `0x63d66a62` add `0xF3400000` (or `0xF3000000`) and branch to posted-write helper `0x639f04c4`, which stores `r1` to `[r0]` and writes the readback word to `*0x645ac92c` (`0x6438d644`).
- **`0xF3400000` (`pbl_clkctl` 85-case `TBH` switch `0x639f2de8` + ORIL `entry(pre)` + `pbl_htp` + SA clock writers):**
  - Whole-image literal and `MOVT #0xF340` (`0` hits) scans confirm all `0xF3400xxx` accesses route through `0x639f2de8`, `0x63d67054`/`0x63d67058`, ORIL `entry(pre)` `0x635dc810 -> 0x635dc708`, SA clock writers `0x63a6c6f0`/`0x63a6c728`, `0x63d6a282`/`0x63d6a2c0` (`E6001`), and `0x63778874`/`0x637790f0`.
  - Unicorn replays all **86** inputs (`case_idx = 0..0x54` + out-of-range `0x55`) of `0x639f2de8` end-to-end with the one-shot init guard `[0x64495a0a] = 1` (`0x639f3fa0`), hardware PLL status bits seeded on all 5 CXD90045 PLL blocks (`0xF2A01000`, `0xF2A11000`, `0xF2A12000`, `0xF2A21000`, `0xF2A22000`: `+0x004 = 1` divider-ready, `+0x02C = 2` PLL-locked), and hardware self-clear on the `+0x030` apply-trigger registers after the first status-poll loop iteration (exercising both taken and fall-through branches of `0x63d66b4e` and inline PLL polls `0x639f39ec..0x639f3e60`), plus both chip-revision branches (`[0x64555f60] == 0x50000` and default) on PLL case `0x14`.
  - **Refinement to `E1843`:** Unicorn execution proves case `1` (`0x639f2e9e`) leaves `+0x010 = 0x1000` (not `0x400`) and `+0x210 = 0x10` on `0xF3400000`.
  - Also replayed: `0x635dc708(0xF3400060, 0x15)` and `pbl_htp_set_sg`/`pbl_htp_get_sg` leaf pair `0x63d67058(0, 0x77)` / `0x63d67054(0) -> 0x77`.
- **`0xF3402000` (`SYSV` master frame clock + live-oracle alignment):**
  - `live-mmio-msc.jsonl` (`E2291`) records live hardware `0xf3402000` words `+0x004 = 0x00000100`, `+0x01c = 0x00000007`, `+0x020 = 0x00000001`, `+0x02c = 0x0002bfe6`, and `live-mmio-msc-vs-liveview.jsonl` records Live View transitions at `+0x028`, `+0x03c`, `+0x094`, `+0x098`.
  - Unicorn replays the `0x63d6705c..0x63d671a0` SYSV register wrappers (`+0x010`, `+0x014`, `+0x018`, `+0x01C` `& 7` matching live `0x7`, `+0x020` `& 1` matching live `0x1`, `+0x024` `& 1`), the `+0x02C` sign-magnitude 21-bit + bit-31 enable encoder/decoder/enable-reader (`0x63d670f8`, `0x63d67124`, `0x63d67142`: positive `0x0002BFE6` matching live `0x0002bfe6` and negative `-0x0002BFE6 -> 0x9002BFE6`), the `+0x144` RMW `0x639eddb8` (`(old & ~0x3F) | 0x21`), and all 10 SA-SYSV writers `0x63a6c760..0x63a6c7cc` (`+0x120..+0x17C`).

### 2. `0xF3440000`, `0xF3441000`, `0xF3445000` (`VPH` master, channel descriptors, and 11-bit halfword tables)

- Whole-image literal and `MOVT #0xF344` (`0` hits) scans show all register-level `0xF3440xxx`, `0xF3441xxx` (`0xF3441000..0xF3441E5C`) and `0xF3445xxx` (`0xF3445400..0xF34454E0`) accesses live in the contiguous **1,210-leaf** VPH register bank `0x63a23678..0x63a288fe` plus packed-table helpers `0x63d786c6`/`0x63d78728` (`0xF3440600`/`0xF3440B00`), OSD stride helper `0x63a47ffa..0x63a48028` (`E1787`), and 3x33-halfword packer `0x63d79612` (`0xF3445400`/`+0x450`/`+0x4A0`, `E1807`).
- Unicorn enumerates and executes **all 1,210 leaf functions** in `0x63a23678..0x63a288fe` end-to-end with stack-balance verification, plus `0x63d786c6`, `0x63d78728`, and `0x63d79612`, and offline tests verify live hardware `0xf3440000` capture words (`+0x000 = 0x00000101`, `+0x004 = 0x00000101`, `+0x028 = 0x00000111` in `live-mmio-msc.jsonl`).

### 3. `0xF3442000` and `0xF3443000` (`pbl_dcd` units 10 and 11)

- Whole-image scans confirm `0xF3442000` and `0xF3443000` are entries `10` and `11` of the 16-entry `pbl_dcd` base table `0x63e2e494` (duplicate `0x63e2e4d4`), driven by the 8 pure-MMIO accessors `0x639efd0c..0x639efe5c` plus the `+0x004` status read in `0x63a2b4d8`.
- Unicorn replays all 8 `pbl_dcd` accessors across unit `2` (`0xF388D000`, verifying `+0x48 == 0`), unit `10` (`0xF3442000`, verifying `+0x48 == 1`), and unit `11` (`0xF3443000`, verifying `+0x48 == 1`): `0x639efd0c` (`+0x38=1, +0x3C=0, +0x40=3, +0x44=4, +0x48=0, +0x4C=0x02297F80`), `0x639efd58` (8-byte descriptor -> `+0x18`, `+0x24`, `+0x28`, `+0x2C`, `+0x30 = b6>>2`, `+0x34 = b7>>2`), `0x639efda4` (`+0x08`), `0x639efdcc`/`0x639efde0` (`+0x00`), `0x639efe08` (`+0x1C/+0x20/+0x10` enable/disable), `0x639efe44` (`+0x0C != 0`), and `0x639efe5c` (`+0x48 = val != 0`).

### 4. `0xF3502000` (`DST_HV`), `0xF3503000` (`DST_H`), `0xF3506000` (`DST_V`) and `2E` Function `0x6375704c`

- **Writers discovered beyond `E1843` / initial `LOCATED` notes:** While the `0x63757048` diagnostic dump only reads `+0x000`, `+0x008`, `+0x028`, `+0x02C`, `+0x0A0`, `+0x0A8`, tracing `0xF3500000` descriptors in `.rodata` uncovers the runtime `DST` driver constructors and descriptors:
  - `DST_HV`: constructor `0x63a10a20(obj, 0x63e2e9b0)` sets `obj[1] = 0xF3500000`, `obj[2] = 0x00002000` (`0xF3502000`)
  - `DST_H`: constructor `0x63a0fc5c(obj, 0x63e2ebf0)` sets `obj[0x22] = 0xF3500000`, `obj[5] = 0x00003000` (`0xF3503000`)
  - `DST_V`: constructor `0x63a0fe2c(obj, 0x63e2eb1c)` sets `obj[0x22] = 0xF3500000`, `obj[5] = 0x00006000` (`0xF3506000`)
  - Shared inner register bank `0x63d6e45a..0x63d6ea2e`: posted-write/RMW leaf methods on `inner_obj + 8` / `inner_obj + 0x18` covering `+0x00` (start), `+0x08`, `+0x0C`, `+0x14`, `+0x18`, `+0x1C`, `+0x20`, `+0x24`, `+0x28` (`in`), `+0x2C` (`out`), `+0x34`, `+0x44`, `+0x50`, `+0x54`, `+0xA0` (`in_cnt`), `+0xA8` (`out_cnt`).
- Unicorn replays all three constructors (`0x63a10a20`, `0x63a0fc5c`, `0x63a0fe2c`) and all 18 inner leaf methods (`0x63d6e45a..0x63d6e520`, `0x63d6e9c8..0x63d6ea18`) across `0xF3502000`, `0xF3503000`, and `0xF3506000` with zero synthesized returns (`SPEC_READY` on all 3 MMIO pages).
- **`2E` function `0x6375704c` (true entry `0x63757048`, size `160` B, `0x63757048..0x637570c7`):** Reads `+0x000` (`strt`), `+0x008 >> 24` (`status`), `+0x028` (`in`), `+0x02C` (`out`), `+0x0A0` (`in_cnt`), `+0x0A8` (`out_cnt`) from `0xF3502000` (`"FW: DST_HV ..."`, `0x63ee944a`), `0xF3503000` (`"FW: DST_H ..."`, `0x63ee9491`), and `0xF3506000` (`"FW: DST_V ..."`, `0x63ee94d8`), passing each 7-argument tuple to `0x6393ff0c` (`vsnprintf` + ring/UART writer `0x6393f794`). Because `test_dst_hv_h_v_f3502_f3503_f3506_ctors_leaves_and_dump_0x6375704c` stops at `0x6393ff0c` to inspect arguments rather than executing `0x6393f794` end-to-end, `0x6375704c` is graded **`DECOMPILED`** (not `SPEC_READY`).

## Assumptions, Boundaries, and What Is Not Established

- **Assumptions:** CXD90045 PLL lock (`+0x02C` bit 1), divider-ready (`+0x004` bit 0), and `+0x030` apply-trigger self-clear on `0xF2A01000..0xF2A22000` are modeled as MMIO hardware register responses (zero function returns are synthesized).
- **Not established:** Analog PLL frequency formulas in Hz, physical meaning of `pbl_dcd` ("DCD") and `DST` ("DST_HV"/"DST_H"/"DST_V", likely distortion/scaler/2D DMA stages), and end-to-end execution of `0x6393ff0c -> 0x6393f794` inside `0x6375704c` (left at `DECOMPILED`).
