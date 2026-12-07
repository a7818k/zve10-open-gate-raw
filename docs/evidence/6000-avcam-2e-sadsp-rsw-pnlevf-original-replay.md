# E6000 - `av-cam.bin` shard 2E: bounded original-code Unicorn replay of SA DSP, ABB RSW and `PNLEVF` spans

- **Date:** 2026-11-29
- **Scope:** 100 % offline static + Unicorn 2.1.4 original-code execution against the
  packaged ILCE-6400 v2.00 ORIL image `av-cam.bin` (`0x635c6000` base), cross-checked
  against the committed policy-verified hardware snapshot `docs/avcam-map/live-mmio-msc.jsonl`
  (`E2291`). No live camera, USB, `/dev/mem` or SD access was performed in this run.
- **Status:**
  - **Five SA DSP core register pages (`0xF34A0000`, `0xF34B0000`, `0xF34C0000`,
    `0xF35C0000`, `0xF35D0000`) `DECOMPILED` -> `SPEC_READY`:** whole-image literal and
    Thumb-2 `MOVT` scans confirm zero `MOVT` sites for `0xF34A..0xF34C` / `0xF35C..0xF35D`
    and confirm every instruction-level loader lies in the 39-accessor SA DSP bank
    `0x63a6c804..0x63a6d238` (`E2815`). All 890 Thumb instructions of the 39 accessors
    and all instructions of the 5-core ID verifier `0x63a6fdcc..0x63a6ffe2` (including its
    `0xF3400000` per-core bracket callees `0x63a6c670`, `0x63a6c6ac`, `0x63a6c6e8`,
    `0x63a6c724`) run as original code in Unicorn with **zero synthesized callee returns**
    (2,814 bounded runs). One bit-width refinement over `E2815`: `0x63a6c848` masks
    `+0x004` with `and r0, r0, #1` at `0x63a6c86e` (1-bit read, matching the page notes).
  - **AudioIp ABB `RSW` routing-switch page (`0xF3428000`) `DECOMPILED` -> `SPEC_READY`:**
    whole-image literal and `MOVT` scans over all 16,674,456 bytes find 24 aligned words
    in `0xF3428000..0xF3428FFF`, all at `0x639e933c..0x639e94e0`, and zero `MOVT #0xF342`
    instructions in `0x635c6000..0x63dd6000`. Every instruction of the three `2E` RSW
    index spans (`0x639e92f8` [true start `0x639e92f0`], `0x639e9468`, `0x639e94c8`
    including trailing leaf `0x639e94e4`), the `0x63d635xx` field splitters and the
    preset applier `0x639e92b4` runs as original code in Unicorn with **zero synthesized
    callee returns**, reproducing the live ILCE-6400 hardware word `0xF3428000 + 0x000 =
    0x00001000` (`E2291` `live-mmio-msc.jsonl` / `live-mmio-msc-vs-liveview.jsonl`).
  - **Six `2E` attributed functions promoted to `SPEC_READY`:** `0x63a6cd3e`,
    `0x63a6cf56`, `0x639e92f8`, `0x639e9468`, `0x639e94c8` (`DECOMPILED` -> `SPEC_READY`)
    and `0x63a9ecdc` (`PNLEVF` test dispatcher, true start `0x63a9ecd8`, `UNMAPPED` ->
    `SPEC_READY`, previously replayed for the tag grade in `E1969` without updating the
    `2E` function counter). Index spans `0x63a6c62c` (head `0x63a6c628` calls `0x635dd5c4`)
    and `0x63a6d1ae` (tail `0x63a6d278` calls `0x635dd4ac`/`0x635dd3e8`) remain
    `DECOMPILED` because those service thunks are not replayed here.
- **Related:** [E2815](2815-avcam-2e-sa-dsp-accessor-bank-and-page-coverage.md),
  [E1980](1980-avcam-2e-audioip-abb-rsw-routing-switch-page.md),
  [E1969](1969-avcam-glee-reg-pnlevf-sio-tag-replay.md),
  [E0776](0776-avcam-display-sample-and-raw-geometry.md),
  [E0532](0532-qemu-a6400-sa-dsp-and-craw-models.md),
  [E0699](0699-qemu-a6400-sa4-jpeg-exif-isp-pipeline.md).

## 1. Input and Tool Provenance

| Artifact / Tool | Identity |
| --- | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `docs/avcam-map/live-mmio-msc.jsonl` (`E2291` live hardware oracle) | `abb_rsw_f3428` (`0xf3428000`): nonzero word `+0x000 = 0x00001000` (identical in MSC and LiveView) |
| Disassembler & CPU emulator | Capstone `5.0.7` (`CS_ARCH_ARM`, `CS_MODE_THUMB`), Unicorn `2.1.4` (`UC_ARCH_ARM`, `UC_MODE_THUMB`) |
| Reproducible test suite | `tests/test_avcam_s2e_sadsp_rsw_replay.py` (includes synthetic Thumb-2 offline CI fixtures) |

## 2. Exact Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2e_sadsp_rsw_replay -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Whole-Image Reference Scans and Original-Code Replay Contracts

### 3.1 Five SA DSP Core Pages (`0xF34A0000`, `0xF34B0000`, `0xF34C0000`, `0xF35C0000`, `0xF35D0000`)

1. **Whole-image scan:** complementing `E2815`'s aligned-word PC-relative `LDR` scan, a
   halfword sweep across the entire code region `0x635c6000..0x63dd6000` for Thumb-2
   `MOVT` encodings (`(hw1 & 0xFBF0) == 0xF2C0`) with upper 16-bit immediates
   `{0xF34A, 0xF34B, 0xF34C, 0xF35C, 0xF35D}` returns **0 hits**. Every instruction-level
   loader of all five pages is contained in the 39-accessor bank `0x63a6c804..0x63a6d238`.
2. **39-accessor bank (`0x63a6c804..0x63a6d238`, 890 instructions):**
   - Core selector `r0`: `1 -> 0xF34B0000`, `2 -> 0xF34C0000`, `3 -> 0xF35C0000`,
     `4 -> 0xF35D0000`, any other `u32` (`0`, `5`, ...) `-> 0xF34A0000`.
   - Replayed across 6 core values (`0..5`), 2 initial register fills (`0x00000000`,
     `0xFFFFFFFF`) and 6 operand patterns (`0, 1, 2, 3, 4, 0x5A`), totaling **2,808
     native returns**.
   - Recursive-descent CFG verification confirms **890 / 890 instructions executed**
     with balanced `SP`, return to `LR`, and exact RMW bit preservation, byte zero-extension
     (`uxtb`), bit-0 mask (`0x63a6c848`: `ldr r0, [r0, #4]; and r0, r0, #1; bx lr`) and
     `4 * (n & 3)` word-array indexing (`+0x0F0`, `+0x110`, `+0x120`, `+0x150`, `+0x160`,
     `+0x210`, `+0x220`).
   - Index spans `0x63a6cd3e` (`0x63a6cd3c..0x63a6cf54`, 8 pure-leaf accessors) and
     `0x63a6cf56` (`0x63a6cf54..0x63a6d1ac`, 9 pure-leaf accessors) contain zero external
     calls and are 100 % covered as original code (`DECOMPILED` -> `SPEC_READY`).
3. **5-core ID verifier `0x63a6fdcc` (`0x63a6fdcc..0x63a6ffe2`):**
   - Calls `0x63a6c724(0..4, 0x11)` and `0x63a6c670(0..4, 5)` on `0xF3400000` per-core
     slots, reads `+0x0F0..+0x0FC` of cores `0..4` via `0x63a6cb6c` into BSS buffers
     `0x643a0428`, `0x643a0418`, `0x643a03f4`, `0x643a0438`, `0x643a0404`, calls
     `0x63a6c6ac(0..4, 5)` and `0x63a6c6e8(0..4, 0x11)`, compares against packaged `.rodata`
     16-byte strings `ZMA0V1.0SA5_V1.0` (`0x63f5f3b6`), `ZMA1V1.0SA5_V1.0` (`0x63f5f3e9`),
     `SA0_V1.0SA5_V1.0` (`0x63f5f3c7`), `SA1_V1.0SA5_V1.0` (`0x63f5f3d8`), and
     `SA1_V1.0SA5_V1.0` (`0x63f5f3fa`), and stores mismatch byte `0` (all match) or `1`
     (any mismatch) through GOT slot `0x645abbdc` (`0x644d27d4`).
   - Replayed across **6 full-function runs** (all-match -> `0`, plus single-byte mismatch
     on each core `0..4` -> `1`), executing 100 % of `0x63a6fdcc..0x63a6ffe2` with zero
     synthesized returns.

### 3.2 AudioIp ABB `RSW` Page (`0xF3428000`) and Spans `0x639e92f8`, `0x639e9468`, `0x639e94c8`

1. **Whole-image scan:** across all 16,674,456 bytes of `av-cam.bin`, exactly **24**
   4-byte-aligned words fall in `0xF3428000..0xF3428FFF`, all at `0x639e933c..0x639e94e0`,
   and **0** `MOVT #0xF342` instructions exist in `0x635c6000..0x63dd6000`.
2. **Packaged table and live-hardware verification of `+0x000` (`0x639e92f0` -> `0x639e93e8`):**
   - `0x639e92f0` (true entry 8 bytes before index start `0x639e92f8`) reads GOT slot
     `0x645a65f0`, whose packaged pointer `0x63e2b824` addresses a 596-entry (`0x254`)
     12-byte `.rodata` table. Entry 577 (`0x63e2e330`) holds `{0x0069021d, 0x000002cc, 1}`.
   - On the packaged table, `0x639e92f0(rec)` advances `577` iterations, adds `0x2cc`
     (`w1 & ~3`) to `rec`, and calls `0x63d635fe -> 0x639e93e8`, which reads `0xF3428000`
     via `0x63d63592`, inserts bytes `0..4` into bits `1:0`, `5:4`, `8`, `9` and `12` with
     `bfi`, and writes back via `0x63d6358e`.
   - Supplying `{0, 0, 0, 0, 1}` at `rec + 0x2cc` produces `0x00001000` at `0xF3428000`,
     matching the policy-verified live camera register word `0x00001000` in
     `docs/avcam-map/live-mmio-msc.jsonl` (`E2291`). Supplying `{3, 2, 1, 0, 1}` over
     `0xFFFFECAC` produces `0xFFFFFDAF` (preserving untouched bits). Supplying a zeroed
     596-entry table exercises the not-found exit at `0x639e931e..0x639e9326` without
     writing `0xF3428000`.
3. **21 per-register stubs (`0x639e9334..0x639e945c`), presets (`0x639e92b4`), guard
   (`0x639e9468`), clear (`0x639e94c8`) and trailing leaf (`0x639e94e4`):**
   - All 21 stubs write their exact target offsets (`+0x100..+0x118`, `+0x200`, `+0x300`,
     `+0x480`, `+0x580`, `+0x600..+0x614`, `+0x700..+0x708`, `+0x900`) via original
     `0x63d6358e`.
   - `0x639e92b4(0)` and `0x639e92b4(1)` execute all `0x63d635xx` field splitters and
     `0x639e9468` on the packaged `0x645544cc` presets, returning `0` with zero guard
     diagnostics.
   - `0x639e9468` with disallowed route `sel[0] = 2` against guard `0x04284803` calls
     original logger stub `0x63c154f4` (`0x63f5580b`, `0xF3428800`, `0x04284803`), writes
     `0` to `+0x800`, writes `1 << 1` to `+0x804` for allowed `sel[1] = 1`, and returns `1`.
   - `0x639e94c8` zeroes all 27 output-select registers `+0x800..+0x868`. Trailing leaf
     `0x639e94e4..0x639e94f0` inside `0x639e94c8..0x639e94fc` reads GOT slot `0x645ac160`
     (`0x644ff1e0`) and stores `0x644ff1e8` to `[r0]`.
   - 100 % of decoded instructions across `0x639e92f8`, `0x639e9468` and `0x639e94c8`
     execute as original code with zero synthesized returns (`DECOMPILED` -> `SPEC_READY`).

### 3.3 Prior-Replay Function Counter Sync: `0x63a9ecdc` (`PNLEVF` Dispatcher)

`git grep 63a9ecd` confirms `0x63a9ecdc` (true start `0x63a9ecd8`, `90` bytes, `2E`
domain) was replayed across all four mode branches in `E1969` when promoting the `PNLEVF`
tag to `SPEC_READY`, and was never counted in `S2E`'s `functions` tally (all 22 previously
counted `2E` functions come from `E1975` [8], `E1980` [4], `E2030` [2], `E2075` [3],
`E2810` [1] and `E2815` [4]). `tests/test_avcam_s2e_sadsp_rsw_replay.py` re-verifies 100 %
instruction coverage of `0x63a9ecd8..0x63a9ed1e` with zero synthesized returns and promotes
`0x63a9ecdc` `UNMAPPED` -> `SPEC_READY`.

## 4. Assumptions, Boundaries and Open Questions

- **Boundaries:** `0x63a9ecd8` modes `0` and `1` end in tail `B.W` jumps to `0x63a9ebe8`
  and `0x63a9ea9c` (stopped at entry with caller `LR` preserved, per `E1969`/`E2716`).
- **Not established:** hardware bit-level semantics of SA DSP control registers outside
  `+0x0F0..+0x0FC`, physical audio routing topology behind the 27 RSW outputs and the two
  `0x645544cc` presets, and the runtime contracts of `0x635dd5c4`, `0x635dd4ac` and
  `0x635dd3e8` in spans `0x63a6c62c` and `0x63a6d1ae`.
