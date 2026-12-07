# E6001 - `av-cam.bin` shard 2E: bounded original-code Unicorn replay of `0xF3480000`/`0xF3580000`, `0xF3C04000`, `0xF3C08000`, `[SndRMC]` loggers and `[EVF]` PS setter

- **Date:** 2026-11-29
- **Scope:** 100 % offline static + Unicorn 2.1.4 original-code execution against the
  packaged ILCE-6400 v2.00 ORIL image `av-cam.bin` (`0x635c6000` base). No live camera,
  USB, `/dev/mem` or SD access was performed.
- **Status:**
  - **Four `S2E` MMIO pages (`0xF3480000`, `0xF3580000`, `0xF3C04000`, `0xF3C08000`)
    `LOCATED` -> `SPEC_READY`:**
    - `0xF3480000` and `0xF3580000`: whole-image aligned-word and Thumb-2 `MOVT` scans
      confirm `0x63a038cc` (`0xF3480000`) and `0x63a038c0` (`0xF3580000`) inside
      constructor `0x63a0388c` are the sole real literal loads (`0x63a140bc = 0xF3580B06`
      is a mid-instruction `BL` straddle; `0` `MOVT #0xF348/#0xF358` hits). Tracing the
      sole caller `0x63d6ab74` uncovers the complete previously unmapped register method
      table at `0x63d6a266..0x63d6a81c` (31 posted-write register methods covering
      `+0x000`, `+0x004`, `+0x010`, `+0x014`, `+0x018`, `+0x040..+0x060`, `+0x100..+0x148`
      and `+0x158..+0x168`, status reader `+0x010`, and two `0xF3400000` clock/reset
      sequences). All 36 routines run as original code in Unicorn with zero synthesized
      callee returns.
    - `0xF3C04000`: whole-image `MOVT #0xF3C0` scan (`0` hits) and aligned-word scan
      confirm all 69 real sub-block literal loads lie in `0x63afa8e4..0x63afad20`. Boot
      initializer `0x63afaff0` (executing all 69 leaf accessors and writing the 8-entry
      unit map `{0, 3, 4, 5, 0xFF, 0xFF, 5, 6}` at `0x643b6498`), unit mapper `0x63afad30`,
      and `TBH` mode dispatcher `0x63afada4` (including original 64-bit division
      `0x63d974da -> 0x63ac4100`) run as original code in Unicorn with zero synthesized
      callee returns. Removes the contradictory `E1843` `"Not an MMIO page"` suffix.
    - `0xF3C08000`: whole-image scan finds 16 code literals at `0x6383a910..0x638547a0`,
      3 `ubfx` instruction straddles, and **4 `.data` debug-register descriptors at
      `0x645361c8..0x64536204`** naming `+0x0EC` = `ch2_CPUBrake` (`0x63f00143`),
      `+0x06C` = `ch2_speed1` (`0x63f00150`), `+0x080` = `ch2_speed2` (`0x63f0015b`) and
      `+0x094` = `ch2_speed3` (`0x63f00166`) — identifying `0xF3C08000` as a 3-channel
      motor/actuator speed-and-brake controller (stride `0x34` across channels `0..2`).
      All 13 functions in `0x6383a84c..0x6383b3c8` and all 6 leaf functions in
      `0x63851ab0..0x63851c16` run with 100 % instruction coverage as original code.
  - **Ten `2E` attributed functions promoted to `SPEC_READY` (`spec_ready: 6 -> 16`):**
    `0x6383a84c`, `0x6383afd6`, `0x63851ab4`, `0x63a0388c`, `0x63a9d32c` (`5 UNMAPPED ->
    SPEC_READY`); `0x63651978` (`1 LOCATED -> SPEC_READY`, including full 51-case `TBH`
    stream-type name switch `0x636519e0`); and `0x636515c8`, `0x636516e0`, `0x63658c60`,
    `0x63658d3c` (`4 DECOMPILED -> SPEC_READY`, replayed through original `0x63d5ad58 ->
    0x639d3e04` logger suppression byte `0x64386fa4 = 1`, `E0776`/`E2716` method).
- **Related:** [E6000](6000-avcam-2e-sadsp-rsw-pnlevf-original-replay.md),
  [E1975](1975-avcam-2e-sndrmc-decoder-command-loggers-and-pcm-rp-queue.md),
  [E1843](1843-avcam-2e-2f-mmio-literal-audit.md),
  [E0776](0776-avcam-display-sample-and-raw-geometry.md),
  [E2716](2716-avcam-enchandler-stop-dump-and-senser-service-results.md).

## 1. Input and Tool Provenance

| Artifact / Tool | Identity |
| --- | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Disassembler & CPU emulator | Capstone `5.0.7` (`CS_ARCH_ARM`, `CS_MODE_THUMB`), Unicorn `2.1.4` (`UC_ARCH_ARM`, `UC_MODE_THUMB`) |
| Reproducible test suite | `tests/test_avcam_s2e_subblocks_sndrmc_replay.py` (with offline CI synthetic Thumb-2 fixtures) |

## 2. Exact Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2e_subblocks_sndrmc_replay -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Findings and Bounded Original-Code Replays

### 3.1 Dual-Instance Posted-Write Block `0xF3480000` / `0xF3580000` (`0x63a0388c`, `0x63d6a266..0x63d6ac0c`)

1. **Selector and object layout:** `0x63d69750(cfg)` is `ldr r0, [r0]; bx lr`. Constructor
   `0x63a0388c(obj, cfg)` stores `obj[0] = cfg`, `obj[4] = 0`, and selects:
   - `*cfg == 1`: `obj[8] = 0xF3580000`, `obj[0xC] = 0xF34004C0`, `obj[0x10] = 0xF34006C0`;
   - `*cfg != 1`: `obj[8] = 0xF3480000`, `obj[0xC] = 0xF34000D0`, `obj[0x10] = 0xF34002D0`.
2. **Complete register method table (`0x63d6a266..0x63d6a81c`):** outer wrapper constructor
   `0x63d6ab6c` embeds `obj` at `outer + 4`. Every register write calls `0x63d6a27c`
   (`str r3, [r0]`) followed by `0x63d6a266` (`ldr r0, [r0]`) and stores the readback word
   into `obj[4]`:
   - Clock/reset sequences on `obj[0xC]` and `obj[0x10]`: `0x63d6a282` writes
     `obj[0xC]+4 = 0x105` and `obj[0x10]+4 = 0x10`; `0x63d6a2c0` writes `obj[0xC]+4 = 0x104`,
     `obj[0x10]+4 = 0x10`, `obj[0xC]+8 = 0xC0000`, `obj[0x10]+0 = 0x10` and `obj[0xC]+0 = 5`.
   - Status read: `0x63d6a26c` reads `obj[8] + 0x010` (`0x63d6abe2` extracts bit 0).
   - 31 posted-write register methods on `obj[8]` (`0xF3480000` / `0xF3580000`):
     `+0x000` (`0x63d6a7c2`, packed 7-bit control mask from `0x63d6ab8a`), `+0x004`
     (`0x63d6a7a2`), `+0x010` (`0x63d6a782`, `0`/`1` trigger from `0x63d6abd6`), `+0x014`
     (`0x63d6a7fe`, `~0x3F` mask via `0x63d6a82a`), `+0x018` (`0x63d6a7de`, `~0x3F` mask via
     `0x63d6a832`), `+0x040` (`0x63d6a762`, `(r1<<16)|(r2<<8)|r3` via `0x63d6ac02`),
     `+0x044`, `+0x04C`, `+0x050`, `+0x054`, `+0x058`, `+0x05C`, `+0x060`, `+0x100..+0x148`
     (19 consecutive words) and `+0x158`, `+0x15C`, `+0x160`, `+0x168`.
   - Replayed across `*cfg in {0, 1, 2}` with 100 % instruction coverage of `0x63a0388c`
     and all 31 register methods, zero synthesized returns.

### 3.2 Seven-Unit Sub-Block Controller `0xF3C04000` (`0x63afa8e4..0x63afb200`)

- Whole-image scan finds 0 `MOVT #0xF3C0` sites; the 69 real literal words sit in the
  69 leaf accessors `0x63afa8e4..0x63afad20` (`+0x100`, `+0x200`, `+0x300`, `+0x400`,
  `+0x500`).
- Boot init `0x63afaff0` writes `{0, 3, 4, 5, 0xFF, 0xFF, 5, 6}` to `0x643b6498` and
  executes all 69 leaf accessors in sequence.
- `0x63afada4(id, mode, a, b)` and wrappers `0x63d97508`/`0x63d9751a`/`0x63d9752c` execute
  through original `0x63afad30` and 64-bit unsigned divider `0x63d974da -> 0x63ac4100 ->
  0x635d9b28` across all 7 hardware units `0..6` (using both the stock map and an injective
  `0..6` fixture map) and modes `0..6`, covering clamping to `0xFFFF` (units `0..3`) and
  `0x3FFFF` (units `4..6`).

### 3.3 Three-Channel Motor Speed/Brake Block `0xF3C08000` (`0x6383a84c`, `0x6383afd6`, `0x63851ab4`)

1. **Sony `.data` descriptor table `0x645361c8..0x64536204`:** four 16-byte debug-symbol
   entries bind `.rodata` names directly to `0xF3C08000` registers (surrounded by `CmrPi`
   shutter/camera photo-interrupter GPIO descriptors at `0x64536188..0x64536238`):
   - `0x645361c8`: `"ch2_CPUBrake"` (`0x63f00143`, width 1) -> `0xF3C080EC`
   - `0x645361d8`: `"ch2_speed1"` (`0x63f00150`, width 2) -> `0xF3C0806C`
   - `0x645361e8`: `"ch2_speed2"` (`0x63f0015b`, width 2) -> `0xF3C08080`
   - `0x645361f8`: `"ch2_speed3"` (`0x63f00166`, width 2) -> `0xF3C08094`
2. **Spans `0x6383a84c` and `0x6383afd6` (`0x6383a84c..0x6383b3c8`):** all 13 functions
   execute with **100 % instruction coverage**: 6-byte channel-map validator `0x6383a84c`
   (rejecting invalid byte `3` at each index `0..5` and copying valid `{2,1,0,0xFF,1,2}` to
   `0x64591353` via original `0x63ab8098`), `TBB` lookup `0x6383a8a8`, `+0x00` bit setters
   `0x6383a904`/`0x6383a914`, `+0xEC` brake-bit setter `0x6383a924`, 3-channel record
   programmer `0x6383a960`, 3-speed writer `0x6383af20`, shared writer `0x6383af54`,
   3-channel status reader `0x6383afd4`, `+0x1E0` poll-and-read `0x6383b220` (replayed
   through one busy read `1` then ready `0`), two-channel group writers `0x6383b298`
   (`+0x270..+0x278`) and `0x6383b338` (`+0x280..+0x29C`), and `+0x2A0..+0x2BC` writer
   `0x6383b37c`.
3. **Span `0x63851ab4` (true start `0x63851ab0`, 6 pure-leaf functions):** `0x63851ab0`,
   `0x63851af0`, `0x63851b24`, `0x63851b70`, `0x63851bb0` (`+0x2A0` bit-0 RMW on
   `0xF3C08000`) and `0x63851bf4` execute with **100 % instruction coverage** and zero
   external calls.

### 3.4 Five `[SndRMC]` Spans (`0x636515c8`, `0x636516e0`, `0x63651978`, `0x63658c60`, `0x63658d3c`) and `[EVF]` Setter `0x63a9d32c`

- With singleton guard `0x64386fac = 1` and logger suppression byte `0x64386fa4 = 1`
  (`E0776`/`E2716` constructed state), `0x639d3d68`, `0x63c15e4a` and `0x63d5ad58 ->
  0x639d3e04` execute as original code with zero synthesized callee returns across all
  five decoder-command logger spans, including both `POWER_SAVE_OFF`/`POWER_SAVE_ON`
  branches in `0x63658d3c`.
- The unindexed second routine `0x636519e0..0x63651b14` inside `0x63651978..0x63651ba0`
  is a pure leaf 51-case `TBH` switch (`cmp r1, #0x32; bhi.w 0x63651b0a`) returning `.rodata`
  stream-type strings (`VIDEO_MPEG_1` .. `AUDIO_GENERAL_LPCM` and default `undefined?`);
  replayed across all `r1 in 0..51` plus `0xFF`, promoting `0x63651978` `LOCATED -> SPEC_READY`.
- `0x63a9d32c` (true start `0x63a9d328`, `24` bytes) stores `r0` as a byte at
  `0x644995ea + 0xC` (`0x644995f6`) and tail-calls original stub logger `0x63c154f4` with
  `"[EVF]Set PS:%d"` (`0x63f69b21`), executing 100 % of its instructions (`UNMAPPED ->
  SPEC_READY`).

## 4. Assumptions, Boundaries and Open Questions

- **Not established:** physical peripheral identity of `0xF3480000`/`0xF3580000` and
  `0xF3C04000`, which mechanical shutter/iris/focus actuators map to channels `0` and `1`
  of `0xF3C08000` (`ch2_*` sits adjacent to `CmrPi` shutter photo-interrupter variables),
  and the message-transport callee `0x6365c3e0` in the sixth `SndRMC` function `0x6365c4a0`
  (kept `DECOMPILED`).
