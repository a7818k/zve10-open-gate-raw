# E6002 - `av-cam.bin` shard 2E: bounded original-code Unicorn replay of AudioIp (`0xF3420000..0xF3423000`), `0xF3405000`, `0xF3408000` and `0x63856aa0`

- **Date:** 2026-11-29
- **Scope:** 100 % offline static + Unicorn 2.1.4 original-code execution (including VFP
  single-precision coefficient pipelines) against the packaged ILCE-6400 v2.00 ORIL image
  `av-cam.bin` (`0x635c6000` base). No live camera, USB, `/dev/mem` or SD access was
  performed.
- **Status:**
  - **Four AudioIp MMIO pages (`0xF3420000`, `0xF3421000`, `0xF3422000`, `0xF3423000`)
    `DECOMPILED` -> `SPEC_READY`:** whole-image `MOVT #0xF342` scan (`0` hits) plus
    CFG-aware literal-pool splitting shows that Phase 0's apparent external `0x63d2xxxx`
    `call_edge` rows inside `0x639e442a`, `0x639e54ce` and `0x639e9e64` are linear-sweep
    decode artifacts across `0xF342xxxx` literal-pool words (high halfword `0xF342`).
    All 111 sub-functions across the six `2E` AudioIp spans (`0x639e442a`, `0x639e488e`,
    `0x639e4d7e`, `0x639e4e44`, `0x639e54ce`, `0x639e9e64`), all 26 MMIO/state setters
    in `0x639e5980..0x639e5d64` (of `0x639e5982`), and the pre-message MMIO sequence of
    `S9R` boot init `0x639e8b78` run as original code in Unicorn with **zero synthesized
    callee returns**. Two byte-verified corrections to `E2030`/`E2075` manual readings
    are recorded below.
  - **Two `S2E` `0xF340xxxx` MMIO pages (`0xF3405000`, `0xF3408000`) `LOCATED` ->
    `SPEC_READY`:** whole-image aligned-word and `MOVT #0xF340` (`0` hits) scans confirm
    `0x639f1280` (`0xF3405000`) and `0x639f1268` (`0xF3408000`) are the sole literal
    loads (`0x63abd958`, `0x637e5888`, `0x63952a7c` are mid-instruction straddles).
    Posted-write/read wrappers `0x63d67018`, `0x63d67022`, `0x63d6702a` (`-> 0x63d66a3c /
    0x63d66a44 -> 0x639f04c4`), `pbl_intbndl_get` `0x63d66aea`, and debug handlers
    `0x639f1250`/`0x639f126c` (up to formatter boundary `0x639f052c`) run as original
    code with zero synthesized returns. Removes the contradictory `E1843` `"Not an MMIO
    page"` suffix from both notes.
  - **Seven `2E` attributed functions promoted to `SPEC_READY` (`spec_ready: 16 -> 23`):**
    `0x639e442a`, `0x639e488e`, `0x639e4d7e`, `0x639e4e44`, `0x639e54ce`, `0x639e9e64`
    (`6 DECOMPILED -> SPEC_READY`) and `0x63856aa0` (`1 UNMAPPED -> SPEC_READY`, all 5
    lens-ID/state sub-functions in `0x63856aa0..0x63856bb4`). Span `0x639e5982` remains
    `DECOMPILED` because its 27th sub-function `0x639e5d68` calls `0x635dd4ac`/`0x635dd404`/
    `0x635dd4c8`.
- **Related:** [E6000](6000-avcam-2e-sadsp-rsw-pnlevf-original-replay.md),
  [E6001](6001-avcam-2e-subblocks-actuator-sndrmc-original-replay.md),
  [E2030](2030-avcam-2e-audioip-f3422000-configuration-writer.md),
  [E2075](2075-avcam-2e-audioip-remaining-writers-and-init-sequence.md),
  [E2810](2810-avcam-2e-audioip-9e64-span-and-page-coverage.md),
  [E0529](0529-qemu-a6400-audio-ip-boot-trace.md),
  [E0700](0700-qemu-a6400-peripherals-touch-wifi-hdmi-audio-lens.md).

## 1. Input and Tool Provenance

| Artifact / Tool | Identity |
| --- | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Disassembler & CPU emulator | Capstone `5.0.7` (`CS_ARCH_ARM`, `CS_MODE_THUMB`), Unicorn `2.1.4` (`UC_ARCH_ARM`, `UC_MODE_THUMB`, VFP enabled via `CPACR` + `FPEXC = 0x40000000`) |
| Reproducible test suite | `tests/test_avcam_s2e_audioip_mmio_replay.py` (with offline CI synthetic Thumb-2 fixtures) |

## 2. Exact Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2e_audioip_mmio_replay -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Findings, Corrections and Bounded Original-Code Replays

### 3.1 AudioIp Pages `0xF3420000`, `0xF3421000`, `0xF3422000`, `0xF3423000` and Six `2E` Spans

1. **False `call_edge` elimination:** Phase 0's `call_edge` table listed external targets
   `0x63d273c0` (from `0x639e442a`), `0x63d27eb6` (from `0x639e54ce`) and `0x63d2c2aa..
   0x63d2c582` (from `0x639e9e64`). CFG-aware disassembly proves every one of those edges
   comes from decoding `0xF342xxxx` literal-pool words as 32-bit Thumb `BL` instructions
   (`0x639exxxx + 0x342xxx = 0x63d2xxxx`). None of the six `2E` spans calls any external
   OSAL/service routine:
   - `0x639e442a` (true start `0x639e4428`, 42 sub-functions): 0 external calls.
   - `0x639e488e` (`0x639e4888`, `0x639e4c28`, `0x639e4c58`): calls only `0x639e47fc` and
     VFP leaf `0x639e4820`.
   - `0x639e4d7e` (`0x639e4d78`): calls only `0x639e4c28`, `0x639e4e44` and `0x639e4888`.
   - `0x639e4e44` (`0x639e4e44`, `0x639e5484`, `0x639e54ac`, `0x639e54b8`): calls only
     `0x639e478c`, `0x639e47fc`, `0x639e4c28`, `0x639e4d78` and `0x639e4888`.
   - `0x639e54ce` (true start `0x639e54cc`, 10 sub-functions `0x639e54cc..0x639e5654`;
     `0x639e5660` is the 2-byte pre-push prologue of `0x639e5662`): 0 external calls.
   - `0x639e9e64` (47 sub-functions `0x639e9e64..0x639ea428`): calls only original stub
     `0x63c154f4` and `0x63d639cc` (`bl 0x63d63af4 -> 0x639ea234; bl 0x63d63b52 ->
     0x639ea2bc`).
2. **Two exact instruction-level corrections over `E2030` and `E2075`:**
   - **Correction 1 (`0x639e4e44` at `0x639e5350..0x639e5358`, refining `E2030` §3.2):**
     `E2030` stated `+0x000, +0x004: 0, then 0x83`. Disassembly and Unicorn execution show
     `movs r2, #0x83; str r4, [r3]; adds r3, #4; str r2, [r3]` with `r3 = 0xF3422000` and
     `r4 = 0`: **`0xF3422000` (`+0x000`) is written `0` and `0xF3422004` (`+0x004`) is
     written `0x83`**.
   - **Correction 2 (`0x639e4428` at `0x639e449c`, refining `E2075` §3.3):** `E2075`
     wrote signature `0x639e4428(in, k)`. Disassembly (`ldr.w fp, [r1, r2]` at
     `0x639e449c` for `r2 = 0, 4, 8`, advancing `r0` by `0x20` per outer pass) and Unicorn
     replay prove **`0x639e4428(samples, gains)` takes `r0 = const int32_t samples[3][8]`
     (`96` bytes) and `r1 = const int32_t gains[3]` (`12` bytes)**.
3. **Packaged `.rodata` verification of `S9R` boot init `0x639e8b78`:** all five keys
   queried by `0x639e8b78` exist in the packaged 596-entry `.rodata` table `0x63e2b824`
   (`0x690000` at idx `0`, `0x690200` at `553`, `0x690218` at `576`, `0x69021d` at `577`,
   `0x690228` at `582`). Replaying `0x639e8b78` up to its post-MMIO status sender
   `0x639e900c` (`0x639e8cb6`), together with direct replays of `0x639e4774` and
   `0x639e4780`, reproduces `E0529`'s boot writes (`0xF3420C00 = 1`, `0xF3420C50 = 6`,
   `0xF3422444 = 0xF30C000C`, `0xF3423008 = 1`, `0xF3420810 = 1`, `0xF3420800 = 1`) with
   zero missing-key errors.

### 3.2 Posted-Write Pages `0xF3405000` and `0xF3408000`

- `0x63d67018(v)` (`r1 = v, r0 = 0x5000 -> 0x63d66a44: sub.w r0, r0, #0xcc00000 ->
  0x639f04c4`) writes `v` to `0xF3405000`, reads back `[0xF3405000]`, and stores the
  readback word through GOT slot `0x645ac92c` (`0x6438d644`). Debug handler `0x639f126c`
  (`pbl_fcs_trigger_mode`) writes `3` to `0xF3405000` and passes `(0xF3405000, 1)` to
  formatter `0x639f052c`.
- `0x63d6702a(v)` writes `v` to `0xF3408000` with readback to `0x6438d644`; `0x63d67022`
  reads `0xF3408000` via `0x63d66a3c -> 0x63d66a38`; `0x63d66aea` (`pbl_intbndl_get`)
  reads `0xF3408000` and returns `0`; `0x639f1250` (`pbl_intbndl_set`) writes `0xFFFFFFFF`
  to `0xF3408000` and passes `(0xF3408000, 1)` to `0x639f052c`.

### 3.3 Span `0x63856aa0` (`0x63856aa0..0x63856bb4`, 5 Sub-Functions)

- `0x63856aa0` reads `*(*0x645a2fc8)` (`0x642fe7dc`) via `0x63856a8c`; when `> 4` or `== 1`,
  it reads `u16` at `*(*0x645a9088) + 0x24` (`*0x642fe7b8 + 0x24`) and returns `1` iff
  `>= 0x108`, else `0`.
- `0x63856aec` packs `((*lens + 0x2c) << 8) + (*lens + 0x2b)` into halfword `0x64415594`;
  `0x63856ae0` reads `u16 [0x64415594]`; `0x63856b18` reads `u8 [0x6448b4a0]`.
- `0x63856b24` clears `0x6448b4a0`; on null `*0x642fe7b8` it tail-branches to `0x6393ff0c`
  with line `0x1c6`; on lens IDs `0x8036`, `0x8037`, `0x8038` it tests bit `0`, `1`, `2`
  of `(*0x645a42e0)[0x21]` and stores `1` to `0x6448b4a0` when set. All 5 sub-functions
  execute as original code with zero synthesized returns (`UNMAPPED -> SPEC_READY`).

## 4. Assumptions, Boundaries and Open Questions

- **Boundaries:** `0x639f1250`/`0x639f126c` stop at the shared formatter `0x639f052c`,
  `0x63856b24`'s null-pointer diagnostic stops at tail target `0x6393ff0c`, and `S9R`
  `0x639e8b78` stops at post-MMIO sender `0x639e900c`. None of the 7 promoted `2E`
  functions uses any synthesized return.
- **Not established:** physical acoustic/DSP block names of the individual AudioIp
  coefficient groups, hardware meaning of `0xF3405000` (`fcs_trigger_mode`) and
  `0xF3408000` (`intbndl`), and the message protocol of `0x639e5d68` (`0x61003c`).
