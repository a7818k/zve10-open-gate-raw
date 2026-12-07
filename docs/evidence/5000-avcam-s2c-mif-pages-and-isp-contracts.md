# E5000 - S2C MIF0/MIF1 register pages (`0xF3122000`, `0xF3123000`) and 13 ISP/checker function contracts

- **Date:** 2026-11-29
- **Scope:** 100% offline static Thumb-2 disassembly (`Capstone 5.0.7`), whole-image literal/immediate scan, and bounded original-code `Unicorn 2.1.4` execution on the stock Sony ILCE-6400 v2.00 `av-cam.bin` (`16,674,456` B, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL v4 base `0x635c6000`). No physical camera, USB, `/dev/mem`, or SD operations were run.

## Summary of Graded Changes (`docs/avcam-map/shards/S2C_isp_imaging.json`)

Under the repository `SPEC_READY` grading rule ([E0776](0776-avcam-display-sample-and-raw-geometry.md), [E2711](2711-avcam-acquire-drvsgc0start-and-abb-tags.md)-[E2716](2716-avcam-enchandler-stop-dump-and-senser-service-results.md)), every instruction of each graded routine executes as original `av-cam.bin` code with **zero synthesized callee returns**:

| Category | Item | Transition | Complete Verified Contract |
| :--- | :--- | :---: | :--- |
| `mmio` | `0xf3122000` (MIF0) | `LOCATED -> SPEC_READY` | Whole-image scan proves only `SetINSEL` (`0x6378af24`, `+0x000`), `SetVirtualChannel` (`0x6378af4c`, `+0x130`), `SetMIFMode` (`0x6378af74`, `+0x138/+0x148/+0x160/+0x144`), and `SetMIFDrive` (`0x6378afec`) access `0xf3122000..0xf3122fff`; all 4 routines + 6 leaf writers (`0x63cdd796..0x63cdd7ce`) replayed at 100% instruction coverage |
| `mmio` | `0xf3123000` (MIF1) | `LOCATED -> SPEC_READY` | Symmetric MIF1 register contract on `0xf3123000..0xf3123fff`; Phase 0 row `0x637a5c48 -> 0xf312301b` proven to be a literal-pool decode artifact targeting `add.w` + `blx #0x63ab8098` at `0x637a5df4` |
| `function` | `0x6378af74` (`SetMIFMode`) | `UNMAPPED -> SPEC_READY` | Writes MIF0/MIF1 `+0x138`, `+0x148`, `+0x160[0]`, `+0x160[29:16]`, `+0x144` via `0x63cdd7a2..0x63cdd7ce`, or tail-calls `0x6393ff0c` on `[r1] not in {0, 1}` |
| `function` | `0x6375af74` (+ unsplit `0x6375af90`) | `UNMAPPED -> SPEC_READY` | Initializes IIF0 descriptor `[r0+0x10] = 0xf3120000` via `0x63cbe094` and `[r0+4/+8] = (0x1700, 0x1700)` (`0x6375af74`) or `(0x1400, 0x1500)` (`0x6375af90`) |
| `function` | `0x6375afb2` (true entry `0x6375afb0`) | `UNMAPPED -> SPEC_READY` | Initializes CamPig0/CamPig1 descriptor: `r1 == 1` writes `[r0+0x10]=0xf3100000`, `[r0+4/+8]=0x9600`, `[r0+0x14]=0x40000000`; `r1 != 1` writes `0xf3000000`, `0x1600`, `0x20000000` |
| `function` | `0x6375afee` (true entry `0x6375afec`) | `UNMAPPED -> SPEC_READY` | Initializes CamPig0/CamPig1 descriptor: `r1 == 1` writes `[r0+0x10]=0xf3100000`, `[r0+4]=0x9000`, `[r0+8]=0x9100`, `[r0+0x18]=0x40000000`, `[r0+0x1c]=1`; `r1 != 1` writes `0xf3000000`, `0x1000`, `0x1100`, `0x20000000`, `0` |
| `function` | `0x6375c298` | `UNMAPPED -> SPEC_READY` | Writes `[r0+4] = 0xf3120000` (`0x63cbe094`), zeroes 5 words `[r0+0x0c..0x1c]`, and sets `u8 [r0+0x20] = ([r1+0x30] == 1)` |
| `function` | `0x63afa39e` (true entry `0x63afa39c`, + `0x63afa3d8`, `0x63afa404`) | `UNMAPPED -> SPEC_READY` | Packs 8 input indices through 7-segment LUT `0x645a20c5` (via GOT `0x645a9bf8`) into two 32-bit words at `[r0]`/`[r0+4]`; leaves `0x63afa3d8` and `0x63afa404` update `0xf3015e00` `+0x04[12:0]`, `+0x08[12:0]`, `+0x0c[4:0]`, `+0x10[7:0]`, `+0x14[4:0]`, `+0x18[6:0]` |
| `function` | `0x63afa456` (true entry `0x63afa454`) | `UNMAPPED -> SPEC_READY` | Copies 32 source bytes from `0x64499842` into `0x6449981f`, writes four 7-segment LUT-packed 8-byte blocks to `0xf3015e1c..0xf3015e3b` via `0x63afa39c`, calls `0x63afa3d8`, and tail-calls `0x63afa404` |
| `function` | `0x63bd9e04` (`0x40e1` checker) | `UNMAPPED -> SPEC_READY` | `CheckSetStillEeFrameRateMode`: calls `0x63be0c7c` (`0x64407c40`), returns when `r1 != 1` or `u32 [0x64407cfc] == u8 [r0+8]`, else tail-calls `0x6393ff0c` (`0x63f81b2f`) |
| `function` | `0x63bd9e38` (`0x410d` checker) | `UNMAPPED -> SPEC_READY` | `CheckSetStillHiSpeedEeFrameRateMode`: same contract on `u32 [0x64407d00]` (`0x63f81b6d`) |
| `function` | `0x63bd9e6c` (`0x40eb` checker) | `UNMAPPED -> SPEC_READY` | `CheckSetEeFrameRateMode_HDMI`: same contract on `u32 [0x64407d04]` (`0x63f81bb4`) |
| `function` | `0x63bd9ea0` (`0x40ec` checker) | `UNMAPPED -> SPEC_READY` | `CheckSetEeFrameRateMode_EVF`: same contract on `u32 [0x64407d08]` (`0x63f81bf6`) |
| `function` | `0x63bda4c4` (`0x40f5` checker) | `UNMAPPED -> SPEC_READY` | `CheckSetInternalFaceDetectionMode`: compares `([0x644083d6] != 0)` vs `([r0+8] != 0)` when `r1 == 1`, else tail-calls `0x6393ff0c` (`0x63f8244f`) |
| `function` | `0x63bda510` (`0x411a` checker) | `UNMAPPED -> SPEC_READY` | `CheckSetInternalFcFaceDetectionMode`: compares `([0x644083d7] != 0)` vs `([r0+8] != 0)` when `r1 == 1`, else tail-calls `0x6393ff0c` (`0x63f82490`) |

Previous S2C function credits on `main` (`38459497`) are untouched: `located: 3` (`6927fb19` backfill + `0x63b087d8` in [E2078](2078-avcam-astra-distortion-entry-and-selector.md)), `decompiled: 1` (`0x63b1e5f4` in [E1998](1998-avcam-astra-output-size-and-geometry-transfer.md)/[E2231](2231-avcam-continuous-astra-output-size-geometry.md)). Earlier tag records [E2036](2036-avcam-preview-frame-rate-setting-records.md) and [E2058](2058-avcam-face-preference-flag-and-report-values.md) explicitly left `functions` unchanged. Thus `S2C` `functions` moves from `unmapped: 152, located: 3, decompiled: 1, spec_ready: 0` to `unmapped: 139, located: 3, decompiled: 1, spec_ready: 13`.

## 1. Whole-Image Scan & Complete MIF0/MIF1 Contract (`0xF3122000`, `0xF3123000`)

Extending [E0775](0775-avcam-camcore-sgc-mif-apl-accesses.md) (which replayed `0x6378af74` on selectors `0` and `1` only):

1. **Exhaustive literal & immediate scan (`0x635c6000..0x645ace98`):**
   - Zero `MOVW`/`MOVT #0xf312` instructions exist in the code region `0x635c6000..0x63dd6000`.
   - Exactly **22** halfword-aligned 32-bit words in the entire `16,674,456`-byte image fall in `0xf3122000..0xf3123fff`:
     - **6 literal-pool base words** (`0x6378af40 = 0xf3122000`, `0x6378af44 = 0xf3123000`, `0x6378af68 = 0xf3122000`, `0x6378af6c = 0xf3123000`, `0x6378afe0 = 0xf3122000`, `0x6378afe4 = 0xf3123000`), all belonging to the contiguous MIF driver bank `0x6378af24..0x6378b01c`.
     - **16 instruction-pair overlaps** (`0x63647e04..0x63648310`, `0x637a5d14..0x637a5e54`, `0x638ef60a`, `0x63a6af56..0x63a6b0f0`), each formed by a preceding halfword followed by the `0xf312` first halfword of a Thumb-2 `bl`/`blx` instruction. In particular, Phase 0 `mmio_ref` row `(0x637a5c48, 0xf312301b)` is a literal-pool misdecode targeting `0x637a5df4` (`add.w r0, r4, #0x26c00` + `blx #0x63ab8098` in `0x637a5dd4`).
2. **Complete four-routine MIF register interface:**
   - `0x6378af24` (`SetINSEL`, called by `BL` from `0x63790fd2` and `0x63791032`, unsplit inside Phase 0 span `0x6378adb4`): selects `0xf3122000` (`r2 == 0`) or `0xf3123000` (`r2 == 1`) and tail-branches to `0x63cdd796` (`str r1, [r0]; bx lr`), writing `+0x000 = r1` (matching E0695's `+0x000` write observation); for `r2 not in {0, 1}`, tail-branches to `0x6393ff0c` with `r0 = 0x63ef58c8` (`"IMG:Astra Set INSEL: unknown insel_block_sel."`).
   - `0x6378af4c` (`SetVirtualChannel`, called by `BL` at `0x6378b00a`): selects `0xf3122000` (`r2 == 0`) or `0xf3123000` (`r2 == 1`) and tail-branches to `0x63cdd79c` (`str.w r1, [r0, #0x130]; bx lr`), writing `+0x130 = r1`; for `r2 not in {0, 1}`, tail-branches to `0x6393ff0c` with `r0 = 0x63ef58f6` (`"IMG:MIF SetVirtualChannel : unknown mif_block_sel"`).
   - `0x6378af74` (`SetMIFMode`, tail-called at `0x6378b016`): reads selector `[r1]` (`0 -> 0xf3122000`, `1 -> 0xf3123000`), writes `+0x138 = u8 [r1+0x0c]` (`0x63cdd7a2`), `+0x148 = u8 [r1+0x0d]` (`0x63cdd7ae`), RMWs `+0x160[0] = [r1+0x0e] & 1` (`0x63cdd7b4`) and `+0x160[29:16] = u16 [r1+0x10] & 0x3fff` (`0x63cdd7c2`), and tail-writes `+0x144 = u16 [r1+0x12]` (`0x63cdd7a8`); for `[r1] not in {0, 1}`, tail-branches to `0x6393ff0c` with `r0 = 0x63ef5928` (`"IMG:MIF SetMIFMode : unknown mif_block_sel %d"`).
   - `0x6378afec` (`SetMIFDrive`, Phase 0 `0x6378afee`): returns immediately when `[r1] == 2`; checks `u32 [r1+4] <= 1` (else tail-branches to `0x6393ff0c` with `r0 = 0x63ef5956`, `"IMG:MIF SetMIFDrive : unknown Virtual Channel ID %d"`), calls `0x6378af4c`, and tail-branches to `0x6378af74`.

## 2. CamPig/IIF Descriptors, PQD `0xF3015E00` 7-Segment Overlay, and Checkers

- **CamPig/IIF descriptor initializers (`0x6375af74`, `0x6375afb0`/`0x6375afb2`, `0x6375afec`/`0x6375afee`, `0x6375c298`):** All four routines call only the 2-instruction leaf `0x63cbe094` (`str r1, [r0, #4]; bx lr`), populating MMIO base pointers (`0xf3120000`, `0xf3000000`, `0xf3100000`), sub-block offsets (`0x1400..0x1700`, `0x1000/0x1100`, `0x9000/0x9100`, `0x9600`), flags (`0x20000000` vs `0x40000000`), and exact-one predicate byte `[r0+0x20] = ([r1+0x30] == 1)` (`sub.w r2, r3, #1; rsbs r3, r2, #0; adc.w r3, r3, r2` at `0x6375c2b2..0x6375c2b8`).
- **PQD `0xF3015E00` 7-segment glyph programmer (`0x63afa39c`/`0x63afa39e` and `0x63afa454`/`0x63afa456`):** `0x63afa39c` loads `[0x645a9bf8] = 0x645a20c5` (7-segment digit table `77 24 5d 6d 2e 6b 7b 27 7f 6f 3f 7a 53 7c 5b 1b ...`) and packs 8 indexed bytes into `[r0]` and `[r0+4]`. `0x63afa454` stages 32 bytes from `.bss` `0x64499842..0x64499861` into `0x6449981f..0x6449983e`, invokes `0x63afa39c` four times onto `0xf3015e1c`, `0xf3015e24`, `0xf3015e2c`, and `0xf3015e34`, calls `0x63afa3d8` (`bfi` bits `12:0` of `0xf3015e04` and `0xf3015e08` from `u16 [0x64439ea4]` and `u16 [0x64439ea6]`), and tail-calls `0x63afa404` (`bfi` `0xf3015e10[7:0]` from `u8 [0x6449981d]`, `0xf3015e14[4:0]` from `u8 [0x6449983f]`, `0xf3015e0c[4:0]` from `u8 [0x6449981e]`, `0xf3015e18[6:0]` from `u8 [0x64499841]`).
- **Six S2C command checkers (`0x63bd9e04`, `0x63bd9e38`, `0x63bd9e6c`, `0x63bd9ea0`, `0x63bda4c4`, `0x63bda510`):** Each calls only 3-instruction leaf `0x63be0c7c` (`r0 = 0x64407c40`) and either returns cleanly (`pop {r4, r5, r6, pc}`) or tail-calls `0x6393ff0c` (`b.w #0x6393ff0c`) with exact format, function-name string, and old/requested operands.

## 3. Reproducible Verification & Receipts

Committed unit test suite `tests/test_avcam_s2c_mif_and_isp_contracts.py` enforces code-window, read-window, write-window, callee-saved register, stack-balance, and 100% Thumb instruction-walk coverage across every routine above:

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2c_mif_and_isp_contracts -v
```

Output (verified both with `av-cam.bin` present and in offline-CI skip mode):

```text
test_constructed_mif_rmw_and_lut_packer_contract (tests.test_avcam_s2c_mif_and_isp_contracts.TestAvcamS2cMifAndIspContracts.test_constructed_mif_rmw_and_lut_packer_contract) ... ok
test_real_avcam_mif_pages_and_13_s2c_functions (tests.test_avcam_s2c_mif_and_isp_contracts.TestAvcamS2cMifAndIspContracts.test_real_avcam_mif_pages_and_13_s2c_functions) ... ok
----------------------------------------------------------------------
Ran 2 tests in 2.326s

OK
```

## 4. Assumptions & Boundaries Not Established

- **Assumptions:** GOT slot `0x645a9bf8` retains its packaged value `0x645a20c5` at runtime; caller-supplied record pointers are word-aligned; `0x6393ff0c` is accepted as a terminal tail-call diagnostic stop because zero instructions of any graded routine follow it.
- **Not established:** Downstream hardware DMA/MIPI lane timing triggered by MIF registers `+0x000`/`+0x130..+0x160`; whether an external processor or dynamically computed base outside `av-cam.bin` touches other offsets of `0xf3122000`/`0xf3123000`; the producer populating `.bss` `0x6449981d..0x64499861` and `0x64439ea4..0x64439ea7`; and physical display/ISP behavior of the `0xf3015e00..0xf3015e3f` overlay registers.
