# E7002 - Shard 9R MMIO pages `0xf3c30000` and `0xf50a0000..0xf50c0000` and `PowerStatus` (`0x410a`) Unicorn replays

- **ID:** E7002
- **Date:** 2026-11-29
- **Status:** verified offline (whole-image PC-relative `LDR`/`MOVT` scan + zero-stub Unicorn original-code replay)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, flat ORIL v4 image at base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. No physical camera, QEMU, USB or network access.
- **Tools:** Python 3.14.6, Capstone 5.0.7, Unicorn 2.1.4, `tests/test_avcam_s9r_mmio_replays.py`.
- **Related:** [E1932](1932-avcam-9r-mmio-pages.md) (static location of `0xf50a0000..0xf50c0000` in `0x63a77fa2`), [E1947](1947-avcam-three-status-field-comparisons.md) (`PowerStatus` checker comparison without writer or `vsnprintf`), [E2100](2100-avcam-metering-and-capture-exposure-option-reports.md) (quiet-writer + `0x6393ff0c` -> `0x6393f794` formatted checker method).

| Shard 9R item | Kind | Prior -> New | Complete observed surface & Unicorn cases |
| --- | --- | --- | --- |
| `0xf3c30000` | MMIO | `LOCATED -> SPEC_READY` | All 17 reachable literal loads (`0x6376316c..0x637634fc`) in 17 pure-leaf accessors (`0x63763164..0x637634fa`), 108 Unicorn runs, 0 synthesized returns |
| `0xf50a0000` | MMIO | `LOCATED -> SPEC_READY` | All 16 literal loads (`0x63a781cc..0x63a78208`) in snapshotter `0x63a77fa0` (Phase 0 `0x63a77fa2`), 34 Unicorn runs across all 14 `tbh` modes + OOB + post-flag, 565 distinct PCs, 0 synthesized returns |
| `0xf50b0000` | MMIO | `LOCATED -> SPEC_READY` | All 24 literal loads (`0x63a7820c..0x63a78248`, `0x63a78458..0x63a78474`) in `0x63a77fa0`, 34 Unicorn runs, 565 distinct PCs, 0 synthesized returns |
| `0xf50c0000` | MMIO | `LOCATED -> SPEC_READY` | All 24 literal loads (`0x63a7818c..0x63a781c8`, `0x63a78438..0x63a78454`) in `0x63a77fa0`, 34 Unicorn runs, 565 distinct PCs, 0 synthesized returns |
| `PowerStatus` | Tag | `DECOMPILED -> SPEC_READY` | Command `0x410a` (`0x645782b8`) quiet writer `0x63bdba14` + checker `0x63bda988` through `0x63be0c7c` and `0x6393ff0c`/`0x63abea24` up to consumer `0x6393f794`, 796 writer+checker pairs |
| `0x63a77fa2` | Function | `UNMAPPED -> SPEC_READY` | True entry `0x63a77fa0` (`0x63a77fa0..0x63a784a3`), all 14 `tbh` cases, OOB fallback and all 17 pure-leaf helper callees replayed to `SENTINEL` |

## 1. Whole-image `LDR` / `MOVT` exhaustiveness scan

Scanning every halfword in `.text` (`0x635c6044..0x63dd6000`) for narrow (`0x4800..0x4fff`) and wide (`0xf8df`/`0xf85f`) PC-relative `LDR` encodings targeting a 32-bit word in `{0xf3c30000, 0xf50a0000, 0xf50b0000, 0xf50c0000}..+0xfff`, and for non-split `MOVT` encodings with immediate `#0xf3c3`, `#0xf50a`, `#0xf50b` or `#0xf50c`, finds:

- Zero `MOVT` instructions for any of the four upper halfwords.
- For `0xf3c30000`: all reachable PC-relative loads sit inside `0x63763164..0x637634fc` targeting the 17 pool words `0x6376316c..0x637634fc` (`0xf3c30000`). The sole raw halfword hit outside that span (`0x63bbb922 -> 0x63bbbce4`) is the register-mask second halfword `0x4ff0` of `push.w {r4..fp, lr}` (`2d e9 f0 4f`) at `0x63bbb920`, and the remaining 23 aligned `0xf3c3xxxx` words in `.text` are Thumb-2 `ubfx` instruction encodings.
- For `0xf50a0000`, `0xf50b0000`, `0xf50c0000`: 100% of PC-relative loads in `.text` sit inside `0x63a77fa0..0x63a78474`.

## 2. `0xf3c30000` pure-leaf accessor bank (`0x63763164..0x637634fc`)

All 17 literal words `0xf3c30000` belong one-for-one to 17 pure-leaf Thumb-2 accessors (`bx lr` or `pop {r4, pc}` with zero calls):

- Scalar reads: `+0x004` (`0x63763370`), `+0x0e0` (`0x6376319c`), `+0x0f4` (`0x637634e8`).
- Scalar writes: `+0x008 = r0` (`0x63763348`), `+0x0e4 = r0` (`0x63763164`), `+0x0e8 = r0` (`0x63763170`), `+0x0ec = 1` (`0x6376317c`), `+0x0ec = 0` (`0x6376318c`), `+0x100 = 0` then `+0x0f8 = 0x3ff` (`0x637634d0`), `+0x0fc = r0` (`0x637634f4`).
- Complementary bitmask RMWs on `+0x00c` / `+0x010`: `0x6376332c(bit)` clears `1 << bit` in `+0x00c` and sets `1 << bit` in `+0x010`; `0x63763354(bit)` sets `1 << bit` in `+0x00c` and clears `1 << bit` in `+0x010`.
- Indexed `tbb`/`tbh` arrays:
  - `0x6376337c(ch)`: `ch in 0..7` reads `+0x020 + 4*ch`; `ch > 7` returns `0` with no MMIO read.
  - `0x637631a8(ch, val)`: `ch in 0..7` writes `val` to `+0x040 + 4*ch`; `ch > 7` is a no-op.
  - `0x637631ec(ch, val)`: `ch in 0..31` writes `val` to `+0x060 + 4*ch` (`+0x060..+0x0dc`); `ch > 31` is a no-op.
  - `0x637633c4(ch, r1, r2)`: `ch in 0..9` writes `r1` to `+0x114 + 8*ch` then `r2` to `+0x110 + 8*ch`; `ch > 9` is a no-op.
  - `0x63763454(ch)`: `ch in 0..9` writes `0` to `+0x110 + 8*ch`; `ch > 9` is a no-op.

All 17 accessors are replayed in Unicorn across all valid channels, OOB values (`8`, `10`, `32`, `0xff`, `0x80000000`, `0xffffffff`), and bit positions (`0, 1, 7, 15, 31`), executing 255 distinct instruction addresses with SP restored and zero synthesized returns.

## 3. `0xf50a0000`, `0xf50b0000`, `0xf50c0000` snapshotter (`0x63a77fa0`)

Routine `0x63a77fa0` (Phase 0 start `0x63a77fa2`, called by `BL 0x63a77fa0` at `0x635d3eec`) reads selector byte `[0x64497fbc]`, dispatches `selector - 1` across `0..13` (`modes 1..14`) via `tbh [pc, r3, lsl #1]` at `0x63a77fb0` (or `bhi.w 0x63a7839e` for `selector == 0` or `> 14`), writes a 16-word (`0x40`-byte) snapshot at `0x643a1c78..0x643a1cb7` (the sole non-stack memory writes across all 34 runs), and when `[0x64497fbb] != 0` invokes pure 4-instruction leaf `0x63a6f8d0` 17 times (16 `BL` + 1 tail `B.W`) before returning. All 17 callees across modes `7..14` and the tail (`0x63a6f8d0`, `0x63a708e0`, `0x63a70908`, `0x63a71880..0x63a71bbc`, `0x63a77d3c`, `0x63a77d88`) are pure leaf routines ending in `bx lr`.

Replaying all 17 selector values (`0, 1..14, 15, 0xff`) × both `[0x64497fbb]` states (`0, 1`) in Unicorn (34 runs, 565 distinct PCs executed, zero stops or synthesized returns) establishes the exact MMIO bank mapping for the 16 register offsets `(+0x80, +0x84, +0x88, +0x8c, +0x128, +0x12c, +0x180, +0x184, +0x220, +0x224, +0x280, +0x284, +0x320, +0x324, +0x380, +0x384)`:

- **Mode 1:** all 16 words from `0xf50c0000` -> `0x643a1c78..0x643a1cb7`.
- **Mode 2:** all 16 words from `0xf50a0000` -> `0x643a1c78..0x643a1cb7`.
- **Mode 3:** all 16 words from `0xf50b0000` -> `0x643a1c78..0x643a1cb7`.
- **Mode 4:** first 8 words (`+0x80..+0x184`) from `0xf50a0000`, upper 8 words from `0xf50b0000` (`+0x80..+0x184`).
- **Mode 5:** first 8 words from `0xf50c0000`, upper 8 words from `0xf50a0000`.
- **Mode 6:** first 8 words from `0xf50c0000`, upper 8 words from `0xf50b0000`.
- **Modes 7..14 and `0` / `>= 15`:** zero MMIO reads (RAM/GOT state snapshots and synthetic ramp).

## 4. `PowerStatus` (`0x410a`) writer and formatted checker replay

Using the exact `E2100` Unicorn harness:
- Primary row `0x645782b8 = (0x410a, 0x63bdba15, 0, 0x63bda989)`.
- Quiet writer `0x63bdba14` zero-extends request byte `[r0+8]` to `u32 [0x64408484]`, reads trace gate `[0x6433351a]` (`0` in packaged image), makes zero outgoing calls, and returns `1` with `SP` restored.
- Checker `0x63bda988` calls `0x63be0c7c` (`r0 = 0x64407c40`), gates on full-width `r1 == 1`, compares `u32 [0x64408484]` against `u8 [r0+8]`, returns `0x64407c40` quietly when equal or `r1 != 1`, and on mismatch executes original `0x6393ff0c` (`memset` `0x63ab877c` + `vsnprintf` `0x63abea24`) up to consumer `0x6393f794` (`r0 = 1`, `r1 = sp`, `r2 = len`), producing exact NUL-terminated ASCII `"FW: LiroSeq ParamCheckErr@CheckSetPowerStatus[PowerStatus] cur:<signed_saved> req:<req>"` across all 796 trials (all 256 byte values × 3 comparisons, 7 markers × 2 masks, and 7 wide 32-bit staged words × 2 markers).

## 5. Reproduction

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_mmio_replays -v
AVCAM_BIN=nonexistent .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_mmio_replays -v
```

Overall `av-cam.bin` maturity (on top of E7001): `43.87869277% -> 43.93641045%` (`tags`: `68.0816% -> 68.1350%`, `functions`: `2.9157% -> 2.9174%`, `mmio`: `4.5656% -> 4.8115%`).

## 6. Not established

- Silicon peripheral names and hardware side effects of registers in `0xf3c30000` and `0xf50a0000..0xf50c0000`.
- Runtime consumers of the 64-byte snapshot at `0x643a1c78..0x643a1cb7` and `avlog` transport downstream of `0x6393f794`.
- Equivalence on physical camera build `dd8f8d0c`.
