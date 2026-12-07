# E4004 — av-cam S2B non-cyclic DFE table pages (`0xFC0B0000..0xFC0B6000`, `0xFC0B8000..0xFC0BE000`), `0xFC01F000`, `0xFC09B000`, and virtual table methods (`0x63783ca4`, `0x63784c9c`, `0x63783ee8`)

- **Date:** 2026-11-29
- **Status:** Verified (offline original-code Unicorn Cortex-A9 execution, zero synthesized callee returns)
- **Domain / Shard:** `2B` (`docs/avcam-map/shards/S2B_sensor_readout.json`, stacked on `E4003` PR `#716`)
- **Related:** `E0657`, `E1841`, `E4000`, `E4003`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Verification test suite | `tests/test_avcam_s2_s2b_noncyc_tables_and_setters.py` | tracked | (`unittest`, Capstone Thumb-2 + Unicorn `UC_ARCH_ARM` / `UC_MODE_THUMB`, `UC_CPU_ARM_CORTEX_A9`) |

Exact commands:

```powershell
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0xfc0b0000
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0xfc01f000
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s2b_noncyc_tables_and_setters -v
```

## 2. Sixteen `S2B` Hardware MMIO Contracts (`LOCATED -> SPEC_READY`)

### 2.1 `0xFC01F000` — 19-Register Write-Only Setter Bank (`LOCATED -> SPEC_READY`)

All 19 literal loads of `0xFC01F000..0xFC01FFFF` in `av-cam.bin` reside in the contiguous frameless leaf bank `0x63780980..0x63780a5e` (`ldr r3, [pc, #4]; str r0, [r3]; bx lr`, except `0x63780a04` which unconditionally stores `0` to `0xFC01F148`). Replaying all 19 leaves in Unicorn with **zero synthesized callee returns** proves the complete register-write contract across `+0x010`, `+0x014`, `+0x01C`, `+0x110`, `+0x114`, `+0x118`, `+0x11C`, `+0x138`, `+0x140`, `+0x144`, `+0x148` (`0`), `+0x14C`, `+0x154`, `+0x158`, `+0x15C`, `+0x160`, `+0x164`, `+0x168`, and `+0x17C`.

### 2.2 `0xFC09B000` — Gated Bounded ARM Block-Copy Window (`LOCATED -> SPEC_READY`)

Whole-image literal and branch scans confirm `0xFC09B000` has a single loader (`0x637896f8` from `[0x63789700]`) called exclusively by `0x63cdd328(src, byte_len)`. Replaying `0x63cdd328` end-to-end on original `av-cam.bin` bytes in Unicorn (including the Thumb-to-ARM interworking veneer `0x639c0010 -> 0x63ab8098` ARM `memcpy`) with **zero synthesized callee returns** proves:

- `0x63cdd328` asserts `[0xFC099A14] = 1` (`0x63789520`), invokes `0x637896ec(src, byte_len)` which clamps `byte_len` to `0x2A30` (`10,800` B, `0xFC09B000..0xFC09DA2F`) and copies `min(byte_len, 0x2A30)` bytes via ARM `ldm/stm` + byte tail (`0x63ab8098`), then clears `[0xFC099A14] = 0` (`0x63789520`), verified on both unaligned sub-page (`0x25` B) and clamped (`0x3000 -> 0x2A30` B) transfers.

### 2.3 `0xFC0B0000`, `0xFC0B1000`, `0xFC0B2000`, `0xFC0B8000`, `0xFC0B9000`, `0xFC0BA000` — `Camera::DFECore::Ifmt_LnkSgc` Non-Cyclic & ZIF Table Windows (`LOCATED -> SPEC_READY`)

Whole-image literal, MOVT, and vtable scans confirm these six pages are referenced solely by two virtual methods of `Camera::DFECore::Ifmt_LnkSgc` (`vtable = 0x644fad60`, constructor `0x63783b84`):

- **Slot `+0x0C` (`0x63783ca4`, `396` B)**:
  - Runs null-terminated `{addr, val}` script `[cfg + 0x08]` (`id=0`) or `[cfg + 0x0c]` (`id=1`) via `0x63789740`.
  - When `[this + 0x18]` transitions out of `{7, 8}` (`0x63783d14..0x63783da0`), drains/restarts the SGC while polling slot `+0x18` (`0x63cd8572`: bit `16` of `[base + 0xA1310]`).
  - Copies `[cfg + 0xB4]` words via `0x63783c54 -> 0x63cdd364` gated by bit `8` (`0x100`) of `[base + 0xA3008]` (`0xFC0A3008` on unit 0, `0xFC0A4008` on unit 1) into **`0xFC0B1000`** (`[cfg+0x84]`, unit 0) / **`0xFC0B9000`** (`[cfg+0x88]`, unit 1) and **`0xFC0B2000`** (`[cfg+0x8c]`, unit 0) / **`0xFC0BA000`** (`[cfg+0x90]`, unit 1), caching table pointers at `[this + 0x10]` and `[this + 0x14]`.
  - Computes SWAR trailing-zero index (`0x63cd86c8`) of `u16[[[arg+8]+0x0c]+0xb8]` and dispatches virtual slot `+0x28` (`0x63783ee8`).
- **Slot `+0x28` (`0x63783ee8`, `290` B)**:
  - Indexes ZIF table pointer `[([cfg+0x7c] or [cfg+0x80]) + 4*idx]` and copies `[cfg + 0xB4]` words via `0x63783e30 -> 0x63cdd364` (gated by `[base + 0xA3008]` bit `8`) into **`0xFC0B0000`** (`id=0`) or **`0xFC0B8000`** (`id=1`), caching at `[this + 0x0c]`; when SGC is running (`[base + 0xA1310]` bit `16 == 1`) and `[base + 0xA130C] & 0xf` is in `{3, 4, 6, 8}`, `0x63783e30` rewrites the field to `{0, 1, 5, 7}` (`tbb` at `0x63783e60`), skips the copy, and sets `u8[arg + 0x0c] = 1`.

### 2.4 `0xFC0B3000..0xFC0B6000` & `0xFC0BB000..0xFC0BE000` — `Camera::DFECore::Img_imgSgc` 4-Way Non-Cyclic Table Windows (`LOCATED -> SPEC_READY`)

Whole-image scans confirm all eight pages are referenced solely by virtual slot `+0x0C` (`0x63784c9c`, `508` B) of `Camera::DFECore::Img_imgSgc` (`vtable = 0x644fae98`, constructor `0x63784b9c`). Replaying `0x63784c9c` across units `0`, `1`, and `2`, cached/uncached pointers, and all Dfi/Srsw/Mxcm check combinations with **zero synthesized callee returns** proves:

- Runs script `[cfg + 0x18]` (`id=0`) or `[cfg + 0x1c]` (`id=1`) via `0x63789740`.
- Validates Dfi (`[base+0xA1D10] & 3` and `[base+0xA1D4C] & 1`), Srsw (`([base+0xA1D10] >> 16) & 3` and `[base+0xA1D7C] & 1`), and Mxcm (`[base+0xA1E08]` bits `9:8`/`1:0` and `[base+0xA1E8C]`/`[base+0xA1ED0]` bit `0`) against the four table pointers (`+0x94/+0x9c/+0xa4/+0xac` on unit 0; `+0x98/+0xa0/+0xa8/+0xb0` on unit 1).
- Copies `[cfg + 0xB4]` words via `0x63784c4c -> 0x63cdd364` gated by `[base + 0xA5004] = 1 -> copy -> 0` (`0xFC0A5004` on unit 0, `0xFC0A6004` on unit 1) when `[base + 0xA1410]` bit `16 == 0` into **`0xFC0B3000..0xFC0B6000`** (unit 0) and **`0xFC0BB000..0xFC0BE000`** (unit 1), updating `[this + 0x0c..+0x18]`.

## 3. Three `S2B` Functions (`2 SPEC_READY`, `1 DECOMPILED`)

- **`0x63783ca4` (`396` B, `UNMAPPED -> SPEC_READY`)** & **`0x63784c9c` (`508` B, `UNMAPPED -> SPEC_READY`)**: **100.0% of every executable instruction** in both Phase-0 spans (`_exec_addrs_in_span(...) - seen == set()`) ran on original `av-cam.bin` bytes in Unicorn with **zero synthesized callee returns** (in `0x63784c9c`, all three `bl 0x6393ff0c` error sites fall directly into merge labels `0x63784d52`, `0x63784d82`, and `0x63784dd0` already executed on the non-error path).
- **`0x63783ee8` (`290` B, `UNMAPPED -> DECOMPILED`)**: Every executable instruction in `0x63783ee8..0x63783ff4` ran with zero synthesized returns except the single 2-byte branch `0x63783f62: b #0x63783fd8` immediately after `0x63783f5e: bl #0x6393ff0c`; kept at `DECOMPILED` under the strict `E0776` rule.

## 4. Assumptions, Boundaries, and What Is Not Established

- **Assumptions / fixtures:** `av-cam.bin` is mapped at `0x635c6000` (`32` MiB) under `UC_CPU_ARM_CORTEX_A9` with `0xFC000000..0xFC0D0000` MMIO RAM and scratch/stack RAM. No callee return is synthesized.
- **Not established:** Optical/ISP meaning of the Dfi, Srsw, Mxcm, and ZIF table words consumed by the DFE hardware engines, and `0x6393f794` message-wait execution behind `0x63783f62`.
