# E4003 — av-cam S2B DFE/Clkgen MMIO contracts (`0xFC002000`, `0xFC00A000`, `0xFC021000`, `0xFC040000`, `0xFC060000`, `0xFC0A7000`, `0xFC0A9000`, `0xFC0AC000`) and 16 pure S2B functions

- **Date:** 2026-11-29
- **Status:** Verified (offline original-code Unicorn Cortex-A9 execution, zero synthesized callee returns)
- **Domain / Shard:** `2B` (`docs/avcam-map/shards/S2B_sensor_readout.json`)
- **Related:** `E0534`, `E0657`, `E0757`, `E0778`, `E1841`, `E2034`, `E2237`, `E4000`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Verification test suite | `tests/test_avcam_s2_s2b_dfe_mmio_and_ctors.py` | tracked | (`unittest`, Capstone Thumb-2 + Unicorn `UC_ARCH_ARM` / `UC_MODE_THUMB`, `UC_CPU_ARM_CORTEX_A9`) |

Exact commands:

```powershell
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0xfc021000
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s2b_dfe_mmio_and_ctors -v
```

## 2. S2B Hardware MMIO Contracts (`6 SPEC_READY`, `2 DECOMPILED`)

### 2.1 `0xFC021000` — Leo Clkgen PLL (`DECOMPILED -> SPEC_READY`)

Phase 0 attributes all direct `0xFC021000` literal loads (`9` literal words in `0x63781f2c..0x63782048`) to the single `S2B` candidate span `0x63781eb4..0x63782078` (`454` B). Replaying all 10 functions in that span on original `av-cam.bin` bytes in Unicorn with **zero synthesized callee returns** (`100%` instruction coverage) proves:

- `0x63781eb4(unit_base, idx, bit_val)`: indexes 2-byte `(reg_idx, shift)` table `0x63ef490d`; when `reg_idx <= 9`, reads/modifies/writes bit `shift` of `[unit_base + 0x20104 + 16*reg_idx]` via `0x63cd8022` and `0x63cd8034` (`0xFC001000 + 0x20134 = 0xFC021134` for `reg_idx = 3`).
- `0x63781efc(sel, bit)` & `0x63781f30(sel, bit)`: write bit `0` (`sel=0`), bit `4` (`sel=1`), or bit `8` (`sel=2`) of `[0xFC021000]` and `[0xFC021008]`.
- `0x63781f64(val2)`: writes bits `[1:0]` of `[0xFC02100C]`.
- `0x63781f74(sel, val2)` & `0x63781fcc(sel, val2)`: write bits `[1:0]` (`sel=0`) or `[5:4]` (`sel=1`) of `[0xFC021010]` and `[0xFC02101C]`.
- `0x63781f98(sel, val2)`: writes bits `[1:0]` (`sel=0`), `[5:4]` (`sel=1`), or `[9:8]` (`sel=2`) of `[0xFC021014]`.
- `0x63781ff0(bit)`: writes bit `0` of `[0xFC021020]`.
- `0x63782000(bit_idx, set_flag)`: clears (`set_flag == 0`) or sets (`set_flag != 0`) `1 << bit_idx` in `[0xFC021024]`.
- `0x63782020(pll_id)`: returns bit `0` of `[0xFC021050]` (`id=0`), `[0xFC021054]` (`id=1`), or `[0xFC021058]` (`id=2`) — the PLL lock poll registers identified in `E0534`.
- Trailing `0xFC02A000` leaves (`0x6378204c`, `0x63782058`, `0x63782068`): read `u8[0xFC02A000]` and set bit `0` / bit `4` of `[0xFC02A008]`.

### 2.2 `0xFC040000` & `0xFC060000` — DFE Dual Filtered-Stream SRAM Windows (`LOCATED -> SPEC_READY`)

`0x63788cf0` (`140` B, zero callees) is the **sole function in `av-cam.bin`** referencing `0xFC040000` or `0xFC060000`. Replaying all branches in Unicorn (`UC_CPU_ARM_CORTEX_A9`, avoiding per-instruction/memory-hook TCG splits across `0x63788d4e: itt ls` per `E0657`) proves:

- `max_words == 0` (`r3 == 0`): writes `0 -> [r1]` and returns `0`.
- Bank selection: `[sp+0x18] == 2` or `[sp+0x14] == 0` selects CPU base `0xFC040000 + r5` paired with bus alias `0xFF040000 + r5` stored at `[r1]`; `[sp+0x18] != 2 && [sp+0x14] != 0` selects CPU base `0xFC060000 + r5` paired with bus alias `0xFF060000 + r5`.
- Coordinate filter & alignment pad: copies words from `r2` while `ubfx(w, 16, 14) <= u16[sp+0x1c] + u32[sp+0x20]` and `r4 <= ubfx(w, 4, 12) <= r4 + (u16[sp+0x1e] >> 2)` sequentially into `[cpu_base + 4*n]`, appends one pad word from `[r2]` when `byte_count & 7 != 0` (`0x63788d5c..0x63788d66`), and returns the 8-byte-aligned byte count.

### 2.3 `0xFC002000` — `Camera::DFECore::Ofmt_OfSgc` Instance-2 Base Bias (`LOCATED -> SPEC_READY`)

`0x63786248` (`Ofmt_OfSgc::Ofmt_OfSgc`, `vtable = 0x644fb008`) is the sole loader of `0xFC002000` (`[0x63786288]`). Constructor + vtable analysis and Unicorn replay of all 9 non-deleting vtable methods (`[0..8]`) with **zero synthesized callee returns** reveal Sony's constant-factoring idiom:

- `[this + 4]` stores `0xFC000000` (`id=0`), `0xFC001000` (`id=1`), or **`0xFC002000` (`id=2`)**, and every register method adds `+0xAD004..+0xAD64C` (`0xAC000 + 0x1600..`), mapping instance `2` onto hardware registers **`0xFC0AF004..0xFC0AF64C`**:
  - `[0] 0x63cd9bae`: writes `1` then `0` to `base + 0xAD600` (`0xFC0AF600`).
  - `[1] 0x63cd9b6a`: clears `base + 0xAD61C`, bit `0` of `base + 0xAD610`, and `base + 0xAD600`.
  - `[2] 0x637861b8` & `[5] 0x63cd9b24`: check `base + 0xAD610` busy status.
  - `[3] 0x63cd9ae2`: executes null-terminated `{addr, val}` script `[cfg + 0x2c]` (`id=2`) via `0x63789740`.
  - `[4] 0x63cd9b4c`: writes `u8[arg + 8]` to `base + 0xAD61C` (`0x6378622c` / `0x63786210`).
  - `[6] 0x63cd9b38`: returns bit `16` of `base + 0xAD610` (`0x637861e4`).
  - `[7] 0x63786294`: reads `+0xAD620`, `+0xAD61C`, `+0xAD610`, `+0xAD618`, `+0xAD64C`, `+0xAD004` and formats the register dump into `0x6393ff0c -> 0x6393f794`.
  - `[8] 0x63786154`: in-place `~Ofmt_OfSgc()`.

### 2.4 `0xFC0A9000` & `0xFC0AC000` — `Camera::DFECore::Aif` Types 3 & 4 (`LOCATED -> SPEC_READY`)

`0x637801cc` (`Aif::Aif`, `vtable = 0x644fac30`) is the sole loader of both `0xFC0A9000` (`type=3`, `[0x63780224]`) and `0xFC0AC000` (`type=4`, `[0x63780228]`). Replaying `0x637801cc` across `type = 0..5` and all 9 non-deleting vtable methods (`[0..8]`: `0x63cd6b94`, `0x63cd6da2 -> 0x63780234`, `0x637800bc`, `0x63cd6b4c`, `0x63cd6b4e`, `0x63cd6bfc`, `0x63cd6ca6`, `0x6378013c -> 0x6393f794`, `0x63780088`) on both `0xFC0A9000` and `0xFC0AC000` with **zero synthesized callee returns** proves the complete channel register contract (`[base + 0x000]`, `[base + 0x004]`, `[base + 0x008]`, and `[base + 0x200 + 0x80*ch + {+0x00, +0x04, +0x08, +0x10, +0x20}]`).

### 2.5 `0xFC00A000` (`TrsSgc`) & `0xFC0A7000` (`Ofmt_OutSgc` + `Ofmt_Mwrap`) (`LOCATED -> DECOMPILED`)

- `0xFC00A000` (`Camera::DFECore::TrsSgc`, constructor `0x63787264`, `vtable = 0x644fb180`): instance `2` stores base bias `0xFC00A000`, which its methods add to `+0xA1500..+0xA152C` -> **`0xFC0AB500..0xFC0AB52C`**. Constructor `0x63787264` and all 7 lock-free methods (`[2..8]`) execute unstubbed in Unicorn; graded `DECOMPILED` (not `SPEC_READY`) because `[0] 0x63cda932` and `[1] 0x63cdaa10` call `0x63cd82ae`, which acquires `liro.ko` service-table lock `0x635dcfa4`/`0x635dcfc0`.
- `0xFC0A7000` (`Camera::DFECore::Ofmt_OutSgc` `0x63780ac0` at `0xFC0A7C00`/`0xFC0A7D00` + `Camera::DFECore::Ofmt_Mwrap` `0x63785d98` at `0xFC0A7000`/`0xFC0A7400`): all 9 non-deleting methods of `Ofmt_OutSgc` (`[0..8]` of `0x644fac90`) and all lock-free methods of `Ofmt_Mwrap` (`[1..8],[10]` of `0x644fafa0`) execute unstubbed in Unicorn; graded `DECOMPILED` because `Ofmt_Mwrap` `[0] 0x63785c64` calls `liro.ko` lock `0x635dcfa4`/`0x635dcfc0`.

## 3. Sixteen Pure `S2B` Functions (`UNMAPPED -> SPEC_READY`)

All 16 `S2B` Phase-0 function spans below were replayed in Unicorn on original `av-cam.bin` bytes with **100% instruction coverage and zero synthesized callee returns**:

| `S2B` Function VA | Size | Identity / Verified Contract |
| --- | ---: | --- |
| `0x637801cc` | `104` B | `Camera::DFECore::Aif::Aif(this, type, ch)` (`tbb` types `0..4` + `>4` guard, zeroes `+9/+0xc`). |
| `0x6378081c` | `74` B | `Camera::DFECore::DrvSgc::DrvSgc(this, id)` (`vtable 0x644fad00`, `0xFC000000`/`0xFC001000`, `[this+0xc]=0x36`). |
| `0x63780ac0` | `64` B | `Camera::DFECore::Ofmt_OutSgc::Ofmt_OutSgc(this, id)` (`vtable 0x644fac90`, `0xFC0A7C00`/`0xFC0A7D00`). |
| `0x63781eb4` | `454` B | Leo Clkgen PLL (`0xFC021000`) + `0xFC02A000` 13-entry accessor span (`0x63781eb4..0x63782078`). |
| `0x63783b84` | `72` B | `Camera::DFECore::Ifmt_LnkSgc::Ifmt_LnkSgc(this, id)` (`vtable 0x644fad60`, zeroes `+0xc..+0x18`). |
| `0x6378417c` | `64` B | `Camera::DFECore::Ifmt_LnkSgcSub::Ifmt_LnkSgcSub(this, id)` (`0xFC000000`/`0xFC001000`). |
| `0x637847ec` | `68` B | `Camera::DFECore::Ifmt_RcvSgc::Ifmt_RcvSgc(this, id)` (`vtable 0x644fae30`, zeroes `[this+0xc]`). |
| `0x63784b9c` | `72` B | `Camera::DFECore::Img_imgSgc::Img_imgSgc(this, id)` (`vtable 0x644fae98`, zeroes `+0xc..+0x18`). |
| `0x63785d98` | `68` B | `Camera::DFECore::Ofmt_Mwrap::Ofmt_Mwrap(this, id, sub)` (`vtable 0x644fafa0`, `0xFC0A7000`/`0xFC0A7400`). |
| `0x63786248` | `76` B | `Camera::DFECore::Ofmt_OfSgc::Ofmt_OfSgc(this, id)` (`vtable 0x644fb008`, `0xFC000000`/`0xFC001000`/`0xFC002000`). |
| `0x63787264` | `82` B | `Camera::DFECore::TrsSgc::TrsSgc(this, id)` (`vtable 0x644fb180`, `0xFC000000`/`0xFC001000`/`0xFC00A000`, `[this+9]=1`). |
| `0x63788ef4` | `24` B | Unit-1 base predicate returning `([obj+4] == 0xFC001000) ? 1 : 0` via `0x63cdab4c`. |
| `0x6378b546` | `270` B | 256-entry LUT writer (`0x63e1225c`) + 5 `0xFC088xxx`/`0xF3C00xxx`/`0xFC02A018` register helpers (`0x6378b544..0x6378b64e`). |
| `0x639ad5c4` | `104` B | `0xFC09A400` descriptor initializer `0x639ad5e0` + header reader `0x639ad5c4` + 4 table getters (`0x639ad5ec..0x639ad624`). |
| `0x639ad64c` | `24` B | Zeroes 24-byte descriptor via `0x63d4c466` and sets `[r4+0xc] = 0xFC030000` (`0x63d4c71a`). |
| `0x63d48ebc` | `40` B | Initializes dual `0xFC030000` descriptor pair at `+0x04` (`0x639ad62c`) and `+0x1c` (`0x639ad64c`) and zeroes `+0x34..+0x4c`. |

## 4. Assumptions, Boundaries, and What Is Not Established

- **Assumptions / fixtures:** `av-cam.bin` is mapped at `0x635c6000` (`32` MiB arena) under `UC_CPU_ARM_CORTEX_A9` with mapped target MMIO pages (`0xFC000000..0xFC0AF000`, `0xF3C00000`, `0xFA008000`) and scratch/stack RAM. No callee return is synthesized in any `SPEC_READY` replay.
- **Not established:** The `liro.ko` spinlock service behind `0x635dcfa4`/`0x635dcfc0` (keeping `0xFC00A000` and `0xFC0A7000` at `DECOMPILED`), and physical sensor-pixel semantics of the DFE SRAM tables at `0xFC040000`/`0xFC060000`.
