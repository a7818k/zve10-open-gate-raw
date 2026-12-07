# E4002 — av-cam S1C hardware MMIO runtime contracts (`0xF0102000`, `0xF0103000`, `0xF30A1000`, `0xF30AD000`) and 9 pure leaf functions

- **Date:** 2026-11-29
- **Status:** Verified (offline original-code Unicorn execution, zero synthesized callee returns)
- **Domain / Shard:** `1C` (`docs/avcam-map/shards/S1C_memory_dma.json`, stacked on `E4000` PR `#683`)
- **Related:** `E0640`, `E0642`, `E0765`, `E1820`, `E1840`, `E1850`, `E1907`, `E1917`, `E1918`, `E1966`, `E2291`, `E4000`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Policy-verified live MMIO snapshots | `docs/avcam-map/live-mmio-msc.jsonl`, `docs/avcam-map/live-mmio-msc-vs-liveview.jsonl` | tracked | (`E2291` policy-`GO` live snapshots for `0xf0102000`, `0xf0103000`, `0xf30a1000`) |
| Verification test suite | `tests/test_avcam_s2_s1c_mmio_and_leaves.py` | tracked | (`unittest`, Capstone Thumb-2 + Unicorn `UC_ARCH_ARM` / `UC_MODE_THUMB`) |

Exact commands:

```powershell
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0xf0102000
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0xf30a1000
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s1c_mmio_and_leaves -v
```

## 2. S1C Hardware MMIO Contracts (`SPEC_READY`)

### 2.1 `0xF0102000` & `0xF0103000` (`pbl_dmac` units 0 and 1, `DECOMPILED -> SPEC_READY`)

`E1907` and `E1917` replayed `entry(pre)` (`0x635dc810`) and the runtime `pbl_dmac` driver (`0x63a59c9c..0x63a5ad14`), and `E2291` captured live camera snapshots on both pages, leaving the remaining unstubbed progress/status helpers and the `S1C` channel-descriptor constructor `0x63a10ae6` unreplayed. Replaying original `av-cam.bin` code in Unicorn with **zero synthesized callee returns** proves:

- `0x63d79f0c(&unit_out, &ch_inout)` (`0x63d79f0c..0x63d79f22`): splits channels `0..7` onto `unit = 0` (`0xF0102000`, `sub = ch`) and `8..15` onto `unit = 1` (`0xF0103000`, `sub = ch - 8`), verified across all `16` channels (`0..15`).
- `0x63a5a094(ch)` (`0x63a5a094..0x63a5a0c8`): reads `[U + 0x110 + 0x20*sub]`; returns `1` when bit `18` (`0x40000`, halt) is set, else `3` when bit `0` (enable) is set, else `0`, verified across both units (`ch = 3`, `ch = 11`).
- `0x63a5a0d0(ch, dst_out)` & `0x63a5a0f8(ch, rem_out)` (`0x63a5a0d0..0x63a5a11e`): read the active destination PA `[U + 0x104 + 0x20*sub]` (via `(sub + 8) << 5 + 4`) and remaining transfer count `[U + 0x10c + 0x20*sub] & 0xfff` (`lsls #20; lsrs #20`) across both units (`ch = 5`, `ch = 13`), closing the unreplayed progress-reader path noted in `E1917`.
- `0x63a59e70(ch)` (`0x63a59e70..0x63a59e9c`): writes `1 << sub` to both `[U + 0x08]` (`DMACIntTCClear`) and `[U + 0x10]` (`DMACIntErrClr`), reads `[U + 0x10]` back, and stores the readback to the posted-write sink (`ch = 6 -> 0x40` on `0xF0102000`, `ch = 11 -> 0x08` on `0xF0103000`).
- `0x63a10ae0` (Phase-0 `S1C` row `0x63a10ae6`, `238` B): pure call-free descriptor builder mapping `ch = 0..7` to `{+0x48 = 0xF0102000, +0x4c = ch}`, `ch = 8..15` to `{+0x48 = 0xF0103000, +0x4c = ch - 8}`, and `ch >= 16` to `{+0x48 = 0, +0x4c = 0}`, plus `r1[+0x44] - 0x0cc00000 -> r0[+0x68]`, verified across `ch = 0..16` with `100%` instruction coverage.

### 2.2 `0xF30A1000` (Memory-fill engine, `DECOMPILED -> SPEC_READY`)

`E1917` §5 identified the only runtime driver path for `0xF30A1000` outside `entry(pre)` (`0x635dc810`, proven in `E1907`/`E1918`): rows `41` (`0x63e23938`: `{0xF30A1000, 0xF30A1200, 0x0000}`) and `42` (`0x63e23944`: `{0xF30A1000, 0xF30A1280, 0x0101}`) of the 12-byte descriptor table `0x63e2374c`. Replaying all four pure original-code table-driver functions (`0x639af9dc..0x639afb40`) in Unicorn with **zero synthesized callee returns** proves:

- `0x639af9dc(id, cfg)`: indexes `row = 0x63e2374c + 12*id` (`r5 = row[+4]`, `flag = u8[row+8]`).
  - When `flag == 0` (`id = 41`, `0xF30A1200`), `0x639afa20` branches directly to `0x639afa3c` with `r2 == 0`, unconditionally clearing `[0xF30A120C]` to `0` and clearing control bit `5`.
  - When `flag != 0` (`id = 42`, `0xF30A1280`), bit `5` receives `cfg[3]`, and `[0xF30A128C]` is updated to `u32[cfg+0x10]` **unless** `[0xF30A1284] < 0` (bit 31 busy) **and** `([0xF30A1280] & 0x20) != 0` (`0x639afa2c..0x639afa38`), matching the busy-bit contract observed in `entry(pre)`.
  - `[r5 + 0x24]` receives `u32[cfg+0x0c]`; `[r5 + 0x20]` receives sentinel `0xff000000` (with control bits `16..19 = cfg[4] & 0xf` and bit `11 = 1`) when `cfg[5] == 3`, or `u32[cfg+0x08]` (with bits `16..19` and bit `11` cleared) when `cfg[5] != 3`; control bits `13` and `0` are cleared, `[r5 + 0x00]` is written and read back into `*[0x645aa858]` (`0x643681a4`).
- `0x639afaa4(id, addr_len_cfg)`: updates `[r5 + 0x24] = u32[cfg+8]` and `[r5 + 0x20] = (u8[cfg+0] == 3) ? 0xff000000 : u32[cfg+4]`.
- `0x639afad8(id, nibble)` & `0x639afb20(id)`: read-modify-write and read the 4-bit nibble at shift `4 * u8[row+9]` (`0` for `id = 41`, `4` for `id = 42`) in `[0xF30A1008]` (with posted-write readback into `0x643681a4`) and `[0xF30A1000]`. Together with `E1907`/`E1918` (`entry(pre)`) and `E2291` (`live-mmio-msc-vs-liveview.jsonl` live-view deltas `+0x21c: 0 -> 0x0b0b`, `+0x29c: 0 -> 0x7b0b`), the `0xF30A1000` contract is `SPEC_READY`.

### 2.3 `0xF30AD000` (`0xF30A` AXI bus-monitor / QoS counter unit 5, `LOCATED -> SPEC_READY`)

`E1850` had located `0xF30AD000` only as an argument to `0x639efe88(0xF30AD000, 0x50)` from `0x639eff08`. Disassembly of the preceding driver (`0x639efd0c..0x639efe78`) and table `0x63e2e494` (`16` 32-bit base pointers) shows that `0x63e2e494[5]` (`0x63e2e4a8`) is **`0xF30AD000`** (`14` active ports across `0xf3854000`, `0xf3954000`, `0xf388d000`, `0xf398d000`, `0xf30ad000`, `0xf30bd000`, `0xf31ad000..0xf31d1000`, `0xf3442000..0xf3449000`, with slots `3` and `14` null), and every hardware register accessor is a **pure, call-free original-code function** using posted-write sink `*[0x645ace20]` (`0x6438d63c`). Replaying all 8 accessors + self-check sequence `0x63d66976(5)` in Unicorn with **zero synthesized callee returns** establishes the complete `0x50`-byte register contract:

| Function | Register offsets on `0xF30AD000` (`id = 5`) | Verified contract |
| --- | --- | --- |
| `0x639efd0c()` | `+0x38..+0x4c` | Loops over all 16 `0x63e2e494` slots; writes `+0x38 = 1`, `+0x3c = 0`, `+0x40 = 3`, `+0x44 = 4`, `+0x48 = 0`, `+0x4c = 0x02297f80` (`36,274,048` cycles), and flushes readback of `+0x4c` to `[0x6438d63c]`. |
| `0x639efd58(5, cfg8)` | `+0x18`, `+0x24..+0x34` (`+0x48` on `10..13`) | Writes `u8[0]->+0x18`, `u8[1]->+0x24`, `u16[2]->+0x28`, `u16[4]->+0x2c`, `u8[6]>>2->+0x30`, `u8[7]>>2->+0x34`, and flushes readback of `+0x34` to `[0x6438d63c]`. |
| `0x639efda4(5, val)` | `+0x08` | Writes `val` to `+0x08` and flushes readback to `[0x6438d63c]`. |
| `0x639efdcc(5)` / `0x639efde0(5, val)` (`0x63d66972`) | `+0x00` | Reads `+0x00` / writes `val` to `+0x00` with posted-write readback. |
| `0x639efe08(5, en)` | `+0x10`, `+0x1c`, `+0x20` | `en != 0` writes `1` to `+0x1c, +0x20, +0x10` (readback `+0x10`); `en == 0` writes `0` to `+0x10, +0x20, +0x1c` (readback `+0x1c`). |
| `0x639efe44(5)` (`0x63d669ac`) | `+0x0c` | Returns `([+0x0c] != 0) ? 1 : 0`. |
| `0x639efe5c(5, en)` (`0x63d669b0`) | `+0x48` | Writes `(en != 0) ? 1 : 0` to `+0x48` with posted-write readback. |
| `0x63d66976(5)` | `+0x10`, `+0x1c`, `+0x20`, `+0x0c` | Runs `enable(1) -> status() -> status() -> enable(0)`, returning `0` when `+0x0c == 0` and `-7` (`0xfffffff9`) when `+0x0c != 0`. |

## 3. Nine `S1C` Pure Leaf Functions (`UNMAPPED -> SPEC_READY`)

Every executable instruction in each Phase-0 `S1C` function span was executed in Unicorn on original `av-cam.bin` bytes (`_exec_addrs_in_span(...) - seen == set()`, **100% instruction coverage, zero synthesized callee returns**):

| Phase-0 entry (true entry) | Span | Contract summary |
| --- | --- | --- |
| `0x6377d318` | `0x6377d318..0x6377d34c` (`60` B) | Packs 40-byte descriptor `[r0+0x00..+0x24]`; substitutes default pointer `0x63e06c10` (`*[0x645a8d8c]`) when `r1 == 0`. |
| `0x637acadc` | `0x637acadc..0x637acb40` (`114` B) | Computes 6 stride/size fields (`[r0+0x30/0x34/0x70/0x74/0xb0/0xb4]`) from `[r0+0x10]`, `[r0+0x14]`, `r1..r3`, and `[sp+0x10]`, applying per-field byte overrides at `0x6441d348 + 0xaa..0xaf` when non-zero. |
| `0x63979b36` (`0x63979b34`) | `0x63979b34..0x63979bce` (`170` B) | 5-case `tbb` (`r2 = 1..5`): copies 6+4 bytes from `0x64338b70 + 0x1855..0x185f` (`r2 in {1,2}`) or `0x64336658 + 0x1435..0x143f` (`r2 in {3,4,5}`) into `r0[0..5]` / `r1[0..3]`; out-of-range `r2` tail-calls `0x6393ff0c -> 0x6393f794` with no post-call continuation. |
| `0x63a10ae6` (`0x63a10ae0`) | `0x63a10ae0..0x63a10bc2` (`238` B) | Builds 112-byte DMA/ISP channel descriptor (`+0x00 = 0x644ff920`, sub-offsets `+0x44/+0x1000/+0x4000/+0x5000/+0x7000/+0x8000`, `pbl_dmac` unit base `0xF0102000` / `0xF0103000` / `0`, subchannel `0..7`). |
| `0x63a53b08` (`0x63a53b04`) | `0x63a53b04..0x63a53bc0` (`244` B) | Initializes 13 PC-relative parameter blocks (`720x480` dimensions `0x2d0`/`0x1e0`, thresholds `0x27`/`0x271`/`0x2a9`/`0x35f`/`0x206`, enable flags). |
| `0x63ad3b6e` (`0x63ad3b6c` + `0x63ad3bb0`) | `0x63ad3b6c..0x63ad3c22` (`190` B) | 8-lane `s16` table scaler (`((clamp(u8[cfg+0x29], 1..7 else 8) * s16[0x6442d768 + 0x1000 + 16*r0 + 2*i]) >> 3) -> r1[i]`) plus 4-way `(u8[cfg+0x98]==1) x (r1!=0)` halfword-quad unpacker zeroing `r0[+0/+4/+0xa/+0xc]`. |
| `0x63b868d2` (`0x63b868cc` + `0x63b8696c`) | `0x63b868cc..0x63b86976` (`218` B) | Encodes 5 byte flags (`[r1+0x1be8..0x1beb]`, `[r1+0x7b4]`), `[r1+0x750]`, and override `u8[0x6449aba8]` (`1`/`2`) into `u8[0x6416ffc6]` and `u8[0x6416ffcc]`; `0x63b8696c` returns `0x643e2f0c`. |
| `0x63bbe93e` (`0x63bbe93c`) | `0x63bbe93c..0x63bbe978` (`70` B) | Selects mode pair `+0x1e0/+0x1e4` (`u8[0x6442feb0+0x1c] == 1`) vs `+0x60/+0x64` and copies non-zero `u16[0x64423e08+0x62]` into `u16[r0+0x42]` iff `mode == 2 && sub != 1 && u8[r1+0x87b] == 1`. |
| `0x63bc0d8c` | `0x63bc0d8c..0x63bc0dc8` (`68` B) | Compares `([r0+0x374], [r0+0x36c])` against `([r1+0x124], [r1+0x120])` and, when `u8[0x64423e08+0x0a] != 0 && u8[r1+0x128] != 0`, clears `u8[r1+0x128] = 0` and forces return `1`. |

## 4. Assumptions, Boundaries, and What Is Not Established

- **Assumptions / fixtures:** `av-cam.bin` is mapped at `0x635c6000` (`32` MiB arena covering image + BSS/GOT) with mapped MMIO pages (`0xF0102000`, `0xF0103000`, `0xF30A1000`, and the 14 non-null `0x63e2e494` pages) and scratch/stack RAM (`0x62100000..0x62240000`). No callee return is synthesized in any `SPEC_READY` test.
- **Not established:** Hardware-internal AXI arbitration timing of `0xF30A1000` / `0xF30AD000`, peripheral-request selector tables inside `0x63a5a844` (`LOCATED`), and the non-logger callees of the three `MemAreaMSDebug_*` functions (`DECOMPILED`).
