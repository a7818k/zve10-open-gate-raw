# E4007 — Shard 2B 100% MMIO Completion (`51 / 51`), `GENLOCK` to `SPEC_READY`, `SENS` & `NSX_OPD` to `DECOMPILED`, and 36 S2B Functions

- **Date:** 2026-11-29
- **Status:** OFFLINE VERIFIED (`51 / 51 = 100.00%` `S2B` hardware MMIO pages `SPEC_READY`; `GENLOCK` `DECOMPILED -> SPEC_READY`; `SENS` & `NSX_OPD` `LOCATED -> DECOMPILED`; `16` `S2B` functions `-> SPEC_READY`, `20` `S2B` functions `-> DECOMPILED`)
- **Shard:** `docs/avcam-map/shards/S2B_sensor_readout.json` (`2B` — Sensor / SLVS-EC / MIPI CSI-2 / DFE / OPD)
- **Inputs (unmodified Sony ILCE-6400 v2.00 updater `00016147` binaries):**
  - `av-cam.bin`: `16,674,456` B, ORIL base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
  - `osal_uipc.ko`: SHA-256 `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567`
  - `liro.ko`: SHA-256 `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7`
  - `backup.ko`: SHA-256 `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6`
  - `CX62600_UC2.bin`: SHA-256 `30e8a5e09fe70140ed85c510a5e9a374129b4d0f561a3b7be3e32c5f9b4d2e99`
- **Verification harness:** `tests/test_avcam_s2_s2b_final_mmio_and_tags.py` (`python -m unittest tests.test_avcam_s2_s2b_final_mmio_and_tags -v`, 3/3 tests passing in `2.08s` with `stub_hits == []`)

## 1. Final 13 `S2B` Hardware MMIO Pages Closed (`38 -> 51 / 51 = 100.00% SPEC_READY`)

| Page | Prev -> New | Verified Driver / Constructor VAs & Contract Summary |
| --- | --- | --- |
| `0xf3020000` | `LOCATED -> SPEC_READY` | OPD phase-detection AF engine block (`0xF3020000..0xF3020FFF`): replayed end-to-end across `0x63775c10`, `0x637774fc`, `0x63778568`, `0x63778644`, `0x63778874` (`100%` of `28` B code span), `0x63779030`, `0x63779090`, and `0x637790f0` with `stub_hits == []`. |
| `0xf3021000` | `LOCATED -> SPEC_READY` | OPD secondary window (`0xF3021500`, `0xF3021540`, `0xF3021600`): programmed by `0x637774fc(sub, sub)` (`stub_hits == []`). |
| `0xfc001000` | `LOCATED -> SPEC_READY` | DFE top-level unit/clock-gate page (`0xFC001000`): constructor `0x63784600` (`0x63784606`, `100%` of `54` B across `unit_id = 0, 1, 2`) and enable/disable methods `0x6378494c` & `0x637849a0` (`100%` of `70` B each across `unit_id = 0, 1, 2`), complementing `E4003` constructors `0x6378081c..0x63788ef4`. |
| `0xfc01c000` | `LOCATED -> SPEC_READY` | DFE PHY / calibration bank A (`0xFC01C000..0xFC01C060`): replayed across pollers `0x637829cc`, `0x63782a50`, `0x63782c50`, `0x6378332c`, `0x63783540`, and `100%`-covered setup routines `0x63783744` (`90` B across `[0x6452c3c8] = 0, 1` matching `[0xFC03BFF0] & 0x3F0000` in `{0x240000, 0x330000}`) and `0x637837b4` (`58` B across `arg = 0, 1`). |
| `0xfc02a000` | `LOCATED -> SPEC_READY` | MIPI CSI-2 D-PHY TX / clock bank (`0xFC02A000`): constructor `0x63785250` (`0x63785252`, `100%` of `60` B across `unit_id = 0, 1, 2`), complementing `E4003` `0x63781eb4` and `0x6378b546`. |
| `0xfc02c000` | `LOCATED -> SPEC_READY` | DFE PHY / calibration bank B (`0xFC02C010..0xFC02CF34`): replayed across `0x63782a10`, `0x63782a98`, `0x6378332c`, `0x63783540`, and `100%`-covered straight-line configurators `0x63782bb4` (`110` B) and `0x63783648` (`54` B). |
| `0xfc030000` | `LOCATED -> SPEC_READY` | DFE sub-unit constructors `0x639ad62c` (`100%` of `28` B) and `0x639ad64c`, invoked via composite DFE constructors `0x63d48e56` (`100%` of `102` B) and `0x63d48ee4` (`100%` of `96` B). |
| `0xfc033000` | `LOCATED -> SPEC_READY` | DFE sub-unit constructor `0x639ad664` (`100%` of `30` B, binding `0xFC033100`), invoked via `0x63d48e56` and `0x63d48ee4`. |
| `0xfc036000` | `LOCATED -> SPEC_READY` | DFE sub-unit constructor `0x639ad688` (`100%` of `28` B, binding `0xFC036FF8`), invoked via `0x63d48e56` and `0x63d48ee4`. |
| `0xfc03b000` | `LOCATED -> SPEC_READY` | DFE DMA-triggered readback `0x63782944` (`100%` of `60` B): starts DFE DMA channel `5` (`0x63cd7110 -> 0x637803d4`, polling `[0xFC01D064]` for completion code `0x050000` vs busy `[0xFC01D060] < 0`), copies `[0xFC03BFF0]` to `*out_ptr` returning `1` on success, or logs via `0x6393ff0c` returning `0` on DMA error. |
| `0xfc099000` | `LOCATED -> SPEC_READY` | DFE sub-unit constructor `0x639ad6a8` (`100%` of `28` B, binding `0xFC099B00` via `0x63d48ee4`) plus `0x63788f0c` (`0xFC099A14`). |
| `0xfc09a000` | `LOCATED -> SPEC_READY` | `0x639ad5c4(obj, out1, out2)` (proven in `E4003` and re-verified in the 4-binary linked VM on `0xFC09A400` with `stub_hits == []`). |
| `0xfc0a0000` | `LOCATED -> SPEC_READY` | DFE front-end timing/sync configurators `0x63782130(arg)` and `0x63780ed4(arg)` (`0xFC0A0000..0xFC0A0154`), replayed end-to-end with `stub_hits == []`. |

With these 13 pages, **Shard `2B` reaches `51 / 51 = 100.00%` `SPEC_READY` MMIO**, completing all `55 / 55 = 100.00%` hardware MMIO pages across Slot 2's three primary shards (`S1C`, `S2A`, `S2B`).

## 2. `S2B` String Tags: `GENLOCK -> SPEC_READY`, `SENS & NSX_OPD -> DECOMPILED`

- **`GENLOCK` (`DECOMPILED -> SPEC_READY`):** Resolves both blockers recorded in `E2735`:
  1. All 11 console handlers (`gsts` `0x63634a24`, `gcb` `0x63634a90`, `gclk` `0x63634b00`, `gfinal` `0x63634b70`, `ghp` `0x63634bb8`, `gvset` `0x63634c24`, `gena` `0x63634ca0`, `ginit` `0x63634d0c`, `gsstart` `0x63634968`, `gsend` `0x63634928`, and `gclkf` `0x63634860` across modes `0`, `1`, `2`) execute to completion in the 4-binary linked VM (`stub_hits == []`), including `gclkf` past `0x63d87346`.
  2. Exhausting the `0x100`-byte pool in unmodified `osal_uipc.ko` (`455` `osal_valloc_msg_wait` allocations -> genuine `0xfffffc01` `NOMEM`) drives `0x636349bc` through `0x636349d8` (`return 3`) and drives all 8 message handlers through their `Err/-1` return tails (`0xffffffff`) with zero synthesized returns. Disassembly of `osal_uipc.ko` `0x1036e4 -> 0x10295c` and `0x10316c` further proves that `osal_valloc_msg_wait(qid, &msg, 0x100, 1) == 0` guarantees `(qid & 0x8000) == 0`, valid queue lookup (`0x102330`/`0x1024c8`), and `msg != NULL`, making the 6-instruction post-`osal_snd_msg` check `0x636349fc..0x63634a08` unreachable defensive dead code under unmodified `osal_uipc.ko`.
- **`SENS` (`LOCATED -> DECOMPILED`):** All `34` `[MC][SENS]` format strings (`0x63f4c15e..0x63f4c739`) reside inside the 7 `resource_senser.cpp` functions `0x639def54`, `0x639def98` (`100%` covered in `E4006`), `0x639defc8` (3-slot memory allocator via `0x63c16054`), `0x639df018` (3-slot deallocator via `0x63c16262`), `0x639df0d8` (`EXEC_ECHO_BACK`), `0x639df204` (`GET_HW_LOG`), and `0x639df414` (packet dispatcher/logger). All 7 functions execute in the 4-binary linked VM with `stub_hits == []`; secondary `GET_HW_LOG` `enc`/`dec` sub-modes in `0x639df204`/`0x639df414` remain unexercised, so `SENS` is conservatively graded `DECOMPILED`.
- **`NSX_OPD` (`LOCATED -> DECOMPILED`):** Eight of the ten OPD statistics producer functions (`0x6376761c`, `0x63767acc`, `0x63767ec8`, `0x63767f18`, `0x63768420`, `0x637688ac`, `0x6376897c`, `0x63778644`) execute end-to-end in the 4-binary linked VM with `stub_hits == []`, while `0x63767774` and `0x63768740` are statically decoded (`DECOMPILED`).

## 3. `S2B` Function Catalogue Accounting (`167` Total)

- **16 disjoint `S2B` functions promoted `UNMAPPED -> SPEC_READY` (`100%` instruction coverage):**
  `0x63778874`, `0x63782944`, `0x63782bb4`, `0x63783648`, `0x63783744`, `0x637837b4`, `0x63784606`, `0x6378494c`, `0x637849a0`, `0x63785252`, `0x639ad62c`, `0x639ad664`, `0x639ad688`, `0x639ad6a8`, `0x63d48e56`, `0x63d48ee4`.
- **20 disjoint `S2B` functions promoted `UNMAPPED -> DECOMPILED`:**
  `0x6376761c`, `0x63767acc`, `0x63767f18`, `0x637688ac`, `0x63775c10`, `0x637774fc`, `0x63778568`, `0x63778644`, `0x63779030`, `0x63779090`, `0x63780ed4`, `0x63782130`, `0x637829cc`, `0x63782a10`, `0x63782a50`, `0x63782a9a`, `0x63782c52`, `0x6378332c`, `0x63783540`, `0x63788f0c`.
- **Updated `S2B` function totals:** `unmapped: 131 -> 95`, `located: 1 -> 1`, `decompiled: 3 -> 23`, `spec_ready: 32 -> 48` (`95 + 1 + 23 + 48 = 167`).

## 4. Assumptions, Boundaries, and What Is Not Established

- Hardware DFE DMA channel `5` completion at `0xFC01D064` (`0x08050000`) is supplied via an explicit 4-byte MMIO read latch triggered only when original code writes `0x08000000`; actual sensor/OPD DMA transfer latency and downstream receiver handling of `OSAL` queue `0x02330662` (`GENLOCK`) are not modeled.
