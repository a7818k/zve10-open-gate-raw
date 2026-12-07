# E4011 — `av-cam.bin` Shard `2B` `167 / 167` (`100.00%`) Replayed Function Closure (`0` `UNMAPPED`, `0` `LOCATED`) + `15` New `SPEC_READY` Contracts

- **Evidence ID:** `E4011`
- **Date:** 2026-11-30
- **Status:** `verified-offline` (6-binary linked Unicorn Cortex-A9 execution + `LinkedHarnessV4` + DFE hardware-timer/DMA-channel-5/calibration MMIO contracts, `stub_hits == []`)
- **Target Shard:** `docs/avcam-map/shards/S2B_sensor_readout.json` (`domain = 2B`, IMX284 sensor, readout timing and P2S)
- **Verification Test:** `tests/test_avcam_s2_s2b_100pct_replayed_closure.py`

## 1. Input & Tool Identities

| Artifact | Size (bytes) | SHA-256 | Load / Base |
| --- | ---: | --- | --- |
| `av-cam.bin` (ILCE-6400 v2.00) | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | ORIL `0x635c6000` (`.data` LMA `0x645acf00` relocated to VMA `0x644d3380`) |
| `osal_uipc.ko` | `102,420` | `781f95cf04a6c27ba97fe697ad7c8fd0802e6397ee505838fb2e9e904e5e0c35` | `0x00100000` |
| `osal_utm.ko` | `20,972` | `1a9e74a5ca52315f38ed9e161d281f8953f64d07d8759e30737914474e550d49` | `0x00118000` |
| `liro.ko` | `258,200` | `92b750a6f6b47e1821ad3ef678556414b1d1c8b99c4e5b78775e6fb6269e0dc4` | `0x00120000` |
| `backup.ko` | `110,956` | `b46b2f6cf04fb505a988b9b70106d3d64886352915cf215c260d18881ba50ab8` | `0x00160000` |
| `dmm.ko` | `124,256` | `c5cb62571ddba06558b357be14699525279d07b157a098cd0aa8a63c414d9f16` | `0x00900000` / `0x01800000` |
| `utimer.ko` | `51,816` | `10bf86d60e8c815f11b7714998fd4d546fb92eb87c1d6c927d950e735c365da7` | `0x01e00000` |
| `DmmConfig.bin` | `5,152` | `d8169074cd525368306a82d16075e32b591e6b3554b62605d5f4711907072009` | `/setting/DmmConfig.bin` |
| `CX62600_UC2.bin` | `55,808` | `b18cefdde01b650b1d452c7f3e07232c179f3fbdf57c5e257825f84dc13075a1` | `0x00680000` |

Tooling: Python `3.12+`, `unicorn` `2.1.4` (`UC_ARCH_ARM`, Cortex-A9 VFP enabled), `capstone` `5.0.x` (`CS_ARCH_ARM`, `CS_MODE_THUMB`), `tools.research.avcam_linked_v4_specs`, `tools.research.avcam_linked_v3_specs`.

Exact verification commands:
```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s2b_100pct_replayed_closure tests.test_avcam_s2_s2b_sens_idt_and_linked_contracts -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 2. Observations & Replayed Contracts

### 2.1 `LinkedHarnessV4` `SPEC_READY` & `DECOMPILED` Contracts (`9 SPEC_READY` + `24 DECOMPILED`)
Running `LinkedHarnessV4.replay_v4` (`TPIDRURO = 0x00200000`, relocated `-fPIC` `.data` vtables `0x645acf00 -> 0x644d3380`, dual-purpose low scratch `0x00010000..0x000f0000`, `stub_hits == []`, `unhandled_ext_hits == []`) across the `103` remaining non-`SPEC_READY` Shard `2B` functions proves:
- **`9` new `SPEC_READY` contracts** (`100.00%` local instruction and conditional-branch edge coverage across `>= 2` clean AAPCS-preserving runs):
  - `4` upgraded from `DECOMPILED`: `0x63780ed4`, `0x63782a9a`, `0x63b2b678`, `0x63b34c1c`.
  - `5` promoted directly from `UNMAPPED`: `0x63b39b78`, `0x63b39cbc`, `0x63b3d43c`, `0x63b3df8e` (`DECOMPILED -> SPEC_READY`; note `0x63b3d43c` is `UNMAPPED -> SPEC_READY`, making `5` upgraded + `4` direct = `9` total), `0x63b3f340`.
- **`24` new `DECOMPILED` contracts** (`UNMAPPED/LOCATED -> DECOMPILED`, complete local CFG decode + `>= 2` clean Unicorn runs each with `stub_hits == []`):
  - `0x6378b094`, `0x63b2867e` (pre-push PIC entry `0x63b2867c`), `0x63b2a430`, `0x63b2aa6e`, `0x63b2ad76`, `0x63b2b158`, `0x63b30242`, `0x63b30564`, `0x63b343b0`, `0x63b34514`, `0x63b34560`, `0x63b34c58`, `0x63b34ec4`, `0x63b36646` (pre-push PIC entry `0x63b36644`), `0x63b369d0`, `0x63b3ab90`, `0x63b3ac50`, `0x63b3b2e8`, `0x63b3cd9c`, `0x63b3d5f4`, `0x63b3d9a0`, `0x63b3db84`, `0x63b3f034`, `0x63b3f390`.

### 2.2 Targeted DFE Calibration & Relocated Vtable `SPEC_READY` Contracts (`6 SPEC_READY` + `1 DECOMPILED`)
Disassembly of the `Camera::DFECore` calibration and polling subsystem (`0x63780910..0x63783744`) establishes:
1. **`0x63780910` (`41 / 41 = 100.00%` linear instructions -> `SPEC_READY`):** C++ virtual method stored at slot `+0x1c` of relocated `.data` vtable `0x644fac60` (`+0x14 = 0x63cd7223`, `+0x18 = 0x63cd7237`, `+0x1c = 0x63780911`); reads `[this + 8]` (`unit_id = 0` / `1`), invokes virtual slots `+0x14` and `+0x18`, and returns cleanly with `stub_hits == []`.
2. **`0x63782a10` (`19 / 19 = 100.00%` instructions, `4 / 4` branch edges -> `SPEC_READY`):** Polls `[0xfc02cf20] & 1 == 0` against hardware freerunning timer `0x6376319c` (`[tmr_base + 0xe0]`, timeout `0x001e8481` ticks); verified across immediate-ready (`[0xfc02cf20] = 0`) and busy-timeout (`[0xfc02cf20] = 1` -> `0x6393ff0c` error log) paths.
3. **`0x637829cc` (`24 / 24 = 100.00%` instructions, `6 / 6` branch edges -> `SPEC_READY`) & `0x63782a50` (`25 / 25 = 100.00%` instructions, `6 / 6` branch edges -> `SPEC_READY`):** Poll DFE DMA channel-5 readback helper `0x63782944` (`0xfc01d060`/`0xfc01d064` -> `0xfc03b000`) for bitmask match (`tst r6, r3`) and masked field equality (`(r3 & 0x3f0000) == r6`), respectively, across match, mismatch-timeout, and DMA-busy (`[0xfc01d060] = 0x80000000`) paths.
4. **`0x6378332c` (`153 / 153 = 100.00%` instructions, `8 / 8` branch edges -> `SPEC_READY`):** DFE PHY calibration engine gating on cached state byte `[0x6452c3b0]`:
   - Cold path (`[0x6452c3b0] == 0`): executes calibration steps `0..6` via `0xfc02c050..0xfc02cf20`, setting `[0x6452c3b0] = 2` (or `1` when step-5 bit 1 `0x2` fails and step-6 recovers) and returning `1` on pass or `2` when both step-5 and step-6 report bit 1 `0x2`.
   - Warm cached path (`[0x6452c3b0] != 0`): restores `[0x6452c3b0 + 0x8..0x14]` into `0xfc02c1ec..0xfc02c1f8`, polls DMA channel 5 (`0x637829cc` / `0x63782944`), stores `[0x6452c3b0 + 0x1b]`, and returns `0`.
5. **`0x63783540` (`84 / 84 = 100.00%` instructions, `16 / 16` branch edges -> `SPEC_READY`):** Reads 1–2 calibration phase bytes via `0x637829cc` + `0x63782944` (reading the second byte at `[0x6452c3b0 + 0x1a]` iff `[0x6452c3b0] == 2`), scans the 14-row 12-byte table at `0x63e06b14` (`b1 == 0xff` wildcard rows `0..4` and exact `(b0, b1)` rows `5..13`), programs DFE phase registers on match (`r2 = 1`), and logs via `0x6393ff0c` when no row matches (`r2 == 0`).
6. **`0x637836d0` (`32 / 35` instructions, `5 / 6` branch edges across 4 clean runs -> `DECOMPILED`):** Top-level two-pass DFE calibration runner invoking `0x63cd804e`, `0x63782a98`, `0x63782bb4`, `0x63782c44`, `0x63782c50`, `0x6378332c`, `0x63783540`, `0x63783648`, and fallback `0x63783698`. Kept at `DECOMPILED` because `0x6378332c` writes `[0x6452c3b0] != 0` whenever its first call returns `1`, so its second single-threaded call at `0x63783714` always takes the warm cached branch (`r0 = 0`), leaving `0x6378371e..0x63783726` unvisited without concurrent state reset.

### 2.3 Six-Binary DMM-Linked `[IDT]` Closure (`4 DECOMPILED` -> `0 UNMAPPED`, `0 LOCATED`)
Booting `dmm.ko` (`dmm_log_lkm_CreateArea` + `dmm_module_InitModule` with `/setting/DmmConfig.bin`), `utimer.ko` (`utimer_drv_init`), `osal_uipc.ko` (`k_uipc_init` + `k_osal_init`), `liro.ko`, and `backup.ko`, seeding sensor geometry/divisor globals (`0x643d0e74`, `0x643d0e4c`, `0x643d0e70 = 64`, `0x643d0db8 = 64` resolved from `0x63b34960`), and running all `6` `[IDT]` DMM unit allocators (`0x63b28eb4`, `0x63b2ab66`, `0x63b3aa14`, pre-push entry `0x63b3aa8c` of `0x63b3aa92`, `0x63b3ab10`, and `0x63b3ab90` to `ret_base` with `stub_hits == []`) executes the final `4` Shard `2B` functions (`0x63b28224`, `0x63b38fd0`, `0x63b3a380`, `0x63b415f8`) across `4` clean non-zero-halfword (`0x240x0104`) profiles each (`stub_hits == []`), eliminating every remaining `UNMAPPED` and `LOCATED` function in Shard `2B`:
- `unmapped`: `33 -> 0`
- `located`: `1 -> 0`
- `decompiled`: `69 -> 88` (`69 - 10 + 29`)
- `spec_ready`: `64 -> 79` (`64 + 15`)
- `total`: `0 + 0 + 88 + 79 == 167` (`100.00%` of Shard `2B` functions replayed in Unicorn).

## 3. Assumptions, Boundaries & What Is Not Established

- **Assumptions:** Hardware freerunning timer `[tmr_base + 0xe0]` advances monotonically across reads; DFE DMA channel-5 status `0xfc01d064` asserts `0x08050000` once armed with `0x08000000` (`E4007`); `0xfc02cf20` bit 0 clears on calibration completion and bit 1 (`0x2`) reports step error.
- **Not established:** Physical IMX284 sensor pixel-clock/SLVS-EC lane skew waveforms corresponding to each row of `0x63e06b14`, whether an external ISR or concurrent task resets `[0x6452c3b0]` between the two `0x6378332c` calls in `0x637836d0`, and full-branch `SPEC_READY` closure of the remaining `88` `DECOMPILED` Shard `2B` functions and tags `IDT` / `NSX_OPD`.
