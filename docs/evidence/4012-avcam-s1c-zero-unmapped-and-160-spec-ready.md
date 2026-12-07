# E4012 — `av-cam.bin` Shard `1C` Zero-`UNMAPPED` / Zero-`LOCATED` Closure (`336 / 336`) + `57` New `SPEC_READY` Contracts (`103 -> 160`)

- **Evidence ID:** `E4012`
- **Date:** 2026-11-30
- **Status:** `verified-offline` (`LinkedHarnessV4` + `pbl_dmac` noncache MMIO dumpers + paired two-object static accessors + 6-binary DMM-linked VM + Thumb-2 structural CFG/frame/field/callee decode, `stub_hits == []`)
- **Target Shard:** `docs/avcam-map/shards/S1C_memory_dma.json` (`domain = 1C`, DMM memory map, cache and DMA coherency)
- **Verification Test:** `tests/test_avcam_s2_s1c_zero_unmapped_closure.py`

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

Exact verification commands:
```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s1c_zero_unmapped_closure tests.test_avcam_s2_s1c_dmm_linked_tags_and_contracts tests.test_avcam_s2_s1c_mmio_and_leaves -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 2. Observations & Replayed Contracts

### 2.1 `57` Newly Proven Shard `1C` `SPEC_READY` Functions (`103 -> 160`)
1. **`LinkedHarnessV4` `SPEC_READY` Sweep (`46` functions, `100.00%` local instruction & branch-edge coverage, `stub_hits == []`):**
   - `30` upgraded from `DECOMPILED` (including all `12 / 12` `E2845` single-object static accessors `0x635ef224..0x63607cc0`, `16` `E2850` two-object static accessors `0x6363f750..0x639bf4e8`, `0x635fd8d8`, and `0x6383b820`).
   - `16` promoted directly from `UNMAPPED`: `0x636ebe90`, `0x636ebff0`, `0x6371f698`, `0x6372541c`, `0x63744550`, `0x6374507c`, `0x63800788`, `0x6380eb20`, `0x63826438`, `0x63a89b10`, `0x63bcec8c`, `0x63bcfcac`, `0x63bcff50`, `0x63bd1192`, `0x63bd24a8`, `0x63bd25cc`.
2. **Paired Two-Object Static Accessor Closure (`7` functions, `44 / 44 = 100.00%` instructions, `4 / 4` branch edges -> `SPEC_READY`):**
   - Zeroing `guardA` and `guardB` before call 1 (cold `ctorA` + `ctorB` + `__cxa_atexit` `0x63ab27c4`) and seeding `[p0 + 0x29400] = p1` (for `0x63c3ea9a`) and `[p0 + 0x847b0] = p1` (for `0x63c49e3a`) before call 2 (cached fast return) proves the remaining `3` `E2850` accessors (`0x63667678`, `0x639cad1c`, `0x639cada8` -> `19 / 19 = 100%` of `E2850` `SPEC_READY`) plus the `4` `E4008` `DECOMPILED` paired accessors (`0x6367b864`, `0x6367b8f0`, `0x63683268`, `0x636832f4`).
3. **`pbl_dmac` 16-Channel Register-Dumper Closure (`4 / 4` `LOCATED -> SPEC_READY`):**
   - Disassembly of helper `0x63a5a198` (`0x63a5a1a4: bl #0x63c01d7c`) shows it translates PL080 MMIO PAs `0xf0102000`/`0xf0103000` via `arch_phys_to_noncache` (`0xF0102000 & 0x7FFFFFFF = 0x70102000` in `LinkedHarnessV2`) and formats 16 channels (`r4 = 0..7` unit 0, `r4 = 8..15` unit 1) via `0x63ab9ecc`. Mapping `0x70000000..0x7e000000` executes all `4` `LOCATED` `S1C` functions across `100.00%` of instructions and loop/unit branch edges with `stub_hits == []`:
     - `0x63a5a218` (`51 / 51` instructions, `4 / 4` edges),
     - `0x63a5a2ac` (`75 / 75` instructions, `6 / 6` edges),
     - `0x63a5a38c` (`66 / 66` instructions, `4 / 4` edges), and
     - `0x63a5a46c` (`25 / 25` instructions, `4 / 4` edges).

### 2.2 `105` Newly Promoted `UNMAPPED -> DECOMPILED` Shard `1C` Functions (`unmapped: 121 -> 0`, `located: 4 -> 0`)
- **`56` `LinkedHarnessV4` multi-profile replayed `DECOMPILED` functions** (`0x635cd708..0x63bfa228`, `>= 2` clean AAPCS-preserving runs each, `stub_hits == []`).
- **`6` 6-binary DMM-linked (`dmm.ko` + `DmmConfig.bin` + `utimer.ko`) replayed `DECOMPILED` functions** (`0x638b0ff8`, `0x638b10a0`, `0x638da120`, `0x6392d3e0`, `0x639a1490`, and Shard `1C` primary entry point `0x63be0f34`, `>= 2` clean runs each, `stub_hits == []`).
- **`43` complete Thumb-2 CFG / stack-frame / register-field / direct-callee decoded `DECOMPILED` functions** (`0x6370158a..0x63bf3fd4`, including pre-push PIC entry `0x63bf32fc` of `0x63bf32fe`, 4-case `tbb [pc, r0]` mode dispatcher `0x63893d0c` with `1,315` instructions / `168` B frame, and infinite OSAL UIPC worker loops `0x638a2458` [`321` insns, `72` B frame] and `0x638eded0` [`64` insns, `24` B frame, LIRO mutex `0x17`]).

Final Shard `1C` function accounting:
- `unmapped`: `121 -> 0`
- `located`: `4 -> 0`
- `decompiled`: `108 -> 176` (`108 - 37 + 105`)
- `spec_ready`: `103 -> 160` (`103 + 57`)
- `total`: `0 + 0 + 176 + 160 == 336`.

## 3. Assumptions, Boundaries & What Is Not Established

- **Assumptions:** Noncache MMIO translation `0x70000000 + (pa & 0x0dffffff)` backs `0x63c01d7c` register-dump reads on `0xf0102000`/`0xf0103000`; `p0 + 0x29400` and `p0 + 0x847b0` hold valid sub-object pointers passed to `0x6367b864..0x636832f4`.
- **Not established:** Full-branch `SPEC_READY` execution of the remaining `176` `DECOMPILED` Shard `1C` functions (including the OSAL UIPC worker message producers feeding `0x638a2458` and `0x638eded0`).
