# E3101 — ILCE-6400 v2.00 `av-cam.bin` S1B Zero-Unmapped Closure (`218/218` Mapped: `77 SPEC_READY` + `141 DECOMPILED`)

- **Date:** 2026-11-30
- **Status:** Complete (eliminates all `55` remaining `UNMAPPED` functions in `docs/avcam-map/shards/S1B_liro_ipc_commands.json` — `unmapped: 55 -> 0`, `located: 0` — promoting **`17` `S1B` functions to `SPEC_READY`** [`3 UNMAPPED -> SPEC_READY` + `14 DECOMPILED -> SPEC_READY`, `60 -> 77`] and **`52` `S1B` functions `UNMAPPED -> DECOMPILED`** [`103 - 14 + 52 = 141`])
- **Related Evidence:** `E0776`, `E1839`, `E1901`–`E1904`, `E1909`, `E1911`, `E3001`, `E3002`, `E3004`, `E3006`, `E7020`, `E7027`

## 1. Inputs & Exact Tool Identities

| Artifact | Path (relative to unpacked ILCE-6400 v2.00 updater) | SHA-256 | Role in 6-Binary `LinkedHarnessV3` |
| --- | --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | `0x635c6000` (`CODE_END = 0x63dd6000`, `.data` LMA `0x645acf00 -> 0x644d3380`, non-cacheable alias `0xe3dd6000..0xe4a00000`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` | `0x00100000` (`k_uipc_init`) |
| `osal_utm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_utm.ko` | `83b557f3b0da2510a1711446778befa1cf9ad8e73581813ad0b6e4e632c031e8` | `0x00118000` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` | `0x00120000` (`.rel.init.data` 209-slot ORIL service table at `0x635c60d8`) |
| `backup.ko` + `CX62600_UC2.bin` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` / `241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154` | `0x00160000` (`Data_init` on `0x00680000`) |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `LinkedHarnessV3` (`tools/research/avcam_linked_v2_specs.py`) | `0x00900000` |

- **Verification Commands:**
  ```powershell
  .\venv\Scripts\python.exe -m unittest tests.test_avcam_s1b_zero_unmapped_closure tests.test_avcam_s1b_vef_vdf_sdf_adf_closure -v
  .\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
  .\venv\Scripts\python.exe -m tools.research.knowledge_map check
  .\venv\Scripts\python.exe -m tools.research.ci_check --summary
  ```

## 2. Key Architectural Findings (`SDF`/`VDF`/`VEF` C++ Runtime Objects & Shared-Memory Tables)

1. **`SDF`/`VDF` `MsgAccessor` (`0x644f5780`) & 843-Slot `SDF_CTX` Singleton (`0x641c3b08`):**
   - Unlike `VEF::MsgAccessor` (`0x644f84d0`, `40` slots, `+0x08` returning `[r0,#4] + 0x28`), `SDF` and `VDF` command handlers (`0x636ffec0`, `0x6371afec`, `0x6371b044`, `0x6371b254`) invoke `MsgAccessor` vtable **`0x644f5780`** (`50` slots, `0xc8` bytes), whose `+0x08` (`0x63ca93c6`) returns `[r0,#4] + 0x24`, `+0x64` (`0x63ca943c`) writes `[rec + 0x10]`, `+0x90` (`0x637290b4`) checks `[this + 0x10] == 1` and reads `[rec + 8]` (`reply_q = 0x02330662`), and `+0xac` (`0x63ca94b8`) sends error replies (`0x6371afc0`).
   - `.init_array` (`0x63dca700`) constructs the concrete `843`-slot (`0xd2c`-byte) `SDF` context singleton at **`.bss` `0x641c3b08`** (`vptr = 0x644f59d0`), providing slots `+0x444`, `+0x93c`, `+0x94c`, and `+0x96c`.
   - Shrink-wrapped vtable entry recovery (`WitnessBookV3`) resolves pre-`push` `ldr r3, [r1]` / `mov r0, r1` prologues (`2..4` bytes ahead of Phase 0 symbol starts) on `0x636ffe08` -> `0x636ffe04`, `0x636ffec4` -> `0x636ffec0`, `0x6371afee` -> `0x6371afec`, `0x6371b046` -> `0x6371b044`, `0x6371b256` -> `0x6371b254`, `0x6373269e` -> `0x6373269c`, `0x6373fb9e` -> `0x6373fb9c`, `0x63741de4` -> `0x63741de0`, and `0x6374a448` -> `0x6374a444`.
2. **`VEF::Subsystem` (`0x640b9988`, `vptr = 0x644f88c0`) Shared-Memory Pin/Port Table (`0x6373b6a4` -> `0x63cb2760`):**
   - Five concrete `VEF::Subsystem` instances (`0x640b9988`, `0x640b9c80`, `0x640b9f78`, `0x640ba270`, `0x640ba568`) reside in `.bss` alongside `VEF::SubsystemFactory` (`0x640baf50`, `vptr = 0x644f8a28`).
   - Slots `+0x1c` (`0x63744c6c`) and `+0x20` (`0x63744c38`) translate physical DRAM table pointers `[this + 0x1c]` and `[this + 0x68]` through `0x63c01d7c(pa, 0x10, 2)` (`arch_phys_to_cache`) and walk `count = [tbl + 0x0c] <= 0x40` entries starting at `tbl + [tbl + 0x10]` (`0x63cb2736`: key at `entry + 0x04`, payload offset at `entry + 0x0c`, next-entry offset at `entry + 0x14`).
3. **`SDF::TaskMain` (`0x636ce248`, `440 B`):**
   - Identified as `SDF`'s non-returning RTOS worker thread (`while (1)` dispatch loop at `0x636ce2d2..0x636ce388`), explaining why return-requiring static CFG walkers previously skipped it. Replaying `0x636ce248` in `LinkedHarnessV3` executes all three Meyer's singleton initializers (`0x63a932ac`, `0x63a92a6c`, `0x636cbca8`), registers the `"sdf"` debug console via `0x63633a90` (`0x636ce2ce`), and enters `0x636ce2d2` cleanly with `stub_hits == []` and `unhandled_ext_hits == []`.

## 3. Promoted `S1B` Function Sets (`218` Total: `0 UNMAPPED`, `77 SPEC_READY`, `141 DECOMPILED`)

- **3 `UNMAPPED -> SPEC_READY`:** `0x6373bfc8` (`36 B`), `0x6374affc` (`134 B`), `0x6392274e` (entry `0x63922748`, `80 B`).
- **14 `DECOMPILED -> SPEC_READY`:** `0x635e4c5c`, `0x635e4eb4`, `0x635e6950`, `0x635ed082` (entry `0x635ed080`), `0x635ee82e` (entry `0x635ee82c`), `0x635fa208`, `0x63600a44`, `0x6360130a` (entry `0x63601308`), `0x63602dd4`, `0x636084b4`, `0x636097c0`, `0x6360e040`, `0x63745cd8`, `0x63b38e8c`. Every promoted function achieves `100%` local instruction and conditional/switch edge coverage across `>= 2` AAPCS-preserving runs with `stub_hits == []` and `unhandled_ext_hits == []`.
- **52 `UNMAPPED -> DECOMPILED`:** `E3101_UNMAPPED_TO_DECOMPILED_52` in `tests/test_avcam_s1b_zero_unmapped_closure.py` (`0x636ce248` `SDF::TaskMain` replayed into its dispatch loop + `51` routines verified via `decode_local_cfg_v2` complete local CFG/branch/callee decode and zero-stub 6-binary replay).

## 4. Assumptions, Boundaries & What Remains Not Established

1. **Remaining `141` `DECOMPILED` `S1B` Functions & `4` `DECOMPILED` Tags (`ADF`, `SDF`, `VDF`, `VEF`):** Multi-pin / multi-state error branches inside large (`300..2,064 B`) `ADF`/`SDF`/`VDF`/`VEF` command state machines and non-returning `SDF::TaskMain` (`0x636ce248`) retain unvisited internal branches in bounded single-call harnesses and remain strictly graded `DECOMPILED`.
