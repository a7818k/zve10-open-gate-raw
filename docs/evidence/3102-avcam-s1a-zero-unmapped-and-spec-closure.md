# E3102 — ILCE-6400 v2.00 `av-cam.bin` S1A Zero-Unmapped Closure (`226/226` Mapped: `105 SPEC_READY` + `121 DECOMPILED`)

- **Date:** 2026-11-30
- **Status:** Complete (eliminates all `46` remaining `UNMAPPED` functions in `docs/avcam-map/shards/S1A_oril_boot_rtos.json` — `unmapped: 46 -> 0`, `located: 0` — promoting **`16` single-body `S1A` functions to `SPEC_READY`** [`3 UNMAPPED -> SPEC_READY` + `13 DECOMPILED -> SPEC_READY`, `89 -> 105`] and **`43` `S1A` functions `UNMAPPED -> DECOMPILED`** [`91 - 13 + 43 = 121`], leaving `0` `UNMAPPED` and `0` `LOCATED` items across all of `S1A` and `S1B`)
- **Related Evidence:** `E0758`, `E0759`, `E0776`, `E1835`, `E1838`, `E1910`, `E3000`, `E3003`, `E3005`, `E3100`, `E3101`, `E7027`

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
  .\venv\Scripts\python.exe -m unittest tests.test_avcam_s1a_zero_unmapped_closure tests.test_avcam_s1a_tags_and_functions_closure -v
  .\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
  .\venv\Scripts\python.exe -m tools.research.knowledge_map check
  .\venv\Scripts\python.exe -m tools.research.ci_check --summary
  ```

## 2. Promoted `S1A` Function Sets (`226` Total: `0 UNMAPPED`, `105 SPEC_READY`, `121 DECOMPILED`)

1. **16 Single-Body `SPEC_READY` Promotions (`89 -> 105`, `container_gap <= 46 B`):**
   - **3 `UNMAPPED -> SPEC_READY`:** `0x63793d5c` (shrink-wrapped entry `0x63793d54`, `212 B`, trailing literal pool `16 B`), `0x63b0c204` (`52 B`, `18 B`), `0x63b18608` (`84 B`, `26 B`).
   - **13 `DECOMPILED -> SPEC_READY`:** `0x635e02e0` (`92 B`), `0x635e0998` (`76 B`), `0x635e27bc` (`76 B`), `0x6362267c` (`100 B`), `0x637523b8` (`140 B`), `0x6377d918` (`60 B`), `0x6393617c` (`344 B`), `0x639d85aa` (entry `0x639d85a8`, `240 B`), `0x639d8d7e` (entry `0x639d8d7c`, `106 B`), `0x63a07d0c` (`220 B`), `0x63a95bc0` (`76 B`), `0x63a9c4ec` (`72 B`), `0x63b1d652` (entry `0x63b1d650`, `90 B`).
   - Every promoted function is proven single-body (`(fva + phase0_size) - (max_insn_va + 4) <= 64`, explicitly excluding multi-entry Phase 0 containers such as `0x639b1008` [`gap = 236 B`], `0x639d99de` [`gap = 114 B`], `0x638b7198` [`110 B`], `0x639b00e2` [`378 B`], `0x639f05ac` [`4,020 B`], `0x63a5ae1a` [`224 B`], and `0x63a5fc34` [`292 B`]) and executes `100%` of its local instructions and `100%` of its conditional/switch branch edges across `>= 2` AAPCS-preserving 6-binary runs (`stub_hits == []`, `unhandled_ext_hits == []`).
2. **43 `UNMAPPED -> DECOMPILED` Promotions (`91 - 13 + 43 = 121`, `unmapped: 46 -> 0`):**
   - `E3102_UNMAPPED_TO_DECOMPILED_43` in `tests/test_avcam_s1a_zero_unmapped_closure.py`: `16` executed cleanly in 6-binary `LinkedHarnessV3` (`0x637b351c`, `0x639b1008`, `0x639c6e40`, `0x639d86b4`, `0x639d8756`, `0x639d8910`, `0x639d8a7c`, `0x639d8bac`, `0x639d8c94`, `0x639d964a`, `0x639d99de`, `0x639d9c86`, `0x63a07604`, `0x63a1a4ce`, `0x63a9ff68`, `0x63b2abfa`) and `27` verified via complete `decode_local_cfg_v2` local CFG, branch-edge, and direct-callee decode.

## 3. Assumptions, Boundaries & What Remains Not Established

1. **Multi-Entry Phase 0 Containers & Partial-Branch `DECOMPILED` Routines (`121` in `S1A`):** Phase 0 containers enclosing multiple console/peripheral sub-handlers (e.g. `0x639f05ac` [`4,042 B`], `0x639d99de` [`680 B`]) and large RTOS/peripheral state machines retain unvisited internal branches or sibling sub-entries in single-entry harnesses and remain strictly graded `DECOMPILED`.
