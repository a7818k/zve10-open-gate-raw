# E3103 — ILCE-6400 v2.00 `av-cam.bin` S1B 100% Tag Closure (`ADF`, `SDF`, `VDF`, `VEF` -> `11/11 SPEC_READY` + `2` `S1B` `SPEC_READY` Functions)

- **Date:** 2026-11-30
- **Status:** Complete (promotes all **4 remaining `S1B` tags** — `ADF`, `SDF`, `VDF`, `VEF` — from `DECOMPILED` to **`SPEC_READY`**, bringing `S1B_liro_ipc_commands.json` `tags` to **`11/11 = 100.00%`** alongside `commands = 285/285 = 100.00%`, plus **`2` single-body `S1B` functions** `0x63700c1c` and `0x63700c90` `DECOMPILED -> SPEC_READY` [`77 -> 79`])
- **Related Evidence:** `E0528`, `E0529`, `E1839`, `E1967`, `E2712`, `E3001`, `E3002`, `E3004`, `E3006`, `E3101`, `E6009`, `E7034`

## 1. Inputs & Exact Tool Identities

| Artifact | Path (relative to unpacked ILCE-6400 v2.00 updater) | SHA-256 | Role in 6-Binary `LinkedHarnessV4` |
| --- | --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | `0x635c6000` (`CODE_END = 0x63dd6000`, relocated `-fPIC` `.data` VMA `0x644d3380..0x645a21e4`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` | `0x00100000` (`k_uipc_init` + `fblock_init` `0x105054` + `osal_alloc_init` `0x100094` + `osal_reg_msg_queue_cb` `0x103b50` + `osal_set_msgq_rt_mode` `0x103e18`) |
| `osal_utm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_utm.ko` | `83b557f3b0da2510a1711446778befa1cf9ad8e73581813ad0b6e4e632c031e8` | `0x00118000` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` | `0x00120000` (209-slot ORIL service table at `0x635c60d8`) |
| `backup.ko` + `CX62600_UC2.bin` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` / `241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154` | `0x00160000` (`Data_init` on `0x00680000`) |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `LinkedHarnessV4` (`tools/research/avcam_linked_v4_specs.py`) | `0x00900000` |

- **Verification Commands:**
  ```powershell
  .\venv\Scripts\python.exe -m unittest tests.test_avcam_s1b_all_tags_spec_ready_closure tests.test_avcam_s1b_zero_unmapped_closure tests.test_avcam_s1b_vef_vdf_sdf_adf_closure -v
  .\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
  .\venv\Scripts\python.exe -m tools.research.knowledge_map check
  .\venv\Scripts\python.exe -m tools.research.ci_check --summary
  ```

## 2. Newly Proven `osal_uipc.ko` & Framework Contracts Closing All 819 Consumer Functions

1. **`osal_uipc.ko` `fblock_init` (`+0x5054`) & `osal_alloc_init` (`+0x94`) + Cross-Process Queue Registration (`0x0061003c`, `0x00930101`, `0x00bd017a`, `0x0101`):**
   - Initializing `osal_uipc.ko`'s fixed-block pool (`fblock_init(0x00780000, 0x10000)`) and stack/SDF pool (`osal_alloc_init(0x007d0000)`, backing `osal_get_stack` `+0x60` -> service `+0x224` `0x635dd538` used by `SDF` pool allocator `0x636c84e0`) enables real `osal_reg_msg_queue_cb` (`+0x3b50`) and `osal_set_msgq_rt_mode` (`+0x3e18`) registration for host `im.elf` queues `0x0061003c`, `0x00930101`, and `0x00bd017a`, plus Senser/sub-micro queue `0x0101` bound to `av-cam.bin`'s own completion tail `0x638b844d -> 0x63d275d0 -> set_flg(0x0e, 0x100000)`.
   - Two-step RT queue setup (`osal_set_msgq_rt_mode(id, aligned_vpool)` -> `osal_valloc_msg` -> `osal_set_msgq_rt_mode(id, full_qid)` + `0x1022ec` open bit -> `osal_snd_msg`) executes all three UIPC worker loops without invoking `schedule`: `VEF::SubsystemMain` `0x63745dfc -> 0x63745f8a` on `0x005a0048`, `SDF` worker `0x636a6db8 -> ret_base` (`0x636a6eec`) on `0x005601b2`, and `SDF::TaskMain` `0x636ce248 -> 0x636ce356` on `0x0056000f`.
2. **All Four Remaining `S1B` Tags Promoted `DECOMPILED -> SPEC_READY` (`7 -> 11 / 11 = 100.00%`):**
   - **`ADF` (`506` tag rows, `487` distinct strings: `484` referenced across `325/325` consumer functions + `3` proven zero-reference `.rodata` orphans):** Executes all `325/325` `[ADF]` functions cleanly with `stub_hits == []` and `unhandled_ext_hits == []` against `.data` vtables `0x644e3cf0`, `0x644e42f8`, `0x644e6368`, singleton `0x643893e8` (`0x639e848c`), and `0x6360aa04` key/value tables `0x6418d950`/`0x6418d988` (`key = 0x00690227`).
   - **`SDF` (`177` strings: `132` referenced across `323/323` consumer functions + `45` proven zero-reference `.rodata` `SDF_ERR_*`/`SDF_INTRA_ERR_*` orphans):** Executes all `323/323` `[SDF]` functions cleanly (`stub_hits == []`, `unhandled_ext_hits == []`) against `.data` vtables `0x644f5880`, `0x644f5780`, `0x644f59d0`, `osal_get_stack` `0x635dd538` (`0x636c84e0`), non-aliasing `p1` sub-descriptors, Senser `0x0101` completion `0x638b844d` (`0x636d4dd4`), and RT queues `0x005601b2` (`0x636a6db8`) / `0x0056000f` (`0x636ce248`).
   - **`VDF` (`120/120` strings referenced across `81/81` consumer functions, `0` orphans):** Executes all `81/81` `[VDF]` functions cleanly (`stub_hits == []`, `unhandled_ext_hits == []`) against `.data` vtables `0x644f3258`, `0x644f5780`, `0x644f59d0`, `0x63c964b8` shared-memory container at `0x20100000` via `0x63c01d7c`, `0x641cadec` slot-6 ready flag (`0x6372a1a0`), circular sentinel `0x641ce77c -> 0x641ce694`, and `0x644d308d = 1` -> `.rodata` callback `0x63a9c401` (`0x63727300`).
   - **`VEF` (`135` strings: `131` referenced across `90/90` consumer functions + `4` proven zero-reference `.rodata` orphans `0x63efc6fb`, `0x63efc720`, `0x63efcc19`, `0x63efcfb0`):** Executes all `90/90` `[VEF]` functions cleanly (`stub_hits == []`, `unhandled_ext_hits == []`) against `.data` vtables `0x644f88c0`, `0x644f84d0`, `0x644f8a28` (`100` methods covering `+0xf0`/`+0x180`), `0x644e6368` (`0x6373d000`/`0x6373d6bc`/`0x6373ea08`), `0x6439397c` node list (`0x63d7032c`), `0x644124c4`/`0x641d29d0` port table (`0x637452b4`), and RT worker queue `0x005a0048` (`0x63745dfc`).
3. **Two Single-Body `S1B` Functions Promoted `DECOMPILED -> SPEC_READY` (`77 -> 79`, `decompiled: 141 -> 139`):**
   - `0x63700c1c` (`46 B`, `container_gap = 6 B`) and `0x63700c90` (`46 B`, `container_gap = 6 B`): log `[VDF]` via `0x63c154f4` and dispatch stack-boxed `r1` through `MsgAccessor` `0x644f5780[+0xac]` (`0x63ca94b8`) with command codes `0x1111` and `0x1110` at 100% local CFG + 100% branch coverage (`stub_hits == []`).

## 3. Assumptions, Boundaries & What Remains Not Established

1. **Remaining `139` `DECOMPILED` `S1B` Functions:** Multi-entry Phase 0 containers and multi-branch framework state machines whose sibling sub-entries or cross-task error arms are not 100% visited from a single entry remain strictly graded `DECOMPILED`.
