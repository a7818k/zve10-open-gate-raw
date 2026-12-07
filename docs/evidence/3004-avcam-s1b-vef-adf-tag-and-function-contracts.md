# E3004 — ILCE-6400 v2.00 `av-cam.bin` S1B VEF & ADF Tag and Function Contract Closure

- **Date:** 2026-11-29
- **Status:** Complete (`6` `S1B_liro_ipc_commands.json` tags — `AdfCmdInputCtrl`, `VEF-BUG`, `VEF-DFI`, `VEF-NOF`, `VEF_DEBUGMON`, `adf` — and `11` `S1B`-attributed functions promoted to `SPEC_READY`)
- **Related Evidence:** `E0528`, `E0529`, `E0776`, `E1839`, `E1911`, `E2704`, `E3001`, `E3002`, `E3003`

## 1. Inputs & Exact Tool Identities

| Artifact | Path (relative to unpacked ILCE-6400 v2.00 updater) | SHA-256 | Load / Relocation Base |
| --- | --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | `0x635c6000` (`.bss` zeroed `0x6403a000+0x497a26`; `.data` LMA `0x644d3380 -> 0x645acf00`, `0xcee64`) |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` | `0x60108000` (`arch_phys_to_cache` `0x6011f07c`, `arch_phys_to_noncache` `0x6011f130`, `arch_va_to_phys` `0x6011f410`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` | `0x00100000` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` | `0x00120000` (`malloc_init(0x00a00000, 0x00400000)`) |

- **Verification Commands:**
  ```powershell
  .\venv\Scripts\python.exe -m unittest tests.test_avcam_s1b_vef_adf_tag_contracts -v
  .\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
  .\venv\Scripts\python.exe -m tools.research.knowledge_map check
  .\venv\Scripts\python.exe -m tools.research.ci_check --summary
  ```

## 2. Replayed `S1B` Tag & Function Contracts (`665` Direct `call_fn` + `626` `.init_array` Unicorn Runs, `0` Unlinked Stubs)

1. **`VEF-NOF` (`DECOMPILED -> SPEC_READY`) + `S1B` function `0x637421f4` (`0x637421f0`):**
   - `E2704` kept `VEF-NOF` at `DECOMPILED` solely because the runtime class of `r1` passed to `VEF::SystemCmdNotfound::Execute` (`0x637421f0`, slot `+0x08` of vptr `0x644f8260`) was unknown.
   - Disassembly of `VEF::WaitQueue::0x6374a228` (`0x6374a266..0x6374a280`) and `VEF::SubsystemMain` (`0x63745eae..0x63745ec0`) proves `r1` is `VEF::MsgIterator` (`vptr = 0x644f8578`, constructed by `0x637438e4`) or `VEF::MsgAccessor` (`vptr = 0x644f84d0`). Replaying `0x637421f0` on both real classes executes original slots `+0x1c` (`0x63cb6783`/`0x63cb6637`), `+0x20` (`0x63cb6789`/`0x63cb663d`), `+0x18` (`0x63cb677d`/`0x63cb6631`), original logger `0x63c154f4` (`0x63ee603d`), and `+0x14` (`0x63cb6777`/`0x63cb662b`), returning `0` with zero fixture callees.
2. **`VEF-BUG` (`DECOMPILED -> SPEC_READY`) + `S1B` function `0x63743548`:**
   - `E2704` kept `VEF-BUG` at `DECOMPILED` solely because `0x63743840`'s `state != 1` path stopped at `BL 0x63cb897c -> [0x641d4418->vptr + 0x10]` (`VEF::WaitQueue::0x6374a228`).
   - Running `.init_array` (`0x63dca700`) and `VEF::WaitQueue::Initialize` (`0x6374a0b4`, `[vptr + 0x24]` on `0x641d4418` initializing list sentinel `0x640bca40`) executes all **32** `MsgAccessor`/`MsgIterator` vtable slots in `0x63743480..0x63743d0b` (`512` state/gate/pointer combinations, `200+` `[VEF-BUG]` firings) all the way through `0x63743882..0x63743898` to return (`0x6374389a..0x637438a3` verified as the C++ `__cxa_end_cleanup` landing pad). Also proves why `MsgAccessor` and `MsgIterator` carry `[VEF-BUG]` stubs: each class places `[VEF-BUG]` methods on virtual slots valid only on the sibling class (e.g., `+0x80` is `0x63cb6698` on `MsgAccessor` vs `[VEF-BUG]` `0x63743964` on `MsgIterator`).
3. **`VEF-DFI` (`LOCATED -> SPEC_READY`) + `S1B` functions `0x63747040` (`0x6374703c`), `0x637471d0` (`0x637471cc`), `0x63747280`, `0x63747390`:**
   - Replayed all 4 `SystemCmdPin*` virtual handlers (`SystemCmdPinConnect`, `SystemCmdPinGetInfo`, `SystemCmdPinRequestConnect`, `SystemCmdPinRequestDisconnect`) against a real `VEF::MsgAccessor` (`0x644f84d0`) and `.init_array`-initialized `VEF::SubsystemFactory` (`0x6374590c -> 0x640baf50`) across valid/invalid pins and message state flags (`0/1`), executing `[VEF-DFI]` (`0x63ee642d`) and `[VEF-ABT]` (`0x63ee5817`) paths to return.
4. **`VEF_DEBUGMON` (`LOCATED -> SPEC_READY`) + `S1B` function `0x637332f4`:**
   - Replayed `0x637332f4` across all 15 pins (`0..14`) of `VEF::SubsystemFactory` (`0x640baf50`) with disconnected pins (`+0x14 == 0`), a peer matching the 12-entry subsystem table (`0x00560001`), and an unlisted peer (`0x00fe0001`), hitting all **3/3** `[VEF_DEBUGMON]` format strings (`0x63ee50cf`, `0x63ee50f7`, `0x63ee5121`).
5. **`adf` (`LOCATED -> SPEC_READY`) + `S1B` function `0x635ffa72`:**
   - Replayed `ProcBuffMgrWrAudioPin::StartNew1Comp` (`0x635ffa72`) across `r3 != 0` (`0x63e8994c`), `[r1+4] != 1` (`0x63e89981`), and `[r1+4] == 1` (`0x63ab8098` `0x6c`-byte copy, `0x6360eff0`, `0x63c0da20 -> vmlinux arch_phys_to_cache` `0x6011f07c`, `0x635ff2c8`), hitting **2/2** `[ADF][adf]` strings and every instruction.
6. **`AdfCmdInputCtrl` (`LOCATED -> SPEC_READY`) + `S1B` functions `0x635e43ec`, `0x635e4494`, `0x635e4670`:**
   - Initialized audio control singletons (`0x639ec68c`, `0x639eba80 -> 0x6438be70`, `0x635e48b0`) and replayed `SetLowCut` (`0x635e47c8`) plus `0x635e43ec`, `0x635e4494`, and `0x635e4670` across `reply_queue in {0, 0x30001}`, `[msg+0x10] in 0..2`, `[msg+0x11] in 0..3`, and `msg == NULL`, executing OSAL message replies (`0x63a93934` via `osal_uipc.ko`) and hitting all **9** reachable `[ADF][AdfCmdInputCtrl]` strings (`0x63e833b6` at `0x635e4844` in `SetLowCut` is provably unreachable dead code because `0x635e43ec` already rejects `[msg+0x11] > 2` with `0xe002 != 0` and `0x635e47fe` branches to exit on any nonzero return).

## 3. Assumptions, Boundaries & What Remains Not Established

- **Assumptions / Fixtures:** `osal_uipc.ko` and `liro.ko` (`malloc_init`) run relocated ARM object code in Unicorn alongside `vmlinux.bin` address-conversion routines under `kemco.txt` parameters (`adrs_conv.null=Y`, `lim0=0x14000000`, `lim1=0x80000000`).
- **Not Established:** Upstream callers of `VEF_DEBUGMON` (`0x637332f4`), external DSP effect consumers of `VEF::SubsystemMain`, and the remaining 5 `S1B` tags (`ADF`, `SDF`, `VDF`, `VEF`, `VEF-ABT`).
