# E4008 — `av-cam.bin` `S1C` 6-binary DMM-linked 100% tag closure (`MemAreaMSDebug_*`) and 169 function contracts

- **Date:** 2026-11-30
- **Status:** `verified` (offline bounded original-code execution across 6 linked Sony firmware binaries + `DmmConfig.bin` + `CX62600_UC2.bin`)
- **Author / Slot:** Slot 2 (`S1C_memory_dma.json`)

## 1. Inputs & Identities

| Artifact | Size (B) | SHA-256 |
| --- | ---: | --- |
| `av-cam.bin` (`0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, ORIL base `0x635c6000`) | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `dmm.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko`) | `84,896` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `DmmConfig.bin` (`0800_appli/setting/DmmConfig.bin`) | `77,108` | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `utimer.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko`) | `20,156` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `osal_uipc.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko`) | `24,992` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko`) | `161,808` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko`) | `46,356` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `CX62600_UC2.bin` (`0800_appli/preset/CX62600_UC2.bin`) | `131,072` | `30e8a5e09fe70140ed85c510a5e9a374129b4d0f561a3b7be3e32c5f9b4d2e99` |

## 2. Method & Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s1c_dmm_linked_tags_and_contracts -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Technical Findings

### 3.1 Booting Unmodified `dmm.ko` Against `DmmConfig.bin` & `utimer.ko`

`E2703` and `E2725` previously stopped `MemAreaMSDebug_MiniRAW` (`0x638dd778`), `MemAreaMSDebug_YC` (`0x638dd51c`), and `MemAreaMSDebug_RAW` (`0x638dd294`) at `DECOMPILED` because their non-logger callees (`Captuer_MemOpen` `0x63d3679a` -> `0x63940978`, `Captuer_MemClose` `0x63d367f0` -> `0x63940ad0`, `0x63d358c0`, `0x638dd0e4`, `0x638dd178`, `CamCore` RAW decomp `0x63755b5c` / `0x63d37fa0`) were replaced with synthesized AAPCS returns.

Linking unmodified `dmm.ko` and `utimer.ko` alongside `osal_uipc.ko`, `liro.ko`, and `backup.ko` into the ORIL service vector (`0x635c60d8`) resolves every callee into original Sony firmware code (`stub_hits == []`):
1. `utimer_drv_init` registers synchronous UIPC counter server `utimer_kif_counter` on queue `0x00910042` (`osal_reg_sync_msg_queue_cb`), satisfying `dmm_timer_GetSyscnt` (`osal_snd_sync_msg(0x00910042, ...)`).
2. Setting `dmm.ko` module parameter `config_file` (`[*(0x01800218) + 0x10]`) to `"/setting/DmmConfig.bin"` and servicing `filp_open` / `vfs_read` / `filp_close` from the `77,108`-byte `DmmConfig.bin` image allows `dmm_log_lkm_CreateArea()` -> `dmm_module_InitModule()` to return `0x0`, parsing all `592` DMM unit definitions (`dmm_unit_tbl_GetUnitTbl`).
3. Mapping `arch_phys_to_cache` / `arch_phys_to_noncache` into a dedicated `64 MiB` window (`0x20000000 + (pa & 0x03ffffff)`) prevents CXD90045 internal-SRAM DMM extents at PA `0x00100000` from colliding with `.ko` text/data.
4. Synchronous `dmm_direct_call` (`0x635dd770`) wrappers allocate, open, share, and close real `DmmConfig.bin` units:
   - `0x63940284(0x292, 0x11, 0, out, 0xa)` (`AllocUnitNew`, opcode `1`) allocates handle `0x0403` (`PA = 0xfe0a4000`, `size = 0x51e00 = 335,360` B).
   - `0x63940284(0x1df, 0x11, 0, out, 0xa)` allocates handle `0x0404` (`PA = 0x1a000000`, `size = 0x03000000 = 48 MiB`).
   - `0x63d3679a(0x0404, 0, 0xffffffff, out_open)` (`Captuer_MemOpen` -> `0x63940978`, opcode `5`) returns `0` with `[0x8005, 0x550404, 1, 0, 0x1a000000, 0x03000000]`.
   - `0x63d367f0(0x0404)` (`Captuer_MemClose` -> `0x63940ad0`, opcode `6`) returns `0` for open handle `0x0404` and `0xfffffffc` (`-4`) for unallocated handle `0xffff`.

### 3.2 Complete `SPEC_READY` Closure of All 3 `S1C` Diagnostic Tags (`3 / 3 = 100.00%`)

- **`MemAreaMSDebug_MiniRAW` (`0x638dd778`, `DECOMPILED -> SPEC_READY`):**
  - `0x63d358c0` calls `0x6393f1dc(1)` and returns `1` iff `u8[*(0x64545b4c + 4)] == 9` (`0x64430587`).
  - `0x638dd0e4(id)` compares `id` against `0x64491361 + 0xf0..0xf5`.
  - `0x638dd178(id, pa, size, tag_hi)` sends a `0x18`-byte UIPC dump request on `0x012802f1` (`0x6393f984`) and waits for an ACK on a pooled reply queue (`0x00b56083`, `0x635dd500(0x2a, 0xb5, ...)`), returning `1` iff `0x6393f984` returns `0`.
  - Replayed across 5 cases with `stub_hits == []`, achieving **54 / 54 (100%)** local instruction coverage and **5 / 5 (100%)** conditional-branch outcomes, emitting `0x63f0efd7` (`"FW: [MemAreaMSDebug_MiniRAW]IMAGE_SIZE_INFO: id[0x%02x], Size[%d,%d]"`).
- **`MemAreaMSDebug_YC` (`0x638dd51c`, `S1C` function row, `DECOMPILED -> SPEC_READY`):**
  - Replayed across 4 cases (`u8[0x64430587] == 0` early return, `Captuer_MemOpen` invalid-handle `0xffff` error `0x63f0edac`, `stack_arg == 0` using DMM extent byte length `[sp+0x24] = 0x03000000`, and `stack_arg == 1` `(w*h) << 1` with real UIPC ACK) with `stub_hits == []`, achieving **54 / 54 (100%)** local instruction coverage and **4 / 4 (100%)** conditional-branch outcomes, emitting `0x63f0ef6b`.
- **`MemAreaMSDebug_RAW` (`0x638dd294`, `DECOMPILED -> SPEC_READY`):**
  - Replayed from entry `0x638dd294` to `ret_base` (`0x009ff000`) with `stub_hits == []` (`225 / 231` instructions) across all mode/ID/open guards, direct `u8[0x64491457] == 0` paths (`id == 0x66` `raw_rec + 0x34` override vs DMM `PA`, `stack_arg` `0`/`1`, `encType` `0`/`1`/`2`/`4` including VFP `0.5` packed byte-count scaling -> `0x63f0eefe`), and `u8[0x64491457] == 1` `CamCore` AIF hardware RAW decompression paths (`0x6375576c` `CamCore_Init` with self-clearing hardware soft-reset `+0x30` under `0xf2a00000..0xf2bfffff`, `0x638e78dc` shared handle `0x0403` at `PA = 0xfe0a4000`, `0x63755b5c` AIF RDC start, `liro.ko` `set_flg(0x16, 0x60)` -> `0x638dba50` `twai_flg(0x16)`, and `0x63d37fa0` `CamCore` release), emitting **both** `0x63f0ee9d` (`"FW: [MemAreaMSDebug_RAW]Raw decomp inputImage: ..."`) **and** `0x63f0eefe` (`"FW: [MemAreaMSDebug_RAW]IMAGE_SIZE_INFO: ..."`), plus `0x63f0edcb` (`Captuer_MemOpen` error), `0x63f0ee35` (`CamCore Start Error`), `0x638e78dc` share error, and `0x638e7830` 10-retry allocation failure.

### 3.3 `S1C` Function Contracts (`+93 SPEC_READY`, `+76 DECOMPILED`)

- **93 new `SPEC_READY` `S1C` functions (`spec_ready: 10 -> 103`):**
  - `84` proven by `LinkedHarnessV2` (`tools/research/avcam_linked_v2_specs.py`: 100% local instruction + branch/switch coverage across `>= 2` clean AAPCS-preserving runs with `stub_hits == []` and `unhandled_ext_hits == []`), including `0x63a5a124` (`LOCATED -> SPEC_READY`) and all 6 `S1C` imaging-setting methods (`0x63bdc9a8`, `0x63bdcd84`, `0x63bdd540`, `0x63bde3dc`, `0x63bdeb9c`, `0x63bdec24`: `DECOMPILED -> SPEC_READY`).
  - `8` additional `S1C` functions proven by symbolic-to-Unicorn call-DAG equivalence (`tools/research/avcam_dag_specs.py`: `0x636cd7e8`, `0x637bc518`, `0x638d2a8e`, `0x638dc944`, `0x63963e12`, `0x63965042`, `0x63965ef2`, `0x63db493c`).
  - `1` (`0x638dd51c`, `MemAreaMSDebug_YC`) proven to 100% instruction and branch coverage in the 6-binary DMM+UIPC ACK runtime.
- **76 new `DECOMPILED` `S1C` functions (`decompiled: 7 -> 77`):**
  - `75` decoded and cleanly replayed on reachable paths in `LinkedHarnessV2` (`stub_hits == []`), including `0x63a5a846` (`LOCATED -> DECOMPILED`).
  - `1` (`0x63940ad0`, `Captuer_MemClose` inner `dmm_direct_call` opcode-6 `CloseUnit` handler) replayed across valid (`0x0404 -> 0`) and invalid (`0xffff -> 0xfffffffc`) handles against `dmm.ko`; its defensive reply-magic mismatch branch (`[sp+4] != 0x8006 || [sp+0xa] != 0x55`) is unreachable under unmodified `dmm.ko`.
- **Disjointness & accounting:** All 336 `S1C` Phase-0 rows have unique effective entry addresses (`336 / 336`). Final `S1C` function counts: `total = 336`, `unmapped = 152`, `located = 4` (`0x63a5a218`, `0x63a5a2ac`, `0x63a5a38c`, `0x63a5a46c`), `decompiled = 77` (`0x635dc810` + `76` above), `spec_ready = 103` (`10` prior + `93` above).

## 4. Assumptions, Boundaries & What Is Not Established

- Physical SD / Memory Stick file output on the consumer side of UIPC queue `0x012802f1` (in user-space `im.elf` / `msdebug` service) is not executed in this offline kernel+RTOS harness; the UIPC reply on `0x00b56083` is enqueued via `osal_alloc_msg` + `osal_snd_msg`.
- Under `0xf2a00000..0xf2bfffff`, hardware soft-reset status offset `+0x30` is modeled as self-clearing (`0`) on readback; actual cycle-level AIF cRAW2 decompression pixel output in DRAM is not modeled here.
- `152` `S1C` functions (`92` without a static Phase-0 entry witness, `25` rejected by local CFG rules, `35` requiring additional subsystem state) remain `UNMAPPED`, and `4` `E1820` `pbl_dmac` setup helpers remain `LOCATED`.
