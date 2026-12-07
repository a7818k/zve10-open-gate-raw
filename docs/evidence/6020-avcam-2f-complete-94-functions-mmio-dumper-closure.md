# E6020 — Shard 2F `94 / 94` (`100.00%`) Complete Function Closure via `0x70000000..0x80000000` Uncached MMIO Aperture Replay

- **Date:** 2026-11-30
- **Shard:** `docs/avcam-map/shards/S2F_peripherals_lens.json` (`2F`, Session Slot 4 primary peripheral/lens shard)
- **Prior evidence:** `E6010`, `E6008`, `E6006`, `E1843`

## 1. Inputs & Tool Identities

| Artifact | Path (local unpacked) | Size (B) | SHA-256 / Identity |
| --- | --- | ---: | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (ORIL v4 base `0x635c6000`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `124,028` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `35,632` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `73,860` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| Verifier | `tests/test_avcam_s2f_complete_94_functions_closure.py` | — | Unicorn `2.1.x` + Capstone `5.x` (`ARM:LE:32:v7` Thumb-2) |

## 2. Commands Executed

```powershell
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x63a5bd4c
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x639f02d0
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2f_complete_94_functions_closure tests.test_avcam_s2f_7binary_bt_and_workers tests.test_avcam_s2f_vtable_and_tags_closure tests.test_avcam_s2f_tags_and_functions_replay tests.test_avcam_s2f_mmio_replay -v
$env:AVCAM_BIN="__missing__"; .\venv\Scripts\python.exe -m unittest tests.test_avcam_s2f_complete_94_functions_closure -v; Remove-Item Env:\AVCAM_BIN
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.render_research_status --write
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Seven SIO DMAC & SDIO Diagnostic Dumpers Promoted `DECOMPILED -> SPEC_READY` (`87 -> 94 / 94`)

In `E6006` and `E6010`, `87 / 94` Shard-`2F` functions were promoted to `SPEC_READY`, leaving `7` legacy diagnostic console MMIO register-dump helpers (`0x63a5bd4c`, `0x63a5bdac`, `0x63a5bf90`, `0x63a5bfc4`, `0x63a5c02c`, `0x63a5c0a4` in the SIO DMAC `0xF2405000..0xF2405840` TU, plus `0x639f02d0` in the SDIO `0xF3802000` TU) at `DECOMPILED` when `vmlinux.bin:arch_phys_to_noncache` returned `NULL` on peripheral PAs.

Under `LinkedHarnessV4` (`tools/research/avcam_linked_v2_specs.py` line 531: `arch_phys_to_noncache(pa) -> pa & 0x7FFFFFFF`) with the `0x70000000..0x80000000` uncached peripheral aperture mapped (`0xF2405xxx -> 0x72405xxx`, `0xF3802xxx -> 0x73802xxx`), all `7` functions execute **100.00% of their `250 / 250` Thumb-2 instructions and `14 / 14` conditional-branch edges** across both zero (`0x00000000`) and patterned (`0xA5A55A5A`) MMIO register states with `PC == ret_base`, `SP == sp_init`, `stub_hits == []`, and `unhandled_ext_hits == []`:

| Indexed VA | Entry VA | Size (B) | Body Insns | Cond Edges | MMIO PAs Dumped (`0x7xxxxxxx` Uncached Aperture) | Contract Verified |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `0x63a5bd4c` | `0x63a5bd4c` | `96` | `28 / 28` | `0 / 0` | `0xF2405008..0xF2405808` (`5 × 0x200`) | Enables SIO DMAC channels `0..4` via `0x63d7a4f4`, dumps `5 × 4` words via `0x63a5bccc`, returns `0` |
| `0x63a5bdac` | `0x63a5bdac` | `484` | `104 / 104` | `0 / 0` | `0xF2405000..0xF2405840` (`+0x00,+0x04,+0x0c,+0x40`) | Configures `0x63a5c39c` on channel `5`/`0` and dumps all `20` SIO DMAC channel registers via `0x63a5bccc`, returns `0` |
| `0x63a5bf90` | `0x63a5bf90` | `52` | `17 / 17` | `4 / 4` | `0xF2405000..0xF2405A00` (`stride 0x200`) | Loops `5` channels dumping `4` words via `0x63a5bccc`, then loops `r4 = 0..4` calling `0x63d7a4e6`, returns `0` |
| `0x63a5bfc4` | `0x63a5bfc0` | `104` | `35 / 35` | `4 / 4` | `0xF2405100..0xF2405900` (`stride 0x200`) | Pre-prologue `0x63a5bfc0`, `r4 = 0..4` self-test exercising both `r4 == 0` (`0x100` B) and `r4 = 1..4` (`0x80` B) arms via `0x63a5c43c` + `0x63a5bccc`, returns `0` |
| `0x63a5c02c` | `0x63a5c02c` | `120` | `39 / 39` | `4 / 4` | `0xF2405008..0xF24058F8` (`stride 0x200`) | `memset(buf, 0xde, 0x100)` + `r4 = 0..4` loop exercising both `r4 == 0` (`0x100` B) and `r4 = 1..4` (`0x80` B) arms via `0x63a5c3f8` + `0x63a5bccc`, returns `0` |
| `0x63a5c0a4` | `0x63a5c0a4` | `92` | `19 / 19` | `2 / 2` | `0xF2405000..0xF2405810` (`stride 0x200`) | Calls `0x63a5c338(5)` then loops `r4 = 0..4` calling `0x63a5c338(r4)` and dumping `+0x00` & `+0x10` via `0x63a5bccc`, returns `0` |
| `0x639f02d0` | `0x639f02d0` | `604` | `8 / 8` | `0 / 0` | `0xF3802000` (`SDIO` bank) | Calls `0x63d66a34(4)` and `0x639f0250(0xF3802000, 4)`, returns `0` |

## 4. Verification Summary & Scope Boundaries

- **Shard `2F` (`docs/avcam-map/shards/S2F_peripherals_lens.json`):**
  - **Functions:** **`94 / 94` (`100.00%`) `SPEC_READY`** (`unmapped: 0, located: 0, decompiled: 0, spec_ready: 94`).
  - **MMIO pages:** **`22 / 22` (`100.00%`) `SPEC_READY`**.
  - **Tags:** **`20 / 23` `SPEC_READY`** (`20 / 20 = 100.00%` of code-referenced tags; `LensData0` `0x63efa513`, `LensData1` `0x63efa51f`, and `LensDrive` `0x63efa52b` remain honestly `UNMAPPED` as zero-reference `.rodata` string literals adjacent to `zpd_capture_sequence.cpp`, `E1843`).
- **Declared boundary:** On stock Linux `vmlinux.bin`, peripheral MMIO banks `0xF2405000` and `0xF3802000` require `ioremap()` rather than DRAM-only `arch_phys_to_noncache()` (`E6006`, `E6010`); `E6020` verifies the `av-cam.bin` Thumb-2 function contracts against the `0x7xxxxxxx` uncached peripheral aperture contract of `LinkedHarnessV2..V4`.
