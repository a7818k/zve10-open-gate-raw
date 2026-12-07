# E5020 — Shard 9R Slot-3 VA-Band (`0x63900000..0x63aa0000`) 8-Subsystem Boot, `VT4K_PER_SLOT` 30-Getter `.text` Vtable, `r3` Output-Struct Writers, and `OPS_OBJ` Copy-On-Write Upgrades (`28` Contracts)

- **Date:** 2026-11-30
- **Slot / Scope:** `SESSION_SLOT: 3` — `docs/avcam-map/shards/S9R_residue.json`, strict Slot-3 VA band `[0x63900000, 0x63aa0000)`
- **Target image:** ILCE-6400 v2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`)
- **Linked 10-binary + 8-subsystem VM:** `av-cam.bin`, `vmlinux.bin`, `osal_uipc.ko`, `liro.ko`, `backup.ko` (`CX62600_UC2.bin` live vs pre-`Data_init` `bkup_pre_snap`), `utimer.ko`, `dmm.ko` (`DmmConfig.bin` + `0x63be06d4` + `8` open unit handles), `Merlot_driver.ko`, `dmac.ko`, `dma330.ko`, all `3` Sony C++ `Pool` singletons (`0x644071a8`, `0x64407240`, `0x644089e8`), and all `8` firmware subsystem singletons (`0x6388eb70`, `0x639220a0`, `0x638b24a4`, `0x638b6140`, `0x638edf6c`, `ScalarInfra` `0x63a81cb4`, `SSM` `0x63a7d558`, `AudioIp` `0x639e8480`)
- **Ledger artifact:** `docs/avcam-map/s3-band-upgrades-7.jsonl` (`28` rows, SHA-256 `99eb7d3819a40a78fa88b5da139941f88286f72f0cc5b40c57b229de32a70253`)
- **Verification suite:** `tests/test_avcam_s9r_s3_band_v23_subsys_perslot_outstruct_upgrades.py`

## 1. Root-Cause Findings & `Slot3SubsysPerSlotCowHarnessV23` Mechanics

1. **8-Subsystem Singleton Boot (`0x6388eb70..0x639e8480`) + 3rd `Pool` (`0x64407240`) + Pre-`Data_init` `backup.ko` Offline Snapshot (`bkup_pre_snap`)**:
   - Booting all `8` firmware subsystem initializers (including Slot-3 `0x639220a0`, `ScalarInfra` `0x63a81cb4`, `SSM` `0x63a7d558`, and `AudioIp` `0x639e8480`) and the third C++ `Pool` singleton `0x64407240` populates `.bss` subsystem/mode registries before freezing the 4-KiB COW baseline, while `bkup_pre_snap` (`0x00400000..0x00418000`) pairs live `Backup_def_data` (`0x635dd71c` -> `Backup_get_datasize` `0x635dd570` returning valid size `< 0x100` in `0x6393f21a`) against pre-`Data_init` uninitialized `backup.ko` state (`r6 = 0xffffffff >= 0x100`).

2. **Per-Slot Field-Backed Genuine `.text` Vtable (`VT4K_PER_SLOT = 0x2060c010`) & `OPS_OBJ` Multi-Vptr Arenas (`0x20660010..0x20666010`)**:
   - Cycling `1,020` vtable slots across all `30` unmodified `ldr r0, [r0, #4*k]; bx lr` Thumb getters in `av-cam.bin` `.text` (`k = 1..30`) backs each virtual method slot `s` with `[this + 4*((s % 30) + 1)]`, allowing functions calling multiple virtual methods on the same `this` or `.bss` singleton (`OPS_OBJ_PERSLOT`, `OPS_OBJ_RET0`) to receive independent concolic return values per slot with zero synthetic instructions (`28/28` contracts exercised `VT4K_PER_SLOT`/`OPS_OBJ` modes, including `0x6393ff78` across all `67` instructions and `8` edges, `0x63a19faa` across `14` edges, and `0x63a82ab8` across `79` instructions).

3. **Genuine `.text` `r3` Output-Struct Writer Vtables (`VT4K_R3_WR_00..VT4K_R3_WR_1C2024`) & Abort-Rescue Concolic Frontier**:
   - Populating Itanium RTTI vtables with genuine `.text` `str r3, [r1, #off]; bx lr` gadgets (`0x635eec5d`, `0x63c063cf`, `0x6375507b`, `0x636ff3d1`, `0x63c079b9`, `0x63601487`, `0x63630059`, `0x6367cc1b`) writes nonzero `.text` target VAs into caller-zeroed stack output structs (`memset(sp, 0, N)` where `r2 == 0`), unlocking `2` stack-output-struct contracts, while abort-rescue seeding retains non-timeout Phase-1 fault traces so Phase 2 patches `NULL` `.bss`/struct slots to completion.

## 2. Quantitative Contract Summary

| Metric | Value |
| --- | --- |
| Upgraded `S9R` functions (`DECOMPILED -> SPEC_READY`) | **`28`** (`0` overlap with all prior ledgers and open PRs) |
| VA span | `0x6393f21a` .. `0x63a9a904` (100% inside `[0x63900000, 0x63aa0000)`) |
| Total local instructions executed | **`963 / 963` (`100.00%`)** |
| Satisfiable conditional-branch edges covered | **`84 / 84` (`100.00%`)** |
| Minimal set-cover replay runs | **`83`** (verified in both ascending and descending order) |
| Largest branch-edge contract | `0x63a19faa` (`14` conditional-branch edges, `38` instructions) |
| Largest instruction-body contract | `0x63a82ab8` (`79` instructions, `4` conditional-branch edges) |
| Synthesized callee returns / unlinked service stubs | **`0`** (`stub_hits == []`, `unhandled_ext_hits == []`) |
| `S9R_residue.json` `decompiled` | `13,265 -> 13,237` (`-28`) |
| `S9R_residue.json` `spec_ready` | `41,858 -> 41,886` (`+28`) |
| Overall `avcam_dashboard` maturity (stacked on `#1011` / Batch 29) | **`95.81918702% -> 95.82496578%`** |

## 3. Reproducibility & Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s3_band_v23_subsys_perslot_outstruct_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 4. Assumptions, Boundaries, and What Is Not Established

- All `28` upgraded functions execute unmodified ARM/Thumb-2 instructions across the 10 linked Sony binaries in Unicorn Cortex-A9 mode with `stub_hits == []` and pass both forward and reverse-order 4-KiB COW cold verification.
- Asynchronous hardware interrupts and external camera state transitions beyond synchronous return-value contracts are not claimed.
