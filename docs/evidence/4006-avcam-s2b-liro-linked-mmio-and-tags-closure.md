# E4006 — Shard 2B 4-Binary Linked Unicorn Closure: 16 DFE/SLVS/MIPI/AIF MMIO Pages, `SENSER` & `idt_SetAF_sync` Tags, and 14 S2B Functions to `SPEC_READY`

- **Date:** 2026-11-29
- **Status:** OFFLINE VERIFIED (`SPEC_READY`: 16 `S2B` MMIO pages, 2 `S2B` string tags, 14 `S2B` functions; `DECOMPILED`: 1 `S2B` function)
- **Shard:** `docs/avcam-map/shards/S2B_sensor_readout.json` (`2B` — Sensor / SLVS-EC / MIPI CSI-2 / DFE / SyncSeq / AIF)
- **Inputs (unmodified Sony ILCE-6400 v2.00 updater `00016147` binaries):**
  - `av-cam.bin`: `16,674,456` B, ORIL base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
  - `osal_uipc.ko`: SHA-256 `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567`
  - `liro.ko`: SHA-256 `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7`
  - `backup.ko`: SHA-256 `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6`
  - `CX62600_UC2.bin`: SHA-256 `30e8a5e09fe70140ed85c510a5e9a374129b4d0f561a3b7be3e32c5f9b4d2e99`
- **Verification harness:** `tests/test_avcam_s2_s2b_liro_linked_mmio_and_tags.py` (`python -m unittest tests.test_avcam_s2_s2b_liro_linked_mmio_and_tags -v`, 5/5 tests passing in `0.70s` with `stub_hits == []`)

## 1. Runtime Architecture Improvements Unlocked for 4-Binary Execution

Building on the 4-binary ELF relocation harness (`E3002`, `E4005`), four kernel-contract details in unmodified `liro.ko`, `osal_uipc.ko`, and `backup.ko` were identified by Capstone disassembly and satisfied without modifying any firmware instruction or synthesizing any ORIL service return (`stub_hits == []` across all 209 slots at `0x635c60d8`):

1. **`liro.ko` `TPIDRURO` uITRON task pointer (`CP15 c13, c0, 3`):** `dly_tsk` (`liro.ko` `0x123378`) reads `mrc p15, #0, r4, c13, c0, #3` and passes `r4` to `set_tsk_state` (`0x123310`, reading `tskid >= 1` at `[tcb + 0x18]`) and `list_empty(&tcb->wait_list)` at `[tcb + 0x3c..+0x40]`. Initializing `UC_ARM_REG_C13_C0_3` to a valid TCB (`tskid = 1`, self-linked `list_head` at `+0x3c`) lets `0x635dce50` (`dly_tsk`) run natively across 1,000-iteration hardware poll timeouts.
2. **Cross-module `liro.ko -> osal_uipc.ko` symbol binding + `.rel.init.data` kernel export slots:** Pre-seeding `ext_dict` with `osal_uipc.ko`'s exported symbol table before relocating `liro.ko` and `backup.ko`, and populating `.rel.init.data` external slots (`ext_dict`, including slot `744` / `+0x2e8` cache-clean entry `0x635dd7fc`), routes `liro.ko` sync-message receive (`osal_rcv_msg_tmo`) directly into `osal_uipc.ko`, returning genuine `OSAL_E_TMOUT` on empty queues instead of zero.
3. **Sony `USER_DS` (`0x5f000000`) `thread_info->addr_limit` check in `backup.ko`:** `Backup_read` (`0x16092c`) and `Backup_write` (`0x16167c -> 0x1605ec`, taking `(subsys_id = id >> 16, id, buf)`) compare destination/source pointers against `0x5f000000` (`0x160988: cmp r4, #0x5f000000`) and validate user/stack pointers `< 0x5f000000` against `[SP & ~0x1fff + 8]` (`thread_info->addr_limit`) before invoking `__copy_to_user` / `__copy_from_user`. Initializing `thread_info->addr_limit = 0x5f000000` and servicing `__copy_from_user` enables full round-trip `Backup_write` / `Backup_read` on stack buffers.

## 2. Verified `S2B` Hardware MMIO Contracts (`16` Pages -> `SPEC_READY`)

| Page | Prev -> New | Verified Driver / Dumper VAs & Contract Summary |
| --- | --- | --- |
| `0xfc00a000` | `DECOMPILED -> SPEC_READY` | `Camera::DFECore::TrsSgc` (`0x63787264`, vtable `0x644fafe8`): spinlocked methods `[0] 0x63cda932` and `[1] 0x63cdaa10` execute end-to-end through `liro.ko` `0x635dcfa4`/`0x635dcfc0` (`stub_hits == []`), complementing `[2..8]` proven in `E4003`. |
| `0xfc016000` | `LOCATED -> SPEC_READY` | `Camera::DFECore::Ifmt_RcvSgc`: free helper `0x63784764(unit_id, ctrl, stat)` (`100%` of `40` B across `unit_id = 0..5`, guarding `unit_id <= 4` under `liro.ko` spinlock and writing `0xFC016FD0 + 8*unit_id` / `+4`), plus constructor `0x637847ec` and virtual methods `0x63784790`, `0x6378489c`, `0x63cd90ce`, `0x63cd8ff8`. |
| `0xfc01e000` | `LOCATED -> SPEC_READY` | `0x639ad594 -> 0x63d4c452` writes `0x08000000` to `[0xFC01E018]`; master diagnostic snapshotter `0x639a79c8 -> 0x639a73b4` reads `+0x000, +0x004, +0x008, +0x00c, +0x010, +0x018` and emits 12-byte ring record `(ts, 0xe018a107, 0xcafe01e0)` into the enabled ring buffer (`0x639a76b0` + `0x639a7544`). |
| `0xfc020000` | `LOCATED -> SPEC_READY` | `0x63781e9c(val)` writes `[0xFC020028]`, `0x63781ea8()` reads back `[0xFC020028] == 0xcafe0200`, and `0x639a79c8` captures ring record `(ts, 0x0028a207, 0xcafe0200)`. |
| `0xfc02b000` | `LOCATED -> SPEC_READY` | `Camera::DFECore::Aif` type `2` (`0x637801cc(obj, 2) -> [obj+4] = 0xFC02B000`), channel diagnostic logger `0x63780cd4` (`100%` of `76` B via real `0x6393ff0c`), `[0xFC02BC00]` accessors `0x63780d24`/`0x63780d30`, and 5-channel bitmask dispatcher `0x63780dc8` (`100%` of `104` B across `0x15` and `0x3e0015`). |
| `0xfc02d000` | `LOCATED -> SPEC_READY` | `Camera::DFECore::MipiCsi2TxCtrl` unit `0` (`0x63784f48(obj, 0) -> [obj+4] = 0xFC02D000`, vtable `0x644faf00` methods `0x63784f00`, `0x637854e0`, `0x63785238` under `liro.ko` `loc_cpu` `0x635dd420`). |
| `0xfc02e000` | `LOCATED -> SPEC_READY` | `Camera::DFECore::MipiCsi2TxCtrl` unit `1` (`0x63784f48(obj, 1) -> [obj+4] = 0xFC02E000`, plus `id = 2` error-log path through `0x6393ff0c`; `100%` of `60` B executed). |
| `0xfc038000` | `LOCATED -> SPEC_READY` | `0x6378a3a8` (`100%` of `46` B: reads `Backup_read(0x00510041)` bit 1 via `backup.ko`, returns `0` when clear or when `u8[0xFC038004] == u8[0xFC038008]`, returns `1` on mismatch) and `0x6378a3e0` (`100%` of `46` B: polls `[0xFC038000]` up to `1,000` iterations with real `liro.ko` `dly_tsk(1)`, returning `0` on wake-up and `1` after logging `[Leo] Error WaitWakeUp TimeOut` via `0x6393ff0c`). |
| `0xfc080000` | `DECOMPILED -> SPEC_READY` | `Camera::DFECore::SyncSeq` constructor `0x63786fd0` (`100%` of `24` B) + all `23` 12-byte-stride register setters/getters `0x63786ff0..0x63787100` (`+0x014..+0x114` readback verified on `[0xFC080114] == 0x100`) + `0x639a79c8` ring record `(ts, 0x0100a007, 0xcafe0800)`. |
| `0xfc098000` | `LOCATED -> SPEC_READY` | `Camera::DFECore::Aif` type `1` (`0x637801cc(obj, 1) -> [obj+4] = 0xFC098000`), channel wrapper `0x63780bd8` (`100%` of `26` B), `[0xFC098900]` reader `0x63780d3c`, and 5-channel bitmask dispatcher `0x63780d54` (`100%` of `104` B across `0x15` and `0x3e0015`). |
| `0xfc0a3000` | `LOCATED -> SPEC_READY` | Replayed end-to-end across DFE dumpers `0x63951628`, `0x63951740` (`0x63951742`, `210+` insns), `0x63951bf4` (`0x63951bf6`, `290+` insns), 12-byte-stride setters `0x6378a418, 0x6378a430, 0x6378a448` (`0xFC0A3200 + 0/+4/+8`), and `0x6378a460`. |
| `0xfc0a4000` | `LOCATED -> SPEC_READY` | Replayed end-to-end across `0x63951bf4` (`0x63951bf6`), setters `0x6378a424, 0x6378a43c, 0x6378a454` (`0xFC0A4200 + 0/+4/+8`), `0x6378a460`, and `0x6378a3e0`. |
| `0xfc0a5000` | `LOCATED -> SPEC_READY` | Replayed end-to-end across straight-line DFE register dumpers `0x63951740` (`0x63951742`) and `0x63951bf4` (`0x63951bf6`) through real `0x6393ff0c -> osal_uipc.ko` (`stub_hits == []`). |
| `0xfc0a6000` | `LOCATED -> SPEC_READY` | Replayed end-to-end across straight-line DFE register dumper `0x63951bf4` (`0x63951bf6`) through real `0x6393ff0c -> osal_uipc.ko` (`stub_hits == []`). |
| `0xfc0a7000` | `DECOMPILED -> SPEC_READY` | `Camera::DFECore::Ofmt_OutSgc` (`0x63785d98`) + `Camera::DFECore::Ofmt_Mwrap` (`0x63786248`): spinlocked `[0] 0x63785c64` executes end-to-end through `liro.ko` `0x635dcfa4`/`0x635dcfc0` (`stub_hits == []`), completing the `E4003` method surface. |
| `0xfc0f0000` | `LOCATED -> SPEC_READY` | SLVS-EC lane receiver dump `0x6377ddf8` (`0x6377ddfa`, `100%` of `260` B code span across both `+0x0xx` and `+0x1xx` lane channels), `0x6378a460`, and top-level DFE ISR `0x6377dc08` (`100%` of all code instructions across IRQ codes `0..16` with both null and active callbacks). |

## 3. Verified `S2B` String Tags (`2` Tags: `DECOMPILED -> SPEC_READY`)

- **`SENSER` (`0x639def54` & `0x639def98`):** Resolves both blockers recorded in `E2716`:
  1. Banner/error logger `0x63d5acec -> 0x63abea24 + 0x639d3af8` executes natively with zero faked returns.
  2. ORIL service wrappers `0x635dd490` (`+0x1ec` = `osal_reg_msg_queue_cb` in `osal_uipc.ko`) and `0x635dd474` (`+0x1e8` = `osal_unreg_msg_queue_cb` in `osal_uipc.ko`) execute real `osal_uipc.ko` code on queue ID `0x0068030c` with callback `0x63d61ee3` (`[0x645ab360]`). Unregistering before registration and duplicate registration both produce genuine nonzero `osal_uipc.ko` error codes, taking the `0x639def74` / `0x639defae` `[MC][SENSER]` error tails (`100%` instruction coverage on both `0x639def54` and `0x639def98`, `stub_hits == []`).
- **`idt_SetAF_sync` (`0x63b26394` + `0x63b267a0`):** Resolves the sole blocker recorded in `E1968` (the `0x63b263f4` rejected-call tail after `bl 0x637645e0`). Rejected argument tuples `(0,0,0)`, `(p0,0,0)`, and `(p0,p1,p2)` execute real `0x637645e0 -> 0x6393ff0c -> osal_uipc.ko` and reach `0x63b263f4` (`movs r0, #1; pop.w ...`), returning `1`, while accepted tuples `(p0,p1,0)` and `(p0,0,p2)` (with `[0x64439f1e + 0xc1] = 1` trace enabled and `+0x69 = 0x0a` patch bits set) return `0` (`100%` instruction coverage on `0x63b26394`, `stub_hits == []`).

## 4. `S2B` Function Catalogue Accounting (`167` Total)

- **13 functions promoted `UNMAPPED -> SPEC_READY` (100% instruction coverage):**
  `0x6377dc08`, `0x6377ddfa`, `0x63780bd8`, `0x63780cd4`, `0x63780d54`, `0x63780dc8`, `0x63784764`, `0x63784f4a`, `0x63786fd0`, `0x6378a3a8`, `0x6378a3e0`, `0x63951742`, `0x63951bf6`.
- **1 function promoted `DECOMPILED -> SPEC_READY` (100% of `272` B instruction span, including `0x6393ff0c` error path):**
  `0x63783ee8` (previously `DECOMPILED` in `E4004`).
- **1 function promoted `UNMAPPED -> DECOMPILED`:**
  `0x639a79c8` (master SoC MMIO diagnostic ring snapshotter; primary `0x639a7a3c` ring-capture path executed end-to-end with `stub_hits == []`, while secondary DRAM/noncache region-dump branches in `0x639adb78` remain unexercised).
- **Updated `S2B` function totals:** `unmapped: 145 -> 131`, `located: 1 -> 1`, `decompiled: 3 -> 3` (`-1` `0x63783ee8` `+1` `0x639a79c8`), `spec_ready: 18 -> 32` (`131 + 1 + 3 + 32 = 167`).

## 5. Assumptions, Boundaries, and What Is Not Established

- Hardware MMIO windows (`0xF0000000..0xFFFEFFFF`) are backed by zero/sentinel-seeded Unicorn RAM; electrical MIPI CSI-2 / SLVS-EC link training timing, physical PLL lock latency on `0xfc038000`, and live sensor pixel traffic are not modeled here.
- `SENSER` queue `0x0068030c` callback `0x63d61ee3` registration/unregistration is proven through unmodified `osal_uipc.ko`, but downstream packet dispatch inside `0x63d61ee2` is outside `S2B`'s `SENSER` tag functions.
