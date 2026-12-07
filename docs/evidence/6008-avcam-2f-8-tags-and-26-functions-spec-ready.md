# E6008: Shard 2F — 5-Binary Linked Unicorn Closure of 8 Tags (`BL`, `Glee*`, `glee_drv`, `RcvINF`, `RcvRMC`) and 26 Functions to `SPEC_READY`

- **Date:** 2026-11-30
- **Status:** `SPEC_READY` (8 Shard-2F tags promoted `DECOMPILED -> SPEC_READY` -> `19/23` `SPEC_READY` tags; 26 Shard-2F functions promoted `DECOMPILED -> SPEC_READY` -> `82/94` `SPEC_READY` functions, `12 DECOMPILED`, `0 LOCATED`, `0 UNMAPPED`)
- **Domain:** `2F` (`docs/avcam-map/shards/S2F_peripherals_lens.json`)

## Inputs and Tool Provenance

| Artifact | Path / Role | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`4,085,888` B, base `0x60108000`) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `kemco.txt` | `0800_appli/setting/kemco.txt` (`1,655` B, `memrsv=` + `adrs_conv` config) | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`k_uipc_init`) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`209`-slot service table) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` (`Data_init` on `CX62600_UC2.bin`) | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |

- **Tools & verification suite:** Python 3, `capstone 5.0.7`, `pyelftools`, `unicorn 2.1.4`, `tests/test_avcam_s2f_vtable_and_tags_closure.py` (`.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2f_tags_and_functions_replay tests.test_avcam_s2f_vtable_and_tags_closure -v`)

## 1. Kernel Thread-Stack Backpointer (`[tasks + 8] = threads`) and Relocated `.data` Vtables

Two runtime invariants unlock complete, zero-stub execution across `osal_uipc.ko`, `liro.ko`, and C++ virtual/table dispatchers in `av-cam.bin`:
1. **`signal_pending(current)` in `osal_uipc.ko` (`0x001037ac..0x001037bc` and `0x00103638..0x00103648`):** `osal_wai_flg`, `osal_wai_sem_tmo`, and `osal_dly_tsk` compute `thread_info = sp & ~0x1fff`, load `current = [thread_info + 0xc]`, and read `current->stack->flags` via `ldr r3, [r3, #8]; ldr r3, [r3]`. Initializing `[tasks + 8] = threads` alongside `TPIDRURO` (`UC_ARM_REG_C13_C0_3`) executes all blocking/timeout checks in `osal_uipc.ko` and `liro.ko` as unmodified code.
2. **Relocated `-fPIC` C++ vtables and state-machine tables in `.data` (`0x644d3380..0x645a21e4`, LMA `0x645acf00`):** Every C++ virtual table and state-machine handler table used by `Glee*`, `RcvRMC`, `BL`, `0x63669620`, `0x636b1c30`, and `0x639bc2b4` resides inside `av-cam.bin`'s relocated `.data` segment (`0x644e5d68..0x644e5de0` for `GleeInput`/`Glee`/`GleeOutput`/`GleePower`, `0x644e72e8` for `RcvRMC`, `0x644e9bd0` for `0x636b1c30`, `0x644fc6a8` for `BL`, and stack-copied `.data` transition tables `0x64515900` / `0x64550ed8` for `0x63669620` / `0x639bc2b4`).

## 2. Eight Shard-2F Tags Promoted `DECOMPILED -> SPEC_READY` (`11 -> 19 / 23`)

All referencing functions across `av-cam.bin` execute in the 5-binary linked Unicorn VM with `stub_hits == []` (and exhaustive 1-byte-step 32-bit word, `GOTOFF`, and Thumb PIC scans confirm zero code or `.data` references to orphaned `.rodata` string literals left by dead-stripped methods):
1. **`Glee` (`10` strings: `5/5` referencing functions `0x63622100`, `0x636223e8`, `0x63622488`, `0x63622590`, `0x636226e0`, `3` zero-ref strings):** `0x63622100` dispatches `TBH` `0..0x39` (plus `NULL` and `> 0x39` guards), `0x636223e8` reads/reports `[this + 0x1c]`, `0x63622488` runs both `[0x6445cf53] == 0` and `!= 0` init paths, `0x63622590` invokes `[vtable + 0x18]` (`0x636226e1` via `0x644e5db8`), and `0x636226e0` drains output/input/power queues.
2. **`GleeInput` (`15` strings: `8/8` referencing functions `0x63621384..0x63621e10`, `4` zero-ref strings):** Executes all 8 `GleeInput` methods with `.data` vtable `0x644e5d68` and `[this + 4] = GleePower*`.
3. **`GleeOutput` (`15` strings: `8/8` referencing functions `0x63622850..0x63623124`, `3` zero-ref strings):** Executes all 8 `GleeOutput` methods with `.data` vtable `0x644e5dc8`, including `0x63622850` output-level clamping (`4 <= 15` vs `20 > 15`).
4. **`GleePower` (`19` strings: `10/10` referencing functions `0x63623334..0x63623a08`, `7` zero-ref strings):** Executes `msleep` (`0x63623334` via `osal_uipc.ko`), `CheckFlushComp` (`0x6362337c`), and all 8 power/frequency transition methods (`0x63623414..0x63623a08`) with `.data` vtable `0x644e5de0`.
5. **`glee_drv` (`33` strings: `16/16` referencing functions `0x6361ddfc..0x636211b0`, `17` zero-ref strings):** Executes all 16 driver functions including pre-`push` entries `0x6361ddfc` (`0x6361de00`) and `0x63620e70` (`0x63620e74` across modes `0..3`).
6. **`RcvINF` (`33` strings: `13/13` referencing functions, `12` zero-ref strings):** Pre-`push` dispatcher `0x639dc108` (`0x639dc10a`) executes all 6 category guards (`0x005700f9`, `0x005720f9`, `0x0057060a`, `0x00c2019f`, `0x00c20219`, mismatch), session-ID mismatch `[r4+4] != [r5+8]`, out-of-range `> 0xf`, and all 16 `TBH` sub-commands `0x301..0x310` alongside the 12 `E6006` printers `0x639e05f4..0x639e28e0`.
7. **`RcvRMC` (`39` strings: `2/2` referencing functions `0x6365728c` & `0x636767ac`, `24` zero-ref strings):** `0x636767ac` (`0x636767b2`) executes header mismatch (`!= 0x2103`), out-of-range (`0x10c`, `0x11c`), and all 15 `TBH` completion cases `0x10d..0x11b` via concrete `.data` observer vtable `0x644e72e8`, empty `std::list` sentinel `this + 0x18`, and `_Rb_tree` header `[obs + 0x84848]`; `0x6365728c` (`0x6365728e`) executes 21 cases across `"DEC"`, `"ENC"`, and `"UNK"` component names and `0x8400..0x8410` message codes.
8. **`BL` (`122` strings: `36/36` referencing functions across `2F` and `9R`, `45` zero-ref strings):** Initializing `0x635ea85c`, `0x635e4140`, `.data` vtable `0x644fc6a8`, and the 32-slot callback table at `0x642fe7dc` executes all 19 remaining `2F` `BL` functions plus all 5 `9R` `BL` helpers (`0x63838fde`, `0x63857328`, `0x6385b808`, `0x6385c454`, and pre-`push` `0x6385c5c8`) with `stub_hits == []`.

## 3. Twenty-Six Shard-2F Functions Promoted `DECOMPILED -> SPEC_READY` (`56 -> 82 / 94`)

- **`RcvINF` & `RcvRMC` dispatchers (`3`):** `0x6365728e` (`0x6365728c`), `0x636767b2` (`0x636767ac`), `0x639dc10a` (`0x639dc108`).
- **E-mount `BL` protocol & state handlers (`19`):** `0x63857404`, `0x63857be4`, `0x63857e08`, `0x63857ea0`, `0x63857fa0`, `0x63859160`, `0x6385926c`, `0x638593a0`, `0x63859dfa`, `0x63859ef2`, `0x6385a1e2`, `0x6385a2ea`, `0x6385a3fa`, `0x6385a506`, `0x6385ad36`, `0x6385adfe`, `0x6385e054`, `0x6385e3f8` (continuation body `0x6385e444..0x638601f2` of `0x6385e054` following mid-function literal pool `0x6385e3e4..0x6385e443`, verified with `>= 70` executed continuation instructions across `cmd = 0..7`), and `0x63860350`.
- **Relocated `.data` state machines & packet/DMA helpers (`4`):** `0x63669620` (`.data` `0x64515900` transition table), `0x636b1c30` (`.data` vtable `0x644e9bd0` across `[r4+0xf8] == 0` and `== 1`), `0x639bc2b4` (`.data` `0x64550ed8` transition table), and `0x639bd964` (`arch_va_to_phys` `0x63c01d7c` buffer descriptor formatter).

## Assumptions, Boundaries, and What Is Not Established

- **Remaining `DECOMPILED` items in `S2F` (`1` tag, `12` functions):** `BT` (`dmm_direct_call` slot `+704` in `0x6376af98`), the 7 legacy console MMIO dumpers (`0x63a5bd4c..0x63a5c0a4`, `0x639f02d0`) that fault after `vmlinux.bin` `arch_phys_to_noncache` returns `0`, and 5 IPC/worker-loop functions (`0x6374f870`, `0x639c67e4`, `0x639c71f4`, `0x639c72b0`, `0x63a1fb54`) remain `DECOMPILED`; zero-reference `.rodata` tags `LensData0`, `LensData1`, `LensDrive` remain `UNMAPPED`.
- **Repeatability:** `.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2f_tags_and_functions_replay tests.test_avcam_s2f_vtable_and_tags_closure -v` passes `10/10` in `~0.56s` (`4/4` + `2` clean skips when firmware is absent).
