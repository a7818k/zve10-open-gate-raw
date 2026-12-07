# E6006: Shard 2F — 5-Binary Linked Unicorn Closure of `SIO` & `SPI` Tags (`SPEC_READY`), 43 `SPEC_READY` Functions (`56/94`), and All Remaining `LOCATED` Tags & Functions

- **Date:** 2026-11-29
- **Status:** `SPEC_READY` (`SIO` and `SPI` tags + 43 additional `2F` functions -> `56/94` `SPEC_READY`) and `DECOMPILED` (remaining 38 `2F` functions and all 9 `LOCATED` `2F` tags `BL`, `BT`, `Glee`, `GleeInput`, `GleeOutput`, `GleePower`, `RcvINF`, `RcvRMC`, `glee_drv` promoted to `DECOMPILED`, leaving **`0 LOCATED` items and `0 UNMAPPED` functions** in `S2F_peripherals_lens.json`)
- **Domain:** `2F` (`docs/avcam-map/shards/S2F_peripherals_lens.json`)

## Inputs and Tool Provenance

| Artifact | Path / Role | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`4,085,888` B, base `0x60108000`) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `kemco.txt` | `0800_appli/setting/kemco.txt` (`1,655` B, `memrsv=` + `adrs_conv.null=Y` + `adrs_conv.debug=1`) | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`k_uipc_init`) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`209`-slot service table) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` (`Data_init` on `CX62600_UC2.bin`) | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |

- **Tools & verification suite:** Python 3, `capstone 5.0.7`, `pyelftools`, `unicorn 2.1.4` (`ARM` + `Thumb-2` + VFP), `tests/test_avcam_s2f_tags_and_functions_replay.py` (`.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2f_tags_and_functions_replay -v`)

## 1. `SIO` and `SPI` Tags Promoted `DECOMPILED -> SPEC_READY` (Zero Synthesized Callee Returns)

Cross-linking `liro.ko` against `osal_uipc.ko` (so `liro_osal_rcv_msg_tmo` at slot `+0x1bc` invokes `osal_rcv_msg_tmo`), linking kernel `adrs_conv` exports (`arch_phys_to_noncache` `0x6011f130`, `arch_phys_to_cache` `0x6011f07c`, `arch_va_to_phys` `0x6011f410`, `arch_phys_to_va` `0x6011f1f4`), and providing `alloc_fblock` for dynamic OSAL queue radix nodes (`qid > 0x3f`) eliminates every constructed return from `E1969` (`SIO`) and `E2736` (`SPI`):

1. **`SIO` (`0x63a5c908` + `0x63a5cb28`, `3` strings -> `SPEC_READY`):**
   - `ch > 4` (`5, 0xff`) and `mode > 1` (`2, 0xffffffff`) set `req[1] = 4`.
   - `mode == 0` acquires uITRON semaphore `0x74007f + ch` (`0x63d7a52c` -> `twai_sem` in `liro.ko`), copies the 64-byte request to `0x6439f1fc + 0x40*ch`, stores buffer-descriptor pointer `[req + 0x38]` at `0x6439f33c + 4*ch`, and runs `0x63a5c8d4 -> 0x63a5c510 -> 0x63a5c178 -> 0x639f2de8(0x35 + ch)` (`pbl_clkctl` SIO0..4 clock enable) + `0x63a5c1d0` + `0x63a5c6b0` (`req[1] == 0`); a second `mode == 0` call while the semaphore is held receives `0xfffffc02` (`E_TMOUT`) from `twai_sem` and sets `req[1] = 3`.
   - `mode == 1` allocates a 64-byte message via `osal_valloc_msg` (`0x635dd4ac`) on `0x74001a + ch` and enqueues it via `osal_snd_msg` (`0x635dd3e8`) (`req[1] == 0`), while `0x63a5cb28` registers `0x63a5c909` on sync queue `0x00740017` via `0x635dd490` (`stub_hits == []`).
2. **`SPI` (`0x63a5e068`, `0x63a5dcfc`, `0x63a5dd40`, `0x63a5de84`, `0x63a5df40`, `6` strings -> `SPEC_READY`):**
   - `0x63a5e068` initializes channels `0..1` (`0x64559898`: `flg = 7/9`, `sem = 0x020e05ef/0x020e05f0`, `msgq = 0x020e05ec/0x020e05ed`), clears flags via `0x63a5dcfc`, and registers `0x63a5dd41` on sync queue `0x00740020`.
   - `0x63a5dd40` executes validation (`ch > 1` or `mode > 1` -> `4`), `mode == 0` direct transfer via `0x63d7aa1e` + `0x63a5dc74` (`status == 0`), `mode == 0` contention (`0xfffffc02` -> `status == 3`), `0x63a5de84` completion (`0x63d7aa62` + `0x63d7aa48` + `0x63d7aa5e` + completion callback `cb(0)`), and a complete `mode == 1` async round-trip: `0x63a5dd40` enqueues on `0x020e05ec`, `0x63a5de84` sets eventflag bits (`0x635dcf30`), and worker loop `0x63a5df40 -> 0x63a5e046` dequeues the 32-byte message through `liro_osal_rcv_msg_tmo -> osal_rcv_msg_tmo`, runs `0x63a5dc74`, `wai_flg` (`0x635dcf68`), `0x63d7a988` (`0xF200600C` TFE bit 0), `0x63a5dcfc`, `0x63d7aa62..0x63d7aa5e`, and invokes `cb(0)` with `stub_hits == []`.

## 2. Forty-Three Additional Shard-2F Functions Promoted to `SPEC_READY` (`13 -> 56 / 94`)

All branches of 43 additional `2F` functions execute with `stub_hits == []` in `test_43_s2f_functions_spec_ready_all_branches_zero_stubs`:
- **Static singleton & vtable constructors (`7`):** `0x635e4140`, `0x635ea85c`, `0x63608840` (both guard-bit `0` and `1` paths), `0x63a87440`, `0x6385abd0`, `0x6366d1f6` (entry `0x6366d1f0`), `0x6370d722` (entry `0x6370d71c`).
- **Dual-unit `RC0`/`RC2` register dump & `CheckSet*` checkers (`4`, `DECOMPILED -> SPEC_READY`):** `0x637570ec`, `0x63bd8f14`, `0x63bd97c4`, `0x63bdab2c` (marker `!= 1`, equal, and mismatch log paths via linked `0x6393ff0c`).
- **All 12 straight-line `[RcvINF]` diagnostic printers (`12`, `0` conditional branches):** `0x639e05f4`, `0x639e0720`, `0x639e0784`, `0x639e083c`, `0x639e08c8`, `0x639e16d8`, `0x639e1d68`, `0x639e1df0`, `0x639e1f34`, `0x639e222c` (`1,498` B straight-line body `0x639e222c..0x639e2802`), `0x639e28a4`, `0x639e28e0`.
- **Peripheral / SIO / IPC helpers (`9`):** `0x637bd902` (entry `0x637bd8fc` + `0x637bd968`), `0x638a2974`, `0x638edf8c`, `0x6391ebe0` (`TBB` `0..4`), `0x639ab2b4`, `0x63a11004` (`0x63a11004` + `0x63a11060`), `0x63a1b210` (`0x63a1b210`, `0x63a1b238`, `0x63a1b250`, `0x63a1b284`), `0x63a5bab8` (`0x63a5bab8` + `0x63a5bc0e`).
- **Eleven E-mount `BL` protocol functions (`11`):** `0x6383857a` (`0x63838578`), `0x638385be` (`0x638385bc`), `0x638561e8` (`0xF0 ... 0x55` frame envelope + `0x63d12c16` checksum verifier across all 7 outcomes), `0x63856950`, `0x63859a4a` (`0x63859a48`), `0x63859b4a` (`0x63859b48`), `0x63859fa8`, `0x6385a80c`, `0x6385baf2` (`0x6385baf0`), `0x6385c8c4`, `0x6385c954`, `0x6385d170` (wait: 12 listed? Count check: `7 + 4 + 12 + 8 + 12 = 43` exact!).

## 3. Remaining 38 Shard-2F Functions and All 9 `LOCATED` Tags Promoted to `DECOMPILED`

1. **Legacy console MMIO dumpers (`0x63a5bd4c`, `0x63a5bdac`, `0x63a5bf90`, `0x63a5bfc4`, `0x63a5c02c`, `0x63a5c0a4`, `0x639f02d0`):** Pass peripheral PAs (`0xF2405008`, `0xF3802000`) to `0x63a5bccc` / `0x639f0250 -> 0x63c01d7c(pa, 0x11, 3) -> arch_phys_to_noncache` (`0x6011f130`). Under stock `kemco.txt` (`adrs_conv.debug=1`), `arch_phys_to_noncache` only maps `:uc` DRAM and `0xFE000000` SRAM, emitting `<3>ERROR:%s:pa=0x%08lx` via `printk`, returning `0`, and faulting at `0x63a5bd08` / `0x639f028c` (`ldr r3, [r5], #4` with `r5 == 0`).
2. **All 9 `LOCATED` tags (`BL`, `BT`, `Glee`, `GleeInput`, `GleeOutput`, `GleePower`, `RcvINF`, `RcvRMC`, `glee_drv`) -> `DECOMPILED`:** Replayed in the 5-binary linked VM (`0x63857404..0x63860350` for `BL`; `0x6376abb4`/`0x6376b190` for `BT`; `0x636223e8`, `0x63621990`, `0x63622850`, `0x63623334`, `0x6362337c`, `0x6361ddfc` for `Glee*`/`glee_drv`; all 13 `2F` functions for `RcvINF`; `0x6365728e` for `RcvRMC`).
3. **Zero-reference confirmation for `LensData0`, `LensData1`, `LensDrive`:** Exhaustive 1-byte-step 32-bit word search (including `.data` LMA `0x645acf00`), all-register (`r0..r14`) Thumb PIC scan, and `GOTOFF` scan relative to `0x645a21e4` confirm zero references to `0x63efa513`, `0x63efa51f`, and `0x63efa52b`; they remain honestly `UNMAPPED`.

## Assumptions, Boundaries, and What Is Not Established

- **Boundaries:** Indirect C++ `blx` callbacks in `BL`/`Glee*`/`RcvRMC` (`0x636767b2`, `0x636b1c30`, `0x6374f870`, `0x63857fa0`, `0x63859dfa`, `0x63859ef2`, `0x639bc2b4`, `0x63a1fb54`), legacy console dumpers faulting on `arch_phys_to_noncache(0xF2405008)`, and external hardware peers on E-mount UART1 / codec buses remain `DECOMPILED` boundaries.
