# E3005 — ILCE-6400 v2.00 `av-cam.bin` S1A Clock/Reset & Clock-Group MMIO 100% Completion (`36/36 SPEC_READY`)

- **Date:** 2026-11-29
- **Status:** Complete (`18/18` remaining `S1A_oril_boot_rtos.json` MMIO pages and `35` `S1A` functions — `14 LOCATED + 21 UNMAPPED` — promoted to `SPEC_READY`, bringing `S1A` MMIO to **`36/36 = 100.00%`**)
- **Related Evidence:** `E0423`, `E0614`, `E0694`, `E0715`, `E1835`, `E1838`, `E2291`, `E3000`, `E3003`

## 1. Inputs & Exact Tool Identities

| Artifact | Path (relative to unpacked ILCE-6400 v2.00 updater) | SHA-256 | Load / Relocation Base |
| --- | --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | `0x635c6000` (`.bss` zeroed `0x6403a000+0x497a26`; `.data` LMA `0x644d3380 -> 0x645acf00`, `0xcee64`) |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` | `0x60108000` (`arch_phys_to_cache` `0x6011f07c`, `arch_phys_to_noncache` `0x6011f130`, `arch_va_to_phys` `0x6011f410`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` | `0x00100000` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` | `0x00120000` |
| `backup.ko` + `CX62600_UC2.bin` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` | `0x00240000` (`Data_init` on `CX62600_UC2.bin` at `0x00700000`) |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` | `0x00280000` (`utimer_init` sync queue `0x910041`) |
| `live-mmio-msc.jsonl` / `live-mmio-msc-vs-liveview.jsonl` | `docs/avcam-map/live-mmio-*.jsonl` | Tracked repository artifacts (`E2291`) | Live camera baselines for `0xf2800000`, `0xf2802000`, `0xf2a01000`, `0xf2a11000`, `0xf2a12000` |

- **Verification Commands:**
  ```powershell
  .\venv\Scripts\python.exe -m unittest tests.test_avcam_s1a_clock_reset_mmio_complete -v
  .\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
  .\venv\Scripts\python.exe -m tools.research.knowledge_map check
  .\venv\Scripts\python.exe -m tools.research.ci_check --summary
  ```

## 2. Shared Architectural Findings (`115+` 6-Binary Unicorn Runs, `0` Unlinked Stubs)

1. **Zero `MOVT` MMIO Base Constructors (`0x635c6000..0x63e20000`):**
   - A 2-byte-aligned Thumb-2 scan across `0x635c6000..0x63e20000` finds **0** real `MOVT` instructions loading `#0xF280`, `#0xF290`, `#0xF2A0`, `#0xF2A1`, `#0xF2A2`, or `#0xF2A3`.
2. **Exact Physical-Camera Handshake Match (`E2291` `live-mmio-msc.jsonl`):**
   - In `E2291`'s live camera captures, all measured clock-group unit pages (`0xf2a01000`, `0xf2a11000`, `0xf2a12000`) report **`+0x004 = 0x00000011`** (bit 0 = 1) and **`+0x02c = 0x0000000a`** (bit 1 = 1), with **`+0x030 = 0x00000000`**.
   - In `av-cam.bin`, `0x639f3b58` / `0x639f3c38` / `0x639f39d0` poll `(+0x004 & 1) != 0` (`0x639f3bec`) and `(+0x02c & 2) != 0` (`0x639f39f0`), and `0x63d66b4e` writes `1` to `+0x030` via posted-write drain helper `0x639f04c4` (`*0x645a2568 -> 0x6439f850`) and polls `+0x030 == 0` via `0x63d66a38` (matching the CRCDC `+0x30` clock-switch trigger proven in `E0423`).
3. **Linked `backup.ko` (`0x635dd5a8`) & `utimer.ko` (`0x639f04fc`):**
   - `0x639f222c` (`0xf2804000` / `0xf2805000` / `0xf2806000`) calls ORIL service slot `+0x274` (`0x635dd5a8` = `Backup_read` in `backup.ko`), while `0x639f052c` (`pbl_ck` register dump helper) tail-calls `0x639f04fc(1000, 0)` (`utimer_kif_delay` on queue `0x910041` in `utimer.ko`). Linking all 6 binaries executes every initializer, divider switch, and `pbl_ck_*` console dumper end to end with **0** unlinked service stubs.

## 3. Per-Page Replayed MMIO Contracts (`18/18 SPEC_READY`)

| Page | Subsystem / Block | Replayed Original Functions | Verified Offsets & Live Baseline |
| --- | --- | --- | --- |
| `0xf2800000` | Clockgen bank (`clkgen_f2800`, `E2291`) | `0x6393dd4c` (bit-7 off & on) | RMW bit 0 set on `+0x000`, `+0x004`, `+0x010`, `+0x014`; live MSC `+0x000=0x7e`, `+0x004=0x06`, `+0x010=0x7f`, `+0x014=0x07`, `+0x100=0x21`. |
| `0xf2801000` | 3-channel DDT/clock monitor & config | `0x6393dd4c`, `0x6393de10`, `0x63a117b0` | `+0x004` RMW, `+0x008=0`, `+0x100`, `+0x104/+0x108`, `+0x140..+0x150`, and 3-ch `+0x200/+0x400..+0xa10` dumped via `0x6393ff0c`. |
| `0xf2802000` | AIF IIB channel clock/fill bank (`E2291`, `E3000`) | `0x639b1570`, `0x639b0980`, `0x639b09ac`, `0x639b09d8` | `0x10`-strided channels (`+0x00..+0x78`), live MSC `+0x00..+0x70 = 0x02020007`. |
| `0xf2804000` | Clock control & monitor unit 0 | `0x639f222c`, `0x639f0a90`, `0x63a1161c(0..14)` | `+0x000` `BIC #0x3f` RMW, `0x639f052c` dump, and `+0x04c..+0x05c`, `+0x158..+0x168` reads via `0x63a11004`. |
| `0xf2805000` | Clock control unit 1 | `0x639f222c`, `0x639f0a90` | `+0x000` `BIC #0x3f` RMW + `0x639f052c` word dump. |
| `0xf2806000` | Clock control unit 2 | `0x639f222c`, `0x639f0a90` | `+0x000` `BIC #0x3f` RMW + `0x639f052c` word dump. |
| `0xf2900000` | Peripheral clock/reset `STAT/SET/CLR` bank | `0x639f22c4`, `0x63789f38`, `0x63a94044`, `0x63a948f4`, `0x63a93f6c` | Writes `+0x004`/`+0x008`, `+0x044`/`+0x048`, `+0x0a4`/`+0x0a8` via `0x639f04dc`/`0x639f04ec` & `0x63d877d6`. |
| `0xf2a00000` | Clock-group 0 `SET/CLR` bank (`E1835`) | `0x639f3ffc`, `0x639f22c4`, `0x63a948f4`, `0x63a93f6c` | Writes `+0x024`/`+0x028`, `+0x034`/`+0x038`, `+0x0a4` via `0x639f04dc`/`0x639f04ec`. |
| `0xf2a01000` | Clock-group 0 unit (`clkgrp_f2a01`, `E1835`, `E2291`) | `0x639f3b58`, `0x639f3ffc`, `0x639f1e24..0x639f1f78`, `0x63a94044` | `+0x000` RMW, `+0x004` lock (`0x11`), `+0x008`, `+0x010`, `+0x020..+0x030`, `+0x100..+0x180`. |
| `0xf2a10000` | Clock-group 1 `SET/CLR` bank (`E1835`) | `0x639f3c38`, `0x639f08e8`, `0x639f0910`, `0x63a94044..0x63a93f6c` | `+0x004`/`+0x008`, `+0x020`/`+0x024`/`+0x028`, `+0x114`/`+0x118`, `+0x164`/`+0x168`. |
| `0xf2a11000` | Clock-group 1 unit A (`clkgrp_f2a11`, `E1835`, `E2291`) | `0x639f3c38(0/1)`, `0x639f402c`, `0x639f201c`, `0x639f20b4`, `0x63a94044` | `+0x000..+0x030` (`+0x04=0x11`, `+0x2c=0xa`), `+0x100..+0x150`. |
| `0xf2a12000` | Clock-group 1 unit B (`clkgrp_f2a12`, `E1835`, `E2291`) | `0x639f3c38(0/1)`, `0x639f402c`, `0x639f201c`, `0x639f2110` | `+0x000..+0x030` (`+0x04=0x11`, `+0x2c=0xa`), `+0x100..+0x150`. |
| `0xf2a20000` | HDMI/Audio `pbl_ck` bank | `0x639f08c0`, `0x639f0b10`, `0x639f0b38`, `0x639f0b60`, `0x639f4084` | Writes `+0x024` (SET) / `+0x028` (CLR) via `0x63d66d1a..0x63d66d6c` and reads `+0x020` via `0x639f052c`. |
| `0xf2a21000` | Clock-group 2 unit A (`E1835`) | `0x639f39d0`, `0x639f4084` | `+0x000..+0x030`, `+0x100..+0x120` (`0x4a`, `0x0f`, `0x1f`). |
| `0xf2a22000` | Clock-group 2 unit B (`E1835`) | `0x639f39d0`, `0x639f4084` | `+0x000..+0x030`, `+0x100` (`0x1d`). |
| `0xf2a30000` | ComboPHY / imaging clock bank | `0x63789f38`, `0x639f1576`, `0x639f22c4(0x3a..0x3d)` | `+0x010..+0x024`, `+0x068..+0x078`, `+0x0a4..+0x0b0`. |
| `0xf2a31000` | CRCDC / display clock unit (`E0423`) | `0x639f216c(0..8)` | `TBB` cases `0..7` write `+0x160`, `+0x170`, `+0x180`, `+0x190` (`0x0f`/`0x3f`) and trigger `+0x030` via `0x63d66b4e`. |
| `0xf2a32000` | GCS clock unit (`pbl_ck_gcs`) | `0x639f1f78(-1..2)`, `0x639f0cb4` | Writes `+0x190` (`3`/`7`), triggers `+0x030` via `0x63d66b4e`, and dumps `+0x190` via `0x639f052c`. |

## 4. Promoted `S1A` Functions (`35` -> `SPEC_READY`)

- **14 `LOCATED -> SPEC_READY` (`E1835` §4 list):** `0x639f3b58`, `0x639f3c38`, `0x639f39d0`, `0x639f3ffc`, `0x639f1e2a`, `0x639f1ed0`, `0x639f1f2a`, `0x639f1f7a`, `0x639f201e`, `0x639f20b8`, `0x639f2114`, `0x63a94044`, `0x63a948f4`, `0x63a93f6c`.
- **21 `UNMAPPED -> SPEC_READY` (`E3003` + `E3005`):** `0x6393dd24`, `0x6393de16`, `0x63a117b0`, `0x63a1161c`, `0x639f222e`, `0x639f22c4`, `0x639b0980`, `0x63789f38`, `0x6378a1d4`, `0x6378a206`, `0x63a5d160`, `0x63a5d40c`, `0x63a5cfd6`, `0x63a5ebf4`, `0x63a5ec3e`, `0x63a5eca4`, `0x63a5e4bc`, `0x63a5e588`, `0x63a944b0`, `0x63a9456c`, `0x63a948a0` (`S1A` `functions`: `unmapped 210 -> 189`, `located 14 -> 0`, `decompiled 1`, `spec_ready 1 -> 36`; total `226`).

## 5. Assumptions, Boundaries & What Remains Not Established

- **Assumptions / Fixtures:** `0xF2Axx004 = 0x11` and `0xF2Axx02c = 0x0a` mirror `E2291` live MSC measurements, and `0xF2Axx030` clears on read (`E0423` handshake).
- **Not Established:** Exact PLL input crystal frequencies in MHz and the remaining 4 `S1A` tags (`CTRLCORE`, `DBG`, `SYS`, `SYS_SENSER_CA_PUTS`, tracked for `E3006`).
