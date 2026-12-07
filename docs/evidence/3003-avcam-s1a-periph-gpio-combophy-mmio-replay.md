# E3003 — ILCE-6400 v2.00 `av-cam.bin` S1A Peripheral, PBL GPIO & ComboPHY/MIPI CSI-2 MMIO Contract Closure

- **Date:** 2026-11-29
- **Status:** Complete (`18/18` targeted `S1A_oril_boot_rtos.json` MMIO pages promoted `LOCATED -> SPEC_READY`)
- **Related Evidence:** `E0417`, `E0421`, `E0522`, `E0526`, `E0643`, `E0677`, `E0715`, `E1838`, `E2291`, `E3000`, `E3001`, `E3002`

## 1. Inputs & Exact Tool Identities

| Artifact | Path (relative to unpacked ILCE-6400 v2.00 updater) | SHA-256 | Load / Relocation Base |
| --- | --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | `0x635c6000` (`.data` LMA `0x645acf00 -> 0x644d3380`, len `0xcee64`) |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` | `0x60108000` (`arch_phys_to_noncache` at `0x6011f130`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` | `0x00100000` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` | `0x00120000` |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` | `0x00260000` |
| `live-mmio-msc.jsonl` | `docs/avcam-map/live-mmio-msc.jsonl` | Tracked repository artifact (`E2291`) | Policy-verified live MSC capture (`0xf2915000`, `0xf2932000`) |

- **Tools & Verification Suite:** Capstone 5.0.7 (`CS_ARCH_ARM`, `CS_MODE_THUMB` / `CS_MODE_ARM`), Unicorn 2.1.4 (`UC_ARCH_ARM`), `pyelftools`, and `tests/test_avcam_s1a_periph_gpio_combophy_mmio.py`:
  ```powershell
  .\venv\Scripts\python.exe -m unittest tests.test_avcam_s1a_periph_gpio_combophy_mmio -v
  .\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
  .\venv\Scripts\python.exe -m tools.research.knowledge_map check
  .\venv\Scripts\python.exe -m tools.research.ci_check --summary
  ```

## 2. Shared Architectural Findings (Static Decode + 5-Binary Unicorn Replay)

1. **Zero `MOVT` MMIO Base Constructors (`0x635c6000..0x63e20000`):**
   - A 2-byte-aligned Thumb-2 scan of the entire executable span for `MOVT Rd, #imm16` with `imm16 in {0xF200, 0xF240, 0xF291, 0xF292, 0xF293}` yields **0** real `MOVT` instructions (the only 3 raw halfword matches at `0x63c9e814`, `0x63cb9438`, and `0x63d9479c` are second halfwords of 32-bit `BL` instructions). Every firmware access to these 18 pages enters through literal-pool loads (`LDR`) plus bounded channel shifts (`<< 8` or `<< 12`).
2. **APB Posted-Write Readback-Drain Sink (`*0x645a2568 -> 0x6439f850`):**
   - After ORIL `.data` LMA restoration (`0x644d3380 -> 0x645acf00`, `0xcee64` bytes), GOT/PIC pointer slot `0x645a2568` holds `0x6439f850` (`.bss`). Every peripheral leaf writer across `0xF2001000`, `0xF2403000`, `0xF2404000`, `0xF2406000..0xF2407000`, and `0xF2910000..0xF2914000` (`0x63a5af18`) writes the MMIO register, immediately reads back the same MMIO register, and stores the read-back value to `[0x6439f850]` to drain posted peripheral writes before returning.
3. **Debug-Dumper `arch_phys_to_noncache` Contract (`0x63c01d7c -> 0x635dd834`):**
   - Linking ORIL service slot `+0x2e0` (`0x635dd834`) to `vmlinux.bin` `arch_phys_to_noncache` (`0x6011f130`) proves that `0x63c01d7c(va, 0x11, 3)` returns `0` (`NULL`) for all `0xF2xxxxxx` static-I/O VAs (`arch_phys_to_noncache` accepts only `0x14000000..0x3FFFFFFF`, `0x80000000..0x8FFFFFFF`, and `0xFE000000..0xFEFFFFFF`). Consequently, the runtime hardware contracts of `0xf2911000`, `0xf2913000`, `0xf2914000`, and `0xf2406000..0xf2407000` are owned by the direct channel/port leaf drivers (`0x63d7a146..0x63d7a352` and `0x63a58f6c..0x63a590e6`), whereas `0x63a5af34` and `0x63a590f4` are uncalled debug-console dump helpers that pass `0xF2xxxxxx` addresses instead of physical DRAM addresses.
4. **Linked `utimer.ko` Synchronous Delay Queue (`0x910041`):**
   - `utimer_init()` (`utimer.ko + 0x20f0`) calls `utimer_open_interface()` (`+0x19c0`), registering synchronous UIPC queues `0x910042` (`utimer_kif_counter`), `0x910040` (`utimer_kif_alm`), and `0x910041` (`utimer_kif_delay` -> `utimer_usleep` / `utimer_udelay`) in `osal_uipc.ko`. Linking `utimer.ko` alongside `osal_uipc.ko` and `liro.ko` allows both `0x63789f38` (`SLVS-EC` ComboPHY) and `0x63a948f4` / `0x63a946a0` / `0x63a9456c` (`MIPI D-PHY / DSI-CSI2 Host`) to execute their microsecond-delay RPCs end to end with **0** synthesized callee returns and **0** unlinked service stubs.

## 3. Per-Page Replayed MMIO Contracts (`18/18 SPEC_READY`)

| Page | Subsystem / Block | Replayed Original Functions (`av-cam.bin`) | Verified Offsets & Contract |
| --- | --- | --- | --- |
| `0xf2001000` | UART/serial ch 1 (`0xF2000000 + (1 << 12)`) | `0x63a5fd3c`, `0x63a5fc50..0x63a5fd2a` (`ch = 1`) | Halfword RMW/reads at `+0x030` (bit 8 status), `+0x038`, `+0x044`, `+0x048` (bit 1 set + drain to `0x6439f850`). |
| `0xf2006000` | Serial/FIFO controller ch 0 (`0xF2006000 + (0 << 12)`) | `0x63a5cfc0(0, cfg)`, `0x63a5d160`, `0x63a5d40c(0, 0/1, ...)` | Writes `+0x000` (BFI config), `+0x004`, `+0x010`; `0x63a5d160 -> 0x63a5d0e8` reads 10 words `+0x000..+0x024`; `0x63a5d40c` stages FIFO `+0x008` for `pbl_dmac`. |
| `0xf2007000` | Serial/FIFO controller ch 1 (`0xF2006000 + (1 << 12)`) | `0x63a5cfc0(1, cfg)`, `0x63a5d160`, `0x63a5d40c(1, 0/1, ...)` | Writes `+0x000`, `+0x004`, `+0x010`; `0x63a5d160` reads 10 words `+0x000..+0x024`; `0x63a5d40c` stages FIFO `0xf2007008` for `pbl_dmac`. |
| `0xf2403000` | CXD4115 16-ch timer bank (`0xF2403000 + (ch << 8)`) | `0x63a5e4b8..0x63a5e5dc` (`ch = 0, 15`) | Verified `+0x000` (cfg RMW, bit 12 set/clr/read, bit 8 RMW), `+0x004` (bits 0, 4 ack), `+0x008` (period), `+0x00c` / `+0x014` reads across `+0x000..+0x014` and `+0xf00..+0xf14`. |
| `0xf2404000` | 16-bit PWM / pulse bank (`0xF2404000 + (ch << 8)`) | `0x63a5ebf4..0x63a5edb8` (`ch = 0, 1`, `sel = 0..4`) | Verified `+0x000/+0x004/+0x008` triplet R/W, `0x63a5ec3e` `TBB` (`0 -> +0x018`, `1 -> +0x01c`, `2 -> +0x020`, `3 -> +0x024`, `>=4 -> no-op`), `+0x00c`, `+0x010`, `+0x014`, `+0x028`, `+0x02c`, `+0x030/+0x034`. |
| `0xf2406000` | ADC unit 0 (`0xF2406000 + (0 << 12)`) | `0x63a58f6c..0x63a590c8` (`unit = 0`), `0x63c01d7c` | Verified 16-bit R/W across `+0x000`, `+0x004`, `+0x008`, `+0x00c`, `+0x010`, `+0x014 + 4*ch`, `+0x044`, `+0x048` + posted-write drain. |
| `0xf2407000` | ADC unit 1 (`0xF2406000 + (1 << 12)`) | `0x63a58f6c..0x63a590c8` (`unit = 1`), `0x63c01d7c` | Verified identical 16-bit R/W contract on `0xf2407000` (`+0x000..+0x048`) with `unit = 1`. |
| `0xf2910000` | PBL GPIO direct bank, ports `0..15` | `0x63d7a146..0x63d7a296` (`port = 0, 1`) | Reads pin/direction/mode words at `+0x00`, `+0x10`, `+0x20`, `+0x30` (`+0x100..+0x130` on port 1). |
| `0xf2911000` | PBL GPIO direct bank, ports `16..17` | `0x63d7a146..0x63d7a296` (`port = 16, 17`) | Reads pin/direction/mode words at `0xf2911000..0xf2911030` (port 16) and `0xf2911100..0xf2911130` (port 17). |
| `0xf2912000` | PBL GPIO SET/CLR bank, ports `0..15` | `0x63d7a186..0x63d7a296` (`port = 0, 1`) | Writes/reads `+0x04/+0x08`, `+0x14/+0x18`, `+0x24/+0x28`, `+0x34/+0x38`, `+0x40/+0x44/+0x48`, `+0x50/+0x54/+0x58` via `0x63a5af18`. |
| `0xf2913000` | PBL GPIO SET/CLR bank, ports `16..17` | `0x63d7a186..0x63d7a296` (`port = 16, 17`) | Writes/reads `+0x04..+0x58` (port 16) and `+0x104..+0x158` (port 17) via `0x63a5af18`. |
| `0xf2914000` | PBL GPIO `systemsel` SET/CLR mux | `0x63d7a352(0..19) -> 0x63a5af18` | Modes `1..18` write SET/CLR pairs at `+0x004/+0x008` and `+0x014/+0x018` (`156` MMIO ops); modes `0` and `>=19` reject cleanly. |
| `0xf2915000` | MISCREG / eFuse / GPIO ext bank | `0x63a948f4`, `0x63a93f6c` + `live-mmio-msc.jsonl` (`E2291`) | Live MSC `+0x010=0x2b`, `+0x040=0x10`, `+0x080=0x22`, `+0x090=0x42`; `0x63a948f4`/`0x63a93f6c` write `0x1000` to `+0x134` (SET) and `+0x138` (CLR). |
| `0xf292a000` | `IMG:ComboPHY` SLVS-EC | `0x63789c9c`, `0x63789cdc`, `0x63789cf4`, `0x63789f38` (`init`/`stop`) | `328` live MMIO ops across `+0x010`, `+0x020`, `+0x024`, `+0x038`, `+0x040`, `+0x044`, `+0x074`, `+0x084`, `+0x1e4`, `+0x1e8` + `utimer` 100 us delay. |
| `0xf292b000` | MIPI D-PHY lane/mode mux | `0x63a94044(1)`, `0x63a948f4()` | Writes all 6 offsets `+0x004`, `+0x008`, `+0x014`, `+0x018` (`0x1f0f3f0f`), `+0x024`, `+0x028` (`0x1f0f3f0f`) via `0x63d877d6`. |
| `0xf292e000` | MIPI D-PHY PLL/control | `0x63a948f4()`, `0x63a93f6c()` | Writes `+0x004`, `+0x008`, `+0x014`, `+0x018`, `+0x024`, `+0x038` and polls lock status `+0x030` bit 0. |
| `0xf2931000` | `IMG:CSI-2 Rx Link` | `0x6378a1d4`, `0x6378a1f8`, `0x6378a204` (`25` cases), `0x6378a2a8` | Writes `+0x100`, `+0x104` (`~mask & 0xf` across all `(num_lanes, swap)` `TBB` paths), `+0x110` (`0`), `+0x12c`, `+0x130`. |
| `0xf2932000` | MIPI DSI/CSI-2 Host (`0x643a8540` FSM) | `0x63a94044`, `0x63a948f4`, `0x63a946a0`, `0x63a948a0`, `0x63a9456c`, `0x63a944b0`, `0x63a93f9c`, `0x63a93f6c` | Full `0 -> 0x11 -> 0x12 -> 0x21 -> 0x13 -> 0x20 -> 0x13 -> 0x22 -> 1 -> 0` lifecycle + packet TX + saturating error counters across all 33 offsets (`+0x004..+0x0c8`, `+0x408`). |

## 4. Assumptions, Boundaries & What Remains Not Established

- **Assumptions / Fixtures:** `osal_uipc.ko`, `liro.ko`, and `utimer.ko` execute their unmodified ARM object code relocated into Unicorn RAM with minimal Linux allocator/clock primitives (`__get_free_pages`, `kmalloc_add_trace`, advancing `hwtimer_read_clock_cpu`, and non-blocking `schedule` wake). Two hardware ready/lock status words (`0xf292e030 = 1`, `0xf2932074 = 0x10`, and ULPS handshake `0xf29320b0`) are supplied in the MMIO hook so polling loops terminate cleanly.
- **Not Established:** Silicon analog trim meanings inside `0xf292a000`/`0xf292e000`, external PCB net names on PBL GPIO ports `0..17` beyond `E0526`, and the remaining 18 `S1A` clock/reset MMIO pages (`0xf2800000..0xf2a32000`, tracked for `E3004`).
