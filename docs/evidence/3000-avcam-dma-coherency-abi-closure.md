# E3000 - av-cam `dma-coherency` ABI closure: `kemco.txt` parameters, runtime `0xF30A1000` drivers, and client buffer contracts

2026-11-29. Offline static decode and linked Unicorn execution of packaged ILCE-6400 2.00 updater binaries, cross-referenced with already-tracked physical read-only captures ([`research/reports/a6400_hw_dump.txt`](../../research/reports/a6400_hw_dump.txt) and [E2291](2291-avcam-live-msc-vs-liveview-mmio-diff-and-pointers.md)). No live camera commands were issued in this session. This record closes the remaining software gaps listed in [E1965](1965-avcam-dma-cache-maintenance-and-memory-types.md) section 7 (continuing [E1907](1907-avcam-work-dma-completion-and-suspend-contract.md) and [E1917](1917-avcam-pbl-dmac-runtime-driver-contract.md)) and promotes shard `S1A_oril_boot_rtos` ABI item `dma-coherency` from `DECOMPILED` to `SPEC_READY` (`abi` metric `97.6471% -> 100.0000%`).

## Inputs and tools

| Input | SHA-256 / Identity |
| --- | --- |
| `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`65,276` B) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`4,085,888` B, base `0x60108000`) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `0800_appli/setting/kemco.txt` (`1,655` B) | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |
| Tracked physical captures | `research/reports/a6400_hw_dump.txt`, `docs/avcam-map/live-mmio-msc.jsonl`, `docs/avcam-map/live-mmio-msc-vs-liveview.jsonl` ([E2291](2291-avcam-live-msc-vs-liveview-mmio-diff-and-pointers.md)) |

Tools: Python 3.14, Unicorn, Capstone (`ARM:LE:32:v7`), and `tests/test_avcam_dma_coherency_abi.py`. Map-first queries executed before analysis: `E1917`, `E1965`, `0x639af9dc`, `0xF30A0000`, `0x910041`, `0x910042`, `RcFill`, `E2290`, and `E2291`.

## 1. Full Linux command-line closure (`kemco.txt` and live `/proc/cmdline`)

[E1965](1965-avcam-dma-cache-maintenance-and-memory-types.md) relied on the elided `/proc/cmdline` snippet in [E0401](0401-usb-debugger-v2-ring-recover-and-mode-boundary.md), leaving `mt_uc`, `adrs_conv.null`, `adrs_conv.debug`, `cache_l2x0.wait`, and `cache_l2x0.prio` open. Both the updater's `0800_appli/setting/kemco.txt` (`5f957314…`) and the untruncated physical capture in `research/reports/a6400_hw_dump.txt` carry the identical token set:

- `adrs_conv.debug=1` (`0x604f81a4 = 1`): out-of-range calls to `arch_phys_to_cache` (`0x6011f07c`), `arch_phys_to_noncache` (`0x6011f130`), and `arch_va_to_phys` (`0x6011f410`) emit `<3>ERROR:%s:pa=0x%08lx` via `printk` and call `__backtrace` (`0x60256b78`), returning `0` without taking the `debug == 2` fault store at VA `0`.
- `adrs_conv.null=Y` (`0x604f81a0 = 1`): argument `0` returns `0` at once (`0x6011f088..0x6011f09c`) with no `printk`, no CP15 c7 operation, and no PL310 write.
- `cache_l2x0.wait=3` (`0x604f7838 = 3`).
- `mt_uc=`, `l2off`, and `cache_l2x0.prio=` are absent from both files, fixing `mt_uc = 0` (`MT_DEVICE`), `l2off = 0` (PL310 enabled at `0xF8002000`; user-space `/dev/mem` reads raise `SIGBUS` per [E2291](2291-avcam-live-msc-vs-liveview-mmio-diff-and-pointers.md)), and `cache_l2x0.prio = 0xa0`.
- All seven `memrsv=` entries match E1965 (`1M@0`, `0x8000@0xF00000`, `0x1A5E000@0x02E68000`, `0xA6EB000@0x09915000`, `704M@0x14000000:uc`, `14M@0x80000000:uc`, `242M@0x80e00000:uc`), setting `lim0 = 0x14000000` and `lim1 = 0x80000000`.

Replayed in Unicorn on the linked `av-cam.bin` + `liro.ko` + `vmlinux.bin` harness: `cache_flush_range(0, 0xf0)` (`0x635dd7fc`) returns `0` with zero events, and `cache_flush_range(0x20200000, 0x40)` emits `printk("<3>ERROR:%s:pa=0x%08lx\n")` followed by `__backtrace()` and returns `0`.

## 2. Runtime drivers of `0xF30A1000` (`0xF30A1200` and `0xF30A1280`)

Two distinct `av-cam.bin` subsystems program the `0xF30A1200` and `0xF30A1280` register blocks after `entry(pre)`, matching the physical Live View activation observed in [E2291](2291-avcam-live-msc-vs-liveview-mmio-diff-and-pointers.md) (`live-mmio-msc-vs-liveview.jsonl`: `0xF30A121C` `0x00000000 -> 0x00000b0b`, `0xF30A129C` `0x00000000 -> 0x00007b0b`):

1. **156-port `[AIF]` IIB DMA port driver (`0x639af940..0x639b18ec`, table `0x63e2374c`):**
   - `0x639b1134` initializes all 156 entries (`cmp.w r6, #0x270`) of `_iib_used` to sentinel `0x22b` and `_iib_port` to `0xff` (`[AIF] _iib_used[%d]:%02x`, `[AIF] _iib_port[%d]:%02x`).
   - Rows 41 (`0x29`: `{0xF30A1000, 0xF30A1200, 0x0}`) and 42 (`0x2a`: `{0xF30A1000, 0xF30A1280, 0x101}`) sit in the 8-entry mode tables around `0x63e20fec` (selected by `0x6398edfc` / `0x6398ee06`) and `0x64533760` / `0x64533bb0`.
   - `0x639b1198(port, cfg)` (`aif_open_port`) validates alignment via `0x639afdf8`, checks `0x639afc84` (`+0x00` bit 0 idle), and calls `0x639af9dc` (`aif_iib_setup`):
     - For normal DDR output (`cfg[5] != 3`), it writes `+0x0c`, `+0x24 = size`, `+0x20 = start_pa`, and `+0x00` control.
     - For constant-fill mode (`cfg[5] == 3`, paired with fill-generator reservation `0x639b1570(gen)` on `0xF2802010..0xF280201C`), `0x639afa80` writes `+0x20 = 0xFF000000` (`moveq.w r2, #-0x1000000`), `+0x24 = size`, `+0x0c = fill_word`, and `+0x00 = (gen << 16) | 0x800`, while `0x639b13bc(port)` (`aif_close_port`) sets `+0x04` bit 30 (`0x40000000`), pulses `0xF2802010` (`0 -> 1`), and writes `+0x08 = 0x80000000` — reproducing the exact `entry(pre)` constant-fill register protocol of [E1907](1907-avcam-work-dma-completion-and-suspend-contract.md) through the general runtime AIF IIB driver.
   - None of the 28 AIF IIB driver functions calls `cache_flush_range` or `cache_inv_range`.

2. **RC register-fill driver (`src/RcFill.cpp`, `0x63a0f294..0x63a0f328`, `0x63a10a20..0x63a10bd4`, `0x63d6e7fa..0x63d6e98c`):**
   - `0x63a0f2a4` initializes an `RcFill` instance from static descriptor `0x63e2e914` (`base_pa = 0xF30A0000`, `[obj + 0x18] = 0xF30A1000`, `pbl_dmac` channel `11` at `[obj + 0x50]`, `[obj + 0x68] = 0xF3400060`), alongside sibling descriptors `0x63e2eacc` (`0xF30B0000`, ch 12), `0x63e2ea34` (`0xF31A0000`, ch 13), `0x63e2e960` (`0xF31B0000`, ch 14), `0x63e2e9e8` (`0xF31C0000`, ch 15), `0x63e2ec28..0x63e2ecc0` (`0xF3880000`, ch 8), and `0x63e2ea80..0x63e2eba0` (`0xF3980000`, ch 10).
   - `0x63d6e8d6(obj, port, cfg_a, cfg_b)` writes 10 words to `[obj + 0x18] + 0x220 + (port << 7)` (`0xF30A1220..0xF30A125C` for port 0 and `0xF30A12A0..0xF30A12DC` for port 1) and `[cfg_a]` to `0xF30A1200` / `0xF30A1280`; `0x63d6e94e` and `0x63d6e96e` set bit 0 of `0xF30A1200` / `0xF30A1280`.

## 3. Buffer ownership, address kinds, and cache maintenance across all 16 runtime `pbl_dmac` clients

The 16 client functions identified in [E1917](1917-avcam-pbl-dmac-runtime-driver-contract.md) partition into five modules, each replayed in Unicorn:

| Module | Client functions | Channel(s) | Buffer origin & address kind (`0x63c01d7c`) | Cache maintenance |
| --- | --- | --- | --- | --- |
| `src/RcFill.cpp` | `0x63a10bd4`, `0x63d6e856`, `0x63d6e88e` | `8, 10..15` (`0xF0103000`) | Caller workspace `r7 + idx*16` scatter-gather node (`0x63a17568` -> `set_sc_start` to RC register windows `0xF30A4000` etc.) | None in `RcFill` or `0x63a172f8` |
| `dec/sfmc_dec_audio_spdif_pin.cpp` | `0x636505dc` (`-> 0x63d7a058 -> 0x63d79fb2`) | `6` (`0xF0102000` sync copy) | DMM pool PAs (`0x63c16054`, `kind = 0x10`, `:uc` `cachetype = 0x12`), split into 1..3 `(dst_pa, src_pa, len)` chunks | None (`:uc` pool PAs are non-cacheable; `cache_flush_range` is a rejected no-op on `:uc`) |
| `Sio` UART2/3 FIFO DMA | `0x63a5d40c`, `0x63a5d4fc`, `0x63a5d730`, `0x63a5d81c` | `0..1` / `0x63a5d398` (`0xF0102000` / `0xF0103000`) | Peripheral FIFO `0xF2006008 + (port << 12)` <-> message PA `[msg + 0x18]` (`0x6439f784`) or `.bss` VA converted via `0x63c01d7c(va, 0x12, 0)` (`arch_va_to_phys`, `cachetype = 0x11`) in console test `0x63a5d182` | None |
| SIO ch 0/1 link DMA | `0x63829204`, `0x63829278` (`0x6382927e`), `0x63829604`, `0x638296c0`, `0x63d0cc2c`, `0x63d0cd46` | `0` (RX), `1` (TX) (`0xF0102000`) | Backing PA from `Backup_read(0xfa0112 / 0xfa00ab)` (`0x63827eb8`), cleared via `0x63d0cb9e` (`0x63c01d7c(pa, 0x10, 2)` + `memset`); `0x63d0cb9a`/`0x63d0cb9c` are bare `bx lr` | TX dirty flag `[r5 + 0x30]` in `0x63860720` calls `0x63d12c76 -> 0x63d0cbd0` (`cache_flush_range(pa, size)`); no `cache_inv_range` on RX |
| `[Setter]` chain client | `0x6375f020`, `0x6375f04c` | `7` (`0xF0102000`) | Gated at `0x63903676` and `0x639219fe` on `([0x643334e8 + 0x16] & 5) == 4` (image byte `0x00`). Calls `0x63c01d7c(obj+0x10, 0x12, 3) -> 0` (invalid selector `3` for `kind 0x12`) | `cache_flush_range(0, 0xf0)` is a silent no-op under live `adrs_conv.null=Y`, followed immediately by a VA `0x4` read fault at `0x63a5acd6` in `set_sc_start(7, 0)` |

## Assumptions, boundaries, and what is not established

- **Software ABI vs. silicon interconnect:** Every instruction of the software DMA/fill completion and cache-maintenance ABI across `av-cam.bin`, `liro.ko`, and `vmlinux.bin` has now been decoded and replayed in Unicorn. Whether the physical `CXD90045` AXI interconnect snoops Cortex-A5 L1 / PL310 lines on `0xF0102000`, `0xF0103000`, and `0xF30A1000` (explaining why `entry(pre)` and the UART `.bss` test omit PoC cleans on type-9 lowmem) is a hardware bus property outside firmware instructions; emulator machines (`UnicornMachine` and `sony-a6400` QEMU) access unified guest RAM coherently.
- **External queue senders:** Senders outside `av-cam.bin` to sync message queue `0x7302f0` (`0x63a5a6a8`) and `dmac.ko` / `dma330.ko` internal channel engines remain outside `av-cam.bin`'s own `pbl_dmac` / `0xF30A` ABI item.

## Reproduction

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_dma_coherency_abi -v
```

With local extracted ILCE-6400 2.00 binaries present, `tests.test_avcam_dma_coherency_abi` runs all 4 test methods (`TrackedDmaCoherencyContractTests` + `OriginalFirmwareDmaCoherencyReplayTests`) and verifies SHA-256 digests, `kemco.txt` / live `/proc/cmdline` parity, AIF IIB ports 41/42 (`dest=0` and `dest=3` fill mode), `RcFill` channel-11 programming and scatter-gather start, UART2/3 FIFO DMA, SPDIF 3-segment channel-6 copy, SIO `Backup_read` clear/flush + channel-0 RX start, and `[Setter]` channel-7 behavior under `adrs_conv.null=Y`.
