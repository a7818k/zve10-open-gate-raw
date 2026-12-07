# Live MSC & Live View Runtime Answers for `av-cam.bin` Static Researchers

This note summarizes read-only runtime observations from a physical `ILCE-6400` in **MSC mode** and **Live View mode** ([E2290](../evidence/2290-avcam-live-msc-oracle-and-mmio-baseline.md), [E2291](../evidence/2291-avcam-live-msc-vs-liveview-mmio-diff-and-pointers.md)), translated back to the map build (`90d515cf…`) via `tools.research.avcam_xbuild` where applicable.

## Tracked Machine-Readable Outputs

- [`live-bss-pointers.tsv`](live-bss-pointers.tsv) — **215** aligned Thumb code pointers extracted from live `ORIL_RAM` reads (`DfeZpdCtl`, `irq150_got_base`, and 4 `.data` pointer tables); **203** reverse-translated to `90d515cf…`.
- [`live-mmio-msc.jsonl`](live-mmio-msc.jsonl) — MSC-mode non-zero 32-bit register snapshots across **25** MMIO/SRAM pages (`0xF8002000` PL310 L2CC recorded as `SIGBUS` caught safely by `ro_page` v2).
- [`live-mmio-msc-vs-liveview.jsonl`](live-mmio-msc-vs-liveview.jsonl) — Exact **MSC vs. Live View MMIO diff** across **22** passive MMIO pages captured via Wi-Fi TCP debugger (`E2291`).

## Quick-Start for Static Researchers (Per-Shard Guide)

| Shard | Ready-to-Use Ground Truth | Actionable Use in Static PRs |
| --- | --- | --- |
| `S1A_oril_boot_rtos` | `0xF2800000`, `0xF2802000` (changes in LV), `0xF2A01000/11000/12000`, `0xF2915000`, `0xF2927000`, `0xFE005000` | Confirm CLKGEN, clock-group unit pages, MISCREG, ASV, and SRAM mailbox MSC/LV values; cite `E2290`/`E2291`. |
| `S1B_liro_ipc_commands` | Service table tail `0x635c63e0..0x635c63fc` + `/proc/osal/{uipc,minfo}` + `im.elf` `/dev/uipc` (`0x043bb000`) | Completes `E1880` (`209/209` slots); confirms `OSAL 4.2` (`msgqs=834`, `sems=193`, `cbs=1129`). |
| `S1C_memory_dma` | `0xF0102000`, `0xF0103000` (zero-idle in MSC & LV), `0xF30A1000` (`+0x21c/+0x29c` active in LV), `0xF8002000` (`SIGBUS`), `dmac_*` kallsyms | Confirms Work DMA/PBL DMAC idle state, Fill Engine LV activation, and PL310 user-space `SIGBUS`. |
| `S2B_sensor_readout` | `live-bss-pointers.tsv` (`dfezpdctl_644facc0`, 23 `function-exact`), `0xF3020000` (0 -> 24 active words in LV), `0xFC029000` (4 changed GPIO words in LV) | Resolves `DfeZpdCtl` vtable targets and answers `zve10-function-workings.md` Sensor GPIO + PQD activation in LV. |
| `S2C_isp_imaging` | `0xF3000000` (11 LV diffs), `0xF3002000` (7 LV diffs), `0xF3102000` (11 LV diffs), `0xF3015000` (9 nonzero words) | Confirms CamPig/EE, AIF0 W2, CamPig 1, and PQD Ydet MSC & Live View register states. |
| `S2D_codecs_raw_aif` | `0xF3030000` (`"IDT_V1.0SA6_V1.0"`), `0xF3031000` (25 LV diffs) | Confirms cRAW2/IDT hardware ID and Live View descriptor/pointer updates. |
| `S2E_display_audio` | `0xF3402000` (SYSV, 4 LV diffs), `0xF3428000` (ABB RSW), `0xF3440000` (VPH) | Confirms SYSV timing/mode changes in Live View and static ABB RSW / VPH states. |
| `S2F_peripherals_lens` | `0xF3881000` (`rc0_f3881`: 0 in MSC -> 17 active words in LV) | Confirms RC0 activation in Live View. |
| `S9R_residue` | `live-bss-pointers.tsv` (`18` `irq150_got_base` + `171` `.data` table pointers), `0xF1000000` (2 LV diffs), `0xF1001000` | Attributes indirect targets in `9R` and confirms GPES/Sugilite BAR0/BAR1 states. |
