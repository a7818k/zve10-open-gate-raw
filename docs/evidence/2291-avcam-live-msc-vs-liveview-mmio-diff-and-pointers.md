# E2291 — Live MSC vs. Live View MMIO diff, passive `IOTABLE` baseline, and `.data`/`.bss` pointer extraction

- **Date:** 2026-11-29
- **Scope:** Read-only observations on the physical `ILCE-6400` across two modes:
  1. **MSC mode** via native USB debugger (`tools/camera_debugger.py`, `usb_extcmd`, `pid=703`): Tier 0 `/proc/kallsyms` & `im.elf` (`pid=149`) `maps`, plus 22 `ro_page` v2 reads covering 14 additional passive `IOTABLE` MMIO pages and 7 `ORIL_RAM` `.bss`/`.data` pointer tables.
  2. **Live View mode** via RAM-only Wi-Fi TCP debugger (`tools/camera_wifi_debugger.py`, `192.168.100.17:4640`, `pid=2970`): 28 `ro_page` v2 reads across 22 passive MMIO pages.
- **Receipts (git-ignored):** `artifacts/tests/avcam-live-oracle-stage2/` (`oracle_receipt.json`, `proc_kallsyms.txt`, `im_elf_maps.txt`) and `artifacts/tests/avcam-live-oracle-liveview/` (`oracle_receipt.json`).

## Health & Safety Verification

- **MSC Stage 2:** `22 / 22` reads completed; `uptime 5065.15 -> 5113.92` (monotonic). `0xF8002000` (PL310 L2CC) returned `SIGBUS` (exit 3), safely caught by `ro_page` v2 without rebooting the camera (`ping` OK after `SIGBUS`).
- **Live View:** `28 / 28` reads completed over Wi-Fi TCP; `uptime 5623.58 -> 5665.32` (monotonic); `0` SIGBUS; `/tmp_bt/ro_page` cleaned up after each run.

## Key Observations

1. **215 live Thumb pointers (`live-bss-pointers.tsv`):** Merged Stage 1 + Stage 2 `ORIL_RAM` reads yielded 215 aligned Thumb pointers (`dfezpdctl_644facc0`: 26, `irq150_got_base`: 18, `ptr_tbl_6452fa78`: 64, `ptr_tbl_6453ce74`: 43, `ptr_tbl_645406e0`: 32, `ptr_tbl_64540fc4`: 32); **203** reverse-translated cleanly to `90d515cf…`.
2. **MSC vs. Live View MMIO diff (`live-mmio-msc-vs-liveview.jsonl`):**
   - `0xF3020000` (PQD/CamCore): `0` -> `24` active words in Live View.
   - `0xF3881000` (RC0): `0` -> `17` active words in Live View.
   - `0xFC029000` (Sensor GPIO): `4` changed words (`+0x000: 0 -> 0x00e000e0`, `+0x004: 0x00020002 -> 0x00f200f2`, `+0x008: 0 -> 0x00770077`, `+0x028: 0 -> 0x007e007e`).
   - `0xF3000000` (`11` diffs), `0xF3002000` (`7` diffs), `0xF3102000` (`11` diffs), `0xF3031000` (`25` diffs), `0xF30A1000` (`2` diffs), `0xF2802000` (`3` diffs), `0xF3402000` (`4` diffs), `0xF1000000` (`2` diffs).
3. **Zero-idle in both MSC & Live View:** `0xF0102000` (Work DMA), `0xF0103000` (PBL DMAC 1), `0xF2A01000`/`0xF2A11000`/`0xF2A12000` (clock-group unit pages), `0xF3015000` (PQD Ydet), `0xF3428000` (ABB RSW), and `0xF3440000` (VPH) showed no register changes between MSC and Live View.
