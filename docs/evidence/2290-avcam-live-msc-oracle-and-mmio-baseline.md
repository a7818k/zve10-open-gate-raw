# E2290 — Live MSC Oracle capture on physical ILCE-6400 (`ORIL_RAM`, `VERIFIED_PAGES`, `VERIFIED_WBIMEM_PAGES`, and `/proc/osal`)

- **Date:** 2026-11-29
- **Scope:** Read-only MSC-mode observations on the physical `ILCE-6400` (`tools/camera_debugger.py`, `transport=usb_extcmd`, `pid=703`, `protocol=2`), executed via `python -m tools.research.avcam_live_oracle`. Every `/dev/mem` read passed `tools/devmem_policy.py` (`catching=True` with `ro_page` v2) as either `ALLOWED` or user-approved `ORIL_RAM` `GO` (`0x044b7000`, `0x044b6000`, `0x043c5000`, `0x04518000`). No writes outside `/tmp_bt`, `/tmp_bt` clean after run, no mode switch, no `/dev/stream` access.
- **Receipts (git-ignored):** `artifacts/tests/avcam-live-oracle-20261129/` (`manifest.json`, `plan.json`, `oracle_receipt.json`, `proc_iomem.txt`, `proc_modules.txt`, `proc_osal_minfo.txt`, `proc_osal_uipc.txt`).

## Inputs and tools

| Item | Identity |
| --- | --- |
| Map build | `av-cam.bin` (`90d515cf…125e`) + `avcam_map.sqlite` |
| Camera build | `av-cam-camera-original.bin` (`dd8f8d0c…0209`) |
| Oracle tool | `tools/research/avcam_live_oracle.py` |
| Reader binary | `artifacts/tests/ro-page-check/ro_page` (`SHA-256: 55144dad069445fb742254cf63f2bb1aa0247279ff0cf7a1f1b7351748fc9dd7`) |
| Tracked outputs | `docs/avcam-map/live-bss-pointers.tsv`, `docs/avcam-map/live-mmio-msc.jsonl`, `docs/avcam-map/live-runtime-answers.md` |

## Commands and health verification

```powershell
python -m tools.research.avcam_live_oracle plan --manifest artifacts/tests/avcam-live-oracle-20261129/manifest.json --out artifacts/tests/avcam-live-oracle-20261129/plan.json --allow-go 0x044b7000 0x044b6000 0x043c5000 0x04518000
python -m tools.research.avcam_live_oracle run --plan artifacts/tests/avcam-live-oracle-20261129/plan.json --out artifacts/tests/avcam-live-oracle-20261129 --allow-go 0x044b7000 0x044b6000 0x043c5000 0x04518000
python -m tools.research.avcam_live_oracle export --receipt artifacts/tests/avcam-live-oracle-20261129/oracle_receipt.json --out-docs docs/avcam-map --evidence-id E2290
```

- **Camera health:** `ping` succeeded before and after (`PONG protocol=2 nonce=0xa6400001 pid=703 transport=usb_extcmd`).
- **`/proc/uptime`:** `2622.94 -> 2679.09` (strictly monotonic).
- **`/tmp_bt` cleanup:** `tmp_bt_clean = true` (`/tmp_bt/ro_page` removed in `finally` block).
- **Read count:** `32 / 32` reads completed with exit code `0` (`0` skipped, `0` SIGBUS).

## Key observations

1. **Service table tail (`0x635c63e0`):** `0x6011eff4 0x6011ef9c 0x6011ef40 0x5f49d768 0x00000000 0x00000000 0x601230c4 0x601230d8`, completing `E1880`.
2. **Live `DfeZpdCtl` pointers (`0x644facc0` → `0x64518c80`):** 26 aligned Thumb code pointers extracted; 23 reverse-translated cleanly (`function-exact`) to `90d515cf…`, 21 indexed in `avcam_map.sqlite`.
3. **MSC-mode MMIO/SRAM snapshots:** 13 `ALLOWED` pages captured in `live-mmio-msc.jsonl`, including `0xF3030000` (`"IDT_V1.0SA6_V1.0"`), `0xF3031000` (live DDR/ORIL buffer pointers), `0xF2800000` (CLKGEN), `0xF3000000`, `0xF3002000`, `0xF3102000`, and `0xFE005000` (SRAM). `0xF3020000` and `0xF3881000` read all zeros in MSC mode.
4. **OSAL & `wbimem`:** `/proc/osal/uipc` reports `OSAL Version 4.2`, `msgqs=834`, `sems=193`, `cbs=1129`; `0x034FD000` (`wbimem_ulogio`) holds live `V_AUDIO_REC_LEVEL` and `CKG_DEBUG` log lines.
