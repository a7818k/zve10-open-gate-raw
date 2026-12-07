# E0817 — QEMU IIF1 SGC run bit: why 4K movie REC never started on sony-a6400

- **ID:** E0817
- **Date:** 2026-12-01
- **Claim:** On `sony-a6400`, a 4K (and 120p) XAVC S recording stopped at start with «CamCore Start Error 0x8208» on every frame, then «S-Ele Refresh ng force exception». The error comes from the CamCore start polling **IIF1** (`0xF3121000`): it requires the one-shot SGC3 run bit `+0x410` bit 0 to be clear. 4K uses IIF1; HD uses IIF0 (`0xF3120000`). QEMU modelled IIF0 only, so IIF1 was plain storage. The start bit av-cam writes every frame was never cleared. An opt-in model of the IIF1 sync-generator one-shots (`cxd90045-campig.iif1-model=on`) clears the run bit after one raster. With it, stock 4K 24p and 30p record and close clips, and so does 4K with BitrateBoost's 150 Mbit/s tier. 120p passes the CamCore check but still sends no ENC_START (a second, separate block).
- **Status:** verified (QEMU only; no camera)
- **Firmware hash / camera configuration:** `av-cam.bin` SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (packaged ILCE-6400 2.00 inputs). `BitrateBoost.mod` SHA-256 `04813cd26ed7a47d0accc7cf33eebdc0f3aa94f84514aa7982723cbacb5573a8`.
- **Source:**
  - Model: [cxd90045_cam.c](../../emulators/qemu-a6400/qemu-overlay/hw/misc/cxd90045_cam.c) (`iif1-model`).
  - qtest: [test_qemu_iif1_model.py](../../emulators/qemu-a6400/tests/test_qemu_iif1_model.py).
  - QEMU binary SHA-256 prefix `495dd616b45954b0` (101,920,768 B), built from `main` + this change + the open PR #1092 tree.
- **Method:**
  1. Static, on the retail av-cam:
     - `blx r3` at `0x63CBA9D6` calls vtable +0x0C. In 4K the object is `0x641D72CC` (vtable `0x644F95D0`); in HD it is `0x641D660C` (vtable `0x644F93E8`). The target is `0x63CBC83A` in both.
     - `0x63CBC83A` writes the unit enables, then tail-calls `0x63CBB498` (CamCore start), which calls vtable +0x10 on every sub-unit.
     - The IIF sub-unit returns `[obj+0x74]|0x208` when `0x63CC2E60` reads IIF `+0x410` bit 0 set (via `0x63CC2F76` → `0x63CC2F64`). It returns `|0x20A` when `0x63CC2F90` reads `+0x47C` bit 0 set.
  2. Dynamic, with TCG plugin watches on that call: in 4K the IIF base passed is `0xF3121000`, and `0xF3121410` reads 1 on every frame. In HD the base is `0xF3120000`, which reads 0 (109/109 reads).
  3. A store log of IIF1 during a 4K start shows 47 writes per frame. av-cam writes the one-shot starts `+0x210/+0x310/+0x410 = 1` every frame and nothing clears them.
  4. The chain to the stop: caller `0x63904AEE` → global flag `0x644935B7` (set at `0x638F8E24`) → «S-Ele Refresh NG» on every frame → assert at `0x638F8B20`.
- **Model:**
  - A one-shot start on IIF1 SGC1/2/3 (`+0x1210/+0x1310/+0x1410` in the window, bit 0 without repeat bit 0x100) runs one raster from its VH word (`+0x1220/+0x1320/+0x1420`), capped at 5 ms like IIF0's `sgc3_start_frame`.
  - At the end the run bit clears and the status word becomes `0x3FFF3FFF`.
  - Clearing the enable or the run bit stops it.
  - No interrupts: av-cam enables none on IIF1.
  - Default off: IIF1 stays plain storage.
- **Observation (n = 1 each, same menu key sequence for each on/off pair):**

| Run | `iif1-model` | Setting | CamCore errors | Refresh NG / assert | ENC_START | Clip |
|---|---|---|---|---|---|---|
| v6 | on | 4K 24p 60M | 0 | 0 / 0 | yes | 4,197,621 B, 12 frames |
| v7 | off | 4K 24p 60M | 12 | 11 / 1 | no | none |
| v8 | on | 4K 30p 100M | 0 | 0 / 0 | yes | 12,586,329 B, 30 frames, 97.0 Mbit/s |
| bb3 | on, Mod Loader v2 + BitrateBoost 4K tier 150 | 4K 30p | — | — | yes | 29,363,621 B, 45 frames, 145.5 Mbit/s |
| v9 | on | 120p 100M | 0 | 0 / 0 | no | none |
| v10 | off | 120p 100M | 12 | 11 / 1 | no | none |

  - Every clip probes as H.264 High L5.1 3840×2160 and decodes with 0 FFmpeg errors. The pictures are the HLE codec model's synthetic stream; the parameters come from the firmware.
  - ENC_START (`CODEC_LIMITS=1`) for v8: M 3, N 15, Nd 30, 8 slices, level 51, peak 99,999,744, CPB 104,000,000, RCmode 1, PictureQualityMode 0, tuning table index 0 (deblocking bytes −6/−6). This matches a stock ILCE-6400 4K 29.97p clip read from a real camera, field for field: M 3, N 15, IDR every 30, 8 slices, L5.1, HRD 99,999,744 / 104,000,000, deblocking offsets −6.
  - bb3: target 145,499,968, peak 149,995,520, CPB 155,999,744. Mod log `BB_ON … 4k=150 st=ok`; 0 kernel BUG lines.
  - A first variant that cleared the run bit only on disable was not enough (one ENC_START, then the same 12 errors and the assert), because av-cam checks the bit before it disables.
  - qtests: `test_qemu_iif1_model.py` 6/6. In the full `emulators/qemu-a6400/tests`, the branch adds no failing test name against the same tree without this change (17 known environment errors on both).
- **Alternative explanations:** That real hardware clears the IIF1 one-shot run bit at the end of the raster is inferred: the firmware's check presupposes it, IIF0 behaves that way in the model, and the camera records 4K. The 5 ms cap and the `0x3FFF3FFF` status are copied from the IIF0 model, not measured on IIF1. `rc1-pbl` register modelling (an earlier hypothesis) was not needed.
- **Confidence and limitations:** High for the cause: static chain, a matched on/off pair at the same setting, and a second setting. Not tested: 4K 25p, S&Q, HFR; any camera. 120p still has a second block before ENC_START. Candidates, unproven: unmodelled CamCore reads at `0xF3021340..54`; MIF1 at `0xF3123130..60`.
- **Dependent implementation/scenarios:** 4K recordings in QEMU with the IMOLA codec-limits layer (E0802), BitrateBoost 4K tiers, and future 4K encoder-parameter work.
- **Next experiment:** a 120p run with `iif1-model=on` and watches on the CamCore reads `0xF3021340..54` and MIF1 `0xF3123130..60`, to find what av-cam waits for before ENC_START.
