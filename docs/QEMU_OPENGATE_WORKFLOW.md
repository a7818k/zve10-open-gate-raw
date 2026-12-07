# QEMU Open Gate Test & Transfer Workflow

`tools/research/qemu_opengate_runner.py` is a fail-closed harness for validating Open Gate `.spec` patches on QEMU (`90d515cf...`) before translating and transferring verified specs to the physical `ILCE-6400` camera build (`dd8f8d0c...`).

## 1. Bidirectional `.spec` Translation (`dd8f8d0c` <-> `90d515cf`)

Uses `tools.research.avcam_xbuild` (`Translator` + `avcam-xbuild` pair/anchor tables) to translate `ram_patch_ctl` `.spec` directives (`ORIL`, `U16`, `U32`, `BYTES`).

### ORIL Identity Pins

- **`dd8f8d0c` (camera `av-cam.bin`, SHA-256 `dd8f8d0cc74ad4b7...`)**: `ORIL 0x035c6000 0x644f1000 0x000d0798`
- **`90d515cf` (QEMU/map `av-cam.bin`, SHA-256 `90d515cfec8b936f...`)**: `ORIL 0x035c6000 0x644d3380 0x000cee64`

Translation fails closed if:
- the input `.spec` fails `parse_spec_text` (syntax, alignment, 4 KiB page crossing, `> 512` sites, or `>= 64 KiB`),
- the `ORIL` header does not match the declared `--from` build,
- any site fails to translate (`Translation.new is None`),
- any translated site violates alignment or 4 KiB page bounds, or
- any ROM/data or `.bss` stock byte disagrees with the source or target image.

```powershell
python -m tools.research.qemu_opengate_runner translate-spec `
  --in-spec artifacts/specs/patch_b_v2_dd8f8d0c.spec `
  --out-spec artifacts/specs/patch_b_v2_90d515cf.spec `
  --from dd8f8d0c --to 90d515cf
```

## 2. Snapshot-Based QEMU TCG Trace & Readiness Gate

`run` wraps `tools.research.qemu_tcg_trace` (WSL2/Linux) with mandatory MMIO capture on:
- `0xF3000000:0xF3020000` (`CamPig`)
- `0xF3100000:0xF3120000` (`CamCore`)

```bash
python3 -m tools.research.qemu_opengate_runner run \
  --from-snapshot /tmp/a6400-snap-ready \
  --report-dir /tmp/a6400-og-run \
  --sd-dir /tmp/a6400-sd \
  --width 3840 --height 2160 \
  --expected-v-step-min 29000 \
  --guest-command "ram_patch_ctl apply /tmp/patch_b_v2_90d515cf.spec"
```

## 3. Offline Evaluation & `ready_for_camera_transfer` Gates

`evaluate` checks captured `trace.jsonl`, `serial.log`/`qemu.log`, and the virtual SD MP4 clip and emits a structured JSON report (`status`: `"PASS"`/`"FAIL"`, `ready_for_camera_transfer`: `bool`):

1. **`mmio_capture`:** Requires non-zero `0xF3000000:0xF3020000` / `0xF3100000:0xF3120000` events and checks `v_step_q14` at `+0x150D8` against `--expected-v-step-min`/`--expected-v-step-max` (e.g., `30340` for 3:2 full-gate 4K vs stock `25607`).
2. **`fatal_logs`:** Fails on `Lost CAMOUT_V`, `Recovering data. Please wait`, kernel panic, or wrap-around mismatch messages.
3. **`mp4_container`:** Parses ISO-BMFF `tkhd`, `avc1`, H.264 `avcC` SPS (`pic_width_in_mbs_minus1`, `pic_height_in_map_units_minus1`, `frame_crop_*`), and `ffprobe` (unless `--skip-ffprobe`), requiring exact agreement with `--width` x `--height`.

```powershell
python -m tools.research.qemu_opengate_runner evaluate `
  --trace-jsonl /tmp/a6400-og-run/trace.jsonl `
  --log /tmp/a6400-og-run/serial.log `
  --mp4 /tmp/a6400-sd/PRIVATE/M4ROOT/CLIP/C0001.MP4 `
  --width 3840 --height 2160 --expected-v-step-min 29000
```

## 4. Verification

```powershell
$env:PYTHONPATH = "$PWD;$PWD\src;$PWD\venv\Lib\site-packages"
C:\Python314\python.exe -m unittest tests.test_qemu_opengate_runner -q
```
