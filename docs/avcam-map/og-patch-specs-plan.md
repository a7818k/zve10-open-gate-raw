# Open Gate RAM Patch Specs Plan (`dd8f8d0c`)

Offline-verified `ram_patch_ctl` `.spec` definitions for `ILCE-6400` 2.00 (`artifacts/hardware/av-cam-camera-original.bin`, SHA-256 `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`, ORIL VA base `0x635C6000`, `PA = VA - 0x60000000`).

Generated deterministically by `src/a6400/avcam/og_patch_specs.py` and verified offline by `tests/test_og_patch_specs.py`.

## 1. ORIL Identity Pin

Every `.spec` file begins with the fail-closed ORIL identity header verified by `ram_patch_ctl`:

```text
ORIL 0x035c6000 0x644f1000 0x000d0798
```

## 2. Patch B: 6K Full-Gate (`6000x4000`)

Targets `IMX284` Modes 16 (`0x1F`, 4K 24p) and 17 (`0x89`, 4K 25p) on `reglist` column 11, lifting the 16:9 vertical window clamp (`reg 0x0001: 0x41 -> 0x40`) and scaling all vertical geometry, `FE[6]`/`FE[9]`, `rcv_desc`, `size_rows`, and lockstep timing by `dy = +624` (`3376 -> 4000` active lines), protected by the `S-Ele` fault guard (`0x63907870`).

| Group | Sites | `dd8f8d0c` PA Range | Stock -> Patched | Notes |
|---|---:|---|---|---|
| `imx284_reglist` (`reg 0x0001`) | 1 | `0x0454c4a7` | `0x41` -> `0x40` | Col 11 row 1: clear 16:9 vertical window clamp |
| `imx284_reglist` (`Y_START` / `Y_SIZE`) | 4 | `0x0454c55b`..`0x0454c597` | `342 / 3396` -> `30 / 4020` | Col 11 rows 10..13 (`0x0156/0x0D44` -> `0x001E/0x0FB4`) |
| `fe_rec_0a` (`FE[6]`) | 66 | `0x03e14e96`..`0x03e152c6` | `3442 / 3392 / 5818` -> `4066 / 4016 / 6888` | 61 `+dy`, 2 `+dy/2`, 2 `+dy/4`, 1 scaled (`+0x20E`) |
| `fe_rec_19` (`FE[9]`) | 66 | `0x03e15e56`..`0x03e16286` | `3442 / 3392 / 5818` -> `4066 / 4016 / 6888` | Identical vertical scaling on `FE[9]` |
| `size_rows` (`[16, 17]+0x3C`) | 2 | `0x03e2546c`, `0x03e254b8` | `3376` (`0x00000d30`) -> `4000` (`0x00000fa0`) | Active vertical line count |
| `rcv_desc` (`rcv_a` / `rcv_b`) | 6 | `0x03e19754`..`0x03e197b0` | `3396/3392/3376/3447` -> `+624` | 6 receiver descriptor halfwords |
| `timing_ntsc` (`[16, 17]`) | 8 | `0x03e2598c`..`0x03e259b4` | `24p (862,1740)->(731,2052)`, `25p (827,1740)->(701,2052)` | Lockstep `hv1` and `hv2` (`U32` pairs) |
| `timing_pal` (`[16, 17]`) | 8 | `0x03e25b54`..`0x03e25b7c` | `24p (862,1740)->(731,2052)`, `25p (827,1740)->(701,2052)` | Lockstep `hv1` and `hv2` (`U32` pairs) |
| `s_ele_guard` | 1 | `0x03907870` | `0x603f` (`str r7, [r7]`) -> `0xbf00` (`nop`) | Prevents deliberate null-deref reboot on `S-Ele` |
| `rt_t14_bss` (`[16, 17]`) | 10 | `0x04201a14`..`0x04201af0` | `(862/827, 1740), 3376` -> `(731/701, 2052), 4000` | Live `.bss` (zero in static file; populated at boot by `0x63CF0018`) |
| **Total** | **172** | — | — | Within `ram_patch_ctl` limits (`<= 512` sites, `< 64 KiB`) |

### Unicorn Verification (Offline)

1. `REGLIST_APPLY_FN` (`0x6379D618`, `mode_idx=16`) stages `0x40` to `0x645A1FBC` (`reg 0x0001`), `Y_START=30`, and `Y_SIZE=4020`.
2. `FE_SELECTOR_MAIN_FN` (`0x63771D78`) and `FE_SELECTOR_AUX_FN` (`0x63771DE4`) for variants `10` (`0x0A`) and `25` (`0x19`) return `(+0x002, +0x00A, +0x20E) == (4066, 4016, 6888)`.
3. `RT_T14_POPULATE_FN` (`0x63CF0018`) populates `(731, 2052)` / `v_active=4000` (mode 16) and `(701, 2052)` / `v_active=4000` (mode 17).
4. `S-Ele` guard (`0x63907870`) executes `NOP` (`0xBF00`) with `r7=0` without faulting.

## 2.1 Patch B v2: `3:2` `v_step` Scaling (`build_patch_b_v2_spec`, 176 Sites)

Patch B v1 (`172` sites) left `output_aspect = 1` (`16:9`) in `ExlHelper_CalcCrop` callers and `FE[6]`/`FE[9]` `+0x2F0`, keeping the `CamCore`/`CamPig` vertical resizer at `16:9` (`3376` active lines, `v_step = 25607`) and wrapping the extra `624` lines (`4000 - 3376`) into the bottom ~10%. Patch B v2 adds 4 sites (`176` total) to switch `output_aspect` to `0` (`3:2`):

| Group | Sites | `dd8f8d0c` PA | Stock -> Patched | Notes |
|---|---:|---|---|---|
| `exl_calc_crop_aspect` (`0x6376F30C`) | 1 | `0x0376f4f2` | `0x2101` (`0121`) -> `0x2100` (`0021`) | `movs r1, #1` (16:9) -> `movs r1, #0` (3:2) |
| `exl_calc_crop_aspect` (`0x63CE279A`) | 1 | `0x03ce28ae` | `0x2101` (`0121`) -> `0x2100` (`0021`) | `movs r1, #1` (16:9) -> `movs r1, #0` (3:2) |
| `camcore_4k_output_aspect` (`fe_rec_0a+0x2F0`) | 1 | `0x03e15184` | `0x00000001` -> `0x00000000` | `fe_rec_0a` default `output_aspect` 16:9 -> 3:2 |
| `camcore_4k_output_aspect` (`fe_rec_19+0x2F0`) | 1 | `0x03e16144` | `0x00000001` -> `0x00000000` | `fe_rec_19` default `output_aspect` 16:9 -> 3:2 |
| **Total (v2)** | **176** | — | — | `172` v1 sites + `4` `3:2` `output_aspect` sites |

Unicorn verification on `dd8f8d0c` (`0x635C8518` `Q14StepPhase`):
- Stock 4K (`6000x3376 -> 3840x2160`): `v_step = 25607`, `v_phase = 4611`.
- Full-gate 4K (`6000x4000 -> 3840x2160`): `v_step = 30340`, `v_phase = 6978` (`30340 / 25607 = 1.184832 ~= 4000/3376 = 1.184834`).

## 2.2 Untouched Table & Cross-Body Audit (`dd8f8d0c` vs A7 III)

1. **`DMM` / `AIF` 4K buffer height & stride:** `AIF_out_memsize` (`0x637680F8`) computes extent dynamically from caller parameters; `3840x2160` tables (`ZIMA_AVC` `0x63DF19FC..0x63DF1ECC`, `rec_fmt_tbl` `0x63E11750/60`, `0x63E369F4..0x63E3C41C`) are output encoder tables that must remain `3840x2160`. Exhaustive scan of `0x63DF0000..0x63E40000` (and `0x63DF0000..EOF` for `u32 == 3376`) found zero unpatched `3376`/`3392`/`3396`/`3442`/`3445`/`3447` geometry constants outside `FE_REC_0A`/`FE_REC_19`, `SIZE_ROWS`, and `RCV_DESC`.
2. **`CamPig` / `RSZ` / `CamCore` tables:** `0x63771C78` (`drive_key = 0x1F/0x89`) returns `fe_rec_0a` (`0x63E14E94`) and `fe_rec_19` (`0x63E15E54`), whose `+0x2F0` `output_aspect` and `ExlHelper_CalcCrop` callers (`0x6376F4F2`, `0x63CE28AE`) were the missing `16:9 -> 3:2` gates in Patch B v1.
3. **`FE` fields outside the 66x2 set:** Confirmed `E0727` on `dd8f8d0c` — all vertical end/line counts are inside the 66-offset set; band starts (`+0x006=50`, `+0x00E=58`, `+0x19C/+0x1A4/+0x1AC/+0x1B4/+0x1C8=50`) must stay stock; `+0x258=4752`, `+0x268=4094`, `+0x2CE=1668` are non-height fields; `+0x052..+0x0D2` (`2388..2376`) and `+0x0D6/+0x0DE` (`396`) belong to the half-scale path.
4. **`IMX284` 2-channel 4K readout:** `REGLIST_APPLY_FN` (`0x6379D618`) checks `[r0, #0x254]` (`ntpal_flag`) for `REGLIST_2` (`0x64200EB4`, GOT `0x3268`), which is all-zero in `.bss` (`0` rows) with no writer in `.text`. No secondary reglist or vertical register exists outside `REGLIST_1` (`0x6454C484`) col 11 `reg 0x0001` and rows `10..13`.
5. **`ArcaneLantern/a7iii-open-gate-test` comparison:** A7 III (`IMX410`, FW `4.04`) had 3 OB/extra reglist bytes (absent on `IMX284`), 65 FE vertical offsets (vs 66 on `ILCE-6400`), and `h1 != h2` timing (vs `h1 == h2` on `ILCE-6400`).

## 3. Patch A: Anamorphic 3:2 in `1920x1080` (`Mode 10`)

Targets HD movie recording using `IMX284` Mode 10 (`drive_key = 0x44`, `buf_sel = 0x44`, `1996x1332` full-gate 3:2 readout with `reg 0x0001 = 0x40`) squeezed/mapped into the stock `1920x1080` H.264 encoder canvas (`PAR = 27:32`, `DAR = 3:2`, no `libmpr.so` changes).

| Group | Sites | `dd8f8d0c` PA | Stock -> Patched | Notes |
|---|---:|---|---|---|
| `hd_drive_key_mode10` (`24p` A/B/fallback) | 3 | `0x03909e1c`, `0x03909e30`, `0x03909e74` | `0x2007` (`0720`) -> `0x2044` (`4420`) | `GetInfo_MainLsi` 24p HD `drive_key` -> Mode 10 (`0x44`) |
| `hd_drive_key_mode10` (`25p` A/B/C) | 3 | `0x03909f10`, `0x03909f24`, `0x03909fa6` | `0x2005` (`0520`) -> `0x2044` (`4420`) | `GetInfo_MainLsi` 25p HD `drive_key` -> Mode 10 (`0x44`) |
| `hd_drive_key_mode10` (`30p/60p` A/B/fallback) | 3 | `0x03d4da98`, `0x03d4daac`, `0x03d4dac8` | `0x2005` (`0520`) -> `0x2044` (`4420`) | `GetInfo_MainLsi` 30p/60p HD `drive_key` -> Mode 10 (`0x44`) |
| `exl_calc_crop_aspect` (`0x6376F30C`) | 1 | `0x0376f4f2` | `0x2101` (`0121`) -> `0x2100` (`0021`) | `movs r1, #1` (16:9) -> `movs r1, #0` (3:2) |
| `exl_calc_crop_aspect` (`0x63CE279A`) | 1 | `0x03ce28ae` | `0x2101` (`0121`) -> `0x2100` (`0021`) | `movs r1, #1` (16:9) -> `movs r1, #0` (3:2) |
| `camcore_mode10_uncrop` (`+0x3C`, `+0x50`) | 2 | `0x03e14450`, `0x03e14464` | `1600x1188` -> `(2008,1336,0,0,2008,1336,4,2,1996,1332)` | Uncrop `CamCore` `0x44` blocks (20 B each) |
| `camcore_mode10_uncrop` (`+0x6C`, `+0x80`, `+0x94`) | 3 | `0x03e14480`, `0x03e14494`, `0x03e144a8` | `1600x1188` -> `(2024,1336,8,0,2008,1336,12,2,1996,1332)` | Uncrop `CamCore` `0x44` + `raw_cut` blocks (20 B each) |
| `camcore_mode10_uncrop` (`+0xD0..+0xDC`) | 1 | `0x03e144e4` | `4006a404900129010000000090012901` -> `(1996,1332,499,333,0,0,499,333)` | Uncrop `CamCore` `0x44` summary (16 B) |
| `camcore_mode10_uncrop` (`max_in`) | 1 | `0x03e146a4` | `0x063704ab` `(1195, 1591)` -> `0x07bf053b` `(1339, 1983)` | `CamCore` `0x44` `+0x108+0x164+0x24` |
| `camcore_mode10_uncrop` (`output_aspect`) | 1 | `0x03e14704` | `0x00000001` (16:9) -> `0x00000000` (3:2) | `CamCore` `0x44` `+0x108+0x1E8` |
| `camcore_mode10_uncrop_tail` (`+0x208..+0x2BA`) | 10 | `0x03e1461c`..`0x03e146ce` | `1616/1188..1196` -> `2008/1332..1340` | Lift downstream `CamCore` `0x44` vertical/width tail clamps |
| `mode10_24p_timing_ntsc` (`[10]`) | 2 | `0x03e25900`, `0x03e2590c` | `1820` (`0x071c`) -> `2275` (`0x08e3`) | Lockstep `v1`/`v2` for 24p (`29.97p -> 23.976p`) |
| `mode10_24p_rt_t14_bss` (`[10]`) | 2 | `0x04201748`, `0x042017a8` | `1820` (`0x071c`) -> `2275` (`0x08e3`) | Live `.bss rt_t14[10]` `v1`/`v2` |
| `s_ele_guard` | 1 | `0x03907870` | `0x603f` (`str r7, [r7]`) -> `0xbf00` (`nop`) | Prevents deliberate null-deref reboot on `S-Ele` |
| `imx284_reglist_col12` (`Y_START`/`Y_SIZE`) | 3 | `0x0454c55c`, `0x0454c584`, `0x0454c598` | `106 / 1132` -> `30 / 1348` | Col 12 rows 10, 12, 13 (`0x006A/0x046C` -> `0x001E/0x0544`) |
| **Total** | **37** | — | — | Within `ram_patch_ctl` limits (`<= 512` sites, `< 64 KiB`) |

### Unicorn Verification (Offline)

1. `CamCore` `drive_key=0x44` lookup (`0x63771C78`) returns `0x63E14414` with all uncropped `1996x1332` blocks, `max_in=(1339, 1983)`, and `output_aspect=0`.
2. Patched `GetInfo_MainLsi` Thumb instructions (`0x63909E1C`, `0x63909F10`, `0x63909F24`, `0x63909FA6`, `0x63D4DA98`) set `r0 = 0x44`; patched `ExlHelper_CalcCrop` caller instructions (`0x6376F4F2`, `0x63CE28AE`) set `r1 = 0`.
3. `ExlHelper_CalcCrop` (`0x63CE2232` in `dd8f8d0c`) produces distinct crop output for `output_aspect = 0` (`3:2`) vs `1` (`16:9`).

## 4. Safe Live Verification Checklist (`ro_page`, Read-Only)

When explicitly authorized by the user for a supervised live camera run (`tools/native_camera/ro_page.c` via `tools/devmem_policy.py`):

1. **Pre-flight (`ram_patch_ctl check <spec>`):** Confirm `STATE=STOCK` across all sites and valid `ORIL` identity (`0x035c6000 0x644f1000 0x000d0798`).
2. **Baseline `ro_page` read (single 4 KiB page per call, max 256 B):**
   - `PA 0x04200B64..0x04200B70` (16 bytes):
     - `+0x00` (`0x04200B64`): `u32` active `drive_key` (`0x0000001F` for 4K24p, `0x00000089` for 4K25p, `0x00000044` for Mode 10)
     - `+0x04` (`0x04200B68`): `u32` previous `drive_key`
     - `+0x08` (`0x04200B6C`): `u32` pending/next `drive_key`
     - `+0x0C` (`0x04200B70`): `u8` active `mode_idx` (`16` = 4K24p, `17` = 4K25p, `10` = Mode 10)
   - `PA 0x044B02B9` (1 byte): `Lost CAMOUT_V` latch (must be `0x00` before and after).
3. **Apply & observe (`ram_patch_ctl apply <spec>`):**
   - Re-read `PA 0x04200B64..0x04200B70` to confirm expected `drive_key` / `mode_idx` is active during Movie/REC.
   - Re-read `PA 0x044B02B9` to confirm `Lost CAMOUT_V` latch remains `0x00` (if `0x01`, stop immediately and restore).
4. **Restore & cleanup (`ram_patch_ctl restore <spec>`):**
   - Confirm `STATE=STOCK` and `ram_patch_ctl check` passes.
   - Remove `/tmp_bt/ro_page` and temporary `.spec` files, then verify `/proc/uptime` is monotonic and `ping` succeeds.

## 5. Offline QEMU Dual-Stripe 4K 24p Verification (`Patch B v2`)

- **Target QEMU image:** `ILCE-6400 2.00 av-cam.bin` (`SHA-256: 90d515cf...`, `ORIL PA 0x035C6000`).
- **Packaged E0786 WBI baseline (`1080p60`):** `tools.research.qemu_wbi_media_flows.run_movie_flow` records closed `1920x1080` `PRIVATE/M4ROOT/CLIP/C0001.MP4` (`12,586,585 B`, `frames: 90`, `size_follows_bitrate: true`).
- **Dual-stripe 4K 24p (`Mode 16`) TCG MMIO trace (`stage2_patchb2_fulltrace/tcg-trace.jsonl`):**
  - `analyze_mmio_trace` (`expected_v_step_min=6500`, `expected_v_step_max=7200`) **PASS** (`885` CamPig/CamCore events, `126` resizer step writes).
  - **Stock 4K 24p:** `0xF3011204`/`0xF3111204 = 0x0D400C18` (`3392x3096`), `0xF301120C`/`0xF311120C = 0x095407E0` (`2388x2016`), `0xF3011210`/`0xF3111210 = 0x16BA1889` (`v_step_q12 = 5818`, `h_step_q12 = 6281`).
  - **Patch B v2 (`patch_b_v2_90d515cf.spec`):** BOTH left (`0xF3011204..10`) and right (`0xF3111204..10`) stripes are automatically computed by the firmware FPU resizer builder (`0x6375f1c0` / `0x6375f334..0x6375f3e4`) as `in_h = 4016` (`0x0FB0`), `crop_h = 4016`, `out_h = 2388` (`0x0954`), `v_step_q12 = 6888` (`0x1AE8`, `1.1839x` stock `5818`), `h_step_q12 = 6281` (`0x1889`).
  - `FE` `0xFC0A1120 = 0x02DA1007` (`4104` total vertical lines), zero `Lost CAMOUT_V`, zero vertical geometry/wrap-around mismatch, LiveView active (`recording_nonblack = 302902`, `stopped_nonblack = 304123`, zero crash or blackout).
- **Fail-closed camera translation (`90d515cf` -> `dd8f8d0c`):** `tools.research.qemu_opengate_runner translate-spec` matched `176/176` sites (`0` unmatched: `data-bracketed: 173`, `function-aligned: 1`, `function-exact: 2`) with 100% stock-byte verification against `artifacts/hardware/av-cam-camera-original.bin`.
- **Recorded QEMU hardware-model boundary:** In QEMU, both Stock 4K 24p and Patch B v2 complete `ImolaCreateCh(3840, 2160)`, `VIDEO_ENC_INITIALIZE_COMP`, `AUDIO_ENC_ACTIVATE`, `RC0`+`RC1` frame #1 (`0x1a000000` + `0x1a0007c0`), and `ENC_START -> ENC_WAIT_ENCODE -> [TIMING] state yc pin waiting.`, and cleanly `ENC_CLOSE` on stop; the dual-stripe 4K -> `SPICA`/`CCNR` (`0xF3810000`/`0xF3850000`) `YC_PIN` handoff in QEMU remains an open QEMU-only boundary (not a Patch B v2 defect).

## 6. Attribution & Separation of Work

- **Upstream work by ArcaneLantern:** The squeezed 3:2 Open Gate RAM technique — shifting the sensor `reglist` Y-window (`Y_START` / `Y_SIZE`), scaling vertical FE record fields into `3840x2160`, lockstep `(h, v)` timing scaling, and identifying the `S-Ele Refresh` root cause — originates from [`ArcaneLantern/a7iii-open-gate-test`](https://github.com/ArcaneLantern/a7iii-open-gate-test) (pinned commit `1644dac1c30a037f76064b410a96712edda7ed1b`, `og_m3_v2` / `m3og_v3`). See also [docs/RELATED_REPOSITORIES.md](../RELATED_REPOSITORIES.md).
- **Independent `ILCE-6400` (`CXD90045` / `IMX284`) research in this repository:** All `dd8f8d0c` and `90d515cf` mappings, `reg 0x0001 = 0x41 -> 0x40` full-gate unlock, the 66th FE vertical offset (`+0x0FA`), symmetric `h1 == h2` timing, the `S-Ele` NOP crash guard (`0x63907870`), `ExlHelper_CalcCrop` / `CamPig` `v_step` Q12/Q14 root-cause analysis and Patch B v2 (`+4` `output_aspect = 0` sites), `Mode 10` (`0x44`) HD 3:2 (`Patch A v4`), deterministic `ram_patch_ctl` spec generation (`src/a6400/avcam/og_patch_specs.py`), and dual-stripe QEMU verification (`tools/research/qemu_opengate_runner.py`) are original work developed and verified in this repository.
