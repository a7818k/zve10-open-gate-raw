# E0813 — `ILCE-6400` `camera_lab` Autonomous Verification, `1A_m10_only` Liveview Tear/Drop, and Offline `libmpr.so` `tkhd` Box Serializer (`0x836FA4`)

- **ID:** E0813
- **Date:** 2026-12-01
- **Scope:**
  1. Physical `ILCE-6400` (`2.00` captured `av-cam.bin` `dd8f8d0c...`, `libmpr.so` `bb31351c...`) RAM-only `/tmp_bt` verification of the `camera_lab` kit (`sd_clip_read_arm`, `ram_patch_ctl_arm`, `ptp_cli.py`, `camera_lab.py`) over USB `PC Remote` + Wi-Fi `tcp_debugd` (`192.168.100.17:4640`).
  2. Read-only `ram_patch_ctl check` of five `dd8f8d0c` `.spec` sets (`5`, `7`, `8`, `45`, `19` sites) and `1A_m10_only` A/B test.
  3. Offline Capstone disassembly and cross-build translation of all 7 `'tkhd'` (`0x746b6864`) literal writers in `libmpr.so` (`40a86215...` -> `bb31351c...`).

## 1. Inputs and Tool Identities

| Item | Size (B) | SHA-256 |
| --- | ---: | --- |
| `artifacts/tests/camera-lab-build-1/sd_clip_read_arm` | 6,424 | `2b84f80dab57d94e6e4fc5cf635cb581115defdda70a874ec9ccfa417154d1a7` |
| `artifacts/tests/camera-lab-build-1/ram_patch_ctl_arm` | 5,496 | `13d44f722aff428376c03cc9983bf22d38b67b0e747969b2deef2aab8e9a6c69` |
| `firmware/.../lib/libmpr.so` (updater) | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `artifacts/dumps/a6400-live-lib/libmpr.so` (captured) | 12,665,872 | `bb31351cbd546d88e8ff9bef006db75bd1dabfe3d2f67f359f04155cff9ab8af` |

## 2. Physical `camera_lab` Verification & `1A_m10_only` Observations (PHYSICAL)

1. **`deploy` + `health` + `snap` + `rec --pull probe` (stock):**
   - `sd_clip_read` and `ram_patch_ctl` deployed to `/tmp_bt` with matching SHA-256 readbacks.
   - `health` (`uptime 1857.34 s`, `wlan0_rx_packets=4849`): `sd_clip_read list` enumerated `148` files in `PRIVATE/M4ROOT/CLIP` on `/dev/mmca1` (`O_RDONLY`, no mount/MSC); PTP reported `movie_rec_enabled: true`.
   - `snap` captured `artifacts/tests/lab-smoke-1/liveview.jpg` (`1024x576`, `101,408 B`).
   - `rec --seconds 2 --pull probe` triggered `0xD2C8` (`MovieRec`), recorded `C0075.MP4` (`8,392,334 B`, cluster `144482`), and pulled `1,048,576 B` (`head` + `tail` with `ftyp`/`moov`/`tkhd`/`avc1`) plus `C0075M01.XML` (`AVC_1920_1080_HP@L41`, `23.98p`). Post-test `uptime 2162.92 s` (monotonic).
2. **Read-only `ram_patch_ctl check` on 5 `dd8f8d0c` specs (`uptime 2619.68 s`):**
   - `og_hd_m10_only.spec` (`5` sites), `og_hd_m10_exl.spec` (`7` sites), `og_hd_bufsel.spec` (`8` sites), `og_hd_zima_1620.spec` (`45` sites), and `hd_comp0.spec` (`19` sites) all returned `STATE=STOCK`.
3. **`1A_m10_only` A/B run (`og_hd_m10_only.spec` — Mode 10 `0x44` on HD/25p/30p + `PA_T10_NTSC` `1820->2275`, without `ExlHelper`):**
   - `A_stock`: captured `liveview.jpg` (`152,302 B`, `mean_rgb=23.14`) and full `C0079.MP4` (`4,197,995 B`, `ffprobe`: `h264 High 1920x1080 yuvj420p 24000/1001`).
   - `B_patched`: `ram_patch_ctl apply` succeeded; `B_patched/liveview.jpg` (`108,503 B`, `mean_rgb=11.71`, `MAE=16.58` vs A) showed the top ~35% solid black with a 1-pixel green horizontal tear and the bottom ~65% at stock 16:9 framing.
   - `b_rec` failed inside `ptp_cli rec` (`_ctypes.COMError`: `Shutdown was already called on this object`) immediately after `SDIOConnect(1,2,3)`. Both TCP `192.168.100.17:4640` and USB WPD (`0` devices) became unreachable, indicating the camera rebooted or powered off. All further live camera tests were halted.
   - `camera_lab.py` was updated to wrap `B_patched` in `try/finally` so `restore` is always attempted on failure.

## 3. Offline `libmpr.so` Live `tkhd` Box Builder & Serializer (OFFLINE)

Disassembly of all 7 `'tkhd'` (`0x746b6864`) literal sites in updater `libmpr.so` (`40a86215...`) and cross-translation to captured `libmpr.so` (`bb31351c...`) resolves the `E0803` open question:

| Updater offset | Captured offset | Delta | Role |
| --- | --- | --- | --- |
| `+0x7F4FF4` | `+0x7E5B74` | `-0xF480` | `0x7Fxxxx..0x83xxxx` box parser/dispatcher (calls `+0x82F258` and `+0x82F410`; observed active in `E0803`) |
| `+0x82F258` | `+0x81FDD8` | `-0xF480` | Box fourcc selector (`'tkhd'` / `'MTHD'`; observed active in `E0803`) |
| `+0x837238` | `+0x827DB8` | `-0xF480` | **`tkhd` box builder** (`0x54`/`0x60` B, `'tkhd'` header via `+0x818FF2`, payload via `+0x836FA4`; callers `0x7F9736`, `0x8306E0`) |
| **`+0x836FA4`** | **`+0x827B24`** | **`-0xF480`** | **`tkhd` payload serializer:** reads `0x60` B from `[r5+8]` into `[r7]`, writes big-endian `[r7+0x54]` (`[r5+0x5C]`, 16.16 width) to `[r0+0x24]` and `[r7+0x58]` (`[r5+0x60]`, 16.16 height) to `[r0+0x28]`. Unique 16 B PIC prologue `2de9f04fb7b004af4ff000084ff00009`. |

## 4. Limits and Next Boundary

- Physical Phase 1B (`og_hd_m10_exl.spec`) and Phase 2 (`og_hd_bufsel.spec`, `og_hd_zima_1620.spec`, `hd_comp0.spec` combo) remain unexecuted pending a manual camera power-cycle.
- Next offline step: verify `+0x836FA4` (`0x827B24`) in `qemu-a6400` / Unicorn during XAVC S clip close and trace its callers (`0x7F9736`, `0x8306E0`) to locate where `[r5+0x5C]`/`[r5+0x60]` are populated.
