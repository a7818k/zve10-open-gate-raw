# E0814 — `ILCE-6400` Long-Term Open Gate Campaign: Zero-Reboot Complete Spec Verification, Unicorn Proof of `tkhd` Serializer (`0x836FA4`/`0x827B24`), and `dd8f8d0c` 4K Descriptor Map

- **ID:** E0814
- **Date:** 2026-12-01
- **Scope:**
  1. Physical `ILCE-6400` (`2.00` captured `av-cam.bin` `dd8f8d0c...`, `libmpr.so` `bb31351c...`) RAM-only `/tmp_bt` verification of complete `S-Ele`-guarded specs (`og_hd_m10_full.spec`, `og_hd_bufsel_full.spec`, `og_hd_zima_1620_full.spec`, `hd_comp0.spec`, `og_4k_bufsel.spec`) over USB `PC Remote` + Wi-Fi `tcp_debugd` (`192.168.100.17:4640`).
  2. Offline Unicorn execution of `libmpr.so` `tkhd` payload serializer (`+0x836FA4` updater / `+0x827B24` captured).
  3. Cross-build mapping of `E0753` 4K `0xAC`/`0x34`/`0xA0`/`0x1A4` output descriptors (`dd8f8d0c` <-> `90d515cf`).

## 1. Physical Observations (ZERO REBOOTS)

- **Monotonic uptime across entire session:** `1045.08` -> `1065.64` -> `1161.01` -> `1280.45` -> `1369.33 s` (`PONG` OK, `STATE=STOCK` verified after cleanup).
- **Live `.spec` preflight (`ram_patch_ctl check`):**
  - `PA_RT_T14_M10` (`0x04201748`, `0x042017A8` = `0x71C` / `1820`) and `S-Ele` (`0x03907870` = `0x603F`) confirmed `STATE=STOCK` live.
  - `og_hd_m10_full.spec` (`10` sites), `og_hd_bufsel_full.spec` (`11` sites), `og_hd_zima_1620_full.spec` (`48` sites), `hd_comp0.spec` (`19` sites), and `og_4k_bufsel.spec` (`4` sites) all passed `STATE=STOCK`.
- **`C2_m10_full` (`og_hd_m10_full.spec`):** Camera was in XAVC S 4K 24p (`C0080.MP4`, `8,392,299 B`, `AVC_3840_2160_HP@L51`). With `PA_RT_T14_M10` + `ExlHelper` + `S-Ele` guard, `B_patched/liveview.jpg` (`1024x576`) was clean with no tear and no crash; `C0081.MP4` (`452,997,609 B`, `876` frames) was written on SD; `try/finally` restored `STATE=STOCK`.
- **`C3_4k_bufsel` (`og_4k_bufsel.spec`):** `A_stock` `wait_new_clip` timed out without creating `C0082.MP4` (camera remained responsive, `uptime 1369.33 s`, `movie_rec_enabled: true`), so `B_patched` was not entered.

## 2. Offline Unicorn Proof of `tkhd` Payload Serializer (`+0x836FA4` / `+0x827B24`)

`artifacts/tests/opengate-longterm-20261201/verify_tkhd_836fa4.py` maps `libmpr.so` (`40a86215...` and `bb31351c...`), stubs the four I/O helpers (`+0x818F04`, `+0x80014E`, `+0x800186`, `+0x818F1A` / `-0xF480` in captured), and executes `+0x836FA4` / `+0x827B24` with a synthetic version-0 `tkhd` descriptor:

| Build | Entry | Input (w × h) | Return | Emitted len | Tail 8 B (big-endian) | Match |
| --- | --- | --- | ---: | ---: | --- | --- |
| Updater (`40a86215...`) | `+0x836FA4` | `1620 × 1080` | `0` | `84` (`0x54`) | `0654000004380000` | `True` |
| Updater (`40a86215...`) | `+0x836FA4` | `3240 × 2160` | `0` | `84` (`0x54`) | `0ca8000008700000` | `True` |
| Captured (`bb31351c...`) | `+0x827B24` | `1620 × 1080` | `0` | `84` (`0x54`) | `0654000004380000` | `True` |
| Captured (`bb31351c...`) | `+0x827B24` | `3240 × 2160` | `0` | `84` (`0x54`) | `0ca8000008700000` | `True` |

Cross-translated callers of `0x837238` (`0x827DB8`): `0x7F9580 -> 0x7EA100` (unique 16 B), `0x83069C -> 0x82121C`; companion `avc1` writer `0x83FAF4 -> 0x830674` (unique 16 B).

## 3. `dd8f8d0c` 4K Output Descriptor Map (`trackB_4k_descriptors.json`)

Cross-referenced `E0753` (`dd8f8d0c`, `PA = VA - 0x60000000`) to `90d515cf` via `docs/avcam-map/camera-build-xrefs.jsonl`:
- `desc_0xAC_copier`: `PA 0x03763D00` (`90d515cf`: `0x63754FE8`), table `PA 0x03E11D28` (`0x63DFF7A0`)
- `desc_0x34_copier`: `PA 0x03763D1C` (`90d515cf`: `0x63755004`), table `PA 0x03E11890` (`0x63DFF308`)
- `desc_0xA0_copier`: `PA 0x03763D44` (`90d515cf`: `0x6375502C`), table `PA 0x03E0E664` (`0x63DFC0DC`)
- `desc_0x1A4_copier`: `PA 0x03763D60` (`90d515cf`: `0x63755048`), table `PA 0x03E0F384` (`0x63DFCDFC`)
- `rec_fmt_tbl[0..1]`: `PA 0x03E11750`, `0x03E11760` (`90d515cf`: `0x63DFF1C8`, `0x63DFF1D8`)

## 4. Limits and Next Boundary

- `C3a/C3b/C4` HD 24p physical A/B tests require switching the camera dial/menu from `4K 24p` to `HD 24p` and confirming why `0xD2C8` did not trigger `C0082.MP4` in `C3_4k_bufsel` (e.g. SD card free space or `0xD2C8` hold timing).
- Offline next step: hook `+0x827B24` in `qemu-a6400` (`OpenGateA3` candidate) to verify live `1620x1080` / `3240x2160` `tkhd` emission during XAVC S clip close.
