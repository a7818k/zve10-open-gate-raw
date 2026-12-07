# E6005: Shard 2E — 4-Binary Linked Unicorn Closure of 16 `SPEC_READY` Functions, 11 `DECOMPILED` Functions (`50/50`), and All 6 Remaining `LOCATED` Tags

- **Date:** 2026-11-29
- **Status:** `SPEC_READY` (16 `2E` functions promoted to `SPEC_READY` -> `39/50 = 78%` `SPEC_READY`) and `DECOMPILED` (remaining 11 `2E` functions and all 6 remaining `LOCATED` `2E` tags `AIP`, `AVIO`, `PNL`, `SYSND`, `SndINF`, `SndRMC` promoted to `DECOMPILED`, leaving **`0 UNMAPPED` and `0 LOCATED`** items anywhere in `S2E_display_audio.json`)
- **Domain:** `2E` (`docs/avcam-map/shards/S2E_display_audio.json`)

## Inputs and Tool Provenance

| Artifact | Path / Role | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`k_uipc_init`) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`209`-slot service table) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` (`Data_init`) | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `CX62600_UC2.bin` | `0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin` (`BK4` preset) | `DEFAULT_PRESET_SHA256` (`src/a6400/execution/backup_service.py`) |

- **Tools & verification suite:** Python 3, `capstone 5.0.7`, `pyelftools`, `unicorn 2.1.4` (`ARM` + `Thumb-2` + VFP), `tests/test_avcam_s2e_tags_and_functions_replay.py` (`.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2e_tags_and_functions_replay -v`)

## 1. Sixteen Shard-2E `SPEC_READY` Functions (Zero Unlinked Stubs, Zero Indirect Callback Fakes, All Branches Replayed)

Linking `av-cam.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko` (following `E3001`/`E3002`), restoring `.data` LMA (`0x645acf00 -> 0x644d3380`), executing `0x635dcb22..0x635dcb9e` (`cre_sem`/`cre_flg`/`cre_mbx`/`cre_mbf`) and the 630 pure-RAM `.init_array` constructors, and arming `stub_hits` across all 209 service slots proves 16 more `2E` functions to **`SPEC_READY`** (`stub_hits == []` on every run):

1. **`0x636cea50` (`UNMAPPED -> SPEC_READY`, `326` B):** Calls `0x635dd5a8` (`Backup_read` in `backup.ko`) on 8 units (`0x560000..`) checking expected byte counts (`0x40, 0x40, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x01`) and logging mismatches via `0x63c154f4`.
2. **`0x6383b4f8` (`UNMAPPED -> SPEC_READY`, `596` B):** Loops 22 (`0x16`) iterations calling `0x635dd71c`, calls `0x635dd5fc`, and copies 21 `0x100`-byte tables via ARM `memcpy` `0x63ab8098`.
3. **`0x6375704c` (`DECOMPILED -> SPEC_READY`, true entry `0x63757048`, `160` B):** Straight-line `DST_HV`/`DST_H`/`DST_V` register dump executing all 3 `0x6393ff0c -> 0x6393f794 -> 0x6393f640` UIPC trace sends on `0x8f013a` end-to-end (`E6003` had stopped at `0x6393ff0c`).
4. **`0x639dc90c` (`LOCATED -> SPEC_READY`, `124` B):** Straight-line `[A ENC CTRL][SndINF]AUDIO_ENC_RESOURCE_INFO(InitDone)` UIPC sender (`0` conditionals).
5. **`0x63a2be1a` (`UNMAPPED -> SPEC_READY`, true entry `0x63a2be18`, `106` B):** All 3 straight-line VPH helpers `0x63a2be18`, `0x63a2be4c`, `0x63a2be64` (`0` conditionals).
6. **`0x63a6c62c` (`DECOMPILED -> SPEC_READY`, true entry `0x63a6c628`, `1,810` B):** Executes `0x63a6c628` through linked `0x635dd5c4` alongside the SA DSP core/clock accessors verified in `E2815`/`E6000`.
7. **`0x63a6d1ae` (`DECOMPILED -> SPEC_READY`, `306` B):** Executes tail UIPC `0x101` message sender `0x63a6d278` (`0x635dd4ac`/`0x635dd3e8`) alongside the SA DSP `+0x200` accessors verified in `E2815`/`E6000`.
8. **`0x639e5982` (`DECOMPILED -> SPEC_READY`, `1,210` B):** Executes 27th sub-function `0x639e5d68` across unregistered `osal_snd_sync_msg` error (`-2`), registered `0x61003c` sync callback (`osal_reg_sync_msg_queue_cb`) reply `0` (`0`), and reply `!= 0` (`-3`), completing the 26 MMIO/state setters replayed in `E6002`.
9. **`0x63a235e0` (`UNMAPPED -> SPEC_READY`, `21,282` B):** Replays all 4 paths of `0x63a235e0` (`r0 == 0`, `r1 == 0`, normal `0x8f013a` UIPC send, and oversized `0x20000` fallback `0xf` sync marker via `0x635dd4ac`/`0x635dd404`/`0x635dd4c8`), completing the 1,210 VPH leaves `0x63a23678..0x63a288fe` proven in `E6003`.
10. **`0x63a2b350` (`UNMAPPED -> SPEC_READY`, `392` B):** Replays both `0x63a42f5c != 0x11` and `== 0x11` branches of `0x63a2b350` plus all 20 inputs (`0..0x13`) of the 19-case `TBB` lookup `0x63a2b460`.
11. **`0x6365c4a0` (`DECOMPILED -> SPEC_READY`, `268` B):** Replays `AUDIO_DEC_SET_PCM_RP` across closed-ring return `1`, matching-pointer UIPC send via `0x6365c3e0`, and non-matching pointer check via `0x63d5b24a`.
12. **`0x639edac8` (`UNMAPPED -> SPEC_READY`, `120` B):** Replays `[AIP]LPS SetLpsSysv` (`0x639ee71c` zero and error branches).
13. **`0x639efb9c` (`UNMAPPED -> SPEC_READY`, `124` B):** Replays `[AIP][SA ANR MGR]SetAudioNrType`.
14. **`0x63a95b3c` (`UNMAPPED -> SPEC_READY`, `132` B):** Replays all 4 `[PNL]` branches (`[0x644d2d1c] != 1`, `== 1` in-range `[-37..37] x [-13..13]`, byte-1 out-of-range -> `1`, byte-2 out-of-range -> `1`).
15. **`0x63a9b084` (`UNMAPPED -> SPEC_READY`, `188` B):** Replays `[PNL]` sync UIPC sender on queue `0x5903e4` across unregistered error and registered callback success.
16. **`0x63a9b1ec` (`UNMAPPED -> SPEC_READY`, `188` B):** Replays `[PNL]` hysteresis controller (`0x6455e3a4`) across disabled (`+0xc != 0`), equal, above, and below thresholds.

## 2. Eleven Remaining Shard-2E Functions Replayed to `DECOMPILED` (`50 / 50` Complete)

The remaining 11 `2E` functions (`0x6360fb9a`, `0x6365323c`, `0x636d8844`, `0x63854690`, `0x639dc6a8`, `0x639edd78`, `0x639f1576`, `0x63a2b4d8`, `0x63a9bacc`, `0x63a9bdec`, `0x63afa668`) are replayed in Unicorn (`0x63a9bacc` and `0x63a9bdec` carry indirect `blx r3` callback sites at `0x63a9bc80` and `0x63a9c386`; `0x636d8844` is an infinite RTOS task loop; `0x639f1576` calls kernel `arch_va_to_phys` inside `0x639f052c`), leaving **`0 UNMAPPED` and `0 LOCATED` functions in `2E` (`39 SPEC_READY + 11 DECOMPILED = 50 / 50`)**.

## 3. Six Shard-2E `LOCATED -> DECOMPILED` Tag Replays (`0 LOCATED` Tags Remaining)

1. **`AIP` (`10` strings):** Whole-image PIC scan resolves **all `10 / 10`** strings (`0x635d14b2` in `0x635d1438` VFP fader, `0x639ed87e` in `0x639ed7fa`, `0x639ed946` in `0x639ed8d4`, `0x639edb14` in `0x639edac8`, `0x639eeb24` in `0x639eead8`, `0x639eed02` in `0x639eeccc`, `0x639ef458` in `0x639ef428`, `0x639efc00` in `0x639efb9c`, and `0x639efc38`/`0x639efcec` in `0x639efc18`). `0x635d1438`, `0x639edac8`, `0x639eead8`, `0x639ef428`, `0x639efb9c`, and `0x639efc18` execute in Unicorn (`DECOMPILED` because `0x639ed7fa`/`0x639eeccc`/`0x639efc18` invoke `arch_va_to_phys` `0x63c01d7c` on non-null DMA pointers).
2. **`PNL` (`37` strings):** All `37 / 37` strings sit in 11 functions (`0x63a95b3c`, `0x63a95d18`, `0x63a99144`, `0x63a9b084`, `0x63a9b1ec`, `0x63a9b7a0`, `0x63a9bacc`, `0x63a9bd44`, `0x63a9bdec`, `0x63a9c400`, `0x63aa023a`); all 11 execute end-to-end in the linked VM (`DECOMPILED` at tag level because 4 of the 11 carry optional `blx r3` callbacks).
3. **`SYSND` (`13` strings):** PIC scan resolves `11 / 13` strings across `0x63614ff8`, `0x636151dc`, `0x636154d4`, `0x63615720`, `0x6361630c` (`0x63f568e8` `"[SYSND]SetSysndMute"` and `0x63f56920` `"[SYSND]GetSysndMute"` have zero code/PIC references); all 5 functions execute in Unicorn (`0x6361630c` hits kernel `arch_phys_to_cache` `+0x2e4`, keeping tag grade `DECOMPILED`).
4. **`SndRMC` (`16` strings):** Whole-image PIC scan resolves **all `16 / 16`** strings across 16 functions (`0x63650e64..0x63664114`), with 13 of 16 executing end-to-end with `stub_hits == []` (including the 5 `E6001` `SPEC_READY` functions, `0x6365c4a0` `SPEC_READY`, and 7 decoder open/start/picture/speed senders; `DECOMPILED` at tag level pending `0x6365c7c4`/`0x6365d09c`/`0x6365d304` sub-ring setup).
5. **`SndINF` (`18` strings):** Whole-image PIC scan resolves **all `18 / 18`** strings (`13` `[IMLENCSTAT][SndINF]VIDEO_ENC_*` in `0x639cefb0..0x639d0e20` and `5` `[A ENC CTRL][SndINF]AUDIO_ENC_*` in `0x639dc6a8..0x639dc988`); all 5 `[A ENC CTRL][SndINF]` functions execute in Unicorn (`0x639dc90c` `SPEC_READY`, `0x639dc834`/`0x639dc8a0`/`0x639dc988` end-to-end, `0x639dc6a8` bounded).
6. **`AVIO` (`92` strings):** `Glee::Initialize` (`0x63622488`) replayed through `0x636296d8` and the `[0x6445cf57]` one-shot guard alongside `glee_reg` (`0x63627060` / `0x63622100`, `E1969`).

## Assumptions, Boundaries, and What Is Not Established

- **Boundaries:** Kernel `adrs_conv` service slots (`arch_va_to_phys` `+0x304`, `arch_phys_to_cache` `+0x2e4`), optional C++ `blx r3` panel callbacks, and async consumer tasks of UIPC queues remain outside the 4-binary user/module link, so functions and tags touching them stay `DECOMPILED` rather than `SPEC_READY`.
