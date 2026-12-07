# E4010 — `av-cam.bin` `S2A` `20 / 20` (`100%`) `SPEC_READY` Function Closure & `seq_brcEncode` / `seq_panoramaClippingDecode` / `PMV` Tags

- **Date:** 2026-11-30
- **Status:** `verified` (offline bounded original-code execution across 6 linked Sony firmware binaries + `DmmConfig.bin` + `CX62600_UC2.bin`)
- **Author / Slot:** Slot 2 (`S2A_mode_sequencer.json`)

## 1. Inputs & Identities

| Artifact | Size (B) | SHA-256 |
| --- | ---: | --- |
| `av-cam.bin` (`0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, ORIL base `0x635c6000`) | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `dmm.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko`) | `84,896` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `DmmConfig.bin` (`0800_appli/setting/DmmConfig.bin`) | `77,108` | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `utimer.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko`) | `20,156` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `osal_uipc.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko`) | `24,992` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko`) | `161,808` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko`) | `46,356` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `CX62600_UC2.bin` (`0800_appli/preset/CX62600_UC2.bin`) | `131,072` | `30e8a5e09fe70140ed85c510a5e9a374129b4d0f561a3b7be3e32c5f9b4d2e99` |

## 2. Method & Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s2a_brc_clipping_pmv_closure -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Technical Findings

### 3.1 `CdCtrl` Sub-DSP IPC Contract (`0x639f4eac`, `0x00640100`, `0x00000101`, `0x6403dbe0`)

Booting `CdCtrl_StartupInit` (`0x639f4eac`) in the 6-binary DMM-linked VM (`stub_hits == []`) initializes the 2-slot `CdCtrl` handle table at `0x6403eb00` (`slot0` = `0x80000001` on LIRO event flag `12`, `slot1` = `0x10000001` on LIRO event flag `8`) and the 6-slot-per-channel `0x120`-byte job table at `0x6403dbe0`:
- `CdCtrl_Open` (`0x638be850`) and `CdCtrl_Close` (`0x638be740`) send `0x14`-byte requests to UIPC queue `0x00640100` carrying `av-cam`'s own completion callbacks `0x638be7a1` (`set_flg(0xe, 0x1000)`) and `0x638be709` (`set_flg(0xe, 0x4000)`), then block on `liro.ko` `twai_flg(0xe, ...)`.
- `CdCtrlJpgEncFull_Exec` (`0x639faec8`, `jtype = 4`, `desc_pa` at `job+0x40`), `CdCtrlJpgDec_Exec` (`0x639fa2b0`, `jtype = 6`, `desc_pa` at `job+0x58`), and `CdCtrlJpgEnc_Exec` (`0x639fb56c`, `jtype = 7`, `desc_pa` at `job+0x70`) send `0x18`-byte IPC packets to sub-DSP queue `0x00000101` carrying `av-cam`'s own completion callbacks (`0x639fc0fd` / `0x639fa26d` / `0x639fb529`), translate DMM completion descriptors via `0x63d685ae` (`[desc_va+4]` = `1` OK / `0x80` buffer overflow -> `0x33`, `[desc_va+8]` = encoded bitstream bytes), and synthesize real JPEG `FF DB 00 84` DQT / `SOF0` / `DHT` / `SOS` headers (`0x24b` bytes) in DMM memory.

### 3.2 `seq_brcEncode` (`0x638bc6e8`) -> `SPEC_READY` (`20 / 20 = 100.00%` `S2A` Functions Closed)

Replaying `0x638bc6e8` (`868` B, `312` decoded instructions) across 12 end-to-end test cases in the 6-binary DMM-linked VM (`stub_hits == []`) executes **305 / 305 (100.00%)** algebraically feasible instructions:
- Covers geometry failure (`0x63d2aeec` -> line `0x71`), target capacity `<= 0x3e8` (`0x63d2a990` -> line `0x79`), scale `!= 1` downscaled dimension division (`0x635d9b28`), `q50` / `q10` / `q95` `dda_jpg_encode_size` errors (lines `0x9e`, `0xaa`, `0xba`), non-monotonic log-linear BRC slope `0x32` rejections (lines `0xb3`, `0xc3`), 3rd `dda_jpg_encode_size` failure inside `0x63d2a900` via `d7 == 0.0` (`95.0f > 50.0f` -> line `0xe1`), `mode = 0` (`-2.0f` step) and `mode = 2` (`-5.0f` initial step) 5-iteration retry exhaustion (`0xc`), `mode = 1` `0x33` overflow 4 KiB-aligned buffer growth (`0x638bb6f8` + `0x63d2afb0`) and second-overflow exhaustion, non-`0x33` encode error propagation, and converged BRC encode (`rc = 0`, `out_sz = 0x3200`).
- **Algebraic proof of the 7-instruction defensive guard (`0x638bc8a8..0x638bc8b4`):** `0x638b9ff4` (`31 / 31 = 100.00%` instructions executed directly) returns non-zero only when `r1 == 0` (`0x638ba054`), because `0x635cccf0` has sole return `movs r0, #0; bx lr` (`0x635ccd72`). Inside `0x638bc6e8`, `0x63d2a990` enforces unsigned `fp > 0x3e8`, so for every 32-bit `fp` in `0x3e9..0xffffffff`, `r1 = fp - (fp >> 4) >= 0x3aa != 0`.
- Promotes both tag `seq_brcEncode` (`DECOMPILED -> SPEC_READY`) and the 20th `S2A` function `0x638bc6e8` (`DECOMPILED -> SPEC_READY`), bringing **`S2A` `functions` to `20 / 20 = 100.00% SPEC_READY`**.

### 3.3 `seq_panoramaClippingDecode` (`0x638bd480`) -> `SPEC_READY` (`64 / 64` Instructions)

Feeding the Sony-generated JPEG header (`SOI FF D8` + `0x24b`-byte `CdCtrl` header + `EOI FF D9`) into `0x638bd480` executes **64 / 64 (100.00%)** instructions with `stub_hits == []`:
- All 4 zero-halfword gates (`+0x1c`, `+0x1e`, `+0x24`, `+0x26`) invoke real `seqClippingDecCallback` (`0x638bcb04`, storing `(dec_rec, 0)` at `0x6432e5d8` and setting `liro.ko` flag `0xe` bit `0x02000000`); geometry check `0x63d2aeec` rejects out-of-bounds crop; `dda_jpg_stream_anlyze` (`0x638bbb08` -> `0x639f9c98`) parses the JPEG markers; `dda_jpg_decode` (`0x638bbbe0` -> `0x639fa2b0`) covers both decode failure (`[seq_panoramaClippingDecode] cmp_decode Err`) and decode success (`seqClippingDecCallback(pa_y, 0)`).

### 3.4 `PMV` (`16` Strings Across 4 Functions) -> `SPEC_READY` (`535 / 535` Instructions)

Per-function PIC `ldr+add pc` resolution maps **16 / 16 (100.00%)** `[TRK]: [PMV]` strings across `0x6376975c` (`28 / 28` insns), `0x637697a4` (`23 / 23` insns), `0x637697e0` (`108 / 108` insns), and `0x63769904` (`376 / 376` insns) — **535 / 535 (100.00%)** instructions executed in the 6-binary DMM-linked VM (`stub_hits == []`) using real `PMV` C++ singletons `0x641e2ed8` / `0x641e2eec`, real `dmm.ko` unit `0x80024a67` at `PA = 0xfe3d0000` (including genuine `MEMORY ALLOC ERROR` on double-alloc), and genuine `osal_uipc.ko` `0x000b047e` slab exhaustion (`Message Alloc Error`, `Stop Message Alloc Error`, and `CB Message Alloc Error`).

## 4. Assumptions, Boundaries & What Is Not Established

- Sub-DSP JPEG hardware execution on IPC channel `0x00000101` is represented by writing completion status/byte-count into the active `CdCtrl` job slot's DMM descriptor and invoking `av-cam`'s own `CdCtrl` callback (`0x639fc0fd` / `0x639fa26d` / `0x639fb529`).
- Five live `S2A` diagnostic tags (`CDIAG`, `DBGCMD`, `RE`, `RECPin`, `seq_panoramaParallelStitch`) remain at `DECOMPILED` and 5 unreferenced `.rodata` `seq_*` tags remain `UNMAPPED`.
