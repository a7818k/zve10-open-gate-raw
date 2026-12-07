# E6011 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) Setting Ledger & `DepthMap` Closure (`23` Tags & `387` Functions `SPEC_READY`)

- **Date:** 2026-11-30
- **Status:** `SPEC_READY` (`23` Shard-9R tags promoted `DECOMPILED -> SPEC_READY` -> `413/618` `SPEC_READY` tags; `387` Shard-9R functions in Slot-4 VA band `0x63aa0000..0x63c40000` promoted to `SPEC_READY`: `379/379` `setting-functions.jsonl` `DECOMPILED -> SPEC_READY` + `8` non-ledger `CheckSet`/`DepthMap` `UNMAPPED -> SPEC_READY`, bringing `S9R` `spec_ready` functions `32,751 -> 33,138`)
- **Domain:** `9R` (`docs/avcam-map/shards/S9R_residue.json`, Slot-4 VA band `0x63aa0000..0x63c40000`)
- **Maturity Delta:** `88.37052880% -> 88.63736806%` (`+0.26683926%` overall; `tags: 82.1658% -> 83.3957%`, `functions: 70.1522% -> 70.4267%`)

## 1. Input & Tool Identities

| Input / Tool | Path / Version | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`4,085,888` B, base `0x60108000`) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`38,940` B, base `0x00100000`) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`65,276` B, `209`-slot service table) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` (`73,860` B, base `0x00150000`) | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `setting-functions.jsonl` | `docs/avcam-map/setting-functions.jsonl` (`379` `9R` rows in `[0x63aa0000, 0x63c40000)`) | Tracked in repo (`E0779`) |
| Runtime | Python 3.12+, Unicorn 2.1.4 (`ARM`/`Thumb-2` + VFP), Capstone 5.x | `tests/test_avcam_s9r_s4_band_setting_and_depthmap.py` |

## 2. Why Earlier Bounded Replays Stopped at `DECOMPILED`

1. **`setting-functions.jsonl` (`379` `9R` functions in `0x63bd6820..0x63be0f94`, `E0779`):**
   - `CheckSet*` checkers call singleton accessor `0x63be0c7c()` (`g_set = 0x64407c40`), check `r1 == 1` (`marker_gate`), compare one or more `g_set` fields (including `TBB` selector tables in `0x63bd8b14` across `1..13`), and tail-call or `BL` into the shared logger `0x6393ff0c` on mismatch.
   - `Set*` writers (`0x63bdb1a8..0x63be0f94`) begin at a 2-byte pre-`push` literal load (`ldr r2, [pc, #imm]; push {r3, lr}; add r2, pc`), update `g_set` (`0x64407c40 + off`), read the shared `LiroSeq` trace-control pointer `[0x645a6be0] -> 0x643334e8`, test `ldrb r3, [trace_ctl, #0x32]; tst r3, #1`, and invoke `0x6393ff0c` when trace bit `0` is enabled (including `0x63bdb400`'s `prev == new` / `prev == 2` skip before incrementing `[g_set + 0x5c9]`).
   - In `E0779` (and `E0780`, `E1789`, `E1797`, `E1947`, `E2234`), single-binary probes stopped before `0x6393ff0c`. In the 5-binary linked VM (`av-cam.bin` + `vmlinux.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko` with `[tasks+8]=threads` and `TPIDRURO` TCB), `0x6393ff0c` and all downstream `liro.ko`/`osal_uipc.ko` calls execute as 100% original firmware instructions with `stub_hits == []`.
2. **`DepthMap` (`0x63b2d53a`, pre-`push` entry `0x63b2d538`, `E0776`):**
   - `E0776` proved local geometry/mode branches of `0x63b2d538` (`107` instructions, `28` conditional-branch edges) and latch byte `0x6449a977` bits `1`/`2`/`4`, stopping at first-occurrence logger `0x637645e0`. In the 5-binary linked VM, `0x637645e0`, `0x63b39d2c`, `0x63b39d38`, `0x63768874`, `0x63768890`, and `0x63b264f4` all execute end-to-end with `stub_hits == []`, achieving `107/107` local instructions and `28/28` conditional-branch edges.

## 3. Twenty-Three Shard-9R Tags Promoted `DECOMPILED -> SPEC_READY`

Every code-referenced consumer function (SQLite `string_ref` + whole-`.text` PIC `LDR [PC,#imm] + ADD PC` scan) for the following 23 `S9R` tags lies strictly inside `[0x63aa0000, 0x63c40000)` and achieves **100.00% local instruction and 100.00% conditional-branch edge coverage** with `stub_hits == []`:

| Tag | Consumer Function(s) | Local Insns | Branch Edges |
| --- | --- | ---: | ---: |
| `DepthMap` | `0x63b2d53a` (entry `0x63b2d538`) | `107 / 107` | `28 / 28` |
| `DetectPowerOffFactor` | `0x63bd8a78` | `17 / 17` | `4 / 4` |
| `af_mode`, `app_af_mode` | `0x63bd7570` | `36 / 36` | `8 / 8` |
| `cap_crop_type` | `0x63bd99c8`, `0x63bd9a64` | `96 / 96` | `20 / 20` |
| `e_apsc_mode` | `0x63bd99c8` | `48 / 48` | `10 / 10` |
| `e_set_img_frame_size` | `0x63bd9a64` | `48 / 48` | `10 / 10` |
| `custom_wb_save_ch` | `0x63bd7614` | `17 / 17` | `4 / 4` |
| `custom_wb_req_data_ch` | `0x63bd7b8c` | `17 / 17` | `4 / 4` |
| `focus_zoom_caution_req` | `0x63bd8810` | `17 / 17` | `4 / 4` |
| `focus_hold_mode` | `0x63bd89bc` | `17 / 17` | `4 / 4` |
| `uc_OUCrankFrameRate`, `uc_OUCrankMode` | `0x63bd89f0` | `27 / 27` | `6 / 6` |
| `front_eshutter` | `0x63bd8ae0`, `0x63bd8e78`, `0x63bd900c`, `0x63bd9248` | `93 / 93` | `20 / 20` |
| `object_tracking_mode` | `0x63bd8e10` | `17 / 17` | `4 / 4` |
| `output_mode`, `raw_external_output` | `0x63bd9248` | `42 / 42` | `8 / 8` |
| `uc_frame_lock_on` | `0x63bd9300` | `17 / 17` | `4 / 4` |
| `image_frame_rate`, `slow_rec_quality` | `0x63bd9750` | `39 / 39` | `10 / 10` |
| `movie_af_lock_on_range_level` | `0x63bd9934` | `17 / 17` | `4 / 4` |
| `ul_ExGammaTablePointer` | `0x63bda3b0` | `42 / 42` | `8 / 8` |
| `wb_shift_LB` | `0x63bd69c4` | `27 / 27` | `6 / 6` |

## 4. Three Hundred and Eighty-Seven Shard-9R Functions Promoted to `SPEC_READY` (`32,751 -> 33,138`)

1. **`379 / 379` `setting-functions.jsonl` `9R` rows in `[0x63aa0000, 0x63c40000)` (`DECOMPILED -> SPEC_READY`):**
   - `8,511 / 8,511` local instructions and `1,469 / 1,469` conditional/switch branch edges executed in `1.46s` with `stub_hits == []`.
   - Verified zero overlap with `leaf-functions.jsonl`, `dag-functions-1..13.jsonl`, `linked-functions-1..3.jsonl`, `linked-v2-functions-1..3.jsonl`, `linked-v3-functions-1..4.jsonl`, `linked-decompiled-functions-1..4.jsonl`, `linked-v3-decompiled-functions-1..2.jsonl`, and all prior `S9R` evidence commits (`setting-functions.jsonl` is preserved unchanged so prior-ledger disjointness checks remain intact, matching `E4008`).
2. **`8 / 8` non-ledger `9R` functions (`UNMAPPED -> SPEC_READY`):**
   - `0x63b2d53a` (entry `0x63b2d538`), `0x63bd7570`, `0x63bd8a78`, `0x63bd9248`, `0x63bd9300`, `0x63bd9750`, `0x63bd99c8`, `0x63bd9a64` (`354 / 354` local instructions and `86 / 86` conditional-branch edges executed with `stub_hits == []`).

## 5. Verification Commands & Boundaries

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_setting_and_depthmap tests.test_avcam_s9r_tag_specs tests.test_avcam_linked_specs tests.test_avcam_linked_v2_specs tests.test_avcam_linked_v3_specs -v
# 15 passed in 12.426s live; AVCAM_BIN=__missing__ -> 2 passed + 1 skipped in 0.044s
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

- **What is not established:** Hardware DMA or physical sensor/lens register effects outside `av-cam.bin`'s `g_set` (`0x64407c40`) / `DepthMap` (`0x64439f1e`) state records, and the 2 out-of-band `setting-functions.jsonl` `9R` rows outside `[0x63aa0000, 0x63c40000)` (`>= 0x63c40000`, owned by Slot 5).
