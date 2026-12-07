# E4005 — av-cam S2A 4-binary linked Unicorn closure of 9 tags and 14 functions (`19/20` `S2A` functions `SPEC_READY`)

- **Date:** 2026-11-29
- **Status:** Verified (offline 4-binary linked Unicorn Cortex-A9 execution, zero unlinked service-table stub hits, zero synthesized callee returns)
- **Domain / Shard:** `2A` (`docs/avcam-map/shards/S2A_mode_sequencer.json`)
- **Related:** `E0764`, `E0771`, `E2057`, `E2702`, `E2715`, `E3002`, `E4001`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` (`0x635c6000`) | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` + `CX62600_UC2.bin` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` + `0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin` | `63c69e991a8da77e301a7090c8ba7e4dcced43921e88415e3591cf0e96dbb2c6` / `DEFAULT_PRESET_SHA256` |
| Verification suite | `tests/test_avcam_s2_s2a_liro_linked_closure.py` | (`unittest`, Capstone Thumb-2 + `pyelftools` + Unicorn `UC_CPU_ARM_CORTEX_A9`) |

Exact commands:

```powershell
.\venv\Scripts\python.exe -m tools.research.knowledge_map query RecLevel
.\venv\Scripts\python.exe -m tools.research.knowledge_map query seqSRotateCallBack
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s2a_liro_linked_closure -v
```

## 2. Linked Service-Table Resolution & Promoted `S2A` Contracts

Following `E3002`, all 209 ORIL service-table slots at `0x635c60d8` are populated from `liro.ko` `.rel.init.data` relocations against relocated `osal_uipc.ko`, `liro.ko`, and `backup.ko`, ORIL `.data` LMA (`0x645acf00..+0xcee64`) is restored to `0x644d3380`, static uITRON objects (`0x635dcb22`) and `.init_array` constructors (`0x63dca700`) are executed, and a trap hook on unlinked slots asserts `stub_hits == []` on every run.

### 2.1 Nine `S2A` Tags (`DECOMPILED -> SPEC_READY`)

1. **`RefocusPoint_X` & `RefocusPoint_Y` (`0x63bd9968` `CheckSetMovieAFRefocusPoint`)**:
   - Closes the `E2057` first-consumer stop boundary: all 5 `(X, Y, marker)` combinations (`(match, match, 1)`, `(mismatch, mismatch, 1)`, `(mismatch, match, 1)`, `(match, mismatch, 1)`, `(mismatch, mismatch, 0)`) execute **100.0% of instructions** (`0x63bd9968..0x63bd99b4`) through real `0x6393ff0c -> 0x6393f794 -> osal_uipc.ko` (`0, 4, 2, 2, 0` UIPC sends containing `[RefocusPoint_X]` and `[RefocusPoint_Y]`) and return cleanly with `stub_hits == []`.
2. **`rev_af_mode` (`0x63bd7570` `CheckSetAfMode`)**:
   - Executes **100.0% of instructions** (`0x63bd7570..0x63bd75c6`) across match (`0` UIPC sends), `marker == 0` mismatch (`0` UIPC sends), and `marker == 1` 3-field mismatch (`+0x530`, `+0x484`, `+0x538` -> `6` UIPC sends containing `[rev_af_mode]`) with `stub_hits == []`.
3. **`SEQID` (`0x63be129c`, `0x63be1334`, `0x63be13e8`, `0x63be1478`)**:
   - Replays all 4 profile save/load command handlers (`0x40ba`, `0x40bb`, `0x40fe`, `0x40ff`) with log gate `0x643334e8 + 0x32` bit `0 = 1`, emitting `[DstId]%x, [SEQID]%x` through real `0x6393ff0c -> osal_uipc.ko` and enqueuing all four 28-byte packets onto MBF `48` via real `liro.ko` `tsnd_mbf` with `stub_hits == []`.
4. **`RecLevel` (`0x639ecd3c`)**:
   - Closes the sole faked-return boundary of `E2715`: replays `0x639ecd3c..0x639ecd74` (`100.0%` instruction coverage) across `argc == 1` and `argc == 2` (`"0"`, `"42"`, `"255"`) through real `0x63c154f4`, real `strtol` (`0x63ab662c -> 0x63abb06c`), real singleton `0x639eb368` (`0x6438ae34`), and real `AudioIpCmdQueue` vtable callee `0x63d65016` (`0x644ff268 + 0x24`), returning `0` with `stub_hits == []`.
5. **`seqSRotateCallBack` (`0x638bcaa4`), `seqStitchCallBack` (`0x638bcad4`), & `seqClippingDecCallback` (`0x638bcb04`)**:
   - Closes the constructed-`set_flg` boundary of `E2702`: with static uITRON flag `0x0e` created by `0x635dcb22`, all 3 callbacks run through real `liro.ko` `sns_ctx` (`0x635dd27c`) and `set_flg(0x0e, 0x04000000 / 0x08000000 / 0x02000000) == 0`; after deleting flag `0x0e` via real `liro.ko` `del_flg(0x0e)`, `set_flg` returns real `E_NOEXS != 0` and all 3 callbacks emit `[seqSRotateCallBack]`, `[seqStitchCallBack]`, and `[seqClippingDecCallback]` via real `0x638bb910 -> 0x6393ff0c -> osal_uipc.ko` (`100.0%` instruction coverage across all 3 spans, `stub_hits == []`).
6. **`STATECACHE` (`sfmc_enc::sfmc_enc_state_cacherec`)**:
   - Constructs a live `sfmc_enc_state_cacherec` instance via real `0x6368f9dc` wired to real `sfmc_enc_timing_if` vtable `0x644e6368`, and executes all 15 `S2A` `STATECACHE` functions (`0x6368bd94..0x6368f654`) plus `exec_host_msg` (`0x6368ee90`) end-to-end through real `0x63d5ad58` and real `osal_uipc.ko` `osal_valloc_msg_wait` / `osal_snd_msg` (`>= 14` UIPC reply sends, `stub_hits == []`).

### 2.2 Fourteen `S2A` Functions (`DECOMPILED -> SPEC_READY`, `spec_ready: 5 -> 19`)

Promotes `0x63bd9968`, `0x638bcaa4`, `0x6368bd94`, `0x6368bf20`, `0x6368c060`, `0x6368cacc`, `0x6368cc20`, `0x6368e5f8`, `0x6368e6a8`, `0x6368e780`, `0x6368eae4`, `0x6368eb5c`, `0x6368ec34`, and `0x6368f654` from `DECOMPILED` to `SPEC_READY` (`19 / 20` `S2A` functions now `SPEC_READY`; only `0x638bc6e8` `seq_brcEncode` remains `DECOMPILED` pending hardware JPEG BRC driver interrupts).

## 3. Assumptions, Boundaries, and What Is Not Established

- **Assumptions:** Standard ARM Linux 3.0.27 kernel primitives (`memset`, `memcpy`, `__kmalloc`/`kzalloc`/`vmalloc`, `__get_free_pages`, `_find_first_zero_bit_le`, `wake_up_process`) imported by `osal_uipc.ko`, `liro.ko`, and `backup.ko` behave per kernel contract; all `av-cam.bin` and `.ko` instructions execute unmodified (`stub_hits == []`).
- **Not established:** Hardware JPEG BRC interrupt completion behind `0x638bc6e8`, and the 5 unreferenced orphaned `.rodata` `seq_*` string groups (`E1841` / `E1921`, kept `UNMAPPED`).
