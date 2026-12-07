# E7033: Shard 9R 6-binary linked Unicorn `[TAG]` consumer replay engine (`s9r-tag-contracts.jsonl`: 18 `SPEC_READY` and 122 `DECOMPILED` promotions)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay + full local Thumb-2 CFG/PIC-site decode, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7027`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Tools, tests, and ledger added:**
  - `tools/research/avcam_s9r_tag_specs.py`
  - `tests/test_avcam_s9r_tag_specs.py`
  - `docs/avcam-map/s9r-tag-contracts.jsonl` (`497,735` bytes, SHA-256: `37b694781a5bc7c685cee59d692a8112a5158a8dcccc37be23eb0bf068036e34`)

## 2. Consumer Resolution and Guided Replay Contract

`tools/research/avcam_s9r_tag_specs.py` evaluates non-`SPEC_READY` tags in `docs/avcam-map/shards/S9R_residue.json` without modifying function counts (function promotions remain exclusively in `*functions*.jsonl` ledgers):

1. **Complete string-site resolution:** Combines `string_tag` + `string_ref` with a full `.text` scan (`scan_pic_string_refs`) for both Thumb-1 `LDR Rd,[PC,#imm8*4]` and Thumb-2 `LDR.W Rt,[PC,#+-imm12]` literal and `ADD Rd,PC` PIC string loads outside literal pools (`1,981` string load sites across `590` distinct consumer functions).
2. **Guided 6-binary linked Unicorn replay:** Runs `LinkedHarnessV3` (`E7027`) plus a dynamic `UC_HOOK_MEM_READ` pass that records scalar RAM/MMIO/struct addresses read on a base run and sweeps those scalar words (`0`, `1`, `2`, `3`, `0x10`, `0xFF`, `0xFFFFFFFF`, and `cmp_imms`) alongside per-argument scalar/NULL sweeps while preserving code pointers and enforcing `stub_hits == []`, `unhandled_ext_hits == []`, and AAPCS `SP`/`r4..r11` restoration.
3. **Strict grading rule:**
   - **`-> SPEC_READY` (`18` tags):** `>= 1` consumer function resolved and **100% of consumer functions** achieve `100%` local instruction coverage (`visited_insns == body_insns`) and `100%` conditional/switch branch edge coverage across `>= 2` clean runs.
   - **`LOCATED -> DECOMPILED` (`122` tags):** `>= 1` consumer function resolved and **100% of consumer functions** achieve complete local Thumb-2 CFG/callee/PIC-site decode (`decode_local_cfg_v2`), with `79` of the `122` tags also achieving `>= 2` clean 6-binary linked Unicorn runs across every consumer function.

## 3. Exact Build and Verification Commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_s9r_tag_specs build `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite

.\venv\Scripts\python.exe -m tools.research.avcam_s9r_tag_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite
```

## 4. Measured Promotions (`140` `S9R` Tags)

- **`LOCATED -> SPEC_READY` (`13` tags):**
  `CUT`, `CdDummyAvCtrlMemoryManager`, `Data`, `DstId`, `STATECAC_I`, `STATE_DUMMY`, `cb`, `ddl_jpeg_tanz_encode`, `ddl_jpeg_tanz_ready`, `guard`, `i`, `icon`, `usec`
- **`DECOMPILED -> SPEC_READY` (`5` tags):**
  `SET_DIAG_MODE`, `ZDL`, `area`, `fps`, `sakuhinka`
- **`LOCATED -> DECOMPILED` (`122` tags):**
  Recorded per-tag with exact `sites`, `consumers`, `body_sha256`, and `receipt_sha256` in `docs/avcam-map/s9r-tag-contracts.jsonl` (`AFmap` .. `tcub`).
- **Resulting `S9R` tag breakdown (`618` total):**
  - `SPEC_READY`: `372 -> 390` (`+18`)
  - `DECOMPILED`: `78 -> 195` (`+122 - 5 = +117`)
  - `LOCATED`: `156 -> 21` (`-135`)
  - `UNMAPPED`: `12` (unreferenced `.rodata` strings; left `UNMAPPED`)

## 5. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** The `12` `UNMAPPED` tags and `10` `LOCATED` tags whose strings are reached only via unindexed indirect data tables (zero direct/PIC `.text` consumer sites) are left unchanged rather than guessed; tags with oversized (`> 960` instructions) consumer CFGs (`21` remaining `LOCATED` tags) remain at `LOCATED` pending targeted decomposition.
- **Next steps:** Apply the guided `UC_HOOK_MEM_READ` prober to upgrade `DECOMPILED` and `no-clean-runs-or-stub` `9R` functions to `SPEC_READY`, and replay the remaining `21` `LOCATED` and `195` `DECOMPILED` `S9R` tags.
