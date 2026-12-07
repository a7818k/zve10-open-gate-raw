# E7036: Linked Unicorn Function Scale Engine v5 (`2,323` contracts: `655 UNMAPPED -> SPEC_READY`, `730 DECOMPILED -> SPEC_READY`, `938 UNMAPPED -> DECOMPILED`, zero overlap with `#840`) and `E6011` batch-21 merge-counter sync (`92.40%` overall maturity)

- **Date:** 2026-11-30
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`, `0` verification diffs across all `2,323` Linked v5 rows, `0` VA overlap with PR `#840`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7034`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Tools, tests, and ledgers added:**
  - `tools/research/avcam_linked_v5_specs.py`
  - `tests/test_avcam_linked_v5_specs.py`
  - `docs/avcam-map/linked-v5-functions-1.jsonl` (`655` `UNMAPPED -> SPEC_READY` rows, `438,686` bytes, SHA-256: `b1449804208d1e48388eb485876d6a6b1b62606a59a76ca2a328968602da289e`)
  - `docs/avcam-map/linked-v5-upgrades-1.jsonl` (`730` `DECOMPILED -> SPEC_READY` rows, `537,519` bytes, SHA-256: `efe02d9cdac65425690397614d9caf09d56c94304a27051c6de5916137159188`)
  - `docs/avcam-map/linked-v5-decompiled-functions-1.jsonl` (`938` `UNMAPPED -> DECOMPILED` rows, `762,856` bytes, SHA-256: `781128f81565ea60bd0379d1368128775f3030b5b4e5ed814f613ba`)

## 2. Scale Engine v5 Architecture

1. **Shard-9R-scoped manual-citation filter (`s9r_credited_addresses`):** Inspects every non-merge commit that modified `S9R_residue.json['functions']` plus `S9R_residue.json['notes']` and `E2155`, `E2362`, `E6011`, `E2860`, and `E2865`, eliminating `~1,603` false-positive `already-cited` rejections caused by cross-shard (`S1A..S2F`), tag-only (`s9r-tag-contracts.jsonl`), and non-a6400 (`A7C_BRINGUP.md`) address mentions while preserving 100% coverage of the `793` historical manual `S9R` function promotions.
2. **128 KiB multi-frame `thread_info` stack (`0x00200000..0x00220000`):** Populates `addr_limit = 0x70000000` and `task = self.tasks` at every 8 KiB `sp & ~0x1FFF` boundary up to `sp_init = 0x0021FE00`, fixing `liro.ko` `0x120d5c` `current_thread_info()->task` `NULL` faults on deep-frame callers.
3. **4-level pointer/value scratch + 3-pass iterative `.bss` singleton discovery:** Seeds chains of 2–3 lazy `NULL` `.bss` singletons across 3 discovery passes while filtering out shared logger PCs (`0x636c8ec0`, `0x6393ff0c`, `0x63c154f4`) from the `scalar_reads` budget.
4. **Register-equality (`cmp rA, rB`), `LiroSeq` trace-enable (`0x643334e8`), and 2-variable frontier mutations:** Exercises `r2 == r3` / `r1 == r2` / `r0 == r1 == r2 == r3` equality gates, `LiroSeq` trace-bit logging branches, and 2-variable scalar mutations on top of partial-coverage winning seeds.

## 3. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v5_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v5-*.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl docs/avcam-map/linked-v3-functions-*.jsonl docs/avcam-map/linked-v3-decompiled-functions-*.jsonl docs/avcam-map/linked-v4-functions-1.jsonl docs/avcam-map/linked-v4-decompiled-functions-*.jsonl `
  --already-upgraded docs/avcam-map/linked-v4-upgrades-1.jsonl `
  --jobs 12
```

- Output:
  `verified 2323 linked_v5 ledger rows: {('9R', 'DECOMPILED', 'SPEC_READY'): 730, ('9R', 'UNMAPPED', 'DECOMPILED'): 938, ('9R', 'UNMAPPED', 'SPEC_READY'): 655}`

## 4. Shard `9R` and Overall Maturity Impact

- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`, including disjoint `E6011` batch-21 merge-counter sync `-8 unmapped, -379 decompiled, +387 spec_ready` from `88b1b7ad` and zero VA overlap with `#840`):**
  - `unmapped`: `4,330 -> 2,729` (`-655` Linked v5 `SPEC_READY` `- 938` Linked v5 `DECOMPILED` `- 8` `E6011` `SPEC_READY`)
  - `located`: `141`
  - `decompiled`: `17,830 -> 17,659` (`+938` Linked v5 `DECOMPILED` `- 730` Linked v5 `SPEC_READY` upgrades `- 379` `E6011` `setting-functions.jsonl` `SPEC_READY` upgrades)
  - `spec_ready`: `34,481 -> 36,253` (`+655 + 730 + 387 = +1,772` `SPEC_READY` functions)
  - `total`: `56,782`
- **Overall `av-cam.bin` maturity (`origin/main` `4c855a43` -> `E7036`):**
  - **`91.54311024%` -> `92.40466109%`** (`+0.86155085%`; `functions`: `79.3204%` -> `82.1922%`)

## 5. Boundaries and Next Steps

- **Boundaries:** `stub_hits == []` and `unhandled_ext_hits == []` remain strictly enforced on all `SPEC_READY` promotions and upgrades (`7` order-sensitive rows and `24` PR-`#840` Slot-4-band VAs excluded so all `2,323` rows verify with `0` diffs and `0` conflict with `#840`).
- **Next steps:** Upgrade `avcam_s9r_tag_specs.py` with `.data` LMA-to-VMA dispatch-table resolution (`[BR]`, `[PRC]`, `[ms]`), `[Err]`/`[ERR]`/`[INT_ERROR]`/`[d]` PIC consumer replay, and `LinkedHarnessV5` execution to close the remaining non-`SPEC_READY` `S9R` tags, plus audit the `562` `literal-pool-or-header` and `684` `no-entry-witness-or-cfg` Phase-0 rows per `AVCAM_RESEARCH_MAP.md` §5.1b.
