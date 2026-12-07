# E7029: Linked Unicorn Function Scale Engine v3 batch 3 (`linked-v3-functions-3.jsonl`, 2,487 shard-9R contracts)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7027`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 + indirect call-graph index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` functions + `avcam_indirect apply` `19,058` `indirect_edge` rows) and `docs/avcam-map/service-roots.tsv`
- **Ledger added:** `docs/avcam-map/linked-v3-functions-3.jsonl` (`1,341,844` bytes, SHA-256: `e89a4d2e98488e6a982dc61984c4ab677cb86c464854686787d6bdd2a8203ed3`)
- **Verifier:** `tools/research/avcam_linked_v3_specs.py` (`E7027`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v3_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v3-functions-1.jsonl `
  docs/avcam-map/linked-v3-functions-2.jsonl `
  docs/avcam-map/linked-v3-functions-3.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 3 (`docs/avcam-map/linked-v3-functions-3.jsonl`):**
  - **`2,487` remaining proven shard-`9R` functions** from `linked_v3_scan.json` promoted `UNMAPPED -> SPEC_READY` (`0x635e1138 .. 0x63dc4658`)
  - Local body instructions covered: **`23,312`** (`100%` local instruction coverage across **`5,430`** clean AAPCS-preserving runs)
  - Conditional/switch-branch histogram: `0: 2,342`, `1: 106`, `2: 32`, `3: 5`, `4: 1`, `7: 1` (`100%` branch outcomes exercised)
  - Entry-witness breakdown: `2,334` `bw-branch`, `100` `indirect-table`, `35` `indirect-address-taken`, `6` `indexed-bl`, `6` `shrinkwrap-bl`, `2` `data-pointer`, `2` `pre-prologue-bl`, `2` `pointer-table`
  - Combined Linked v3 `SPEC_READY` ledgers (`linked-v3-functions-1..3.jsonl`): **`7,587` `SPEC_READY` rows** (`70,423` local instructions across `16,711` clean runs; `verified 7587 linked_v3 ledger rows: SPEC_READY={'9R': 7587}, DECOMPILED={}`)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `18,398 -> 15,911` (`-2,487`)
  - `located`: `141`
  - `decompiled`: `9,451`
  - `spec_ready`: `28,792 -> 31,279` (`+2,487`)
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same stateless 6-binary linked Unicorn v3 contract as `E7027`–`E7028`: `stub_hits == []`, `unhandled_ext_hits == []`, non-executable data/scratch/MMIO mappings, and full RAM/preset/dirty-page/VFP restoration before every profile run.
- **Next steps:** Ship `linked-v3-decompiled-functions-1.jsonl` (`1,272` `DECOMPILED` rows from `linked_v3_scan.json`), then unlock the `7,500` annotation-cited `UNMAPPED` functions and `246` `S9R` tags.
