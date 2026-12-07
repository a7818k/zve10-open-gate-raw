# E7028: Linked Unicorn Function Scale Engine v3 batch 2 (`linked-v3-functions-2.jsonl`, 2,550 shard-9R contracts)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7027`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 + indirect call-graph index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` functions + `avcam_indirect apply` `19,058` `indirect_edge` rows) and `docs/avcam-map/service-roots.tsv`
- **Ledger added:** `docs/avcam-map/linked-v3-functions-2.jsonl` (`1,377,351` bytes, SHA-256: `000449f2c469e9997879743b3bfe12b6b9acdb16af6327c8d6580a426aceb524`)
- **Verifier:** `tools/research/avcam_linked_v3_specs.py` (`E7027`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v3_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v3-functions-1.jsonl `
  docs/avcam-map/linked-v3-functions-2.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 2 (`docs/avcam-map/linked-v3-functions-2.jsonl`):**
  - **`2,550` shard-`9R` functions** promoted `UNMAPPED -> SPEC_READY` (`0x635ded34 .. 0x63dc7efa`)
  - Local body instructions covered: **`24,031`** (`100%` local instruction coverage across **`5,655`** clean AAPCS-preserving runs)
  - Conditional/switch-branch histogram: `0: 2,379`, `1: 131`, `2: 29`, `3: 7`, `4: 4` (`100%` branch outcomes exercised)
  - Entry-witness breakdown: `2,383` `bw-branch`, `101` `indirect-table`, `38` `indirect-address-taken`, `14` `shrinkwrap-bl`, `8` `indexed-bl`, `3` `pre-prologue-bl`, `3` `pointer-table`
  - Combined Linked v3 `SPEC_READY` ledgers (`linked-v3-functions-1..2.jsonl`): **`5,100` `SPEC_READY` rows** (`verified 5100 linked_v3 ledger rows: SPEC_READY={'9R': 5100}, DECOMPILED={}`)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `20,948 -> 18,398` (`-2,550`)
  - `located`: `141`
  - `decompiled`: `9,451`
  - `spec_ready`: `26,242 -> 28,792` (`+2,550`)
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same stateless 6-binary linked Unicorn v3 contract as `E7027`: `stub_hits == []`, `unhandled_ext_hits == []`, non-executable data/scratch/MMIO mappings, and full RAM/preset/dirty-page/VFP restoration before every profile run.
- **Next steps:** Ship batch 3 (`linked-v3-functions-3.jsonl`, remaining `2,487` `SPEC_READY` rows) and `linked-v3-decompiled-functions-1.jsonl` (`1,272` `DECOMPILED` rows).
