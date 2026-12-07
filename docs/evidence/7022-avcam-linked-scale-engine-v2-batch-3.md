# E7022: 6-binary Linked Unicorn Function Scale Engine v2 batch 3 (`linked-v2-functions-3.jsonl`, 2,232 shard-9R contracts)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions)
- **Ledger added:** `docs/avcam-map/linked-v2-functions-3.jsonl` (`1,271,636` bytes, SHA-256: `cbcd49a968bd2ab8beedf0c303e129b57f21f986d7dc9c5c2f120ebf98c2fec3`)
- **Verifier:** `tools/research/avcam_linked_v2_specs.py` (`E7020`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v2_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v2-functions-1.jsonl `
  docs/avcam-map/linked-v2-functions-2.jsonl `
  docs/avcam-map/linked-v2-functions-3.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 3 (`docs/avcam-map/linked-v2-functions-3.jsonl`):**
  - **`2,232` remaining proven shard-`9R` functions** from `linked_v2_scan.json` promoted `UNMAPPED -> SPEC_READY` (`0x635c7708 .. 0x63dca356`)
  - Local body instructions covered: **`36,987`** (`100%` local instruction coverage across **`6,779`** clean AAPCS-preserving runs)
  - Conditional/switch-branch histogram: `0: 1,883`, `1: 209`, `2: 79`, `3: 48`, `4: 7`, `5: 4`, `6: 2` (`100%` branch/switch arm outcomes exercised)
  - Entry-witness breakdown: **`1,207` `pointer-table` (C++ vtable methods)**, `597` `indexed-bl`, `264` `data-pointer`, `115` `pre-prologue-bl`, `48` `switch-or-vfp-caller-bl`, `1` `code-literal-pointer`
  - Combined Linked v2 `SPEC_READY` ledgers (`linked-v2-functions-1..3.jsonl`): **`6,832` `SPEC_READY` rows** (`118,992` local instructions across `21,383` clean runs; `verified 6832 linked_v2 ledger rows: SPEC_READY={'9R': 6832}, DECOMPILED={}`)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `34,690 -> 32,458` (`-2,232`)
  - `located`: `141`
  - `decompiled`: `491`
  - `spec_ready`: `21,460 -> 23,692` (`+2,232`)
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same stateless 6-binary linked Unicorn contract as `E7020`–`E7021`: non-executable data/scratch/`.rodata`/`.bss`/alias/MMIO mappings, `stub_hits == []`, `unhandled_ext_hits == []`, and full stateless RAM/preset/dirty-page restoration before every function.
- **Next steps:** Record the `9,008` `DECOMPILED` `9R` contracts from `linked_v2_scan.json` (`linked-decompiled-functions-1..4.jsonl`), build a batch `S9R` tag linked-Unicorn replay suite for the `246` non-`SPEC_READY` `S9R` tags, and extend entry-witness discovery and call-graph coverage toward `overall == 1.0`.
