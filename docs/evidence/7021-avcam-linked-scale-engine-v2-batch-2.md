# E7021: 6-binary Linked Unicorn Function Scale Engine v2 batch 2 (`linked-v2-functions-2.jsonl`, 2,300 shard-9R contracts)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions)
- **Ledger added:** `docs/avcam-map/linked-v2-functions-2.jsonl` (`1,314,959` bytes, SHA-256: `3349658be898b6284e981cc2d1c2401c7c57dfca0af0939b07d979c5ed32c0fc`)
- **Verifier:** `tools/research/avcam_linked_v2_specs.py` (`E7020`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v2_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v2-functions-1.jsonl `
  docs/avcam-map/linked-v2-functions-2.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 2 (`docs/avcam-map/linked-v2-functions-2.jsonl`):**
  - **`2,300` shard-`9R` functions** promoted `UNMAPPED -> SPEC_READY` (`0x635c7780 .. 0x63dca54c`)
  - Local body instructions covered: **`40,029`** (`100%` local instruction coverage across **`7,385`** clean AAPCS-preserving runs)
  - Conditional/switch-branch histogram: `0: 1,921`, `1: 221`, `2: 104`, `3: 36`, `4: 10`, `5: 1`, `6: 1`, `7: 5`, `9: 1` (`100%` branch/switch arm outcomes exercised)
  - Entry-witness breakdown: **`1,219` `pointer-table` (C++ vtable methods)**, `636` `indexed-bl`, `290` `data-pointer`, `111` `pre-prologue-bl`, `44` `switch-or-vfp-caller-bl`
  - Combined Linked v2 `SPEC_READY` ledgers (`linked-v2-functions-1..2.jsonl`): **`4,600` `SPEC_READY` rows** (`verified 4600 linked_v2 ledger rows: SPEC_READY={'9R': 4600}, DECOMPILED={}`)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `36,990 -> 34,690` (`-2,300`)
  - `located`: `141`
  - `decompiled`: `491`
  - `spec_ready`: `19,160 -> 21,460` (`+2,300`)
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same stateless 6-binary linked Unicorn contract as `E7020`: non-executable data/scratch/`.rodata`/`.bss`/alias/MMIO mappings, `stub_hits == []`, `unhandled_ext_hits == []`, and full stateless RAM/preset/dirty-page restoration before every function.
- **Next steps:** Ship batch 3 (`linked-v2-functions-3.jsonl`) covering the remaining ~`2,232` proven `SPEC_READY` `9R` functions from `linked_v2_scan.json`, followed by the `9,008` `DECOMPILED` `9R` functions and batch `S9R` tag linked-Unicorn replays.
