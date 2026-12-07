# E7024: 6-binary Linked Unicorn partial-branch `DECOMPILED` contracts batch 2 (`linked-decompiled-functions-2.jsonl`, 2,250 shard-9R rows)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay + full local CFG/field/callee decode, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions)
- **Ledger added:** `docs/avcam-map/linked-decompiled-functions-2.jsonl` (`1,692,232` bytes, SHA-256: `837b5011ba0a09ad52c7c29d01bd3ea116ce6b0eec585f2521ec26114a74024b`)
- **Verifier:** `tools/research/avcam_linked_v2_specs.py` (`E7020`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v2_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-decompiled-functions-1.jsonl `
  docs/avcam-map/linked-decompiled-functions-2.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 2 (`docs/avcam-map/linked-decompiled-functions-2.jsonl`):**
  - **`2,250` shard-`9R` functions** promoted `UNMAPPED -> DECOMPILED` (`0x635c6c58 .. 0x63dca43e`)
  - Executed / decoded local instructions: **`76,958 / 141,994`** across **`25,285`** clean AAPCS-preserving runs (`stub_hits == []`, `unhandled_ext_hits == []`)
  - Entry-witness breakdown: `1,359` `indexed-bl`, `312` `pre-prologue-bl`, `299` `pointer-table`, `191` `data-pointer`, `89` `switch-or-vfp-caller-bl`
  - Combined `DECOMPILED` ledgers (`linked-decompiled-functions-1..2.jsonl`): **`4,500` `DECOMPILED` rows** (`verified 4500 linked_v2 ledger rows: SPEC_READY={}, DECOMPILED={'9R': 4500}`)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `30,208 -> 27,958` (`-2,250`)
  - `located`: `141`
  - `decompiled`: `2,741 -> 4,991` (`+2,250`)
  - `spec_ready`: `23,692`
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same grading boundary as `E7023`: unvisited local branches remain explicitly bounded and are recorded as `DECOMPILED` rather than `SPEC_READY`.
- **Next steps:** Ship batches 3–4 (`linked-decompiled-functions-3..4.jsonl`) covering the remaining ~`4,450` deterministic `DECOMPILED` `9R` rows, then promote `S9R` tags via 6-binary linked Unicorn consumer replays.
