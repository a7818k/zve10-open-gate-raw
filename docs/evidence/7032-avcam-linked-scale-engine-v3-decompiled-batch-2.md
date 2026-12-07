# E7032: Linked Unicorn Function Scale Engine v3 `DECOMPILED` contracts batch 2 (`linked-v3-decompiled-functions-2.jsonl`, 1,396 shard-9R rows)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay + full local CFG/field/callee decode, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7027`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Ledger added:** `docs/avcam-map/linked-v3-decompiled-functions-2.jsonl` (`1,053,405` bytes, SHA-256: `3cb9107d6060a402a2b12b9b79c0f7c452e178c13287a1a2d2db7782ea76dad5`)
- **Verifier:** `tools/research/avcam_linked_v3_specs.py` (`E7027`/`E7031`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v3_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v3-decompiled-functions-2.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl docs/avcam-map/linked-v3-functions-*.jsonl docs/avcam-map/linked-v3-decompiled-functions-1.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 2 (`docs/avcam-map/linked-v3-decompiled-functions-2.jsonl`):**
  - **`1,396` shard-`9R` functions** promoted `UNMAPPED -> DECOMPILED` (`0x635cbaa0 .. 0x63dca56a`)
  - Executed / decoded local instructions: **`53,254 / 103,444`** across **`15,855`** clean AAPCS-preserving runs (`stub_hits == []`, `unhandled_ext_hits == []`)
  - Entry-witness breakdown: `647` `indexed-bl`, `201` `bw-branch`, `194` `pointer-table`, `192` `pre-prologue-bl`, `90` `data-pointer`, `22` `switch-or-vfp-caller-bl`, `21` `service-root`, `16` `indirect-address-taken`, `11` `shrinkwrap-bl`, `1` `code-literal-pointer`, `1` `indirect-table`
  - Combined Linked v3 `DECOMPILED` ledgers (`linked-v3-decompiled-functions-1..2.jsonl`): **`2,661` `DECOMPILED` rows** (`verified 1396 linked_v3 ledger rows: SPEC_READY={}, DECOMPILED={'9R': 1396}`)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `13,174 -> 11,778` (`-1,396`)
  - `located`: `141`
  - `decompiled`: `10,716 -> 12,112` (`+1,396`)
  - `spec_ready`: `32,751`
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same grading boundary as `E7023`–`E7030`: unvisited local branches remain explicitly bounded and are recorded as `DECOMPILED` rather than `SPEC_READY`.
- **Next steps:** Build a 6-binary linked Unicorn consumer replay tool and test suite for the `246` non-`SPEC_READY` `S9R` tags (`20%` weight = `+3.78%` overall maturity), then close the remaining `11,778` `UNMAPPED` `9R` functions.
