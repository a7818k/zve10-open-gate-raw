# E7025: 6-binary Linked Unicorn partial-branch `DECOMPILED` contracts batch 3 (`linked-decompiled-functions-3.jsonl`, 2,249 shard-9R rows)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay + full local CFG/field/callee decode, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions)
- **Ledger added:** `docs/avcam-map/linked-decompiled-functions-3.jsonl` (`1,687,140` bytes, SHA-256: `d7e29121c87a5b6542c5ae4648873e10579de5e0ce3421baf5e6accd77f4fff5`)
- **Verifier:** `tools/research/avcam_linked_v2_specs.py` (`E7020`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v2_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-decompiled-functions-3.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-1.jsonl docs/avcam-map/linked-decompiled-functions-2.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 3 (`docs/avcam-map/linked-decompiled-functions-3.jsonl`):**
  - **`2,249` shard-`9R` functions** promoted `UNMAPPED -> DECOMPILED` (`0x635c6e60 .. 0x63dca4f4`)
  - Executed / decoded local instructions: **`76,143 / 146,637`** across **`25,093`** clean AAPCS-preserving runs (`stub_hits == []`, `unhandled_ext_hits == []`)
  - Entry-witness breakdown: `1,408` `indexed-bl`, `310` `pointer-table`, `289` `pre-prologue-bl`, `161` `data-pointer`, `79` `switch-or-vfp-caller-bl`, `2` `code-literal-pointer`
  - Combined `DECOMPILED` ledgers (`linked-decompiled-functions-1..3.jsonl`): **`6,749` `DECOMPILED` rows** (`verified 2249 linked_v2 ledger rows: SPEC_READY={}, DECOMPILED={'9R': 2249}`)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `27,958 -> 25,709` (`-2,249`)
  - `located`: `141`
  - `decompiled`: `4,991 -> 7,240` (`+2,249`)
  - `spec_ready`: `23,692`
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same grading boundary as `E7023`–`E7024`: unvisited local branches remain explicitly bounded and are recorded as `DECOMPILED` rather than `SPEC_READY`.
- **Next steps:** Ship batch 4 (`linked-decompiled-functions-4.jsonl`) covering the remaining ~`2,180` deterministic `DECOMPILED` `9R` rows, then promote `S9R` tags via 6-binary linked Unicorn consumer replays.
