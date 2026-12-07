# E7030: Linked Unicorn Function Scale Engine v3 `DECOMPILED` contracts (`linked-v3-decompiled-functions-1.jsonl`, 1,265 shard-9R rows)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay + full local CFG/field/callee decode, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7027`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 + indirect call-graph index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` functions + `avcam_indirect apply` `19,058` `indirect_edge` rows) and `docs/avcam-map/service-roots.tsv`
- **Ledger added:** `docs/avcam-map/linked-v3-decompiled-functions-1.jsonl` (`947,184` bytes, SHA-256: `66bd0748931d85b7cc76d5b0a2901e3302eabfd97c3fd739246bd22335158b94`)
- **Verifier:** `tools/research/avcam_linked_v3_specs.py` (`E7027`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v3_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v3-decompiled-functions-1.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl docs/avcam-map/linked-v3-functions-*.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Ledger (`docs/avcam-map/linked-v3-decompiled-functions-1.jsonl`):**
  - **`1,265` shard-`9R` functions** promoted `UNMAPPED -> DECOMPILED` (`0x635c6b02 .. 0x63dc9778`)
  - Executed / decoded local instructions: **`39,412 / 81,120`** across **`14,536`** clean AAPCS-preserving runs (`stub_hits == []`, `unhandled_ext_hits == []`)
  - Entry-witness breakdown: `1,047` `bw-branch`, `78` `indirect-address-taken`, `65` `indexed-bl`, `46` `shrinkwrap-bl`, `10` `indirect-table`, `9` `pointer-table`, `5` `pre-prologue-bl`, `5` `data-pointer`
  - Fresh re-verification: `verified 1265 linked_v3 ledger rows: SPEC_READY={}, DECOMPILED={'9R': 1265}` (`0` diffs)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `15,911 -> 14,646` (`-1,265`)
  - `located`: `141`
  - `decompiled`: `9,451 -> 10,716` (`+1,265`)
  - `spec_ready`: `31,279`
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same grading boundary as `E7023`–`E7026`: unvisited local branches remain explicitly bounded and are recorded as `DECOMPILED` rather than `SPEC_READY`.
- **Next steps:** Build Linked Scale Engine v4 excluding non-maturity static annotation tables (`camera-build-xrefs.jsonl`, `zve10-function-names.tsv`, `service-roots.tsv`, `mode-activity.tsv`) from `cited` so the `7,500` annotation-listed `UNMAPPED` `9R` functions are proved, and build the 6-binary linked Unicorn `S9R` tag consumer replay suite.
