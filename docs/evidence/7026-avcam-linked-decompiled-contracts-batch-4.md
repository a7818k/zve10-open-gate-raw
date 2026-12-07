# E7026: 6-binary Linked Unicorn partial-branch `DECOMPILED` contracts batch 4 (`linked-decompiled-functions-4.jsonl`, 2,211 shard-9R rows)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay + full local CFG/field/callee decode, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions)
- **Ledger added:** `docs/avcam-map/linked-decompiled-functions-4.jsonl` (`1,662,932` bytes, SHA-256: `035c8e254d1d262115ee8aa012bbf130f63cf6f4e92b8cdffb5e5d17ed8adcba`)
- **Verifier:** `tools/research/avcam_linked_v2_specs.py` (`E7020`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v2_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-decompiled-functions-4.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-1.jsonl docs/avcam-map/linked-decompiled-functions-2.jsonl docs/avcam-map/linked-decompiled-functions-3.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 4 (`docs/avcam-map/linked-decompiled-functions-4.jsonl`):**
  - **`2,211` remaining deterministic shard-`9R` functions** from `linked_v2_scan.json` promoted `UNMAPPED -> DECOMPILED` (`0x635c6f28 .. 0x63dca38a`)
  - Executed / decoded local instructions: **`77,750 / 143,685`** across **`24,841`** clean AAPCS-preserving runs (`stub_hits == []`, `unhandled_ext_hits == []`)
  - Entry-witness breakdown: `1,375` `indexed-bl`, `309` `pointer-table`, `296` `pre-prologue-bl`, `155` `data-pointer`, `76` `switch-or-vfp-caller-bl`
  - Combined `DECOMPILED` ledgers (`linked-decompiled-functions-1..4.jsonl`): **`8,960` `DECOMPILED` rows** (`309,335 / 576,906` local instructions executed across `100,696` clean runs; `verified 2211 linked_v2 ledger rows: SPEC_READY={}, DECOMPILED={'9R': 2211}`)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `25,709 -> 23,498` (`-2,211`)
  - `located`: `141`
  - `decompiled`: `7,240 -> 9,451` (`+2,211`)
  - `spec_ready`: `23,692`
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same grading boundary as `E7023`–`E7025`: unvisited local branches remain explicitly bounded and are recorded as `DECOMPILED` rather than `SPEC_READY`.
- **Next steps:** Build a 6-binary linked Unicorn consumer replay tool and test suite for the remaining `246` non-`SPEC_READY` `S9R` tags (`20%` weight), then tackle the remaining `23,498` `UNMAPPED` `9R` functions (`11,635` `no-entry-witness` + `5,818` `no-clean-runs-or-stub`).
