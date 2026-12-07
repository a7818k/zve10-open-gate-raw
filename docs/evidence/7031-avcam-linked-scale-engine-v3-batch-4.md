# E7031: Linked Unicorn Function Scale Engine v3 exact body-extent unblocking and batch 4 (`linked-v3-functions-4.jsonl`, 1,472 shard-9R contracts)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7027`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Tool update & ledger added:**
  - `tools/research/avcam_linked_v3_specs.py` (exact reachable `[entry_va, last_pc + last_sz)` citation bound + caller/annotation unblocking)
  - `docs/avcam-map/linked-v3-functions-4.jsonl` (`863,714` bytes, SHA-256: `58bd05efcd6a02373ceff8a87874c62759e9dfd6f45d4a80add57bb948384a49`)

## 2. Root Cause of False `already-cited` Skips

Auditing the `7,500` `already-cited` rows in `E7027` against `S9R_residue.json` (`793` manual non-ledger functions) revealed three purely mechanical over-exclusions:
1. `leaf-functions.jsonl` and `setting-functions.jsonl` were still scanned as prose text, causing every `"caller"` / `"site"` VA recorded inside them to block callers of already-proven leaf/setting functions even though the rows' own `"va"` and `"entry_va"` are already excluded via `--prior`.
2. Non-maturity static/live reference tables (`camera-build-xrefs.jsonl`, `service-roots.tsv`, `mode-activity.tsv`, `zve10-function-names.tsv`, `live-bss-pointers.tsv`, `live-mmio-*.jsonl`) and `S9R_residue.json` `LOCATED` tag-string PIC site notes (which explicitly state `functions untouched`) blocked uncounted functions; every manual function promotion remains protected because all `docs/evidence/*.md`, `tests/*.py`, `docs/map/*`, and `S9R_residue.json["notes"]` stay in `cited`.
3. Passing `va + size` instead of `last_pc + last_sz` to `_range_cited` overlapped the **next** function's pre-prologue `entry_va_next` inside `[last_pc + last_sz, va + size)`.

Fixing these three bounds unlocked `1,476` additional `SPEC_READY` and `1,419` `DECOMPILED` shard-`9R` functions (`linked_v3_scan.json` SHA-256 `53a158589c2934ac1b462a382b18e38f4daf024f1edf4dbc529581d99d2ca6af`).

## 3. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v3_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v3-functions-1.jsonl `
  docs/avcam-map/linked-v3-functions-2.jsonl `
  docs/avcam-map/linked-v3-functions-3.jsonl `
  docs/avcam-map/linked-v3-functions-4.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl docs/avcam-map/linked-v3-decompiled-functions-1.jsonl `
  --jobs 12
```

## 4. Measured Results

- **Batch 4 (`docs/avcam-map/linked-v3-functions-4.jsonl`):**
  - **`1,472` shard-`9R` functions** promoted `UNMAPPED -> SPEC_READY` (`0x635ccc58 .. 0x63dca6dc`)
  - Local body instructions covered: **`37,209`** (`100%` local instruction coverage across **`4,675`** clean AAPCS-preserving runs)
  - Conditional/switch-branch histogram: `0: 1,045`, `1: 308`, `2: 80`, `3: 25`, `4: 6`, `5: 5`, `6: 1`, `7: 2` (`100%` branch outcomes exercised)
  - Entry-witness breakdown: `550` `indexed-bl`, `234` `pointer-table`, `182` `indirect-table`, `173` `pre-prologue-bl`, `164` `bw-branch`, `112` `data-pointer`, `31` `switch-or-vfp-caller-bl`, `12` `indirect-address-taken`, `11` `shrinkwrap-bl`, `3` `service-root`
  - Combined Linked v3 `SPEC_READY` ledgers (`linked-v3-functions-1..4.jsonl`): **`9,059` `SPEC_READY` rows** (`verified 9059 linked_v3 ledger rows: SPEC_READY={'9R': 9059}, DECOMPILED={}`)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `14,646 -> 13,174` (`-1,472`)
  - `located`: `141`
  - `decompiled`: `10,716`
  - `spec_ready`: `31,279 -> 32,751` (`+1,472`)
  - `total`: `56,782`

## 5. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** All `docs/evidence/*.md` records, `tests/*.py` suites, `docs/map/*`, and `S9R_residue.json["notes"]` remain strictly excluded by `cited` alongside every `--prior` ledger's `va` and `entry_va`.
- **Next steps:** Ship `linked-v3-decompiled-functions-2.jsonl` (`~1,415` newly unblocked `DECOMPILED` `9R` rows), then promote the remaining `S9R` tags via 6-binary linked Unicorn consumer replays.
