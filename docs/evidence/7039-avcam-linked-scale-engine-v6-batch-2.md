# E7039: Linked Unicorn Function Scale Engine v6 Batch 2 — Cross-Shard & Interior Call-Site Citation Unblocking (`587` contracts: `209 UNMAPPED -> SPEC_READY`, `378 UNMAPPED -> DECOMPILED`)

- **Date:** 2026-11-30
- **Status:** Verified offline (4-phase genuine `osal_uipc.ko` + 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`, `0` verification diffs across all `1,011` combined Linked v6 rows)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7038`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Tools and ledgers updated/added:**
  - `tools/research/avcam_linked_v5_specs.py` (`s9r_credited_addresses`)
  - `tools/research/avcam_linked_v6_specs.py` (`examine_row_v6`)
  - `docs/avcam-map/linked-v6-functions-2.jsonl` (`209` `UNMAPPED -> SPEC_READY` rows, `138,594` bytes, SHA-256: `684c2f837a90b28d12bb5f8bd1b1c3166c39eaad60509e540e076a0975ee2133`)
  - `docs/avcam-map/linked-v6-decompiled-functions-2.jsonl` (`378` `UNMAPPED -> DECOMPILED` rows, `295,708` bytes, SHA-256: `59e081f6d30ee1b4f107e5db34bc9b5f137e8b296f31bc2cb6f4005d12d939ae`)

## 2. Citation-Scope Refinement

Auditing the `1,879` non-Slot4 `already-cited` rejections in `E7038` identified two false-positive sources:
1. Bulk skeleton/denominator commits (`>= 5` shard JSON files modified together) had pulled `docs/avcam-map/shards/S1A..S2F.json` into `s9r_credited_addresses`, blocking `564` `S9R` functions whose addresses were mentioned only as cross-shard callees/callers in `S1A..S2F` notes.
2. Checking prose citations across the entire caller body `[entry_va, last_pc + last_sz)` caused interior `BL` call-site addresses (`site_va`, not indexed function starts) printed in evidence tables to block `195` uncredited caller functions. Narrowing prose checks to the function-start window `[min(entry_va, va) - 2, va + 4)` (while retaining full VA/entry disjointness across all JSONL function ledgers) unlocks `587` disjoint `9R` contracts outside `[0x63aa0000, 0x63c40000)`.

## 3. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v6_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v6-*.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl docs/avcam-map/linked-v3-functions-*.jsonl docs/avcam-map/linked-v3-decompiled-functions-*.jsonl docs/avcam-map/linked-v4-functions-1.jsonl docs/avcam-map/linked-v4-decompiled-functions-*.jsonl docs/avcam-map/linked-v5-functions-1.jsonl docs/avcam-map/linked-v5-decompiled-functions-1.jsonl `
  --already-upgraded docs/avcam-map/linked-v4-upgrades-1.jsonl docs/avcam-map/linked-v5-upgrades-1.jsonl `
  --jobs 12
```

- Output:
  `verified 1011 linked_v6 ledger rows: {('9R', 'UNMAPPED', 'DECOMPILED'): 646, ('9R', 'UNMAPPED', 'SPEC_READY'): 212, ('9R', 'DECOMPILED', 'SPEC_READY'): 153}`

## 4. Shard `9R` and Overall Maturity Impact

- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `2,458 -> 1,871` (`-587`; `96.70%` of all `56,782` `S9R` functions mapped)
  - `located`: `141`
  - `decompiled`: `17,774 -> 18,152` (`+378`)
  - `spec_ready`: `36,409 -> 36,618` (`+209`)
  - `total`: `56,782`
- **Overall `av-cam.bin` maturity (stacked on `#851`):**
  - **`92.65390118%` -> `92.87872982%`** (`+0.22482864%`; `functions`: `82.5785%` -> `83.3279%`)
