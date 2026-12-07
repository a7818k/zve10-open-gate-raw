# E7019: 4-binary linked Unicorn Function Scale Engine batch 3 (`linked-functions-3.jsonl`, 1,529 shard-9R contracts)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 4-binary linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Linked kernel modules and backup preset (`firmware.tar_unpacked`):**
  - `osal_uipc.ko` (`0x00100000`) — SHA-256: `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567`
  - `liro.ko` (`0x00120000`) — SHA-256: `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7`
  - `backup.ko` (`0x00160000`) — SHA-256: `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6`
  - `CX62600_UC2.bin` (`DEFAULT_PRESET_REL`, verified against `DEFAULT_PRESET_SHA256`)
- **Phase-0 index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions)
- **Ledger added:** `docs/avcam-map/linked-functions-3.jsonl` (`822,040` bytes, SHA-256: `dcb1313aa254e9186f24136d41e854b66057d34b4f35dc3265818fdec9f3d906`)
- **Verifier:** `tools/research/avcam_linked_specs.py` (`E7017`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-functions-1.jsonl `
  docs/avcam-map/linked-functions-2.jsonl `
  docs/avcam-map/linked-functions-3.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 3 (`docs/avcam-map/linked-functions-3.jsonl`):**
  - **`1,529` remaining disjoint shard-`9R` functions** from the v1 linked scan (`E7017`) promoted `UNMAPPED -> SPEC_READY` (`0x635c7758 .. 0x63dc99aa`)
  - Local body instructions covered: **`29,803`** (`100%` local instruction coverage across **`3,446`** clean AAPCS-preserving runs)
  - Conditional-branch histogram: `0: 1,036`, `1: 383`, `2: 77`, `3: 19`, `4: 4`, `5: 4`, `6: 2`, `7: 2`, `9: 2` (`100%` both taken and fallthrough outcomes exercised)
  - Entry-witness breakdown: `1,005` `indexed-bl`, `194` `pointer-table`, `150` `pre-prologue-bl`, `129` `data-pointer`, `51` `switch-or-vfp-caller-bl`
  - Combined linked ledgers (`linked-functions-1..3.jsonl`): **`4,579` `SPEC_READY` rows** (`verified 4579 linked ledger rows: {'9R': 4579}`, `92,208` local instructions across `10,527` clean runs; `6` scan rows skipped due to `entry_va` overlap with earlier selected rows or open non-Slot-5 PR VAs)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `40,819 -> 39,290` (`-1,529`)
  - `located`: `141`
  - `decompiled`: `491`
  - `spec_ready`: `15,331 -> 16,860` (`+1,529`)
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same stateless 4-binary linked Unicorn contract as `E7017`–`E7018`: non-executable data/scratch/MMIO mappings, `stub_hits == []` across all 209 ORIL service slots, `unhandled_ext_hits == []`, and full RAM/preset/dirty-MMIO/CPSR/FPSCR restoration before each profile run.
- **Next steps:** Build Linked Scale Engine v2 (`E7020+`) to address the `21,454` `incomplete-coverage-or-stub` candidates (vtable-rooted `this` templates, `TBB`/`TBH` table branches, `adrs_conv` physical-address translation, and honest `DECOMPILED` grading where partial branch coverage or external callbacks apply) plus batch `S9R` tag linked-Unicorn replays.
