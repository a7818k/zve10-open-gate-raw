# E7018: 4-binary linked Unicorn Function Scale Engine batch 2 (`linked-functions-2.jsonl`, 1,550 shard-9R contracts)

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
- **Ledger added:** `docs/avcam-map/linked-functions-2.jsonl` (`839,562` bytes, SHA-256: `2f7f30de8efbe3d23c203e5f126d23997ea621e89d1f95d02102ae8c4ef890c9`)
- **Verifier:** `tools/research/avcam_linked_specs.py` (`E7017`)

## 2. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-functions-1.jsonl `
  docs/avcam-map/linked-functions-2.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl `
  --jobs 12
```

## 3. Measured Results

- **Batch 2 (`docs/avcam-map/linked-functions-2.jsonl`):**
  - **`1,550` shard-`9R` functions** promoted `UNMAPPED -> SPEC_READY` (`0x635dab04 .. 0x63dc9b02`)
  - Local body instructions covered: **`32,417`** (`100%` local instruction coverage across **`3,637`** clean AAPCS-preserving runs)
  - Conditional-branch histogram: `0: 1,058`, `1: 384`, `2: 79`, `3: 17`, `4: 6`, `5: 3`, `6: 1`, `7: 2` (`100%` both taken and fallthrough outcomes exercised)
  - Entry-witness breakdown: `1,016` `indexed-bl`, `201` `pointer-table`, `160` `pre-prologue-bl`, `119` `data-pointer`, `52` `switch-or-vfp-caller-bl`, `2` `code-literal-pointer`
  - Combined linked ledgers (`linked-functions-1..2.jsonl`): **`3,050` `SPEC_READY` rows** (`verified 3050 linked ledger rows: {'9R': 3050}`, strictly disjoint from all prior function ledgers and open non-Slot-5 PR VAs)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `42,369 -> 40,819` (`-1,550`)
  - `located`: `141`
  - `decompiled`: `491`
  - `spec_ready`: `13,781 -> 15,331` (`+1,550`)
  - `total`: `56,782`

## 4. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Same stateless 4-binary linked Unicorn contract as `E7017`: non-executable data/scratch/MMIO mappings, `stub_hits == []` across all 209 ORIL service slots, `unhandled_ext_hits == []`, and full RAM/preset/dirty-MMIO/CPSR/FPSCR restoration before each profile run. No hardware interrupt timing or multi-core concurrency is claimed.
- **Next steps:** Ship batch 3 (`linked-functions-3.jsonl`) covering the remaining ~`1,535` proven `9R` contracts from `linked_scan.json`, then extend `avcam_linked_specs.py` to vtable-rooted `this` templates and `adrs_conv` physical-address translation.
