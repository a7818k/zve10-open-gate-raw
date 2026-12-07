# E7023: 6-binary Linked Unicorn partial-branch `DECOMPILED` contracts batch 1 (`linked-decompiled-functions-1.jsonl`, 2,250 shard-9R rows)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay + full local CFG/field/callee decode, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions)
- **Ledger added:** `docs/avcam-map/linked-decompiled-functions-1.jsonl` (`1,688,220` bytes, SHA-256: `2bbfdd7e265ef290187ba9fb7ae892aeff35bcc454565410bdcee4ae7d95e0c8`)
- **Verifier:** `tools/research/avcam_linked_v2_specs.py` (`E7020`)

## 2. Grading Boundary (`DECOMPILED` vs `SPEC_READY`)

In the `E7020` 6-binary linked scan (`linked_v2_scan.json`), `9,008` uncited shard-`9R` functions pass:
- verified caller or `.rodata`/`.data` pointer-table entry witness (`WitnessBook`);
- complete local Thumb-2 CFG, conditional/switch edge, field-offset, and direct-callee decode (`decode_local_cfg_v2`, `1..480` instructions, no overlapping halfwords, no `SVC`/`UDF`); and
- at least `2` clean AAPCS-preserving runs (`PC == ret_base`, `SP` and `r4..r11` restored) in the 6-binary linked Unicorn VM with **`stub_hits == []`** and **`unhandled_ext_hits == []`**,

while leaving one or more guarded local branches unexercised (for example `liro_malloc` OOM guards, deeper multi-call subsystem state preconditions, or multi-step hardware handshakes). In accordance with repository grading invariants, these functions are **not** graded `SPEC_READY`; they are recorded as `DECOMPILED` (`0.60`) with exact `visited_insns`, `body_insns`, `direct_callees`, `clean_profiles`, and deterministic `receipt_sha256` hashes.

## 3. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v2_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-decompiled-functions-1.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl `
  --jobs 12
```

## 4. Measured Results

- **Batch 1 (`docs/avcam-map/linked-decompiled-functions-1.jsonl`):**
  - **`2,250` shard-`9R` functions** promoted `UNMAPPED -> DECOMPILED` (`0x635c6da0 .. 0x63dca3f6`)
  - Executed / decoded local instructions: **`78,484 / 144,590`** across **`25,477`** clean AAPCS-preserving runs (`0` stub hits, `0` unhandled external hits)
  - Entry-witness breakdown: `1,381` `indexed-bl`, `319` `pointer-table`, `296` `pre-prologue-bl`, `173` `data-pointer`, `81` `switch-or-vfp-caller-bl`
  - Fresh re-verification: `verified 2250 linked_v2 ledger rows: SPEC_READY={}, DECOMPILED={'9R': 2250}` (`0` diffs)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `32,458 -> 30,208` (`-2,250`)
  - `located`: `141`
  - `decompiled`: `491 -> 2,741` (`+2,250`)
  - `spec_ready`: `23,692`
  - `total`: `56,782`

## 5. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Unvisited local branches remain explicitly bounded (`visited_insns < body_insns` or missing branch edge) and are not claimed as `SPEC_READY` until original-code inputs exercising every branch are established.
- **Next steps:** Ship batches 2–4 (`linked-decompiled-functions-2..4.jsonl`) covering the remaining ~`6,700` deterministic `DECOMPILED` `9R` rows, then promote `S9R` tags via 6-binary linked Unicorn consumer replays.
