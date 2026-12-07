# E7020: 6-binary Linked Unicorn Function Scale Engine v2 and batch 1 (`linked-v2-functions-1.jsonl`, 2,300 shard-9R contracts)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`):**
  - `osal_uipc.ko` (`0x00100000`) — SHA-256: `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567`
  - `osal_utm.ko` (`0x00118000`) — SHA-256: `83b557f3b0da2510a1711446778befa1cf9ad8e73581813ad0b6e4e632c031e8`
  - `liro.ko` (`0x00120000`) — SHA-256: `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7`
  - `backup.ko` (`0x00160000`) — SHA-256: `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6`
  - `dmm.ko` (`0x00900000`) — SHA-256: `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f`
  - `CX62600_UC2.bin` (`DEFAULT_PRESET_REL`, verified against `DEFAULT_PRESET_SHA256`)
- **Phase-0 index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions)
- **Tools, tests, and ledger added:**
  - `tools/research/avcam_linked_v2_specs.py`
  - `tests/test_avcam_linked_v2_specs.py`
  - `docs/avcam-map/linked-v2-functions-1.jsonl` (`1,313,648` bytes, SHA-256: `d43a4c5045be5bbf13cb54f3c092398044c91d4b977e02c099f33e7c5775a9b6`)

## 2. Diagnosis of Remaining `E7017` Failures and Scale Engine v2 Architecture

Profiling a 500-row sample of the `21,454` `incomplete-coverage-or-stub` candidates from `E7017` identified five concrete root causes:

1. **Negative `this` offsets (`0x1ffff000` `UC_ERR_READ_UNMAPPED`):** Placing `p0` at the base of `0x20000000` faulted on C++ multiple-inheritance adjustments and negative displacements (`[r0, #-0x18]`). Scale Engine v2 maps `0x20000000..0x20100000` (`UC_PROT_READ | UC_PROT_WRITE` non-executable) and centers `p0..p3` at `0x20010000..0x20040000` with `0x4000` bytes of valid mapped space below and above each base.
2. **Multi-level pointer chains and C++ virtual dispatch (`0x00000000` `UC_ERR_READ_UNMAPPED` / `UC_ERR_FETCH_UNMAPPED`):** `E7017` zero-filled `priv + 0x10000` and left `[p0 + 0]` pointing at non-executable scratch. Scale Engine v2 constructs a 3-level non-executable pointer chain (`p0..p3 -> lvl1 -> lvl2 -> leaf`) and, whenever `entry_witness["kind"] == "pointer-table"`, resolves the containing `.rodata`/`.data` C++ vtable start (`find_vtable_base`) and writes that original firmware `vptr` to `[p0 + 0]` and `[lvl1 + 0]`, allowing virtual calls (`blx rX`, `bx rX`) to dispatch into real `av-cam.bin` `.text` methods with zero stubs.
3. **Cross-module `.ko` imports and remaining ORIL service slots:** Cross-linking `osal_uipc.ko`, `osal_utm.ko`, `backup.ko`, `dmm.ko`, and `liro.ko` resolves inter-module imports (`osal_*`, `Backup_read`, `dmm_direct_call`) and wires `memcpy` (slot `178`) and `CXD90045` address-translation primitives (`arch_va_to_phys`, `arch_phys_to_va`, `arch_va_to_noncache`, `arch_va_to_cache`, `outer_cache_fc_*`, slots `184..196`, backed by the non-cacheable `.data`/`.bss` alias `0xe3dd6000..0xe4a00000`), while also mapping `0xf0000000..0xfe000000` MMIO and the ARMv7 Linux `__kuser_*` helpers at `0xffff0000`.
4. **1-hop callee and GOT-indirect scalar hints + `TBB`/`TBH` switch coverage:** `scan_pcs_for_hints` extracts `[r0..r3, #off]` field offsets, sub-object offsets, and scalar `.data`/`.bss` globals (including PIC GOT-indirect singleton loads) across `local_pcs` and up to 24 instructions of direct `BL` callees, mutating only scalar fields/globals (`orig < 0x100000` or `0xFFFFFFFF`, restored immediately after each run) while preserving pointer chains. `decode_local_cfg_v2` extends `max_insns` to `480` and requires every `TBB`/`TBH` switch case target edge `(pc, arm_pc)` and every conditional branch edge to execute in `clean_edges` for `SPEC_READY`.

## 3. Exact Scan and Verification Commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v2_specs scan `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  --out C:\temp\linked-v2-scan-s5 `
  --cited-rev HEAD `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl `
  --jobs 12 `
  --shard 9R

.\venv\Scripts\python.exe -m tools.research.avcam_linked_v2_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v2-functions-1.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl `
  --jobs 12
```

## 4. Measured Results

- **Full `9R` v2 scan (`40,083` rows examined; `linked_v2_scan.json` SHA-256 `f73b9bd44cd613b0be53d187680b1888d811d201ab4cc108f3cccd8176243970`):**
  - **`6,832` `proven`** (`SPEC_READY`: `100%` `local_pcs` + `100%` conditional & switch edges + `>= 2` clean runs + `stub_hits == []`)
  - **`9,008` `decompiled`** (`DECOMPILED`: full local CFG + field/callee decode + `>= 2` clean 6-binary linked Unicorn runs with `stub_hits == []` and partial instruction/branch coverage)
  - `11,635` `no-entry-witness`
  - `6,516` `already-cited`
  - `5,818` `no-clean-runs-or-stub`
  - `274` `cfg-rejected`
- **Batch 1 (`docs/avcam-map/linked-v2-functions-1.jsonl`):**
  - **`2,300` shard-`9R` functions** promoted `UNMAPPED -> SPEC_READY` (`0x635c6bf8 .. 0x63dca1ac`)
  - Local body instructions covered: **`41,976`** (`100%` local instruction coverage across **`7,219`** clean AAPCS-preserving runs)
  - Conditional/switch-branch histogram: `0: 1,933`, `1: 235`, `2: 85`, `3: 26`, `4: 11`, `5: 4`, `6: 4`, `7: 1`, `12: 1` (`100%` branch/switch arm outcomes exercised)
  - Entry-witness breakdown: **`1,234` `pointer-table` (C++ vtable methods)**, `615` `indexed-bl`, `295` `data-pointer`, `106` `pre-prologue-bl`, `48` `switch-or-vfp-caller-bl`, `2` `code-literal-pointer`
  - Fresh re-verification: `verified 2300 linked_v2 ledger rows: SPEC_READY={'9R': 2300}, DECOMPILED={}` (`0` diffs)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `39,290 -> 36,990` (`-2,300`)
  - `located`: `141`
  - `decompiled`: `491`
  - `spec_ready`: `16,860 -> 19,160` (`+2,300`)
  - `total`: `56,782`

## 5. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** All data, scratch, `.rodata`, `.bss`, non-cacheable alias, and MMIO regions remain strictly non-executable (`UC_PROT_READ | UC_PROT_WRITE`), and any unlinked ORIL slot (`stub_hits != []`) or non-allowlisted `.ko` import (`unhandled_ext_hits != []`) rejects the candidate.
- **Next steps:** Ship the remaining `4,532` proven `SPEC_READY` `9R` contracts in `linked-v2-functions-2..3.jsonl`, followed by the `9,008` `DECOMPILED` `9R` contracts in `linked-decompiled-functions-1..4.jsonl` and batch `S9R` tag linked-Unicorn replays.
