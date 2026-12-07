# E7027: Linked Unicorn Function Scale Engine v3 (`WitnessBookV3` + VFP register hygiene) and batch 1 (`linked-v3-functions-1.jsonl`, 2,550 shard-9R contracts)

- **Date:** 2026-11-29
- **Status:** Verified offline (stateless 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Phase-0 + indirect call-graph index:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` candidate functions + `avcam_indirect apply` `19,058` `indirect_edge` rows, `E1882`) and `docs/avcam-map/service-roots.tsv` (`E1895`)
- **Tools, tests, and ledger added:**
  - `tools/research/avcam_linked_v3_specs.py`
  - `tests/test_avcam_linked_v3_specs.py`
  - `docs/avcam-map/linked-v3-functions-1.jsonl` (`1,376,867` bytes, SHA-256: `c8f01e7574e0de768636b4317ada5c02f380e5dd95cc44653bc59bd1846ec219`)

## 2. Diagnosis of `no-entry-witness` Candidates and Scale Engine v3 Architecture

A complete census of the `11,635` `no-entry-witness` shard-`9R` rows from `E7020` established that:
1. **`9,230` rows** are real Thumb-2 functions (predominantly GCC C++ `D2` base constructors/destructors and tail-called helpers) targeted by an external unconditional Thumb `B` / `B.W` alias thunk located immediately after an adjacent function's `pop {..., pc}` return (e.g. `0x63c2cbea: b.w #0x63c2cbda` where C++ vtables point at the `D1` alias thunk `0x63c2cbea` and `call_edge` only indexed `BL`/`BLX`).
2. **`879` rows** are exact targets of `indirect_edge` (`address-taken` PIC/GOT/ADR callbacks and strided pointer tables from `tools/research/avcam_indirect.py`, `E1882`) or `docs/avcam-map/service-roots.tsv` (`E1895`).
3. **`800` rows** are shrink-wrapped functions (`<= 160` bytes of fast-return guard before `push {..., lr}`) whose entry address is targeted by `call_edge`, `indirect_edge`, or an external `B`/`B.W` thunk.
4. **`526` rows** sit inside `[PC, #imm]` literal-pool words or the ARM-mode header (`< 0x635c6200`) and are deterministically rejected as non-function artifacts (`literal-pool-or-header`).

`WitnessBookV3` combines all four verified entry-witness sources while requiring every `bw-branch` witness site `s` to lie strictly outside `[entry_va, max(local_pcs)]` and outside all `[PC, #imm]` literal-pool halfwords. `LinkedHarnessV3` additionally resets `r12` and VFP `d0..d15` before every profile run so floating-point and IP-sensitive functions produce 100% chunk-invariant receipts.

## 3. Exact Scan and Verification Commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indirect apply `
  --db artifacts\analysis\avcam-map\avcam_map.sqlite `
  --image firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
  --out artifacts\analysis\avcam-indirect-90d515cf

.\venv\Scripts\python.exe -m tools.research.avcam_linked_v3_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v3-functions-1.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl `
  --jobs 12
```

## 4. Measured Results

- **Full `9R` v3 scan (`24,291` remaining rows examined; `linked_v3_scan.json` SHA-256 `5e591a5bdda9f9fed89db6b7c1e93ed7becfc4be2c7c31e62d8b09d8d0d62683`):**
  - **`7,587` `proven`** (`SPEC_READY`: `100%` `local_pcs` + `100%` conditional & switch edges + `>= 2` clean runs + `stub_hits == []`)
  - **`1,272` `decompiled`** (`DECOMPILED`: full local CFG + `>= 2` clean runs + `stub_hits == []`)
  - `7,500` `already-cited`
  - `6,396` `no-clean-runs-or-stub`
  - `1,010` `no-entry-witness-or-cfg`
  - `526` `literal-pool-or-header`
- **Batch 1 (`docs/avcam-map/linked-v3-functions-1.jsonl`):**
  - **`2,550` shard-`9R` functions** promoted `UNMAPPED -> SPEC_READY` (`0x635c7b5c .. 0x63dc780c`)
  - Local body instructions covered: **`23,080`** (`100%` local instruction coverage across **`5,626`** clean AAPCS-preserving runs)
  - Conditional/switch-branch histogram: `0: 2,406`, `1: 103`, `2: 33`, `3: 5`, `4: 3` (`100%` branch outcomes exercised)
  - Entry-witness breakdown: **`2,397` `bw-branch` (C++ constructor/destructor & tail-call alias targets)**, `96` `indirect-table`, `31` `indirect-address-taken`, `12` `indexed-bl`, `10` `shrinkwrap-bl`, `3` `pointer-table`, `1` `pre-prologue-bl`
  - Fresh re-verification: `verified 2550 linked_v3 ledger rows: SPEC_READY={'9R': 2550}, DECOMPILED={}` (`0` diffs)
- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `23,498 -> 20,948` (`-2,550`)
  - `located`: `141`
  - `decompiled`: `9,451`
  - `spec_ready`: `23,692 -> 26,242` (`+2,550`)
  - `total`: `56,782`

## 5. Assumptions, Boundaries, and Next Steps

- **Assumptions & boundaries:** Every `bw-branch` witness site is verified to lie strictly outside the target function's reachable CFG (`[entry_va, max(local_pcs)]`) and outside all `[PC, #imm]` literal pools; all data, scratch, `.rodata`, `.bss`, alias, and MMIO regions remain non-executable (`stub_hits == []`, `unhandled_ext_hits == []`).
- **Next steps:** Ship batches 2–3 (`linked-v3-functions-2..3.jsonl`, remaining `5,037` `SPEC_READY` rows) and `linked-v3-decompiled-functions-1.jsonl` (`1,272` `DECOMPILED` rows), then audit the `7,500` annotation-cited `UNMAPPED` functions and `246` `S9R` tags.
