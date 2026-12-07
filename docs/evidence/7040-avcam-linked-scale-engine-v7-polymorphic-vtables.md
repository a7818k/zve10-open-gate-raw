# E7040: Linked Unicorn Function Scale Engine v7 — Polymorphic Sony C++ Base-Vtable + 4-Phase OSAL Replay (`1,550` `DECOMPILED -> SPEC_READY` upgrades, crossing `93.20%` overall maturity)

- **Date:** 2026-11-30
- **Status:** Verified offline (polymorphic `av-cam.bin` C++ base-vtable + 4-phase genuine `osal_uipc.ko` 6-binary linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`, `0` verification diffs across all `1,550` rows)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7038`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Tools, tests, and ledger added:**
  - `tools/research/avcam_linked_v7_specs.py`
  - `tests/test_avcam_linked_v7_specs.py`
  - `docs/avcam-map/linked-v7-upgrades-1.jsonl` (`1,550` `DECOMPILED -> SPEC_READY` rows, VA `0x635e3410..0x63dc7046`, `1,050,249` bytes, SHA-256: `e71b2665406aeff8a9d1d1cca142181f6743fc6e5a3582a0c02ffcccf427823b`)

## 2. Scale Engine v7 Architecture

Earlier engines (`v2`–`v6`) only populated a C++ `vptr` at `[p0]` when the target function's own entry witness was a `.rodata`/`.data` `pointer-table` slot, leaving polymorphic client functions (`witness.kind == 'bl'` or `'bw-branch'`) that invoke virtual methods on an interface/handle parameter (`r0->vptr->method()`, `r1->vptr->method()`, or shrink-wrapped pre-prologue `r3 = r1->vptr`) faulting on non-executable pointer scratch (`0x00024000` / `0x00034000`).

`LinkedHarnessV7` pairs `LinkedHarnessV6`'s 4-phase genuine `osal_uipc.ko` execution with two genuine `av-cam.bin` C++ base/dummy vtables on `(p0, p1, p2, p3, low_lvl1, low_lvl2)` and pre-prologue `r3`:
1. **`VT_BX_35 = 0x644E6370`:** 35-slot (`140`-byte) `av-cam.bin` C++ vtable whose entries point to genuine `bx lr` Thumb methods in `.text` (`0x63c169c8..`), returning `this != 0` on virtual pointer/handle getters.
2. **`VT_RET0_10 = 0x644F8748`:** 10-slot `av-cam.bin` C++ vtable whose entries point to genuine `movs r0, #0; bx lr` Thumb methods in `.text`, returning `0` (`E_OK` / `NULL`) on virtual status/query methods.

All executed instructions are 100% original `av-cam.bin` and `.ko` firmware bytes (`stub_hits == []`, `unhandled_ext_hits == []`), strictly excluding `[0x63aa0000, 0x63c40000)` for zero conflict with concurrent Slot 4 PRs (`#840`, `#846`, `#855`).

## 3. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v7_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v7-upgrades-1.jsonl `
  --prior docs/avcam-map/*functions*.jsonl `
  --already-upgraded docs/avcam-map/linked-v4-upgrades-1.jsonl docs/avcam-map/linked-v5-upgrades-1.jsonl docs/avcam-map/linked-v6-upgrades-1.jsonl `
  --jobs 12
```

- Output:
  `verified 1550 linked_v7 ledger rows: {('9R', 'DECOMPILED', 'SPEC_READY'): 1550}`

## 4. Shard `9R` and Overall Maturity Impact

- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `1,871`
  - `located`: `141`
  - `decompiled`: `18,152 -> 16,602` (`-1,550`)
  - `spec_ready`: `36,618 -> 38,168` (`+1,550`; `31,268 / 31,268` local instructions covered `100%` across `4,798` clean runs)
  - `total`: `56,782`
- **Overall `av-cam.bin` maturity (stacked on `#853`):**
  - **`92.87875672%` -> `93.19865789%`** (`+0.31990117%`; `functions`: `83.3280%` -> `84.3943%`)
