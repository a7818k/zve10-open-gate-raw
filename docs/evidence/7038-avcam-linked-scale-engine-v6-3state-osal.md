# E7038: Linked Unicorn Function Scale Engine v6 — 3-State `osal_uipc.ko` Replay & Wide/Switch/Prologue Decode (`424` contracts: `3 UNMAPPED -> SPEC_READY`, `153 DECOMPILED -> SPEC_READY`, `268 UNMAPPED -> DECOMPILED`)

- **Date:** 2026-11-30
- **Status:** Verified offline (3-state `osal_uipc.ko` + 6-binary cross-linked Unicorn replay, `stub_hits == []`, `unhandled_ext_hits == []`, `0` verification diffs across all `424` Linked v6 rows)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7037`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Tools, tests, and ledgers added:**
  - `tools/research/avcam_linked_v6_specs.py`
  - `tests/test_avcam_linked_v6_specs.py`
  - `docs/avcam-map/linked-v6-functions-1.jsonl` (`3` `UNMAPPED -> SPEC_READY` rows, `2,105` bytes, SHA-256: `beab625165e6089b76d73dca1cb7d9e95780fb2ac476730e294f340186edcda4`)
  - `docs/avcam-map/linked-v6-upgrades-1.jsonl` (`153` `DECOMPILED -> SPEC_READY` rows, `114,974` bytes, SHA-256: `86993d6b7237d71e024c00e737cd75c39aa82b17e56bf2ac99289b8951f44024`)
  - `docs/avcam-map/linked-v6-decompiled-functions-1.jsonl` (`268` `UNMAPPED -> DECOMPILED` rows, `199,600` bytes, SHA-256: `144a059e5353fce0dee49c650e017747b7ed55dd657c47fcf4bbc9498e4d5c29`)

## 2. Scale Engine v6 Architecture

1. **Four-phase genuine `osal_uipc.ko` execution (`LinkedHarnessV6`):** Combines State 0 (pre-`k_uipc_init`), State 1 (initialized `k_uipc_init` + `k_osal_init` pools with unregistered target queues), State 2A (observed queues dynamically registered with `av-cam.bin` `ret0` peer callback + signaled semaphores), and State 2B (observed sync queues registered with `av-cam.bin` `ret1` peer callback for nonzero peer-reply status arms), upgrading `153` `DECOMPILED` functions to `SPEC_READY` (`7,599 / 7,599` local instructions covered `100%`, `stub_hits == []`).
2. **4,096-instruction wide CFG, indirect-switch, and prologue-CFG decode:** Extends decoding across caller-witnessed functions with `961..4,096` instructions (`3` `SPEC_READY` across `3,473 / 3,473` instructions + `DECOMPILED` rows), caller-witnessed indirect jump-table switch functions (`DECOMPILED_SWITCH_CFG`), and uncalled `push {..., lr}` Thumb-2 prologue functions outside literal pools (`prologue-cfg`, capped at `DECOMPILED` per `E2850`), strictly excluding `[0x63aa0000, 0x63c40000)` for zero conflict with concurrent Slot 4 PRs (`#840`, `#846`).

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
  `verified 424 linked_v6 ledger rows: {('9R', 'UNMAPPED', 'DECOMPILED'): 268, ('9R', 'DECOMPILED', 'SPEC_READY'): 153, ('9R', 'UNMAPPED', 'SPEC_READY'): 3}`

## 4. Shard `9R` and Overall Maturity Impact

- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `2,729 -> 2,458` (`-271`)
  - `located`: `141`
  - `decompiled`: `17,659 -> 17,774` (`+268 - 153 = +115`)
  - `spec_ready`: `36,253 -> 36,409` (`+3 + 153 = +156`)
  - `total`: `56,782`
- **Overall `av-cam.bin` maturity (stacked on `#847`):**
  - **`92.53781010%` -> `92.65390738%`** (`+0.11609728%`; `functions`: `82.1915%` -> `82.5784%`)
