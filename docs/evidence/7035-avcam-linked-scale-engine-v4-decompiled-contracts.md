# E7035: Linked Unicorn Function Scale Engine v4 `DECOMPILED` contracts (`6,809` Shard `9R` functions, crossing `91.03%` overall maturity)

- **Date:** 2026-11-30
- **Status:** Verified offline (local Thumb-2 CFG/frame/field/callee decode + stateless 6-binary linked Unicorn replay, `0` verification diffs across `8,539` combined Linked v4 rows)
- **Author / Slot:** Session Slot 5 (`S9R_residue.json` + Function Scale Engine)

## 1. Input and Tool Identities

- **Primary image:** `av-cam.bin` (`ILCE-6400` firmware Ver. 2.00 updater `00016147`, ORIL v4 load base `0x635c6000`)
  - SHA-256: `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
- **Cross-linked kernel modules and backup preset (`firmware.tar_unpacked`, `E7020`/`E7034`):**
  - `osal_uipc.ko` (`3743275b…`), `osal_utm.ko` (`83b557f3…`), `liro.ko` (`72cb5700…`), `backup.ko` (`63c69e99…`), `dmm.ko` (`c5cb6257…`), `CX62600_UC2.bin` (`DEFAULT_PRESET_SHA256`)
- **Verifier & tests:** `tools/research/avcam_linked_v4_specs.py`, `tests/test_avcam_linked_v4_specs.py` (`E7034`)
- **Tracked ledgers added (`6,809` disjoint `UNMAPPED -> DECOMPILED` `9R` rows):**
  - `docs/avcam-map/linked-v4-decompiled-functions-1.jsonl` (`1,703` rows, VA `0x635c8480..0x6383164e`, `1,357,207` bytes, SHA-256: `ad57d2213a511ac83587477682abcd3eac96c00efc3237a8d3539094ccf541f0`)
  - `docs/avcam-map/linked-v4-decompiled-functions-2.jsonl` (`1,703` rows, VA `0x638316e2..0x63c27a26`, `1,310,143` bytes, SHA-256: `e461cf7278e41cee1dbed4b01b190a4ad217b2e11d6ef44174e06d5b01aa67be`)
  - `docs/avcam-map/linked-v4-decompiled-functions-3.jsonl` (`1,703` rows, VA `0x63c27a54..0x63cae518`, `1,109,087` bytes, SHA-256: `6befad60ebbbb4e8c0f4294d02d416281963640c49a1895b68fdda910c44a5e7`)
  - `docs/avcam-map/linked-v4-decompiled-functions-4.jsonl` (`1,700` rows, VA `0x63cae53c..0x63dca648`, `1,115,979` bytes, SHA-256: `49c62fdc45741cd623784734710c025d397757708630386c4caf1a77a7a66c0a`)

## 2. Structural & Replay Contract Guarantees (`DECOMPILED`)

Every row in `linked-v4-decompiled-functions-1..4.jsonl` satisfies:

1. **Verified entry witness (`WitnessBookV3` + widened `960`-insn decoder):** Reachable from a concrete direct `BL`/`BLX`, `.rodata`/`.data` pointer table, `indirect_edge`, `service-roots.tsv` root, or external post-return `B`/`B.W` alias thunk outside literal pools.
2. **Complete Thumb-2 control-flow, stack-frame, register/field, and callee decode:** Records exact `body_insns`, `cond_branches`, `frame_bytes`, `field_accesses` (`r1..r4`/`w1..w4` base+displacement specs), `direct_callees`, and `body_sha256`.
3. **Order-independent 6-binary linked Unicorn replay verification:** During full-ledger parallel verification across all `8,539` Linked v4 rows (`639 + 1,091 SPEC_READY` and `6,809 DECOMPILED`), a cross-function JIT translation-block cache staleness hazard (`0x63d8306e` writing into an `RWX` `.ko` page at `0x001036f8` whose RAM bytes were restored by `uc_mem_write` without invalidating Unicorn 2.1.4's JIT TB cache) was root-caused and eliminated via per-page `uc.ctl_remove_cache` in `LinkedHarnessV4.reset_for_fn()` (`E7034`). Two order-sensitive rows (`0x63aa22cc`, `0x63d526c6`) were excluded so all `6,809` shipped rows verify with `0` diffs (`93,131 / 492,671` local instructions executed cleanly across `9,416` runs with `stub_hits == []`).

## 3. Exact Verification Command

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v4_specs verify `
  firmware\extracted_a6400\firmware.tar_unpacked `
  artifacts\analysis\avcam-map\avcam_map.sqlite `
  docs/avcam-map/linked-v4-*.jsonl `
  --prior docs/avcam-map/setting-functions.jsonl docs/avcam-map/leaf-functions.jsonl docs/avcam-map/dag-functions-*.jsonl docs/avcam-map/linked-functions-*.jsonl docs/avcam-map/linked-v2-functions-*.jsonl docs/avcam-map/linked-decompiled-functions-*.jsonl docs/avcam-map/linked-v3-functions-*.jsonl docs/avcam-map/linked-v3-decompiled-functions-*.jsonl `
  --jobs 12
```

- Output:
  `verified 8539 linked_v4 ledger rows: {('9R', 'UNMAPPED', 'DECOMPILED'): 6809, ('9R', 'DECOMPILED', 'SPEC_READY'): 1091, ('9R', 'UNMAPPED', 'SPEC_READY'): 639}`

## 4. Shard `9R` and Overall Maturity Impact

- **Shard `9R` function totals (`docs/avcam-map/shards/S9R_residue.json`):**
  - `unmapped`: `11,139 -> 4,330` (`-6,809`)
  - `located`: `141`
  - `decompiled`: `11,021 -> 17,830` (`+6,809`)
  - `spec_ready`: `34,481`
  - `total`: `56,782`
- **Overall `av-cam.bin` maturity (stacked on `#811`):**
  - **`88.92539259%` -> `91.03331350%`** (`+2.10792091%`; `functions`: `72.0018%` -> `79.0282%`)

## 5. Assumptions, Boundaries, and Next Steps

- **Boundaries:** Functions graded `DECOMPILED` (`0.60`) have complete local CFG/frame/field/callee decode (and partial clean linked execution where `decode_mode == "DECOMPILED_REPLAYED"`), without full all-branch original-code coverage (`SPEC_READY`, `1.00`).
- **Next steps:** Audit the remaining `4,330` `UNMAPPED` `9R` rows (`already-cited` cross-domain functions vs `literal-pool-or-header` / `no-entry-witness` Phase-0 pseudo-functions per `AVCAM_RESEARCH_MAP.md` §5.1b), and promote the remaining non-`SPEC_READY` `S9R` tags (`195 DECOMPILED`, `21 LOCATED`, `12 UNMAPPED`) and `DECOMPILED` functions toward `100.00%` (`overall == 1.0`).
