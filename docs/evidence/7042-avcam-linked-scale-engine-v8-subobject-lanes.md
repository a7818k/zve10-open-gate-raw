# E7042: Linked Unicorn Function Scale Engine v8 — Sub-Object / Lane-Exact Patching, 256-Slot Polymorphic Vtables & Literal-`CMP` Replay (`509` `DECOMPILED -> SPEC_READY` Upgrades)

- **Date:** 2026-11-30
- **Status:** Verified offline (`6`-binary linked Unicorn 2.1.4 replay, `stub_hits == []`, `unhandled_ext_hits == []`, `0` verification diffs across all `509` rows in reverse-order worker replay)
- **Inputs & SHA-256:**
  - `av-cam.bin` (Sony ILCE-6400 Ver. 2.00 updater `00016147`, `0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, ORIL v4 base `0x635c6000`): `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
  - Paired kernel modules (`0700_part_image/dev/nflasha15_unpacked/kmod/`): `osal_uipc.ko`, `osal_utm.ko`, `liro.ko`, `backup.ko`, `dmm.ko` + `CX62600_UC2.bin`
  - Phase-0 SQLite index: `artifacts/analysis/avcam-map/avcam_map.sqlite`
- **Tools & Verification Commands:**
  - `python -m tools.research.avcam_linked_v8_specs upgrade <firmware.tar_unpacked> <avcam_map.sqlite> --jobs 12`
  - `python -m tools.research.avcam_linked_v8_specs verify <firmware.tar_unpacked> <avcam_map.sqlite> docs/avcam-map/linked-v8-upgrades-1.jsonl --prior "docs/avcam-map/*decompiled-functions*.jsonl" --already-upgraded docs/avcam-map/linked-v4-upgrades-1.jsonl docs/avcam-map/linked-v5-upgrades-1.jsonl docs/avcam-map/linked-v6-upgrades-1.jsonl docs/avcam-map/linked-v7-upgrades-1.jsonl --jobs 12`
  - `python -m unittest tests.test_avcam_linked_v8_specs -v`

## 1. Root-Cause Diagnosis of Prior `v4`–`v7` Coverage Gaps

Inspection of near-`100%` `DECOMPILED` Shard `9R` functions after `E7040` (`v7`) exposed four concrete structural limitations in earlier linked harnesses:

1. **Sub-object (`lvl1` / `lvl2` / `leaf`) memory-read blind spot (`0x20050000..0x2008FFFF`):** `LinkedHarnessV4`–`V7` filtered scratch reads with `0x20000000 <= addr < 0x20050000`, covering top-level object slots `p0..p3` (`0x20010000..0x20040000`) while ignoring every field read from dereferenced sub-objects (`lvl1 = 0x20050000`, `lvl2 = 0x20060000`, `leaf = 0x20070000`), high `.bss` addresses (`0x64A00000..0x64FFFFC0`), and own-function reads occurring after deep callees filled the fixed read buffer.
2. **Word-aligned `<I` overwrite zeroing byte/halfword lanes `+1..+3`:** Snapping `addr` to `addr & ~3` and writing `struct.pack("<I", v)` left byte lanes `+1, +2, +3` and halfword lane `+2` equal to `0` for all `v < 256` (e.g., `ldrb r3, [r6, #1]; cmp r3, #1` at `0x63707212` in `0x637071d4`), while also clobbering adjacent struct pointers.
3. **Truncated `TBB`/`TBH` arms and PC-relative `CMP` literals:** `decode_local_cfg_v2` truncated `cmp_imms` at `[:8]`, omitting `TBB`/`TBH` switch arms `>= 8` and PC-relative 32-bit magic constants (`ldr r2, [pc, #imm]; cmp r3, r2`, e.g. `0x636ccae8` in `0x636ccaa4`).
4. **35-slot vtable ceiling & `r3` struct-pointer overwrite:** `0x644E6370` (`35` slots) and `0x644F8748` (`10` slots before gap) faulted on large C++ interfaces (`+0x60..+0x3FC`), and passing the raw vtable address in `r3` broke 4-parameter functions reading `[r3, #off]` as a writable struct.

## 2. Architecture of `tools/research/avcam_linked_v8_specs.py`

`LinkedHarnessV8` extends `LinkedHarnessV7` while maintaining strict `stub_hits == []` and `unhandled_ext_hits == []` invariants:

- **Own-first sub-object & full-`.bss` live frontier discovery:** Separates direct target-function reads (`own_reads`, up to `32`) from callee reads (`callee_reads`, up to `24`) across `0x00010000..0x0005FFFF`, `0x20000000..0x2008FFFF` (`p0..p3` + `lvl1`/`lvl2`/`leaf`), `0x63dd6000..0x64FFFFC0`, and `0xF0000000..0xFEFFFFFF`, keeping `UC_HOOK_MEM_READ` live through Phases `A`–`D` so inner-branch fields unlocked mid-sweep feed Phase `E`'s 2-variable frontier combinations.
- **Post-template `1`/`2`/`4`-byte lane-exact patching & fast dirty-page reset:** Applies exact-width `_pack_width(val, rsz)` writes *after* `_prepare_scratch` and restores only mutated pages within each OSAL phase.
- **256-slot genuine-Thumb polymorphic vtables (`0x00060000` / `0x00060400`):** Populates 1 KiB vtables with genuine `av-cam.bin` Thumb leaf entries `0x63cd3030 | 1` (`bx lr`) and `0x63cd3032 | 1` (`movs r0, #0; bx lr`) while keeping `r3 = p3` (`[p3] = poly_vt`).
- **PC-relative literal `CMP` + full `TBB`/`TBH` arms + CLI `argv` + genuine `liro.ko` `del_flg`/`del_sem`:** Combines `extract_rich_constants_v8`, 1-level CLI `argv` `"1\0"` seeding, zero-struct callback guards, async + sync `osal_uipc.ko` queue registration, `del_flg`/`del_sem` `E_NOEXS` states, and `find_unsatisfiable_partition_edges`.

## 3. Verification Receipt (`docs/avcam-map/linked-v8-upgrades-1.jsonl`)

- **Candidates examined (non-Slot-4 Shard `9R` `DECOMPILED` functions):** `14,049` (excluding `[0x63aa0000, 0x63c40000)` and all prior `linked-v4..v7` + `s4-band` upgrade ledgers)
- **Verified `DECOMPILED -> SPEC_READY` upgrades:** **`509` functions** (`VA` span `0x635c6cd8 .. 0x63dca2d8`, `0` overlap with any `SPEC_READY` ledger on `origin/main` `43389d96`)
- **Instruction & clean-run totals:** **`18,687 / 18,687` local instructions (`100.00%`)** across **`3,887` clean AAPCS-preserving runs** (`stub_hits == []`, `unhandled_ext_hits == []`)
- **Reverse-order worker replay (`verify --jobs 12`):** `verified 509 v8 upgrades (0 diffs)`

## 4. Maturity Delta & Scope Boundaries

- **Shard `S9R_residue.json` functions:** `decompiled` `15,972 -> 15,463` (`-509`), `spec_ready` `39,057 -> 39,566` (`+509`), `located = 141`, `unmapped = 1,612` (`total = 56,782`; `tags` and `mmio` untouched).
- **Overall `av-cam.bin` maturity (`origin/main` `43389d96` -> `HEAD`):** `93.82596146% -> 93.93101099%` (`functions`: `85.6899% -> 86.0401%`).
- **Boundaries & What Is Not Established:**
  - Upgraded functions are proven on their original instruction bytes across all satisfiable local CFG edges in the 6-binary linked environment; live sensor/DMA timing and concurrent multi-core races on physical hardware are outside offline linked replay scope.
