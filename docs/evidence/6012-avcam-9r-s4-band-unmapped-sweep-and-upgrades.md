# E6012 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) `UNMAPPED` Sweep & `SPEC_READY` Upgrades (`271` Functions)

- **Date:** 2026-11-30
- **Status:** `SPEC_READY` / `DECOMPILED` (`235` strict full-extent `UNMAPPED` Shard-9R functions in `[0x63aa0000, 0x63c40000)` promoted to `9 SPEC_READY + 226 DECOMPILED` in `docs/avcam-map/s4-band-functions-1.jsonl`, plus `36` prior `DECOMPILED` Shard-9R functions in `[0x63aa0000, 0x63c40000)` upgraded to `SPEC_READY` in `docs/avcam-map/s4-band-upgrades-1.jsonl`; `S9R` `unmapped: 4,330 -> 4,095`, `decompiled: 17,830 -> 18,020`, `spec_ready: 34,481 -> 34,526`)
- **Domain:** `9R` (`docs/avcam-map/shards/S9R_residue.json`, Slot-4 VA band `0x63aa0000..0x63c40000`)
- **Maturity Delta:** `91.54311024% -> 91.62514794%` (`+0.08203770%` overall; `functions: 79.3204% -> 79.5939%`)

## 1. Input & Tool Identities

| Input / Tool | Path / Version | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`38,940` B) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `osal_utm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_utm.ko` | Linked in `LinkedHarnessV3` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`65,276` B, `209`-slot service table) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` (`73,860` B) | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` (`84,896` B) | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| Runtime | Python 3.12+, Unicorn 2.1.4 (`LinkedHarnessV3`), Capstone 5.x | `tests/test_avcam_s9r_s4_band_unmapped_and_upgrades.py` |

## 2. Root Cause of Remaining Slot-4 VA-Band `UNMAPPED` & `DECOMPILED` Gaps

1. **`.rodata` C++ vtables below `0x63dea000` (`0x63dc8000..0x63dea000`) & zero-initialized C++ member pointers:**
   - Static `libstdc++` and early application vtables sit in `0x63dc8000..0x63dea000` below `avcam_linked_v2_specs.py`'s `CODE_END = 0x63dea000` threshold, leaving `235` genuine `push`-prologue Thumb-2 functions in `[0x63aa0000, 0x63c40000)` (strictly disjoint across their entire `[va, va + size)` extent from all `.jsonl` ledgers and all prior evidence citations) without a `WitnessBookV3`/`V4` entry witness (including C++ deleting destructors such as `0x63aa1f34` and `0x63aa4518` calling `operator delete` `0x63ab27b0 -> liro.ko kfree 0x635dd35c`, `> 960`-byte bodies, and `TBB`/`TBH` switch dispatchers).
   - Furthermore, filling `p0..p3` exclusively with `tmpl_to_lvl1` (`0x20050000`) placed non-null data addresses into optional callback/codecvt member fields (such as `std::ios_base::_M_callbacks` at `[r0 + 0x18]` in `0x63ab39e8` and `std::basic_filebuf::_M_codecvt` at `[r4 + 0x1f0]` in `0x63aa38f8`), causing `blx` into non-executable scratch memory (`UC_ERR_FETCH_PROT`) instead of taking the genuine null-callback path.
2. **Boot-initialized `.bss` scalar globals (`0x64100000..0x644d3380`):**
   - Lazy-singleton and flag-gated functions in `[0x63aa0000, 0x63c40000)` (such as `0x63aa205c`, which checks `[0x643a8da8] == 0` before calling `0x63aa203c` to initialize `0x63e37578`) only executed their post-boot cached branch when `.bss` globals were never probed with `{0, 1, 2, 0xFFFFFFFF}`.

## 3. Promoted Ledgers & Contracts (`271` Functions)

1. **`docs/avcam-map/s4-band-functions-1.jsonl` (`235` strict full-extent `UNMAPPED` functions in `[0x63aa0000, 0x63c40000)`):**
   - **`9` `UNMAPPED -> SPEC_READY`:** Achieve `100.00%` local instruction and conditional-branch edge coverage across `>= 2` clean AAPCS-preserving 6-binary linked Unicorn runs (`stub_hits == []`, `unhandled_ext_hits == []`).
   - **`226` `UNMAPPED -> DECOMPILED`:** Verified genuine `push`-prologue Thumb-2 bodies with complete decoded stack-frame sizes, register/struct field read-write specifications, direct `BL`/`BLX` callee lists, `body_sha256`, and linked Unicorn execution receipts.
   - Named `s4-band-functions-1.jsonl` so `tests/test_avcam_linked_v4_specs.py` automatically includes it in `prior_paths` and enforces 100% VA disjointness against all past and future `LinkedScaleEngine` batches.
2. **`docs/avcam-map/s4-band-upgrades-1.jsonl` (`36` `DECOMPILED -> SPEC_READY` upgrades in `[0x63aa0000, 0x63c40000)`):**
   - Upgrades `36` prior `DECOMPILED` ledger functions (`0x63aa205c..0x63c3ea28`, strictly disjoint from `linked-v4-upgrades-1.jsonl` and `s4-band-functions-1.jsonl`) to `100.00%` local instruction and conditional-branch edge coverage across `>= 2` clean 6-binary linked Unicorn runs (`stub_hits == []`).

## 4. Verification Commands & Boundaries

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_unmapped_and_upgrades tests.test_avcam_linked_v4_specs tests.test_avcam_linked_v3_specs tests.test_avcam_linked_v2_specs tests.test_avcam_linked_specs tests.test_avcam_s9r_tag_specs -v
# 17 passed live; AVCAM_BIN=__missing__ -> 2 passed + 1 skipped (offline CI)
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

- **What is not established:** Full branch closure for the `226` `DECOMPILED` functions whose remaining branches depend on concrete derived C++ sub-object vtables, multi-field invariants, or `> 1,920`-byte switch bodies, and functions outside `[0x63aa0000, 0x63c40000)`.
