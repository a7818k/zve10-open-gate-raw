# E5014: `av-cam.bin` Shard `9R` Slot-3 VA-Band (`0x63900000..0x63aa0000`) `105` `UNMAPPED` Sweep & `67` `SPEC_READY` Upgrades (`172` Functions)

- **ID:** `E5014`
- **Date:** `2026-11-30`
- **Status:** `verified`
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`SESSION_SLOT: 3` assigned VA band `0x63900000..0x63aa0000`)
- **Extends:** `E5011`, `E5013`, `E6012`, `E6017`, and `E7042`

## Claim

Strict full-extent `[va, va + size)` `UNMAPPED` sweep and 4-State OSAL (`k_uipc_init` + `k_osal_init`) + 8-KiB genuine-`.text` wide-ops (`0x20320000..0x20326000`) + relocated `.data` Itanium C++ vtable concolic Unicorn verification on Sony ILCE-6400 v2.00 `av-cam.bin` (`90d515cf…`, ORIL base `0x635c6000`):

1. Sweeps **`105`** strict zero-evidence-overlap `push`-prologue `UNMAPPED` Shard-`9R` functions in `[0x63900000, 0x63aa0000)` (`0x63920e34..0x63a9a81c`, `5,610` decoded instructions, strictly disjoint from `PR #889` `linked-v9-*`) into `docs/avcam-map/s3-band-functions-1.jsonl` (**`4` `UNMAPPED -> SPEC_READY`** + **`101` `UNMAPPED -> DECOMPILED`**).
2. Upgrades **`67`** prior `DECOMPILED` Shard-`9R` functions in `[0x63900000, 0x63aa0000)` (`0x63905936..0x63a9abec`, `2,417` instructions, `115` conditional branches, `242` clean AAPCS-preserving runs, strictly disjoint from all tracked `*upgrades*.jsonl` ledgers including `linked-v8-upgrades-1.jsonl` and `PR #889` `linked-v9-upgrades-1.jsonl`) to **`SPEC_READY`** (`100.00%` local instruction and conditional-branch edge coverage, `stub_hits == []`, `unhandled_ext_hits == []`) in `docs/avcam-map/s3-band-upgrades-1.jsonl`.

## Input & Tool Identities

| Input / Tool | Path / Module | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| Verification suite | `python -m unittest tests.test_avcam_s9r_s3_band_unmapped_and_upgrades -v` | Unicorn ARM/Thumb + Capstone |

## Method & Promoted Ledgers (`172` Functions)

1. **`docs/avcam-map/s3-band-functions-1.jsonl` (`105` strict full-extent `UNMAPPED` functions in `[0x63900000, 0x63aa0000)`):**
   - Excludes every function in any existing `*functions*.jsonl` ledger (and in-flight `PR #889` `linked-v9-*`) and every function whose `[va, va + size)` extent overlaps any `0x63xxxxxx` address cited in `docs/evidence/*.md` (preserving `located: 141` untouched).
   - **`4` `UNMAPPED -> SPEC_READY`** (`0x639493d0`, `0x639f6068`, `0x63a80720`, `0x63a8d6d8`): `100.00%` local instruction and conditional-branch edge coverage across `>= 2` clean AAPCS-preserving runs with SHA-256 execution receipts (`0x63a80720` also verified offline as a verbatim 56-byte `__cxa_atexit` `0x63ab27c4` static constructor initializer for `.bss` singleton `0x643a6484`).
   - **`101` `UNMAPPED -> DECOMPILED`**: verified genuine `push`-prologue Thumb-2 bodies (`5,610` decoded instructions across `tbb`/`tbh` switch dispatchers and `> 240`-instruction bodies missed by `decode_local_cfg_v2`'s default window) with decoded stack-frame sizes, struct field accesses, direct callees, and `body_sha256`.
2. **`docs/avcam-map/s3-band-upgrades-1.jsonl` (`67` `DECOMPILED -> SPEC_READY` upgrades in `[0x63900000, 0x63aa0000)`):**
   - Cold-verified `100.00%` local instruction (`2,417 / 2,417`) and conditional-branch (`115`) coverage across `242` clean 4-State OSAL + Wide-Ops + `.bss`-probed Unicorn runs (`stub_hits == []`, `unhandled_ext_hits == []`, exact `receipt_sha256` match).
   - Updates `S9R_residue.json` `functions`: `unmapped: 1,612 -> 1,507`, `located: 141`, `decompiled: 15,463 -> 15,497`, `spec_ready: 39,566 -> 39,637` (`56,782` total; `94.40662602% -> 94.45378480%`).

## Reproducibility & Guardrails

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s3_band_unmapped_and_upgrades tests.test_avcam_linked_v4_specs tests.test_avcam_linked_v7_specs -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## Boundaries & What Is Not Established

- Remaining `DECOMPILED` functions in `[0x63900000, 0x63aa0000)` whose branches require multi-field C++ invariants or larger `> 520`-byte switch states remain `DECOMPILED` for subsequent batches; functions outside `[0x63900000, 0x63aa0000)` are untouched.
