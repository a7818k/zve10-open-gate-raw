# E7046: Shard 9R 7-Binary Linked Unicorn Closure of 10 Disjoint State-Machine, SA & Subsystem Tags (`95.20% -> 95.28%`)

- **Date:** 2026-11-30
- **Status:** Verified offline (whole-image Thumb-2 PIC + SQLite + `.data` table census + Cleanroom Byte-Exact Unicorn + Forward & Reverse Order-Independent 7-Binary Linked Unicorn Execution)
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`9R` tags only, strictly disjoint from open PR `#934`; `functions` counters untouched)
- **Maturity Advancement:** `95.19819257% -> 95.27840647%` (`+0.08021390%` overall; `tags`: `94.8930% -> 95.4278%`, `S9R` tags: `575 -> 585 SPEC_READY`, `31 -> 21 DECOMPILED`, `12 UNMAPPED`)

## 1. Input & Tool Identities

| Artifact / Binary | Base / Load VA | SHA-256 / Provenance |
| --- | --- | --- |
| `av-cam.bin` | `0x635C6000` (ORIL v4) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (Sony ILCE-6400 Ver. 2.00 updater `00016147`) |
| `vmlinux.bin` | `0x60108000` | `8c18b4675059dbad9a18d712d4298dfbeaa4a2b8bece8aa21af5975a33bf25e7` (`0700_part_image/dev/nflasha2`, `adrs_conv` initialized from `kemco.txt`) |
| `osal_uipc.ko`, `liro.ko`, `backup.ko`, `utimer.ko`, `dmm.ko` | `0x00100000..0x00900000` | `nflasha3_unpacked/modules/2.6.35-arm1/*.ko` + `DmmConfig.bin` + `CX62600_UC2.bin` |
| Verification Suite | `tests/test_avcam_s9r_7bin_tags_batch3.py` | Cleanroom byte-exact Unicorn (`0x63768ce4..0x63768d20`) + 7-binary forward & reverse order-independent Unicorn replay (`10` tags, `65` unique consumer functions, `104` indexed strings) |

## 2. Root-Cause Diagnosis & Contract Closure

1. **State-machine name resolvers (`0x63c19b9c`, `0x63c3ea9a`, `0x63c49e3a`) & enum-indexed transition tables (`0x6363f15c`, `0x6363f244`):**
   - All `19` `CHANGE_STATE` consumer functions (`0x6363f34c..0x639bf252`) take `(this, event_id, old_state, new_state)` where `event_id`/`state` index `.data` name pointer arrays `table[idx * 4]` (`idx in {0, 1}` rather than pointer addresses), while resolving the state-machine owner string through `[this + 0]` -> `[sub + 0]` -> `0x63c15e4a` (`ldr r0, [r0, #4]`), including wide sub-object offsets `+0x29400` (`0x6367b5de`) and `+0x847b0` (`0x63682fe2`).
2. **2-slot unmodified `.data` vtable `0x644e33e8`, `.bss` singletons (`0x641f3b2c`, `0x642fdb9c`), and `"adf"` CLI `sstab` option-help table (`0x6450cf0c..0x6450daf4`):**
   - Allocating `Panorama`/`DEBUG` singleton `0x641f3b2c` (`0x638c38ec`, shared between `DEBUG` and `Panorama`) and `EC` singleton `0x642fdb9c` (`+0 = 0`, `+4 = 2`), providing out-pointer slots `+0x18` (`IRO2G`) and `+0x5c` (`DETSA`), and programmatically deriving `byte`'s `"adf"` CLI `sstab` row (`0x6450d8fc`, handler `0x6360c358` with `argc = 7 > 6` parsing `argv[5]`/`argv[6]`) plus the `"adf"` CLI registration initializer (`0x6360dfc4` -> `0x63633a90` -> `0x641954cc`) and CLI help dispatcher (`0x636337bc("*adf")`, verified via `UC_HOOK_MEM_READ` to dereference both `0x6450d93c -> 0x63e936ef` and `0x6450d948 -> 0x63e9370f` in both forward and reverse replay passes, alongside `0x63796200`) closes all `10` tags with `stub_hits == []`.

## 3. Promoted Shard `9R` Tags (`10 DECOMPILED -> SPEC_READY`)

- `CF`: `5` consumer functions (`0x6376bb9c`, `0x6376bc04`, `0x6376beac`, `0x6376beec`, `0x6376c050`), `33` indexed strings (`31` active + `2` verified zero-xref/zero-pointer dead-stripped `.rodata` strings `0x63eee60a`, `0x63eee62f`)
- `CHANGE_STATE`: `19` consumer functions (`0x6363f34c`, `0x6364353c`, `0x63645ba8`, `0x6364a2c8`, `0x6364e31c`, `0x63653ee0`, `0x6365e18c`, `0x63667160`, `0x6366d600`, `0x636778d2`, `0x636794de`, `0x6367b5de`, `0x6367e446`, `0x63682fe2`, `0x63687190`, `0x63687990`, `0x6368834e`, `0x6368ff8a`, `0x639bf252`), `11` indexed strings
- `DEBUG`: `10` consumer functions (`0x636a49dc`, `0x6371c608`, `0x638c38ec`, `0x63a7fd32`, `0x63a80da6`, `0x63a80efe`, `0x63a80fee`, `0x63a8e60e`, `0x63a8e6dc`, `0x63a8fdc6`), `8` indexed strings
- `DETSA`: `3` consumer functions (`0x63764790`, `0x637647d8`, `0x637648c8`), `9` indexed strings
- `EC`: `6` consumer functions (`0x6384b4d4`, `0x63b74d34`, `0x63b8c600`, `0x63b914e4`, `0x63badb68`, `0x63bae5f4`), `13` indexed strings
- `IRO2G`: `4` consumer functions (`0x63768c94`, `0x63768ce4`, `0x63768d20`, `0x63768e78`), `11` indexed strings
- `Panorama`: `1` consumer function (`0x638c38ec`), `1` indexed string
- `SA`: `14` consumer functions (`0x639ecd3c`, `0x639ecd7e`, `0x639ecd9a`, `0x639ecdb6`, `0x639ecdd2`, `0x639ecdee`, `0x639ece0a`, `0x639ece26`, `0x639ece42`, `0x639ece5e`, `0x639ece94`, `0x639ecec4`, `0x639ecef4`, `0x639ecfcc`), `13` indexed strings
- `byte`: `3` consumer functions (`0x6360c358`, `0x636337bc`, `0x63796200`), `4` indexed strings
- `calcaddr`: `1` consumer function (`0x63678a54`), `1` indexed string

Total: `104` indexed `[TAG]` strings (`102` active + `2` verified dead-stripped) across `65` unique consumer functions (`0x638c38ec` shared between `DEBUG` and `Panorama`), `4` unmodified `.data` code-pointer tables (`0x644e33e8`, `0x644e6370`, `0x64501050`, `0x6452be40`), forward & reverse order-independent, AAPCS `r4..r11` preserved.

## 4. Verification Commands & Repeatable Results

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_7bin_tags_batch1 tests.test_avcam_s9r_7bin_tags_batch2 tests.test_avcam_s9r_7bin_tags_batch3 -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 5. Assumptions, Boundaries & What Is Not Established

- Only tag contracts in `S9R_residue.json` are promoted (`10 DECOMPILED -> SPEC_READY`); function-level state counters in `S9R_residue.json` remain unchanged (`functions untouched`).
- `21` `DECOMPILED` and `12` zero-xref `UNMAPPED` tags remain in `S9R_residue.json` on this branch (`14` `DECOMPILED` once combined with disjoint PR `#934`). No physical camera hardware or `/dev/mem` reads were exercised.
