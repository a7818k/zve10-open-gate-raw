# E7048: Shard 9R 7-Binary Linked Unicorn Closure of 6 Disjoint DFE, Debug, EDTSA, NotifyStillInfo, SMOD & Warning Tags (`95.38% -> 95.43%`)

- **Date:** 2026-11-30
- **Status:** Verified offline (whole-image Thumb-2 PIC + SQLite + `.data` table census + Cleanroom Byte-Exact Unicorn + Forward & Reverse Order-Independent 7-Binary Linked Unicorn Execution with 4-KiB COW Dirty-Page Rollback)
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`9R` tags only, based directly on `origin/main` `0ab5914d` alongside `E7046` and strictly disjoint from `#934` and `#964`; `functions` counters untouched at `39,816 SPEC_READY`)
- **Maturity Advancement:** `95.27840647% -> 95.32653481%` (`+0.04812834%` overall from `E7046`, or `95.19819257% -> 95.32653481%` = `+0.12834224%` combined `E7046`+`E7048` on `origin/main`; `tags`: `95.4278% -> 95.7487%`, `S9R` tags: `585 -> 591 SPEC_READY`, `21 -> 15 DECOMPILED`, `12 UNMAPPED`)

## 1. Input & Tool Identities

| Artifact / Binary | Base / Load VA | SHA-256 / Provenance |
| --- | --- | --- |
| `av-cam.bin` | `0x635C6000` (ORIL v4) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (Sony ILCE-6400 Ver. 2.00 updater `00016147`) |
| `vmlinux.bin` | `0x60108000` | `8c18b4675059dbad9a18d712d4298dfbeaa4a2b8bece8aa21af5975a33bf25e7` (`0700_part_image/dev/nflasha2`, `adrs_conv` initialized from `kemco.txt`) |
| `osal_uipc.ko`, `liro.ko`, `backup.ko`, `utimer.ko`, `dmm.ko` | `0x00100000..0x00900000` | `nflasha3_unpacked/modules/2.6.35-arm1/*.ko` + `DmmConfig.bin` + `CX62600_UC2.bin` |
| Verification Suite | `tests/test_avcam_s9r_7bin_tags_batch4.py` | Cleanroom byte-exact Unicorn (`0x63773864..0x637738a0`) + 7-binary forward & reverse order-independent Unicorn replay (`6` tags, `38` unique consumer functions, `67` indexed strings) |

## 2. Root-Cause Diagnosis & Contract Closure

1. **`liro.ko` DMA cache-maintenance external data symbols (`0x00300a54`, `0x00300a58`) for `NotifyStillInfo` (`0x638d10dc`):**
   - `liro.ko` (`0x00300a20..0x00300a4c`) dereferences `[[0x00300a54] + 0x1c]` (`dma_ops`) and `[[0x00300a58] + 0x04]` (`outer_cache.clean_range`). Pointing `[0x00300a54] + 0x1c` to a genuine 4-byte-aligned `vmlinux.bin` ARM `bx lr` instruction (`1eff2fe1`) and setting `[[0x00300a58] + 0x04] = 0` (`NULL` outer L2 cache callback) eliminates jumping to raw `0xe12fff1e` bytes with `stub_hits == []`.
2. **Concrete Itanium `DfeMgr` vtable `0x644fb4a0` (`rtti = 0x6452e068`), `AedDrv` constructor `0x6376a67c`, and non-zero `__aeabi_uidiv` clamp tables:**
   - Constructing `0x641e42a4` via `0x6378d490` and installing its concrete `0x120`-byte derived `.data` vtable `0x644fb4a0` (`+0x28 = 0x63790669`, `+0x2c = 0x63cde25b`, `+0xa0`, `+0xa4`), seeding non-zero `0x100` clamp halfwords across `0x641e53d0` (`0x6378d838` `0x10000 << ((0x1000 - r2) >> 8)` divisor), constructing `AedDrv` (`0x6376a67c`, `E5012`) for `EDTSA`/`SMOD`/`Warning`, and using 4-KiB `UC_HOOK_MEM_WRITE` copy-on-write page rollback closes all `38` consumer functions in `3.66s` across both ascending and descending passes.

## 3. Promoted Shard `9R` Tags (`6 DECOMPILED -> SPEC_READY`)

- `DFE`: `12` consumer functions (`0x638a62f0`, `0x638a83f0`, `0x638cae38`, `0x638cc828`, `0x638d4394`, `0x638daea8`, `0x638dbe70`, `0x638de658`, `0x638ded00`, `0x63902874`, `0x6392129a`, `0x6392147a`), `12` indexed strings
- `Debug`: `8` consumer functions (`0x638bd9d0`, `0x638d21f0`, `0x638d23dc`, `0x638d3fec`, `0x638d4394`, `0x63a20ba0`, `0x63a2155c`, `0x63a218bc`), `10` indexed strings (`8` active + `2` verified zero-xref/zero-pointer dead-stripped `.rodata` strings `0x63f08530` `"[Debug]ObjectInfo"` and `0x63f08542` `"[Debug]MapBasedStraightSeam"`)
- `EDTSA`: `4` consumer functions (`0x63764afc`, `0x63764b70`, `0x63764bac`, `0x63764cc0`), `19` indexed strings
- `NotifyStillInfo`: `1` consumer function (`0x638d10dc`), `1` indexed string
- `SMOD`: `9` consumer functions (`0x63773800`, `0x63773864`, `0x637738a0`, `0x637738dc`, `0x63773918`, `0x63773c48`, `0x63773e6c`, `0x63773ed4`, `0x63774310`), `21` indexed strings
- `Warning`: `5` consumer functions (`0x6376af98`, `0x638c6f74`, `0x638eab06`, `0x638f34d4`, `0x638f3f2c`), `4` indexed strings

Total: `67` indexed `[TAG]` strings (`65` active + `2` verified dead-stripped) across `38` unique consumer functions (`0x638d4394` shared between `DFE` and `Debug`), `4` unmodified `.data` code-pointer tables (`0x644e33c8`, `0x644e6370`, `0x644f8748`, `0x644fb4a0`), forward & reverse order-independent, AAPCS `r4..r11` preserved.

## 4. Verification Commands & Repeatable Results

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_7bin_tags_batch4 -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 5. Assumptions, Boundaries & What Is Not Established

- Only tag contracts in `S9R_residue.json` are promoted (`6 DECOMPILED -> SPEC_READY`, `16 DECOMPILED -> SPEC_READY` combined with `E7046`); function-level state counters in `S9R_residue.json` remain unchanged (`39,816 SPEC_READY`).
- `15` `DECOMPILED` and `12` zero-xref `UNMAPPED` tags remain in `S9R_residue.json` on this branch (`8` `DECOMPILED` once combined with disjoint PR `#934`). No physical camera hardware or `/dev/mem` reads were exercised.
