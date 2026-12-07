# E5012: `av-cam.bin` Shard `2C` (`S2C_isp_imaging.json`) Complete Live Closure via `GOLFSHOT` and `TRK`

- **ID:** `E5012`
- **Date:** `2026-11-30`
- **Status:** `verified`
- **Shard:** `docs/avcam-map/shards/S2C_isp_imaging.json` (`SESSION_SLOT: 3` primary owned shard)
- **Extends:** `E3010` (`GOLFSHOT` census on `dd8f8d0c`), `E3015` (`TRK` census on `dd8f8d0c`), `E5005`, `E5007`, and `E5010` (`S2C` MMIO, tag, and `154/154` real-function closures)

## Claim

Whole-image 16/32-bit Thumb-2 PIC literal-pool + raw 32-bit pointer census on Sony ILCE-6400 v2.00 `av-cam.bin` (`90d515cf…`, ORIL base `0x635c6000`) and order-independent 7-binary linked Unicorn execution (`av-cam.bin` + `vmlinux.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko` + `utimer.ko` + `dmm.ko` initialized against `CX62600_UC2.bin`, `DmmConfig.bin`, and `kemco.txt`, using Sony's relocated `.data` base vtables `0x644f8748` / `0x644e6370` and real `AedDrv` constructor `0x6376a67c`, with `CPSR`/`.bss`/UIPC/vpool snapshots and **zero** synthesized callee returns `stub_hits == []`) promote the final two live `S2C` tags **`GOLFSHOT`** (`64/64` strings across **`12` real functions**) and **`TRK`** (`332/338` live distinct strings across **`167` functions**, plus zero-reference whole-image proof for the `6` dead `.rodata` strings `0x63eebdc8`, `0x63eebdef`, `0x63eee60a`, `0x63eee62f`, `0x63eef831`, `0x63ef0b82`) from `DECOMPILED` to `SPEC_READY`. With `E5012`, **100.00% of live `S2C` items** (`19/19` MMIO pages, `15/15` live tags, and `154/154` real functions; `2` literal-pool pseudo-entries `0x6390a43c`/`0x63bb52ec` at `LOCATED` and `2` dead `.rodata` strings `cmp_fill_validArea`/`cmp_resizeMirror` at `UNMAPPED`) are at `SPEC_READY`.

## Input & Tool Identities

| Input / Tool | Path / Module | Size (B) | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00, ORIL base `0x635c6000`) | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` (`nflasha1` kernel) | `artifacts/qemu-a6400/capture-20261117/run/vmlinux.bin` | — | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `osal_uipc.ko` | `lib/modules/3.0.101/ambarella/osal_uipc.ko` | — | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `lib/modules/3.0.101/ambarella/liro.ko` | — | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `lib/modules/3.0.101/ambarella/backup.ko` | — | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `utimer.ko` | `lib/modules/3.0.101/ambarella/utimer.ko` | — | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `dmm.ko` | `lib/modules/3.0.101/ambarella/dmm.ko` | — | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `DmmConfig.bin` | `0700_part_image/dev/nflasha3_unpacked/DmmConfig.bin` | — | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `kemco.txt` | `0700_part_image/dev/nflasha3_unpacked/kemco.txt` | — | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |
| Verification suite | `python -m unittest tests.test_avcam_s2c_golfshot_trk_complete_closure -v` | — | Unicorn ARM/Thumb + Capstone + SQLite census |

## Method & Observations

### 1. `GOLFSHOT` (`64/64` Strings Across `12` Real Functions on `90d515cf…`)

- Whole-image Thumb-2 PIC scanning maps all `64` indexed `[GOLFSHOT]` strings (`0` unreferenced) to `12` real functions (`0x638cfac4`, `0x638f7418`, `0x638f75f8`, `0x639092c8`, `0x6390a924`, `0x6390ae40`, `0x6390b95c`, `0x6390d928`, `0x6390e0e8`, `0x6390e6b8`, `0x63911240`, `0x6392ca34`; `0x6390a43c` is an interior literal-pool address inside `0x639092c8` per `E5010`).
- Initializing the `GOLFSHOT` `.bss` singletons returned by `0x638f740c()` (`0x6433f6f0`), `0x63921cc0()` (`0x6434ca54`, `[+4] = gs_cfg`), `0x638fa358()` (`0x6434ba0c`, `[+0x60] = gs_cfg`), and `0x63921ccc(0..3)` (`[+0] = gs_cfg, [+4] = gs_cfg, [+0x24] = gs_cfg`) — with non-zero divisor `[gs_cfg + 0x26] = 1` for `__aeabi_uidiv` (`0x635d9b28`) in `vfc2indx` matcher `0x638f75f8` (`[r0 + 0xacc] = 1`) — executes all `12/12` `GOLFSHOT` functions end-to-end with `stub_hits == []`.

### 2. `TRK` (`332/338` Live Distinct Strings Across `167` Functions on `90d515cf…`)

- The `339` `string_tag` rows for `TRK` collapse to `338` distinct string VAs on `90d515cf…`: `332` resolve across `167` `Camera::Minna` / `[TRK]` functions (`0x6376428a..0x63775adc`), while `6` `.rodata` strings (`0x63eebdc8`, `0x63eebdef`, `0x63eee60a`, `0x63eee62f`, `0x63eef831`, `0x63ef0b82` — the exact `90d515cf…` counterparts of `E3015`'s `6` unreferenced strings on `dd8f8d0c`) have zero PIC loads and zero raw 4-byte pointers anywhere in the `16,674,456`-byte image.
- Seeding SA non-cached PA `0x14080000` (`-> 0x74080000` via `vmlinux.bin:arch_phys_to_noncache`) at `0x6376acd6 + [0x6376acd8]`, constructing real `AedDrv` (`0x6376a67c`) with sub-driver `[aed_obj + 0xb0]` (`0x63cd32c6`) for `0x6376a950`, and separating output-status pointers (`+0x28`, `+0x4c`, `+0x58`, `+0x108` -> mapped output scratch) from optional `0x6376a0b0` completion callbacks (`+0x38`, `+0x5c`, `+0x10c` = `0` -> `[TRK]` log branch `0x6376a0bc -> 0x63763eb4`) executes all `167/167` `TRK` functions (`179/179` combined unique functions across `GOLFSHOT` and `TRK`) in clean order-independent Unicorn runs with `stub_hits == []`.

## Reproducibility & Guardrails

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2c_golfshot_trk_complete_closure -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## Boundaries & What Is Not Established

- The `2` zero-reference `.rodata` strings in `S2C` (`cmp_fill_validArea` `0x63f085f9` and `cmp_resizeMirror` `0x63f08622`) remain `UNMAPPED` and the `2` literal-pool pseudo-function entries (`0x6390a43c` and `0x63bb52ec`) remain `LOCATED` per `E5010`.
- Offline Unicorn execution verifies deterministic ARM/Thumb + kernel-module functional contracts, not cycle-accurate hardware ISP/SA DMA latency.
