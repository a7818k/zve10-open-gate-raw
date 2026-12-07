# E7004 - Shard 9R remaining genuine MMIO pages (`0xf3200000`, `0xf3a50000..0xf3a51000`, `0xf3e00000`, `0xf4001000..0xf4006000`, `0xf500e000`) Unicorn replays

- **ID:** E7004
- **Date:** 2026-11-29
- **Status:** verified offline (whole-image PC-relative `LDR`/`MOVT`/GOT-offset scans + zero-stub Unicorn original-code replays)
- **Input:** packaged `ILCE-6400` Ver. 2.00 `av-cam.bin`, flat ORIL v4 image at base `0x635c6000`, `16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. No camera, QEMU, USB or network access.
- **Tools:** Python 3.14.6, Capstone 5.0.7, Unicorn 2.1.4, `tests/test_avcam_s9r_remaining_mmio_replays.py`.
- **Related:** [E0775](0775-avcam-camcore-sgc-mif-apl-accesses.md) (4-anchor APL pilot), [E7002](7002-avcam-9r-f3c3-f50abc-mmio-and-powerstatus-replays.md) (`0xf3c30000` and `0xf50a0000..0xf50c0000`).

Together with E7002, this record completes bounded Unicorn replay coverage across all 13 genuine hardware MMIO pages in `S9R_residue.json` (7 `LOCATED -> SPEC_READY`, 2 `LOCATED -> DECOMPILED`):

| Shard 9R item | Kind | Prior -> New | Complete observed surface & Unicorn verification |
| --- | --- | --- | --- |
| `0xf3200000` | MMIO | `LOCATED -> SPEC_READY` | `DgimBase` slot-0 binder `0x6375e3b0 -> 0x63ccf506`, `idx == 2` binder `0x6375e3f8` (`0x63ccf754` check), and all 4 direct halfword-packing setters (`+0x684`, `+0x784`, `+0xa84`, `+0xb84`), 0 synthesized returns |
| `0xf3a50000` | MMIO | `LOCATED -> SPEC_READY` | All 198 selector-2 sub-functions in `0x6374f904..0x63751fe8` touching `0xf3a50000` (`+0x000..+0xe00`), calling only ARM `0x63ab8098` and pure word-copy leaves `0x63cb94ce..0x63cb9938`, 0 synthesized returns |
| `0xf3a51000` | MMIO | `LOCATED -> SPEC_READY` | All 20 selector-2 sub-functions in `0x6374f904..0x63751fe8` touching `0xf3a51000` (`+0x000..+0xf00`), calling only ARM `0x63ab8098` and pure word-copy leaves `0x63cb94ce..0x63cb9938`, 0 synthesized returns |
| `0xf3e00000` | MMIO | `LOCATED -> SPEC_READY` | All 54 pure-leaf accessors in `0x6378a4ac..0x6378a938` (39 on `0xf3e00000`, 15 on `0xf3e00100`; sole reachable loads in `.text`), 0 synthesized returns |
| `0xf4005000` | MMIO | `LOCATED -> SPEC_READY` | Pure leaf `0x639d35ec` (Phase 0 `0x639d35ee`, sole user of `0xf4005000` and GOT offsets `0x8e90`/`0xa5fc`), storing `0xf4005000` to `[0x644d1a44]`/`[0x644d1a48]` and `r2` to `[0xf4005000]` |
| `0xf4006000` | MMIO | `LOCATED -> SPEC_READY` | Pure leaf `0x639d35ec` (sole user of `0xf4006000` and GOT offset `0x01cc`), storing `0xf4006000` into `[0x644d1a30]` |
| `0xf500e000` | MMIO | `LOCATED -> SPEC_READY` | Pure leaf `0x63a2dd30` (sole load `0x63a2dd5c = 0xf500e000`) and gated caller `0x63a2dd60` (via 7-instruction leaf `0x63a42f44`), all 4 gate combinations replayed to `SENTINEL` |
| `0xf4001000` | MMIO | `LOCATED -> DECOMPILED` | Pure leaves `0x639d35ec` (`[0x644d1a34] = 0xf4001000`), `0x639d36bc` (`+0x004 = 5`) and `0x639d36d8` (`+0x004 = 0`) replayed in Unicorn; poller `0x639d36f4` (`+0x000 == 0`) calls `0x639d35bc -> 0x635dd420` (`liro.ko` `dly_tsk`) |
| `0xf4004000` | MMIO | `LOCATED -> DECOMPILED` | Pure leaves `0x639d35ec`, `0x639d3728` (`+0x00..+0x0c = 0x80000000`), `0x639d377c` (`+0x00 = 0x40000000`), `0x639d3798` (`0xf4004208`/`0xf4004200` reads) and `0x639d37b0` (`0xf4004204` RMW + `dsb sy`) replayed in Unicorn; pollers `0x639d37cc`/`0x639d382c` (`+0x20..+0x2c`) call `0x639d35bc -> 0x635dd420` |
| `0x639d35ee` | Function | `UNMAPPED -> SPEC_READY` | True entry `0x639d35ec` (`0x639d35ec..0x639d366f`), call-free base binder and register initializer |

## Findings by window

### 1. `0xf3e00000` (`54` call-free leaf accessors, `0x6378a4ac..0x6378a93c`)

A whole-image 4-byte aligned scan finds 59 occurrences in `0xf3e00000..0xf3e00fff`: L1 MMU section descriptor `0x644df078 = 0xf3e00c12`, 4 Thumb-2 `ubfx` instructions (`0x636d72bc`, `0x6391cd78`, `0x6391d004`, `0x63940044`), and 54 literal-pool words (`39` of `0xf3e00000` at `0x6378a4b8..0x6378a698`, `15` of `0xf3e00100` at `0x6378a894..0x6378a93c`). Every one of the 54 pool words belongs to its own call-free `bx lr` leaf accessor inside `0x6378a4ac..0x6378a938` (including `bfi` field updates on `+0x000` bits `25:24`, `19:16`, `15:8`, `7:0` at `0x6378a4ac..0x6378a4ec`, masked write `+0x004 = r0 & 3` at `0x6378a4f4`, and word reads/writes through `+0x188`). All 54 leaves execute to `SENTINEL` in Unicorn with SP restored and zero outgoing calls.

### 2. `0xf3a50000` and `0xf3a51000` (`218` APL selector-2 sub-functions, `0x6374f904..0x63751fe8`)

While E0775 replayed 4 anchor entries (`0x6374f904`, `0x63751448`, `0x63751528`, `0x63751608`), splitting the complete APL 3-bank accessor span `0x6374f904..0x63751fe8` yields **218** sub-functions whose only outgoing `BL`/`BLX`/`B.W` targets are original ARM `memcpy` `0x63ab8098` and the four call-free word-copy leaves `0x63cb94ce`, `0x63cb95b4`, `0x63cb9776`, `0x63cb9938` (zero OS/logger/indirect calls; `0x6374f870..0x6374f903` touches neither `0xf3a50000` nor `0xf3a51000`). Replaying all 218 sub-functions on selector `2` in Unicorn executes every one to `SENTINEL`: **198** access `0xf3a50000` and **20** access `0xf3a51000` (`198 + 20 = 218`).

### 3. `0xf500e000` (`0x63a2dd30` and `0x63a2dd60`)

Pool word `0x63a2dd5c = 0xf500e000` is the sole reachable literal in `.text` (the other 78 aligned `0xf500exxx` words are Thumb-2 `add.w` encodings). Leaf `0x63a2dd30` writes `[0xf3015000]=1`, `[0xf3000338]=0xffff`, `[0xf3010304]=0xffff`, `[0xf3010344]=0xffff` and `[0xf500e000]=2` before `bx lr`. Its sole caller `0x63a2dd60` calls 7-instruction pure leaf `0x63a42f44` (returning `0` when `[0x644968b0] == 0` and `[0x6449651d]` otherwise) and invokes `0x63a2dd30` iff `r0 == 1` and one-shot latch `[0x64495b16] == 0`, setting `[0x64495b16] = 1`. All 4 gate combinations run in Unicorn with zero synthesized returns.

### 4. `0xf3200000` (`DgimBase` base binders and 4 direct setters)

Replaying `0x6375e3b0(obj, 0, 0)` (`-> 0x63ccf506`, binding `0xf3200000` into 35 slot-0 sub-objects via `0x63cbe094`), `0x6375e3f8(obj, param, 2)` (validated by leaf `0x63ccf754`: `(base & 0xf3000000) == 0xf3000000`), and the four `0xf3200000`-page setters (`0x63ccd73a -> +0x684 = (u16[p+6]<<16)+u16[p+14]`, `0x63cce0dc -> +0x784 = (u16[p]<<16)+u16[p+2]`, `0x63ccd702 -> +0xa84 = (u16[p]<<16)+u16[p+2]`, `0x63cce0be -> +0xb84 = (u16[p]<<16)+u16[p+2]`) executes entirely inside 7 `.text` pages (`0x6375e000`, `0x63cbb000`, `0x63cbe000`, `0x63cc0000`, `0x63ccd000..0x63ccf000`) with zero synthesized returns.

### 5. `0xf4001000`, `0xf4004000`, `0xf4005000`, `0xf4006000` (`0x639d3574..0x639d39b0`)

- Pure leaf `0x639d35ec` (Phase 0 `0x639d35ee`) stores `0xf4000000 -> [0x644d1a40]`, `0xf4001000 -> [0x644d1a34]`, `0xf4005000 -> [0x644d1a44]` & `[0x644d1a48]`, `0xf4006000 -> [0x644d1a30]`, `0xf4004000 -> [0x644d1a3c]`, `0xf4004100 -> [0x644d1a38]`, and writes `[0xf4000084]=r0`, `[0xf4000088]=r0`, `[0xf4000090]=r1`, `[0xf4005000]=r2`. Whole-image scans find no other user of `0xf4005000` (`0x8e90`/`0xa5fc`) or `0xf4006000` (`0x01cc`), making `0xf4005000`, `0xf4006000`, and `0x639d35ee` `SPEC_READY`.
- For `0xf4001000` and `0xf4004000`, pure leaves `0x639d36bc`/`0x639d36d8` (`0xf4001004 = 5 / 0`), `0x639d3728` (`0xf4004000 + 4*ch = 0x80000000`), `0x639d377c` (`0xf4004000 = 0x40000000`), `0x639d3798` (`0xf4004208`/`0xf4004200` via `0x63e2aa0c`), and `0x639d37b0` (`0xf4004204` RMW + `dsb sy`) are all replayed in Unicorn, while status pollers `0x639d36f4` (`0xf4001000`) and `0x639d37cc`/`0x639d382c` (`0xf4004020..+0x2c`) call `0x639d35bc -> 0x635dd420` (`liro.ko` `dly_tsk`), keeping `0xf4001000` and `0xf4004000` `DECOMPILED`.

## Reproduction

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_remaining_mmio_replays -v
AVCAM_BIN=nonexistent .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_remaining_mmio_replays -v
```

Overall `av-cam.bin` maturity (on top of E7003): `44.40077478% -> 44.49883173%` (`mmio`: `4.8115% -> 5.2992%`, `functions`: `4.4653% -> 4.4670%`).

## Not established

- Silicon peripheral identities and hardware side effects of the replayed registers, runtime `dly_tsk` timing on `0xf4001000`/`0xf4004000`, and whether code outside `av-cam.bin` (`liro.ko` or sub-processors) reads `[0x644d1a30]` (`0xf4006000`).
