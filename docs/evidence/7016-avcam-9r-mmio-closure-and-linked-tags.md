# E7016 - Shard 9R 13/13 `SPEC_READY` MMIO closure (`0xf4001000`, `0xf4004000`) and 8 linked-Unicorn tag replays

- **ID:** E7016
- **Date:** 2026-11-29
- **Status:** verified offline (4-binary linked Unicorn execution across `av-cam.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko` with non-executable data/scratch/MMIO pages and `stub_hits == []`)
- **Inputs (all SHA-256 verified from official `ILCE-6400` Ver. 2.00 updater):**
  - `av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`): `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
  - `osal_uipc.ko`: `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567`
  - `liro.ko`: `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7`
  - `backup.ko`: `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6`
  - `CX62600_UC2.bin`: `DEFAULT_PRESET_SHA256` (`src/a6400/execution/backup_service.py`)
- **Tools:** `tests/test_avcam_s9r_linked_mmio_and_tags_replay.py`, Capstone 5.0.7, pyelftools, Unicorn 2.1.4.
- **Related:** [E1929](1929-avcam-9r-jpeg-ddl-dda-tags.md), [E3001](3001-avcam-1b-uipc-linked-commands-batch-1.md), [E7004](7004-avcam-9r-remaining-real-mmio-replays.md).

## 1. Shard 9R MMIO Closure (`13 / 13 = 100%` `SPEC_READY`)

In E7004, `0xf4001000` and `0xf4004000` stayed `DECOMPILED` because status pollers `0x639d36f4`, `0x639d37cc`, and `0x639d382c` invoke `0x639d35bc -> 0x635dd420` (`osal_snd_sync_direct` on queue `0x910041`). Linking `av-cam.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko` (restoring `.data` LMA `0x645acf00 -> 0x644d3380`, running `k_uipc_init`, `Data_init`, `0x635dcb22`, and the 630 `.init_array` constructors) executes all three pollers with **100% local instruction coverage and `stub_hits == []`**:

- **`0xf4001000` (`DECOMPILED -> SPEC_READY`):** `0x639d36f4` executes all 17 instructions across immediate-ready (`[0xf4001000] == 0`) and busy-to-ready (`1 -> 0` across retry `0x639d3714`) transitions (`0x639d36f4`: `UNMAPPED -> SPEC_READY`).
- **`0xf4004000` (`DECOMPILED -> SPEC_READY`):** `0x639d37cc` (27/27 instructions) and `0x639d382c` (37/37 instructions) execute across `TBB` channels `0..3` (`+0x20..+0x2c`), out-of-range channel `4` (`-1`), busy-to-ready retry (`0x99`), and `max_tries` timeout (`0x80001000`), clearing status via `0x639d3574` (`0x639d382c`: `UNMAPPED -> SPEC_READY`). Every one of the 13 MMIO pages in `S9R_residue.json` is now `SPEC_READY`.

## 2. Eight Shard 9R Tag Replays (`4 -> SPEC_READY`, `4 -> DECOMPILED`)

| Tag | Prior -> New | Owner functions & linked Unicorn coverage (`stub_hits == []`) |
| --- | --- | --- |
| `AFNR` | `DECOMPILED -> SPEC_READY` | `0x635ecbe0` (`14/14` insns) and `0x635ecc10` (`12/12` insns) through `0x6386137c`, `0x63c154f4`, and `0x63c05fa8`/`0x63c05fbc` |
| `id` | `LOCATED -> SPEC_READY` | `0x63a82698` (`39/39` insns) across empty-table and ready-slot (`byte +0 == 3`) paths with null/non-null output pointers |
| `str` | `LOCATED -> SPEC_READY` | `0x636d64d8`/`0x636d64da`, `0x636d6644`/`0x636d6646`, `0x636d66f8`/`0x636d66fa` (`64/64` insns each) across usage, direct setter, bad-mode, and `"osal"` UIPC sync send/free paths |
| `dda_jpg_close` | `LOCATED -> SPEC_READY` | `0x638bbad8` (`16/16` insns) across `r0 == 0` success and `0x638bb910` error-log paths |
| `dda_jpg_stream_anlyze` | `LOCATED -> DECOMPILED` | `0x638bbb08` (`29/41` insns) through `0x63ab877c`, `0x63d2b306`, `0x63d2b860`, `0x63d2b05e`, and `0x638bb910` (output copy arm pending valid JPEG stream fixture) |
| `MINNA` | `LOCATED -> DECOMPILED` | `0x6376d5c4` (`28/28` insns across all 3 arms) and `0x6376d828`/`0x6376d88c` (`29/34` insns each, UIPC `0x101` send; valloc-failure log arm unexercised) |
| `osal_try_valloc_msg` | `LOCATED -> DECOMPILED` | `0x639f61a4` through `0x635dd4ac` (`0x640100`), 12x `strtol` `0x63ab662c`, and `0x635dd3e8` (valloc-error log arm unexercised) |
| `osal_snd_msg` | `LOCATED -> DECOMPILED` | `0x639f61a4` through `0x635dd4ac`, 12x `strtol`, and `0x635dd3e8` (send-error log arm unexercised) |

Promotes 10 uncited `9R` functions (`0x639d36f4`, `0x639d382c`, `0x635ecbe0`, `0x635ecc10`, `0x63a82698`, `0x6376d5c4`, `0x636d64da`, `0x636d6646`, `0x636d66fa`, `0x638bbad8`) to `SPEC_READY` and 4 (`0x6376d828`, `0x6376d88c`, `0x638bbb08`, `0x639f61a4`) to `DECOMPILED`.

## Reproduction

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_linked_mmio_and_tags_replay -v
AVCAM_BIN=nonexistent .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_linked_mmio_and_tags_replay -q
```

Overall `av-cam.bin` maturity advances from **`65.71929306%` -> `65.89184285%`** (`mmio`: `68.0172% -> 68.4770%`, `tags`: `70.2607% -> 70.7553%`, `functions`: `21.9225% -> 21.9438%`).

## Not established

- Silicon hardware register meanings for `0xf4001000`/`0xf4004000`, async UIPC receiver side effects on queues `0x910041`/`0x101`/`0x640100`, and valid JPEG stream fixture completion for `0x638bbb08`.
