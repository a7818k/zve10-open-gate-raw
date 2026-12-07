# E1895 — av-cam service thunks, kernel_cfg roots, live tasks and IRQs, and the avlog state

- **Date:** 2026-11-29
- **Scope:** Offline analysis of both av-cam builds plus read-only observations of the physical
  `ILCE-6400` in MSC mode (native USB debugger, `usb_extcmd`, debugger pid 703). The camera reads were
  `/proc/kallsyms` lookups, `/proc/<pid>/comm`, `wchan` and `stat` of the `liro-kliro_*` threads,
  `/proc/osal/ulogio`, and 12 `ro_page` v2 reads on 8 ORIL RAM pages of the E0754 avlog Part A list.
  The user approved those reads in chat on 2026-11-29 ("Sve uklj. avlog"). Every page passed
  `tools/devmem_policy.py` as `ORIL_RAM` GO with a catching reader. No writes outside `/tmp_bt`,
  `/tmp_bt` was unchanged at the end, and the avlog ring (Part B) was not read.
- **Receipts (not versioned):** `artifacts/tests/avcam-live-probe-2/` (`kallsyms_hits.txt`
  `9eb9c3d3…`, `live_task_ids.txt` `b388be3a…`, `live_task_wchan.txt` `3d2e2867…`, `ulogio.txt`,
  `liro_tasks.txt`), `artifacts/tests/avcam-live-avlog/` (`push.txt`, `partA_1.txt` `35d89bd0…`,
  `partA_2.txt` `9637e523…`, `cleanup.txt`), and `artifacts/analysis/avcam-services-{90d515cf,dd8f8d0c}/`.

## Inputs and tools

| Item | Identity |
| --- | --- |
| Map build | `av-cam.bin` `90d515cf…125e` with its Phase 0 index, `indirect_edge` (E1882), and package `liro.ko` `72cb5700…dc40d9f7` |
| Camera build | `av-cam-camera-original.bin` `dd8f8d0c…0209` with its index and camera `liro.ko` `ca5fa9ec…f535` (E1880) |
| Tools | `tools/research/avcam_services.py` (`63e8dd5f…497d5e7f`). `tools/research/avcam_indirect.py` (`69edde6d…9370d75a`) gains `on_load`/`on_call` hooks. Python 3.14.6, Capstone 5.0.7, pyelftools |
| Versioned output | `docs/avcam-map/service-roots.tsv` (`7d0878cf…d3f3c73d`, 478 rows, map-build addresses) |

Command per build: `python -m tools.research.avcam_services apply --db <db> --image <image> --liro <liro.ko> --out <dir>`.

## 1. The service table is named, and the camera confirms the names

The 77 external slots of the live table (E1880) were looked up by exact address in `/proc/kallsyms`.
All 77 names equal the relocation symbol names in the camera `liro.ko` `.rel.init.data`: 32
`Backup_*`, 19 `osal_*` (UIPC), 7 `osal_*` (UTM), `dmm_direct_call`, `dmac_mem_transfer_async`,
`dma330_mem_transfer_async`, and 16 kernel symbols (`arch_*`, `outer_cache_fc_*`, `tmonitor_*`,
`memcpy`). 187 of the 209 slots carry a name.

## 2. 107 one-slot thunks

In both builds exactly 107 functions load from the service table, and each loads a single slot.
These are the thunks through which av-cam calls the services. Every map-build thunk translates
(E1881) onto the camera-build thunk with the same name (107/107).

## 3. kernel_cfg tables: 137 tasks, 94 interrupt handlers, 12 alarms

The static-configuration thunks `CRE_TSK`, `def_inh`, `CRE_ALM` and `CRE_CYC` are called in loops
over record tables. A table is accepted only when one code pointer repeats at a fixed stride and the
record count (or count × stride) is a loop bound (`cmp` immediate) of the caller. Only the
argument registers r0–r3 are considered, and a table needs at least 3 records.

| Table | Map build (base, caller) | Camera build | Stride / entry offset | Records |
| --- | --- | --- | --- | ---: |
| tasks (`CRE_TSK`) | `0x64506c58`, `0x635dcafc` | `0x64524c18`, `0x635dcb84` | 0x9c / +0x50 | 137 (ids 1–201) |
| interrupts (`def_inh`) | `0x64504188`, `0x635dcbbe` | `0x64522148`, `0x635dcc46` | 0x10 / +0x08 | 94 (inhno at +0) |
| alarms (`CRE_ALM`) | `0x645064d8`, `0x635dcbbe` | `0x64524498`, `0x635dcc46` | 0x40 / +0x14 | 12 |

The same loop also creates 50, 36 and 76 records of other object kinds, and 2 more. The two
earlier candidate tables were rejected: one came from a stale register, the other had 2 records.

Across builds, 236 of the 243 table roots translate onto the camera root with the same id: 132/137
tasks, 92/94 interrupts, 12/12 alarms. 0 differ and 7 do not translate (fail-closed). Callback
registrations add 128 roots in the map build: 69 `osal_reg_sync_msg_queue_cb`, 46
`osal_reg_msg_queue_cb`, 13 `Backup_reg_cb`. Of the 298 distinct entries, 125 are not indexed
catalogue starts (compare E1882).

### Physical check

- **Tasks.** The camera runs exactly 137 `liro-kliro_<id>` kernel threads. Their id set equals the
  137 task ids of the camera-build table, with none missing and none extra. Wait channels:
  `osal_rcv_msg_tmo` 63, `trcv_mbf` 45, `tsk_thread_helper` 23, `tslp_tsk` 3, `osal_wai_sem_tmo` 1,
  `utimer_res_sleep` 1, `twai_flg` 1.
- **Interrupts.** All 94 `def_inh` numbers are among the 95 `liro-N` lines in `/proc/interrupts`
  (E1880). The extra line, IRQ 150, comes from one of the four dynamic `def_inh` call sites outside
  the table loop.
- **Limit.** `kstkeip` is 0 for these kernel threads and `/proc/<pid>/stack` does not exist, so
  the live data gives no program counters.

### Reachability (map build)

Starting from the E0765 Thumb vector implementations and following direct and indirect edges,
**6,410** functions are reachable. Adding the service roots (tasks, interrupt handlers, alarms,
callbacks) raises that to **10,591**. 127 of those roots had no caller before.

## 4. avlog: initialized but disabled and empty

Part A of E0754, camera-build addresses:

| Field | Value |
| --- | --- |
| `avlog_state` `0x64378A00` | magic `0xB5`, version 4 |
| budget `0x64378A10` | **0** |
| enable byte `0x644B068C` / level byte `0x644B06C9` | 0 / 0 |
| control block `0x6444CE22` mask (+6) | 0 |
| noreboot byte `0x6434FD7E` / `ref` counter `0x64367AF0` / side counter `0x643679AC` | 0 / 0 / 0 |
| `ImagingMain` head `0x6434FC90` | 16 zero bytes |

Under E0754 step 3 a zero budget means "stream empty / reset since boot", so Part B was not read.
This matches the E0752 zero budget. A passive read cannot get av-cam log records while logging is
disabled. Enabling it would be a write and is out of scope here.

`/proc/osal/ulogio` describes the separate system log: name `181H_Dslr-Diadem`, version 2.6, log
buffer PA `0x03085000` (`0x477fc4` B), print buffer PA `0x034fd000` (0x8000 B), debug level 1, and no
overflows. Both buffers lie in DRAM outside the ORIL range, where the policy forbids reads. `/log`
holds only `feeder.log`.

## Assumptions and limits

- A task entry is the code pointer at record +0x50. Other record fields (priority at +0x20 and the
  rest) are not decoded here.
- Callback roots take the first code pointer in the first 8 words of a structure argument. A
  structure with several pointers yields several roots.
- The live comparison is one observation in MSC mode.

## Next boundary

- Use `docs/avcam-map/service-roots.tsv` to promote task-entry and interrupt-handler functions in
  the shards, each owner with their own evidence.
- Decode the other kernel_cfg tables (semaphores, flags, message buffers) and their ids, then join
  them with the live `wchan` objects.
- The ulogio print buffer (8 pages) would need a new policy class and an explicit go-ahead. avlog
  records would need logging to be enabled, which is a write.
