# E7045: Shard 9R 7-Binary Linked Unicorn Closure of 34 Additional Tags (`94.86% -> 95.13%`)

- **Date:** 2026-11-30
- **Status:** Verified offline (whole-image Thumb-2 PIC + SQLite + `.data` table census + Cleanroom Byte-Exact Unicorn + Forward & Reverse Order-Independent 7-Binary Linked Unicorn Execution)
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`9R` tags only; `functions` counters untouched)
- **Maturity Advancement:** `94.86220855% -> 95.13493582%` (`+0.27272727%` overall; `tags`: `93.0749% -> 94.8930%`, `S9R` tags: `541 -> 575 SPEC_READY`, `65 -> 31 DECOMPILED`)

## 1. Input & Tool Identities

| Artifact / Binary | Base / Load VA | SHA-256 / Provenance |
| --- | --- | --- |
| `av-cam.bin` | `0x635C6000` (ORIL v4) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (Sony ILCE-6400 Ver. 2.00 updater `00016147`) |
| `vmlinux.bin` | `0x60108000` | `8c18b4675059dbad9a18d712d4298dfbeaa4a2b8bece8aa21af5975a33bf25e7` (`0700_part_image/dev/nflasha2`, `adrs_conv` initialized from `kemco.txt`) |
| `osal_uipc.ko`, `liro.ko`, `backup.ko`, `utimer.ko`, `dmm.ko` | `0x00100000..0x00900000` | `nflasha3_unpacked/modules/2.6.35-arm1/*.ko` + `DmmConfig.bin` + `CX62600_UC2.bin` |
| Verification Suite | `tests/test_avcam_s9r_7bin_tags_batch2.py` | Cleanroom byte-exact Unicorn (`0x638bbb9c..0x638bbbe0`) + 7-binary forward & reverse order-independent Unicorn replay |

## 2. Root-Cause Diagnosis & Subsystem Initialization

1. **Kernel spinlock poisoning (`0x003010e4` / `0x00100280`) across multi-module calls:**
   - Earlier fast snapshots omitted `.ko` RW segments (`0x00100000..0x00930000`), leaving kernel spinlock bit `0x80000000` set after any mid-call fault and stalling subsequent `WRAP` (`0x639ec7f8..0x639ec9a4`) and `PanelEvf` / `UpdateSweepCanvas` (`0x638bb184`) callers. Including all mapped `.ko` RW segments in `full_snaps` eliminates cross-function spinlock state.
2. **Real firmware ScalarInfra, SSM, and AudioIp (`0x639e8480`) initializers:**
   - Running `0x63A81CB4..0x63A81D12` (`ScalarInfra`), `0x63A7D558` (`sds_desc`), `0x63A87F68` / `0x63A8D9D4` (`SSM`), `0x63A866F4`, and the genuine AudioIp table-pointer setter `0x639E8480` (`str r0, [0x643893e8]; bx lr`) satisfies `0x639E848C` (`PROC` consumers `0x635f1b80`, `0x635ff1a4`) and `PanelEvf` (`0x63a9d734`) with original firmware code and zero synthesized returns (`stub_hits == []`).
3. **Deep sub-object (`+0x40..+0x2000`), zeroed-stack (`sp_v`), and out-pointer (`+0x64`, `+0x80`, `+0xbc`) struct modes:**
   - Extending `tm=1` (`8 KiB` `b2` pointer tail) and adding `tm=2` (`64 KiB` zero-filled `cam_ctx` with unmodified `.data` vtable `0x64500528` at `+0`, writable out-pointer slots at `+0x64`/`+0xbc`, sub-context at `+0x80`, and zeroed stack arguments `[sp_v + 0..0x100]`) resolves `Buffering` / `Transfer` (`0x638f6b30` -> `0x638f6216`), `IMME` (`0x63766b88`), `MON` (`0x637657dc`, `0x63766da8`), `LC` (`0x6380f00c`), `PanoramaStitch` (`0x638ba69c`), `CrePIN` / `history` (`0x6365d824`), `SYNC_MGR` (`0x636a141c`), `SndPIN` (`0x63663fec`), and `ddl_set_rcraw_params` (`0x63768740`).

## 3. Promoted Shard `9R` Tags (`34 DECOMPILED -> SPEC_READY`)

`AFmap`, `ATTR`, `BASE`, `Buffering`, `Core`, `Core2`, `CrePIN`, `IMME`, `LC`, `LIF`, `LockError`, `MON`, `OK`, `PROC`, `PanelEvf`, `PanoramaStitch`, `PanoramaSweepEnd`, `SCN`, `STOP`, `SYNC_MGR`, `SndPIN`, `THM`, `Transfer`, `UpdateSweepCanvas`, `WRAP`, `dda_jpg_decode`, `dda_jpg_fill`, `dda_jpg_get_stream_samplingfactor`, `dda_jpg_stream_anlyze`, `dda_rc_fill`, `ddl_set_rcraw_params`, `ddls_srotate_sa_start_cb`, `ddls_stitch_sa_start_cb`, and `history` (`137` indexed `[TAG]` strings — `131` active across `73` unique consumer functions plus `6` verified zero-xref/zero-pointer dead-stripped `.rodata` strings in `OK` `0x63f0967f`, `PanelEvf` `0x63f69bbe`/`0x63f69be6`, `STOP` `0x63eb7be4`, and `THM` `0x63eb7c26`/`0x63eb7c54`; `24` unmodified `.rodata`/`.data` code-pointer tables `0x63e37428..0x645a87bc`, forward & reverse order-independent, AAPCS `r4..r11` preserved).

## 4. Verification Commands & Repeatable Results

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_7bin_tags_batch2 -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 5. Assumptions, Boundaries & What Is Not Established

- Only tag contracts in `S9R_residue.json` are promoted (`34 DECOMPILED -> SPEC_READY`); function-level state counters in `S9R_residue.json` remain unchanged (`functions untouched`).
- `31` `DECOMPILED` and `12` zero-xref `UNMAPPED` tags remain in `S9R_residue.json`. No physical camera hardware or `/dev/mem` reads were exercised.
