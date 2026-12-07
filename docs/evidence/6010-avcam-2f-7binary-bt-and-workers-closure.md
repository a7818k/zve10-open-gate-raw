# E6010 — Shard 2F 7-Binary Linked Closure (`BT` Tag & Final 5 Non-Dumper Functions `SPEC_READY`)

- **Date:** 2026-11-30
- **Status:** `SPEC_READY` (`BT` promoted `DECOMPILED -> SPEC_READY`, bringing `20/20 = 100.00%` of code-referenced Shard-2F tags to `SPEC_READY`; 5 Shard-2F functions promoted `DECOMPILED -> SPEC_READY` -> `87/94` `SPEC_READY` functions, `7 DECOMPILED`, `0 LOCATED`, `0 UNMAPPED`)
- **Domain:** `2F` (`docs/avcam-map/shards/S2F_peripherals_lens.json`)
- **Maturity Delta:** `86.75861189% -> 86.76766520%` (`tags: 74.6257% -> 74.6791%`, `functions: 68.5492% -> 68.5526%`)

## 1. Input & Tool Identities

| Input / Tool | Path / Version | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`4,085,888` B, base `0x60108000`) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`38,940` B, base `0x00100000`) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`65,276` B, `209`-slot service table) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` (`73,860` B, cross-linked against `osal_uipc.ko`) | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` (`20,156` B, base `0x00700000`) | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` (`84,896` B, base `0x00720000`) | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `CX62600_UC2.bin` | `0800_appli/preset/Backup.bin` (`Data_init` preset image) | ILCE-6400 2.00 updater (`00016147`) |
| `kemco.txt` | `0800_appli/setting/kemco.txt` (`memrsv=` `:uc` regions incl. `memrsv=704M@0x14000000:uc`) | ILCE-6400 2.00 updater (`00016147`) |
| Runtime | Python 3.12+, Unicorn 2.1.4 (`ARM`/`Thumb-2` + VFP), Capstone 5.x | `tests/test_avcam_s2f_7binary_bt_and_workers.py` |

## 2. 7-Binary Kernel Module Cross-Linking Architecture

In `E6006` and `E6008`, `BT` (`0x6376af98`) hit the unlinked ORIL service slot `+704` (`0x635c60d8 + 704 = dmm_direct_call`), and `BL` async backup-write helper `0x6374f870` could only run its cache-miss path without cross-linking `backup.ko`'s `Backup_write_async` (`0x001528a4`) imports against `osal_uipc.ko`.

Extending the linked Unicorn runtime to 7 original firmware binaries resolves every remaining cross-module edge without synthesizing callee returns:
1. **`dmm.ko` (`0x00720000`) + `utimer.ko` (`0x00700000`):**
   - `dmm_direct_call` (`0x00726fd8`) unpacks `(cmd=[r0], payload=r0+4, len=*(u16*)(r0+0x74))` and invokes `dmm_ctrl_SyncMsg` (`0x00726d20`).
   - `dmm_ctrl_SyncMsg` timestamps log entries via `dmm_timer_GetSyscnt` (`0x007250b0`), which sends a synchronous OSAL UIPC request (`osal_snd_sync_msg` `0x001038d0`) to queue **`0x00910042`**. If `0x00910042` is unregistered, `dmm_timer_GetSyscnt` logs an error via `dmm_log_Put` (`0x00727ab0`), which calls `dmm_timer_GetSyscnt` again in mutual recursion.
   - Linking **`utimer.ko`** (`10bf86d6…`), clearing its pre-`spin_lock_init` sentinel (`0xFFFFFFFF -> 0` at `0x00704d44`), and running `utimer_init_counter` (`0x00701614`) + `utimer_open_interface` (`0x007019c0`) registers `utimer_kif_counter` (`0x00701970`) on OSAL sync queue `0x00910042`. Running `dmm_log_lkm_CreateArea` (`0x007239ac`, `__udif_kmalloc(name, 0xc000, GFP_KERNEL)`) and wiring `[s_CtrlInfo + 0x128]` (`0x007c49e8 + 0x128`) completes `dmm_direct_call` end-to-end with `stub_hits == []`.
2. **Cross-linked `backup.ko` (`0x00150000`):**
   - Passing `uipc_fns` when relocating `backup.ko` links `Backup_write_async` (`0x001528a4`) directly to `osal_uipc.ko`'s `osal_valloc_msg_wait` and `osal_snd_msg` on queue `0x003e0150`.

## 3. Shard-2F Tag `BT` Promoted `DECOMPILED -> SPEC_READY` (`20/23` Tags, `20/20` Code-Referenced)

All **6 / 6** functions referencing `[TRK]: [BT] ...` (`45` strings) execute end-to-end in the 7-binary VM with `stub_hits == []`:
- **`0x6376ab44`:** Allocates a `0x11c`-byte UIPC message via `0x63763f3c`, writes header bytes `[1, 0, 0x0b]`, copies `0x104` bytes from `r0` to `msg+4`, writes `r1`/`r2` to `+0x108`/`+0x10c`, copies 12 bytes from `r3` to `+0x110..+0x11b`, and dispatches via `0x63763f6c` (`rv == 0`).
- **`0x6376abb4`:** Stop-message sender (`rv == 0`, `stub_hits == []`).
- **`0x6376aeec`:** SA configuration / DMM unit validation (`rv == 0xfffffc03`, `stub_hits == []`).
- **`0x6376af98`:** BT SA result handler, replayed across all **12 `sb_mode (0..3) × scale_mode (0..2)`** combinations:
  - Reads global SA physical address `[0x641e2fc8] = 0x14080000` via `0x6376acd0` and translates it via `0x63c01d7c(pa, 0x10, 3) -> 0x635dd834 -> vmlinux.bin arch_phys_to_noncache` (`0x6011f130`) using `kemco.txt` `memrsv=704M@0x14000000:uc` to VA **`0x74080000`**.
  - Scales four signed-16-bit `(x, y, w, h)` ROIs at `0x74080060..0x7408007f` into `bt_sub + 0x04..0x23` via **`0x63cd3424`** (`scale_mode == 0`: truncated-toward-zero `/ 2` `(v + (v >> 31)) >> 1`; `scale_mode == 1`: identity; `scale_mode == 2`: `<< 1`; plus min-`1` width/height clamp at `0x63cd348a..0x63cd34b6` that decrements positive `x`/`y` when `w == 0` / `h == 0`), copies metadata words `+0x80..+0xcc`, and invokes linked `dmm_direct_call` (`slot +704`) with `stub_hits == []`.
- **`0x6376b190`:** `CAM_MODE_CLOSE` / state handler across `sb_mode = 0..2`, storing `0x0a` through `[r0 + 0x108]` on `sb_mode == 0` (`stub_hits == []`).
- **`0x6376bb20`:** Status/teardown helper (`rv == 0`, `stub_hits == []`).

## 4. Five Shard-2F Functions Promoted `DECOMPILED -> SPEC_READY` (`82 -> 87 / 94`)

1. **`0x6374f870` (`BL` async backup-write helper):** Scans the 4-entry (`4 × 0x24` B) `BL` backup table for `([entry+0x14] == key0 && [entry+0x18] == key1 && ([entry+4] & 0x10))`. Both the **cache-miss** path (logs `0x169`, invokes `cb(0, arg4)`) and **cache-hit** path (sets `byte [entry+0x20] = 1`, calls `0x635dd6a4 -> Backup_write_async 0x001528a4 -> osal_valloc_msg_wait -> osal_snd_msg` on queue `0x003e0150`, logs `0x16a`) pass with `stub_hits == []`.
2. **`0x639c67e4`:** Request-pack dispatcher constructed via real `0x639c0f00` (`glee_ctx`) and `sub_17eb8` (`.data` vtable `0x644fe4c0`, slot `+8 = 0x63d4e621`), verified across both empty-queue (`0x639c1d24 == 0`) and active-count + paused-ring (`0x63d51c8a != 0`) paths with `stub_hits == []`.
3. **`0x639c71f4`:** State-cleanup dispatcher (`0x639c134c -> 0x63d4e652 -> 0x63d4f0ec`), verified across empty ring (`0xf`) and ring state entries (`0xf`, `0`) with `stub_hits == []`.
4. **`0x639c72b0`:** Session/teardown wrapper (`0x639c1db0 -> 0x63d5580c -> 0x639c1f50`), verified across inactive and active `sub_17eb8` states with `stub_hits == []`.
5. **`0x63a1fb54` (`pbl_dcd` task launcher):** Calls `0x63a1f078()` (`0x64393c64`), logs task entry, calls `0x63a1fac0`, and enters `vtable[+8]`. Verified end-to-end from `0x63a1fb54 | 1` with genuine UIPC messages allocated/enqueued on OSAL queue `0x00d100ee` across both boot-initialized vtable `0x64500108` (`[+8] = 0x63a1d71d -> latch 0x63a1d75a`) and concrete `TBB` worker vtable `0x645000f0` (`[+8] = 0x63a1d629 -> latch 0x63a1d6da` across `cmd = 7, 0, 1`) with `stub_hits == []`.

## 5. Verification Commands & Boundaries

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2f_7binary_bt_and_workers tests.test_avcam_s2f_vtable_and_tags_closure tests.test_avcam_s2f_tags_and_functions_replay -v
# 16 passed in 1.218s (live 7-binary + 5-binary suites); 5 passed + 2 skipped in 0.033s with AVCAM_BIN=__missing__ (offline CI)
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

- **What remains honestly non-`SPEC_READY` in Shard 2F:**
  - **3 `UNMAPPED` tags (`LensData0` `0x63efa513`, `LensData1` `0x63efa51f`, `LensDrive` `0x63efa52b`):** Orphaned `.rodata` string literals adjacent to `zpd_capture_sequence.cpp` (`0x63efa5a9`) with zero SQLite, absolute-word, or PC-relative literal-pool references anywhere in `av-cam.bin` (`90d515cf…`; `E1843`).
  - **7 `DECOMPILED` functions (`0x63a5bd4c`, `0x63a5bdac`, `0x63a5bf90`, `0x63a5bfc0`, `0x63a5c02c`, `0x63a5c0a4`, `0x639f02d0`):** Legacy console MMIO register dumpers that pass raw peripheral PAs (`0xF2405008`, `0xF3802000`) to `vmlinux.bin` `arch_phys_to_noncache` (`0x6011f130`), which maps only `:uc` DRAM and `0xFE000000` SRAM, emits `<3>ERROR:arch_phys_to_noncache:pa=0x%08lx`, and returns `0` (`NULL`), causing a deterministic null-dereference fault at `0x63a5bd08` / `0x639f028c` (`E6006`).
