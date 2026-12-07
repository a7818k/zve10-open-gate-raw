# E5005 - av-cam S2C seven-binary linked Unicorn closure: `ADJ`, `CCNR`, `cmp_fill`, and 45 `Camera::Minna` `[TRK]` contracts

2026-11-30. Offline static Thumb-2 / C++ vtable decode and seven-binary linked Unicorn execution of unmodified packaged Sony ILCE-6400 v2.00 updater binaries and setting files. No physical camera commands were issued. This record closes shard `S2C_isp_imaging.json` tags `ADJ` (`LOCATED -> SPEC_READY`), `CCNR` (`DECOMPILED -> SPEC_READY`), and `cmp_fill` (`DECOMPILED -> SPEC_READY`), and promotes 45 `S2C` `Camera::Minna` `[TRK]` functions (`UNMAPPED -> SPEC_READY`; `S2C` `unmapped: 98 -> 53, located: 3, decompiled: 3, spec_ready: 52 -> 97`).

## Inputs and tools

| Input | Size | SHA-256 / Identity |
| --- | ---: | --- |
| `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (ORIL base `0x635c6000`) | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (base `0x60108000`) | `4,085,888` B | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `38,940` B | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `65,276` B | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `73,860` B | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `20,156` B | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `84,896` B | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin` (`Data_init` preset image) | `1,148,036` B | `241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154` |
| `0800_appli/setting/DmmConfig.bin` | `77,108` B | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `0800_appli/setting/kemco.txt` | `1,655` B | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |

Tools: Python 3.14, Unicorn (`UC_CPU_ARM_CORTEX_A9` with VFP enabled), Capstone (`ARM:LE:32:v7`), `pyelftools`, and `tests/test_avcam_s2c_liro_linked_tags_and_minna_contracts.py`. Mandatory map-first queries executed before analysis (`ADJ`, `STAPLE`, `CMR`, `CMP`, `GOLFSHOT`, `CCNR`, `cmp_fill`, `TRK`, `FACE`, `Minna`, `0x636b8b9c`, `0x638b9fb0`) found zero retracted or refuted claims on these targets.

## 1. Seven-binary ORIL + kernel + DMM execution harness

Extending the 4-binary harness of [E4005](4005-avcam-s2a-liro-linked-tags-and-statecache-closure.md) and the `vmlinux.bin` address-conversion harness of [E3000](3000-avcam-dma-coherency-abi-closure.md), `TestAvcamS2cSevenBinaryTagsAndMinnaClosure._build_seven_binary_vm()` links all seven binaries at disjoint module bases (`osal_uipc.ko` `0x00100000`, `liro.ko` `0x00300000`, `backup.ko` `0x00400000`, `utimer.ko` `0x01100000`, `dmm.ko` `0x01200000`, `vmlinux.bin` `0x60108000`, `av-cam.bin` `0x635c6000`) with 2-word ARMv7 PLT veneers (`ldr pc, [pc, #-4]`) at `0x01ff0000` for cross-32-MiB `R_ARM_CALL` relocations into `vmlinux.bin`:

- Wires ORIL table `0x635c60d8` (`[0x635c6000 + 0x14] = 0x635c60b4`, offset `-0x24`), including `+0x1bc` -> `osal_uipc.ko:osal_rcv_msg_tmo`, `+0x2c0` -> `dmm.ko:dmm_direct_call`, `+0x2e0` -> `vmlinux.bin:arch_phys_to_noncache` (`0x6011f130`), `+0x2e4` -> `arch_phys_to_cache` (`0x6011f07c`), `+0x2e8` -> `arch_va_to_phys` (`0x6011f410`), and `+0x30c` -> `arch_phys_to_cachetype` (`0x6011ef9c`).
- Parses all seven `memrsv=` tokens from `kemco.txt` via `0x60492d54`, runs `k_uipc_init()`, `Data_init(CX62600_UC2.bin)`, `utimer_init()`, and `dmm_module_InitModule()` (verifying `DmmConfig.bin`'s CRC32 at `dmm.ko+0x21c` and initializing all DMM extents and unit tables), then runs RTOS `kernel_cfg` `0x635dcb22`, all 630 C++ `.init_array` static constructors (`0x63dca700`), and `0x63be06d4` with `stub_hits == []`.

## 2. Three `S2C` string tags promoted to `SPEC_READY`

1. **`CCNR` (`DECOMPILED -> SPEC_READY`, `0x636b8b9c..0x636b8dfc`):**
   - Resolves the sole faked-return boundary of [E2701](2701-avcam-sysv-ccnr-cmp-fill-tag-replays.md). `0x636b8b9c` passes `0x63eca1f4` to `0x63c154f4`, executes 16 (`[obj+0x28b] == 0`) or 17 (`[obj+0x28b] != 0`) calls to `0x636c8f34` (`r0 = 0x80`, `r2 = 0x6012`) plus `0x636b5b54` / `0x636b5b70`, then calls `0x63c6a734`: `0x63c6a78c` computes `pa = [obj+0x68] + ((0xf0 * [obj+0x74] + [obj+0x45c] - 2) << 1)` and invokes `0x63c01d7c(pa, 0x10, 3)` -> `vmlinux.bin:arch_phys_to_noncache` (`0x6011f130`, mapping `:uc` PA `0x14200000` to non-cacheable VA `0x74200000`), writing sentinel byte `0xab` at `[0x74200000]` (`0x63c6a7ac`) before `0x636b89e4` and `0x636c8ec0`, returning `0` at 100% instruction coverage (`ccnr_seen == _exec_addrs_in_span(0x636b8b9c, 0x636b8dfc)`).

2. **`cmp_fill` (`DECOMPILED -> SPEC_READY`, `0x638b9fb0..0x638b9fda`):**
   - Resolves the non-logger callee boundary of [E2055](2055-avcam-still-cmp-fill-diagnostic-render.md) and [E2701](2701-avcam-sysv-ccnr-cmp-fill-tag-replays.md). `0x638b9fb0(rect, color, dst_ext, mode, handle)` dispatches `mode == 5` to `0x638bbce4` (reading 5th stack argument `handle` at `[sp+8]`) and `mode != 5` to `0x638bbdb4`:
     - Invalid crop/sub-rectangle geometry fails `0x63d2aeec` (`r0 = 1`), emitting `[cmp_fill]` (`0x63f085c5`, `still_cmp_effect.cpp:47`) through real `0x638bb910 -> osal_uipc.ko` and returning `1`.
     - Valid geometry with an extent descriptor (`count = 1`, `PA = 0x14200000`) executes `0x63d2b524 -> 0x638be93c -> 0x63d2b05e` (`r0 = 0x20` for `mode = 0`) and `0x63d2b306 -> 0x63d2c100 -> 0x63d2b05e` (`r0 = 0x23` for `mode = 5`), covering 100% of `0x638b9fb0..0x638b9fda` with `stub_hits == []`.

3. **`ADJ` (`LOCATED -> SPEC_READY`, 27 `[ADF][ADJ]AdfSenserCtrl::*` strings):**
   - All 17 `SetParam*` setters (`0x6361124c`, `0x636112d4`, `0x6361130c`, `0x6361139c`, `0x63611410`, `0x6361148c`, `0x636114d8`, `0x63611568`, `0x636115e8`, `0x63611630`, `0x63611678`, `0x636116a0`, `0x636116d8`, `0x63611708`, `0x63611764`, `0x6361179c`, `0x636117d4`) translate `[r1+0..1]` into Senser command bytes `[r2+8..9]` and return `0` on valid modes or `0xe002` (logging via `0x63c154f4`, `0x63614980`, and `0x63c0f3bc`) on out-of-range selectors, covering all 18 `SetParam*` format strings (`0x63e94adf..0x63e94e69`).
   - All 3 `Senser*` methods (`0x63612144` `SenserSetSweepFile`, `0x63612258` `SenserChkSoundSweep`, `0x636123c0` `SenserChkSoundTone`) run against the live `AdfSenserCtrl` singleton (`0x636111d0 -> 0x6418e760`), `Senser` singleton (`0x635e94e0 -> 0x6417de64`, state at `+0x1c`), and real `osal_uipc.ko` reply queue `0x00580253` (`0x63611808` / `0x63611864` -> `osal_rcv_msg_tmo`). Twenty-six of the 27 strings are single-thread reachable; `0x63e94fac` (`"SenserChkSoundSweep Parameter err %x"` at `0x63612350`) sits after `0x63c0e39a` (`u8 [r5+0x1c] <= 2`) and exhaustive `{0, 1, 2}` checks at `0x63612288..0x63612292`, making it unreachable without a concurrent `[r5+0x1c]` race between `0x6361227e` and `0x63612288` (verified both ways in the test).

## 3. Forty-five `S2C` `Camera::Minna` `[TRK]` functions promoted to `SPEC_READY`

Whole-`.data` Itanium C++ ABI vtable/RTTI inspection (`0x644fa688..0x644fab38`) identifies the templated `Camera::Minna::SaIpDriver_base<Drv, DrvIF, Param, Result, Listener, SaParam, SaOutput>` hierarchy instantiated for `Aed::AedDrv` (`vtable 0x644fa748`, ctor `0x6376a67c`), `Drt::DrtDrv` (`vtable 0x644fa888`, ctor `0x6376ce50`), and `Rotate::RotateDrvImpl` (`vtable 0x644faa68`, ctor `0x6376d498`), alongside `TimerManager` (`vtable 0x644faae8`, ctor `0x63772bc0`) and `WorkbufferManager` (`vtable 0x644fab38`, ctor `0x63772dfc`). Executing the original constructors and replaying all normal and error/OOM branches proves 45 `S2C` functions (`stub_hits == []`):

| Family / Role | `S2C` indexed function VAs (`45` total) | Verified contract |
| --- | --- | --- |
| `[TRK]` SRAM / `RCRAW` init | `0x63769ff8` (`1`) | Allocates `[TRK]` SRAM unit via `0x63940be4 -> dmm.ko` (`DmmConfig.bin` returns `PA = 0xfe3d0000`, `size = 0x9c4`, matching `cmp r2, #0x9c4` at `0x6376a024`) and writes `0xf3031170 = 0xfe3d0000`, `0xf3031174 = 0x9c4`. |
| `WorkbufferManager` & `TimerManager` | `0x63772c30`, `0x6377284c` (`2`) | `0x63772c30` returns `[this+0xc]` when non-zero or logs RTTI (`0x63cd3178`) + `[this+0x2c]` and returns `0`; `0x6377284c` short-circuits on `id == 0` or delegates to `0x63772750(this+4, id, id, 0)`. |
| `Aed` / `Drt` param & result copy | `0x6376a546`, `0x6376c91c`, `0x6376cd0e` (`3`) | `0x6376a544` (`0x6376a546`) null-checks `r1`/`r2`, copies 11 words `r1[0..10] -> r2[1..11]`, and zeroes `r2[1]` when `r1[11] & ~[cfg+0xf4] != 0`; `0x6376c91c` populates `DRT_SA_PARAM` (`[this+0x94]`) across modes `1` (`sub 1..4` + `>4` error), `2`, and invalid; `0x6376cd0c` (`0x6376cd0e`) unpacks 8 detection-result pairs for `r2 == 1`, zeroes `[r1]` for `r2 in {0, 2}`, and logs RTTI error for `r2 > 2`. |
| Active-count decrement | `0x63770980`, `0x63770ed8`, `0x63771450` (`3`) | Entries `0x6377097c`/`0ed4`/`144c`: decrements `[this+0x90]` when `> 0`; logs RTTI underflow when `== 0`. |
| SA status guard | `0x6376d8f0`, `0x6376e7d0`, `0x6376f6a8` (`3`) | Returns `1` when `u8 [pkt+0xa] <= 2`; logs packet fields + RTTI class name and returns `0` when `> 2`. |
| UIPC control-packet senders | `0x6376e5e4`, `0x6376e6a0`, `0x6376e738`, `0x6376f4c4`, `0x6376f578`, `0x6376f610`, `0x6377039c`, `0x63770434`, `0x637704cc` (`9`) | Allocates `0x3c`-byte UIPC message via `0x63763f3c` and dispatches via `0x63763f6c`, or logs RTTI error when `osal_uipc.ko` `fblock_bitmap` is exhausted. |
| SA `0x101` command senders | `0x6376dbd0`, `0x6376dca8`, `0x6376dd74`, `0x6376eab0`, `0x6376eb88`, `0x6376ec54`, `0x6376fa60`, `0x637707d4`, `0x63770d2c`, `0x637712a4` (`10`) | Converts DMM PAs (`0x19937800`, `0x23bb0800` from `DmmConfig.bin` units `0x3f3`/`0x3d8`) via `0x63c01d7c` and sends SA `0x101` packets (`0x63d7d850`/`80`/`8c` -> `0x63a6fbe0`), logging RTTI error on UIPC OOM. |
| DMM MMU handle close | `0x637709fc`, `0x63770f54`, `0x637714cc`, `0x6376d9fc`, `0x6376e8dc`, `0x6376f7b4` (`6`) | Releases real `DmmConfig.bin` handles (`0x3f3`, `0x3d8`, `0x3d7` opened via `0x63940be4` + `0x63940ad0`) through `0x63940720(hdl, 2, 6) -> dmm.ko` (`0x0`), resets `[this+0x9c+2*i] = 0xffff`, and logs RTTI error on invalid handles (`0xfffffffc`). |
| Stop wrappers, dump handlers & command dispatchers | `0x637706e4`, `0x63770c5c`, `0x6377199c`, `0x63771cf0`, `0x63772044`, `0x63770578`, `0x63770af0`, `0x63771048` (`8`) | `0x637706e4`/`0c5c` invoke `[vtable+0xc](this)`; `0x6377199c`/`1cf0`/`2044` check `strnlen([this+0x1c], 0xff)` (`0x63abb004`) and invoke `[vtable+0x3c]` across `[this+0x88] in {0, 1}`; `0x63770578`/`0af0`/`1048` route `[pkt+1..2]` across command slots `+0x44..+0x54` (`vtable+0x1c..+0x2c`) and log unrecognized IDs. |

## Assumptions, boundaries, and what is not established

- The six `Camera::Minna` methods in `0x63769ff8..0x63772c30` that call `0x63d7eadc -> 0x63a737a0 -> 0x63a70108` (`0x6377172a`, `0x63771a7e`, `0x63771dd2`, and `state == 2` callers `0x637722fc`, `0x63772464`, `0x637725cc`) plus the three 1,656-byte `OnReceive` dispatchers (`0x6376de40`, `0x6376ed20`, `0x6376fbf8`) await an external DDL/SA peer queue in `0x63a70108` and remain `UNMAPPED` for a dedicated peer-queue slice.
- Kernel `printk` (`0x603c44b8`), `udelay` (`0x60257efc`), `__backtrace` (`0x60256b78`), and `dmm.ko`'s `filp_open`/`vfs_read` on `/setting/DmmConfig.bin` are serviced by deterministic host callbacks supplying the exact `0800_appli/setting/DmmConfig.bin` bytes (`3e68b4f4…`).

## Reproduction

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2c_liro_linked_tags_and_minna_contracts -v
```

Result: `Ran 2 tests in 1.146s — OK` (`TestAvcamS2cSevenBinaryTagsAndMinnaClosure` + offline-CI `TestSyntheticMinnaDecrementAndBoundsGuard`; verified clean `skipTest` when local extracted firmware is absent).
