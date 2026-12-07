# E3105 — Shard 1B (`S1B_liro_ipc_commands.json`) 100.00% Complete Shard Closure (`218 / 218` Functions `SPEC_READY`)

- **Date:** 2026-11-30
- **Status:** Verified offline via 6-binary linked Unicorn execution (`LinkedHarnessV4` + `LinkedHarnessV7`, `stub_hits == []`, `unhandled_ext_hits == []`, `0` code-skipping hooks)
- **Shard:** `docs/avcam-map/shards/S1B_liro_ipc_commands.json` (`status: LOCATED -> COMPLETE`, `functions.decompiled: 139 -> 0`, `functions.spec_ready: 79 -> 218`, `commands: 285/285 SPEC_READY`, `tags: 11/11 SPEC_READY`)
- **Maturity impact:** `94.40662603% -> 94.43531342%` (`+0.02868739%` overall; `functions: 86.128147% -> 86.223772%`)

## 1. Input & Tool Identities

| Artifact / Module | Path / Role | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | ILCE-6400 v2.00 ORIL application image (`0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | Linked UIPC queue/pool/semaphore kernel module (`0x00100000`) | `2eb6865244bfcc9fa2fb2f11a98e642661bf9bd4e1326b1749c4601b0a66ba62` |
| `osal_utm.ko` | Linked OSAL timer module | `83b557f3b0da2510a1711446778befa1cf9ad8e73581813ad0b6e4e632c031e8` |
| `liro.ko` | Linked uITRON RTOS kernel module (`cre_flg`, `clr_flg`, `dly_tsk`) | `1bc13a86b385a7c0accd66e5ef594f973d98ba6d6e22dc4c9b2e88c2fb11a084` |
| `backup.ko` | Linked NVRAM/preset backup module (`0x00900000`) | `e97cdbfbd191d93eb35d882a2e2e7023c6c9375a6b88496f552dd1c44b715f11` |
| `dmm.ko` | Linked DMA memory manager module | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| Verification suite | `tests/test_avcam_s1b_100pct_complete_closure.py` | Tracked in repository |

Exact verification commands:

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s1b_100pct_complete_closure -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 2. Verified Contracts & Execution Coverage (`139` Promoted `S1B` Functions)

Together with the `79` previously verified `SPEC_READY` `S1B` functions (`E3004` `11` + `E3006` `49` + `E3101` `17` + `E3103` `2` = `79`), `E3105` promotes all `139` remaining `DECOMPILED` `S1B` functions to `SPEC_READY` (`79 + 139 == 218`, verified for exact set equality and disjointness in `TrackedS1bCompleteClosureTests.test_s1b_is_100pct_spec_ready_and_partition_sums_to_218`):

1. **128 `ADF` / `SDF` / `VDF` / `VEF` subsystem functions via `LinkedHarnessV4` (`E3105_FAST_PROFILES_129`, plus re-verification of `0x636ffe08` at shrink-wrapped pre-prologue `0x636ffe04`):**
   - Boots `av-cam.bin` through `.rel.dyn` self-relocation (`0x635dcb22`), all non-blocking `.init_array` C++ static constructors (`0x63dca700`, `630` entries), `VEF::CmdFactory::Initialize` (`0x63742230`), `VEF::Subsystem::Initialize` (`0x63746070`), `osal_uipc.ko` `fblock_init` (`0x105054`) + `osal_alloc_init` (`0x100094`) with `waiter_head == 0` at `qd + 0x10`, and `SDF` initializers (`0x6388eb70..0x638edf6c`) + `liro.ko` `set_flg(0x0e, 0xffffffff)` (`0x635dcf30`).
   - Executes all `128` newly promoted functions across relocated `.data` C++ vtables (`0x644f8a28`, `0x644f84d0`, `0x644f7ef0`, `0x644f3258`, `0x644f5780`, `0x644f5880`, `0x644f59d0`, `0x644f7b20`, `0x644e3cf0`, `0x644e6370`, `0x644f8748`) and shrink-wrapped `ldr r3, [rX]` pre-prologue entries (`0x635f8fb8`, `0x63607d9c`, `0x636ffec0`, `0x6371afec`, `0x6371b044`, `0x6371b254`, `0x6371bc78`, `0x6371c550`, `0x6371d6f4`, `0x6371dc84`, `0x63720e62`, `0x6372d728`, `0x63731bf4`, `0x6373269c`, `0x637331bc`, `0x6373ae14`, `0x63741de0`, `0x6374a228`, `0x6374a444`), returning cleanly to `LR` with `SP == sp_init`, `stub_hits == []`, and `unhandled_ext_hits == []`.
2. **Hookless `osal_uipc.ko` queue-driven worker execution (`0x636ce248` `SDF::TaskMain` & `0x63745dfc` `VEF::Subsystem::TaskMain`):**
   - Allocates real UIPC buffers via `0x635dd4ac` (`osal_valloc_msg_wait`) and enqueues genuine UIPC messages via `0x635dd3e8` (`osal_snd_msg`) on queues `0x0056000f` (`SDF::TaskMain`) and `0x005a0048` (`VEF::Subsystem::TaskMain`), driving both workers through unmodified `osal_uipc.ko` `osal_rcv_msg` dequeue and message-dispatch bodies (`0x636ce248 -> 0x636ce356`, `0x63745dfc -> 0x63745f8a`) with `0` code hooks, `stub_hits == []`, and `unhandled_ext_hits == []`.
3. **Eight specialized `S1B` subsystem contracts (`0x63608e44`, `0x6360924c`, `0x636cc134`, `0x63733654`, `0x6373fb9e`, `0x6374313c`, `0x638d4818`, `0x63acd294`):**
   - `0x6373fb9e` (shrink-wrapped entry `0x6373fb9c: ldr r3, [r2]`): dispatches virtual slots `+0x1c`, `+0x20`, `+0x48` (`r1`), `+0x0c` (`r2`), and `+0xf0` (`60`th slot on copied sub-object `[r2]` via `0x6373387c -> 0x637347b0`) using genuine 68+ slot `.data` vtable `0x644f8a28` and registered UIPC queue `0x005a0048` (`qd + 0x10 == 0` empty waiter list).
   - `0x63acd294`: evaluates capability/mode scaling across `0x63ad4960..0x63af2710` and `0x63ad65e0..0x63ad6616` (`bl #0x635d9b28` `__aeabi_idiv` on `[0x643349b8 + 0xc58]`); hookless `.bss` pre-population avoids Unicorn 2.1.4 stale Thumb-2 `ITSTATE` leakage across `0x63ad397e..0x63ad3988` (`ite ne; ldrbne.w; ldrbeq.w; bx lr`).
   - `0x638d4818`: `SDF` session teardown (`0x638d4818..0x638d493e`) verified on `LinkedHarnessV7` (`k_uipc_init` + `k_osal_init`, queues `0x008f013a` and `0x008f0313` registered to `avcam_ret0_cb`), proving `0x63d2152a`'s `0xffff` unallocated-handle sentinel contract at `SDF + 0x6690` (`[r0 + 2*(r1 + 0x3348)] == 0xffff` skips `0x63d3676c` cleanup; active handles reset to `0xffff`), `liro.ko` `clr_flg(0x13, ~mask)` (`0x635dcf4c`), and `0x63b36584` (`[0x6449a9db] == 1` fast exit), returning `R0 = 0` at `0x638d493e`.
   - `0x63608e44`, `0x6360924c`, `0x636cc134`, `0x63733654`, and `0x6374313c`: verified end-to-end across `ADF`/`SDF`/`VEF` post-init contexts (`stub_hits == []`, `unhandled_ext_hits == []`).

## 3. Assumptions, Boundaries & What Is Not Established

- Kernel synchronization/scheduler/IRQ primitives resolved via `ALLOWED_KERNEL_EXTS_V2 | EXTRA_KERNEL_EXTS` (`__rt_mutex_init`, `__mutex_do_init`, `hwtimer_schedule_timeout`, `rt_mutex_lock`/`unlock`, `kfree`/`vfree`, `up`/`down`, `wait_for_completion`, etc.) model non-contended single-CPU Linux kernel execution (`E3104`).
- Full multi-task asynchronous producer/consumer interleaving between Linux user-space `im.elf` (`/dev/uipc`) and live `av-cam.bin` `SDF`/`VEF`/`ADF`/`VDF` worker threads remains an L2/L3 full-machine integration topic outside Shard `1B`'s function-level contract scope.
