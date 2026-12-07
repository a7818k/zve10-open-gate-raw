# E3001 - av-cam `S1B` UIPC-linked command contracts: 37 commands replayed end to end with `osal_uipc.ko`

2026-11-29. Offline linked Unicorn execution of packaged ILCE-6400 2.00 updater binaries (`av-cam.bin` + `osal_uipc.ko`). No camera, QEMU, or USB run was performed. Earlier command records ([E1901](1901-avcam-forward-policy-and-af-mode-boundaries.md), [E1902](1902-avcam-custom-wb-spot-focus-and-tracking-boundaries.md), [E1903](1903-avcam-frame-lock-trace-gate-and-forward-rows.md), [E1904](1904-avcam-setting-dispatch-boundaries.md)) stopped at `av-cam.bin`'s UIPC service thunks (`0x635dd3e8` `osal_snd_msg` and `0x635dd4ac` `osal_valloc_msg_wait`) whenever a command entered message tracer `0x63d38394`, trace transport `0x6393f640` (`0x63d403e0`), unsupported-PID reply `0x63dc421c` (`0x63d39fc2`), sender reply `0x63dc4284` (`0x638edd94`), tracking/face queue sender `0x63b1ce9c`/`0x63b1cf9c`, or AF/timer event sender `0x638ea49c`/`0x638ea4cc`. Linking `osal_uipc.ko` (`3743275b…`, initialized via `k_uipc_init` as established in [E1909](1909-avcam-osal-uipc-queue-semantics.md)) into the `0x63be0cd4` command-dispatcher address space executes every one of those shared transports as original code with zero synthesized `av-cam.bin` callee returns and zero non-UIPC service-table calls across **37** remaining `S1B_liro_ipc_commands.json` rows (`34 LOCATED + 3 DECOMPILED -> 37 SPEC_READY`, `commands`: `86.1579% -> 95.5263%`).

## Inputs and tools

| Input | SHA-256 |
| --- | --- |
| `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`38,940` B, ELF32 ARM relocatable) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`65,276` B, `.rel.init.data` slot verification only) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |

Tools: Python 3.14, Unicorn, Capstone, and `tests/test_avcam_s1b_uipc_commands.py`. Map-first queries executed before analysis: `E0776`, `E1777`, `E1909`, `0x6393f640`, `0x63b1ce9c`, `0x63d38394`, and `0x63bdfce0`.

## 1. Shared UIPC transport, queue, and completion contracts

`liro.ko` `.rel.init.data` binds service-table slots `+0x1a8..+0x1e0` at `0x635c60d8` directly to `osal_uipc.ko` exports (`osal_stat_msgq`, `osal_set_msgq_broadcast_mode`, `osal_snd_msg`, `osal_snd_sync_msg`, `osal_snd_sync_direct`, `osal_rcv_msg_tmo`, `osal_reg_msg_queue_cb`, `osal_unreg_msg_queue_cb`, `osal_reg_sync_msg_queue_cb`, `osal_valloc_msg_wait`, `osal_free_msg`, `osal_set_msg_pri`, `osal_get_msg_pri`, `osal_dynamic_id`, `osal_msg_size`). After `k_uipc_init()` initializes the 1 MiB UIPC region (`155` RT pools including `0x14000` B on queue `0x8f013a`, `12,831` fixed 32-byte blocks, and `0x20000` B global vpool):

- **Policy `1/1` & `log_ctrl` bit-4 message tracer (`0x63d38394 -> 0x63d38df8 -> 0x638ec1b8`):** Reads `[message - 4]`, packs the `0x1c`-byte type-8 command trace record, allocates from queue `0x8f013a`'s RT pool via `osal_valloc_msg_wait`, queries `0x910042` via `osal_snd_sync_direct` (`0xfffffc04` when unregistered, handled inline), enqueues on `0x8f013a` via `osal_snd_msg`, and returns to `0x63be0d34` so the dispatcher enters the row's checker and handler.
- **Trace gate & transport (`0x63d403e0 -> 0x6393f5e8` / `0x6393f640`):** When `[0x64430546 + 6]` (`0x6443054c`) masks category 4 (e.g. `0xffef`), `0x63d403e0` returns immediately with zero queue allocations; when open (`0x0000` image state or `0xffff`), `0x6393f640` allocates and enqueues the 12-byte `{cat, id, w0, w1}` trace packet on `0x8f013a` and returns.
- **Common logger (`0x6393ff0c -> 0x63abea24 vsnprintf -> 0x6393f794 -> 0x6393f640`):** Formats the diagnostic string on the stack and enqueues up to two records (categories 1 and 3 while `[0x6439dxxx] < 0x9ff0 - len`) on `0x8f013a`, returning cleanly to checker/handler/slot callers.
- **Unsupported-PID / refusal reply (`0x63dc421c -> 0x63d39fc2`):** Zeroes a 12-byte stack packet `{1, 0, cmd_id, msg_u32_4, 0xf001}`, enqueues it on UIPC queue `0x20002`, and returns. For policy `0/x` rows (`0x400a`, `0x411d`, `0x4121`), `0x63be0cd4` calls `0x63dc421c`, logs `FW: ERROR: PID is not supported: %x` on `0x8f013a`, and returns `0` without calling checker or handler.
- **Sender completion reply (`0x63dc4284 -> 0x63d3839c + 0x638edd94`):** Reads `sender = [message - 4]` via `0x63dc41e0`; when `(sender >> 16)` is `0xbf` or `0xdc` it returns `0` without sending; otherwise it traces the 12-byte `{1, _, cmd_id, msg_u32_4, 0xf000}` packet to `0x8f013a` and enqueues it on UIPC queue `sender`.
- **Pending completion slot (`0x63bdfce0`):** When primary slot `0x64407adc` (`+0xc == 0`) is free, writes `{1, cmd_id, msg_u32_4, sender, callback}` to `0x64407adc..0x64407ae8` (logging `QUEUEING` if `0x6440858c+0xc != 0`) and returns `1`; when `0x64407adc+0xc != 0`, logs `FAILED` to `0x8f013a` and returns `0`.
- **Tracking/face & AF/timer subsystem queues:** `0x63b137fc` (`0x63dc4272`, `0x4009`, `0x405c`, `0x40a6`) and `0x63b13a30` (`0x40bc`) allocate via `0x63b1ce9c` (`0x6394141c`) and enqueue on `0x60197` via `0x63b1cf9c`; `0x638ea49c` (`0x400f`, code `0x0206`) and `0x638ea4cc` (`0x402a`, `0x408c`, code `0x8306`) enqueue 32-byte records on `0x302d9` via `0x638ecd4c`.

## 2. Verified 37-command cohort (`S1B_liro_ipc_commands.json`)

Every row below completed **36** baseline matrix runs (`marker in {0, 1}` x `log_ctrl in {0x00, 0x01, 0x10}` x `payload_fill in {0x00, 0x01, 0xff}` x `sender in {0xbf0100, 0xa10100}` = `1,332` runs) plus **29** targeted branch-closure runs (`0x402a` mode word `0..3`, `0x408c` focus-hold release gate `0/1`, `0x40c2` trace mask `0x0000/0xffef/0xffff`, `0x4109` readiness `0/1` and valid/default-sizeh/invalid tuples, `0x63bdfce0` primary/secondary slot contention, `0x40cc` crank gate `0/1`, and standalone checker/handler runs on `0x400a`/`0x411d`/`0x4121` = **1,361** total Unicorn runs) with **0** non-UIPC service-table hits and **0** faults:

| ID | Hex | Prev | Pol | Flag | Checker | Handler | Ret | Observed UIPC Queues | Handler State Writes (`0x64407000..0x644e0000`) |
| ---: | --- | --- | :---: | :---: | --- | --- | :---: | --- | --- |
| `16389` | `0x4005` | `LOCATED` | `1/1` | `0` | `0x63dc41df` | `0x63dc42ad` | `1` | `0x8f013a, 0xa10100` | `none` |
| `16393` | `0x4009` | `LOCATED` | `1/0` | `1` | `0x63dc41df` | `0x63bdfaa1` | `1` | `0x60197, 0x8f013a` | `0x64408209(1B)` |
| `16394` | `0x400a` | `LOCATED` | `0/0` | `1` | `0x63dc41df` | `0x63bdfa71` | `0` | `0x20002, 0x8f013a` | `none` |
| `16399` | `0x400f` | `LOCATED` | `1/1` | `1` | `0x63bd6aa1` | `0x63be0b55` | `1` | `0x302d9, 0x8f013a, 0xa10100` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x64407ccc(4B)` |
| `16426` | `0x402a` | `LOCATED` | `1/0` | `0` | `0x63bd7571` | `0x63bdf9a5` | `1` | `0x302d9, 0x8f013a` | `0x64407e4a(1B), 0x644080c4(4B), 0x64408170(4B), 0x64408178(4B)` |
| `16437` | `0x4035` | `LOCATED` | `1/1` | `1` | `0x63bd7615` | `0x63be0231` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x644082ac(1B)` |
| `16466` | `0x4052` | `LOCATED` | `1/1` | `1` | `0x63bd7b8d` | `0x63be0329` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x644082b8(4B)` |
| `16467` | `0x4053` | `LOCATED` | `1/1` | `0` | `0x63bd7a51` | `0x63bdffb5` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x64408058(1B)` |
| `16476` | `0x405c` | `LOCATED` | `1/0` | `1` | `0x63dc41df` | `0x63bdfa21` | `1` | `0x60197, 0x8f013a` | `0x64408209(1B)` |
| `16501` | `0x4075` | `LOCATED` | `1/1` | `0` | `0x63dc41df` | `0x63be042d` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x6440838c(1B)` |
| `16502` | `0x4076` | `LOCATED` | `1/1` | `0` | `0x63dc41df` | `0x63be0499` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x6440838d(1B)` |
| `16503` | `0x4077` | `LOCATED` | `1/1` | `0` | `0x63dc41df` | `0x63be0505` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x6440838e(1B)` |
| `16504` | `0x4078` | `LOCATED` | `1/0` | `0` | `0x63bd86a5` | `0x63bdcf59` | `1` | `0x8f013a` | `0x6440838f(1B), 0x64408390(1B)` |
| `16505` | `0x4079` | `LOCATED` | `1/1` | `0` | `0x63dc41df` | `0x63be0571` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x64408398(1B)` |
| `16514` | `0x4082` | `LOCATED` | `1/1` | `0` | `0x63bd8811` | `0x63be03c1` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x64408150(4B)` |
| `16515` | `0x4083` | `LOCATED` | `1/0` | `0` | `0x63bd8845` | `0x63bdd221` | `1` | `0x8f013a` | `0x64408154(4B), 0x64408158(1B), 0x64408159(1B), 0x6440815a(1B), 0x6440815b(1B), 0x6440815c(1B)` |
| `16524` | `0x408c` | `LOCATED` | `1/0` | `0` | `0x63bd89bd` | `0x63bdf93d` | `1` | `0x8f013a` | `0x64408168(4B)` |
| `16526` | `0x408e` | `LOCATED` | `1/1` | `0` | `0x63dc41df` | `0x63be05dd` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x64408399(1B)` |
| `16528` | `0x4090` | `LOCATED` | `1/1` | `0` | `0x63dc41df` | `0x63be09a5` | `1` | `0x8f013a, 0xa10100` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x64407c5c(4B)` |
| `16533` | `0x4095` | `LOCATED` | `1/0` | `0` | `0x63dc41df` | `0x63bdf90d` | `1` | `0x8f013a` | `0x644a0cfa(1B)` |
| `16550` | `0x40a6` | `LOCATED` | `1/0` | `1` | `0x63bd8e11` | `0x63bdfae5` | `1` | `0x60197, 0x8f013a` | `0x64408401(1B)` |
| `16561` | `0x40b1` | `LOCATED` | `1/0` | `0` | `0x63bd86d9` | `0x63bdcf1d` | `1` | `0x8f013a` | `0x64408394(4B)` |
| `16564` | `0x40b4` | `LOCATED` | `1/0` | `0` | `0x63bd911d` | `0x63bdca3d` | `1` | `0x8f013a` | `0x644084b4(4B)` |
| `16568` | `0x40b8` | `LOCATED` | `1/0` | `0` | `0x63dc41df` | `0x63bdc985` | `1` | `0x8f013a` | `none` |
| `16572` | `0x40bc` | `LOCATED` | `1/0` | `1` | `0x63dc41df` | `0x63bdf8d5` | `1` | `0x60197, 0x8f013a` | `none` |
| `16573` | `0x40bd` | `DECOMPILED` | `1/1` | `0` | `0x63bd9249` | `0x63be0649` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x644084b8(4B)` |
| `16578` | `0x40c2` | `DECOMPILED` | `1/0` | `0` | `0x63bd9301` | `0x63bdf5c5` | `1` | `0x8f013a` | `0x644083a5(1B)` |
| `16588` | `0x40cc` | `LOCATED` | `1/1` | `0` | `0x63bd9751` | `0x63be0075` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x64407d5c(4B)` |
| `16589` | `0x40cd` | `LOCATED` | `1/1` | `0` | `0x63bd97c5` | `0x63be02a5` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x644082d8(2B)` |
| `16630` | `0x40f6` | `LOCATED` | `1/1` | `0` | `0x63dc41df` | `0x63be0921` | `1` | `0x8f013a, 0xa10100` | `0x64408478(1B), 0x64408479(1B)` |
| `16642` | `0x4102` | `LOCATED` | `1/0` | `0` | `0x63dc41df` | `0x63bdaea5` | `1` | `none` | `0x644084c4(4B), 0x644084c8(4B), 0x644084cc(4B), 0x644084d0(4B), 0x644084d4(4B), 0x644084d8(4B)` |
| `16649` | `0x4109` | `LOCATED` | `1/0` | `0` | `0x63dc41df` | `0x63bdfbc9` | `1` | `0x8f013a` | `0x64407c64(4B), 0x64407c68(4B), 0x64407c70(4B), 0x64407c74(4B), 0x64407d5c(4B), 0x64407d68(4B)` |
| `16650` | `0x410a` | `LOCATED` | `1/0` | `0` | `0x63bda989` | `0x63bdba15` | `1` | `0x8f013a` | `0x64408484(4B)` |
| `16669` | `0x411d` | `LOCATED` | `0/1` | `0` | `0x63dc41df` | `0x63be078d` | `0` | `0x20002, 0x8f013a` | `none` |
| `16673` | `0x4121` | `DECOMPILED` | `0/0` | `0` | `0x63bd9935` | `0x63bdc42d` | `0` | `0x20002, 0x8f013a` | `none` |
| `16685` | `0x412d` | `LOCATED` | `1/1` | `0` | `0x63bd7409` | `0x63be00fd` | `1` | `0x8f013a` | `0x64407adc(1B), 0x64407ade(2B), 0x64407ae0(4B), 0x64407ae4(4B), 0x64407ae8(4B), 0x644080e8(2B)` |
| `16688` | `0x4130` | `LOCATED` | `1/0` | `0` | `0x63dc41df` | `0x63dc4269` | `1` | `none` | `0x6449e165(1B)` |

## Assumptions, boundaries, and what is not established

- **Linked scope:** All `av-cam.bin` (`90d515cf…`) and `osal_uipc.ko` (`3743275b…`) instructions execute unmodified. Kernel imports inside `osal_uipc.ko` (`memset`, `memcpy`, `__memzero`, `__aeabi_uidiv`, `_find_first_zero_bit_le`, `__get_free_pages`, `wake_up_process`) use the same deterministic fixtures as [E1909](1909-avcam-osal-uipc-queue-semantics.md); no `schedule` blocking occurs because queue pools have free capacity and no user-space bit-3 subscribers are attached.
- **Downstream consumers:** Async consumers reading from UIPC queues `0x60197`, `0x302d9`, `0x20002`, `0x8f013a`, or `sender` and the async consumer of pending slot `0x64407adc` run in separate RTOS tasks outside synchronous `0x63be0cd4` command dispatch.
- **Remaining 17 `S1B` commands:** The other 17 non-`SPEC_READY` commands in `S1B` invoke non-UIPC `liro.ko` service slots (`0xb4`, `0x188`, `0x274`, `0x5c`/`0x60`/`0x7c`/`0x80`) or dereference the private `0x63921cc0` singleton and are reserved for the next slice.

## Reproduction

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s1b_uipc_commands -v
```
