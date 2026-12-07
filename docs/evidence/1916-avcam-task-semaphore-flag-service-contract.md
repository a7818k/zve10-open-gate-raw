# E1916 - av-cam task, semaphore and event-flag service contract (task-abi)

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or network access. This record establishes, by replay of the original instructions, the behavioral contract of every task, semaphore, event-flag and dispatch/CPU-lock service that av-cam.bin calls through liro.ko. It builds on [E1906](1906-avcam-liro-task-sync-and-irq-delivery-abi.md), which decompiled the creation, start, exit, semaphore and flag paths, and closes the two points E1906 left open (kernel priority limit, timeout argument). The microsecond unit of the kernel timer comes from E1905 (open PR #280, branch `avcam/lever-abi-a`, not merged on this base); this record replays only the liro.ko side of the conversion.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` (ELF32 ARM REL) | 65,276 | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `nflasha3/vmlinux.bin` (ARM, VA `0x60108000`) | 4,085,888 | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |

Tools: Python 3.14, Unicorn 2.1.4, capstone, `tools.research.bl_disasm`, kallsyms decoded by `tools.research.decode_kernel_kallsyms` (24,600 symbols). liro.ko addresses below are `.text` offsets (`objdump -dr liro.ko` shows them directly); av-cam and kernel addresses are VAs. Object offsets (`+0x38`) are relative to the task, semaphore or flag object.

## 1. Scope: the services av-cam calls

Method. A whole-image scan looked for the Thumb sequence `ldr Rt,[Rn,#0x14]`, then `ldr(.w) Rd,[Rt,#X]` within four instructions, then `blx Rd` or `bx Rd`, at every halfword. It found 116 sites. One, `0x63603bc0`, is a C++ virtual call that crosses a branch and is not a service wrapper. The same scan over ARM encodings at every word found none. Callers were counted as whole-image Thumb BL/BLX/B.W encodings that target each wrapper. These counts are upper bounds, because data that decodes as BL is included. The table also gives Phase 0 `call_edge` rows. No aligned data word holds any of these wrapper addresses with the Thumb bit.

| Service | Slot | Wrapper | BL/B.W encodings | Phase 0 edges |
| --- | --- | --- | ---: | ---: |
| CRE_TSK | +0x0 | `0x635dcce4` | 1 | 1 |
| del_tsk | +0xc | `0x635dcd00` | 1 | 1 |
| act_tsk | +0x10 | `0x635dcd1c` | 73 | 71 |
| sta_tsk | +0x18 | `0x635dcd38` | 1 | 1 |
| ext_tsk | +0x1c | `0x635dcd54` | 4 | 3 |
| exd_tsk | +0x20 | `0x635dcd70` | 5 | 2 |
| ter_tsk | +0x24 | `0x635dcd8c` | 1 | 1 |
| chg_pri | +0x28 | `0x635dcda8` | 12 | 12 |
| get_pri | +0x2c | `0x635dcdc4` | 8 | 8 |
| ref_tsk | +0x30 | `0x635dcde0` | 1 | 1 |
| ref_tst | +0x34 | `0x635dcdfc` | 1 | 1 |
| tslp_tsk | +0x38 | `0x635dce18` | 4 | 4 |
| wup_tsk | +0x3c | `0x635dce34` | 7 | 6 |
| dly_tsk | +0x48 | `0x635dce50` | 81 | 80 |
| CRE_SEM | +0x4c | `0x635dce6c` | 1 | 1 |
| del_sem | +0x58 | `0x635dce88` | 1 | 1 |
| sig_sem | +0x5c | `0x635dcea4` | 36 | 33 |
| twai_sem | +0x60 | `0x635dcec0` | 32 | 32 |
| ref_sem | +0x64 | `0x635dcedc` | 3 | 3 |
| CRE_FLG | +0x68 | `0x635dcef8` | 1 | 1 |
| del_flg | +0x74 | `0x635dcf14` | 1 | 1 |
| set_flg | +0x78 | `0x635dcf30` | 175 | 84 |
| clr_flg | +0x7c | `0x635dcf4c` | 182 | 169 |
| twai_flg | +0x80 | `0x635dcf68` | 114 | 114 |
| ref_flg | +0x84 | `0x635dcf88` | 25 | 25 |
| get_tid | +0x134 | `0x635dd1f0` | 20 | 20 |
| loc_cpu | +0x138 | `0x635dd20c` | 3 | 3 |
| unl_cpu | +0x13c | `0x635dd228` | 3 | 3 |
| dis_dsp | +0x140 | `0x635dd244` | 1 | 1 |
| ena_dsp | +0x144 | `0x635dd260` | 1 | 1 |
| sns_ctx | +0x148 | `0x635dd27c` | 49 | 49 |
| sns_loc | +0x14c | `0x635dd298` | 1 | 1 |
| sns_dsp | +0x150 | `0x635dd2b4` | 1 | 1 |

Slot names come from liro.ko `.rel.init.data` (E1905, E1906). The scan found no wrapper for the other task, semaphore and flag slots: `cre_tsk` +0x4, `acre_tsk` +0x8, `can_act` +0x14, `can_wup` +0x40, `rel_wai` +0x44, `cre_sem` +0x50, `acre_sem` +0x54, `cre_flg` +0x6c and `acre_flg` +0x70. It also found none for `sns_dpn` +0x154. The contract below covers the 33 services in the table. `rel_wai` is used only as a replay driver, called directly in liro.ko.

## 2. Calling convention of the av-cam wrappers

32 wrappers have one shape: `push {r3, lr}`, `ldr r3,[pc,#0x10]` and `ldr r2,[pc,#0x10]` (GOT offset), `add r3, pc`, `ldr r3,[r3,r2]`, `ldr r3,[r3,#0x14]`, `ldr r3,[r3,#slot+0x24]`, `blx r3`, `pop {r3, pc}`. They pass r0 and r1 to the service and return its r0. They overwrite r2 and r3 before the call, so the service never sees the caller's r2 or r3. No service in this group takes more than two arguments except `twai_flg`. Its wrapper `0x635dcf68` pushes {r0, r1, r2, r4, r5, lr}, walks the GOT with r4/r5, copies the caller's first stack word (the fifth argument, `tmout`) into its own outgoing slot, and passes r0-r3 unchanged. This corrects the E1906 sentence "passing r0..r3 unchanged", which holds only for `twai_flg`. Check: `python -m tools.research.bl_disasm dis 0x635dcce4 0x1c --file "$image" --base 0x635c6000` and `... dis 0x635dcf68 0x20 ...`.

## 3. Replay method

`e1910_core.py` (Reproduction) maps av-cam.bin at its VA and liro.ko `.text`, `.bss`, `.data`, `.rodata`, `.rodata.str1.1` and `.init.data` at fixed bases. It applies all `R_ARM_ABS32` and `R_ARM_CALL` relocations and fills the service table at `0x635c60d8` from `.rel.init.data`. Every service call in the replay enters the av-cam wrapper in Thumb state. Objects are the av-cam static records: task table `0x64506c58` (stride 0x9c), semaphore table `0x64505cc8` (0x24) and flag table `0x645067d8` (0x20). They are installed through the original `CRE_TSK`, `CRE_SEM` and `CRE_FLG`. A check marked "fixture" uses a modified copy of a record instead.

Kernel imports are fail-closed. Any import that is not named below stops the run as a failure.

- Return 0: `printk`, `boot_time_add`, `kthread_bind`, `__migrate_disable`, `__migrate_enable`, `mm_domain_access`, `daemonize`, `complete`, `wait_for_completion`, `__init_waitqueue_head`, `wake_up_process`, `preempt_schedule` and `kfree`. Each call is recorded with its arguments.
- Implemented on the host: `memset` and `snprintf` (`%s`, `%d`).
- Stop the emulated thread: `schedule`, `hwtimer_schedule_timeout`, `kernel_thread` and `__bug_noarg`.

The replay models several Linux threads as saved CPU contexts with their own 8 KiB `thread_info` and `task_struct` fixtures. It records `svc #0` from `os_tsk_setprio` (r7 = 0x9c) and answers 0 for SCHED_FIFO priority 1..0x9f and -22 otherwise, the range that the kernel window in section 6 replays. The kernel calls the hook at `task_struct+0x3c8` in the switched-in task at `__schedule` `0x603c49f4..0x603c4a00`. The replay therefore runs that hook first when it resumes a thread from `schedule()` or `hwtimer_schedule_timeout()`, and it sets `task_struct+0` to 0 (TASK_RUNNING). Two further fixtures stand in for the kernel: `task_struct+0x1c` (read by `os_tsk_running`) is 1 only for the thread being run, and the per-CPU ISR flag `.data+0x100+32*cpu+8` is set by hand where a check says "ISR context". No grant, wake, pattern or wait state is injected. Every such transition comes from executing `sig_sem`, `set_flg`, `wup_tsk`, `rel_wai`, `sta_tsk`, `act_tsk` or `ter_tsk`.

## 4. Contract

### 4.1 Common rules

- **ID slots.** IDs index 8-byte `{lock, object}` slots at `.bss`+0x780 (tasks), +0x580 (semaphores) and +0xf78 (flags): `slot = base + 8*(id-1)`. Lookups return -18 for ID 0 or an ID above 255 (tasks) or 64 (semaphores, flags). They return -42 for an empty slot. Otherwise they keep the slot locked and add 1 to object +0. `CRE_TSK`, `CRE_SEM` and `CRE_FLG` check only that the slot is empty (-41 otherwise). They do not range-check the ID. Replay: `CRE_SEM(65, obj)` stores the object in task slot 1, and `CRE_SEM(0, obj)` stores it at `.bss`+0x57c. All av-cam record IDs are in range: tasks 1..201, semaphores 1..50, flags 1..40 (E1906).
- **Slot lock.** `os_lock` masks IRQs, increments the preempt count and spins on bit 31 of the lock word. `os_unlock` stores 0, restores the CPSR control field and decrements the preempt count. It calls `preempt_schedule` when `thread_info` flags bit 1 is set (replayed for both `os_unlock` and `ena_dsp`).
- **Reference counts.** Every av-cam record has +0 = 1 and +4 = 0. `CRE_TSK` leaves +0 = 2 (E1906). `CRE_SEM` and `CRE_FLG` do not change +0. Deletion never frees a record, because +4 bit 0 is clear: after `del_tsk` or `exd_tsk` a task record has +0 = 1, and after `del_sem` it has +0 = 0. A fixture with +4 = 1 is freed once by `kfree` when its count reaches 0.
- **Timeouts.** 0 polls. -1 (TMO_FEVR) calls `schedule()` without a timer. Any other value N, including other negative values, calls `hwtimer_schedule_timeout(1000*N mod 2^32)`. Replayed values: `dly_tsk(5)` gives 5000, `dly_tsk(0)` gives 1000 (0 becomes 1), and `tslp_tsk(10)`, `twai_sem(1,10)` and `twai_flg(...,10)` give 10000. `twai_sem` with -2 gives 0xfffff830. E1905 replays the kernel side, which returns a negative argument immediately and counts in microseconds.
- **TSK_SELF.** `act_tsk`, `chg_pri`, `get_pri`, `ref_tsk`, `ref_tst` and `wup_tsk` replace ID 0 with the current task ID (TPIDRURO object +0x18) when `sns_ctx()` is 0. In ISR context the ID stays 0 and the result is -18. From a Linux thread that is not a uITRON task (TPIDRURO = 0), the replay faults reading address 0x18 at `act_tsk`+0x28 (`.text` 0x28fc).
- **Priority.** `set_prio` passes `0x9f - pri` as the SCHED_FIFO priority. The kernel accepts 1..0x9f (section 6), so priorities 0..158 are valid. av-cam records use 0..158. `chg_pri` has no range check: replayed `chg_pri(4, 158)` returns 0, while 159 and 160 make `sched_setscheduler` return -22 and `os_tsk_setprio` reaches `__bug_noarg` (call at `.text` 0xe00). `os_tsk_setprio` also reaches `__bug_noarg` at 0xdc0 when the preempt count is nonzero. Replay: `ext_tsk` after `dis_dsp` stops there.

### 4.2 Tasks

| Service | Inputs | Returns | Effects (all replayed) |
| --- | --- | --- | --- |
| CRE_TSK | id, object | 0, -41 | Slot = object, +0x38 = 0 (0x2340), `os_create_task`, kernel thread `liro-kliro_<id>`, sched param 0x9f, then 0x9f-pri. The creator sleeps until the helper signals, or skips the sleep if the helper signalled first (both orders replayed). |
| sta_tsk | id, stacd | 0, -41 (ID 0, own ID, not dormant, or activation pending), -18, -42 | +0x48 = stacd, activation (below). |
| act_tsk | id or 0 | 0, -18, -42 | +0x20 += 1. If dormant and the count is now 1, activation. A request for a running task is queued. |
| ext_tsk | none | does not return | Sched param 0x9f, slot locked, longjmp to the helper. |
| exd_tsk | none | does not return | Slot cleared, longjmp. The helper releases the object and the thread function returns 0 (thread exits). |
| ter_tsk | id | 0, -28 (ID 0 or own ID), -41 (dormant), -18, -42 | See 4.3. The error paths for an ID other than 0 read TPIDRURO+0x18 (fault at 0x2b24 from a non-task thread). |
| del_tsk | id | 0, -41 (ID 0, own ID, not dormant), -18, -42 | Sched param 0x9f, slot cleared, thread woken, caller sleeps until the helper releases the object and returns 0. `liro_debug` != 0 adds a printk. |
| chg_pri | id or 0, pri (0 = initial +0x50) | 0, -41 (dormant), -18, -42 | +0x1c = pri. A waiter in a TA_TPRI queue is moved (node +0xc updated); in a FIFO queue nothing moves. If dispatch is disabled (+0x30), only +0x34 = 1 (deferred). Otherwise `set_prio`, and `schedule()` if the target is the caller. |
| get_pri | id or 0, &pri | 0, -41, -18, -42 | *p = +0x1c. |
| ref_tsk | id or 0, packet | 0, -18, -42 | +0 stat, +4/+8 +0x1c, +0xc +0xc, +0x10 +0x10, +0x14 0, +0x18 +0x20, +0x1c +0x24, +0x20 +0x28. |
| ref_tst | id or 0, packet | 0, -18, -42 | +0 stat, +4 wait factor. Stat = +8 if nonzero. Otherwise `os_tsk_running` (0xd0c) gives 1 when the Linux task's word +0 is 0 and its word +0x1c is nonzero, else 2. |
| tslp_tsk | tmout | 0, -50, -49 | Queued wakeup (+0x24) consumed first. Else state 4, factor 1, sleep. Timeout -50, `rel_wai` -49, `wup_tsk` 0. |
| wup_tsk | id or 0 | 0, -41, -18, -42 | A sleeper (state 4, factor bit 0) loses state bit 4 and is woken unless state bit 8 is set. Otherwise +0x24 += 1 with no limit (E_QOVR is never returned). |
| dly_tsk | dlytim | 0, -49 | State 4, factor 2, timed sleep. Expiry gives 0. `rel_wai` gives -49. |

Activation (`.text` 0x21a8): if +0x5c != -1, `os_thread_bind`. A CPU outside `cpu_online_mask` gives two printk calls and no bind; the replay used record 9 with CPU 1 offline. Then `wake_up_process(+0x14)`, clear state bit 0x10 and decrement +0x20. The thread enters the av-cam entry in Thumb state with r0 = +0x48 and TPIDRURO = object. Replay: task 4 entered `0x63c125cb` with r0 = 0x1234. When the entry returns, the helper re-initializes the object (0x2560: priority, +0x24..+0x34 and the hook list), clears `task_struct+0x3c8` (0x256c) and signals any waiting terminator (+0x8c). It then either runs the entry again for a pending activation (yield first) or sets state 0x10 and sleeps.

### 4.3 Termination hooks

`ter_tsk` does not stop the target directly. It drains any pending hook node (see below), queues a stack node `{next, prev, __goto_ter, ...}` on target +0x3c (0x2ba4), installs `ltron_sched_hook` at `task_struct+0x3c8` (0x2b94), sets +0x8c to its handshake and sets the target priority to the maximum (param 0x9f). It wakes the target only if state bit 4 is set, then sleeps until the target signals. The hook runner (0x1f30) does nothing while +0x38 is nonzero. Otherwise it clears the kernel hook, sets +0x38 = 1, locks the target's slot and calls the node's `__goto_ter`. That function calls `cleanup_sem` or `cleanup_flg` for wait factor 4 or 8, the mailbox, buffer and pool cleanups for 0x40, 0x100/0x200, 0x2000 and 0x4000, and nothing for the other factors (sleep 1, delay 2). It then longjmps to the helper like `ext_tsk`. Within this scope, every service that increments +0x38 runs pending hooks when it brings the count back to 0: `twai_sem`, `twai_flg`, `tslp_tsk`, `dly_tsk`, `set_prio` and `ena_dsp`. `dis_dsp`, `set_prio`, `tslp_tsk` and `dly_tsk` also check on entry. All of these sites were replayed (section 5). A target blocked in `twai_sem` or `twai_flg` unlinks its own node before the hook runs, so no node is left in the queue, and the cleanup drops the waiter's reference.

Observed consequences:

- +0x38 stays 1 after a termination that ran through the hook runner. The module disassembly has 31 stores to offset 0x38. 24 add or subtract 1. 0x3ec and 0x5b4 (suspend code) and 0x4718 and 0x4814 (message-buffer helpers) write other structures. Three write a constant to a task object: 0x1f5c (1), 0x1f94 (0, the runner's empty-list exit, not reached in the replay) and 0x2340 (0, the spawn under `CRE_TSK`). A later `ter_tsk` on the same object, without `del_tsk` and `CRE_TSK` in between, is deferred: the replayed target in `tslp_tsk(TMO_FEVR)` returned -50 and kept running, and the caller was released only when the task later returned to dormancy. av-cam's single `ter_tsk` call site is in the suspend path, which deletes and re-creates every task (E1907).
- A request that meets an entry return is completed by the dormancy path (0x2560 re-initializes the list, 0x2590 signals). +0x38 stays 0 in that case.
- A second `ter_tsk` while a request is pending pops the pending node, stores -42 at node +0x1c and calls that node's `__goto_ter` on the second caller's own thread (0x2c3c..0x2c60). This longjmps into the target's saved context. From a non-task thread the replay then faults in `reset_dsp` reading TPIDRURO(0)+0x30.
- Only `ter_tsk` produces hook nodes. Across all relocation sections of liro.ko, `__goto_ter` and `ltron_sched_hook` are referenced only by the literals at `.text` 0x2c70 and 0x2c74.

### 4.4 Semaphores

| Service | Inputs | Returns | Effects |
| --- | --- | --- | --- |
| CRE_SEM | id, object | 0, -41 | Slot = object. The object is not initialized (a re-installed record keeps its count fields). |
| sig_sem | id | 0, -43, -18, -42 | Head waiter: unlink, granted = 1, wake. The count does not change. Without waiters: count += 1, or -43 when count >= max (unsigned). |
| twai_sem | id, tmout | 0, -50, -49, -51, -18, -42 | count > 0: count -= 1. Poll on 0: -50. Otherwise state 4, factor 4, wobjid = id, +0x90/+0x94, stack node, queued by priority (TA_TPRI, +0x1c = 1, after waiters with equal or higher priority) or at the tail. After waking: granted 0, else -50, overridden by -51 if the slot no longer holds the object, else by -49 if state bit 4 was cleared. |
| del_sem | id | 0, -18, -42 | Slot cleared, every waiter granted and woken (each returns -51), count reference dropped twice (creation and lookup). |
| ref_sem | id, packet | 0, -18, -42 | +0 first waiter's task ID or 0, +4 count. |

av-cam semaphores are FIFO (attribute 0) with maximum 1. The initial count (record +0x10 of `0x64505cc8 + 0x24*k`) is 0 for IDs 1..4 and 1 for IDs 5..50, e.g. 1 at `0x64505d68` for ID 5; the replay uses semaphores 1 and 2 only. TA_TPRI order was replayed on a fixture copy with +0x1c = 1.

### 4.5 Event flags

| Service | Inputs | Returns | Effects |
| --- | --- | --- | --- |
| CRE_FLG | id, object | 0, -41 | Slot = object, not initialized. |
| set_flg | id, setptn | 0, -18, -42 | pattern \|= setptn. The queue is then walked in order. Each satisfied waiter is unlinked, its node receives the pattern and it is woken. TA_CLR (attribute bit 2) clears the pattern at the first release, before later waiters are tested. |
| clr_flg | id, clrptn | 0, -18, -42 | pattern &= clrptn. |
| twai_flg | id, waiptn, wfmode, &flgptn, tmout (stack) | 0, -50, -49, -51, -18, -42 | Mode 0: (pattern & waiptn) == waiptn. Mode 1: (pattern & waiptn) != 0. Any other mode is never satisfied. waiptn 0 with mode 0 is always satisfied. No E_PAR check. Immediate success writes *flgptn and applies TA_CLR. Blocking: state 4, factor 8, queue as for semaphores (+0x18 = TA_TPRI). On wake, *flgptn is written only for result 0. |
| del_flg | id | 0, -18, -42 | As `del_sem`. Waiters return -51 and *flgptn is not written. |
| ref_flg | id, packet | 0, -18, -42 | +0 first waiter's task ID or 0, +4 pattern. |

av-cam flags have attribute 2 (TA_WMUL, 28 records), 4 (TA_CLR, 5) or 0 (3). TA_WMUL is not enforced: two waiters on record 11 were released by one `set_flg`.

### 4.6 Dispatch and CPU lock

- `get_tid(&id)`: *p = current task ID, or 0 in a Linux thread that is not a uITRON task. Returns 0.
- `sns_ctx()`: 1 if the per-CPU ISR flag (`.data`+0x100+32*cpu+8, set by `isr_wrapper`, E1906) is set, else 0. `sns_loc()`: 1 if the per-CPU lock count (+4) is nonzero. `sns_dsp()`: 1 in ISR context, else object +0x30.
- `loc_cpu()` outside ISR context: if the count is 0, it saves the entry CPSR at per-CPU +0, sets the count to 1 and returns 0 with IRQs masked. A nested call leaves the count at 1 and returns with the entry CPSR. `unl_cpu()` sets the count to 0 and restores the saved CPSR control field, so one call fully unlocks. In ISR context `loc_cpu` increments the count and restores the entry CPSR, and `unl_cpu` sets the count to 0 without restoring.
- `dis_dsp()`: +0x2c += 1. Only when +0x2c was 0 does it disable preemption and set +0x30 = 1. `ena_dsp()`: +0x2c -= 1. If +0x30 is set, it clears +0x30 and +0x34 and re-enables preemption, whatever +0x2c is. If a priority change was deferred (+0x34), it applies `set_prio` and yields. Replayed consequence of nesting: after `dis_dsp`, `dis_dsp`, `ena_dsp`, dispatch is enabled with +0x2c = 1. A following `dis_dsp` then leaves dispatch enabled (`sns_dsp` 0). Both return 0. `reset_dsp` (helper, on every return to dormancy) clears +0x2c and +0x30 only when +0x30 is set.

## 5. Coverage

`cover.py` lists every liro.ko `.text` function reachable by BL from the 33 services and from the indirect entries `dfl_tsk_entry`, `tsk_thread_helper`, `ltron_sched_hook` and `__goto_ter`. It excludes `cleanup_mbx`, `cleanup_mbf`, `cleanup_mpf` and `cleanup_mpl`, which belong to other object families. Their calls from `__goto_ter` were replayed with unused IDs, so each lookup fails. Literal-pool words are excluded. 81 functions hold 2,414 instructions, and the union of all replay machines executed 2,376 of them. The other 38 fall into these classes:

| Class | Words (`.text`) |
| --- | --- |
| Data after `__bug_noarg` (line operands) | 0xdc8, 0xe08 |
| After a call that longjmps (`0x1e6c` or `__goto_ter`) | 0x20ec, 0x21a4, 0x2a60, 0x2ac8, 0x2c64, 0x1fc8 |
| Hook list empty at the locked re-check after a caller saw it non-empty, or `ltron_do_hook` returning; needs another thread to drain the list between the two reads (the only drain is the second-terminator path, whose replay faults first) | 0x1f84..0x1fa8 (10), 0x2220, 0x2224, 0x22c0, 0x1cbc, 0x1cc0, 0x3c58, 0x3c5c |
| `chg_pri` re-reads the queue's TPRI word and finds it changed since 0x2cf8; no service writes it after creation | 0x2d4c |
| `cleanup_sem`/`cleanup_flg` count already 0 while the waiter still holds a reference | 0x1de0..0x1df0, 0x3d84..0x3d94 |
| `os_thread_bind(task, -1)`; its only caller in scope (0x21a8) tests -1 first at 0x21bc | 0xf70, 0xf74 |

The replay passes 217 checks with no failure. The receipt (stdout) and coverage file were byte-identical across two runs: SHA-256 `9c4ecfa99cd6d75adca302de54a4102db54478041abdc1c2ba67a0a56ad19d3c` and `e05ff166411b5898bcc9472c7c9de00f3afa657f1dae27c42418d9d5ab158175`.

## 6. Kernel side

- `sys_call_table` (`0x6010e084`) entry 0x9c is `sys_sched_setscheduler` (`0x6012ecbc`). `os_tsk_setprio` sets `thread_info` addr_limit to 0 around `svc #0` (`.text` 0xdd8..0xdec) and passes r0 = the word at `task_struct+0x104`, r1 = 1 (SCHED_FIFO) and r2 = &param.
- `do_sched_setscheduler` (`0x6012e8f8`) through `__sched_setscheduler` (`0x6012e470`) was replayed with r1 = 1. Fixtures: preempt count 0, addr_limit 0, `find_process_by_pid` returns a zeroed task, `capable` returns 1 and `cap_task_setscheduler` returns 0. sched_priority 1, 0x9e and 0x9f reach `0x6012e5e4`, which is past every parameter and permission check. 0, 0xa0 and 0xffffffff return -22 from the `cmp r3, #0x9f` / `rt_policy` checks at `0x6012e4f4..0x6012e524`. Two runs gave SHA-256 `ebad72067162448f9a5e8a3760760a75a67492c2f243308f24cc9b8b49e7b291`.

## Assumptions

- The GOT word `0x645a8af8` and header +0x14 hold their file values at run time, and the loader fills the service table from `.rel.init.data` (E0765, E1905, E1906).
- liro.ko tasks run as kernel threads that pass `capable(CAP_SYS_NICE)` and the security hook, so the priority check is the only `sched_setscheduler` rejection they meet. The stop-task check after `0x6012e5e4` was not replayed.
- `svc #0` from a kernel thread reaches `sys_call_table[r7]`. The `vector_swi` entry from SVC mode was not replayed.
- Linux scheduling is modelled only at the stubs listed in section 3. Wake-up ordering, preemption, SMP concurrency and timer expiry are chosen by the replay script, not modelled.

## Failures and corrections during the work

- The first wrapper scan matched only `ldr r3,[r3,#0x14]`. It missed `twai_flg` and eight other non-task wrappers, so the scan was generalized (section 1).
- Fixture copies of records first kept the record's self-linked list heads, which pointed at the original record. Six checks failed and the next one faulted until each fixture re-linked its own heads.
- Several expectations were wrong and were corrected to the observed original behavior: `ref_tsk` packet order (+0x1c is wupcnt), the double printk for an offline CPU, task record count 1 (not 0) after deletion, and the flag count baseline. Two check labels claimed paths that coverage showed were not executed (empty hook list, cleanup's own free). They were reworded to what ran.
- The kernel window first faulted reading kernel `.bss` beyond the file. A first constant for `sys_call_table` was wrong. Both were fixed (map 16 MiB, kallsyms address).
- `gh` was not authenticated in this environment, so open pull requests could not be listed. The local fork branches were checked instead.

## Not established

- Kernel behavior behind the stubs: `schedule`, `wake_up_process`, `kernel_thread`, `kthread_bind`, `hwtimer_schedule_timeout` expiry, and whether `preempt_schedule` also runs the `task_struct+0x3c8` hook.
- The longjmp out of `__goto_ter` when the hook runs inside `__schedule` (target not inside a +0x38 section, for example a ready task switched in). The replay runs the hook and follows the longjmp. Whether the kernel's scheduler state tolerates leaving `__schedule` this way was not examined.
- The 38 instructions in section 5, and the mailbox, buffer and pool cleanups.
- The av-cam task entry bodies, and which av-cam paths use TSK_SELF from ISR context.
- Physical timing and multi-core behavior.

## Next boundary

The message-buffer (`CRE_MBF`, 76 records) and memory-pool (`CRE_MPL`, 2) services that av-cam creates at boot, whose cleanups `__goto_ter` already dispatches.

## Reproduction

Set `image`, `module` and `kernel` to the three inputs. Put the four scripts below in one directory and run them from it:

```sh
python -I e1910_replay.py "$image" "$module" cov.json > run-1.txt
python -I e1910_replay.py "$image" "$module" cov2.json > run-2.txt
cmp run-1.txt run-2.txt && cmp cov.json cov2.json
python cover.py "$module" cov.json \
  CRE_TSK,del_tsk,act_tsk,sta_tsk,ext_tsk,exd_tsk,ter_tsk,chg_pri,get_pri,ref_tsk,ref_tst,tslp_tsk,wup_tsk,dly_tsk,CRE_SEM,del_sem,sig_sem,twai_sem,ref_sem,CRE_FLG,del_flg,set_flg,clr_flg,twai_flg,ref_flg,get_tid,loc_cpu,unl_cpu,dis_dsp,ena_dsp,sns_ctx,sns_loc,sns_dsp \
  dfl_tsk_entry,tsk_thread_helper,ltron_sched_hook,__goto_ter cleanup_mbx,cleanup_mbf,cleanup_mpf,cleanup_mpl
python -I e1910_kernel.py "$kernel"
python -m tools.research.bl_disasm dis 0x603c49e4 0x24 --arm --file "$kernel" --base 0x60108000
python -m tools.research.bl_disasm dis 0x6012e4c0 0x68 --arm --file "$kernel" --base 0x60108000
objdump -dr "$module"
```

Script SHA-256: `e1910_core.py` `ed145f0627d640f464c6791a96680748b90fc0eac62103df83c10e6697387e8a`, `e1910_replay.py` `1ac9daf3e7681360cb500fe21438f529b72b5005f3d83ae6e1e6f89822d520aa`, `e1910_kernel.py` `3d7fc543b9f90227d8beaa4a1436f2866d0ba1abd34655da644b5e3678555f2c`, `cover.py` `48b05f15137819f36cde4f0b2e07bada94759bd484def399973a47405cc98efa`.

### e1910_core.py

```python
"""E1916 replay core: av-cam.bin service wrappers + relocated liro.ko in Unicorn.

Usage (from e1910_replay.py): Machine(image_path, liro_path).
Executes original instructions only. Kernel imports are fail-closed: each named
import has an explicit policy below; any other import stops the run as a failure.
Several Linux threads are modelled by saving/restoring CPU contexts; a thread that
calls schedule()/hwtimer_schedule_timeout() stops and is resumed explicitly. On
resume from schedule() the hook stored at task_struct+0x3c8 is run first, as the
kernel does at __schedule 0x603c49f4..0x603c4a00.
"""
import hashlib, struct
from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR,
                     UC_HOOK_MEM_UNMAPPED)
from unicorn.arm_const import *

IMG_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
KO_SHA = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"
IMG_BASE = 0x635C6000
SVC_TABLE = 0x635C60D8                 # descriptor 0x635c60b4 + 0x24 (loader-filled)
SEC_BASE = {".text": 0x10000000, ".bss": 0x10100000, ".data": 0x10110000, ".rodata": 0x10120000,
            ".rodata.str1.1": 0x10130000, ".init.data": 0x10140000}
STUB, SENT, CPUMASK = 0x10200000, 0x10210000, 0x10300000
SCR = 0x10500000                        # fixture objects / packets
THREADS = 0x10600000                    # 8 KiB thread_info+stack per thread, 0x10000 apart
TASKS = 0x10F00000                      # task_struct fixtures, 0x800 apart
BSS, DATA, TEXT = SEC_BASE[".bss"], SEC_BASE[".data"], SEC_BASE[".text"]
TSK_TBL, SEM_TBL, FLG_TBL = BSS + 0x780, BSS + 0x580, BSS + 0xF78
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
RET0 = {"printk", "boot_time_add", "kthread_bind", "__migrate_disable", "__migrate_enable", "mm_domain_access",
        "daemonize", "complete", "wait_for_completion", "__init_waitqueue_head", "wake_up_process",
        "preempt_schedule", "kfree"}
STOP = {"schedule", "hwtimer_schedule_timeout", "kernel_thread", "__bug_noarg"}


class Elf:
    def __init__(s, b):
        s.b = b
        shoff, = struct.unpack_from("<I", b, 0x20); es, n, si = struct.unpack_from("<HHH", b, 0x2E)
        s.secs = [dict(zip(("nm", "ty", "fl", "ad", "off", "sz", "link", "info", "al", "es"),
                           struct.unpack_from("<10I", b, shoff + i * es))) for i in range(n)]
        for x in s.secs: x["name"] = s.cstr(s.secs[si]["off"] + x["nm"])
        st = [x for x in s.secs if x["ty"] == 2][0]; s.strt = s.secs[st["link"]]["off"]
        s.syms = [dict(zip(("nm", "v", "sz", "info", "oth", "shn"), struct.unpack_from("<IIIBBH", b, st["off"] + 16 * i)))
                  for i in range(st["sz"] // 16)]
        for y in s.syms: y["name"] = s.cstr(s.strt + y["nm"])

    def cstr(s, o):
        return s.b[o:s.b.index(b"\0", o)].decode("latin1")

    def sec(s, name):
        return [(i, x) for i, x in enumerate(s.secs) if x["name"] == name][0]

    def relocs(s, i):
        out = []
        for x in s.secs:
            if x["ty"] == 9 and x["info"] == i:
                for k in range(x["sz"] // 8):
                    off, inf = struct.unpack_from("<II", s.b, x["off"] + 8 * k)
                    out.append((off, inf & 0xFF, s.syms[inf >> 8]))
        return out


class Thread:
    def __init__(s, m, name, cpu, pid, tid=0):
        s.m, s.name, s.cpu, s.pid = m, name, cpu, pid
        k = len(m.threads); s.ti = THREADS + 0x10000 * k; s.task = TASKS + 0x800 * k
        m.uc.mem_map(s.ti, 0x2000)
        m.w32(s.ti + 0x8, 0xBF000000)       # addr_limit (user) fixture
        m.w32(s.ti + 0xC, s.task); m.w32(s.ti + 0x14, cpu)
        m.w32(s.task + 0x104, pid); m.w32(s.task + 0x3C4, tid); m.w32(s.task + 0x1C, 1)  # on_cpu fixture
        s.sp0 = s.ti + 0x1F00; s.tp = 0; s.ctx = None; s.base = None; s.ev = None
        m.threads.append(s)


ALL = []


class Machine:
    def __init__(s, img_path, ko_path, extra_stop=()):
        ALL.append(s)
        img = open(img_path, "rb").read(); ko = open(ko_path, "rb").read()
        assert hashlib.sha256(img).hexdigest() == IMG_SHA and hashlib.sha256(ko).hexdigest() == KO_SHA, "input identity"
        s.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.mem_map(IMG_BASE, (len(img) + 0xFFF) & ~0xFFF); uc.mem_write(IMG_BASE, img)
        e = s.e = Elf(ko)
        for n, b in SEC_BASE.items():
            i, x = e.sec(n); uc.mem_map(b, max(0x1000, (x["sz"] + 0xFFF) & ~0xFFF))
            if x["ty"] != 8: uc.mem_write(b, ko[x["off"]:x["off"] + x["sz"]])
        s.text_size = e.sec(".text")[1]["sz"]
        for b, n in ((STUB, 0x1000), (SENT, 0x1000), (CPUMASK, 0x1000), (SCR, 0x40000), (TASKS, 0x10000)):
            uc.mem_map(b, n)
        s.sym, s.ext = {}, {}
        for y in e.syms:
            if y["name"] and 0 < y["shn"] < len(e.secs) and e.secs[y["shn"]]["name"] in SEC_BASE and not y["name"].startswith("$"):
                s.sym.setdefault(y["name"], SEC_BASE[e.secs[y["shn"]]["name"]] + y["v"])
        for n, b in SEC_BASE.items():
            for off, ty, y in e.relocs(e.sec(n)[0]):
                if y["shn"] == 0:
                    if y["name"] not in s.ext:
                        s.ext[y["name"]] = STUB + 8 * len(s.ext); s.w32(s.ext[y["name"]], 0xE12FFF1E)
                    S = CPUMASK if y["name"] == "cpu_online_mask" else s.ext[y["name"]]
                else:
                    sn = e.secs[y["shn"]]["name"]
                    if sn not in SEC_BASE: continue
                    S = SEC_BASE[sn] + y["v"]
                P = b + off; w = s.r32(P)
                if ty == 2: s.w32(P, S + w)
                elif ty == 28:
                    imm = w & 0xFFFFFF; imm -= (imm & 0x800000) << 1
                    s.w32(P, (w & 0xFF000000) | (((S + (imm << 2) - P) >> 2) & 0xFFFFFF))
                else: raise ValueError(ty)
        s.stub_name = {v: k for k, v in s.ext.items()}
        s.w32(CPUMASK, CPUMASK + 0x10); s.w32(CPUMASK + 0x10, 0xF)       # CPUs 0-3 online
        # loader-installed service table: slot k -> liro symbol named by .rel.init.data
        i, x = e.sec(".init.data")
        for off, ty, y in e.relocs(i):
            if y["name"] in s.sym and off < 0x330: s.w32(SVC_TABLE + off, s.sym[y["name"]])
        s.threads, s.calls, s.svcs, s.cov, s.hook_runs = [], [], [], set(), []
        s.stop_names = set(STOP) | set(extra_stop)
        uc.hook_add(UC_HOOK_CODE, s._stub, begin=STUB, end=STUB + 0xFFF)
        uc.hook_add(UC_HOOK_CODE, s._cov, begin=TEXT, end=TEXT + s.text_size - 1)
        uc.hook_add(UC_HOOK_INTR, s._svc)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, s._unm)
        s.unmapped = None
        uc.reg_write(UC_ARM_REG_CPSR, 0x1D3)

    # memory helpers
    def r32(s, a): return struct.unpack("<I", s.uc.mem_read(a, 4))[0]
    def w32(s, a, v): s.uc.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))
    def cstr(s, a): b = bytes(s.uc.mem_read(a, 64)); return b.split(b"\0")[0].decode("latin1")

    def _cov(s, uc, a, n, _): s.cov.add(a)

    def _unm(s, uc, acc, a, n, v, _):
        s.unmapped = (hex(a), hex(uc.reg_read(UC_ARM_REG_PC))); return False

    def _svc(s, uc, intno, _):
        r7 = uc.reg_read(UC_ARM_REG_R7); a = [uc.reg_read(r) for r in REGS[:3]]; prio = s.r32(a[2])
        # sys_sched_setscheduler: accepted range taken from the kernel window replay (1..0x9f for SCHED_FIFO)
        rv = 0 if (r7 == 0x9C and a[1] == 1 and 1 <= prio <= 0x9F) else 0xFFFFFFEA
        s.svcs.append((r7, a[0], a[1], prio, rv)); uc.reg_write(UC_ARM_REG_R0, rv)

    def _stub(s, uc, a, n, _):
        name = s.stub_name.get(a)
        args = [uc.reg_read(r) for r in REGS]
        s.calls.append((name, args))
        if name in s.stop_names:
            s.event = (name, args); uc.emu_stop(); return
        if name == "memset":
            uc.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
        elif name == "snprintf":
            fmt = s.cstr(args[2]); sp = uc.reg_read(UC_ARM_REG_SP); vals = [args[3], s.r32(sp), s.r32(sp + 4)]
            out, k = "", 0
            for part in __import__("re").split(r"(%[sd])", fmt):
                if part == "%s": out += s.cstr(vals[k]); k += 1
                elif part == "%d": v = vals[k]; k += 1; out += str(v - (1 << 32) if v >> 31 else v)
                else: out += part
            uc.mem_write(args[0], out.encode()[:args[1] - 1] + b"\0"); uc.reg_write(UC_ARM_REG_R0, len(out))
        elif name in RET0:
            uc.reg_write(UC_ARM_REG_R0, 0)
        else:
            s.event = ("UNEXPECTED_IMPORT:%s" % name, args); uc.emu_stop()

    # execution
    def _go(s, th, pc, limit):
        s.event = None; s.unmapped = None
        s.uc.reg_write(UC_ARM_REG_C13_C0_3, th.tp)
        for t in s.threads: s.w32(t.task + 0x1C, 1 if t is th else 0)   # on_cpu fixture
        try:
            s.uc.emu_start(pc, SENT, count=limit)
        except UcError as ex:
            s.event = ("FAULT", str(ex), s.unmapped)
        pcx = s.uc.reg_read(UC_ARM_REG_PC)
        if s.event is None:
            s.event = ("ret", [s.uc.reg_read(UC_ARM_REG_R0)]) if pcx == SENT else ("LIMIT", [hex(pcx)])
        th.tp = s.uc.reg_read(UC_ARM_REG_C13_C0_3); th.ctx = s.uc.context_save(); th.ev = s.event
        return s.event

    def run(s, th, fn, args=(), stack=(), limit=300000, from_base=False, cpsr=0x1D3):
        """Call fn(args) in thread th; fn is a liro symbol, an int address (|1 = Thumb)."""
        a = s.sym[fn] if isinstance(fn, str) else fn
        if from_base and th.base is not None:
            s.uc.context_restore(th.base)
            sp = s.uc.reg_read(UC_ARM_REG_SP) - 0x40
        else:
            sp = th.sp0
        sp -= 4 * len(stack)
        for k, v in enumerate(stack): s.w32(sp + 4 * k, v)
        for k, v in enumerate(args): s.uc.reg_write(REGS[k], v & 0xFFFFFFFF)
        s.uc.reg_write(UC_ARM_REG_SP, sp); s.uc.reg_write(UC_ARM_REG_LR, SENT | 1)
        if not from_base: s.uc.reg_write(UC_ARM_REG_CPSR, cpsr)
        return s._go(th, a, limit)

    def cont(s, th, r0=None, limit=300000):
        """Resume a thread stopped at an import stub: return from it with r0."""
        s.uc.context_restore(th.ctx)
        name = th.ev[0]
        if r0 is not None: s.uc.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        lr = s.uc.reg_read(UC_ARM_REG_LR)
        if name in ("schedule", "hwtimer_schedule_timeout"):
            s.w32(th.task, 0)                  # a task returning from schedule() is TASK_RUNNING
        hook = s.r32(th.task + 0x3C8)
        if name in ("schedule", "hwtimer_schedule_timeout") and hook:
            # kernel __schedule calls current->hook (task_struct+0x3c8) in the switched-in task, then returns
            pre = th.ctx; keep = s.uc.reg_read(UC_ARM_REG_R0); sp = s.uc.reg_read(UC_ARM_REG_SP)
            s.uc.reg_write(UC_ARM_REG_LR, SENT | 1); s.uc.reg_write(UC_ARM_REG_SP, sp - 0x40)
            s.hook_runs.append(th.name)
            ev = s._go(th, hook, limit)
            if ev[0] != "ret":
                return ev                      # the hook did not return (longjmp) or stopped
            tp = th.tp; s.uc.context_restore(pre); th.tp = tp
            s.uc.reg_write(UC_ARM_REG_R0, keep)
        return s._go(th, lr, limit)

    def add_entry_stop(s, addr):
        def cb(uc, a, n, _):
            s.event = ("entry", [uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_CPSR) & 0x20]); uc.emu_stop()
        s.uc.hook_add(UC_HOOK_CODE, cb, begin=addr & ~1, end=addr & ~1)

    def at_entry(s, th):
        """Save the thread context at a task entry stop as the base for task-body calls."""
        th.base = th.ctx

    def leave_entry(s, th, limit=300000):
        """Task entry function returns normally (bx lr) to tsk_thread_helper."""
        s.uc.context_restore(th.base)
        return s._go(th, s.uc.reg_read(UC_ARM_REG_LR), limit)
```

### e1910_replay.py

```python
"""E1916 replay: task / semaphore / event-flag services as av-cam calls them.

Usage: python e1910_replay.py <av-cam.bin> <liro.ko>
Every service call enters the av-cam wrapper (Thumb) that loads header+0x14 ->
descriptor slot and BLXes into the relocated liro.ko service. Objects are the
av-cam static records (CRE_TSK/CRE_SEM/CRE_FLG tables) unless a check says fixture.
"""
import json, struct, sys
sys.path.insert(0, __file__.rsplit("/", 1)[0])
from e1910_core import *
import e1910_core

IMG, KO = sys.argv[1], sys.argv[2]
W = {"CRE_TSK": 0x635DCCE4, "del_tsk": 0x635DCD00, "act_tsk": 0x635DCD1C, "sta_tsk": 0x635DCD38,
     "ext_tsk": 0x635DCD54, "exd_tsk": 0x635DCD70, "ter_tsk": 0x635DCD8C, "chg_pri": 0x635DCDA8,
     "get_pri": 0x635DCDC4, "ref_tsk": 0x635DCDE0, "ref_tst": 0x635DCDFC, "tslp_tsk": 0x635DCE18,
     "wup_tsk": 0x635DCE34, "dly_tsk": 0x635DCE50, "CRE_SEM": 0x635DCE6C, "del_sem": 0x635DCE88,
     "sig_sem": 0x635DCEA4, "twai_sem": 0x635DCEC0, "ref_sem": 0x635DCEDC, "CRE_FLG": 0x635DCEF8,
     "del_flg": 0x635DCF14, "set_flg": 0x635DCF30, "clr_flg": 0x635DCF4C, "twai_flg": 0x635DCF68,
     "ref_flg": 0x635DCF88, "get_tid": 0x635DD1F0, "loc_cpu": 0x635DD20C, "unl_cpu": 0x635DD228,
     "dis_dsp": 0x635DD244, "ena_dsp": 0x635DD260, "sns_ctx": 0x635DD27C, "sns_loc": 0x635DD298,
     "sns_dsp": 0x635DD2B4}
TREC, SREC, FREC = 0x64506C58, 0x64505CC8, 0x645067D8
RES = []


def s32(v): return v - (1 << 32) if v >> 31 else v


def check(cond, msg):
    RES.append(("PASS" if cond else "FAIL", msg)); print(("PASS " if cond else "FAIL ") + msg)


def task_rec(m, tid):
    for i in range(137):
        if m.r32(TREC + 0x9C * i) == tid: return TREC + 0x9C * i + 4
    raise KeyError(tid)


def rec(m, base, stride, n, oid):
    for i in range(n):
        if m.r32(base + stride * i) == oid: return base + stride * i + 4
    raise KeyError(oid)


def svc(m, th, name, *args, stack=(), base=True):
    """Call service `name` through its av-cam wrapper from thread th."""
    return m.run(th, W[name] | 1, args, stack=stack, from_base=base and th.base is not None)


def spawn(m, t0, tid, order="a"):
    """CRE_TSK(tid, &record.obj) from t0 with the full create handshake; returns the task thread."""
    obj = task_rec(m, tid)
    if order == "b": m.stop_names.add("wake_up_process")
    ev = svc(m, t0, "CRE_TSK", tid, obj)
    assert ev[0] == "kernel_thread", ev
    karg = ev[1][1]
    th = Thread(m, "T%d" % tid, cpu=max(0, s32(m.r32(obj + 0x5C))), pid=1000 + tid)
    ev2 = m.run(th, "dfl_tsk_entry", (karg,))
    assert ev2[0] == "schedule", ev2
    ev = m.cont(t0, r0=th.pid)
    if order == "b":
        while ev[0] == "wake_up_process" and ev[1][0] != th.task: ev = m.cont(t0, r0=0)
        assert ev[0] == "wake_up_process", ev
        ev3 = m.cont(th)                     # helper runs before the creator checks the handshake
        assert ev3[0] == "schedule", ev3
        m.stop_names.discard("wake_up_process")
        ev = m.cont(t0, r0=0)
        while ev[0] == "wake_up_process": ev = m.cont(t0, r0=0)
        check(ev[0] == "ret" and ev[1][0] == 0, "CRE_TSK(%d) order b (helper signals first): creator does not sleep, returns 0" % tid)
    else:
        assert ev[0] == "schedule", ev       # creator waits for the start handshake
        ev3 = m.cont(th)
        assert ev3[0] == "schedule", ev3     # helper signalled and sleeps dormant
        ev = m.cont(t0)
        check(ev[0] == "ret" and ev[1][0] == 0, "CRE_TSK(%d) order a (creator sleeps first): returns 0" % tid)
    m.add_entry_stop(m.r32(obj + 0x4C))
    return th, obj


def main():
    m = Machine(IMG, KO)
    t0 = Thread(m, "T0", cpu=0, pid=100)          # non-task Linux thread (task id 0)

    # ---------- creation from av-cam static records ----------
    for sid in (1, 2, 3):
        check(svc(m, t0, "CRE_SEM", sid, rec(m, SREC, 0x24, 50, sid)) == ("ret", [0]), "CRE_SEM(%d, record) -> 0" % sid)
    check(s32(svc(m, t0, "CRE_SEM", 1, rec(m, SREC, 0x24, 50, 1))[1][0]) == -41, "CRE_SEM on occupied ID 1 -> -41")
    flg_ids = {}
    for i in range(36):
        fid = m.r32(FREC + 0x20 * i); flg_ids.setdefault(m.r32(FREC + 0x20 * i + 4 + 8), fid)
    check(sorted(flg_ids) == [0, 2, 4], "flag record attributes present: %s" % sorted(flg_ids))
    for a, fid in sorted(flg_ids.items()):
        check(svc(m, t0, "CRE_FLG", fid, rec(m, FREC, 0x20, 36, fid)) == ("ret", [0]), "CRE_FLG(%d, record attr %d) -> 0" % (fid, a))
    check(s32(svc(m, t0, "CRE_FLG", flg_ids[2], rec(m, FREC, 0x20, 36, flg_ids[2]))[1][0]) == -41, "CRE_FLG on occupied ID -> -41")
    m.svcs.clear()
    T = {}
    for tid, order in ((4, "a"), (1, "b"), (9, "a"), (140, "a"), (8, "a")):
        T[tid] = spawn(m, t0, tid, order)
    o4 = T[4][1]
    check([m.r32(o4 + x) for x in (0, 4, 8, 0x14, 0x18, 0x1C, 0x20)] == [2, 0, 0x10, T[4][0].task, 4, 11, 0],
          "CRE_TSK(4): ref 2, +4 0, dormant 0x10, +0x14 = Linux task, id 4, pri 11, actcnt 0")
    check([v[3] for v in m.svcs[:2]] == [0x9F, 0x9F - 11], "spawn sched_setscheduler params: 0x9f (creation) then 0x9f-11")
    check(s32(svc(m, t0, "CRE_TSK", 4, o4)[1][0]) == -41, "CRE_TSK on occupied ID 4 -> -41, no thread")
    return m, t0, T


PK = SCR + 0x100


def phase_task(m, t0, T):
    T4, o4 = T[4]; T1, o1 = T[1]
    pc = lambda: [c for c in m.calls if c[0] == "wake_up_process"]
    for tid, want in ((0, -41), (256, -18), (7, -42)):
        check(s32(svc(m, t0, "sta_tsk", tid, 0)[1][0]) == want, "sta_tsk(%d) -> %d" % (tid, want))
    n = len(pc())
    check(svc(m, t0, "sta_tsk", 4, 0x1234) == ("ret", [0]) and pc()[n:] and pc()[-1][1][0] == T4.task
          and m.r32(o4 + 8) == 0 and m.r32(o4 + 0x20) == 0 and m.r32(o4 + 0x48) == 0x1234,
          "sta_tsk(4, 0x1234): 0, wake_up_process(T4), state 0, actcnt 0, +0x48 = stacd")
    check(s32(svc(m, t0, "sta_tsk", 4, 1)[1][0]) == -41, "sta_tsk on a started task -> -41")
    ev = m.cont(T4)
    check(ev == ("entry", [0x1234, 0x20]) and T4.tp == o4, "T4 enters av-cam entry %#x in Thumb with r0 = stacd, TPIDRURO = object" % m.r32(o4 + 0x4C))
    m.at_entry(T4)
    check(svc(m, T4, "get_tid", PK) == ("ret", [0]) and m.r32(PK) == 4, "get_tid in task 4 -> *p = 4")
    check(svc(m, t0, "get_tid", PK) == ("ret", [0]) and m.r32(PK) == 0, "get_tid in a non-task thread -> *p = 0")
    check(svc(m, T4, "get_pri", 0, PK) == ("ret", [0]) and m.r32(PK) == 11, "get_pri(TSK_SELF) -> 11")
    check(s32(svc(m, T4, "get_pri", 1, PK)[1][0]) == -41, "get_pri(dormant task 1) -> -41")
    check(s32(svc(m, T4, "sta_tsk", 4, 0)[1][0]) == -41, "sta_tsk(own id) -> -41")
    check(svc(m, T4, "ref_tst", 0, PK) == ("ret", [0]) and [m.r32(PK), m.r32(PK + 4)] == [1, 0], "ref_tst(self): tskstat 1 (running), tskwait 0")
    check(svc(m, T4, "ref_tst", 1, PK) == ("ret", [0]) and m.r32(PK) == 0x10, "ref_tst(dormant 1): tskstat 0x10")
    check(svc(m, t0, "ref_tst", 4, PK) == ("ret", [0]) and m.r32(PK) == 2, "ref_tst(4) from another thread while T4 is off-CPU: tskstat 2 (ready)")
    # priority
    m.svcs.clear()
    ev = svc(m, T4, "chg_pri", 0, 20)
    check(ev[0] == "schedule" and m.svcs[-1][3] == 0x9F - 20 and m.r32(o4 + 0x1C) == 20, "chg_pri(self, 20): +0x1c 20, sched param 0x8b, then schedule()")
    check(m.cont(T4) == ("ret", [0]), "chg_pri(self) returns 0 after the yield")
    ev = svc(m, T4, "chg_pri", 0, 0); m.cont(T4)
    check(m.r32(o4 + 0x1C) == 11 and m.svcs[-1][3] == 0x9F - 11, "chg_pri(self, 0 = TPRI_INI) restores initial priority 11")
    check(s32(svc(m, T4, "chg_pri", 1, 30)[1][0]) == -41, "chg_pri(dormant task) -> -41")
    n = len(m.svcs); ev = svc(m, t0, "chg_pri", 4, 40)
    check(ev == ("ret", [0]) and m.svcs[n][3] == 0x9F - 40, "chg_pri(4, 40) from another thread: set_prio, no yield, 0")
    svc(m, t0, "chg_pri", 4, 0)
    # delay
    ev = svc(m, T4, "dly_tsk", 5)
    check(ev == ("hwtimer_schedule_timeout", ev[1]) and ev[1][0] == 5000 and m.r32(o4 + 8) == 4 and m.r32(o4 + 0xC) == 2,
          "dly_tsk(5): state 4, wait factor 2, hwtimer_schedule_timeout(5000)")
    check(m.cont(T4, r0=0) == ("ret", [0]) and m.r32(o4 + 8) == 0 and m.r32(o4 + 0xC) == 0, "dly_tsk expiry -> 0, wait state cleared")
    ev = svc(m, T4, "dly_tsk", 0)
    check(ev[1][0] == 1000 and m.cont(T4, r0=0) == ("ret", [0]), "dly_tsk(0) waits 1000 counts (zero becomes 1)")
    ev = svc(m, T4, "dly_tsk", 50)
    check(m.run(t0, "rel_wai", (4,)) == ("ret", [0]) and m.cont(T4, r0=0x1000) == ("ret", [0xFFFFFFCF]), "dly_tsk(50) released by rel_wai -> -49")
    # sleep / wakeup
    check(svc(m, t0, "wup_tsk", 4) == ("ret", [0]) and m.r32(o4 + 0x24) == 1, "wup_tsk(4) on a non-sleeping task queues wupcnt 1")
    check(svc(m, T4, "tslp_tsk", 0xFFFFFFFF) == ("ret", [0]) and m.r32(o4 + 0x24) == 0, "tslp_tsk consumes the queued wakeup -> 0 without sleeping")
    check(s32(svc(m, T4, "tslp_tsk", 0)[1][0]) == -50, "tslp_tsk(TMO_POL) -> -50")
    ev = svc(m, T4, "tslp_tsk", 0xFFFFFFFF)
    check(ev[0] == "schedule" and m.r32(o4 + 8) == 4 and m.r32(o4 + 0xC) == 1, "tslp_tsk(TMO_FEVR): state 4, factor 1, plain schedule()")
    n = len(pc())
    check(svc(m, t0, "wup_tsk", 4) == ("ret", [0]) and pc()[n][1][0] == T4.task and m.r32(o4 + 8) == 0, "wup_tsk(4) on the sleeper clears state bit 4 and wakes it")
    check(m.cont(T4) == ("ret", [0]) and m.r32(o4 + 0xC) == 0, "sleeper returns 0, factor cleared")
    ev = svc(m, T4, "tslp_tsk", 10)
    check(ev[1][0] == 10000 and s32(m.cont(T4, r0=0)[1][0]) == -50 and m.r32(o4 + 8) == 0, "tslp_tsk(10) expiry -> -50, state cleared")
    svc(m, T4, "tslp_tsk", 0xFFFFFFFF); m.run(t0, "rel_wai", (4,))
    check(s32(m.cont(T4)[1][0]) == -49, "tslp_tsk(TMO_FEVR) released by rel_wai -> -49")
    check(s32(svc(m, t0, "wup_tsk", 1)[1][0]) == -41, "wup_tsk(dormant) -> -41")
    check(svc(m, T4, "wup_tsk", 0) == ("ret", [0]) and m.r32(o4 + 0x24) == 1, "wup_tsk(TSK_SELF) queues wupcnt")
    for k in range(3): svc(m, t0, "wup_tsk", 4)
    check(m.r32(o4 + 0x24) == 4, "wupcnt has no upper limit check (4 after 4 calls)")
    for k in range(4): svc(m, T4, "tslp_tsk", 0)
    m.w32(PK, 0xEEEEEEEE)
    for k in range(9): m.w32(PK + 4 * k, 0xEEEEEEEE)
    svc(m, t0, "wup_tsk", 4)
    check(svc(m, T4, "ref_tsk", 0, PK) == ("ret", [0]) and [m.r32(PK + 4 * k) for k in range(9)] == [1, 11, 11, 0, 0, 0, 0, 1, 0],
          "ref_tsk(self) packet +0..+0x20: stat 1, pri 11, bpri 11, wait 0, wobj 0, lefttmo 0, actcnt 0, wupcnt 1, suscnt 0 -> %s" % [m.r32(PK + 4 * k) for k in range(9)])
    svc(m, T4, "tslp_tsk", 0)
    # activation queueing and exit
    check(svc(m, t0, "act_tsk", 4) == ("ret", [0]) and m.r32(o4 + 0x20) == 1, "act_tsk(running task) queues actcnt 1")
    ev = m.leave_entry(T4)
    check(ev[0] == "schedule" and m.r32(o4 + 0x20) == 0 and m.r32(o4 + 8) == 0, "entry returns: pending activation -> actcnt 0, not dormant, yield")
    ev = m.cont(T4)
    check(ev == ("entry", [0x1234, 0x20]), "task 4 entry runs again with the stored stacd")
    m.at_entry(T4); m.svcs.clear()
    ev = svc(m, T4, "ext_tsk")
    check(ev[0] == "schedule" and m.r32(o4 + 8) == 0x10 and m.r32(TSK_TBL + 8 * 3) == 0 and [v[3] for v in m.svcs] == [0x9F, 0x9F - 11],
          "ext_tsk: sched param 0x9f, longjmp, dormant 0x10, slot unlocked, priority reset (0x94)")
    check(svc(m, t0, "act_tsk", 4) == ("ret", [0]) and m.r32(o4 + 8) == 0 and m.r32(o4 + 0x20) == 0, "act_tsk(dormant 4) starts it at once: state 0, actcnt 0")
    check(m.cont(T4) == ("entry", [0x1234, 0x20]), "act_tsk start reuses +0x48 as the entry argument")
    m.at_entry(T4)
    m.w32(DATA + 0x100 + 8, 1)
    check(s32(svc(m, t0, "act_tsk", 0)[1][0]) == -18, "act_tsk(TSK_SELF) with the CPU-0 ISR flag set -> -18")
    m.w32(DATA + 0x100 + 8, 0)
    ev = svc(m, t0, "act_tsk", 0)
    check(ev[0] == "FAULT" and ev[2] == ("0x18", hex(m.sym["act_tsk"] + 0x28)), "act_tsk(TSK_SELF) from a non-task thread reads TPIDRURO(0)+0x18: %s" % (ev[2],))


def start(m, t0, T, tid, stacd=0):
    th, o = T[tid]
    assert svc(m, t0, "sta_tsk", tid, stacd) == ("ret", [0])
    ev = m.cont(th); assert ev[0] == "entry", ev
    m.at_entry(th)
    return th, o


def queue(m, head):
    out, n = [], m.r32(head)
    while n != head and len(out) < 10:
        out.append((m.r32(m.r32(n + 8) + 0x18), s32(m.r32(n + 0xC)), m.r32(n + 0x10))); n = m.r32(n)
    return out


def phase_sync(m, t0, T):
    m.w32(CPUMASK + 0x10, 0xD)                 # CPU 1 offline for one activation
    n = len(m.calls)
    T9, o9 = start(m, t0, T, 9); T140, o140 = start(m, t0, T, 140); T1, o1 = start(m, t0, T, 1)
    names = [c[0] for c in m.calls[n:]]
    check(names.count("kthread_bind") == 1 and names.count("printk") == 2,
          "activation: cpu -1 record (140) skips binding; cpu 1 record (9) with CPU 1 offline -> two printk, no bind, still woken; cpu 0 record (1) -> kthread_bind: %s" % [x for x in names if x in ("kthread_bind", "printk")])
    m.w32(CPUMASK + 0x10, 0xF)
    T4, o4 = T[4]
    sem = lambda i: m.r32(SEM_TBL + 8 * (i - 1) + 4)
    # counting
    check(svc(m, t0, "sig_sem", 2) == ("ret", [0]) and m.r32(sem(2) + 0xC) == 1, "sig_sem(2): count 0 -> 1")
    check(s32(svc(m, t0, "sig_sem", 2)[1][0]) == -43 and m.r32(sem(2) + 0xC) == 1, "sig_sem(2) at maximum 1 -> -43, count unchanged")
    check(svc(m, T4, "twai_sem", 2, 0) == ("ret", [0]) and m.r32(sem(2) + 0xC) == 0, "twai_sem(2, TMO_POL) takes the unit -> 0")
    check(s32(svc(m, T4, "twai_sem", 2, 0)[1][0]) == -50, "twai_sem(2, TMO_POL) on count 0 -> -50")
    for i, want in ((0, -18), (65, -18), (9, -42)):
        check(s32(svc(m, t0, "sig_sem", i)[1][0]) == want, "sig_sem(%d) -> %d" % (i, want))
    # FIFO queue (av-cam semaphores have attribute 0)
    ev140 = svc(m, T140, "twai_sem", 1, 0xFFFFFFFF); ev9 = svc(m, T9, "twai_sem", 1, 0xFFFFFFFF)
    check(ev140[0] == ev9[0] == "schedule" and queue(m, sem(1) + 0x14) == [(140, 123, 0), (9, 88, 0)]
          and [m.r32(o9 + x) for x in (8, 0xC, 0x10)] == [4, 4, 1] and m.r32(o9 + 0x90) == sem(1) + 0x14 and m.r32(o9 + 0x94) == SEM_TBL,
          "FIFO semaphore 1: waiters queued in call order 140 (pri 123) then 9 (pri 88); state 4, factor 4, wobjid 1, +0x90/+0x94")
    check(svc(m, t0, "ref_sem", 1, PK) == ("ret", [0]) and [m.r32(PK), m.r32(PK + 4)] == [140, 0], "ref_sem(1): wtskid 140, semcnt 0")
    check(svc(m, t0, "chg_pri", 140, 50) == ("ret", [0]) and queue(m, sem(1) + 0x14) == [(140, 123, 0), (9, 88, 0)], "chg_pri on a FIFO waiter does not reorder or update the node")
    svc(m, t0, "chg_pri", 140, 0)
    n = len(m.calls)
    check(svc(m, t0, "sig_sem", 1) == ("ret", [0]) and m.calls[n][1][0] == T140.task and queue(m, sem(1) + 0x14) == [(9, 88, 0)] and m.r32(sem(1) + 0xC) == 0,
          "sig_sem(1) grants the head waiter 140 and wakes it; count stays 0")
    check(m.cont(T140) == ("ret", [0]) and [m.r32(o140 + x) for x in (8, 0xC, 0x10, 0x90)] == [0, 0, 0, 0], "waiter 140 returns 0; wait state cleared")
    m.run(t0, "rel_wai", (9,))
    check(s32(m.cont(T9)[1][0]) == -49 and queue(m, sem(1) + 0x14) == [], "waiter 9 released by rel_wai -> -49, node unlinked")
    ev = svc(m, T9, "twai_sem", 1, 10)
    check(ev[0] == "hwtimer_schedule_timeout" and ev[1][0] == 10000 and s32(m.cont(T9, r0=0)[1][0]) == -50 and queue(m, sem(1) + 0x14) == [],
          "twai_sem(1, 10): hwtimer_schedule_timeout(10000); expiry -> -50, node unlinked")
    ev = svc(m, T9, "twai_sem", 1, 10); svc(m, t0, "sig_sem", 1)
    check(m.cont(T9, r0=3000) == ("ret", [0]), "twai_sem(1, 10) granted before expiry -> 0")
    ev = svc(m, T9, "twai_sem", 1, 0xFFFFFFFE)
    check(ev[1][0] == 0xFFFFF830 and s32(m.cont(T9, r0=0xFFFFF830)[1][0]) == -50, "twai_sem tmo -2 is not TMO_FEVR: hwtimer_schedule_timeout(0xfffff830); ungranted -> -50")
    # deletion with a waiter
    ev = svc(m, T9, "twai_sem", 3, 0xFFFFFFFF); s3 = sem(3)
    n = len(m.calls)
    check(svc(m, t0, "del_sem", 3) == ("ret", [0]) and sem(3) == 0 and m.calls[n][1][0] == T9.task and m.r32(s3) == 1,
          "del_sem(3) with a waiter: slot cleared, waiter granted and woken, record ref 2 -> 1 (waiter's reference)")
    check(s32(m.cont(T9)[1][0]) == -51 and m.r32(s3) == 0 and m.r32(SEM_TBL + 16) == 0, "waiter returns -51 (object gone); record ref 0, not freed (static)")
    check(s32(svc(m, t0, "sig_sem", 3)[1][0]) == -42 and s32(svc(m, t0, "del_sem", 3)[1][0]) == -42, "sig_sem/del_sem on the deleted ID -> -42")
    check(svc(m, t0, "CRE_SEM", 3, s3) == ("ret", [0]) and m.r32(s3) == 0, "CRE_SEM reinstalls the record object without reinitialising it (ref stays 0)")
    # fixture: TA_TPRI semaphore and a dynamic (+4 = 1) object
    fx = SCR + 0x1000; m.uc.mem_write(fx, bytes(m.uc.mem_read(rec(m, SREC, 0x24, 50, 1), 0x20)))
    m.w32(fx + 0x14, fx + 0x14); m.w32(fx + 0x18, fx + 0x14); m.w32(fx + 0x1C, 1); m.w32(fx + 0xC, 0)
    svc(m, t0, "CRE_SEM", 10, fx)
    svc(m, T140, "twai_sem", 10, 0xFFFFFFFF); svc(m, T9, "twai_sem", 10, 0xFFFFFFFF)
    check(queue(m, fx + 0x14) == [(9, 88, 0), (140, 123, 0)], "fixture TA_TPRI semaphore: 9 (pri 88) queued before 140 (pri 123)")
    svc(m, t0, "chg_pri", 140, 50)
    check(queue(m, fx + 0x14) == [(140, 50, 0), (9, 88, 0)], "chg_pri(140, 50) on a TA_TPRI waiter moves its node ahead and updates node priority")
    svc(m, t0, "chg_pri", 140, 0)
    check(queue(m, fx + 0x14) == [(9, 88, 0), (140, 123, 0)], "chg_pri(140, TPRI_INI) moves it back behind 9")
    svc(m, t0, "sig_sem", 10); m.cont(T9); svc(m, t0, "sig_sem", 10); m.cont(T140)
    fd = SCR + 0x1100; m.uc.mem_write(fd, bytes(m.uc.mem_read(fx, 0x20))); m.w32(fd, 1); m.w32(fd + 4, 1); m.w32(fd + 0x14, fd + 0x14); m.w32(fd + 0x18, fd + 0x14)
    svc(m, t0, "CRE_SEM", 11, fd); n = len(m.calls)
    check(svc(m, t0, "del_sem", 11) == ("ret", [0]) and [c[1][0] for c in m.calls[n:] if c[0] == "kfree"] == [fd],
          "fixture dynamic semaphore (+4 = 1, ref 1): del_sem frees it once (kfree(obj))")
    # ---------- event flags ----------
    flg = lambda i: m.r32(FLG_TBL + 8 * (i - 1) + 4)
    F0, F2, F4 = 7, 11, 6                        # record attributes 0, 2 (TA_WMUL), 4 (TA_CLR)
    check(svc(m, t0, "set_flg", F0, 3) == ("ret", [0]) and m.r32(flg(F0) + 0xC) == 3, "set_flg(7, 3): pattern 3")
    check(svc(m, t0, "clr_flg", F0, 0xFFFFFFFE) == ("ret", [0]) and m.r32(flg(F0) + 0xC) == 2, "clr_flg(7, ~1) ANDs: pattern 2")
    tw = lambda th, fid, ptn, mode, tmo: svc(m, th, "twai_flg", fid, ptn, mode, PK, stack=(tmo,))
    m.w32(PK, 0)
    check(tw(T4, F0, 2, 0, 0) == ("ret", [0]) and m.r32(PK) == 2, "twai_flg(7, 2, TWF_ANDW, &p, TMO_POL) -> 0, p = 2")
    check(s32(tw(T4, F0, 3, 0, 0)[1][0]) == -50, "TWF_ANDW 3 on pattern 2, polling -> -50")
    check(tw(T4, F0, 3, 1, 0) == ("ret", [0]) and m.r32(PK) == 2, "TWF_ORW 3 on pattern 2 -> 0, p = 2")
    check(s32(tw(T4, F0, 2, 2, 0)[1][0]) == -50, "wfmode 2 is never satisfied (no E_PAR) -> -50")
    check(tw(T4, F0, 0, 0, 0) == ("ret", [0]), "waiptn 0 with TWF_ANDW is always satisfied (no E_PAR) -> 0")
    for i, want in ((0, -18), (65, -18), (9, -42)):
        check(s32(svc(m, t0, "set_flg", i, 1)[1][0]) == want, "set_flg(%d) -> %d" % (i, want))
    P9, P140 = SCR + 0x200, SCR + 0x210
    ev9 = svc(m, T9, "twai_flg", F4, 4, 1, P9, stack=(0xFFFFFFFF,)); ev140 = svc(m, T140, "twai_flg", F4, 1, 1, P140, stack=(0xFFFFFFFF,))
    check(ev9[0] == ev140[0] == "schedule" and [m.r32(o9 + x) for x in (8, 0xC, 0x10)] == [4, 8, F4], "TA_CLR flag 6: two waiters block (state 4, factor 8, wobjid 6)")
    check(svc(m, t0, "ref_flg", F4, PK) == ("ret", [0]) and [m.r32(PK), m.r32(PK + 4)] == [9, 0], "ref_flg(6): wtskid 9, pattern 0")
    n = len(m.calls)
    check(svc(m, t0, "set_flg", F4, 5) == ("ret", [0]) and m.r32(flg(F4) + 0xC) == 0 and [c[1][0] for c in m.calls[n:] if c[0] == "wake_up_process"] == [T9.task],
          "set_flg(6, 5): waiter 9 (OR 4) released, TA_CLR clears the pattern before waiter 140 (OR 1) is tested")
    check(m.cont(T9) == ("ret", [0]) and m.r32(P9) == 5, "waiter 9 returns 0 with p = 5 (pattern at release)")
    svc(m, t0, "set_flg", F4, 1)
    check(m.cont(T140) == ("ret", [0]) and m.r32(P140) == 1, "set_flg(6, 1) releases waiter 140 with p = 1")
    svc(m, t0, "clr_flg", F2, 0); svc(m, T9, "twai_flg", F2, 1, 0, P9, stack=(0xFFFFFFFF,)); svc(m, T140, "twai_flg", F2, 1, 0, P140, stack=(0xFFFFFFFF,))
    n = len(m.calls)
    check(svc(m, t0, "set_flg", F2, 1) == ("ret", [0]) and len([c for c in m.calls[n:] if c[0] == "wake_up_process"]) == 2 and m.r32(flg(F2) + 0xC) == 1,
          "TA_WMUL flag 11 without TA_CLR: one set_flg releases both waiters, pattern kept")
    m.cont(T9); m.cont(T140)
    ev = svc(m, T9, "twai_flg", F0, 8, 0, P9, stack=(10,))
    m.w32(P9, 0xABCD)
    check(ev[1][0] == 10000 and s32(m.cont(T9, r0=0)[1][0]) == -50 and m.r32(P9) == 0xABCD, "twai_flg timeout 10 -> hwtimer 10000; expiry -> -50, p not written")
    svc(m, T9, "twai_flg", F0, 8, 0, P9, stack=(0xFFFFFFFF,)); m.run(t0, "rel_wai", (9,))
    check(s32(m.cont(T9)[1][0]) == -49, "twai_flg released by rel_wai -> -49")
    svc(m, T9, "twai_flg", F0, 8, 0, P9, stack=(0xFFFFFFFF,)); f0 = flg(F0)
    check(svc(m, t0, "del_flg", F0) == ("ret", [0]) and flg(F0) == 0 and s32(m.cont(T9)[1][0]) == -51 and m.r32(P9) == 0xABCD,
          "del_flg(7) with a waiter: slot cleared; waiter -> -51, p not written")
    svc(m, t0, "CRE_FLG", F0, f0)
    fx = SCR + 0x1200; m.uc.mem_write(fx, bytes(m.uc.mem_read(f0, 0x1C))); m.w32(fx + 0x10, fx + 0x10); m.w32(fx + 0x14, fx + 0x10); m.w32(fx + 0x18, 1); m.w32(fx + 8, 1); m.w32(fx + 0xC, 0)
    svc(m, t0, "CRE_FLG", 20, fx)
    svc(m, T140, "twai_flg", 20, 1, 0, P140, stack=(0xFFFFFFFF,)); svc(m, T9, "twai_flg", 20, 1, 0, P9, stack=(0xFFFFFFFF,))
    check(queue(m, fx + 0x10) == [(9, 88, 0), (140, 123, 0)], "fixture TA_TPRI flag: 9 queued before 140")
    svc(m, t0, "set_flg", 20, 1); m.cont(T9); m.cont(T140)
    fd = SCR + 0x1300; m.uc.mem_write(fd, bytes(m.uc.mem_read(fx, 0x1C))); m.w32(fd, 1); m.w32(fd + 4, 1); m.w32(fd + 0x10, fd + 0x10); m.w32(fd + 0x14, fd + 0x10)
    svc(m, t0, "CRE_FLG", 21, fd); n = len(m.calls)
    check(svc(m, t0, "del_flg", 21) == ("ret", [0]) and [c[1][0] for c in m.calls[n:] if c[0] == "kfree"] == [fd],
          "fixture dynamic flag: del_flg frees it once (kfree(obj))")
    return T9, o9, T140, o140, T1, o1


def cpsr(m): return m.uc.reg_read(UC_ARM_REG_CPSR)


def phase_sys(m, t0, T):
    T4, o4 = T[4]; PC0 = DATA + 0x100
    check(svc(m, t0, "sns_ctx") == ("ret", [0]), "sns_ctx outside an ISR -> 0")
    m.w32(PC0 + 8, 1); check(svc(m, t0, "sns_ctx") == ("ret", [1]), "sns_ctx with the CPU-0 ISR flag (set by isr_wrapper) -> 1")
    m.w32(PC0 + 8, 0)
    ev = m.run(t0, W["loc_cpu"] | 1, cpsr=0x113)
    check(ev == ("ret", [0]) and cpsr(m) & 0x80 and m.r32(PC0 + 4) == 1 and m.r32(PC0) & 0xFF == 0x13,
          "loc_cpu with IRQs enabled: returns 0 with IRQs masked; per-CPU +0 = entry CPSR, +4 = 1")
    check(m.run(t0, W["sns_loc"] | 1) == ("ret", [1]), "sns_loc -> 1 while locked")
    check(m.run(t0, W["loc_cpu"] | 1, cpsr=0x193) == ("ret", [0]) and m.r32(PC0 + 4) == 1, "nested loc_cpu does not count (+4 stays 1)")
    ev = m.run(t0, W["unl_cpu"] | 1, cpsr=0x193)
    check(ev == ("ret", [0]) and not cpsr(m) & 0x80 and m.r32(PC0 + 4) == 0 and m.r32(t0.ti + 4) == 0,
          "one unl_cpu unlocks fully: +4 = 0, CPSR control restored (IRQs enabled), preempt count balanced")
    check(m.run(t0, W["sns_loc"] | 1) == ("ret", [0]), "sns_loc -> 0 after unl_cpu")
    check(m.run(t0, W["unl_cpu"] | 1, cpsr=0x193) == ("ret", [0]) and cpsr(m) & 0x80, "unl_cpu when not locked changes nothing")
    m.w32(PC0 + 8, 1)
    check(m.run(t0, W["loc_cpu"] | 1, cpsr=0x113) == ("ret", [0]) and m.r32(PC0 + 4) == 1 and not cpsr(m) & 0x80,
          "loc_cpu in ISR context: +4 counts, CPSR restored on return")
    m.run(t0, W["loc_cpu"] | 1, cpsr=0x113)
    check(m.r32(PC0 + 4) == 2 and m.run(t0, W["unl_cpu"] | 1, cpsr=0x113) == ("ret", [0]) and m.r32(PC0 + 4) == 0, "ISR loc_cpu nests (+4 = 2); one unl_cpu clears it without restoring CPSR")
    m.w32(PC0 + 8, 0)
    # dispatch disable
    pc_ = lambda: m.r32(T4.ti + 4)
    check(svc(m, T4, "dis_dsp") == ("ret", [0]) and [m.r32(o4 + 0x2C), m.r32(o4 + 0x30), pc_()] == [1, 1, 1], "dis_dsp: +0x2c 1, +0x30 1, preempt count 1")
    check(svc(m, T4, "sns_dsp") == ("ret", [1]), "sns_dsp -> 1")
    check(svc(m, T4, "dis_dsp") == ("ret", [0]) and [m.r32(o4 + 0x2C), pc_()] == [2, 1], "nested dis_dsp: +0x2c 2, preempt count stays 1")
    m.svcs.clear()
    check(svc(m, T4, "chg_pri", 0, 30) == ("ret", [0]) and m.r32(o4 + 0x1C) == 30 and m.r32(o4 + 0x34) == 1 and not m.svcs,
          "chg_pri(self, 30) while dispatch is disabled: +0x1c 30, deferred (+0x34 1), no sched call, no yield")
    ev = svc(m, T4, "ena_dsp")
    check(ev[0] == "schedule" and [m.r32(o4 + 0x2C), m.r32(o4 + 0x30), m.r32(o4 + 0x34), pc_()] == [1, 0, 0, 0] and m.svcs[-1][3] == 0x9F - 30,
          "first ena_dsp re-enables dispatch although +0x2c is still 1, applies the deferred priority (0x81) and yields")
    m.cont(T4)
    check(svc(m, T4, "sns_dsp") == ("ret", [0]), "sns_dsp -> 0 after one ena_dsp of a nested pair")
    check(svc(m, T4, "dis_dsp") == ("ret", [0]) and [m.r32(o4 + 0x2C), m.r32(o4 + 0x30), pc_()] == [2, 0, 0] and svc(m, T4, "sns_dsp") == ("ret", [0]),
          "dis_dsp with +0x2c = 1 left over does not disable dispatch (+0x30 0, preempt 0, sns_dsp 0)")
    svc(m, T4, "ena_dsp"); svc(m, T4, "ena_dsp")
    check(m.r32(o4 + 0x2C) == 0, "two more ena_dsp bring +0x2c back to 0")
    svc(m, T4, "chg_pri", 0, 0); m.cont(T4)
    m.w32(t0.ti, 2); n = len(m.calls)
    svc(m, t0, "set_flg", 7, 0)
    check(any(c[0] == "preempt_schedule" for c in m.calls[n:]), "slot unlock with TIF_NEED_RESCHED (thread_info flags bit 1) calls preempt_schedule")
    m.w32(t0.ti, 0)


def phase_end(m, t0, T, S):
    T9, o9, T140, o140, T1, o1 = S; T4, o4 = T[4]; T8, o8 = T[8]
    sem1 = m.r32(SEM_TBL + 4); ref1 = m.r32(sem1)
    LSH = m.sym["ltron_sched_hook"]
    # (a) terminate a task blocked in twai_sem
    svc(m, T9, "twai_sem", 1, 0xFFFFFFFF); m.svcs.clear()
    ev = svc(m, t0, "ter_tsk", 9)
    check(ev[0] == "schedule" and m.r32(T9.task + 0x3C8) == LSH and m.r32(o9 + 0x3C) != o9 + 0x3C and m.svcs[-1][3] == 0x9F,
          "ter_tsk(9) on a semaphore waiter: hook queued on +0x3c, task_struct+0x3c8 = ltron_sched_hook, priority param 0x9f, caller waits")
    ev = m.cont(T9)
    check(ev[0] == "schedule" and m.r32(o9 + 8) == 0x10 and queue(m, sem1 + 0x14) == [] and m.r32(sem1) == ref1 and m.r32(SEM_TBL) == 0
          and m.r32(TSK_TBL + 8 * 8) == 0 and m.r32(o9 + 0x3C) == o9 + 0x3C,
          "target resumes: hook deferred inside twai_sem, then node unlinked, cleanup_sem drops the waiter reference, longjmp -> dormant, locks free")
    check(m.cont(t0) == ("ret", [0]), "ter_tsk(9) returns 0 after the target signals")
    check(svc(m, t0, "ref_tst", 9, PK) == ("ret", [0]) and [m.r32(PK), m.r32(PK + 4)] == [0x10, 4], "ref_tst(9) after ter_tsk: dormant, tskwait still 4 (not cleared)")
    # (b) terminate a flag waiter
    f7 = m.r32(FLG_TBL + 8 * 6 + 4); r7 = m.r32(f7); svc(m, T140, "twai_flg", 7, 0x80, 0, PK, stack=(0xFFFFFFFF,))
    ev = svc(m, t0, "ter_tsk", 140); ev = m.cont(T140)
    check(ev[0] == "schedule" and m.r32(o140 + 8) == 0x10 and m.r32(f7 + 0x10) == f7 + 0x10 and m.r32(f7) == r7 and m.cont(t0) == ("ret", [0]),
          "ter_tsk(140) on a flag waiter: cleanup_flg path, queue empty, flag ref unchanged, returns 0")
    # (c) terminate a delayed task
    ev = svc(m, T1, "dly_tsk", 100); ev = svc(m, t0, "ter_tsk", 1)
    ev = m.cont(T1, r0=0x5000)
    check(ev[0] == "schedule" and m.r32(o1 + 8) == 0x10 and m.cont(t0) == ("ret", [0]), "ter_tsk(1) on dly_tsk: hook runs after the timed sleep, no cleanup, dormant, 0")
    # (d) errors and a ready (not waiting) target
    check(s32(svc(m, t0, "ter_tsk", 0)[1][0]) == -28 and s32(svc(m, T4, "ter_tsk", 4)[1][0]) == -28, "ter_tsk(0) and ter_tsk(own id) -> -28")
    check(s32(svc(m, t0, "ter_tsk", 9)[1][0]) == -41 and s32(svc(m, T4, "ter_tsk", 300)[1][0]) == -18 and s32(svc(m, T4, "ter_tsk", 7)[1][0]) == -42,
          "ter_tsk(dormant) -> -41; from a task: (300) -> -18, (unused 7) -> -42")
    ev = svc(m, t0, "ter_tsk", 300)
    check(ev[0] == "FAULT" and ev[2] == ("0x18", hex(m.sym["ter_tsk"] + 0x54)), "ter_tsk(300) from a non-task thread: error path reads TPIDRURO(0)+0x18: %s" % (ev[2],))
    n = len(m.calls)
    ev = svc(m, t0, "ter_tsk", 4)
    check(ev[0] == "schedule" and not [c for c in m.calls[n:] if c[0] == "wake_up_process"], "ter_tsk(4) on a ready task does not wake it")
    ev = m.run(T4, LSH, from_base=True)
    check(ev[0] == "schedule" and m.r32(o4 + 8) == 0x10 and m.cont(t0) == ("ret", [0]), "ready target runs the hook when switched in -> dormant; ter_tsk returns 0")
    # (e) del_tsk / exd_tsk
    check(s32(svc(m, t0, "del_tsk", 0)[1][0]) == -41, "del_tsk(0) -> -41")
    T8b, o8b = start(m, t0, T, 8)
    check(s32(svc(m, t0, "del_tsk", 8)[1][0]) == -41, "del_tsk on a started task -> -41")
    m.w32(m.sym["liro_debug"], 1); n = len(m.calls)
    ev = svc(m, t0, "del_tsk", 4)
    check(ev[0] == "schedule" and m.r32(TSK_TBL + 8 * 3 + 4) == 0 and any(c[0] == "printk" for c in m.calls[n:]), "del_tsk(4): liro_debug printk, slot cleared, caller waits")
    m.w32(m.sym["liro_debug"], 0)
    ev = m.cont(T4)
    check(ev == ("ret", [0]) and m.cont(t0) == ("ret", [0]) and m.r32(o4) == 1, "deleted task's thread function returns 0 (thread exits); del_tsk returns 0; record ref 2 -> 1, not freed")
    check(s32(svc(m, t0, "sta_tsk", 4, 0)[1][0]) == -42, "sta_tsk(deleted 4) -> -42")
    ev = svc(m, T8, "exd_tsk")
    check(ev == ("ret", [0]) and m.r32(TSK_TBL + 8 * 7 + 4) == 0 and m.r32(o8) == 1, "exd_tsk from task 8: slot cleared, thread function returns 0; record ref 2 -> 1 (creation reference kept)")
    check(svc(m, t0, "CRE_TSK", 4, o4)[0] == "kernel_thread", "ID 4 can be created again after del_tsk")


def phase_bounds(img, ko):
    """Stop boundaries on fresh machines (each leaves a thread at a fault/bug stop)."""
    m = Machine(img, ko); t0 = Thread(m, "T0", cpu=0, pid=100)
    T = {4: spawn(m, t0, 4)}
    T4, o4 = start(m, t0, T, 4)
    for pri, prm in ((158, 1), (159, 0), (160, 0xFFFFFFFF)):
        m.svcs.clear(); ev = svc(m, t0, "chg_pri", 4, pri)
        ok = (ev == ("ret", [0])) if pri == 158 else (ev[0] == "__bug_noarg")
        check(ok and m.svcs[-1][3] == prm, "chg_pri(4, %d): sched param %#x -> %s" % (pri, prm, ev[0]))
    m = Machine(img, ko); t0 = Thread(m, "T0", cpu=0, pid=100)
    T = {4: spawn(m, t0, 4)}; T4, o4 = start(m, t0, T, 4)
    svc(m, T4, "dis_dsp"); ev = svc(m, T4, "ext_tsk")
    check(ev[0] == "__bug_noarg" and m.r32(T4.ti + 4) == 1, "ext_tsk with dispatch disabled: os_tsk_setprio sees preempt count 1 -> __bug_noarg")
    m = Machine(img, ko); t0 = Thread(m, "T0", cpu=0, pid=100)
    fx = SCR + 0x1000; m.uc.mem_write(fx, bytes(m.uc.mem_read(rec(m, SREC, 0x24, 50, 1), 0x24)))
    check(svc(m, t0, "CRE_SEM", 65, fx) == ("ret", [0]) and m.r32(TSK_TBL + 4) == fx, "CRE_SEM(65) has no ID check: stores the object in task slot 1")
    check(svc(m, t0, "CRE_SEM", 0, fx) == ("ret", [0]) and m.r32(SEM_TBL - 4) == fx, "CRE_SEM(0) stores the object at semaphore table - 4 (.bss+0x57c)")


def phase_hooks(img, ko):
    """Termination requests that arrive while the target is inside a hook-deferring section."""
    m = Machine(img, ko); t0 = Thread(m, "T0", cpu=0, pid=100)
    T = {4: spawn(m, t0, 4), 9: spawn(m, t0, 9), 140: spawn(m, t0, 140)}
    T4, o4 = T[4]

    def recreate():
        th = T[4][0]
        ev = svc(m, t0, "del_tsk", 4); assert ev[0] == "schedule", ev
        assert m.cont(th) == ("ret", [0]) and m.cont(t0) == ("ret", [0])
        T[4] = spawn(m, t0, 4)

    def term(action, label, pre=None, mid=None):
        th, o = start(m, t0, T, 4)
        if pre: pre(th)
        ev = svc(m, t0, "ter_tsk", 4); assert ev[0] == "schedule", ev
        if mid: ev = mid(th)
        ev = action(th)
        while ev[0] == "schedule" and m.r32(o4 + 8) != 0x10: ev = m.cont(th)
        check(ev[0] == "schedule" and m.r32(o4 + 8) == 0x10 and m.cont(t0) == ("ret", [0]) and m.r32(o4 + 0x38) == 1,
              "pending terminate hook runs at %s -> dormant, ter_tsk 0, +0x38 left at 1" % label)
        recreate()
        check(m.r32(o4 + 0x38) == 0, "del_tsk + CRE_TSK of the record resets +0x38 to 0")
    term(lambda th: svc(m, th, "dis_dsp"), "dis_dsp entry")
    # control: a request that meets the entry return is satisfied by the dormancy itself (0x2560 re-initialises the list)
    th, o = start(m, t0, T, 4); ev = svc(m, t0, "ter_tsk", 4); ev = m.leave_entry(th)
    check(ev[0] == "schedule" and m.r32(o4 + 8) == 0x10 and m.r32(o4 + 0x3C) == o4 + 0x3C and m.r32(o4 + 0x38) == 0 and m.cont(t0) == ("ret", [0]),
          "ter_tsk(4) then entry return: list re-initialised, handshake signalled by the dormancy path, +0x38 stays 0, ter_tsk 0")
    # consequence of +0x38 staying 1 after a hook-run termination
    th, o = start(m, t0, T, 4); svc(m, th, "tslp_tsk", 0xFFFFFFFF); svc(m, t0, "ter_tsk", 4); ev = m.cont(th)
    check(ev[0] == "schedule" and m.r32(o4 + 8) == 0x10 and m.r32(o4 + 0x38) == 1 and m.cont(t0) == ("ret", [0]), "hook-run termination of a sleeper leaves +0x38 = 1")
    th, o = start(m, t0, T, 4); svc(m, th, "tslp_tsk", 0xFFFFFFFF)
    ev = svc(m, t0, "ter_tsk", 4); ev2 = m.cont(th)
    check(ev[0] == "schedule" and ev2 == ("ret", [0xFFFFFFCE]) and m.r32(o4 + 8) == 0 and m.r32(o4 + 0x3C) != o4 + 0x3C and m.r32(o4 + 0x38) == 1,
          "second ter_tsk without re-creation: hook deferred, target's tslp_tsk(TMO_FEVR) returns -50 and the task keeps running")
    ev = m.leave_entry(th)
    check(ev[0] == "schedule" and m.r32(o4 + 8) == 0x10 and m.cont(t0) == ("ret", [0]), "the caller is released only when the task later returns to dormancy")
    recreate()
    term(lambda th: svc(m, th, "chg_pri", 0, 20), "set_prio entry (chg_pri self)")
    term(lambda th: svc(m, th, "dly_tsk", 5), "dly_tsk entry, before sleeping")
    term(lambda th: svc(m, th, "tslp_tsk", 5), "tslp_tsk entry, before sleeping")
    def tslp_after(th):
        return m.cont(th, r0=0)
    term(tslp_after, "tslp_tsk after a timed sleep", pre=lambda th: svc(m, th, "tslp_tsk", 10))
    def ena(th):
        return svc(m, th, "ena_dsp")
    m.w32(T4.ti, 0)
    term(ena, "ena_dsp (deferred while dispatch was disabled; deferred chg_pri applied first)",
         pre=lambda th: (svc(m, th, "dis_dsp"), svc(m, th, "chg_pri", 0, 30)))
    def setprio_pre(th):
        m.stop_names.add("__migrate_enable"); ev = svc(m, th, "chg_pri", 0, 20); m.stop_names.discard("__migrate_enable")
        assert ev[0] == "__migrate_enable", ev
    term(lambda th: m.cont(th, r0=0), "set_prio exit (request queued during the sched_setscheduler call)", pre=setprio_pre)
    # TIF_NEED_RESCHED on ena_dsp -> preempt_schedule
    th, o = start(m, t0, T, 4); svc(m, th, "dis_dsp"); m.w32(th.ti, 2); n = len(m.calls)
    svc(m, th, "ena_dsp"); m.w32(th.ti, 0)
    check(any(c[0] == "preempt_schedule" for c in m.calls[n:]), "ena_dsp with TIF_NEED_RESCHED calls preempt_schedule")
    m.w32(DATA + 0x100 + 8, 1); check(svc(m, th, "sns_dsp") == ("ret", [1]), "sns_dsp in ISR context -> 1"); m.w32(DATA + 0x100 + 8, 0)
    # empty hook list on a later switch-in
    ev = svc(m, th, "chg_pri", 0, 0); ev = m.cont(th)
    check(ev == ("ret", [0]) and m.r32(th.task + 0x3C8) == 0, "after a completed termination task_struct+0x3c8 is 0 (cleared at 0x1f50/0x256c); a later yield runs no hook")
    # other wait factors dispatched by __goto_ter (wobjid 63 is unused, so each cleanup's lookup fails)
    for fac in (0x40, 0x100, 0x200, 0x2000, 0x4000):
        name = {0x40: "cleanup_mbx", 0x100: "cleanup_mbf", 0x200: "cleanup_mbf", 0x2000: "cleanup_mpf", 0x4000: "cleanup_mpl"}[fac]
        ev = svc(m, th, "tslp_tsk", 0xFFFFFFFF); m.w32(o4 + 0xC, fac); m.w32(o4 + 0x10, 63)
        hit = []
        hk = m.uc.hook_add(UC_HOOK_CODE, lambda uc, a, n, _: hit.append(a), begin=m.sym[name], end=m.sym[name])
        svc(m, t0, "ter_tsk", 4); ev = m.cont(th); m.uc.hook_del(hk)
        check(ev[0] == "schedule" and hit and m.r32(o4 + 8) == 0x10 and m.cont(t0) == ("ret", [0]), "ter_tsk on wait factor %#x calls %s, then exits" % (fac, name))
        recreate(); th, o = start(m, t0, T, 4)
    # second terminator while the first request is pending
    T9, o9 = start(m, t0, T, 9)
    svc(m, T9, "tslp_tsk", 0xFFFFFFFF)
    m.w32(m.sym["liro_debug"], 1); n = len(m.calls)
    ev = svc(m, t0, "ter_tsk", 9)
    check(ev[0] == "schedule" and any(c[0] == "printk" for c in m.calls[n:]), "ter_tsk with liro_debug set prints its argument")
    m.w32(m.sym["liro_debug"], 0)
    tX = Thread(m, "TX", cpu=1, pid=300)
    node = m.r32(o9 + 0x3C)
    ev = svc(m, tX, "ter_tsk", 9)
    check(ev[0] == "FAULT" and s32(m.r32(node + 0x1C)) == -42 and ev[2] == ("0x30", hex(m.sym["reset_dsp"] + 0x10)),
          "second ter_tsk(9) from a non-task thread: pending node result -42, its __goto_ter runs on the caller and longjmps into task 9's context; replay faults in reset_dsp reading TPIDRURO(0)+0x30: %s" % (ev[2],))
    # reference counts reaching zero (fixture records; av-cam records never reach 0 because CRE_TSK keeps a reference)
    for dyn in (0, 1):
        for op in ("exd_tsk", "del_tsk"):
            m2 = Machine(img, ko); u0 = Thread(m2, "T0", cpu=0, pid=100)
            fx = SCR + 0x2000; m2.uc.mem_write(fx, bytes(m2.uc.mem_read(task_rec(m2, 4), 0x98)))
            m2.w32(fx, 0); m2.w32(fx + 4, dyn); m2.w32(fx + 0x3C, fx + 0x3C); m2.w32(fx + 0x40, fx + 0x3C)
            o = fx; tid = 4
            ev = svc(m2, u0, "CRE_TSK", tid, o); karg = ev[1][1]
            th = Thread(m2, "T4", cpu=0, pid=1004); m2.run(th, "dfl_tsk_entry", (karg,)); m2.cont(u0, r0=0); m2.cont(th); m2.cont(u0)
            m2.add_entry_stop(m2.r32(o + 0x4C))
            n = len(m2.calls)
            if op == "exd_tsk":
                svc(m2, u0, "sta_tsk", 4, 0); m2.cont(th); m2.at_entry(th); ev = svc(m2, th, "exd_tsk")
            else:
                ev = svc(m2, u0, "del_tsk", 4); m2.cont(th); ev = m2.cont(u0)
            fr = [c[1][0] for c in m2.calls[n:] if c[0] == "kfree"]
            check(ev == ("ret", [0]) and fr == ([o] if dyn else []), "fixture task record ref 0, +4 = %d, %s: count reaches 0, kfree %s" % (dyn, op, "once" if dyn else "not called"))
    for dyn in (0, 1):
        for kind in ("sem", "flg"):
            m2 = Machine(img, ko); u0 = Thread(m2, "T0", cpu=0, pid=100); T2 = {9: spawn(m2, u0, 9)}; T9, o9 = start(m2, u0, T2, 9)
            if kind == "sem":
                fx = SCR + 0x3000; m2.uc.mem_write(fx, bytes(m2.uc.mem_read(rec(m2, SREC, 0x24, 50, 1), 0x20)))
                m2.w32(fx, 0); m2.w32(fx + 4, dyn); m2.w32(fx + 0x14, fx + 0x14); m2.w32(fx + 0x18, fx + 0x14); svc(m2, u0, "CRE_SEM", 30, fx); svc(m2, T9, "twai_sem", 30, 0xFFFFFFFF)
            else:
                fx = SCR + 0x3000; m2.uc.mem_write(fx, bytes(m2.uc.mem_read(rec(m2, FREC, 0x20, 36, 7), 0x1C)))
                m2.w32(fx, 0); m2.w32(fx + 4, dyn); m2.w32(fx + 0x10, fx + 0x10); m2.w32(fx + 0x14, fx + 0x10); svc(m2, u0, "CRE_FLG", 30, fx); svc(m2, T9, "twai_flg", 30, 1, 0, PK, stack=(0xFFFFFFFF,))
            n = len(m2.calls); svc(m2, u0, "ter_tsk", 9); ev = m2.cont(T9)
            fr = [c[1][0] for c in m2.calls[n:] if c[0] == "kfree"]
            check(ev[0] == "schedule" and fr == ([fx] if dyn else []), "fixture %s ref 0, +4 = %d, waiter terminated: the release after cleanup reaches 0, kfree %s" % (kind, dyn, "once" if dyn else "not called"))
            m2 = Machine(img, ko); u0 = Thread(m2, "T0", cpu=0, pid=100)
            m2.uc.mem_write(fx, bytes(m2.uc.mem_read(rec(m2, SREC, 0x24, 50, 1) if kind == "sem" else rec(m2, FREC, 0x20, 36, 7), 0x20)))
            m2.w32(fx, 0); m2.w32(fx + 4, dyn); h = 0x14 if kind == "sem" else 0x10; m2.w32(fx + h, fx + h); m2.w32(fx + h + 4, fx + h)
            svc(m2, u0, "CRE_SEM" if kind == "sem" else "CRE_FLG", 30, fx); n = len(m2.calls)
            ev = svc(m2, u0, "del_sem" if kind == "sem" else "del_flg", 30)
            fr = [c[1][0] for c in m2.calls[n:] if c[0] == "kfree"]
            check(ev == ("ret", [0]) and fr == ([fx] if dyn else []) and s32(m2.r32(fx)) == -1,
                  "fixture %s ref 0, +4 = %d: del_%s's first decrement reaches 0 (kfree %s), the release then decrements to -1" % (kind, dyn, kind, "once" if dyn else "not called"))
    # TPRI queue walk past an earlier, higher-priority waiter
    m2 = Machine(img, ko); u0 = Thread(m2, "T0", cpu=0, pid=100); T2 = {9: spawn(m2, u0, 9), 140: spawn(m2, u0, 140)}
    A, oa = start(m2, u0, T2, 9); B, ob = start(m2, u0, T2, 140)
    fs = SCR + 0x3000; m2.uc.mem_write(fs, bytes(m2.uc.mem_read(rec(m2, SREC, 0x24, 50, 1), 0x20))); m2.w32(fs + 0x1C, 1); m2.w32(fs + 0x14, fs + 0x14); m2.w32(fs + 0x18, fs + 0x14)
    ff = SCR + 0x3100; m2.uc.mem_write(ff, bytes(m2.uc.mem_read(rec(m2, FREC, 0x20, 36, 7), 0x1C))); m2.w32(ff + 0x18, 1); m2.w32(ff + 0x10, ff + 0x10); m2.w32(ff + 0x14, ff + 0x10)
    svc(m2, u0, "CRE_SEM", 30, fs); svc(m2, u0, "CRE_FLG", 30, ff)
    svc(m2, A, "twai_sem", 30, 0xFFFFFFFF); svc(m2, B, "twai_sem", 30, 0xFFFFFFFF)
    check(queue(m2, fs + 0x14) == [(9, 88, 0), (140, 123, 0)], "TA_TPRI semaphore: later waiter 140 walks past 9")
    svc(m2, u0, "sig_sem", 30); m2.cont(A); svc(m2, u0, "sig_sem", 30); m2.cont(B)
    svc(m2, A, "twai_flg", 30, 1, 0, PK, stack=(0xFFFFFFFF,)); svc(m2, B, "twai_flg", 30, 1, 0, PK, stack=(0xFFFFFFFF,))
    check(queue(m2, ff + 0x10) == [(9, 88, 0), (140, 123, 0)], "TA_TPRI flag: later waiter 140 walks past 9")
    # ref_tst on a task whose Linux thread is not runnable
    m2.w32(A.task, 1)
    check(svc(m2, u0, "ref_tst", 140, PK) == ("ret", [0]) and m2.r32(PK) == 4, "ref_tst(waiting 140) -> state 4 directly")
    svc(m2, u0, "set_flg", 30, 1); m2.cont(A); m2.cont(B); m2.w32(A.task, 1)
    check(svc(m2, u0, "ref_tst", 9, PK) == ("ret", [0]) and m2.r32(PK) == 2, "fixture: uITRON state 0 with Linux task state 1 -> tskstat 2")


if __name__ == "__main__":
    m, t0, T = main()
    phase_task(m, t0, T)
    S = phase_sync(m, t0, T)
    phase_sys(m, t0, T)
    phase_end(m, t0, T, S)
    COV = set(m.cov)
    phase_bounds(IMG, KO)
    phase_hooks(IMG, KO)
    if len(sys.argv) > 3:
        cov = sorted(set().union(*[x.cov for x in e1910_core.ALL]))
        json.dump([a - TEXT for a in cov], open(sys.argv[3], "w"))
    print(json.dumps({"pass": sum(r[0] == "PASS" for r in RES), "fail": sum(r[0] == "FAIL" for r in RES)}))
```

### e1910_kernel.py

```python
"""E1916 kernel replay: syscall 0x9c table entry and the SCHED_FIFO priority checks
of do_sched_setscheduler/__sched_setscheduler in the packaged vmlinux.bin.

Usage: python e1910_kernel.py <vmlinux.bin>
Original instructions from 0x6012e8f8 (do_sched_setscheduler). Fixtures: thread_info
(preempt count 0, addr_limit 0 as os_tsk_setprio sets it), a zeroed task_struct returned
for the pid lookup, capable() = 1 and the security hook cap_task_setscheduler() = 0. The run stops at
0x6012e5e4 (all parameter/permission checks passed, before task_rq_lock) or at return.
"""
import hashlib, struct, sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import *

SHA = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
KB = 0x60108000
SYS_CALL_TABLE, SYS_SCHED_SETSCHEDULER = 0x6010E084, 0x6012ECBC
DO_SCHED, FIND_PID, CAPABLE, SECURITY = 0x6012E8F8, 0x6012B0EC, 0x6013E514, 0x60239E54
ACCEPT, SENT = 0x6012E5E4, 0x70000000
TI, TASK, PARAM = 0x71000000, 0x72000000, 0x71001000

k = open(sys.argv[1], "rb").read()
assert hashlib.sha256(k).hexdigest() == SHA
entry = struct.unpack_from("<I", k, SYS_CALL_TABLE + 4 * 0x9C - KB)[0]
print("sys_call_table[0x9c] = %#x (sys_sched_setscheduler %#x): %s" % (entry, SYS_SCHED_SETSCHEDULER, entry == SYS_SCHED_SETSCHEDULER))
for prio in (0, 1, 0x9E, 0x9F, 0xA0, 0xFFFFFFFF):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(KB, 0x1000000); uc.mem_write(KB, k)          # image plus zeroed .data/.bss beyond the file
    for a in (SENT, TI, TASK): uc.mem_map(a, 0x10000)
    uc.mem_write(TI + 4, struct.pack("<I", 0)); uc.mem_write(TI + 8, struct.pack("<I", 0))
    uc.mem_write(PARAM, struct.pack("<I", prio))
    seen = []
    def hk(uc, a, n, _):
        if a in (FIND_PID, CAPABLE, SECURITY):
            seen.append(hex(a)); rv = {FIND_PID: TASK, CAPABLE: 1, SECURITY: 0}[a]
            uc.reg_write(UC_ARM_REG_R0, rv); uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        elif a == ACCEPT:
            seen.append("accept"); uc.emu_stop()
    uc.hook_add(UC_HOOK_CODE, hk)
    uc.reg_write(UC_ARM_REG_SP, TI + 0x1F00); uc.reg_write(UC_ARM_REG_LR, SENT)
    uc.reg_write(UC_ARM_REG_R0, 1234); uc.reg_write(UC_ARM_REG_R1, 1); uc.reg_write(UC_ARM_REG_R2, PARAM)
    uc.reg_write(UC_ARM_REG_CPSR, 0x1D3)
    try:
        uc.emu_start(DO_SCHED, SENT, count=5000)
    except Exception as ex:
        print("FAULT", ex, hex(uc.reg_read(UC_ARM_REG_PC)))
    pc = uc.reg_read(UC_ARM_REG_PC); r0 = uc.reg_read(UC_ARM_REG_R0)
    res = "accepted (stop at 0x6012e5e4)" if seen and seen[-1] == "accept" else "returned %d" % (r0 - (1 << 32) if r0 >> 31 else r0)
    print("sched_priority %#x, SCHED_FIFO: %s; calls %s" % (prio, res, seen))
```

### cover.py

```python
"""Coverage of liro.ko .text units reachable from the av-cam-called services."""
import json, struct, sys, capstone
sys.path.insert(0, __file__.rsplit("/", 1)[0])
from e1910_core import Elf
ko = open(sys.argv[1], "rb").read(); cov = set(json.load(open(sys.argv[2])))
e = Elf(ko); ti, tx = e.sec(".text"); text = ko[tx["off"]:tx["off"] + tx["sz"]]
named = {y["v"]: y["name"] for y in e.syms if y["shn"] == ti and y["name"] and not y["name"].startswith("$") and (y["info"] & 15) == 2}
rel = {off: (ty, y) for off, ty, y in e.relocs(ti)}
md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
lit, calls = set(), {}
for o in range(0, len(text), 4):
    w = struct.unpack_from("<I", text, o)[0]
    if o in rel and rel[o][0] == 2: lit.add(o)
    i = next(md.disasm(text[o:o + 4], o), None)
    if i and i.mnemonic.startswith("ldr") and "[pc, #" in i.op_str:
        lit.add(o + 8 + int(i.op_str.split("#")[1].rstrip("]"), 0))
    if (w >> 24) & 0xF == 0xB and (w >> 28) != 0xF:            # BL
        if o in rel:
            ty, y = rel[o]
            if y["shn"] == ti:
                imm = w & 0xFFFFFF; imm -= (imm & 0x800000) << 1; t = y["v"] + (imm << 2) + 8 if y["name"] in ("", ".text") or y["name"].startswith("$") else y["v"]
                if y["name"] and not y["name"].startswith("$") and y["name"] != ".text": t = y["v"]
                calls.setdefault(o, t)
        else:
            imm = w & 0xFFFFFF; imm -= (imm & 0x800000) << 1; calls.setdefault(o, o + 8 + (imm << 2))
starts = set(named) | {t for t in calls.values() if 0 <= t < len(text)}
for o in sorted(lit): pass
st = sorted(starts)
unit = {s: (st[k + 1] if k + 1 < len(st) else len(text)) for k, s in enumerate(st)}
name = lambda s: named.get(s, "sub_%x" % s)
def callees(s):
    return {calls[o] for o in range(s, unit[s], 4) if o in calls and calls[o] in unit}
SERV = sys.argv[3].split(",")
EXTRA = sys.argv[4].split(",")         # indirect entries (function pointers / kernel thread entry / sched hook)
EXCL = set(sys.argv[5].split(","))
by = {v: k for k, v in named.items()}
todo = [by[n] for n in SERV + EXTRA]; seen = set()
while todo:
    s = todo.pop()
    if s in seen or name(s) in EXCL: continue
    seen.add(s); todo += list(callees(s))
tot_i = tot_c = 0; rows = []
for s in sorted(seen):
    ins = [o for o in range(s, unit[s], 4) if o not in lit and next(md.disasm(text[o:o + 4], o), None) is not None]
    c = [o for o in ins if o in cov]; un = [o for o in ins if o not in cov]
    tot_i += len(ins); tot_c += len(c)
    rows.append((name(s), hex(s), len(c), len(ins), [hex(x) for x in un]))
for r in rows: print("%-22s %-7s %4d/%-4d %s" % (r[0], r[1], r[2], r[3], " ".join(r[4]) if r[4] else ""))
print("units", len(rows), "instructions", tot_i, "covered", tot_c)
print("excluded callees:", sorted({name(t) for s in seen for t in callees(s) if name(t) in EXCL}))
```
