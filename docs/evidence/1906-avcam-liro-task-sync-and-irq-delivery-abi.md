# E1906 - ILCE-6400 av-cam task, semaphore, event-flag and IRQ delivery ABI

2026-11-29. Offline static analysis and bounded Unicorn replay of the packaged ILCE-6400 2.00 firmware. No camera, USB or network was used. This record decompiles the implementing code behind two S1A ABI items: `task-abi` and `irq-delivery`. It refines [E0766](0766-oril-loader-command-record-and-time.md), which located the service names, and [E0568](0568-qemu-campig-dispatch-order-and-input-sync.md)/[E0569](0569-qemu-sgc1-event-a.md), which located the CamPig handlers and corrected the IRQ table alignment.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (ORIL, VA 0x635c6000) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` (ELF32 ARM REL) | - | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `nflasha3/vmlinux.bin` (raw ARM kernel, VA 0x60108000) | 4,085,888 | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |

Tools: Python 3.14, capstone 5.0.9, unicorn 2.1.4, `tools.research.bl_disasm`, `tools.research.decode_kernel_kallsyms` (24,600 symbols). pyelftools was not installed in the environment, so a 60-line ELF32 section/symbol/REL reader was written for this work. liro.ko offsets are `.text` offsets unless another section is named. av-cam addresses are image VAs. The kernel base 0x60108000 was chosen because 144 of 146 sampled `T` kallsyms addresses decode to the `mov ip, sp` prologue at that base, against at most 10 for any other base.

## 1. Common structures in liro.ko

All objects are kept in ID tables in liro `.bss`. Each table slot is 8 bytes: `+0` lock word, `+4` object pointer. The slot for an ID is `base + 8 * (id - 1)`.

| Table | `.bss` base | Valid IDs in the lookup helper | Object size (`__kmalloc` / av-cam record) |
| --- | --- | --- | --- |
| Task | +0x780 | 1..255 (helper at 0x1eb8) | 0x98 |
| Semaphore | +0x580 | 1..64 (0x17c4) | 0x20 |
| Event flag | +0xf78 | 1..64 (0x36d4) | 0x1c |
| IRQ action | +0x140 | not checked (256 pointer slots, one per IRQ number) | 0x18 |

The lock word is 0 when free. `os_lock` (+0x10b8) increments `thread_info.preempt_count` and saves CPSR. It masks IRQ, spins with LDREX/STREX until bit 31 is clear, then stores `saved_CPSR | 0x80000000` in the word. `os_unlock` (+0x1198) stores 0 and restores the saved CPSR control field. It decrements the preempt count and calls `preempt_schedule` if `thread_info.flags` bit 1 is set. `thread_info` is `sp & ~0x1fff`.

The lookup helpers return 0 and keep the slot locked on success. They also store the object in `*out` and increment the object's reference word `+0`. The error returns are -18 for an out-of-range ID and -42 for an empty slot (unlocked). The matching release helpers (0x1ff4, 0x183c, 0x374c) decrement `+0` and unlock the slot. If the count reaches 0 and bit 0 of `+4` is set, they also free the object. Dynamic creation sets `+4 = 1`. All av-cam static records have `+4 = 0`.

Return codes are the uITRON 4.0 values: E_OK 0, E_ID -18, E_NOMEM -33, E_OBJ -41, E_NOEXS -42, E_QOVR -43, E_RLWAI -49, E_TMOUT -50, E_DLT -51. Timeout arguments follow uITRON: 0 polls, -1 waits forever, and any other value N calls `hwtimer_schedule_timeout(N * 1000)`.

## 2. Task services (`task-abi`)

### Task object (0x98 bytes)

| Offset | Meaning (consumer) |
| --- | --- |
| +0x00 | reference count |
| +0x04 | bit 0: free on last release |
| +0x08 | state: 0x10 dormant, 0x04 waiting, 0x08 checked by `rel_wai`, 0 runnable |
| +0x0c, +0x10 | wait factor (4 semaphore, 8 event flag), wait object ID |
| +0x14 | Linux `task_struct *` of the backing kernel thread |
| +0x18, +0x1c | task ID, current priority |
| +0x20 | pending activation count |
| +0x38, +0x3c/+0x40 | hook-deferral counter, self-linked hook list (`ltron_do_hook`) |
| +0x44..+0x5f | creation packet, 7 words: attribute, argument (exinf, replaced by `sta_tsk` stacd), Thumb/ARM entry, initial priority, stack size, stack, cpu (-1 = no binding) |
| +0x60..+0x8b | register save area for setjmp/longjmp (r4..lr) |
| +0x8c | pointer to the creator's start handshake |
| +0x90, +0x94 | wait queue head and table slot while blocked |

Each uITRON task is a Linux kernel thread named `liro-kliro_<id>`. The current task object is held in TPIDRURO (CP15 c13,c0,3) and in `thread_info+0x60`. The current task ID is held in `task_struct+0x3c4`.

### Creation

`cre_tsk(id, pk)` (+0x264c, service +0x04) allocates a 0x98-byte object, sets `+4 = 1` and locks slot `id`. The ID is not range-checked. If the slot is occupied, it frees the object and returns -41. It returns -33 if the allocation fails. Otherwise 0x23cc installs the object and sets `+0 = 1`. It copies 7 packet words to +0x44 and initializes the priority and lists (0x1e78). It then sets the ID, state 0x10 and `+0x20 = (attr >> 1) & 1`, and spawns the thread through 0x22f8. If attribute bit 1 (TA_ACT) is set, it activates the task through 0x21a8. It releases the object and returns 0.

`CRE_TSK(id, obj)` (+0x35b4, service +0x00) takes a caller-built object and does not copy or initialize it. If the slot is occupied it returns -41. Otherwise it stores `obj` in the slot, calls 0x22f8 and returns 0. Because nothing releases the reference that 0x22f8 takes, the object's count stays at 2.

0x22f8 increments the reference and unlocks the slot. It calls `os_create_task(tsk_thread_helper, &holder, "kliro_<id>", 0)`. That call uses `kernel_thread` and `dfl_tsk_entry`, waits for completion, sets SCHED_FIFO priority `0x9f - 0` and wakes the thread. 0x22f8 then sleeps until the helper signals the handshake and applies `set_prio(obj, obj+0x1c)`. The priority mapping is in `os_tsk_setprio` (+0xd8c). It issues `svc #0` with r7 = 0x9c (`sched_setscheduler`), r0 = `task_struct+0x104`, r1 = 1 and `sched_priority = 0x9f - pri`, and calls `__bug_noarg` if the result is nonzero.

### Start, run, exit

`sta_tsk(id, stacd)` (+0x29b4, service +0x18) returns -41 for ID 0 or the caller's own ID. Otherwise it uses the lookup helper (-18 or -42). If state bit 0x10 is set and the activation count is 0, it stores `stacd` at +0x48 and sets the count to 1. It then calls 0x21a8: `kthread_bind` to `+0x5c` unless that is -1, `wake_up_process(+0x14)`, clear bit 0x10 and decrement the count. The function returns 0. In every other case it returns -41.

`tsk_thread_helper` (+0x2474) is the thread body. It sets TPIDRURO and the Linux task ID and calls setjmp on +0x60. It signals the creator, then sleeps (`os_prepare_schedule` sets task state 2, then `schedule`). When woken while the slot still holds the object, it calls `entry(+0x48)` with BLX, so a Thumb entry is entered in Thumb.

`ext_tsk()` (+0x2a28, service +0x1c) takes no arguments and does not return. It reads the current object from TPIDRURO, applies `set_prio(obj, 0)` (SCHED_FIFO 0x9f), locks its slot and calls `boot_time_add("task1_exit")` for task 1 only. It then longjmps to +0x60, so setjmp returns 1 in the helper. On that path, and when the entry function returns normally, the helper resets dispatch state (`reset_dsp`) and the priority and clears the hook list. With a pending activation count it decrements the count and runs the entry again. Otherwise it sets the state to 0x10 and sleeps. If the slot no longer holds the object, the helper releases it and the Linux thread exits.

Context switching between uITRON tasks is therefore Linux scheduling of SCHED_FIFO kernel threads. Blocking is `os_prepare_schedule` (task state 2) followed by `schedule()`. Wakeup is `wake_up_process` on `+0x14`.

### Semaphores

| Object offset | Meaning |
| --- | --- |
| +0x00, +0x04 | reference count, bit 0 free on last release |
| +0x08, +0x0c, +0x10 | attribute, current count (initial count from the packet), maximum count |
| +0x14/+0x18 | wait queue head |
| +0x1c | 1 when attribute == 1 (TA_TPRI): priority-ordered queue, else FIFO |

`cre_sem(id, pk{atr, isemcnt, maxsem})` (+0x1890, service +0x50) allocates the object, copies the 3 words and initializes it. It does not range-check the ID. It returns -33 on allocation failure, -41 if the slot is occupied and 0 on success. `CRE_SEM(id, obj)` (+0x1e08, +0x4c) installs a caller-built object and returns -41 or 0.

`sig_sem(id)` (+0x1aa8, +0x5c) gives the unit to the head waiter if the queue is not empty. It unlinks the node, sets the node's granted word and calls `wake_up_process(node.task+0x14)`, leaving the count unchanged. With an empty queue it returns -43 if `count >= max` (unsigned), and otherwise increments the count.

`twai_sem(id, tmout)` (+0x1b40, +0x60) decrements a nonzero count and returns 0. For a count of 0 it returns -50 when `tmout == 0`. Otherwise it marks the caller waiting (`set_tsk_state(cur, 4, 4, id)`) and builds a stack node `{next, prev, task, priority, granted}`. The node is inserted before the first waiter with a numerically higher priority (TA_TPRI) or at the tail (FIFO). The function stores +0x90/+0x94, unlocks and sleeps. After wakeup it relocks and unlinks the node if it was not granted. The return value is 0 if granted, else -50. That value is overridden by -51 if the slot no longer holds the semaphore, or by -49 if the task's state bit 4 was cleared. The function clears the wait state and releases.

### Event flags

The object (0x1c bytes) holds the reference count and free bit, attribute (+0x08), pattern (+0x0c), wait queue (+0x10/+0x14), and +0x18, which is 1 when attribute bit 0 (TA_TPRI) is set. `cre_flg(id, pk{atr, iflgptn})` (+0x37a0, +0x6c) returns -33, -41 or 0. `CRE_FLG(id, obj)` (+0x3dac, +0x68) installs a caller-built object.

The wait condition (0x3668) is met when `(ptn & waiptn) == waiptn` for mode 0 (TWF_ANDW) or when `(ptn & waiptn) != 0` for mode 1 (TWF_ORW). Any other mode is never satisfied. When the condition is met, the helper writes the pattern to the result pointer and clears the pattern if attribute bit 2 (TA_CLR) is set.

`set_flg(id, setptn)` (+0x39b8, +0x78) ORs the bits into the pattern. It then walks the queue in order and releases every waiter whose condition is met, as each one is reached. A TA_CLR release therefore clears the pattern before later waiters are tested. `clr_flg(id, clrptn)` (+0x3a68) ANDs the pattern.

`twai_flg(id, waiptn, wfmode, p_flgptn, tmout)` (+0x3ab4, +0x80) takes `tmout` from the first stack word. It returns 0 immediately if the condition holds and -50 when polling. Otherwise it waits like `twai_sem` with wait factor 8. The node's condition block is `{flag, waiptn->pattern, wfmode}`, and on a granted return `*p_flgptn` is the pattern captured by `set_flg`. The function has no mode check (E_PAR), and TA_WMUL is not enforced.

### av-cam side

Each av-cam service wrapper loads a GOT entry that points to the ORIL header. For 0x635dd2d0 that entry is slot 0x645a8af8, which holds 0x635c6000. The wrapper reads the descriptor pointer at header +0x14 (0x635c60b4) and calls `[descriptor + 0x24 + service offset]` with BLX. It passes r0 and r1 unchanged and overwrites r2 and r3 (`ldr r3,[pc,#0x10]`, `ldr r2,[pc,#0x10]`) before the call. Only the twai_flg wrapper 0x635dcf68 keeps r0..r3 (E1916 section 2). Examples are 0x635dcce4 CRE_TSK, 0x635dcd38 sta_tsk, 0x635dcd54 ext_tsk, 0x635dce6c CRE_SEM, 0x635dcea4 sig_sem, 0x635dcec0 twai_sem, 0x635dcef8 CRE_FLG, 0x635dcf30 set_flg and 0x635dcf68 twai_flg. The twai_flg wrapper copies its caller's first stack word (the fifth argument) into its own outgoing stack slot.

The boot function 0x635dcafc, called from entry(pre) 0x635dc810 (BL at 0x635dc96c) and from the suspend body 0x635dca88 (BL at 0x635dcad4), creates objects only through the static services. These are the only two branches to it in a whole-image BL/B.W/B<cond>.W scan, and the Phase 0 call edges are the same two. entry(main) 0x635dc9f4 calls 0x635dcbbc instead (BL at 0x635dca5a).

| Service | Calls | Record table and stride | Record contents |
| --- | ---: | --- | --- |
| CRE_TSK | 137 | 0x64506c58.., 0x9c (`{id, 0x98-byte object}`) | IDs 1..201. Every object has ref 1, `+4 = 0`, state 0x10, actcnt 0, attribute 0 (no TA_ACT), ID at +0x18, self-linked list at +0x3c. Priority values range from 0 to 158. The cpu field is -1 in 77 records, 0 in 5, 1 in 18, 2 in 28 and 3 in 9. |
| CRE_SEM | 50 | 0x64505cc8.., 0x24 | IDs 1..50, attribute 0, maximum 1, FIFO. Initial count (record +0x10) 0 for IDs 1..4 and 1 for IDs 5..50, e.g. 1 at 0x64505d68 for ID 5 |
| CRE_FLG | 36 | 0x645067d8.., 0x20 | IDs 1..40. Attribute 2 (TA_WMUL) in 28 records, 4 (TA_CLR) in 5 and 0 in 3. Pattern 0, FIFO. |

The same function also makes 76 service +0xa4 (CRE_MBF) and 2 service +0xdc (CRE_MPL) calls, which are outside this item. The dynamic `cre_tsk`, `cre_sem` and `cre_flg` have no wrapper of these shapes in av-cam. Tasks are therefore created dormant and started by `sta_tsk` or `act_tsk`.

## 3. IRQ delivery (`irq-delivery`)

### av-cam table and registration

The table at 0x64504188 holds 94 records of 16 bytes `{irq, 0, handler | 1, cpu}`. The boot function 0x635dcbbc (entry(main)) loops exactly 0x5e times. Each iteration calls `def_inh(record.irq, &record + 4)` through wrapper 0x635dd2d0 (service +0x158). The suspend path 0x635dcc18 calls `def_inh(record.irq, NULL)` for the same 94 records. Wrappers 0x635dd2ec and 0x635dd308 reach `dis_int` (+0x15c) and `ena_int` (+0x160).

| IRQ | Record VA | Handler | cpu | Unmask site |
| --- | --- | --- | ---: | --- |
| 35 (input unit 0xF3120000) | 0x645044f8 | 0x6375b08c | 2 | 0x6375aa22 in CamPig init 0x6375a9e8 |
| 36 (front end 0xF3000000) | 0x64504508 | 0x63cc3850 | 2 | 0x6375aa28. The same function then tail-calls the ena_int wrapper for IRQ 37 at 0x6375aa32. |
| 201+ch, ch 0..4 | 0x64504498, 0x645044a8, 0x64504688, 0x64504668, 0x64504678 | 0x63d7a50e + 6*ch | 0,0,0,1,1 | switch on the channel byte at 0x63a5c6c4..0x63a5c6fe |

The same records also confirm E0569's correction (35 = input unit, 36 = front end). Masking sites include 0x635ddf7e..0x635ddfae (201, 202, 215, 35, 36, 37 among a longer list) and 0x63a5cb9a.. (201..205).

### liro.ko and kernel path

`def_inh(inhno, pk)` (+0x1344) first sets bit `inhno` in the bitmap at `.bss+0x540`. For `pk != NULL` it reads the handler from `pk+4` and the cpu from `pk+8`. The attribute word `pk+0` is not read. If the cpu is above 4 it stores to address 0x4567, a deliberate fault. It allocates a 0x18-byte action `{irq, isr_wrapper, handler, cpu byte at +0xc, name "liro-<irq>" at +0xd, written by snprintf with limit 10}`. Under the lock at `.bss+0x560` it removes any previous action for `inhno` (+0x1400..+0x1414). After `os_unlock` it frees that action with `os_free_irq`, which calls `subsys_free_irq(irq, handler)` (+0x1424), and `__free_res` (+0x1430). `pk == NULL` stops there and returns 0. Otherwise `os_request_irq` (+0x1004) calls `subsys_request_irq(irq, isr_wrapper, 0x10020, name, handler, cpu)`. It passes cpu 0 when the record's CPU is not set in `cpu_online_mask`. A zero result stores the action and returns 0. A failure frees the action and returns -33.

`subsys_request_irq` (kernel 0x60124184) returns -1 when `irq_to_desc` fails and -16 when an action already exists. Otherwise it applies `irq_set_affinity(irq, cpumask_of(cpu))` unless the cpu is -1 and calls `set_irq_flags(irq, 7)`. That call is `irq_modify_status(irq, clr 0xc00, set 0x1000)`. It installs `handle_simple_irq` as the flow handler with `__irq_set_handler` and clears the disabled state and depth. It returns `request_threaded_irq(irq, isr_wrapper, NULL, 0x10020, name, handler)`. The kernel stores the action handler at +0 and dev_id at +8. `handle_irq_event_percpu` (0x60173710) calls `handler(desc->irq, dev_id)`. `handle_simple_irq` makes no chip ack or EOI call.

`isr_wrapper(irq, handler)` (+0x12e0) returns 0 (IRQ_NONE) if no action is stored for `irq` or if `os_this_cpu()` differs from the action's cpu byte. Otherwise it sets the per-CPU flag `.data+0x100 + 32*cpu + 8` (read by `sns_ctx`), calls `handler(irq)` with BLX and clears the flag. It then writes `irq` to 0xf8000110, issues DSB and returns 1 (IRQ_HANDLED).

`ena_int(n)` / `dis_int(n)` (+0x14b8/+0x14f0) write `1 << (n & 31)` to `0xf8001100 + 4*(n >> 5)` / `0xf8001180 + 4*(n >> 5)`, issue DSB and return 0, with no validation.

### Handler entries

The handlers ignore the incoming r0.

- **IRQ 35 (0x6375b08c).** It reads `S = [0xF3120048]` and then `T = [0xF312004C]`. If T is nonzero it writes T back to +0x4c and calls `0x6375ad30(T | 0x10000000)`. If S is nonzero it writes S back to +0x48 and tail-calls the mask dispatcher `0x6375ab70(S | 0x10000000)` (E0568). With both zero it returns without stores.
- **IRQ 36 (0x63cc3850).** It does the same at 0xF3000048/0xF300004C with tag 0x20000000. For a nonzero S it calls `0x6375af1c(0xF3000000, 0, S)` before the tail call.
- **IRQ 201+ch.** The 6-byte stub loads r0 = ch and branches to 0x63a5c134. That routine classifies the channel word `W = [0xF2405000 + 0x200*ch]` (0x63a5b81c). If bit 25 is set, it sets bit 30 of W and the class is 1. Otherwise, if bit 29 is set, it clears bit 29 and the class is 2. The classifier also reads `+0x04` bit 31 here, but both outcomes give class 2. If neither is set the class is 0. It then sets bit 31 of W (0x63a5b9b8) and calls the callback at slot `ch` of 0x6439f1e4 with r0 = class if the slot is nonzero. Each of the three modifying helpers copies the readback of W into a global through the GOT. All callback slots are zero in the stored image.

## 4. Replays (all original instructions, Unicorn 2.1.4)

liro.ko was mapped section by section (`.text` 0x10000000, `.bss` 0x10100000, `.data` 0x10110000, `.rodata` 0x10120000, `.rodata.str1.1` 0x10130000). All 603 R_ARM_CALL and 212 R_ARM_ABS32 relocations in `.text` were applied. Calls within the module run original code. Each undefined kernel symbol resolves to its own `bx lr` stub, which records r0..r3 and the first stack words. The thread_info fixtures are 8 KiB aligned stacks with `+0xc` task and `+0x14` cpu. `svc #0` is serviced by returning 0 after recording r7, r0..r2 and the word at r2.

Two emulated Linux threads were modelled with `context_save`/`context_restore`: each blocking `schedule()` stops the emulation, and the other thread continues. Stub behaviour was limited to the following:
- `__kmalloc` returns poisoned (0xAA) scratch memory.
- `memset` and `snprintf` (`%s`/`%d`) are implemented on the host.
- `kernel_thread` and `schedule` stop the emulation.
- All other kernel calls return 0. No grant, wakeup or pattern was injected: every such transition came from executing the original `sig_sem`, `set_flg`, `rel_wai` or `sta_tsk`.

| Replay | Checks | Result |
| --- | ---: | --- |
| liro IRQ: `def_inh` (define, offline cpu, request failure, undefine, cpu 5), `isr_wrapper` (owner CPU, other CPU, empty slot), `ena_int`/`dis_int` (35, 36, 201) | 20 | all pass. The cpu=5 case stops with UC_ERR_WRITE_UNMAPPED at `def_inh+0x78`. |
| av-cam IRQ: 94 registration calls, 94 suspend calls, three wrappers, IRQ 35/36 with both, one and no statuses, five SIO stubs, SIO class 0/1/2 to a fixture callback | 24 | all pass |
| Task life cycle `cre_tsk`, `sta_tsk`, task entry, `ext_tsk`; error codes; semaphore FIFO/TPRI queue, grant, E_QOVR, E_TMOUT, E_RLWAI via `rel_wai`; flag OR/AND, TA_CLR, invalid mode | 50 | all pass |
| `CRE_TSK` on the original av-cam record ID 1 (0x64506c5c, mapped at its VA), `sta_tsk(1, 0x77)`; `CRE_SEM` record 1; `CRE_FLG` record 11 | 10 | all pass. The thread entered 0x635dda9c in Thumb with r0 = 0x77 and TPIDRURO = 0x64506c5c. The record's cpu field 0 produced `kthread_bind(task, 0)`. |
| av-cam boot object loop 0x635dcafc to return | - | 137 / 50 / 36 / 76 / 2 calls as tabled |

Each set ran twice with byte-identical output. The 104 checks were bounded at 100,000 to 200,000 instructions per window. The harnesses behind these 104 checks are not included in this record, so they cannot be reproduced from it. The minimal replay below reproduces the 94 registration calls, and E1916 replays the task, semaphore and flag paths with embedded scripts.

Minimal av-cam replay (paths are supplied by the reader):

```python
import struct
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import *
raw = open(image_path, "rb").read(); BASE = 0x635C6000
uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
uc.mem_map(BASE, ((len(raw) + 0xFFF) & ~0xFFF) + 0x400000); uc.mem_write(BASE, raw)
for a in (0x70000000, 0x71000000, 0x72000000): uc.mem_map(a, 0x10000)
# fixture for the loader-installed table: entry k -> sentinel 0x70000000 + 4k
uc.mem_write(0x635C60D8, b"".join(struct.pack("<I", 0x70000000 + 4 * i) for i in range(209)))
calls = []
def svc(u, addr, size, _):
    calls.append((addr - 0x70000000, u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
    u.reg_write(UC_ARM_REG_R0, 0); u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
uc.hook_add(UC_HOOK_CODE, svc, begin=0x70000000, end=0x70000400)
uc.reg_write(UC_ARM_REG_SP, 0x72008000); uc.reg_write(UC_ARM_REG_LR, 0x71000001)
uc.emu_start(0x635DCBEC | 1, 0x635DCC04, count=100000)   # IRQ loop of 0x635dcbbc
assert len(calls) == 94 and all(c[0] == 0x158 for c in calls)
```

The liro.ko windows use the same pattern after relocation. For the relocation, write `S + A` for type 2. For type 28, re-encode the BL immediate as `(S + signext(imm24 << 2) - P) >> 2`.

Static listings were produced with:

```sh
python -m tools.research.bl_disasm dis 0x635dcbbc 0x4c --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x6375b08c 0x38 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63cc3850 0x50 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63a5c134 0x40 --base 0x635c6000 --file "$image"
python -m tools.research.decode_kernel_kallsyms --input "$kernel" --sha256 12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707 --output artifacts/analysis/packaged-kallsyms.json
```

## 5. Failures and corrections during the work

- The first av-cam IRQ run reported two failures. The harness used `emu_start(until=RET)`, which stops before a hook at RET can fire. Checking the final PC instead passed. The handler code was unchanged.
- The first task run expected the first `sched_setscheduler` parameter to be `0x9f - itskpri`. The original `0x22f8` passes priority 0 to `os_create_task`, so the first call uses 0x9f and the initial priority (0x95 for priority 10) follows from `set_prio`. The expectation was corrected to the observed order.
- The first static-record run expected reference count 1 after `CRE_TSK`. The original leaves 2, as described in section 2.
- A first kernel disassembly at an assumed base of 0x60008000 decoded data. It was discarded for the prologue-validated base 0x60108000.

## 6. Assumptions and not established

- The replays model Linux only at the stubs. Scheduler ordering, preemption and timing are not modelled, and `schedule()` returning is emulated by resuming the saved context.
- Whether this kernel accepts `sched_priority = 0x9f - pri` for every record priority (0..158, giving 1..159) is not established. The kernel's `sched_setscheduler` limits were not decompiled. `os_tsk_setprio` calls `__bug_noarg` on any nonzero result.
- The unit of `hwtimer_schedule_timeout` was not decompiled. `get_tim` divides `hwtimer_read_clock` by 1000 (E0766), which is consistent with microseconds, but that is not established.
- `set_irq_flags(irq, 7)` sets status bit 0x1000. Whether this a6400 `__setup_irq` then leaves the line masked until `ena_int` (as E9210 found on the a6700) was not decompiled.
- 0xf8000110, 0xf8001100 and 0xf8001180 have the layout of a GIC CPU-interface EOI register and distributor set/clear-enable banks. That identity and the IRQ-number-to-INTID equality are inferences.
- The deletion path (-51) and `del_sem`/`del_flg` were read statically only. Only one av-cam task record went through `CRE_TSK`. The other 136 were checked for the same field invariants.
- The dispatchers 0x6375ab70, 0x6375ad30 and 0x6375af1c, the SIO channel bit meanings, the SIO callbacks registered at run time and every task entry body are outside this record.
- Physical CPU count, IRQ arrival timing and physical device behaviour are not covered.

## 7. Next boundary

The next steps are the per-unit dispatch tables behind 0x6375ab70/0x6375ad30/0x6375af1c, the SIO callback registration that fills 0x6439f1e4, and the 137 task entry functions (starting at 0x635dda9c) with their `sta_tsk`/`act_tsk` callers. The kernel's `sched_setscheduler` range check and `__setup_irq` NOAUTOEN branch would close the two kernel-side assumptions.
