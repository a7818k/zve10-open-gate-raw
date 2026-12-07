# E1908 - ORIL resume entry and the liro.ko boot handshake

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or network access. This record completes two S1A ABI items: header entry `resume` (vector-4) and the `boot-handshake` contract. It extends [E0765](0765-oril-header-loader-roles.md), which stopped the resume probe at the first logger call, and [E0766](0766-oril-loader-command-record-and-time.md), which replayed only the two liro.ko call slices and stopped the raw-entry probe before its branch target.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` | 65,276 | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `nflasha3/vmlinux.bin` (ARM, base `0x60108000`, used for `memcpy` only) | 4,085,888 | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |

Tools: Python 3.14.5, Unicorn 2.1.4 and capstone through `tools.research.bl_disasm`, Apple LLVM 17 `objdump` for the module listing and relocations. The kernel `memcpy` address `0x60258b80` comes from the packaged kallsyms table (`tools.research.decode_kernel_kallsyms`). One replay, listed under Reproduction, hashes all three inputs and executes only original instructions. It links liro.ko itself: the module's sections are placed at `0x5f000000`, and its 1,166 REL entries (ABS32 and CALL) are applied from its own `.rel*` sections. Fixtures are named in each section and under Assumptions.

## 1. Resume entry (header +0x1c, VA 0x635c6078)

### Static path

The ARM wrapper at `0x635c6078` executes `push {r4-r12, lr}`, `blx 0x63c01d54`, `pop {r4-r12, lr}`, `bx lr`. The Thumb body sets r0=4 and r1=0x106 (`0x63c01d54`, `0x63c01d56`), pushes {r4, lr}, calls the shared phase logger `0x635dc770` (`0x63c01d5c`), then calls the Thumb entry(main) implementation `0x635dc9f4` with `bl` (`0x63c01d60`). It then sets r0=0x14 and r1=0x11a, pops {r4, lr} and tail-calls the logger with `b.w` (`0x63c01d6e`). The body writes r0 and r1 before its first call and reads no incoming register itself. The incoming r2 and r3 reach the logger, whose `push {r0, r1, r2, r4, r5, lr}` only reserves stack slots for r0-r2. The body saves r4 without using it.

The logger first writes a 12-byte phase record at `0x64504130` (`0x635dc77a..0x635dc788`): byte 1, byte 0, the low byte of r0, byte 0, word r1, word 0. It then reports through five service slots of the loader table at `0x635c60d8`. Each image thunk reads the GOT word `0x645a8af8` (the image base), header +0x14 (descriptor `0x635c60b4`) and one descriptor slot. The slots read in this replay are `0x635c6288`, `0x635c628c`, `0x635c6290`, `0x635c62a4` and `0x635c62a8`, which are table offsets +0x1b0, +0x1b4, +0x1b8, +0x1cc and +0x1d0. liro.ko `.rel.init.data` names them `osal_snd_msg`, `osal_snd_sync_msg`, `osal_snd_sync_direct`, `osal_valloc_msg_wait` and `osal_free_msg`. The logger returns with `pop {r1, r2, r3, r4, r5, pc}` (`0x635dc800`). That pop leaves r1 = the phase number (the logger's r0, pushed at `0x635dc770`), r2 = the allocation slot word and r3 = the r2 value at logger entry.

References, whole-image scan of `av-cam.bin`: Thumb-2 BL/BLX/B.W decoded at every halfword, ARM B/BL/BLX at every word, aligned 32-bit data words equal to the target or target|1, and Thumb MOVW/MOVT pairs within 8 halfwords. Results: `0x63c01d54` is reached only by the ARM BLX at `0x635c607c`. `0x635c6078` appears only as the header word at `0x635c601c`. `0x635dc9f4` is reached by the entry(main) wrapper's BLX at `0x635c605c` and by resume's BL at `0x63c01d60`, and by nothing else. PIC `ldr`+`add pc` address formation was not scanned, so "only" here means no other reference was found by these four methods.

### Caller (liro.ko)

`liro_suspend` (`.text+0x3d4..0x3e4`) and `proc_suspend` (`.text+0x59c..0x5ac`) create a kernel thread with `kthread_create_on_node(thread_resume, .bss+0x28, -1, name)` and store the task at `.bss+0x38`. The ABS32 literals at `.text+0x504` and `+0x8c0` resolve to `thread_resume`. The only BLX of header +0x1c in the module is at `.text+0x94c` in `thread_resume`. Three other loads of +0x1c (`.text+0x254` in `liro_resume`, `.text+0x804` in `proc_suspend` and `.init.text+0x36c` in `tsk_entry`) pass it to `printk`. The image base is the word at `.bss+0x2c`. No literal addresses `.bss+0x2c` directly, and the 46 loads of that word, all through a register holding a `.bss+0` literal, were listed with their next uses (scan of the objdump listing).

`liro_resume` (`.text+0xe8`) decides what the thread passes. It ran from its first instruction to its return with stubbed kernel imports. `.bss+0x00..+0x20` were first filled by `liro_suspend`'s own descriptor copy (`.text+0x3a4..0x3c8`, run to `+0x3cc`), which gave the nine descriptor words `0, 0x644d3380, 0xcee64, 0x63f8a5a7, 0x497a26, 0x6467be00, 4, 0x648c5ffc, 4`.

| Scenario (pm_get_state, pm_is_mem_alive, other) | `.bss+0x28` | Restore and cache calls | Thread woken | Return |
| --- | ---: | --- | --- | ---: |
| 3 | 0 | none | yes, then waits on `.bss+0x3c` | 0 |
| 4, alive | 0 | `vfree` of both saves | yes, waits | 0 |
| 4, not alive, saves present | 1 | `memcpy(0x635c60d8, ft save, 0x344)`, `memcpy(0x64421fcd, cp save, 0x259e33)`, `___dma_single_cpu_to_dev(0x635c6000, 0x10b5e00, 1)`, two `vfree` | yes, waits | 0 |
| 4, not alive, both saves null | 1 | prints `liro resume error`, two `vfree(0)` | no | -12 |
| 3, `liro_resume_async`=1 | 0 | none | yes, no wait | 0 |
| 3, `resume_cpu`=2 | 0 | `kthread_bind(task, 2)` first | yes, waits | 0 |
| 3, task word `0xfffffff4` | 0 | prints `resume error(kthread_suspend)` and still calls `os_tsk_setprio` and `wake_up_process` with that word | yes, waits | -8 |

The restored "cp" range is computed from the saved descriptor words: start = +0x0c plus +0x10 (`0x64421fcd`) and end = +0x14 (`0x6467be00`). The cache call covers the image base up to +0x14. With the 0x344-byte patterned save, the service table at `0x635c60d8` equalled the pattern afterwards, and the bytes at `0x64421fcd` began with the cp save's fixture bytes. The save path in `liro_suspend` was not replayed.

`thread_resume(data)` (`.text+0x924`) calls `boot_time_add`, loads r0 from `[data]` (`+0x940`), loads header +0x1c and calls it with `blx r3` (`+0x94c`). It then calls `boot_time_add`, `complete(.bss+0x3c)` and returns 0. It never reads r0 after the call.

### Contract established by replay

The chain replay starts at `thread_resume` with r0 = `.bss+0x28` and runs liro.ko, the resume entry, both reports and the return to liro.ko. The av-cam service slots point to fixture stubs that script each return as in the scenarios below. The entry(main) implementation is a declared boundary: a code hook at `0x635dc9f4` records the state, then returns to LR with a scripted r0. One variant also overwrites r1-r3, the other r1-r12.

- **Entry state from liro.ko.** ARM state, r0 = `[.bss+0x28]` (0 or 1), r3 = `0x635c6078`, r4 = the liro.ko `.bss` base, r5 = `.bss+0x28`, LR = `.text+0x950` in `thread_resume` (ARM), SP 0x18 below the thread function's entry SP. r1, r2 and r12 hold whatever `boot_time_add` left.
- **Arguments.** None. Flag values 0 and 1 produced identical event lists in every scenario, apart from the recorded entry r0. In 32 direct runs from the wrapper, LR `0x7b000000` and `0x7b000001` with two seeded register files returned through the original `bx lr` in ARM and Thumb state respectively.
- **First report.** Phase record (1,0,4,0,0x106,0). Primary path `osal_valloc_msg_wait(0x8f013a, &slot, 0x2c, 0)`, `osal_snd_sync_direct(0x910042, req)`, `osal_snd_msg(0x8f013a, msg)`. The message holds u16 2, u16 0xbf, word 0, word 0xc, the eight request bytes at +0x10 and the record copy at +0x18, with tag `0x008f013a` at msg-4. Fallback when the first allocation or the send fails: `osal_valloc_msg_wait(0x8f0313, &slot, 0x20, 0)`, then u16 0xf, u16 0xbf, words 0 and 0, the request bytes and the same tag, `osal_snd_sync_msg(0x8f0313, msg)` and `osal_free_msg(0x8f0313, msg)`.
- **Hand-off to entry(main).** Thumb state, LR = `0x63c01d65`, SP 0x30 below resume's entry SP. r0 = the first report's status, r1 = 4, r2 = the first report's slot word (the message pointer, or 0x106 when both allocations failed and the slot was never written), r3 = the r2 value at resume entry. The phase record then reads (1,0,4,0,0x106,0).
- **Return from entry(main).** Resume uses nothing that entry(main) returns. Its return value and r1-r12 were overwritten with two patterns, and every scenario still produced byte-identical service calls, records, liro.ko calls and results. The boundary returned to LR with SP at its entry value. Resume's saved {r4, lr} and the wrapper's saved {r4-r12, lr} lie above that SP, so entry(main) must also leave those 0x30 bytes intact.
- **Second report.** Phase record (1,0,0x14,0,0x11a,0), same service sequences with the record copy (1,0,0x14,0,0x11a,0) in the primary message. It is the final record in all 144 chain runs.
- **Return.** r0 = the second report's status: 0 on the primary path, the `osal_free_msg` status on the fallback path, or the second allocation's error when both allocations fail. r4-r12, SP and LR equal their entry values in all 32 direct runs. The state follows LR bit 0. r1 = 0x14, and r2/r3 are scratch values. liro.ko discards r0.
- **Memory.** Writes outside the stack: the phase record (twice) and the fixture message buffers. Reads outside the stack: header +0x14 and +0x1c (the latter by liro.ko), the GOT word, the five slots above, literal pools at `0x635dc75c`, `0x635dc76c`, `0x635dc804..0x635dc80c` and in the five thunks, and the record words `0x64504130..0x6450413b`. No other image address was read.
- **Stack.** Up to 0x80 bytes below resume's entry SP, 0x78 when the first report allocated nothing, and 0x58 when neither did. entry(main)'s own use is not included.

| Report scenario (service returns) | Ordered services in that report | resume r0 when it is the second report |
| --- | --- | --- |
| A: alloc 0, direct 0, send 0 | valloc(0x8f013a, 0x2c), sync_direct(0x910042), snd_msg(0x8f013a) | 0 |
| B: send returns E | A's three, then valloc(0x8f0313, 0x20), sync_direct, snd_sync_msg (0x77), free_msg (0x55) | 0x55 |
| C: first alloc E | valloc(0x8f013a), valloc(0x8f0313), sync_direct, snd_sync_msg, free_msg (0) | 0 |
| D: both allocs fail | valloc(0x8f013a) E, valloc(0x8f0313) E-1 | `0xfffffc16` |
| E: sync_direct returns E | as A, message +0x10 still receives the request bytes | 0 |
| F: sync_direct returns E and writes nothing | as A, message +0x10..+0x17 zero from the request memset | 0 |

All 36 first/second combinations ran with flag 0 and 1 and both entry(main) return variants, giving 144 chain runs. All returned to the thread sentinel with `thread_resume` r0 = 0. Within each combination the four variants produced one identical event list, apart from the recorded entry r0. The 32 direct runs covered AA, BD, CB and DC and gave one identical result per combination.

### Relation to suspend and boot (static)

entry(pre) and suspend both end with `bl 0x635dcafc` and a tail-called report: `0x635dc96c` then (0x11,0xb6) at `0x635dc978`, and `0x635dcad4` then (0x13,0xfc). The Phase 0 index lists exactly these two BL callers of `0x635dcafc`. At boot liro.ko runs entry(main) after entry(pre). After a suspend, resume runs the same entry(main) implementation between its two reports. This record does not establish that the image state after suspend equals the state after entry(pre).

## 2. Boot handshake

### Module parameters

The `__param` table and its relocations bind the parameters to these words: `adr` (uint) to `.bss+0x2c`, `fn` (string) to the 0x7f-byte buffer `.bss+0x98` (kparam_string at `.rodata+0x40`), `load` to `.bss+0x94`, `delay` to `.bss+0x68`, `debug` to `liro_debug` (`.bss+0x24`), `resume_cpu` to `.data+0` (initial value -1) and `liro_resume_async` to `.bss+0x64`.

### liro_init (.init.text+0x0), replayed

Five runs started at `liro_init` and ran to its return. It converts `adr` in place at `+0x50..+0x68`: a value that is non-negative as a signed word gets 0x60000000 added, any other value gets 0x20000000 added. The runs gave `0x035c6000` -> `0x635c6000`, `0x7ffff000` -> `0xdffff000` and `0x80000000` -> `0xa0000000`. With `adr` = 0 it prints `Address not set, firmware will no be loaded!` (`+0xf4`), creates no thread and returns 0. Otherwise it calls `kthread_create_on_node(tsk_entry, &completion, -1, "liro-%s", "liro")` (`+0xa4`), where the completion lives on its own stack. It then calls `os_tsk_setprio(task, 5)`, `wake_up_process(task)` and `wait_for_completion(&completion)` (`+0xbc..+0xcc`). When thread creation returned `-12`, it printed `ERROR: create entry_1st task` and returned 0 without waking anything.

### tsk_entry (.init.text+0x148) and tsk_entry_2nd (.text+0xa98), replayed

Fourteen runs started at `tsk_entry` with r0 = the init completion and ran to `complete_and_exit` or to the return. Both av-cam entries were declared boundaries. A hook recorded the state at `0x635c6044` and `0x635c6058`, then returned to LR with a scripted r0 and r1-r3 overwritten, or r1-r12 overwritten in one run.

1. `daemonize` (`+0x164`).
2. Optional reload, taken only when `load` is non-zero and `fn[0]` is non-zero (`+0x180..+0x194`). It calls `__migrate_disable` and saves the thread_info `addr_limit` word, then sets it to 0 (`+0x1c8`, `+0x1d0`). It calls `filp_open(fn, 0, 0444)` and then `vfs_read(file, base + n, 0x1000, &pos)` until a read returns 0 or less (`+0x214`). Next come `filp_close(file, 0)` and, only when the last read returned 0, `cpu_cache+0x10(base, base + n)` (`+0x274`). The `addr_limit` word is restored at `+0x284` and `__migrate_enable` runs. Reads of 0x1000, 0x1000, 0x10 and 0 gave `cpu_cache+0x10(0x635c6000, 0x635c8010)`. A read error gave no cache call, and a `filp_open` error printed `Error opening %s` and read nothing. Every reload scenario continued to step 3. The fixture reads wrote no data, so these runs do not show what a real file load puts in the image.
3. ORIL check (`+0x294..+0x2b0`): word +4 must be `0x4c49524f` and word +8 must be 4. Magic `0x4c495258`, version 3 and version 5 each printed the mismatch, cleared `.bss+0x2c` (`+0x2c8`), called `complete(&completion)` (`+0x2d4`) and returned -1. In those runs liro.ko wrote nothing to the image and made no image call.
4. Header and descriptor `printk` calls (`+0x334..+0x40c`). When `debug` is non-zero, the loop at `+0x2fc..+0x330` also prints `Warning %d is NULL!` for each zero word of the relocated `.init.data` table. 22 of the 209 words are zero after relocation (indices 130-143, 198, 199 and 203-208). The table is copied whatever their values. Zeroing word 5 as an extra fixture added index 5 to the warnings and nothing else.
5. `memcpy(0x635c60d8, .init.data, 0x344)` (`+0x424`), executed by the packaged kernel `memcpy`. It wrote `0x635c60d8..0x635c641b`, equal to the relocated `.init.data` byte for byte. On every replayed path that reaches step 6 these are the only image bytes liro.ko writes. A real reload (step 2) also writes the file's bytes into the image through `vfs_read`, which the fixture reads did not model.
6. r0 = 0 (`+0x438`), `blx` to header +0x0c (`+0x440`). Afterwards `boot_time_add("entry_pre end")`, `printk` and `tsk_entry_2nd(&completion)` (`+0x458`).
7. `tsk_entry_2nd` calls `complete(&completion)` (`+0xaa8`). `liro_init` therefore resumes after entry(pre) has returned and before entry(main) is called.
8. When `delay` is non-zero (`+0xaac`), it creates `/proc/liro/start`, stores `.bss+0x6c` and `proc_delay_write` in the entry at +0x34 and +0x3c, and waits on `.bss+0x6c`. `proc_delay_write` completes that wait. If the entry cannot be created, it prints `Error creating /proc/liro/start!` and continues.
9. r0 = 0 (`+0xb48`), `blx` to header +0x10 (`+0xb50`). Afterwards `boot_time_add("entry_main end")`, `printk` and `complete_and_exit(0, 0)` (`+0xb6c`).

### Register state at the two entries

| | entry(pre) `0x635c6044` | entry(main) `0x635c6058` |
| --- | --- | --- |
| state | ARM (`blx r3`, bit 0 clear) | ARM |
| r0 | 0 | 0 |
| r1, r2, r12 | left by the preceding `printk` | left by the preceding `boot_time_add` |
| r3 | `0x635c6044` | `0x635c6058` |
| r4 | liro.ko `.bss` base | liro.ko `.bss` base |
| r5, r6 | 0x344 (copy loop end), image base | the same, except after the delay branch: r5 = `.bss+0x6c` and r6 = the proc entry, or r5 = 0x344 and r6 = 0 when the entry could not be created |
| r7-r9 | inherited from the thread start; the reload branch leaves r9 = the saved `addr_limit` and, once `filp_open` has succeeded, r7 = the last read result and r8 = 0 (`mov r8, #0` at `.init.text+0x224`) | the same |
| r10 | the init completion | the init completion |
| r11 | `tsk_entry` frame pointer | `tsk_entry_2nd` frame pointer |
| LR | `.init.text+0x444` (ARM) | `.text+0xb54` (ARM) |
| SP | 0x48 below the thread function's entry SP | 0x68 below it |

What liro.ko uses after each call: with entry(pre) returning `0xdeadbeef` and entry(main) returning `0x12345678`, all 29 recorded calls were identical to the default run, so neither return value is read. With r1-r12 overwritten at both returns, the only changes were the argument of `complete()` in `tsk_entry_2nd`, which received the overwritten r10, and the r5-r10 values seen at entry(main). An entry must therefore preserve r10 across entry(pre), as AAPCS requires for r4-r11. Nothing is needed after entry(main), because `complete_and_exit` follows.

The entries themselves take no register argument. Both ARM wrappers push r4-r12 and lr and pop them before `bx lr` (`0x635c6044`/`0x635c604c`, `0x635c6058`/`0x635c6060`). The entry(pre) wrapper loads r0 = `0x635c6058` from `0x635c68e0` (`0x635c6050`) before returning, and liro.ko ignores it. In both Thumb bodies r0 and r1 are written before any read (`0x635dc814`/`0x635dc816` in entry(pre), `0x635dc9f6`/`0x635dc9f8` in entry(main)). The incoming r2 is only pushed by the logger's `push {r0, r1, r2, r4, r5, lr}` and comes back in r3. r3 is then overwritten at `0x635dc708` (first helper called by entry(pre), from `0x635dc824`) and at `0x635dca00` in entry(main). entry(main)'s own push keeps the incoming r2 and pops it into r3 at `0x635dca6a`, which liro.ko ignores.

### The raw entry at header +0x00

Word +0x00 is the ARM `b 0x635c6030`. The stub at `+0x30..+0x40` loads r0 = `0xfff07d00` from `0x635c68d8`, sets r1 = 0xff, stores that byte at r0+0x21, loads r0 = `0xffff0000` from `0x635c68dc` and executes `bx r0`. Eight runs started at +0x00 or at +0x30, with LR `0x7b000000` or `0x7b000001` and two seeded register files. Each stopped on reaching `0xffff0000` in ARM state after exactly one store: byte 0xff at `0xfff07d21` by `0x635c6038`. The only data reads were `0x635c68d8` and `0x635c68dc`. At the target r0 = `0xffff0000` and r1 = 0xff, while r2-r12, SP and LR kept their entry values. The stub uses no stack and does not set LR, so the code at `0xffff0000` receives the caller's LR. A scratch page stood in for `0xfff07000`, and the replay did not execute anything at `0xffff0000`.

Who enters at +0x00 is not established. In the image, the scan above found `0x635c6030` reached only by the branch at +0x00, and the image base `0x635c6000` only as the GOT data word `0x645a8af8`. liro.ko's six BLX sites into the image use header +0x0c (`.init.text+0x440` in `tsk_entry`), +0x10 (`.text+0xb50` in `tsk_entry_2nd`), +0x18 (`.text+0x3d0` in `liro_suspend`, `.text+0x598` in `proc_suspend`, `.exit.text+0x70` in `liro_exit`) and +0x1c (`.text+0x94c` in `thread_resume`). They are the six `blx` instructions whose register came from a header word; the module's other 13 `blx` sites are 12 that take task-entry, interrupt-handler, object-callback, cyclic and alarm handler, or `cpu_cache`/`outer_cache` pointers, and one `blx lr` at `.text+0x1e68`. None of its 46 image-base loads is followed by an access to +0x00 or +0x30. An aligned word search over every file of the extracted 0700 partition set found `0xfff07d00` only in `av-cam.bin` (and in the raw `nflasha3` partition image that contains it). `0xfff07d21` was not found.

### Contract

- **Preconditions set by liro.ko.** The image lies at `adr` + 0x60000000 (or + 0x20000000 for a negative `adr`), with ORIL magic at +4 and version 4 at +8. Otherwise no entry runs. The 209-word service table is installed at descriptor+0x24 (`0x635c60d8`) before entry(pre). With `load` and `fn` set, the file `fn` is read over the image first, and the function at `cpu_cache+0x10` is called over the bytes read only when the reads ended at EOF.
- **Order and threads.** One kernel thread (name format `liro-%s`, argument `liro`, priority 5 through `os_tsk_setprio`) runs entry(pre) and then, after completing the init completion and an optional `/proc/liro/start` wait, entry(main). The thread then exits through `complete_and_exit(0, 0)`. Resume runs on a separate thread (section 1).
- **Entry registers.** ARM state, r0 = 0, LR = the liro.ko return address, SP on the kernel thread stack, and the other registers as in the table. The entries read no register argument.
- **Return.** Both return values are ignored. r10 must survive entry(pre).
- **Raw entry.** Header +0x00 is not used by liro.ko. Entered there, the image stores 0xff at `0xfff07d21` and branches to ARM `0xffff0000` with r0 = `0xffff0000`, r1 = 0xff and all other registers unchanged.

## Assumptions

- Every kernel import except `memcpy`, and the liro.ko helpers `ltron_tsk_init`, `malloc_init`, `os_tsk_setprio`, `liro_create_entry` and `liro_remove_entry`, is a stub. Each stub records its arguments, returns the scripted r0 (0 unless a scenario names a value) and overwrites r1-r3 and r12. Thread creation, scheduling, completions, file reads and cache maintenance were not modelled.
- `kthread_create_on_node` threads run in ARM SVC mode under the Linux convention. The replay does not establish the CPSR mode or the interrupt mask at the entries.
- The resume chain replaces the loader-installed service table with fixture stubs, and section 2 shows that the loader installs liro.ko functions there. Service returns were scripted only to select branches.
- The entry(main) hook is a boundary fixture. It is not a model of entry(main).
- The runtime GOT word `0x645a8af8` and header +0x14 equal their file values.
- `osal_valloc_msg_wait` stores a valid pointer in the slot whenever it returns 0. The logger does not check this.
- In `liro_resume`, the two saves and the task word are fixtures. `.bss+0x00..+0x20` came from `liro_suspend`'s original copy instructions.

## Failures and limits

- `pyelftools` is not installed in the replay environment, so the replay parses the ELF section, symbol and REL tables itself.
- In the first run the fixture region for kernel objects ended at `0x7a100000`. `liro_init` then faulted on the write at `+0xe8` to the object that the `liro_create_entry` stub returned. The region was enlarged and the receipt discarded.
- An early copy-window run used an instruction count instead of a stop address, which would have run into the image's suspend entry. It was replaced by a stop at `.text+0x3cc` before any receipt was kept.

## Not established

- What entry(main) does when resume calls it, including its two callback arrays and the routines `0x635dcbbc` and `0x63c01dd8` (vector-1). Whether the image state after suspend matches the state after entry(pre).
- The semantics of the message services and the consumers of queues `0x8f013a`, `0x8f0313` and `0x910042`. The consumers of the phase record at `0x64504130`.
- The meaning of pm states 3 and 4 and of `pm_is_mem_alive`, the `liro_suspend` save path, and the kernel behaviour of `___dma_single_cpu_to_dev` and of the function at `cpu_cache+0x10`.
- The physical entry state: CPSR mode and interrupt mask, which CPU runs `tsk_entry` (it is not bound) and `thread_resume` (bound only when `resume_cpu` is not -1), and kernel stack use beyond the depths measured here.
- The meaning of the byte at `0xfff07d21`, the code at `0xffff0000`, and whether anything enters the image at +0x00.

## Next boundary

entry(main) `0x635dc9f4` (vector-1): its two callback arrays, the object creation at `0x635dcbbc` and the start routine `0x63c01dd8`. With that contract, the resume path is specified from `thread_resume` to the service boundary.

## Reproduction

Set `image`, `module` and `kernel` to the three extracted inputs. The listings come from:

```sh
python -m tools.research.bl_disasm dis 0x635c6000 0x48 --arm --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635c6078 0x10 --arm --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63c01d54 0x1e --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dc770 0x92 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dc9f4 0x78 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dc960 0x1c --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dcac6 0x1c --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x60258b80 0x20 --arm --base 0x60108000 --file "$kernel"
objdump -dr "$module" ; objdump -s -j __param -j .rodata "$module"
```

The replay reads the inputs from paths that the reader supplies. Two complete runs produced byte-identical receipts with SHA-256 `be4af55abd7125256804c699ed58c2ed5687f6844776fed1126066de8a1d6edd` (about 5 s each).

```sh
python -I e1908_replay.py "$image" "$module" "$kernel" > e1908-1.json
python -I e1908_replay.py "$image" "$module" "$kernel" > e1908-2.json
cmp e1908-1.json e1908-2.json
```

### e1908_replay.py

```python
"""E1908 replay: the liro.ko boot and resume handshakes into av-cam.bin, the resume
entry from caller to return, and the raw header entry at +0x00.

Usage: python -I e1908_replay.py <av-cam.bin> <liro.ko> <vmlinux.bin> > receipt.json

Original instructions only: av-cam.bin at 0x635c6000, liro.ko sections linked at
0x5f000000 (relocations applied from its own .rel sections), and the packaged
kernel's memcpy. Every other kernel import, and five liro.ko helpers named in
LOCAL_STUBS, is an ARM `bx lr` stub. A code hook records the call, sets the
scripted r0 and overwrites r1-r3 and r12 (AAPCS scratch) before the stub returns.
Fixtures: thread_info, stack, module parameters, save buffers, the av-cam service
table (resume chain only) and the entry(main) boundary return, as named per run.
"""
import hashlib, json, struct, sys
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_UNMAPPED)
from unicorn.arm_const import *

SHA = {"img": "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
       "mod": "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7",
       "krn": "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"}
IMG, IMG_END, KBASE = 0x635C6000, 0x64700000, 0x60108000
SEC = {".text": 0x5F000000, ".init.text": 0x5F010000, ".exit.text": 0x5F011000, ".rodata": 0x5F012000,
       ".rodata.str1.1": 0x5F013000, ".data": 0x5F014000, ".init.data": 0x5F015000, ".bss": 0x5F016000}
BSS = SEC[".bss"]
STUBS, FIX = 0x5E000000, 0x5E100000      # import stubs; cpu_cache table and other fixtures
TI = 0x7E000000; STACK_TOP = TI + 0x1F00  # 8 KiB thread_info-aligned kernel stack
SENT, SVCSTUB, HEAP, OBJ = 0x7B000000, 0x70000000, 0x72000000, 0x7A000000
KSYM = {"memcpy": 0x60258B80}            # packaged kallsyms
LOCAL_STUBS = {"ltron_tsk_init", "malloc_init", "os_tsk_setprio", "liro_create_entry", "liro_remove_entry"}
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
        UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
        UC_ARM_REG_R12]
SVC_NAMES = {0x1b0: "osal_snd_msg", 0x1b4: "osal_snd_sync_msg", 0x1b8: "osal_snd_sync_direct",
             0x1cc: "osal_valloc_msg_wait", 0x1d0: "osal_free_msg"}

class Elf:
    def __init__(self, b):
        self.b = b
        shoff, = struct.unpack_from("<I", b, 0x20); shentsize, shnum, shstrndx = struct.unpack_from("<HHH", b, 0x2E)
        self.secs = [struct.unpack_from("<IIIIIIIIII", b, shoff + i * shentsize) for i in range(shnum)]
        stro = self.secs[shstrndx][4]
        self.names = [self.cstr(stro + s[0]) for s in self.secs]
        self.idx = {n: i for i, n in enumerate(self.names)}
        s = self.secs[self.idx[".symtab"]]; strs = self.secs[s[6]][4]
        self.syms = [(self.cstr(strs + nm), val, shndx) for nm, val, _, _, _, shndx in
                     (struct.unpack_from("<IIIBBH", b, o) for o in range(s[4], s[4] + s[5], 16))]
    def cstr(self, o): return self.b[o:self.b.index(b"\0", o)].decode()
    def data(self, n):
        s = self.secs[self.idx[n]]
        return bytearray(self.b[s[4]:s[4] + s[5]]) if s[1] != 8 else bytearray(s[5])
    def rels(self, n):
        for s in self.secs:
            if s[1] == 9 and s[7] == self.idx[n]:
                for o in range(s[4], s[4] + s[5], 8):
                    off, info = struct.unpack_from("<II", self.b, o)
                    nm, val, shndx = self.syms[info >> 8]
                    yield off, info & 0xFF, nm, self.names[shndx] if 0 < shndx < 0xFF00 else None, val
    def sym(self, name):
        for nm, val, shndx in self.syms:
            if nm == name and 0 < shndx < 0xFF00: return SEC[self.names[shndx]] + val

def sx24(v): return v - (1 << 24) if v & (1 << 23) else v

def link(mod):
    """Apply ABS32/CALL relocations. Returns {section: bytes}, stub names, applied counts."""
    e = Elf(mod); stubs = {}; count = {}
    def stub(n):
        if n not in stubs: stubs[n] = STUBS + 4 * len(stubs)
        return stubs[n]
    for i in range(8): stub("cpu_cache+0x%02x" % (4 * i))
    out = {}
    for n, base in SEC.items():
        d = e.data(n)
        for off, t, nm, sname, val in e.rels(n):
            if t == 2:
                if sname: S = SEC[sname] + val
                elif nm == "cpu_cache": S = FIX
                else: S = FIX + 0x800        # other data imports: unused on these paths
                A, = struct.unpack_from("<I", d, off)
                struct.pack_into("<I", d, off, (S + A) & 0xFFFFFFFF)
            elif t in (28, 29):
                if nm in KSYM: S = KSYM[nm]
                elif sname and nm not in LOCAL_STUBS: S = SEC[sname] + val
                else: S = stub(nm)
                ins, = struct.unpack_from("<I", d, off); P = base + off
                imm = ((S + (sx24(ins & 0xFFFFFF) << 2) - P) >> 2) & 0xFFFFFF
                struct.pack_into("<I", d, off, (ins & 0xFF000000) | imm)
            else:
                raise SystemExit("unhandled relocation type %d in %s" % (t, n))
            count[(n, t)] = count.get((n, t), 0) + 1
        out[n] = bytes(d)
    return e, out, {v: k for k, v in stubs.items()}, {"%s/%d" % k: v for k, v in sorted(count.items())}

class Run:
    def __init__(self, inputs, script=None, boundaries=None, svc=None):
        img, krn, self.e, secs, self.stubname, _ = inputs
        uc = self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.mem_map(IMG, IMG_END - IMG); uc.mem_write(IMG, img)
        uc.mem_map(KBASE, (len(krn) + 0xFFF) & ~0xFFF); uc.mem_write(KBASE, krn)
        uc.mem_map(0x5F000000, 0x20000)
        for n, b in secs.items(): uc.mem_write(SEC[n], b)
        for a in (STUBS, FIX, SENT, SVCSTUB, HEAP): uc.mem_map(a, 0x1000 if a != HEAP else 0x10000)
        uc.mem_map(OBJ, 0x800000)                                 # kernel objects returned by stubs
        uc.mem_map(TI, 0x2000); uc.mem_write(TI, b"\x5a" * 0x2000)
        uc.mem_write(TI + 0x08, struct.pack("<I", 0xBF000000))   # addr_limit (USER_DS-like)
        uc.mem_write(TI + 0x14, struct.pack("<I", 0))            # cpu
        for a in self.stubname: uc.mem_write(a, struct.pack("<I", 0xE12FFF1E))
        for i in range(8): uc.mem_write(FIX + 4 * i, struct.pack("<I", STUBS + 4 * i))
        self.script = script or {}; self.bnd = boundaries or {}; self.svc = svc
        self.events, self.writes, self.reads, self.ncall = [], [], set(), {}
        self.minsp = STACK_TOP
        uc.hook_add(UC_HOOK_CODE, self.code)
        uc.hook_add(UC_HOOK_MEM_WRITE, self.wr)
        uc.hook_add(UC_HOOK_MEM_READ, self.rd)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self.unm)
        self.stop = None
    def regs(self): return [self.uc.reg_read(r) for r in REGS]
    def fmt(self, a):
        try:
            b = bytes(self.uc.mem_read(a, 96)); return b[:b.index(b"\0")].decode("ascii", "replace")
        except Exception: return None
    def code(self, uc, addr, size, _):
        sp = uc.reg_read(UC_ARM_REG_SP)
        if TI <= sp <= STACK_TOP: self.minsp = min(self.minsp, sp)
        if addr in self.stubname:
            name = self.stubname[addr]; k = self.ncall.get(name, 0); self.ncall[name] = k + 1
            r = self.regs()
            ev = {"call": name, "r0": hex(r[0]), "r1": hex(r[1]), "r2": hex(r[2]), "r3": hex(r[3]),
                  "lr": hex(uc.reg_read(UC_ARM_REG_LR))}
            if name in ("printk", "boot_time_add", "kthread_create_on_node") and self.fmt(r[0] if name != "kthread_create_on_node" else r[3]):
                ev["fmt"] = self.fmt(r[0] if name != "kthread_create_on_node" else r[3])
            if name == "kthread_create_on_node":
                ev["sp0"] = hex(struct.unpack("<I", uc.mem_read(uc.reg_read(UC_ARM_REG_SP), 4))[0])
                ev["name_arg"] = self.fmt(int(ev["sp0"], 16))
            if name == "complete_and_exit":
                self.events.append(ev); self.stop = "complete_and_exit"; uc.emu_stop(); return
            v = self.script.get(name, 0)
            if isinstance(v, list): v = v[k] if k < len(v) else v[-1]
            if callable(v): v = v(self, r)
            ev["ret"] = hex(v & 0xFFFFFFFF); self.events.append(ev)
            uc.reg_write(UC_ARM_REG_R0, v & 0xFFFFFFFF)
            for i, rr in enumerate((UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12)):
                uc.reg_write(rr, 0x5CA70000 | (k << 4) | i)
        elif SVCSTUB <= addr < SVCSTUB + 0x1000 and self.svc:
            self.svc(self, addr - SVCSTUB)
        elif addr in self.bnd:
            self.bnd[addr](self)
        elif addr == SENT or addr == SENT + 1 or addr == 0xFFFF0000:
            self.stop = "sentinel" if addr != 0xFFFF0000 else "0xffff0000"; uc.emu_stop()
    track_writes = True
    def wr(self, uc, acc, addr, size, val, _):
        if self.track_writes and not (TI <= addr < TI + 0x2000):
            self.writes.append((uc.reg_read(UC_ARM_REG_PC), addr, size, val & ((1 << (8 * size)) - 1)))
    def rd(self, uc, acc, addr, size, val, _):
        if IMG <= addr < IMG_END: self.reads.add(addr)
    def unm(self, uc, acc, addr, size, val, _):
        self.events.append({"unmapped": hex(addr), "pc": hex(uc.reg_read(UC_ARM_REG_PC))}); return False
    def go(self, start, thumb=False, regs=None, lr=SENT, sp=STACK_TOP, count=200000, until=0):
        for r, v in (regs or {}).items(): self.uc.reg_write(r, v)
        self.uc.reg_write(UC_ARM_REG_SP, sp); self.uc.reg_write(UC_ARM_REG_LR, lr)
        self.sp0 = sp
        try:
            self.uc.emu_start(start | (1 if thumb else 0), until, count=count)
        except Exception as ex:
            self.events.append({"fault": str(ex), "pc": hex(self.uc.reg_read(UC_ARM_REG_PC))})
        return self

def state(r, where):
    uc = r.uc; v = r.regs(); cpsr = uc.reg_read(UC_ARM_REG_CPSR)
    return {"at": where, "r": [hex(x) for x in v], "sp_below_entry": hex(r.sp0 - uc.reg_read(UC_ARM_REG_SP)),
            "sp": hex(uc.reg_read(UC_ARM_REG_SP)), "lr": hex(uc.reg_read(UC_ARM_REG_LR)), "thumb": bool(cpsr & 0x20)}

def boundary_return(name, values):
    """Record entry state at an av-cam entry, then return to LR with r0=values['r0'];
    optionally overwrite r1-r12 (stress: the caller must not depend on them)."""
    def h(r):
        uc = r.uc; st = state(r, name)
        st["service_table_sha256"] = hashlib.sha256(bytes(uc.mem_read(IMG + 0xD8, 0x344))).hexdigest()
        r.events.append({"entry": st}); lr = uc.reg_read(UC_ARM_REG_LR)
        uc.reg_write(UC_ARM_REG_R0, values["r0"])
        for i, rr in enumerate(REGS[1:values.get("clobber", 4)]): uc.reg_write(rr, 0xC10B0000 | (i + 1))
        uc.reg_write(UC_ARM_REG_PC, lr)       # bit 0 selects the state, as `bx lr` would
    return h

# ---------------------------------------------------------------- scenarios
def bss_set(r, off, val): r.uc.mem_write(BSS + off, struct.pack("<I", val))

def run_liro_init(inp, adr, kthread_ret=0x7A000000):
    r = Run(inp, script={"kthread_create_on_node": kthread_ret, "liro_create_entry": 0x7A100000})
    bss_set(r, 0x2C, adr)
    r.go(SEC[".init.text"] + 0x0)
    return {"adr": hex(adr), "stop": r.stop, "r0": hex(r.uc.reg_read(UC_ARM_REG_R0)),
            "bss2c": hex(struct.unpack("<I", r.uc.mem_read(BSS + 0x2C, 4))[0]), "calls": r.events}

def run_boot(inp, name, load=0, fn=b"", delay=0, debug=0, script=None, magic=None, version=None, zero_slot=None,
             pre_ret=0x635C6058, main_ret=0, clobber=4):
    sc = {"liro_create_entry": 0x7A100000, "filp_open": 0x7A200000}; sc.update(script or {})
    bnd = {0x635C6044: boundary_return("entry(pre)", {"r0": pre_ret, "clobber": clobber}),
           0x635C6058: boundary_return("entry(main)", {"r0": main_ret, "clobber": clobber})}
    r = Run(inp, script=sc, boundaries=bnd)
    bss_set(r, 0x2C, IMG); bss_set(r, 0x94, load); bss_set(r, 0x68, delay); bss_set(r, 0x24, debug)
    r.uc.mem_write(BSS + 0x98, fn + b"\0")
    if magic is not None: r.uc.mem_write(IMG + 4, struct.pack("<I", magic))
    if version is not None: r.uc.mem_write(IMG + 8, struct.pack("<I", version))
    if zero_slot is not None: r.uc.mem_write(SEC[".init.data"] + 4 * zero_slot, b"\0" * 4)
    seeds = {rr: 0x11110000 * (i + 1) & 0xFFFFFFFF for i, rr in enumerate(REGS)}
    seeds[UC_ARM_REG_R0] = 0x7A300000                      # tsk_entry(data): the init completion
    r.go(SEC[".init.text"] + 0x148, regs=seeds)
    exp = bytes(r.uc.mem_read(SEC[".init.data"], 0x344))
    got = bytes(r.uc.mem_read(IMG + 0xD8, 0x344))
    nz = [w for w in writes_outside(r) if not (SEC[".bss"] <= w[1] < SEC[".bss"] + 0x2000)]
    return {"name": name, "stop": r.stop, "r0": hex(r.uc.reg_read(UC_ARM_REG_R0)),
            "service_table_equals_relocated_init_data": got == exp,
            "init_data_sha256": hashlib.sha256(exp).hexdigest(),
            "zero_slots": [i for i in range(209) if exp[4 * i:4 * i + 4] == b"\0" * 4],
            "bss2c": hex(struct.unpack("<I", r.uc.mem_read(BSS + 0x2C, 4))[0]),
            "addr_limit_after": hex(struct.unpack("<I", r.uc.mem_read(TI + 8, 4))[0]),
            "image_writes": summarize(nz), "max_stack": hex(STACK_TOP - r.minsp), "calls": r.events}

def writes_outside(r):
    return [w for w in r.writes if not (STACK_TOP - 0x1F00 <= w[1] < STACK_TOP) and not (HEAP <= w[1] < HEAP + 0x10000)]

def summarize(ws):
    """Collapse consecutive byte/word writes into [start, end) ranges with the writing PC."""
    out = []
    for pc, a, s, v in ws:
        if out and out[-1][1] == a and out[-1][2] == pc: out[-1][1] = a + s; out[-1][3] += 1
        else: out.append([a, a + s, pc, 1])
    return [{"from": hex(a), "to": hex(b), "pc": hex(p), "stores": n} for a, b, p, n in out][:40]

def run_liro_resume(inp, name, state_, alive=1, saves=True, async_=0, cpu=-1, task=0x7A400000):
    r2 = Run(inp)
    bss_set(r2, 0x2C, IMG)
    # liro_suspend's own descriptor copy (.text+0x3a4..0x3cc) fills bss+0x00..+0x20 first
    r2.go(SEC[".text"] + 0x3A4, regs={UC_ARM_REG_R4: BSS, UC_ARM_REG_R5: 1}, until=SEC[".text"] + 0x3CC)
    pre = r2.uc.reg_read(UC_ARM_REG_PC) - SEC[".text"]
    r = Run(inp, script={"pm_get_state": state_, "pm_is_mem_alive": alive})
    r.uc.mem_write(BSS, bytes(r2.uc.mem_read(BSS, 0x24)))
    bss_set(r, 0x2C, IMG); bss_set(r, 0x64, async_); bss_set(r, 0x38, task)
    r.uc.mem_write(SEC[".data"], struct.pack("<i", cpu))
    if saves:
        r.uc.mem_write(HEAP, bytes((i * 7 + 1) & 0xFF for i in range(0x344))); bss_set(r, 0x30, HEAP)
    tail = struct.unpack("<I", r.uc.mem_read(BSS + 0x14, 4))[0]
    cps = struct.unpack("<I", r.uc.mem_read(BSS + 0x0C, 4))[0] + struct.unpack("<I", r.uc.mem_read(BSS + 0x10, 4))[0]
    # the cp save (tail - cp_start bytes) gets its own fixture mapping
    if saves:
        r.uc.mem_map(0x40000000, ((tail - cps) + 0xFFF) & ~0xFFF)
        r.uc.mem_write(0x40000000, bytes([0xA5]) * 64); bss_set(r, 0x34, 0x40000000)
    r.track_writes = False
    r.go(SEC[".text"] + 0xE8, count=3000000)
    st = bytes(r.uc.mem_read(IMG + 0xD8, 0x344))
    return {"name": name, "stop": r.stop, "r0": hex(r.uc.reg_read(UC_ARM_REG_R0)),
            "copy_window_stop": hex(pre), "bss00_20": [hex(x) for x in struct.unpack("<9I", r.uc.mem_read(BSS, 0x24))],
            "flag_bss28": struct.unpack("<I", r.uc.mem_read(BSS + 0x28, 4))[0],
            "service_table_restored": st == bytes((i * 7 + 1) & 0xFF for i in range(0x344)),
            "cp_region": [hex(cps), hex(tail), hex(tail - cps)],
            "cp_first_bytes": bytes(r.uc.mem_read(cps, 8)).hex(), "calls": r.events}

def svc_handler(scen):
    it = {"valloc": 0}
    def h(r, off):
        uc = r.uc; name = SVC_NAMES.get(off, "slot+0x%x" % off)
        a = [uc.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1)]
        ev = {"svc": name, "r0": hex(a[0]), "r1": hex(a[1])}
        if name == "osal_valloc_msg_wait":
            k = it["valloc"]; it["valloc"] += 1; ret = scen["valloc"][k]
            ev["r2"] = hex(uc.reg_read(UC_ARM_REG_R2)); ev["r3"] = hex(uc.reg_read(UC_ARM_REG_R3))
            if ret == 0:
                buf = HEAP + 0x100 + 0x100 * k; uc.mem_write(buf - 4, b"\xaa" * 0x80); uc.mem_write(a[1], struct.pack("<I", buf))
        elif name == "osal_snd_sync_direct":
            if scen.get("direct_write", True): uc.mem_write(a[1] + 0x14, bytes(range(0x10, 0x1C)))
            ret = scen["direct"]
        elif name in ("osal_snd_msg", "osal_snd_sync_msg", "osal_free_msg"):
            ev["msg"] = bytes(uc.mem_read(a[1] - 4, 0x30)).hex(); ret = scen[name]
        else:
            ev["unexpected"] = True; r.events.append(ev); uc.emu_stop(); return
        ev["ret"] = hex(ret & 0xFFFFFFFF); r.events.append(ev); uc.reg_write(UC_ARM_REG_R0, ret & 0xFFFFFFFF)
        for i, rr in enumerate((UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12)):
            uc.reg_write(rr, 0x5E0C0000 | (off << 4) | i)            # AAPCS scratch clobber
    return h

E = -0x3E9
LOGGER = {
    "A": {"valloc": [0], "direct": 0, "osal_snd_msg": 0},
    "B": {"valloc": [0, 0], "direct": 0, "osal_snd_msg": E, "osal_snd_sync_msg": 0x77, "osal_free_msg": 0x55},
    "C": {"valloc": [E, 0], "direct": 0, "osal_snd_sync_msg": 0, "osal_free_msg": 0},
    "D": {"valloc": [E, E - 1], "direct": 0},
    "E": {"valloc": [0], "direct": E, "osal_snd_msg": 0},
    "F": {"valloc": [0], "direct": E, "direct_write": False, "osal_snd_msg": 0}}

def two_loggers(s1, s2):
    """Concatenate two logger scenarios: the handler switches after the first logger returns."""
    a, b = LOGGER[s1], LOGGER[s2]
    state_ = {"phase": 0}
    h1, h2 = svc_handler(a), svc_handler(b)
    def h(r, off):
        (h1 if state_["phase"] == 0 else h2)(r, off)
    return h, state_

def probe(name):
    def h(r):
        st = state(r, name); r.events.append({"entry": st})
    return h

def main_boundary(state_, m_ret, clobber):
    def h(r):
        uc = r.uc; st = state(r, "entry(main) 0x635dc9f4")
        st["phase_record"] = bytes(uc.mem_read(0x64504130, 12)).hex()
        r.events.append({"entry": st}); state_["phase"] = 1
        uc.reg_write(UC_ARM_REG_R0, m_ret)
        for i, rr in enumerate(REGS[1:clobber]): uc.reg_write(rr, 0xC10B0000 | (i + 1))
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
    return h

def prep_svc(r):
    for i in range(209):
        r.uc.mem_write(IMG + 0xD8 + 4 * i, struct.pack("<I", SVCSTUB + 4 * i))
        r.uc.mem_write(SVCSTUB + 4 * i, struct.pack("<I", 0xE12FFF1E))

def run_resume_chain(inp, s1, s2, flag, clobber, m_ret):
    h, st = two_loggers(s1, s2)
    r = Run(inp, svc=h, boundaries={0x635DC9F4: main_boundary(st, m_ret, clobber), 0x635C6078: probe("resume 0x635c6078")})
    prep_svc(r); bss_set(r, 0x2C, IMG); bss_set(r, 0x28, flag)
    seeds = {rr: 0x22220000 + 0x1010101 * i & 0xFFFFFFFF for i, rr in enumerate(REGS)}
    seeds[UC_ARM_REG_R0] = BSS + 0x28                      # kthread data from liro_suspend
    r.go(SEC[".text"] + 0x924, regs=seeds)
    return r

def run_resume_direct(inp, s1, s2, lr, seed, clobber, m_ret):
    h, st = two_loggers(s1, s2)
    r = Run(inp, svc=h, boundaries={0x635DC9F4: main_boundary(st, m_ret, clobber)})
    prep_svc(r)
    seeds = {rr: (seed + 0x1010101 * i) & 0xFFFFFFFF for i, rr in enumerate(REGS)}
    r.go(0x635C6078, regs=seeds, lr=lr)
    v = r.regs()
    return r, seeds, v

def chain_summary(r):
    ev = r.events
    return {"stop": r.stop, "r0": hex(r.uc.reg_read(UC_ARM_REG_R0)), "events": ev,
            "final_phase_record": bytes(r.uc.mem_read(0x64504130, 12)).hex(),
            "image_writes": summarize([w for w in writes_outside(r) if IMG <= w[1] < IMG_END]),
            "max_stack_below_thread_entry": hex(STACK_TOP - r.minsp),
            "image_reads": sorted(hex(a) for a in r.reads)}

def run_stub(inp, start, lr, seed):
    r = Run(inp)
    r.uc.mem_map(0xFFF07000, 0x1000); r.uc.mem_map(0xFFFF0000, 0x1000)
    seeds = {rr: (seed + 0x1010101 * i) & 0xFFFFFFFF for i, rr in enumerate(REGS)}
    r.go(start, regs=seeds, lr=lr, count=20)
    v = r.regs()
    return {"start": hex(start), "lr_in": hex(lr), "stop": r.stop, "pc": hex(r.uc.reg_read(UC_ARM_REG_PC)),
            "thumb": bool(r.uc.reg_read(UC_ARM_REG_CPSR) & 0x20), "r0": hex(v[0]), "r1": hex(v[1]),
            "r2_r12_unchanged": all(v[i] == seeds[REGS[i]] for i in range(2, 13)),
            "sp_unchanged": r.uc.reg_read(UC_ARM_REG_SP) == STACK_TOP,
            "lr_unchanged": r.uc.reg_read(UC_ARM_REG_LR) == lr,
            "writes": [(hex(p), hex(a), s, hex(x)) for p, a, s, x in r.writes],
            "image_reads": sorted(hex(a) for a in r.reads)}

def main():
    img, mod, krn = (open(p, "rb").read() for p in sys.argv[1:4])
    for k, b in zip(("img", "mod", "krn"), (img, mod, krn)):
        assert hashlib.sha256(b).hexdigest() == SHA[k], k
    e, secs, stubname, counts = link(mod)
    assert e.sym("memcpy") is None and e.sym("tsk_entry") == SEC[".init.text"] + 0x148
    assert e.sym("tsk_entry_2nd") == SEC[".text"] + 0xA98 and e.sym("thread_resume") == SEC[".text"] + 0x924
    inp = (img, krn, e, secs, stubname, counts)
    out = {"relocations": counts, "stubs": sorted(stubname.values())}
    # 1. liro_init: parameter adr -> image VA, thread creation
    out["liro_init"] = [run_liro_init(inp, a) for a in (0x035C6000, 0x7FFFF000, 0x80000000, 0)]
    out["liro_init"].append(run_liro_init(inp, 0x035C6000, kthread_ret=-12))
    # 2. tsk_entry -> entry(pre) -> tsk_entry_2nd -> entry(main)
    B = [("default", {}), ("pre_and_main_return_other_values", {"pre_ret": 0xDEADBEEF, "main_ret": 0x12345678}),
         ("pre_and_main_clobber_r1_r12", {"clobber": 13}),
         ("magic_mismatch", {"magic": 0x4C495258}), ("version_3", {"version": 3}), ("version_5", {"version": 5}),
         ("load_set_fn_empty", {"load": 1}),
         ("load_open_fails", {"load": 1, "fn": b"/x", "script": {"filp_open": 0xFFFFFFFE}}),
         ("load_reads_to_eof", {"load": 1, "fn": b"/x", "script": {"vfs_read": [0x1000, 0x1000, 0x10, 0]}}),
         ("load_read_error", {"load": 1, "fn": b"/x", "script": {"vfs_read": [0x1000, -5]}}),
         ("delay_proc_entry", {"delay": 1}),
         ("delay_proc_entry_fails", {"delay": 1, "script": {"liro_create_entry": 0}}),
         ("debug_lists_zero_slots", {"debug": 1}),
         ("debug_with_slot_5_zeroed", {"debug": 1, "zero_slot": 5})]
    out["boot"] = [run_boot(inp, n, **kw) for n, kw in B]
    # 3. liro_resume: the resume flag and the wake-up of thread_resume
    LR = [("state3", {"state_": 3}), ("state4_mem_alive", {"state_": 4, "alive": 1}),
          ("state4_mem_lost_restore", {"state_": 4, "alive": 0}),
          ("state4_mem_lost_no_saves", {"state_": 4, "alive": 0, "saves": False}),
          ("state3_async", {"state_": 3, "async_": 1}), ("state3_bind_cpu2", {"state_": 3, "cpu": 2}),
          ("state3_task_pointer_error", {"state_": 3, "task": 0xFFFFFFF4})]
    out["liro_resume"] = [run_liro_resume(inp, n, **kw) for n, kw in LR]
    # 4. thread_resume -> resume entry -> loggers / entry(main) boundary -> back to liro
    chains = {}
    for s1 in LOGGER:
        for s2 in LOGGER:
            for flag in (0, 1):
                for clobber, m_ret in ((4, 0), (13, 0x7EEDF00D)):
                    r = run_resume_chain(inp, s1, s2, flag, clobber, m_ret)
                    chains["%s%s flag=%d clobber=%d" % (s1, s2, flag, clobber)] = chain_summary(r)
    out["resume_chain"] = chains
    inv = {}
    for s1 in LOGGER:
        for s2 in LOGGER:
            ks = [k for k in chains if k.startswith(s1 + s2 + " ")]
            evs = {json.dumps([e for e in chains[k]["events"] if "entry" not in e or "resume" not in e["entry"]["at"]]) for k in ks}
            inv[s1 + s2] = {"variants": len(ks), "distinct_event_lists_excluding_resume_entry_probe": len(evs),
                            "r0": sorted({chains[k]["r0"] for k in ks}), "final_phase_record": sorted({chains[k]["final_phase_record"] for k in ks})}
    out["resume_chain_invariance"] = inv
    out["resume_chain_image_reads_union"] = sorted({a for v in chains.values() for a in v["image_reads"]})
    direct = {}
    for s1, s2 in (("A", "A"), ("B", "D"), ("D", "C"), ("C", "B")):
        for lr in (SENT, SENT + 1):
            for seed in (0x10000000, 0x2468ACE0):
                for clobber in (4, 13):
                    r, seeds, v = run_resume_direct(inp, s1, s2, lr, seed, clobber, 0x55AA55AA)
                    direct["%s%s lr=%s seed=%s clobber=%d" % (s1, s2, hex(lr), hex(seed), clobber)] = {
                        "stop": r.stop, "thumb": bool(r.uc.reg_read(UC_ARM_REG_CPSR) & 0x20), "r0": hex(v[0]),
                        "r4_r12_sp_lr_preserved": all(v[i] == seeds[REGS[i]] for i in range(4, 13))
                        and r.uc.reg_read(UC_ARM_REG_SP) == STACK_TOP and r.uc.reg_read(UC_ARM_REG_LR) == lr,
                        "r1_r3": [hex(x) for x in v[1:4]],
                        "max_stack": hex(STACK_TOP - r.minsp), "events": r.events,
                        "final_phase_record": bytes(r.uc.mem_read(0x64504130, 12)).hex()}
    out["resume_direct"] = direct
    dinv = {}
    for k, v in direct.items():
        g = k.split(" ")[0]
        evs = []
        for e_ in v["events"]:
            if "entry" in e_:                 # r3-r12 at the boundary carry caller-seeded values
                e_ = dict(e_["entry"]); e_["r"] = e_["r"][:3]; e_.pop("sp", None)
            evs.append(e_)
        dinv.setdefault(g, set()).add(json.dumps([evs, v["r0"], v["r1_r3"], v["final_phase_record"]]))
    out["resume_direct_invariance"] = {g: len(x) for g, x in dinv.items()}
    # 5. raw header entry +0x00 and the stub at +0x30
    out["raw_entry"] = [run_stub(inp, s, lr, seed) for s in (IMG, IMG + 0x30)
                        for lr in (SENT, SENT + 1) for seed in (0x10000000, 0x2468ACE0)]
    print(json.dumps(out, indent=1, sort_keys=True))

if __name__ == "__main__":
    main()
```
