# E1963 - IRQ delivery from the GIC through liro.ko into av-cam

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or network access. This record completes the S1A ABI item `irq-delivery` (CamPig `0xF3000000` IRQ 36, `0xF3120000` IRQ 35, SIO 201+ch). [E1906](1906-avcam-liro-task-sync-and-irq-delivery-abi.md) decompiled the liro.ko services and the av-cam handler entries and replayed them separately against stubbed kernel calls. It left the kernel-side enable state, the GIC identity, the dispatch tables and the SIO callback source open. This record runs the original kernel, liro.ko and av-cam instructions in one address space, from the GIC acknowledge decode to the av-cam delegate or callback and back to the kernel caller. It also replays the registration, enable, dispatch-table and unregistration paths.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` (ELF32 ARM REL) | - | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `nflasha3/vmlinux.bin` (raw ARM kernel, VA `0x60108000`) | 4,085,888 | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |

Tools: Python 3.14, Unicorn 2.1.4, capstone through `tools.research.bl_disasm`, and `tools.research.decode_kernel_kallsyms` for kernel symbol addresses (24,600 symbols). The replay script at the end hashes all three inputs and executes only original instructions. Every fixture is named in section 7. The kernel banner in the image reads `Linux version 3.0.27_nl-rt106+ ... #1 SMP PREEMPT RT Mon May 27 14:09:40 JST 2019`. Flag names below are the Linux 3.0 names for the numeric values the code tests. The values themselves come from the instructions.

## 1. Line identity: Linux IRQ number = GIC INTID

- **GIC bases.** `cxd900x0_init_irq` (`0x60495730`) calls `gic_init(0, 29, 0xf8001000, 0xf8000100)` (argument setup `0x6049573c..0x60495748`, call `0x6049574c`). `gic_init` (`0x6049528c`) stores the CPU-interface base in `gic_cpu_base_addr` (`0x604c9328`) at `0x604952bc`. At `0x604952d4` it stores `irq_offset = (29 - 1) & ~0x1f = 0` in `gic_data[0]`. A whole-kernel scan for ARM B/BL encodings finds `0x6049574c` as the only branch to `gic_init`. `init_IRQ` (`0x604912e0`) calls field +0x30 of the current machine descriptor. In the descriptor at `0x604b05f4` (machine number `0xda9`, name `ARM-CXD900X0`) that field, the word at `0x604b0624`, holds `cxd900x0_init_irq`. `gic_cxd900x0_init` (`0x604958e8`) clears and then sets the control words at `0xf8000100` and `0xf8001000`.
- **Acknowledge decode.** The IRQ entry code reads `IAR = [gic_cpu_base_addr + 0xc]` and computes `INTID = IAR & ~0x1c00`. The svc-mode copy is at `0x6010da10..0x6010da7c` and the usr-mode copy at `0x6010dc90..`. A scan for the `bic rX, rY, #0x1c00` encoding finds these two triplets only (`0x6010da20/40/5c`, `0x6010dca0/c0/dc`). By the condition codes at `0x6010da24..0x6010da3c`, INTIDs 30..1020 go to `asm_do_IRQ(INTID, regs)` (`0x60108160`) and the entry code writes no EOI for them. INTID 0..15 goes to `do_IPI` and INTID 29 to `do_local_timer`, each after an EOI write to `gic_cpu_base_addr + 0x10` (`0x6010da48`, `0x6010da6c`). `asm_do_IRQ` calls `handle_IRQ` (`0x6010e914`), `__handle_irq` (`0x6010e840`) and then `generic_handle_irq(irq)` (`0x601730d8`). That function calls `desc->handle_irq` (+0x2c) with `desc = 0x604be400 + 0xa0 * irq` for `irq <= 255` (`irq_to_desc`, `0x601730b0`).
- **Consequence.** The IRQ numbers in the av-cam table are GIC INTIDs. The `0xf8000110` word that liro's `isr_wrapper` writes is `gic_cpu_base_addr + 0x10`. This is the register that the kernel's own `gic_eoi_irq` (`0x6011b018`) writes at `0x6011b068` with `irq - irq_offset`, which equals `irq` here. `ena_int`/`dis_int` write `0xf8001100`/`0xf8001180 + 4*(n>>5)`, which are the set-enable and clear-enable banks of the distributor that `gic_init` received. Sony's `irq_select_affinity` (`0x6011feb0`) also hard-codes the distributor: it reads the target byte at `0xf8001800 + irq` (`0x6011fee0`).

Replay (section 7, scenario 1): IAR 35, `0x824` and 201 stop at `asm_do_IRQ` with r0 = 35, 36 and 201 and no write. IAR 29 reaches `do_local_timer` and IAR 5 reaches `do_IPI`, each after one write of the IAR to `0xf8000110`. IAR 1023 falls through with no call and no write. The mapping between these virtual addresses and physical GIC registers is not established (see Assumptions).

## 2. Boot state of the lines

Scenario 2 runs `early_irq_init` (`0x60499934`) and `cxd900x0_init_irq` on the image's static `irq_desc` array. Afterwards IRQ 35 has chip `0x604d8a80` (`gic_chip`: ack `0x6011ada0`, mask `0x6011ae18`, unmask `0x6011ae6c`, eoi `0x6011b018`, set_affinity `0x6011b150`). Its flow handler is `handle_fasteoi_irq` (`0x60175cd4`), with irq_data state `0x10000` (IRQD_IRQ_DISABLED), status 0, depth 1 and no action. In this replay `gic_dist_init` (`0x604951c8`) writes the distributor control word only, 0 then 1. `gic_cpu_init` (`0x603c061c`) writes `0xffff0000` to `0xf8001180`, `0xffff` to `0xf8001100`, `0xa0a0a0a0` to `0xf8001400..0xf800141c`, `0xf0` to `0xf8000104` and 1 to `0xf8000100`. `cxd900x0_init_irq` writes no SPI target, priority or enable word. The stubbed kernel functions reached were `__alloc_percpu` and `printk`.

## 3. Registration: `def_inh` to `subsys_request_irq`

Scenario 3 runs the av-cam loop `0x635dcbec..0x635dcc04`. Each call reaches liro `def_inh` (`.text+0x1344`) through the service table and then `os_request_irq` (`.text+0x1004`). From there the call enters the real kernel `subsys_request_irq` (`0x60124184`) and `request_threaded_irq` (`0x60174b44`), which calls `__setup_irq` (`0x6017477c`). All 94 records reach the same end state:

| Field | Value | Instruction |
| --- | --- | --- |
| GIC target byte `0xf8001800 + irq` | `1 << record.cpu` (word read-modify-write) | `gic_set_affinity` store `0x6011b1d4`, reached from `irq_set_affinity` (`0x6012421c`) |
| desc affinity (+0x24) | `1 << record.cpu` | `__irq_set_affinity_locked`, then `irq_select_affinity` reads the target byte back |
| status (+0x34) | `0x1000` (IRQ_NOAUTOEN) only | `set_irq_flags(irq, 7)` at `0x60124228`: `irq_modify_status(clr 0xc00, set 0x1000)` |
| flow handler (+0x2c) | `handle_simple_irq` (`0x60175634`) | `__irq_set_handler` at `0x60124240` |
| irq_data state (+0x0c) | `0x1000` (IRQD_AFFINITY_SET) only, so not disabled | `irq_state_clr_disabled` at `0x6012425c` |
| depth (+0x3c) | 1 | `subsys_request_irq` stores 0 at `0x60124260`. `__setup_irq` then stores 1 at `0x601749a4` because status bit `0x1000` is set, and the `irq_startup` call at `0x601749b4` is skipped. |
| action | `{handler = isr_wrapper, flags = 0x10020, dev_id = record handler, next = 0, irq, thread_fn = 0}` | `request_threaded_irq` |
| liro action (`.bss+0x140 + 4*irq`) | `{irq, isr_wrapper, handler, cpu byte}` | `def_inh` (E1906) |

`__setup_irq` skips forced threading at `0x601747e0` because `flags & 0x12400` is nonzero. The flags value `0x10020` carries `0x10000`, IRQF_NO_THREAD in Linux 3.0. On this PREEMPT_RT kernel the av-cam handlers therefore run in hard-IRQ context and not in an IRQ thread. All eight `gic_chip` methods were hooked; during the 94 registrations `set_affinity` was the only one called. `irq_startup` was not reached, and the GIC writes were 94 target-word stores and nothing else. **The request path writes no GIC enable bit.** av-cam's `ena_int` sets the line's bit in `0xf8001100 + 4*(n>>5)`. The enable state before the first `ena_int` depends on the GIC reset value and earlier boot stages, which this record does not cover (`cxd900x0_init_irq` writes no SPI enable word). The stubbed kernel functions reached during registration were `kmem_cache_alloc` (a zeroed 0x40-byte buffer), `kmalloc_add_trace`, `register_irq_proc` and `register_handler_proc`.

**Record CPU offline** (scenario 10, online mask `0xb`). `os_request_irq` passes CPU 0 to the kernel, so the target byte for IRQ 35 becomes 1. The liro action keeps the record's CPU byte 2. A delivery on CPU 0 then reaches `isr_wrapper`, which returns IRQ_NONE without calling the handler and without an EOI write. `note_interrupt` (`0x60175114`) counts one unhandled interrupt (desc +0x4c = 1, stored at `0x6017518c`).

## 4. Enable, disable and unregistration

- `ena_int(n)` / `dis_int(n)` (liro `.text+0x14b8` / `+0x14f0`, service +0x160 / +0x15c) write `1 << (n & 31)` to `0xf8001100` / `0xf8001180 + 4*(n>>5)` (E1906).
- **CamPig init** `0x6375a9e8` (scenario 4) writes `0xffffffff` to the mask word of all 16 dispatch entries (`0x6375a9f8`). For each row of the 6-row table at `0x63e00808` it calls `0x63d4dfae(id, 1)` (`0x639afad8`) for the row's two port IDs. Each call read-modify-writes a 4-bit field at `[port + 8]` and copies the readback to `0x643681a4`, so `0xf3002008` and `0xf3102008` each end at `0x111111`. The function ends with `ena_int(35)`, `ena_int(36)` and `ena_int(37)` (`0x6375aa22`, `0x6375aa28`, tail call `0x6375aa32`), which write `0x8`, `0x10` and `0x20` to `0xf8001104`.
- **Unregistration** (scenario 9) runs the suspend loop `0x635dccaa..0x635dccc0`, which makes 94 `def_inh(irq, NULL)` calls. Each one reaches the real `subsys_free_irq` (`0x60124148`). That function calls `free_irq`, then `set_irq_flags(irq, 3)` and then `__irq_set_handler(irq, handle_level_irq)`. Each free calls `gic_mask_irq` once, which writes the line's bit to `0xf8001180 + 4*(n>>5)`, so free_irq disables the line in the GIC. After the loop each line has liro slot 0, no kernel action, flow handler `handle_level_irq` (`0x60175bd8`), status 0 and irq_data state `0x31000`. A later IRQ 35 goes through `handle_level_irq`. It calls `gic_mask_irq`, which writes `0x8` to `0xf8001184`, and then `gic_ack_irq`, which writes `0x8` to `0xf8001184` again and 35 to `0xf8000110`. `isr_wrapper` is not reached. The stubbed calls were `kfree` and `unregister_handler_proc`.

## 5. Delivery path and its memory effects

`generic_handle_irq(irq)` calls `handle_simple_irq` (`0x60175634`). That handler takes the desc lock (+0x50). If IRQD_IRQ_INPROGRESS (`0x40000`) is set it returns unless `irq_check_poll` (`0x6017560c`) succeeds. It then clears istate bits `0xc0`, increments the per-CPU `kstat_irqs` word of the desc and the per-CPU sum at `0x604b9138`, and calls `handle_irq_event` (`0x6017384c`) only if an action exists and IRQD_IRQ_DISABLED (`0x10000`) is clear. `handle_irq_event` clears istate `0x200`, sets IRQD_IRQ_INPROGRESS, drops the lock and calls `handle_irq_event_percpu` (`0x60173710`). That function calls `action->handler(irq, dev_id)` at `0x6017373c`, which is `isr_wrapper(irq, handler)`. At `0x60173744` it checks that CPSR.I is still set; if not, it warns once and executes `cpsid i`. It then calls `note_interrupt` at `0x60173820`, because the word it tests at `0x604c9394` is 0 in the image. No irq_chip method is called on this path: no ack, mask, unmask or eoi. The delivery runs reached no stub, so every instruction from `generic_handle_irq` to the fixture delegate or callback and back was original code.

`isr_wrapper` (liro `.text+0x12e0`) reads the liro action without a lock. It returns IRQ_NONE when the slot is empty or when `os_this_cpu()` differs from the action's CPU byte. Otherwise it sets the per-CPU flag `.data+0x100 + 32*cpu + 8`, calls `handler(irq)` with BLX (Thumb), clears the flag, writes `irq` to `0xf8000110` (`.text+0x1328`), issues DSB and returns IRQ_HANDLED (1). The handler receives r0 = irq and an r1 that it does not use.

Receipt for IRQ 35 on CPU 2 with `[0xf3120048] = 3`, `[0xf312004c] = 0x10`, low delegates 0 (mask `0x10000001`), 1 (`0x10000003`) and 2 (`0x20000001`), and high delegates 4 (`0x20000010`, index 14) and 3 (`0x10000010`, index 15). The order of events:

1. `isr_wrapper(35, 0x6375b08d)`, then reads of `0xf3120048` (`0x63cc3202`) and `0xf312004c` (`0x63cc3206`).
2. Write `0x10` to `0xf312004c` (`0x6375a9de`), then `0x6375ad30(0x10000010)`: `Vspin_lock(0x13)`, `Vspin_unlock(0x13)`, delegate 3.
3. Write 3 to `0xf3120048` (`0x6375a9d2`), then `0x6375ab70(0x10000003)`: `Vspin_lock(0x13)`, `Vspin_unlock(0x13)`, delegate 0, delegate 1.
4. EOI: 35 to `0xf8000110`.

Every delegate entry saw CPSR.I set. `generic_handle_irq` returned 0 to the caller. r4-r11 and SP were preserved for two register seeds, and the deepest stack use was `0x230` bytes below the caller's SP. Every write outside the stack fell in one of these places:

| Region | Writes |
| --- | --- |
| CamPig | the two acknowledges above |
| GIC | the EOI |
| `irq_desc[35]` (`0x604bf9e0`) | lock words +0x50/+0x54 (taken and released twice), istate +0x38 cleared, irq_data state +0x0c set to `0x41000` during the handler and back to `0x1000`, irq_count +0x44 incremented by `note_interrupt` (`0x60175274`) |
| kernel per-CPU | `kstat_irqs` (the `__alloc_percpu` fixture) and `0x604b9138`, each +1 |
| liro `.data+0x148` | per-CPU flag of CPU 2: 1, then 0 |
| liro `.bss+0x1ac4` | lock word of spin lock `0x13` (`.bss+0x1a7c + 4*(id-1)`): `0x80000000`, then the saved CPSR with bit 31 set (`0xa0000193` in this run), then 0, twice |

Other delivery receipts:

- **Wrong CPU.** IRQ 35 on CPU 1 returns IRQ_NONE. There is no handler call, no acknowledge and no EOI write. `note_interrupt` stores the static jiffies word in desc +0x48 and sets +0x4c to 1.
- **Both statuses 0.** Two reads, no acknowledge, no dispatch, and the EOI is still written.
- **IRQ 39** (in the GIC range, not requested by liro). The boot flow handler `handle_fasteoi_irq` runs: `gic_mask_irq` writes `0x80` to `0xf8001184` and `gic_eoi_irq` writes 39 to `0xf8000110`. `isr_wrapper` is not called.

## 6. av-cam handlers, dispatch table and SIO

### CamPig handlers

| IRQ | Handler | Unit | Tag | Order |
| --- | --- | --- | --- | --- |
| 35 | `0x6375b08c` | `0xF3120000` | `0x10000000` | `S = [+0x48]`, `T = [+0x4c]`; if T: write T to +0x4c (`0x6375a9dc`), `0x6375ad30(T \| tag)`; if S: write S to +0x48 (`0x6375a9d0`), tail call `0x6375ab70(S \| tag)` |
| 36 | `0x63cc3850` | `0xF3000000` | `0x20000000` | same reads and acknowledges (`0x63cc327a`, `0x63cc3272`); before the S dispatch it calls `0x6375af1c(0xF3000000, 0, S)` |
| 37 | `0x6375b0c8` | `0xF3100000` | `0x40000000` | as IRQ 36, with `0x6375af1c(0xF3100000, 1, S)` |

`0x6375af1c(base, path, S)` writes `S >> 24` to `base + 0x10` (`0x63cc3240`). If S bit 25 is set it calls `0x6375adc8([0x641dcd94 + 8*path], path)`, and if bit 27 is set `0x6375adc8([0x641dcd94 + 8*path + 4], path)`. It then writes `S >> 24` to `base + 0x14` (`0x63cc325a`). `0x6375adc8(word, path)` walks the 6-row table at `0x63e00808`, which holds `{mask 0x1000 << k, id k, id 6 + k}`. For each row whose mask intersects `word`, it calls `0x63d4dfbc(id[path], 1)`, which reaches `0x639afb4c`. That function writes `1 << (4 * nibble)` to the register named by the port record (`0x63e2374c + 12*id`: ids 0..5 are `0xF3002000` with nibbles 0..5, ids 6..11 are `0xF3102000` with nibbles 0..5). It then copies the readback to `0x643681a4`. The GOT literal and PIC scans find three code references to the per-path words (GOT entry `0x645a27e8`). Two are stores in registration functions reached through the data words `0x644f9b74` and `0x644f9b44`: `0x6375ae88` (literal `0x6375af18`) writes word +0 with mask bit 25, and `0x6375adf4` (literal `0x6375ae84`) writes word +4 with mask bit 27. The third is the read in `0x6375af1c` (literal `0x6375af70`). Replays: with per-path words 0, IRQ 36 with `S = 0x0a000001` writes `0xa` to `0xf3000010` and `0xf3000014` and makes no port write. With path-0 words `0x3000`/`0x20000` it writes 1, `0x10` and `0x100000` to `0xf3002000`. IRQ 37 with `S = 0x02000001`, `T = 4` and path-1 word `0x1000` writes T, S, `0x2` to `0xf3100010`, 1 to `0xf3102000` and `0x2` to `0xf3100014`, then EOI 37.

### Dispatch table

One table of 16 entries of 24 bytes sits at `0x641dcc10`. Each entry is `{u32 mask, 20-byte delegate}`. The delegate is `{pmf A (ptr, adj), pmf B (ptr, adj), word C}`: `0x63cc31b8` calls pmf A, and the emptiness and equality tests read pmf B and word C. E0568 calls the three parts wrapper, target and context. The S statuses (+0x48) use the low partition, indices `0 .. count-1`, with `count` at `0x641dcd90` (image value 0). The T statuses (+0x4c) use the high partition, indices `start .. 15`, with `start` at `0x6452b5e0` (image value 16). The table is full when `count == start`.

- **Dispatch.** `0x6375ab70(tagged)` handles the low partition and `0x6375ad30(tagged)` the high one. Each constructs 16 empty stack slots (`0x63cc31da`), takes `Vspin_lock(0x13)` (wrapper `0x635dcfa4`, descriptor +0x188 = service +0x164), and copies every entry with `(tagged & mask) == mask` into the stack array in index order. It then calls `Vspin_unlock(0x13)` (wrapper `0x635dcfc0`, service +0x16c) and invokes the copies in order through `0x63cc31d6`. Delegates therefore run without the lock and see a snapshot. A table change made by a delegate takes effect at the next interrupt.
- **Invocation** `0x63cc31b8(d)` follows the ARM C++ ABI member-function-pointer convention: `this = d + (adj >> 1)`, `fn = [d]` when adj bit 0 is clear, otherwise `fn = [[this] + [d]]`, followed by `blx fn`. Scenario 11 replayed both forms. In dispatch, `d` is the stack copy, not the registered delegate.
- **Add and remove primitives** (no lock inside; their callers hold `Vspin_lock(0x13)`). `0x6375aa44(mask, d)` appends at `count`. `0x6375ac04(mask, d)` prepends at `start - 1`. Both return 0 for an empty delegate (`[d+8] == 0` and `[d+12]` bit 0 clear, `0x63cc315e`), for an existing entry with the same mask and an equal delegate (`0x63cc3176`), and for a full table. In the full case they first call the log function `0x6393ff0c(fmt, mask, [d+8])`. Otherwise they copy the entry and return 1. `0x6375aae8(mask, d)` removes the first equal low entry with `memmove(&e[i], &e[i+1], 24*(count-i))` and decrements `count`. `0x6375acac(mask, d)` removes the first equal high entry and increments `start`; when the entry index `i` is above `start` it first calls `memmove(&e[i], &e[i-1], 24*(i-start))`. Both return the number of other entries with the same mask that remain. The caller wrappers branch on it (for example `0x63cc353e`, `0x63cc37e8`) and clear the event's enable bit when it is 0.
- **High-partition removal at `i >= start + 2`.** For `i = start + 1` the move is the correct one-slot shift; scenario 7 replays this. For `i = start + 2` the original instructions move two entries upward from `e[i-1]` instead of moving `e[start]`. Scenario 7 shows this with start 13 and `i = 15`. Afterwards `e[14]` and `e[15]` both hold delegate 1, and delegate 2 at `e[13]` falls outside the partition. The 24 bytes past `e[15]` are overwritten: `0x641dcd90` (count) becomes `0x10000010`, and the per-path words from `0x641dcd94` change. Whether three or more high entries ever coexist at run time is not established. Only two call sites reach `0x6375ac04`.
- **Writers.** Code references to the table globals, found by GOT literal scan (GOT entries `0x645a2f84`, `0x645a538c`, `0x645a3648`) and by a PIC `ldr`+`add pc` scan (no direct hits): table base, `0x6375a9e8` (masks), `0x6375aa44`, `0x6375aae8`, `0x6375ab70`, `0x6375ac04`, `0x6375acac`, `0x6375ad30` and the static constructor `0x6375b114`. That constructor is entry 223 of the 632-entry constructor array at `0x63dca700` (E1880), and it clears the 16 delegates. `count` is used by `0x6375aa44`, `0x6375aae8`, `0x6375ab70` and `0x6375ac04`; `start` by `0x6375aa44`, `0x6375ac04`, `0x6375acac` and `0x6375ad30`. A whole-image scan of BL, BLX, B.W and B<c>.W encodings, data words and PIC `ldr`+`add pc` pairs finds these callers: `0x6375aa44` from `0x6375ae18`, `0x6375aeac` and 6 sites in `0x63cc32e2..0x63cc34ec`; `0x6375aae8` from 8 sites in `0x63cc3538..0x63cc36f2`; `0x6375ac04` from `0x63cc373c` and `0x63cc3796`; `0x6375acac` from `0x63cc37e4` and `0x63cc3824`. By the same scan, the dispatchers are reached only from the three CamPig handlers: `0x6375ab70` by B.W at `0x6375b0bc`, `0x6375b108` and `0x63cc389a`; `0x6375ad30` by BL at `0x6375b0a8`, `0x6375b0e8` and `0x63cc3876`; `0x6375af1c` at `0x6375b0fc` and `0x63cc388e`. All 20 call sites sit in functions that call `Vspin_lock(0x13)` before the primitive: the 18 wrappers in `0x63cc32c4..0x63cc384c`, plus `0x6375adf4` and `0x6375ae88`. After a successful add, the wrappers program unit registers. For example, `0x63cc377a` adds `event | 0x10000000` to the high partition, writes `event` to `0xF312004C` and ORs it into `[base + 0x54]`, where `base = [obj + 0x10]` (`0x63cbe090`). The per-event register programming of these wrappers is outside this item.

### SIO 201..205

Records 201..205 hold the 6-byte stubs `0x63d7a50e + 6*ch`, each `movs r0, #ch` then `b.w 0x63a5c134`, with CPUs 0, 0, 0, 1, 1. `0x63a5c134(ch)` calls the classifier `0x63a5b81c(ch)`, which reads `W = [0xF2405000 + 0x200*ch]`. If W bit 25 is set, the result is -1 (class 1). Otherwise, if bit 29 is set, the classifier reads `[+4]` and returns 1 or -2, which both give class 2. Otherwise the class is 0. For class 1, `0x63a5b9e0` sets W bit 30, and for class 2, `0x63a5b7d4` clears W bit 29. Then `0x63a5b9b8` sets W bit 31. Each of these three helpers re-reads W and stores it to `0x6439f1e0`. Finally, if slot `ch` of `0x6439f1e4` is nonzero, the ISR calls it with `blx`, r0 = class. Replays: channel 0 with W `0x02000000` gives W `0x42000000` then `0xc2000000` and callback(1). Channel 1 with `0x20000000` gives `0x0`, then `0x80000000` and callback(2). Channel 2 with `[+4] = 0x80000000` also gives callback(2). Channel 3 with W 0 gives callback(0). Channel 4 with an empty slot makes no call, and each run ends with the EOI of its IRQ. All slots are zero in the image. A PIC scan for addresses `0x6439f1e4..0x6439f1f7` finds three sites, plus no data word and no GOT entry. One is the ISR's read (PIC pair `0x63a5c162`/`0x63a5c164`, `ldr.w` at `0x63a5c166`). The other two are the writers found by the scan, `0x63a5c258` in `0x63a5c1d0(ch, cfg, cb)` and `0x63a5c30a` in `0x63a5c284(ch, cfg, cb, b)`, the SIO channel start functions. They return -9 for `ch > 4`.

Cross-check with E1880: the 94 IRQs of the indexed table are a subset of the 95 `liro-N` lines on the camera. The extra live line is 150, which the indexed build `90d515cf...` does not register. For every line in E1880's rate table, the CPU affinity matches the record's CPU field.

## 7. Replay

The script below loads the three inputs at their link addresses: kernel at `0x60108000`, av-cam at `0x635c6000`, and liro.ko sections from `0x5f000000` so that its BL relocations reach the kernel. It applies all liro relocations, binding `subsys_request_irq`, `subsys_free_irq`, `snprintf` and `cpu_online_mask` to the kernel and every other import to a recording `bx lr` stub (`__kmalloc` returns 0xAA-poisoned memory). It copies the relocated 0x344-byte `.init.data` to `0x635c60d8` as the loader does (E0765).

Fixtures: thread_info (+0x0c task, +0x14 cpu), `cpu_possible` bits `0xf`, `cpu_online` bits `0xf` (or `0xb`), `GICD_TYPER = 7`, RAM pages for the GIC, CamPig (`0xF300xxxx`, `0xF310xxxx`, `0xF312xxxx`) and SIO (`0xF2405xxx`) registers with the values listed per scenario, and the allocator returns (`__alloc_percpu`, `kmem_cache_alloc` zeroed, `__kmalloc` poisoned). Further fixtures: Thumb `bx lr` entry points for delegates and SIO callbacks, two per-path words, SIO callback slots, and one recorded-and-skipped call to the log function `0x6393ff0c` in scenario 8. Recorded-and-returned kernel stubs: `printk`, `kmalloc_add_trace`, `kfree`, `register_irq_proc`, `register_handler_proc` and `unregister_handler_proc`. A hit on `preempt_schedule`, `schedule`, `__bug_noarg`, `warn_slowpath_*`, `schedule_work`, `wake_up_process`, `kthread_create_on_node` or `__report_bad_irq` stops the run as fatal. None was hit. Every run starts in SVC mode with IRQs masked (CPSR `0x193`).

| Scenario | Checks |
| ---: | --- |
| 1 | IAR decode for 35, `0x824`, 201, 29, 5, 1023 |
| 2 | boot IRQ state and GIC bases |
| 3 | 94 registrations through av-cam, liro and kernel: target bytes, desc fields, chip calls |
| 4 | CamPig init masks and `ena_int(35/36/37)` |
| 5 | add primitives, duplicates and empty delegate |
| 6 | delivery: IRQ 35 (both, two seeds, wrong CPU, zero statuses), 36, 36 with ports, 37, 39, SIO channels 0..4 |
| 7 | low removal; high removal at `start+2` and at `start+1` |
| 8 | full table |
| 9 | 94 unregistrations, then IRQ 35 |
| 10 | offline record CPU |
| 11 | delegate invocation forms |

All 46 checks pass. Two complete runs produced byte-identical receipts with SHA-256 `d2131cbf56e3fcfc68d9b941ebf0b082fdaf01e00c9c321a333ada6191c0a638`.

## 8. Contract

- **Inputs.** The av-cam table at `0x64504188` (94 records `{irq, 0, handler | 1, cpu}`) and the service-table slots +0x158 (`def_inh`), +0x15c (`dis_int`), +0x160 (`ena_int`), +0x164 (`Vspin_lock`) and +0x16c (`Vspin_unlock`). The CamPig status registers +0x48/+0x4c of `0xF3120000`, `0xF3000000` and `0xF3100000`, the SIO channel words `0xF2405000 + 0x200*ch` (+0 and +4), the dispatch-table entries, `count`, `start`, the per-path words and the SIO callback slots.
- **Registration.** `def_inh(irq, &rec+4)` routes the line to `1 << cpu` (or CPU 0 if that CPU is offline) and installs `handle_simple_irq` with a non-threaded `isr_wrapper` action. It writes no GIC enable bit. `ena_int` sets the line's enable bit and `dis_int` clears it. `def_inh(irq, NULL)` frees the action, masks the line and restores `handle_level_irq`.
- **Delivery.** For an enabled line whose INTID is acknowledged on the record's CPU, the kernel calls `isr_wrapper(irq, handler)` from hard-IRQ context with IRQs masked. The handler runs in Thumb with r0 = irq. Then exactly one EOI write of `irq` to `0xf8000110` follows, and IRQ_HANDLED is returned. On any other CPU or with an empty liro slot, no handler runs and no EOI is written. Both outcomes return 0 from `generic_handle_irq`.
- **CamPig.** The handler reads S, then T. It acknowledges and dispatches T first, through the high partition, and then S, through the low partition and, for 36/37, the `0x6375af1c` port step. The tags are `0x10000000`, `0x20000000` and `0x40000000`. A delegate runs iff `(status | tag) & mask == mask`, in table order, after `Vspin_unlock(0x13)`. At most 16 delegates run per call.
- **SIO.** The class (0, 1 or 2) is computed from W bits 25/29. W bits 30/29/31 are updated as above, the readback goes to `0x6439f1e0`, and the callback in slot `ch` is called with r0 = class.
- **Stop boundaries of this record.** The delegate bodies, the SIO callbacks, the registration wrappers' unit-register programming, `note_interrupt` policy beyond the single receipts above, and `handle_IRQ`'s `irq_enter`/`irq_exit` and `sched_clock` trace step. Replay starts at `generic_handle_irq`, and `handle_IRQ` was read statically.

## Assumptions

- The boot order is `early_irq_init`, then `init_IRQ` (machine `init_irq`), then module load and `def_inh`. The replay runs them in that order; the camera's order is not observed.
- `GICD_TYPER = 7` (256 lines) is a fixture. It only decides which descs `gic_dist_init` gives the GIC chip. Every av-cam line is below 217, and E1880 lists Linux line 255.
- `__per_cpu_offset` is all zero in the image and stays so. The `__alloc_percpu` fixture stands in for the per-CPU allocator.
- The kernel and module virtual addresses for the GIC and CamPig pages (`0xf8000000`, `0xf3000000`, ...) are used as the code uses them. Their physical mapping is not established.

## Failures during the work

- The first full run reported two failures. The return-value check compared a hex-string receipt with an integer, and the region check for non-stack writes did not list the `__alloc_percpu` fixture page that holds `kstat_irqs`. Both checks were corrected. The executed code and the receipts were unchanged.

## Not established

- Physical GIC behavior. That an un-EOId interrupt stays active in the CPU interface is the GIC architecture's rule, not observed here. The SPI enable, priority and configuration state before av-cam's first `ena_int` is also open, because `cxd900x0_init_irq` writes none of them.
- Whether the high-partition removal at `start + 2` or deeper ever happens at run time.
- The meaning of the CamPig status bits, of the port nibbles at `0xF3002000`/`0xF3102000`, and of the SIO W bits 25/29/30/31 and `[+4]` bit 31.
- The delegate registrations made at run time (E0568 observed three in QEMU) and the SIO callbacks installed by `0x63a5c1d0`/`0x63a5c284`.
- The handler bodies of the other 86 records.
- The `note_interrupt` disable policy after repeated IRQ_NONE returns, which was not replayed.

## Next boundary

The CamPig registration wrappers `0x63cc32c4..0x63cc384c` and `0x6375adf4`/`0x6375ae88` with their unit-register programming. The delegates that E0568 observed (`0x63cc3b11`, `0x63cbb43d`). The SIO channel start functions `0x63a5c1d0`/`0x63a5c284` and their callers.

## Reproduction

Set `image`, `module` and `kernel` to the three extracted inputs. The listings come from:

```sh
python -m tools.research.bl_disasm dis 0x6375b08c 0x38 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63cc3850 0x50 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x6375b0c8 0x48 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x6375a9e8 0x4c --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x6375aa44 0x12c --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x6375ab70 0x88 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x6375ac04 0x128 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x6375adc8 0x28 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x6375af1c 0x4e --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63cc31b8 0x30 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x639afb4c 0x2c --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63a5c134 0x40 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63a5b81c 0x3a --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x6375b114 0x40 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x60495730 0x2c --arm --base 0x60108000 --file "$kernel"
python -m tools.research.bl_disasm dis 0x6049528c 0x5c --arm --base 0x60108000 --file "$kernel"
python -m tools.research.bl_disasm dis 0x6010da10 0x70 --arm --base 0x60108000 --file "$kernel"
python -m tools.research.bl_disasm dis 0x60124184 0x114 --arm --base 0x60108000 --file "$kernel"
python -m tools.research.bl_disasm dis 0x6017477c 0x3a8 --arm --base 0x60108000 --file "$kernel"
python -m tools.research.bl_disasm dis 0x60175634 0xb0 --arm --base 0x60108000 --file "$kernel"
python -m tools.research.bl_disasm dis 0x60173710 0x128 --arm --base 0x60108000 --file "$kernel"
python -m tools.research.decode_kernel_kallsyms --input "$kernel" --sha256 12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707 --output kallsyms.json
```

```sh
python -I irq_replay.py "$image" "$module" "$kernel" > irq-1.json
python -I irq_replay.py "$image" "$module" "$kernel" > irq-2.json
cmp irq-1.json irq-2.json
```

### irq_replay.py

```python
"""E1963 replay: IRQ delivery from the GIC through the packaged kernel and liro.ko into av-cam.

Usage: python -I irq_replay.py <av-cam.bin> <liro.ko> <vmlinux.bin>  > receipt.json
Executes original kernel (ARM), liro.ko (ARM) and av-cam (Thumb-2) instructions in one
address space. Fixtures are named where they are made: GIC/CamPig/SIO register pages
(RAM with chosen values), thread_info, CPU masks, allocator returns, the av-cam
service table copy (the loader's job, E0765), delegate and callback entry points.
"""
import hashlib, json, struct, sys
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
from unicorn.arm_const import *

SHA = {"img": "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
       "mod": "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7",
       "krn": "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"}
KB, KEND, AV = 0x60108000, 0x60800000, 0x635C6000
LIRO = {".text": 0x5F000000, ".init.text": 0x5F010000, ".exit.text": 0x5F018000, ".data": 0x5F020000,
        ".init.data": 0x5F028000, ".rodata": 0x5F030000, ".rodata.str1.1": 0x5F038000, ".bss": 0x5F040000}
STUB, TI, TASK, HEAP, SENT = 0x5F400000, 0x7E000000, 0x7E100000, 0x7C000000, 0x7B000000
RET, CB = SENT, SENT + 0x100     # ARM return sentinel; Thumb `bx lr` entry points for delegates/callbacks
GICC, GICD = 0xF8000100, 0xF8001000
DESC, DSZ = 0x604BE400, 0xA0     # irq_desc[256], stride 0xa0 (irq_to_desc 0x601730b0)
TABLE, COUNT, START, PATHW = 0x641DCC10, 0x641DCD90, 0x6452B5E0, 0x641DCD94
K = dict(printk=0x603C44B8, alloc_percpu=0x601963CC, kmem_cache_alloc=0x601B0C4C, kmalloc_add_trace=0x60178624,
         kfree=0x601B1664, register_irq_proc=0x60176D30, register_handler_proc=0x60176C3C,
         unregister_handler_proc=0x60176F14, preempt_schedule=0x603C4A8C, bug=0x60111E28,
         warn_fmt=0x60133EC8, warn_null=0x60133E5C, schedule_work=0x6014A4B8, wake_up_process=0x6012F8C0,
         kthread_create=0x6014F228, report_bad_irq=0x60174DEC, schedule=0x603C4E68,
         irq_startup=0x6017598C, set_trigger=0x60174678, snprintf=0x602631A4, subsys_request_irq=0x60124184,
         subsys_free_irq=0x60124148, early_irq_init=0x60499934, init_irq=0x60495730,
         generic_handle_irq=0x601730D8, asm_do_IRQ=0x60108160, do_IPI=0x601083D4, do_local_timer=0x6010830C,
         handle_simple_irq=0x60175634, handle_fasteoi_irq=0x60175CD4, handle_level_irq=0x60175BD8)
GIC_CHIP = {0x6011ADA0: "ack", 0x6011AE18: "mask", 0x6011AE6C: "unmask", 0x6011B018: "eoi",
            0x6011B150: "set_affinity", 0x6011AEC8: "retrigger", 0x6011AF28: "set_type", 0x6011AEF8: "set_wake"}
STUBBED = ("printk", "alloc_percpu", "kmem_cache_alloc", "kmalloc_add_trace", "kfree", "register_irq_proc",
           "register_handler_proc", "unregister_handler_proc")
FATAL = ("preempt_schedule", "bug", "warn_fmt", "warn_null", "schedule_work", "wake_up_process",
         "kthread_create", "report_bad_irq", "schedule")
MARK = ("irq_startup", "set_trigger", "handle_simple_irq", "handle_fasteoi_irq", "handle_level_irq")
LINK_REAL = {"subsys_request_irq", "subsys_free_irq", "snprintf"}   # liro imports bound to kernel code
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
CALLEE = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
          UC_ARM_REG_R10, UC_ARM_REG_R11)


def elf(mod):
    shoff, = struct.unpack_from("<I", mod, 0x20); es, n, sx = struct.unpack_from("<HHH", mod, 0x2E)
    secs = [struct.unpack_from("<10I", mod, shoff + i * es) for i in range(n)]
    cstr = lambda o: mod[o:mod.index(b"\0", o)].decode()
    names = [cstr(secs[sx][4] + s[0]) for s in secs]
    sym = [s for s in secs if s[1] == 2][0]; strs = secs[sym[6]][4]
    syms = [struct.unpack_from("<IIIBBH", mod, sym[4] + 16 * i) for i in range(sym[5] // 16)]
    return secs, names, syms, lambda i: cstr(strs + syms[i][0])


def region(a):
    for lo, hi, nm in ((0xF8000000, 0xF8003000, "gic"), (0xF2405000, 0xF2406000, "sio"), (0xF3000000, 0xF3200000, "campig"),
                       (DESC, DESC + 256 * DSZ, "irq_desc"), (KB, KEND, "kernel"), (LIRO[".bss"], LIRO[".bss"] + 0x8000, "liro.bss"),
                       (LIRO[".data"], LIRO[".data"] + 0x8000, "liro.data"), (AV, 0x64A00000, "av-cam"), (HEAP, HEAP + 0x40000, "heap")):
        if lo <= a < hi: return nm
    return "other"


class M:
    def __init__(s, img, mod, krn, online=0xF):
        s.uc = uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.mem_map(KB, KEND - KB); uc.mem_write(KB, krn)
        uc.mem_map(AV, ((len(img) + 0xFFF) & ~0xFFF) + 0x400000); uc.mem_write(AV, img)
        for a, n in ((STUB, 0x1000), (TI, 0x2000), (TASK, 0x1000), (HEAP, 0x40000), (SENT, 0x1000),
                     (0xF8000000, 0x3000), (0xF3000000, 0x3000), (0xF3100000, 0x3000),
                     (0xF3120000, 0x1000), (0xF2405000, 0x1000)):
            uc.mem_map(a, n)
        secs, names, syms, sname = elf(mod)
        s.sym, ext = {}, {}
        for i, nm in enumerate(names):
            if nm in LIRO:
                uc.mem_map(LIRO[nm], 0x8000 if nm != ".text" else 0x10000)
                if secs[i][1] != 8: uc.mem_write(LIRO[nm], mod[secs[i][4]:secs[i][4] + secs[i][5]])
        for k, y in enumerate(syms):
            if y[5] and y[5] < len(names) and names[y[5]] in LIRO and sname(k):
                s.sym.setdefault(sname(k), LIRO[names[y[5]]] + y[1])
        for i, sec in enumerate(secs):          # relocations: R_ARM_ABS32 (2), R_ARM_CALL/JUMP24 (28/29)
            if sec[1] != 9 or names[sec[7]] not in LIRO: continue
            base = LIRO[names[sec[7]]]
            for o in range(sec[4], sec[4] + sec[5], 8):
                off, info = struct.unpack_from("<II", mod, o); y = syms[info >> 8]; nm = sname(info >> 8)
                if y[5] == 0:
                    if nm in LINK_REAL: S = K[nm]
                    elif nm == "cpu_online_mask": S = 0x603C9CEC
                    else:
                        if nm not in ext:
                            ext[nm] = STUB + 8 * len(ext); uc.mem_write(ext[nm], struct.pack("<I", 0xE12FFF1E))
                        S = ext[nm]
                elif names[y[5]] in LIRO: S = LIRO[names[y[5]]] + y[1]
                else: continue
                P = base + off; w, = struct.unpack("<I", uc.mem_read(P, 4))
                if info & 0xFF == 2: w = (w + S) & 0xFFFFFFFF
                elif info & 0xFF in (28, 29):
                    imm = (w & 0xFFFFFF) - ((w & 0x800000) << 1)
                    w = (w & 0xFF000000) | (((S + (imm << 2) - P) >> 2) & 0xFFFFFF)
                else: raise ValueError(info & 0xFF)
                uc.mem_write(P, struct.pack("<I", w))
        s.stubname = {v: k for k, v in ext.items()}
        uc.mem_write(0x635C60D8, bytes(uc.mem_read(LIRO[".init.data"], 0x344)))   # loader stand-in (E0765)
        s.w32(TI + 0xC, TASK)                                      # thread_info: +0x0c task, +0x14 cpu
        s.w32(0x604C9354, 0xF); s.w32(0x604C934C, online)          # cpu_possible / cpu_online bits
        s.w32(GICD + 4, 7)                                         # GICD_TYPER: 256 lines
        uc.mem_write(RET, struct.pack("<I", 0xE12FFF1E))
        for k in range(16): uc.mem_write(CB + 0x10 * k, b"\x70\x47")   # Thumb bx lr
        s.ev, s.heap, s.track, s.wr, s.minsp = [], HEAP, False, [], 0
        s.kaddr = {K[n]: n for n in STUBBED + FATAL + MARK}
        for a in list(s.kaddr) + list(GIC_CHIP): uc.hook_add(UC_HOOK_CODE, s._k, begin=a, end=a)
        uc.hook_add(UC_HOOK_CODE, s._stub, begin=STUB, end=STUB + 0xFFF)
        uc.hook_add(UC_HOOK_CODE, s._cb, begin=CB, end=CB + 0xFF)
        for lo, hi in ((0xF8000000, 0xF8002FFF), (0xF3000000, 0xF3002FFF), (0xF3100000, 0xF3102FFF),
                       (0xF3120000, 0xF3120FFF), (0xF2405000, 0xF2405FFF)):
            uc.hook_add(UC_HOOK_MEM_WRITE, s._mw, begin=lo, end=hi)
            uc.hook_add(UC_HOOK_MEM_READ, s._mr, begin=lo, end=hi)
        uc.hook_add(UC_HOOK_MEM_WRITE, s._anyw)
        for svc, nm, n in ((0x164, "Vspin_lock", 1), (0x16C, "Vspin_unlock", 1), (0x158, "def_inh", 2),
                           (0x160, "ena_int", 1), (0x15C, "dis_int", 1)):
            a = s.r32(0x635C60D8 + svc); uc.hook_add(UC_HOOK_CODE, s._svc(nm, n), begin=a, end=a)
        a = s.sym["isr_wrapper"]; uc.hook_add(UC_HOOK_CODE, s._svc("isr_wrapper", 2), begin=a, end=a)

    r32 = lambda s, a: struct.unpack("<I", s.uc.mem_read(a, 4))[0]
    def w32(s, a, v): s.uc.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))
    def regs(s, n=4): return [s.uc.reg_read(r) for r in REGS[:n]]
    def pc(s): return s.uc.reg_read(UC_ARM_REG_PC)

    def _k(s, uc, a, sz, _):
        if a in GIC_CHIP: s.ev.append(["gic_chip", GIC_CHIP[a], (s.regs(1)[0] - DESC) // DSZ]); return
        n = s.kaddr[a]
        if n in MARK: s.ev.append([n] + ([s.regs(1)[0]] if n.startswith("handle") else [])); return
        r, rv = s.regs(), 0
        if n == "alloc_percpu": rv = s.alloc(r[0] * 4)            # one slot per CPU, zeroed
        elif n == "kmem_cache_alloc": rv = s.alloc(0x40)          # kzalloc (__GFP_ZERO): zeroed
        s.ev.append(["kernel_stub", n, r[0], r[1]])
        if n in FATAL: s.ev.append(["FATAL", n]); uc.emu_stop(); return
        uc.reg_write(UC_ARM_REG_R0, rv); uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def alloc(s, n, fill=0):
        p = s.heap; s.heap += (n + 0x3F) & ~0x3F; s.uc.mem_write(p, bytes([fill]) * n); return p

    def _stub(s, uc, a, sz, _):
        n = s.stubname.get(a); r = s.regs()
        if n == "__kmalloc": uc.reg_write(UC_ARM_REG_R0, s.alloc(r[0], 0xAA)); return   # poisoned
        s.ev.append(["liro_import", n, r[0], r[1]])
        if n in ("preempt_schedule", "__bug_noarg", "schedule"): s.ev.append(["FATAL", n]); uc.emu_stop(); return
        uc.reg_write(UC_ARM_REG_R0, 0)

    def _svc(s, nm, n):
        def h(uc, a, sz, _): s.ev.append([nm] + s.regs(n))
        return h

    def _cb(s, uc, a, sz, _):
        if (a - CB) % 0x10 == 0:                 # delegate: r0 = stack copy, ctx at +0x10; SIO: r0 = class
            r0 = s.regs(1)[0]; arg = s.r32(r0 + 0x10) if TI <= r0 < TI + 0x2000 else r0
            s.ev.append(["callback", (a - CB) // 0x10, hex(arg), "I" if uc.reg_read(UC_ARM_REG_CPSR) & 0x80 else "-"])

    def _mw(s, uc, acc, a, sz, v, _): s.ev.append(["W", hex(s.pc()), hex(a), hex(v & 0xFFFFFFFF)])
    def _mr(s, uc, acc, a, sz, v, _): s.ev.append(["R", hex(s.pc()), hex(a), hex(s.r32(a & ~3))])
    def _anyw(s, uc, acc, a, sz, v, _):
        if s.track and not (TI <= a < TI + 0x2000): s.wr.append((s.pc(), a, sz, v & ((1 << (8 * sz)) - 1)))
    def _sp(s, uc, a, sz, _): s.minsp = min(s.minsp, uc.reg_read(UC_ARM_REG_SP))

    def call(s, fn, args=(), thumb=False, cpu=None, limit=3000000, seed=None):
        uc = s.uc
        if cpu is not None: s.w32(TI + 0x14, cpu)
        for r, v in zip(REGS, args): uc.reg_write(r, v & 0xFFFFFFFF)
        if seed is not None:
            for i, r in enumerate(CALLEE): uc.reg_write(r, seed + 0x01010101 * i)
        uc.reg_write(UC_ARM_REG_SP, TI + 0x1F00); uc.reg_write(UC_ARM_REG_LR, RET)
        uc.reg_write(UC_ARM_REG_CPSR, 0x193)        # SVC mode, IRQ masked (hard-IRQ context), ARM state
        try:
            uc.emu_start(fn | (1 if thumb else 0), RET, count=limit)
        except UcError as e:
            s.ev.append(["UC_ERROR", str(e), hex(s.pc())])
        kept = seed is None or all(uc.reg_read(r) == seed + 0x01010101 * i for i, r in enumerate(CALLEE))
        return s.regs(1)[0], s.pc() == RET and uc.reg_read(UC_ARM_REG_SP) == TI + 0x1F00 and kept, uc.reg_read(UC_ARM_REG_CPSR)

    def desc(s, irq):
        d = DESC + DSZ * irq
        f = {k: s.r32(d + o) for k, o in (("state", 0xC), ("chip", 0x10), ("affinity", 0x24), ("handle_irq", 0x2C),
                                          ("action", 0x30), ("status", 0x34), ("istate", 0x38), ("depth", 0x3C))}
        a = f["action"]
        if a:
            f["act"] = {"handler": s.r32(a), "flags": s.r32(a + 4), "dev_id": s.r32(a + 8), "next": s.r32(a + 0xC),
                        "irq": s.r32(a + 0x10), "thread_fn": s.r32(a + 0x14)}
        return f

    def table(s): return [[s.r32(TABLE + 24 * i + 4 * j) for j in range(6)] for i in range(16)]


def hx(o):
    if isinstance(o, dict): return {k: hx(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)): return [hx(v) for v in o]
    return hex(o) if isinstance(o, int) and not isinstance(o, bool) else o


def main():
    img, mod, krn = (open(p, "rb").read() for p in sys.argv[1:4])
    for k, b in zip(("img", "mod", "krn"), (img, mod, krn)):
        assert hashlib.sha256(b).hexdigest() == SHA[k], k
    out, checks = {}, []
    def check(c, msg): checks.append(("PASS " if c else "FAIL ") + msg)
    recs = [struct.unpack_from("<4I", img, 0x64504188 - AV + 16 * i) for i in range(94)]

    # 1. IRQ entry decode, window 0x6010da10.. of __irq_svc: IAR -> asm_do_IRQ(INTID)
    ent = []
    for iar in (35, (2 << 10) | 36, 201, 29, 5, 1023):
        m = M(img, mod, krn); m.w32(0x604C9328, GICC); m.w32(GICC + 0xC, iar)
        stops = {K["asm_do_IRQ"]: "asm_do_IRQ", K["do_IPI"]: "do_IPI", K["do_local_timer"]: "do_local_timer", 0x6010DA80: "none"}
        hit = []
        def stop(uc, a, sz, _, m=m, hit=hit):
            hit.append([stops[a], m.regs(1)[0]]); uc.emu_stop()
        for a in stops: m.uc.hook_add(UC_HOOK_CODE, stop, begin=a, end=a)
        m.uc.reg_write(UC_ARM_REG_SP, TI + 0x1E00); m.uc.reg_write(UC_ARM_REG_CPSR, 0x193)
        m.uc.emu_start(0x6010DA10, 0, count=60)
        ent.append({"iar": iar, "stop": hit[:1], "writes": [e for e in m.ev if e[0] == "W"]})
    out["entry_decode"] = hx(ent)
    check(ent[0]["stop"] == [["asm_do_IRQ", 35]] and not ent[0]["writes"], "IAR 35 -> asm_do_IRQ(35), no EOI write in entry code")
    check(ent[1]["stop"] == [["asm_do_IRQ", 36]], "IAR 0x824 (source bits 0x800, INTID 36) -> asm_do_IRQ(36)")
    check(ent[2]["stop"] == [["asm_do_IRQ", 201]], "IAR 201 -> asm_do_IRQ(201)")
    check(ent[3]["stop"][0][0] == "do_local_timer" and ent[3]["writes"] == [["W", "0x6010da6c", hex(GICC + 0x10), "0x1d"]], "IAR 29 -> local timer, EOI in entry code")
    check(ent[4]["stop"][0][0] == "do_IPI" and ent[4]["writes"] == [["W", "0x6010da48", hex(GICC + 0x10), "0x5"]], "IAR 5 -> do_IPI, EOI in entry code")
    check(ent[5]["stop"] == [["none", 0x3FF]] and not ent[5]["writes"], "IAR 1023 (spurious) -> no handler, no write")

    # 2. Boot IRQ state: early_irq_init, cxd900x0_init_irq (gic_init, gic_dist_init, gic_cpu_init, gic_cxd900x0_init)
    m = M(img, mod, krn)
    r, r2 = m.call(K["early_irq_init"]), m.call(K["init_irq"])
    out["boot"] = {"early_irq_init": hx(r), "init_irq": hx(r2), "gic_writes": [e for e in m.ev if e[0] == "W"],
                   "gic_data": hx([m.r32(0x604C931C + 4 * i) for i in range(3)]), "gic_cpu_base_addr": hex(m.r32(0x604C9328)),
                   "desc35": hx(m.desc(35)), "other": sorted({e[1] for e in m.ev if e[0] == "kernel_stub"}),
                   "fatal": [e for e in m.ev if e[0] in ("FATAL", "UC_ERROR")]}
    check(r[1] and r2[1] and not out["boot"]["fatal"], "early_irq_init and cxd900x0_init_irq return")
    check([m.r32(0x604C931C + 4 * i) for i in range(4)] == [0, GICD, GICC, GICC], "gic_data[0] = {irq_offset 0, dist 0xf8001000, cpu 0xf8000100}; gic_cpu_base_addr = 0xf8000100")
    d = m.desc(35)
    check(d["chip"] == 0x604D8A80 and d["handle_irq"] == K["handle_fasteoi_irq"] and d["state"] == 0x10000 and d["depth"] == 1
          and d["action"] == 0 and d["status"] == 0, "boot state of IRQ 35: gic_chip, handle_fasteoi_irq, IRQD_IRQ_DISABLED, depth 1, status 0, no action")

    # 3. Registration: av-cam loop 0x635dcbec..0x635dcc04 -> def_inh -> os_request_irq -> kernel subsys_request_irq
    m.ev.clear(); hit = []
    h = m.uc.hook_add(UC_HOOK_CODE, lambda uc, a, sz, _: (hit.append(a), uc.emu_stop()), begin=0x635DCC04, end=0x635DCC04)
    m.call(0x635DCBEC, thumb=True, cpu=0); m.uc.hook_del(h)
    defs = [e for e in m.ev if e[0] == "def_inh"]
    check(hit == [0x635DCC04] and len(defs) == 94 and [d[1:] for d in defs] == [[rc[0], 0x64504188 + 16 * i + 4] for i, rc in enumerate(recs)],
          "av-cam loop: 94 def_inh(irq, &record+4) calls through the copied service table, in table order")
    fat = [e for e in m.ev if e[0] in ("FATAL", "UC_ERROR")]
    chip = sorted({e[1] for e in m.ev if e[0] == "gic_chip"}); gw = [e for e in m.ev if e[0] == "W"]
    tgt_ok, st_ok, rows = True, True, []
    for irq, z, hnd, cpu in recs:
        d = m.desc(irq); a = m.r32(LIRO[".bss"] + 0x140 + 4 * irq); tb = m.uc.mem_read(GICD + 0x800 + irq, 1)[0]
        rows.append([irq, cpu, tb, d["status"], d["state"], d["depth"], d["affinity"]])
        tgt_ok &= tb == 1 << cpu and d["affinity"] == 1 << cpu
        st_ok &= (d["handle_irq"] == K["handle_simple_irq"] and d["status"] == 0x1000 and d["state"] == 0x1000 and d["depth"] == 1
                  and d["act"] == {"handler": m.sym["isr_wrapper"], "flags": 0x10020, "dev_id": hnd, "next": 0, "irq": irq, "thread_fn": 0}
                  and m.r32(a) == irq and m.r32(a + 4) == m.sym["isr_wrapper"] and m.r32(a + 8) == hnd and m.uc.mem_read(a + 12, 1)[0] == cpu)
    out["register"] = {"rows": hx(rows), "gic_chip_calls": chip, "gic_write_count": len(gw),
                       "gic_write_targets": sorted({e[2] for e in gw})[:3] + ["..."], "fatal": fat,
                       "imports": sorted({e[1] for e in m.ev if e[0] == "liro_import"}),
                       "kernel_stubs": sorted({e[1] for e in m.ev if e[0] == "kernel_stub"}),
                       "irq_startup": sum(e[0] == "irq_startup" for e in m.ev)}
    check(not fat, "registration ran without fatal kernel paths or emulation errors")
    check(tgt_ok, "every record: GICD_ITARGETSR byte and desc affinity = 1 << record.cpu")
    check(st_ok, "every record: handle_simple_irq, status IRQ_NOAUTOEN only, irq_data state IRQD_AFFINITY_SET only (not disabled), depth 1, action {isr_wrapper, 0x10020, dev_id=handler, no thread}, liro action {irq, isr_wrapper, handler, cpu}")
    check(chip == ["set_affinity"] and out["register"]["irq_startup"] == 0 and all(0xF8001800 <= int(e[2], 16) < 0xF8001900 for e in gw),
          "registration calls only the chip's set_affinity; no irq_startup; its only GIC writes are ITARGETSR words")

    # 4. CamPig init 0x6375a9e8: table masks, port init, ena_int(35/36/37)
    m.ev.clear()
    r = m.call(0x6375A9E8, thumb=True, cpu=2)
    w = [e for e in m.ev if e[0] == "W"]
    out["campig_init"] = {"ret": hx(r), "writes": w, "services": [e for e in m.ev if e[0] == "ena_int"]}
    check(r[1] and all(m.r32(TABLE + 24 * i) == 0xFFFFFFFF for i in range(16)), "CamPig init sets all 16 table masks to 0xffffffff")
    check([e[2:] for e in w if e[2].startswith("0xf80011")] == [["0xf8001104", "0x8"], ["0xf8001104", "0x10"], ["0xf8001104", "0x20"]],
          "CamPig init ends with ena_int(35), ena_int(36), ena_int(37): GICD_ISENABLER1 bits 3, 4, 5")

    # 5. Delegates through the original add primitives (fixture delegates {fn|1, 0, tgt, 0, ctx})
    DLG = HEAP + 0x30000
    def dlg(k, ctx, tgt=0x1234, adj=0):
        p = DLG + 0x20 * k; m.uc.mem_write(p, struct.pack("<5I", (CB + 0x10 * k) | 1, adj, tgt, 0, ctx)); return p
    m.ev.clear(); reg = []
    for fn, mask, k in ((0x6375AA44, 0x10000001, 0), (0x6375AA44, 0x10000003, 1), (0x6375AA44, 0x20000001, 2),
                        (0x6375AC04, 0x10000010, 3), (0x6375AC04, 0x20000010, 4), (0x6375AA44, 0x10000001, 0)):
        reg.append([fn, mask, k, m.call(fn, (mask, dlg(k, 0xC0 + k)), thumb=True, cpu=0)[0]])
    reg.append([0x6375AA44, 0x10000002, "empty", m.call(0x6375AA44, (0x10000002, dlg(5, 0, tgt=0)), thumb=True)[0]])
    out["delegates"] = {"calls": hx(reg), "count": m.r32(COUNT), "start": m.r32(START), "table": hx(m.table()),
                        "locks": [e for e in m.ev if e[0].startswith("Vspin")]}
    check([c[3] for c in reg] == [1, 1, 1, 1, 1, 0, 0] and m.r32(COUNT) == 3 and m.r32(START) == 14,
          "add-low x3 and add-high x2 return 1; duplicate (same mask and delegate) and empty delegate return 0; count 3, start 14")
    check(m.table()[0] == [0x10000001, (CB + 1), 0, 0x1234, 0, 0xC0] and m.table()[14][0] == 0x20000010 and m.table()[15][0] == 0x10000010,
          "entry = {mask, 20-byte delegate copy}; low grows up from 0, high grows down from 15")
    check(not out["delegates"]["locks"], "the add primitives take no spin lock themselves")

    # 6. Delivery: kernel generic_handle_irq(n) -> handle_simple_irq -> isr_wrapper -> av-cam handler
    def deliver(irq, cpu, mmio, seed=0x10000000):
        for a, v in mmio.items(): m.w32(a, v)
        m.ev.clear(); m.wr = []; m.track = True; m.minsp = TI + 0x1F00
        hs = m.uc.hook_add(UC_HOOK_CODE, m._sp)
        r = m.call(K["generic_handle_irq"], (irq,), cpu=cpu, seed=seed)
        m.track = False; m.uc.hook_del(hs)
        regs_w = {}
        for pc, a, sz, v in m.wr: regs_w.setdefault(region(a), []).append([hex(pc), hex(a), sz, hex(v)])
        return {"ret": hx(r), "events": m.ev[:], "desc": hx(m.desc(irq)), "writes": regs_w,
                "stack_depth": hex(TI + 0x1F00 - m.minsp)}
    dv = {}
    dv["35_both"] = deliver(35, 2, {0xF3120048: 0x3, 0xF312004C: 0x10})
    dv["35_both_seed2"] = deliver(35, 2, {0xF3120048: 0x3, 0xF312004C: 0x10}, seed=0x2468ACE0)
    dv["35_wrong_cpu"] = deliver(35, 1, {0xF3120048: 0x1, 0xF312004C: 0})
    dv["35_none"] = deliver(35, 2, {0xF3120048: 0, 0xF312004C: 0})
    dv["36_bits"] = deliver(36, 2, {0xF3000048: 0x0A000001, 0xF300004C: 0x10})
    m.w32(PATHW, 0x3000); m.w32(PATHW + 4, 0x20000)        # fixture per-path words (normally set by 0x6375adf4/0x6375ae88)
    dv["36_ports"] = deliver(36, 2, {0xF3000048: 0x0A000000, 0xF300004C: 0})
    m.w32(PATHW, 0); m.w32(PATHW + 4, 0)
    m.w32(PATHW + 8, 0x1000)                                      # fixture per-path word, path 1 bit 25
    dv["37_path1"] = deliver(37, 2, {0xF3100048: 0x02000001, 0xF310004C: 0x4})
    m.w32(PATHW + 8, 0)
    dv["39_unrequested"] = deliver(39, 0, {})
    for ch, irq, cpu, w0, w4 in ((0, 201, 0, 0x02000000, 0), (1, 202, 0, 0x20000000, 0), (3, 204, 1, 0, 0), (2, 203, 0, 0x20000000, 0x80000000)):
        m.w32(0x6439F1E4 + 4 * ch, (CB + 0x10 * (8 + ch)) | 1)        # fixture SIO callback slot
        dv["sio%d" % ch] = deliver(irq, cpu, {0xF2405000 + 0x200 * ch: w0, 0xF2405004 + 0x200 * ch: w4})
    m.w32(0x6439F1E4 + 4 * 4, 0)
    dv["sio4_noslot"] = deliver(205, 1, {0xF2405800: 0x02000000})
    out["deliver"] = dv
    ev = dv["35_both"]["events"]
    seq = [e[:1] + e[2:3] if e[0] in ("R", "W") else e for e in ev if e[0] in ("R", "W", "callback", "Vspin_lock", "Vspin_unlock", "isr_wrapper")]
    out["deliver_35_seq"] = seq
    check(dv["35_both"]["ret"][1] and dv["35_both"]["ret"][0] == "0x0" and dv["35_both_seed2"]["ret"][1],
          "generic_handle_irq(35) returns 0 to the caller; r4-r11 and SP preserved for two register seeds")
    check(not [e for e in ev if e[0] == "gic_chip"] and [e for e in ev if e[0] == "handle_simple_irq"],
          "flow handler is handle_simple_irq and the path makes no irq_chip call (no ack, mask, unmask or eoi)")
    check(seq == [["isr_wrapper", 35, 0x6375B08D], ["R", "0xf3120048"], ["R", "0xf312004c"], ["W", "0xf312004c"],
                  ["Vspin_lock", 0x13], ["Vspin_unlock", 0x13], ["callback", 3, "0xc3", "I"],
                  ["W", "0xf3120048"], ["Vspin_lock", 0x13], ["Vspin_unlock", 0x13],
                  ["callback", 0, "0xc0", "I"], ["callback", 1, "0xc1", "I"], ["W", "0xf8000110"]],
          "IRQ 35 (S=3, T=0x10): read +0x48 then +0x4c; ack T; high table under lock 0x13 -> delegate 3 after unlock; ack S; low table -> delegates 0, 1 in table order; EOI 35")
    check(set(dv["35_both"]["writes"]) <= {"campig", "gic", "irq_desc", "kernel", "heap", "liro.bss", "liro.data"},
          "IRQ 35 non-stack writes fall only in CamPig/GIC registers, irq_desc, kernel kstat (image and __alloc_percpu fixture), liro .bss/.data")
    w2 = dv["35_wrong_cpu"]["events"]
    check(not [e for e in w2 if e[0] in ("W", "callback")] and dv["35_wrong_cpu"]["ret"][1], "IRQ 35 taken on CPU 1: isr_wrapper returns IRQ_NONE, no handler, no EOI write")
    check([e[:1] + e[2:3] for e in dv["35_none"]["events"] if e[0] in ("R", "W")] == [["R", "0xf3120048"], ["R", "0xf312004c"], ["W", "0xf8000110"]],
          "IRQ 35 with both statuses 0: two reads, no ack, no dispatch, EOI written")
    e36 = [e[:1] + e[2:4] for e in dv["36_bits"]["events"] if e[0] == "W"]
    check(e36 == [["W", "0xf300004c", "0x10"], ["W", "0xf3000048", "0xa000001"], ["W", "0xf3000010", "0xa"], ["W", "0xf3000014", "0xa"], ["W", "0xf8000110", "0x24"]],
          "IRQ 36: ack T, ack S, then 0x6375af1c writes S>>24 to +0x10 and +0x14 (per-path words 0: no port write); EOI 36")
    check([c[1] for c in dv["36_bits"]["events"] if c[0] == "callback"] == [4, 2], "IRQ 36: high-table delegate 4 (mask 0x20000010), then low-table delegate 2 (mask 0x20000001)")
    pw = [e[2:4] for e in dv["36_ports"]["events"] if e[0] == "W" and e[2].startswith("0xf3002")]
    check(pw == [["0xf3002000", "0x1"], ["0xf3002000", "0x10"], ["0xf3002000", "0x100000"]],
          "IRQ 36 bits 25/27 with path words 0x3000/0x20000: writes 1, 1<<4 (bit 25) and 1<<20 (bit 27) to 0xf3002000")
    e37 = [e[:1] + e[2:4] for e in dv["37_path1"]["events"] if e[0] == "W"]
    check(e37 == [["W", "0xf310004c", "0x4"], ["W", "0xf3100048", "0x2000001"], ["W", "0xf3100010", "0x2"], ["W", "0xf3102000", "0x1"],
                  ["W", "0xf3100014", "0x2"], ["W", "0xf8000110", "0x25"]] and not [e for e in dv["37_path1"]["events"] if e[0] == "callback"],
          "IRQ 37 (0xf3100000, tag 0x40000000, path 1): ack T, ack S, S>>24 to +0x10, port 0xf3102000 nibble write, +0x14, no delegate matches; EOI 37")
    e39 = dv["39_unrequested"]["events"]
    check(not [e for e in e39 if e[0] in ("isr_wrapper", "callback")] and [e for e in e39 if e[0] == "handle_fasteoi_irq"],
          "IRQ 39 (not requested by liro): boot flow handler handle_fasteoi_irq, no isr_wrapper call")
    for ch, want in ((0, 1), (1, 2), (3, 0), (2, 2)):
        c = [e for e in dv["sio%d" % ch]["events"] if e[0] == "callback"]
        check(c == [["callback", 8 + ch, hex(want), "I"]], "SIO channel %d: callback(class=%d) with IRQs masked" % (ch, want))
    check(not [e for e in dv["sio4_noslot"]["events"] if e[0] == "callback"] and dv["sio4_noslot"]["ret"][1], "SIO channel 4 with empty slot: no callback, normal return")

    # 7. Removal primitives and the high-partition move
    m.ev.clear()
    rl = m.call(0x6375AAE8, (0x10000003, DLG + 0x20), thumb=True)
    after_low = (m.r32(COUNT), m.table()[:3])
    dv2 = deliver(35, 2, {0xF3120048: 0x3, 0xF312004C: 0})
    out["remove_low"] = {"ret": hx(rl), "count": m.r32(COUNT), "table": hx(after_low[1]), "callbacks": [e for e in dv2["events"] if e[0] == "callback"]}
    check(rl[0] == 0 and after_low[0] == 2 and after_low[1][1][0] == 0x20000001, "remove-low(0x10000003, delegate 1) returns 0 (no other entry with that mask), count 2, later entries move down")
    check([c[1] for c in out["remove_low"]["callbacks"]] == [0], "after removal IRQ 35 (S=3) reaches delegate 0 only")
    m2 = M(img, mod, krn); m2.call(K["early_irq_init"]); m2.call(K["init_irq"]); m2.call(0x6375A9E8, thumb=True)
    def dlg2(k):
        p = DLG + 0x20 * k; m2.uc.mem_write(p, struct.pack("<5I", (CB + 0x10 * k) | 1, 0, 0x1234, 0, 0xC0 + k)); return p
    for k, mask in ((0, 0x10000010), (1, 0x10000020), (2, 0x10000040)):
        m2.call(0x6375AC04, (mask, dlg2(k)), thumb=True)
    before = m2.table()[13:]
    m2.wr = []; m2.track = True
    rh = m2.call(0x6375ACAC, (0x10000010, DLG), thumb=True)
    m2.track = False
    out["remove_high"] = {"before_13_15": hx(before), "after_13_15": hx(m2.table()[13:]), "start": m2.r32(START),
                          "count_word": hex(m2.r32(COUNT)), "pathw": hex(m2.r32(PATHW)), "ret": hx(rh),
                          "writes": [[hex(p), hex(a), z, hex(v)] for p, a, z, v in m2.wr if region(a) == "av-cam"]}
    check(m2.r32(START) == 14 and m2.table()[15][5] == 0xC1 and m2.table()[14][5] == 0xC1 and m2.r32(COUNT) == 0x10000010,
          "remove-high of the entry at start+2 (index 15): memmove(&e[15], &e[14], 48) leaves e[14] = e[15] = delegate 1, drops delegate 2, writes 0x10000010 over the low count word")
    m3 = M(img, mod, krn); m3.call(K["early_irq_init"]); m3.call(K["init_irq"]); m3.call(0x6375A9E8, thumb=True)
    for k, mask in ((0, 0x10000010), (1, 0x10000020), (2, 0x10000040)):
        p = DLG + 0x20 * k; m3.uc.mem_write(p, struct.pack("<5I", (CB + 0x10 * k) | 1, 0, 0x1234, 0, 0xC0 + k))
        m3.call(0x6375AC04, (mask, p), thumb=True)
    m3.call(0x6375ACAC, (0x10000020, DLG + 0x20), thumb=True)
    out["remove_high_start1"] = {"after_13_15": hx(m3.table()[13:]), "start": m3.r32(START), "count_word": hex(m3.r32(COUNT))}
    check(m3.r32(START) == 14 and m3.table()[14][5] == 0xC2 and m3.table()[15][5] == 0xC0 and m3.r32(COUNT) == 0,
          "remove-high of the entry at start+1: partition becomes {delegate 2, delegate 0}, count word untouched")

    # 8. Full-table add (count == start): the add primitive logs through 0x6393ff0c and returns 0
    m4 = M(img, mod, krn); m4.call(0x6375A9E8, thumb=True)
    logs = []
    def plog(uc, a, sz, _): logs.append(m4.regs(3)[1:]); uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
    m4.uc.hook_add(UC_HOOK_CODE, plog, begin=0x6393FF0C, end=0x6393FF0C)   # fixture: log call recorded, not executed
    res = []
    for k in range(17):
        p = DLG + 0x20 * k; m4.uc.mem_write(p, struct.pack("<5I", (CB + 0x10 * (k % 16)) | 1, 0, 0x2000 + k, 0, k))
        res.append(m4.call(0x6375AA44, (0x10000000 | (1 << (k % 24)), p), thumb=True)[0])
    out["full"] = {"returns": res, "count": m4.r32(COUNT), "log_args": hx(logs)}
    check(res == [1] * 16 + [0] and m4.r32(COUNT) == 16 and logs == [[0x10010000, 0x2010]],
          "16 adds fill the table (count 16 = start 16); the 17th returns 0 after one log call with (mask, delegate word +8)")

    # 9. Unregistration: suspend loop 0x635dccaa..0x635dccc0 -> def_inh(irq, NULL) -> kernel subsys_free_irq
    m.ev.clear(); hit = []
    h = m.uc.hook_add(UC_HOOK_CODE, lambda uc, a, sz, _: (hit.append(a), uc.emu_stop()), begin=0x635DCCC0, end=0x635DCCC0)
    m.call(0x635DCCAA, thumb=True, cpu=0); m.uc.hook_del(h)
    und = [e for e in m.ev if e[0] == "def_inh"]
    gw = [e for e in m.ev if e[0] == "W"]
    chip = [e for e in m.ev if e[0] == "gic_chip"]
    ok = all(m.r32(LIRO[".bss"] + 0x140 + 4 * rc[0]) == 0 and m.desc(rc[0])["action"] == 0
             and m.desc(rc[0])["handle_irq"] == K["handle_level_irq"] and m.desc(rc[0])["status"] == 0 for rc in recs)
    out["unregister"] = {"calls": len(und), "chip": sorted({c[1] for c in chip}), "chip_calls": len(chip),
                         "icenabler": [e[2:] for e in gw if 0xF8001180 <= int(e[2], 16) < 0xF8001200][:6],
                         "fatal": [e for e in m.ev if e[0] in ("FATAL", "UC_ERROR")],
                         "kernel_stubs": sorted({e[1] for e in m.ev if e[0] == "kernel_stub"}), "desc35": hx(m.desc(35))}
    check(hit == [0x635DCCC0] and len(und) == 94 and all(e[2] == 0 for e in und), "suspend loop: 94 def_inh(irq, NULL)")
    check(ok and not out["unregister"]["fatal"], "after def_inh(irq, NULL): liro slot 0, no kernel action, flow handler handle_level_irq, status 0")
    check(out["unregister"]["chip"] == ["mask"] and len(chip) == 94, "free_irq masks each line once through the chip (gic_mask_irq), 94 calls")
    dv3 = deliver(35, 2, {0xF3120048: 0x1, 0xF312004C: 0})
    out["deliver_after_free"] = {"events": dv3["events"], "ret": dv3["ret"]}
    check(not [e for e in dv3["events"] if e[0] in ("isr_wrapper", "callback")], "after unregistration, IRQ 35 no longer reaches isr_wrapper")

    # 10. Record CPU offline at registration: request on CPU 0, action keeps CPU 2
    m5 = M(img, mod, krn, online=0xB); m5.call(K["early_irq_init"]); m5.call(K["init_irq"])
    m5.call(0x635DD2D0, (35, 0x645044FC), thumb=True, cpu=0)
    a5 = m5.r32(LIRO[".bss"] + 0x140 + 4 * 35)
    m5.ev.clear(); m5.w32(0xF3120048, 1)
    r5 = m5.call(K["generic_handle_irq"], (35,), cpu=0)
    out["offline_cpu"] = {"target_byte": m5.uc.mem_read(GICD + 0x800 + 35, 1)[0], "action_cpu": m5.uc.mem_read(a5 + 12, 1)[0],
                          "events": m5.ev[:], "unhandled": m5.r32(DESC + DSZ * 35 + 0x4C), "ret": hx(r5)}
    check(out["offline_cpu"]["target_byte"] == 1 and out["offline_cpu"]["action_cpu"] == 2
          and not [e for e in m5.ev if e[0] in ("W", "callback")] and out["offline_cpu"]["unhandled"] == 1,
          "CPU 2 offline at def_inh: ITARGETSR routes IRQ 35 to CPU 0, liro action keeps CPU 2, delivery on CPU 0 returns IRQ_NONE without EOI; irqs_unhandled 1")

    # 11. Delegate invocation 0x63cc31b8 (ARM C++ ABI member-function pointer): non-virtual and virtual forms
    D1, D2, VT = HEAP + 0x38000, HEAP + 0x38040, HEAP + 0x38080
    m5.uc.mem_write(D1, struct.pack("<5I", (CB + 0x10 * 12) | 1, 4 << 1, 0, 0, 0))     # adj 8: this = d + 4
    m5.uc.mem_write(D2, struct.pack("<5I", 8, (0x10 << 1) | 1, 0, 0, VT))            # virtual: this = d + 0x10
    m5.w32(VT + 8, (CB + 0x10 * 13) | 1)
    inv = []
    for d in (D1, D2):
        m5.ev.clear(); r = m5.call(0x63CC31B8, (d,), thumb=True)
        inv.append([e for e in m5.ev if e[0] == "callback"] + [r[1]])
    out["invoke"] = inv
    check(inv == [[["callback", 12, hex(D1 + 4), "I"], True], [["callback", 13, hex(D2 + 0x10), "I"], True]],
          "0x63cc31b8: this = d + (adj >> 1); adj bit 0 clear -> fn = [d]; set -> fn = [[this] + [d]]; returns to the caller")
    print(json.dumps({"checks": checks, "receipts": out}, indent=1, default=str))


if __name__ == "__main__":
    main()
```
