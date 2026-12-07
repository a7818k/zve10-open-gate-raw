# E1917 - av-cam pbl_dmac runtime work-DMA driver: API, completion, and cache-maintenance census

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network. All addresses are av-cam virtual addresses. Every execution below runs original instructions in Unicorn with constructed fixtures, which are listed under Assumptions. This record continues [E1907](1907-avcam-work-dma-completion-and-suspend-contract.md). E1907 replayed the boot copy in entry(pre) and left "the runtime 16-channel driver (`0x63a59e70..0x63a5acb4`, descriptor submit `0x63a5a9d8`)" open.

| Input | SHA-256 |
| --- | --- |
| `nflasha3/av-cam.bin` (16,674,456 bytes, base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` (only for service-slot names) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| Phase 0 index `avcam_map.sqlite` (function extents, `mmio_ref`) | local build, not committed |

Tools: Python 3.14.5, Unicorn 2.1.4, capstone (through `tools.research.bl_disasm` and the scratch scanners), and Apple LLVM 17 `objdump` for liro.ko relocations. Scope: shard `S1A_oril_boot_rtos` ABI item `dma-coherency`. Map-first queries: `dma-coherency` and `0x63a5a9d8` (no map entry), and `0xF0102000` and `E1907`, which lead to qemu-a6400 claims C12, C13 and C203.

## 1. Service slots used by the driver

The thunks follow the E1907 route: header `+0x14`, then descriptor `+K`, and liro.ko `.rel.init.data` names slot `K-0x24`.

| av-cam thunk | slot | liro.ko symbol |
| --- | --- | --- |
| `0x635dcea4` / `0x635dcec0` / `0x635dcedc` | +0x5c / +0x60 / +0x64 | sig_sem / twai_sem / ref_sem |
| `0x635dd2ec` / `0x635dd308` | +0x15c / +0x160 | dis_int / ena_int |
| `0x635dd474` / `0x635dd490` | +0x1c4 / +0x1c8 | osal_unreg_msg_queue_cb / osal_reg_sync_msg_queue_cb |
| `0x635dd7fc` / `0x635dd818` | +0x2d8 / +0x2dc | cache_flush_range / cache_inv_range |

## 2. Driver identity and entry points

The data at `0x645594b0` is a debug-command table of 12-byte rows {key string, description string, Thumb handler}. Its rows are `ddr_init` -> `0x63a5a648` and `ddr_cpy` ("ddr to ddr copy and callback") -> `0x63a5a54c`, then keys "1".."8": "tdmemcpy" -> `0x63a5a4f0`, "pbl_dmac_open" -> `0x63a5a4ac`, "pbl_dmac_close" -> `0x63a5a46c`, "pbl_dmac_set_func" -> `0x63a5a38c`, "pbl_dmac_set_start" -> `0x63a5a2ac`, "pbl_dmac_set_sc_start" -> `0x63a5a218`, "pbl_dmac_check_status" -> `0x63a5a124` and "dmac set after start" -> `0x63d79f52`. Each pbl_dmac handler calls the driver function that carries its name below: open at `0x63a5a4b4`, close at `0x63a5a474`, set_func at `0x63a5a3c8`, set_start at `0x63a5a31a`, set_sc_start at `0x63a5a238`, and the status wrapper at `0x63a5a128`. The labels below come from those call edges. They are an inference, not symbols.

| Address | Label | Arguments -> result |
| --- | --- | --- |
| `0x63a5a73c` | open | (ch) -> 0, -1 or -9 |
| `0x63a5a844` | set_func | (ch, cfg*, callback) -> 0, -3 or -9 |
| `0x63a5a9d8` | set_start | (ch, desc* {+0 dst, +4 src, +8 ctrl}) -> 0, -2, -3 or -9 |
| `0x63a5acb4` | set_sc_start | (ch, node* {+0, +4, +8, +0xc}) -> 0, -2, -3 or -9 |
| `0x63a5a094` / `0x63d7a07e` | check_status / range-checked wrapper | (ch) -> 0, 1 or 3 (wrapper: -9 for ch > 15) |
| `0x63a5a808` / `0x63a5a7b4` / `0x63d7a07a` | close (guarded) / close body / `b.w` to the body | (ch) |
| `0x63a5a6d8` | interrupt handler | (ch), entered through per-channel stubs |
| `0x63d79fb2` | synchronous copy on channel 6 | (unused, dst, src, bytes) -> 0 or -3 |
| `0x63d7a068` | message handler for that copy | (msg* {+0, +4, +8, +0xc always 0}) |

The Phase 0 function index starts four of these entries 2 bytes late, at the `push` that follows their `cmp r0, #0xf`: open at `0x63a5a73e`, set_func at `0x63a5a846`, set_start at `0x63a5a9da` and set_sc_start at `0x63a5acb6`. Its close rows also start late, at `0x63a5a7b8` for the close body (4 bytes) and `0x63a5a80e` for the guarded close (6 bytes). It has no row at the debug handlers `0x63a5a4ac` and `0x63a5a4f0`, which lie inside the 0xe0-byte row `0x63a5a46c`. The table words (`0x63a5a4ad`, `0x63a5a4f1`) and the BL/B.W targets of a whole-image scan (`0x63a5a73c` 8 sites, `0x63a5a844` 10, `0x63a5a9d8` 9, `0x63a5acb4` 4, `0x63a5a7b4` 2, `0x63a5a808` 10) give the addresses used here.

Register naming. `0x63d79f0c` maps ch 0..7 to unit U = `0xF0102000` and ch 8..15 to U = `0xF0103000` with in-unit channel c = ch-8. Any other value becomes unit 0, c = 6. The replay confirmed this for 0, 7, 8, 15, 16 and -1. Per channel the driver uses U+0x100+0x20c, +0x104, +0x108, +0x10c and +0x110, written below as +0x100..+0x110. The unit-wide words are U+0x00, +0x08, +0x0c, +0x10, +0x30 and +0x34. E1907 showed that the boot copy loads its source PA into +0x100 and its destination PA into +0x104. The roles src and dst below follow that.

## 3. Contract established by replay

Harness: the image is mapped at its base, with the 0x100 service slots pointing at named Thumb `bx lr` stubs, and with both MMIO pages mapped to a register file that returns the last written value unless a scenario scripts a word. Every call entered in Thumb with seeded r4-r12. Except for the faulting and capped runs named below, every call returned to the sentinel with r4-r12 and SP restored.

- **open(ch)**. For ch > 15 (unsigned) it returns -9 with no access. Otherwise it calls twai_sem(id, 0) with id from the table at `0x63e2fe00` (5..18 for ch 0..13, 30 and 31 for ch 14 and 15). If twai_sem returns non-zero, open decrements the .data word `0x64559574` (initial value 10, kept at 0) and returns -1. That word has no other reference (scan in section 6). If the in-use byte `0x64496c2e+ch` is already set, open returns -1 without releasing the semaphore. Otherwise it sets the byte, increments `0x6439f1d8` and calls `0x639f2de8(0x55)`. That function returns -9 at once because its switch accepts only 0..0x54 (`0x639f2dea`, `0x639f39ca`), and open ignores the result. Open then reads and writes U+0x30 three times (bit 1 cleared, bit 2 cleared, bit 0 set), writes U+0x34 = 0 and returns 0. The scenario open(14) gave twai_sem(30, 0), `0xF0103030` = 1 and `0xF0103034` = 0.
- **set_func(ch, cfg, cb)**. cfg byte 0 holds bit 0, bit 1 and a mode in bits 2-4. Bytes 1 and 2 are indices b1 and b2 into a table T of 22 three-byte rows at `0x63f5e6b1`, where T[i][2] is 0xff for rows 1, 9, 10 and 11. Checks run in this order: ch > 15, b2 > 0x15, b1 > 0x15, then T[b2][2] for modes 2, 3, 4, 6 and 7 and T[b1][2] for modes 1, 3, 4, 5 and 7, where 0xff means invalid. Each failure returns -9. Then check_status == 3 returns -3 (status 1 does not block). On success, set_func stores {u16 b1, u16 b2} at `0x64438994+4*ch` and rewrites +0x110 field by field. Bit 24 gets cfg bit 0, bit 18 is cleared, bit 16 gets cfg bit 1, bits 11-13 get the mode, bits 1-4 get T[b2][2] and bits 6-9 get T[b1][2] (each only in the modes that check it, otherwise 0). It stores cb at `0x6439f198+4*ch` and writes 1<<c to U+0x08 and U+0x10. +0x10c bit 31 is set to (cb != 0), +0x110 bit 15 and then bit 14 are set, and the result is 0. Example (ch 5, mode 3, b1 4, b2 13, cb set): +0x10c = 0x80000000, +0x110 = 0x101991a, then 0x101d91a. All 8 modes ran on ch 5 with a callback and on ch 12 without one.
- **set_start(ch, desc)**. The checks are ch > 15 (-9), in-use byte clear (-2) and check_status == 3 (-3). Then it writes 1<<c to U+0x08/+0x10, +0x100 = desc+4 (src), +0x104 = desc+0 (dst), +0x10c = control word, +0x108 = 0, and finally sets +0x110 bit 0. It returns 0. The control word has bits 0-11 = n when n = desc+8 bits 8-20 is below 0x1000, and 0 otherwise (n = 0x1000, 0x1001 and 0x1fff all gave 0). Modes 4-7 force bits 0-11 to 0. Bits 12-14 come from desc+8 bits 5-7, bits 15-17 from desc+8 bits 2-4, and bit 31 keeps the current +0x10c bit 31 (the set_func callback flag). Bit 26 gets desc+8 bit 1, bit 27 gets desc+8 bit 0, bit 28 is 1 and bits 29-30 are 0. Bits 18-25 are set per mode by the `tbb` at `0x63a5aa96` (all 7 targets and the default were reached) from constants, T bytes 0 and 1, and the stored b1/b2. Observed words for ch 9, ctrl 0x123ff, b1 4, b2 13 and a callback, modes 0..7: 0x9c4bf123, 0x9e4bf123, 0x9d43f123, 0x9f43f123, 0x9f43f000, 0x9e4bf000, 0x9d43f000, 0x9f43f000. For ch 6, mode 0, no callback and ctrl byte 0xff: n = 0x10 gave 0x1c4bf010, 0xfff gave 0x1c4bffff, and 0x1000 gave 0x1c4bf000.
- **set_sc_start(ch, node)**. The checks are the same as set_start, in the same order. It writes +0x100 = node+0, +0x104 = node+4, +0x10c = node+0xc unchanged, +0x108 = node+8, and then sets +0x110 bit 0. A NULL node on an open, idle channel faults at `0x63a5acd6` (read of VA 4).
- **check_status(ch)** reads +0x110: bit 18 set -> 1, else bit 0 set -> 3, else 0. Inputs 0, 1, 0x40000, 0x40001 and 0xfffbfffe gave 0, 3, 1, 1 and 0. The function has no range check. The wrapper returns -9 for ch > 15 without an MMIO access.
- **Completion interrupt**. Stubs at `0x63d7a0a2 + 6*k` set r0 = ch and `b.w 0x63a5a6d8`, for ch 0, 1 and 4..15. The 94-record IRQ table at `0x64504188` (E1906) has exactly 14 records whose handler lies in that stub range: IRQ 173+ch for those channels, on CPU 2 for IRQ 173, 174, 177, 178 and 180 and on CPU 1 for the others. There is no stub and no record for IRQ 175 and 176 (ch 2 and 3). The handler tests bit c of U+0x00. If it is clear, the handler returns with no write. If it is set, the handler reads bit c of U+0x0c as e, clears +0x110 bit 0, writes 1<<c to U+0x08 and U+0x10, and calls the stored callback with r0 = e if the callback is non-null. This was run through all 14 stubs with pending 0, and with pending 1 and e = 1, e = 0 and a null callback. Callback arguments always equalled e.
- **close**. The guarded form does nothing for ch > 15, when ref_sem returns non-zero, when word +4 of its output is non-zero, or when the in-use byte is clear. Otherwise the body runs: in-use byte = 0, `0x6439f1d8` decremented if non-zero, +0x110 bit 0 cleared, +0x10c bit 31 cleared, +0x110 bit 15 and then bit 14 cleared, and sig_sem(id). The `b.w` wrapper at `0x63d7a07a` enters the body with no range or semaphore check. Its one caller found by the section 6 scan is `0x63d0cc3e`.
- **Synchronous copy `0x63d79fb2`**. It overwrites r0 with 6 and calls open(6). A failure, including an already-open channel 6, returns -3 with no MMIO access. Then it calls set_func(6, {bit 0 = 1, mode 0}, NULL) and ignores the result. words = bytes >> 2. For each chunk of up to 0x1000 words it calls set_start(6, {dst, src, ctrl byte 0x27, n}) and loops on the status wrapper until it returns 0. The loop has no timeout, and status 1 also keeps it looping. src and dst advance by 0x4000 per chunk. Then close(6) runs and the result is 0. With a fixture that reports busy for 2 reads after each start, 0xcee64 bytes gave 52 starts with control words {0x1c489000, 0x1c489b99} and src/dst `0x05000000..0x050cc000` / `0x0d000000..0x0d0cc000`. 0x4004 bytes gave 0x1c489000 then 0x1c489001, 0x40 bytes gave 0x1c489010, and 0 bytes gave no start. A channel that never goes idle stopped inside check_status (`0x63a5a0b2`) after 10,791 status reads at the 200,000-instruction cap, which is a bounded stop, not success. The boot words in E1907 (0x1c491000 and 0x1c491b99) differ from these only in bits 15-17 (boot 2, copy helper 1). That field comes from desc+8 bits 2-4 in set_start.
- **Message path**. `0x63a5a6a8` (called at `0x635ddb3c`) calls osal_reg_sync_msg_queue_cb(0x7302f0, `0x6439f194`, `0x63d7a069`, 0). The handler `0x63d7a068` calls `0x63d7a058`(0, msg+0, msg+4, msg+8) (BL at `0x63d7a072`). That function calls the copy with (msg+0, msg+4, msg+8) as (dst, src, bytes) and a fifth stacked word -1 (BL at `0x63d7a060`), then returns 0 whatever the copy returned (`movs r0, #0` at `0x63d7a064`). The handler stores that 0 at msg+0xc (`0x63d7a076`), so a copy failure (-3) is not reported to the sender. A replayed message wrote 0 there and started one chunk. `0x63a5a6c4` (called at `0x635ddda8`) tail-calls osal_unreg_msg_queue_cb. This was only decoded, not replayed. `0x63a5a710` (called at `0x635ddb0a`) calls ref_sem for each of the 16 channel semaphores and sig_sem for those whose output word +4 is 0. The replays gave 16 sig_sem calls (IDs 5, 6, 7, ...) for count 0, and none for count 1 or a ref_sem error.
- **Address helper**. The replay of `0x63c01d7c` gave arch_va_to_phys for kind 0x12 with sel 0 and 1, and 0 with no service call for sel 2 and 3. This matches E1907's decoding.

Coverage. capstone decodes 47 conditional branches in the replayed ranges `0x63a59c9c..0x63a5a124`, `0x63a5a6d8..0x63a5ad14`, `0x63d79f0c..0x63d79f32` and `0x63d79fb2..0x63d7a0f6`. Three of them, `0x63a5ac9c`, `0x63a5aca4` and `0x63a5acac`, are literal-pool words after the epilogue at `0x63a5ac74`. Of the other 44, 43 reached both outcomes. The remaining one, `0x63a5a000` in `0x63a59fec`, needs r1 = 0, and the only caller found by the section 6 scan (BL `0x63a5a782`, in open) passes 1. The progress reader `0x63d7a08c` (+0x104 and the low 12 bits of +0x10c) has no branch and was not replayed. Two complete runs of the scenario harness (183 replayed calls) produced byte-identical receipts with SHA-256 `ac1e8ce3e7e288b34432267ed9f6f8001057e746782fdb0eb83b195abec4d556`.

## 4. Cache maintenance

- **Driver.** A capstone pass over `0x63a59c9c..0x63a5ad14` and `0x63d79f0c..0x63d7a0f6` found no MCR, MRC, DSB, DMB, ISB, SVC, CPS, WFI, WFE, LDREX or STREX, and no BL/BLX/B.W to the cache_flush_range or cache_inv_range thunk. The same pass found one register-indirect call, the client callback `blx r3` at `0x63a5a708`. The driver code therefore issues no cache maintenance itself. Whatever a callback does belongs to its client.
- **Clients.** The callers of the driver entries were found with the section 6 scan. These are their containing functions, excluding the debug handlers of section 2 (Phase 0 extents): `0x6375f020`, `0x6375f04c`, `0x63829204`, `0x6382927e`, `0x63829604`, `0x638296c0`, `0x63a5d40c`, `0x63a5d4fc`, `0x63a5d730`, `0x63a5d81c`, `0x63d6e856`, `0x63d6e88e`, `0x63d0cc2c`, `0x63d0cd46`, `0x63a10bd4` and `0x636505dc`. Each body was disassembled together with the bodies of its direct callees. Only `0x6375f04c` calls a cache thunk (cache_flush_range at `0x6375f168`). None of the 16 bodies or their direct callees calls cache_inv_range.
- `0x6382927e` and `0x63829604` call `0x63d0cb9a` on their buffer just before set_start (`0x638292e0`, `0x6382965e`). `0x63829204` and `0x63d0cd46` call `0x63d0cb9c` after reading progress (`0x6382921c`, `0x6382924e`, `0x63d0cd5c`). Both targets are a single `bx lr`.
- **Client `0x6375f04c` (channel from obj+0, opened as ch 7 by `0x6375f020`).** It builds 16-byte nodes at obj+0x10+16*i: +0 and +4 from the segment record, +8 = `0x63c01d7c`(next node, 0x12, 3), and +0xc = (bytes>>2) in bits 0-11 with bit 31 set on the last node. It then calls set_func with a null callback, cache_flush_range(`0x63c01d7c`(obj+0x10, 0x12, 3), 0xf0) and set_sc_start(ch, the same helper value). Kind 0x12 with sel 3 returns 0. The replays with one and two segments recorded nodes with +8 = 0, then cache_flush_range(0, 0xf0), and then a fault at `0x63a5acd6` reading VA 4. Whether this function runs on the camera is not established. Its callers are B.W at `0x63cd0434` and `0x63cd048e`.

## 5. Fill engine outside entry(pre)

Phase 0 `mmio_ref` lists only `0x635dc810` for page `0xF30A1000`. A whole-image scan of aligned data words in `0xF30A1000..0xF30A1FFF` found the entry(pre) literal pool (`0x635dc984..0x635dc9d0`) and one hit inside an instruction at `0x63a74ba0`. It also found rows 41 and 42 of a 12-byte {block base, register block, id} table based at `0x63e2374c`: {`0xF30A1000`, `0xF30A1200`, 0} and {`0xF30A1000`, `0xF30A1280`, 0x101}. Its first 156 rows (to `0x63e23e9c`) name 19 distinct `0xF3xxxxxx` block bases, `0xF30A1000` among them (others include `0xF3020000`, `0xF3501000`, `0xF30B1000` and `0xF3441000`). Data word `0x645ab0bc` (GOT offset 0x8ed8) holds the table base. 43 PC-relative loads of 0x8ed8 start at `0x639af9e2`, where `0x639af9dc` indexes the table by id*12. No MOVT #0xf30a exists in the image. That table-driven code was not followed.

## 6. Searches behind the "only", "no other" and "one caller" statements

Unless stated otherwise, the scans covered the whole file at every halfword. They included T1 BL, T2 BLX, T4 B.W and T3 B<c>.W targets, 4-byte aligned data words equal to the address or address|1, PIC `ldr rD,[pc]` + `add rD,pc` pairs within 40 halfwords, and MOVW/MOVT pairs. Results: open has 8 BL callers, set_func 10, set_start 9, set_sc_start 4, close 10 (BL/B.W), the close body 2, the handler 14 B.W (the stubs), `0x63a59fec` 1, `0x63a59eac` 1, `0x63d7a07a` 1, `0x64559574` 1 (PIC `0x63a5a756`), `0x63d0cb9a` 2, `0x63d0cb9c` 3 and `0x63d7a058` 2 (`0x6365074c`, `0x63d7a072`). The cache-call census used capstone over the Phase 0 extents.

## Assumptions and fixtures

- Each service slot is a Thumb `bx lr` stub returning 0 unless a scenario scripts otherwise. ref_sem writes its count at output +4 only where stated. arch_va_to_phys returns VA - 0x60000000, the E1907 fixture.
- MMIO is a register file. Busy is modelled as +0x110 bit 0 reading 1 for N reads after a write that sets it. Pending and e bits are scripted. Read-modify-write values in the logs therefore start from fixture contents. Hardware timing, the data movement and real interrupt delivery are not modelled.
- In-use bytes, callbacks and channel state were seeded directly where a scenario starts mid-sequence.

## Failures and corrections

- The first copy-helper run scripted the status word as busy before any start, so set_func and set_start returned -3 and no chunk started. A second run let the stub ref_sem leave its output unwritten, so the guarded close saw -1 and skipped the body. Both receipts were discarded. The start-triggered busy model and a ref_sem fixture that writes 0 replaced them.
- The first pass assumed open's failure path decrements the open counter `0x6439f1d8`. It decrements `0x64559574` instead (PIC resolution at `0x63a5a754`).
- Running a scratch helper from its own directory shadows standard-library modules. The scripts were run with `python -I` from another directory.
- Precision on E1907: the clear writes from `0x63a59e70` use 1<<c with the in-unit channel c (ch 12 writes 0x10 to `0xF0103008`), not 1<<ch.

## Not established

- The hardware meaning of the +0x10c upper fields, the +0x110 bits, U+0x00/+0x0c/+0x30/+0x34, and status bit 18. Whether +0x108 and node+8 are a next-node pointer (the node layout suggests it, but the replays never followed a chain).
- Cache maintenance of the DMA buffers beyond one call level from each client, and the cache-maintenance practice of the callers of the message queue 0x7302f0 (outside av-cam or not found). Whether the av-cam window is cacheable in Linux, and the effect of liro.ko cache_flush_range with PA 0.
- Who calls `0x6375f04c` at run time, and whether the helper's 0 is reached on the camera.
- The table-driven 0xF30A users at `0x639af9dc`, and the runtime contract of the fill engine outside entry(pre).
- Physical completion timing, IRQ 175 and 176, and the meaning of the queue-registration argument `0x6439f194`.

## Next boundary

Follow the 43-site table driver at `0x639af9dc` for rows 41 and 42 (fill engine). For each of the 16 client functions, attribute buffer ownership and maintenance up to the buffer allocator (the arch_phys_to_cache or arch_phys_to_noncache choice in `0x63c01d7c`). Resolve the Linux mapping type of the av-cam window from vmlinux.bin. With those three, the item's cache-maintenance half can be closed.

## Reproduction

Set `image` to the extracted av-cam.bin. Listings:

```sh
python -m tools.research.bl_disasm dis 0x63a5a73c 0x6a --base 0x635c6000 --file "$image"   # open
python -m tools.research.bl_disasm dis 0x63a5a844 0x194 --base 0x635c6000 --file "$image"  # set_func
python -m tools.research.bl_disasm dis 0x63a5a9d8 0x2a0 --base 0x635c6000 --file "$image"  # set_start
python -m tools.research.bl_disasm dis 0x63a5acb4 0x60 --base 0x635c6000 --file "$image"   # set_sc_start
python -m tools.research.bl_disasm dis 0x63a5a6d8 0x38 --base 0x635c6000 --file "$image"   # handler
python -m tools.research.bl_disasm dis 0x63d79f0c 0x1ec --base 0x635c6000 --file "$image"  # mapper, copy, stubs
python -m tools.research.bl_disasm dis 0x6375f04c 0x140 --base 0x635c6000 --file "$image"  # chain client
python -m tools.research.bl_disasm hex 0x645594b0 0x78 --base 0x635c6000 --file "$image"   # debug table
objdump -r -j .init.data "$module"                                                        # slot names
```

The replay below loads the image from the path the reader gives (`python -I e1911.py "$image"`, about 0.1 s). It reproduces open(14), one set_func, one set_start, the 0xcee64-byte copy, the ch 6 interrupt and the chain-client fault. Its stdout was identical in two runs (SHA-256 `c13e1750fd6ea44b1fa4ea93c4b1af0e9fa3b0a61364b15b447a8ff02ddd26d6`). The other scenarios change only the arguments, the scripted words or the stub returns listed above. The 183-call scenario harness behind the section 3 receipt `ac1e8ce3e7e288b34432267ed9f6f8001057e746782fdb0eb83b195abec4d556` is not included in this record, so that receipt cannot be reproduced from the record alone. The reduced replay below does reproduce its own receipt `c13e1750fd6ea44b1fa4ea93c4b1af0e9fa3b0a61364b15b447a8ff02ddd26d6`.

```python
import hashlib, struct, sys
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

IMG = open(sys.argv[1], "rb").read()
assert hashlib.sha256(IMG).hexdigest().startswith("90d515cfec8b936f")
BASE, END, SVC, STUB, SCR, SP, SENT, CB = 0x635C6000, 0x64700000, 0x635C60D8, 0x20000000, 0x30000000, 0x10000000, 0x0F000000, 0x0E000000
NAMES = {0x5C: "sig_sem", 0x60: "twai_sem", 0x64: "ref_sem", 0x2D8: "cache_flush_range", 0x2DC: "cache_inv_range"}
INUSE, CBT = 0x64496C2E, 0x6439F198
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

def machine(busy_reads=None, refsem_count=0):
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.mem_map(BASE, END - BASE); u.mem_write(BASE, IMG)
    for b in (STUB, SCR, SENT, CB): u.mem_map(b, 0x10000)
    u.mem_map(SP - 0x10000, 0x20000); u.mem_write(CB, b"\x70\x47\x00\xbf")
    for i in range(0x100):                     # stand-in for the liro.ko .init.data copy
        u.mem_write(STUB + 4 * i, b"\x70\x47\x00\xbf")
        u.mem_write(SVC + 4 * i, struct.pack("<I", (STUB + 4 * i) | 1))
    st = {"calls": [], "mmio": [], "regs": {}, "busy": {}, "cb": []}
    def svc(uc, addr, size, _):
        name = NAMES.get(addr - STUB, hex(addr - STUB)); a = [uc.reg_read(r) for r in ARGS]
        if name == "ref_sem": uc.mem_write(a[1] + 4, struct.pack("<I", refsem_count))
        st["calls"].append((name, a[0], a[1])); uc.reg_write(UC_ARM_REG_R0, 0)
    u.hook_add(UC_HOOK_CODE, svc, begin=STUB, end=STUB + 0x400)
    u.hook_add(UC_HOOK_CODE, lambda uc, a, s, _: st["cb"].append(uc.reg_read(UC_ARM_REG_R0)), begin=CB, end=CB + 1)
    def rd(uc, off, size, page):                # register file; +0x110 bit 0 reads busy for N reads after a start
        a = page + off; v = st["regs"].get(a, 0)
        if busy_reads is not None and (off - 0x110) % 0x20 == 0 and 0x110 <= off < 0x200:
            v &= ~1
            if st["busy"].get(a, 0): st["busy"][a] -= 1; v |= 1
        if a in st.get("script", {}): v = st["script"][a]
        st["mmio"].append(("R", a, v)); return v
    def wr(uc, off, size, value, page):
        a = page + off; st["regs"][a] = value; st["mmio"].append(("W", a, value))
        if busy_reads is not None and (off - 0x110) % 0x20 == 0 and 0x110 <= off < 0x200 and value & 1:
            st["busy"][a] = busy_reads
    for page in (0xF0102000, 0xF0103000): u.mmio_map(page, 0x1000, rd, page, wr, page)
    return u, st

def call(u, fn, *args, limit=20_000_000):
    for r, v in zip(ARGS, args): u.reg_write(r, v & 0xFFFFFFFF)
    u.reg_write(UC_ARM_REG_SP, SP - 0x100); u.reg_write(UC_ARM_REG_LR, SENT | 1)
    try: u.emu_start(fn | 1, SENT, count=limit); err = None
    except UcError as e: err = str(e)
    r0 = u.reg_read(UC_ARM_REG_R0)
    return hex(u.reg_read(UC_ARM_REG_PC)), err, r0 - (1 << 32) if r0 >> 31 else r0

W = lambda st: [(hex(a), hex(v)) for op, a, v in st["mmio"] if op == "W"]

u, st = machine()                               # open: semaphore poll, unit enable
print("open(14)", call(u, 0x63A5A73C, 14), st["calls"], W(st))      # twai_sem(30, 0); 0xf0103030=1, 0xf0103034=0
u, st = machine()
u.mem_write(SCR, bytes([(3 << 2) | 3, 4, 13, 0]))                  # set_func(5, {mode 3, b1 4, b2 13}, cb)
print("set_func", call(u, 0x63A5A844, 5, SCR, CB | 1), W(st)[-3:])  # ..., 0xf01021ac=0x80000000, 0xf01021b0=0x101d91a
u, st = machine()
u.mem_write(INUSE + 6, b"\x01"); u.mem_write(SCR, bytes([1, 0, 0, 0])); call(u, 0x63A5A844, 6, SCR, 0)
st["mmio"].clear(); u.mem_write(SCR + 0x20, struct.pack("<III", 0x0D000000, 0x05000000, (0x1000 << 8) | 0xFF))
print("set_start", call(u, 0x63A5A9D8, 6, SCR + 0x20), W(st))       # +0x1c0 src, +0x1c4 dst, +0x1cc 0x1c4bf000, +0x1c8 0, +0x1d0 bit0
u, st = machine(busy_reads=2)                    # synchronous copy helper on channel 6
r = call(u, 0x63D79FB2, 0, 0x0D000000, 0x05000000, 0xCEE64)
starts = sum(1 for op, a, v in st["mmio"] if op == "W" and a == 0xF01021D0 and v & 1)
ctl = {hex(v) for op, a, v in st["mmio"] if op == "W" and a == 0xF01021CC and v}
print("copy", r, starts, sorted(ctl), [c[0] for c in st["calls"]])  # 52 starts, {0x1c489000, 0x1c489b99}
u, st = machine()                                # ISR stub for channel 6 with pending and +0x0c bits set
st["script"] = {0xF0102000: 1 << 6, 0xF010200C: 1 << 6}; u.mem_write(CBT + 4 * 6, struct.pack("<I", CB | 1))
print("isr6", call(u, 0x63D7A0BA), st["cb"], W(st))                 # cb(1); 0xf01021d0=0, 0xf0102008=0xf0102010=0x40
u, st = machine()                                # client 0x6375f04c: one-segment chain on channel 7
u.mem_write(INUSE + 7, b"\x01"); u.mem_write(SCR + 0x100, struct.pack("<I", 7))
u.mem_write(SCR + 0x200, struct.pack("<IIII", SCR + 0x240, 0, 0, 0)); u.mem_write(SCR + 0x240, struct.pack("<III", 0x05000000, 0x0D000000, 0x100))
print("chain", call(u, 0x6375F04C, SCR + 0x100, SCR + 0x200, 1), st["calls"])  # fault at 0x63a5acd6 after cache_flush_range(0, 0xf0)
```

The scenario harness behind section 3 adds named stubs for every slot in section 1, scripted ref_sem counts, a per-instruction hook for branch coverage and the scenario list above. The client census and the reference scans are capstone and byte scans over the same image.
