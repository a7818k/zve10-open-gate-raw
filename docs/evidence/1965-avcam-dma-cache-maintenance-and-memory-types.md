# E1965 - av-cam work-DMA cache maintenance: kernel service chain, memory types and path census

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network. av-cam addresses are av-cam virtual addresses, kernel addresses are vmlinux.bin virtual addresses (file offset 0 = `0x60108000`, the base E1906 established), and liro.ko offsets are `.text` offsets. Every execution below runs original av-cam, liro.ko and kernel instructions in Unicorn with constructed fixtures, which are listed under Assumptions. This record continues [E1907](1907-avcam-work-dma-completion-and-suspend-contract.md) (boot fill and copy, liro.ko cache services) and E1917 (pull request #303: runtime pbl_dmac driver and its 16 client functions). It addresses the cache-maintenance half of shard `S1A_oril_boot_rtos` ABI item `dma-coherency`.

| Input | SHA-256 |
| --- | --- |
| `nflasha3/av-cam.bin` (16,674,456 bytes, base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `nflasha3/vmlinux.bin` (4,085,888 bytes) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `nflasha15/kmod/dma330.ko` (only for section 4.4) | `85d9afcc357757b73bb59df0cea9d816fc120408b31828279256273fc2792039` |
| `nflasha3/initrd.img` and `nflasha7` copies of `kmod/dmac.ko`, identical (only for section 4.4) | `20c5a2d32e4efad40dbf84417deb276bba7da88734bdc420bbebe208df8fd1a3` |
| Phase 0 index `avcam_map.sqlite` (function extents) | local build, not committed |

Physical input used as data, not re-measured: the live `/proc/cmdline` memrsv entries recorded in [E0401](0401-usb-debugger-v2-ring-recover-and-mode-boundary.md) section 2 (`memrsv=1M@0 memrsv=0x8000@0xF00000 memrsv=0x1A5E000@0x02E68000 memrsv=0xA6EB000@0x09915000 memrsv=704M@0x14000000:uc`, `memrsv=14M@0x80000000:uc memrsv=242M@0x80e00000:uc`). That listing elides part of the command line with `...`.

Tools: Python 3.14.5, Unicorn 2.1.4, capstone (through `tools.research.bl_disasm` and scratch scanners), and `tools.research.decode_kernel_kallsyms` (24,600 symbols, identical to the table E1905 and E1906 used). Kernel function names below come from that table. Exported addresses were also checked against the kernel's `__ksymtab` {value, name} pairs. Map-first queries: `dma-coherency`, `cache_flush_range`, `arch_phys_to_cache` and `0x604d8ca0` (no map entry), `memrsv` (hardware-live C18, E0073), `PL310` (qemu-a6400 C24) and `coherent` (no related entry).

## 1. The two cache services, linked to the kernel

av-cam reaches both services through thunks that read `[GOT+0x6914]` (the ORIL header), header `+0x14`, then descriptor `+K` (E1907). The thunks used here, decoded from their starts:

| av-cam thunk | slot | target named by liro.ko `.rel.init.data` | BL/BLX/B.W callers in av-cam |
| --- | --- | --- | --- |
| `0x635dd7fc` (`ldr.w r3,[r3,#0x2fc]` at `0x635dd808`) | +0x2d8 | liro.ko cache_flush_range (`.text+0xa00`) | 69 |
| `0x635dd818` (`ldr.w r3,[r3,#0x300]` at `0x635dd824`) | +0x2dc | liro.ko cache_inv_range (`.text+0x9a4`) | 30 |
| `0x635dd834` / `0x635dd850` / `0x635dd86c` | +0x2e0 / +0x2e4 / +0x2e8 | kernel arch_phys_to_noncache `0x6011f130` / arch_phys_to_cache `0x6011f07c` / arch_va_to_phys `0x6011f410` | 59 / 77 / 55 |
| `0x635dd8a4` | +0x30c | kernel arch_phys_to_cachetype `0x6011ef9c` | 2 |
| `0x635dd8f8` / `0x635dd914` | +0x2f8 / +0x2fc | kernel outer_cache_fc_open `0x6011a4a0` / outer_cache_fc_close `0x6011a4cc` | 1 (`0x639258a2`) / 1 (`0x63922d08`) |

The liro.ko bodies (E1907) relocate to three kernel objects: `R_ARM_CALL arch_phys_to_cache` at +0x9b8 and +0xa14, and `R_ARM_ABS32 cpu_cache` (+0x9f8, +0xa54) and `outer_cache` (+0x9fc, +0xa58). In vmlinux.bin, `__ksymtab_cpu_cache` (`0x60473c28`) gives `cpu_cache` = `0x604c92a4` and `__ksymtab_outer_cache` (`0x60475d38`) gives `outer_cache` = `0x604c92d0`. Both hold only zero words in vmlinux.bin, so their contents come from boot code:

- **cpu_cache.** setup_arch `0x60491a58..0x60491aa0` copies 10 words from `[proc_info+0x30]` to `0x604c9288+0x1c` = `cpu_cache`. The first proc_info record (`0x603c7ae8`) matches MIDR `0x410fc050` under mask `0xff0ffff0` (Cortex-A5) and its `+0x30` is `0x604b4a90`, whose words are v7_flush_icache_all ... v7_dma_flush_range. So `cpu_cache+0x10` = v7_coherent_kern_range `0x60119de4` and `cpu_cache+0x1c` = v7_dma_map_area `0x60119f48`. The replay ran that copy block from `0x60491a58` with r4 = `0x603c7ae8` and read back these values. E1907 had inferred this table.
- **outer_cache.** cxd900x0_map_io calls l2x0_init(`0xF8002000`, `0x2400000`, `0xF0000`) at `0x60495698` unless the word `0x604f81ac` (set by the `l2off` parameter, setup_l2off `0x604955c8`) is non-zero. l2x0_init stores `+0x00` l2x0_inv_range `0x6011a8f8` (`0x60495084`), `+0x04` l2x0_clean_range `0x6011a82c` (`0x60495090`), `+0x08` flush_range, `+0x0c` flush_all, `+0x10` clean_all, `+0x14` inv_all, `+0x18` disable, `+0x1c` cache_sync and `+0x20` = 0. The replay ran l2x0_init and read the same words back. This resolves the member order that E1907 recorded as inferred. VA `0xF8002000` is identity-mapped by the cxd900x0_map_io iotable row {`0xf8000000`, pfn `0xf8000`, `0x100000`} at `0x604b4b20`.

Resulting operations (kernel code; every instruction of these routines executed in the replay, section 6):

| Service | Route | L1 (32-byte lines in the replay) | Outer PL310 at `0xF8002000` |
| --- | --- | --- | --- |
| cache_flush_range(pa, n) | va = arch_phys_to_cache(pa); 0 returns at once. v7_dma_map_area(va, n, 1) takes the clean branch (`teq r2,#2` at `0x60119f4c`). | v7_dma_clean_range: DCCMVAC (`mcr p15,0,r0,c7,c10,1`, `0x60119efc`) from va&~31 while below va+n, then DSB. | l2x0_clean_range(pa, pa+n): line PA to `+0x7B0` (`0x6011a880`) from pa&~31 while below pa+n, in 0x400-byte blocks, then `+0x730` = 0 (`0x6011a8e4`) and DSB. If n is at least the L2 size word (`0x604f7820+0x14`), l2x0_clean_all runs instead (`0x6011a854`): `+0x7B8` = (way<<28) + (set<<5) for every way and set. |
| cache_inv_range(pa, n) | Same conversion. v7_dma_map_area(va, n, 2) takes the invalidate branch. | v7_dma_inv_range: DCCIMVAC (c7,c14,1) on the first line if va is unaligned (`0x60119eb8`) and on the line holding va+n if va+n is unaligned (`0x60119ec4`), then DCIMVAC (c7,c6,1, `0x60119ec8`) from va&~31 while below (va+n)&~31, then DSB. | l2x0_inv_range(pa, pa+n): `+0x7F0` on an unaligned first line (`0x6011a920`) and an unaligned last line (`0x6011a990`), `+0x770` on the lines between (`0x6011a9fc`), then `+0x730` = 0 and DSB. There is no whole-cache fallback. |

So "flush" in the service name is a clean to the point of coherency in both levels, and "inv" is an invalidate whose partial edge lines are cleaned and invalidated. L1 always runs before L2. Replayed examples (av-cam thunk -> liro.ko -> kernel):

| Call | Observed operations |
| --- | --- |
| flush(`0x044d3380`, 0x100) | DCCMVAC x8 at `0x644d3380..0x644d3460`, DSB, `+0x7B0` x8 at `0x044d3380..0x044d3460`, `+0x730` = 0 |
| flush(`0x044d3384`, 0x40) | DCCMVAC x3 (`0x644d3380`, `..3a0`, `..3c0`), `+0x7B0` x3, sync |
| inv(`0x044d3384`, 0x40) | DCCIMVAC `0x644d3380`, `0x644d33c0`; DCIMVAC `0x644d3380`, `0x644d33a0`; DSB; `+0x7F0` `0x044d3380`, `0x044d33c0`; `+0x770` `0x044d33a0`; sync |
| flush(`0x044d3380`, 0x80000) with the 512 KiB L2 fixture | DCCMVAC x16,384, then `+0x7B8` x16,384 (index/way, last `0x7000ffe0`); with 0x7ffe0 bytes, `+0x7B0` x16,383 |
| inv(`0x044d3380`, 0x80000) | DCIMVAC x16,384, `+0x770` x16,384 |
| flush and inv on PA `0x20200000`, inv on `0x80000040` | one printk `<3>ERROR:%s:pa=0x%08lx` (arch_phys_to_cache, the PA), no CP15 operation, no PL310 write |

L2 throttle. outer_cache_fc_open/close increment and decrement the word `0x604f7820` with LDREX/STREX (`0x6011a4b0`, `0x6011a4dc`). While it is positive and `0x604f7838` (kernel parameter `cache_l2x0.wait`) is non-zero, each PL310 line write of a task whose word at task+0x30 is below `0x604cec68` (parameter `cache_l2x0.prio`, image value 0xa0) is followed by __udelay(wait) (`0x6011a88c..0x6011a8c0`, and the three matching blocks in l2x0_inv_range). Replayed with wait = 5: task word 0x50 gave one __udelay(5) per line, 0xb0 gave none. [E0638](0638-qemu-handover-guard-cache-mmu-teardown.md) reports `cache_l2x0.wait=3` in the command line it used. The live values are not established here.

## 2. Address conversions and memory types

The four kernel conversions, decoded and replayed (section 6 lists the inputs):

| Function | Accepts | Returns |
| --- | --- | --- |
| arch_phys_to_cache `0x6011f07c` | PA in [0, lim0) or [0x80000000, lim1) | PA + 0x60000000 or PA + 0x20000000 |
| arch_phys_to_noncache `0x6011f130` | PA in [lim0, 0x40000000), [lim1, 0x90000000) or [0xFE000000, 0xFF000000) | PA + 0x60000000, PA + 0x20000000, or PA |
| arch_va_to_phys `0x6011f410` | VA in [0x60000000, 0xA0000000), [0xA0000000, 0xB0000000) or [0xFE000000, 0xFF000000) | VA - 0x60000000, VA - 0x20000000, or VA |
| arch_phys_to_cachetype `0x6011ef9c` | any | 0x11 below lim0 (bank 0) or lim1 (bank 1), 0x12 from the limit to 0x3fffffff or 0x8fffffff and for 0xFE000000..0xFEFFFFFF, else 0 |

Outside the accepted ranges the first three print `<3>ERROR:%s:pa=0x%08lx` (or `va=`) and return 0. With `adrs_conv.debug` (`0x604f81a4`) = 1 they also call __backtrace. With 2 they call __backtrace and then store to address 0 (`0x6011f0f4`); the replay stopped there with an unmapped write. The debug values were replayed on arch_phys_to_cache only; the other two functions have the same blocks (`0x6011f18c..0x6011f1b8`, `0x6011f470..0x6011f49c`). Argument 0 is special: if `adrs_conv.null` (`0x604f81a0`) is non-zero, they return 0 at once with no message (`0x6011f088..0x6011f09c` in arch_phys_to_cache). If it is 0, PA 0 goes through the range checks, and arch_phys_to_cache(0) returns `0x60000000`. Both words lie past the end of vmlinux.bin (`.bss`) and are module parameters (`__param_null` `0x6048bfb8`, `__param_debug` `0x6048bfc8`), so they are 0 unless the command line sets them.

lim0 and lim1 are the words `0x604d8ca0` and `+4`. The image holds 0x40000000 and 0x90000000 there, and `+8`/`+0xc` hold the matching VA limits. Among the 12 PC-relative loads of the literal `0x604d8ca0` in vmlinux.bin, only the two in parse_memrsv_hook `0x60495530` are followed by stores into the structure (`0x60495578`, `0x60495584`, `0x604955ac`, `0x604955b8`). The other ten are in the conversion family `0x6011eea4..0x6011f410`. The early parameter `memrsv` (parse_memrsv `0x60492d54`) parses `size[@start][:attr[,attr]]`. The attribute `device` gives type 0 (`0x60492ddc..0x60492dec`), `uc` gives the type held at `0x604f77e8` (`0x60492dfc..0x60492e10`), and `ssboot=discard` sets a flag. Without an attribute the type is 9 (`0x60492dbc`). The word `0x604f77e8` is `.bss` (offset +0xc of the structure at `0x604f77dc`). Among the code that loads `0x604f77dc` from a literal pool, only setup_uc_memtype `0x60494204` stores at +0xc (`0x60494268`). It is the handler of the early parameter `mt_uc=` and accepts only a value for which get_mem_type returns non-null. parse_memrsv stores {start, size} at `0x604fedc4+8*i` and the type at `0x604f7788+8*i`, and calls the hook at `0x60492eb8`. The hook lowers lim0 (bank 0) or lim1 (bank 1) to the start of an entry only when 1<<type is in mask `0x14819` (types 0, 3, 4, 11, 14 and 16; literal at `0x604955c0`).

Mapping. paging_init maps every lowmem bank with create_mapping type 9 (`0x60494bcc..0x60494bd4`). It uses type 8 for the high vectors and 7 for the low vectors (`0x60494cc0`, `0x60494ce4`), which matches the upstream ARM numbering in which 9 is MT_MEMORY (normal, cacheable). For each memrsv entry inside the bank it sets up, bootmem_init calls reserve_bootmem_node (`0x604932e4`). For an entry whose type is not 9 (`0x604932ec`), it checks 1 MiB alignment of start and size (`0x604932f4..0x60493308`) and calls create_mapping with {start + 0x60000000 or + 0x20000000, start>>12, size, type} (`0x6049330c..0x60493338`). Type-9 entries are not remapped and keep the cacheable lowmem mapping.

Replay with the E0401 entries in their order (mt_uc left at its `.bss` value 0): parse_memrsv returned 0 seven times, the recorded types were 9, 9, 9, 9, 0, 0, 0, and the limits became lim0 = `0x14000000`, lim1 = `0x80000000` (VA limits `0x74000000`, `0xa0000000`). With those limits:

| PA | arch_phys_to_cache | arch_phys_to_noncache | cachetype |
| --- | --- | --- | --- |
| `0x035c6000` (av-cam header, loaded there per [E0521](0521-qemu-a6400-main-firmware-boots-to-avcam.md)), `0x0403a000`, `0x044d3380`, `0x13ffffe0` | PA + 0x60000000 | error, 0 | 0x11 |
| `0x14000000`, `0x20200000`, `0x3fffffff` | error, 0 | PA + 0x60000000 | 0x12 |
| `0x80000000`, `0x8fffffff` | error, 0 | PA + 0x20000000 | 0x12 |
| `0x40000000`, `0x90000000`, `0xff000000` | error, 0 | error, 0 | 0 |

Consequences for the ABI. The av-cam window lies inside `memrsv=0x1A5E000@0x02E68000` (type 9), so Linux maps it as cacheable lowmem at VA = PA + 0x60000000. arch_va_to_phys through the av-cam thunk `0x635dd86c` returned `0x0403a000`, `0x044d3380` and `0x045acf00` for the three boot conversions, which equals the VA - 0x60000000 fixture E1907 used. The 704 MiB pool at `0x14000000` and all of bank 1 are remapped with the uc type. With these limits, cache_flush_range and cache_inv_range on any PA there print one error and perform no maintenance. If an `mt_uc=` value outside the hook mask were set, the limits would not move. The elided part of the E0401 command line leaves `mt_uc`, `adrs_conv.null`, `adrs_conv.debug`, `cache_l2x0.wait` and `cache_l2x0.prio` unknown for the live body.

av-cam address-kind helper `0x63c01d7c(addr, kind, sel)`, replayed into the kernel conversions (same branches as E1907's static list):

| kind | sel 0 | sel 1 | sel 2 | sel 3 |
| --- | --- | --- | --- | --- |
| 0x10 | 0 | addr | arch_phys_to_cache (`0x63c01db2`) | arch_phys_to_noncache (`0x63c01db6`) |
| 0x11 | addr | 0 | arch_phys_to_cache | arch_phys_to_noncache |
| 0x12 | arch_va_to_phys (`0x63c01d9e`) | arch_va_to_phys | 0 | 0 |
| other | 0 | 0 | 0 | 0 |

Examples: (`0x044d3380`, 0x10, 2) -> `0x644d3380`; (`0x20200000`, 0x10, 3) -> `0x80200000`; (`0x20200000`, 0x10, 2) -> 0 with the error message; (`0x74200000`, 0x12, 1) -> `0x14200000`. The wrapper `0x63c01dc2` (BL `0x635dd8a4` at `0x63c01dc4`) returned 0x11 for `0x044d3380`, 0x12 for `0x20200000`, `0x80000000` and `0xfe000000`, and 0 for `0x40000000`. The kind values 0x11 and 0x12 are the values arch_phys_to_cachetype returns.

## 3. No CP15 maintenance instruction in av-cam

A scan of the code region `0x635c6000..0x63dd6000` at every halfword found 155 Thumb-2 MCR/MRC encodings with coprocessor 15. Decoded linearly from their Phase 0 function starts, 78 fall on instruction boundaries. 77 of these have Rt = PC, and the remaining one (`0x6378a312`) is a literal word after the `bx lr` at `0x6378a30e`. Encodings with opc1 0 and CRn 7 (the cache and branch-predictor maintenance group) number three at any halfword (`0x638a4a78` c7,c15,7, `0x63dcb280` c7,c9,7 and `0x63dcd8aa` c7,c6,7, all with Rt = PC). A scan of every 4-byte-aligned ARM word found one (`0x63946614`, c7,c2,3). None of the four is a defined ARMv7 maintenance operation. No other CP15 c7 maintenance encoding exists in the code region by these two scans. av-cam therefore performs cache maintenance only through the services of section 1. The 92 DSB/DMB encodings in the code region (any halfword) lie in 44 functions, none of them a work-DMA client or driver function.

## 4. Maintenance on the work-DMA and fill paths

### 4.1 Boot fill and copy (entry(pre))

The fill target `0x0403a000..0x044d1a26`, the copy source `0x044d3380..0x045a21e4` and the destination `0x045acf00..0x0467bd64` (E1907) all lie in the type-9 av-cam reserve and have cachetype 0x11. Before entry(pre), liro.ko's only maintenance is `cpu_cache+0x10` over the loaded image (E1907). That pointer is v7_coherent_kern_range. Replayed on a 0x100-byte window, it issued DCCMVAU (c7,c11,1) x8, DSB, ICIMVAU (c7,c5,1) x8, BPIALLIS (c7,c1,6), DSB and ISB. That is a clean to the point of unification and an instruction-side invalidate. There is no clean to the point of coherency, no PL310 operation, and no invalidate of the fill target or copy destination after either engine finishes: av-cam issues none (E1907 and section 3), and E1907 found no other maintenance call on the liro.ko loader path.

### 4.2 Runtime driver and clients

The pbl_dmac driver itself issues no maintenance (E1917). Census over the whole-image BL/BLX/B.W call graph (section 5): only three functions reach both a cache-service thunk and a pbl_dmac entry within two call levels: `0x6375f04c` and its B.W callers `0x63cd0418` and `0x63cd043a`. Within three levels, the callers of those two (`0x63903614` B.W at `0x63903696`, `0x639219b4` BL at `0x63921a0e`) join, and all five reach only cache_flush_range. No function reaches both cache_inv_range and a pbl_dmac entry within three levels.

- **Chain client `0x6375f04c`** (linked replay, E1917's one-segment fixture on channel 7). Order: set_func (BL `0x6375f142`), then cache_flush_range (BL `0x6375f168`), then set_sc_start (BL `0x6375f170`). The flush argument is helper(obj+0x10, 0x12, 3), which returns 0 (kind 0x12 has no sel 3). With adrs_conv.null = 0 the kernel cleaned DCCMVAC `0x60000000..0x600000e0` (8 lines) and PL310 `+0x7B0` PA `0x0..0xe0`, then synced. That is PA 0, not the node array. With adrs_conv.null = 1 nothing was issued. Both runs then stopped at `0x63a5acd6` reading VA 4, as in E1917. Nothing follows completion.
- **SIO channel pair.** `0x63829278` (Phase 0 extent `0x6382927e`; channel 0, buffer as destination) and `0x63829604` (channel 1, buffer as source) pass their memory-side address through `0x63d0cb9a` (a single `bx lr`, BLs at `0x638292e0` and `0x6382965e`) into set_start (`0x63829316`, `0x638296a6`) unchanged. Neither body calls a cache service (E1917 also checked their direct callees). The same module has two buffer helpers. `0x63d0cb9e` gets {PA, size} through `0x63827eb8` (Backup_read ids `0xfa0112` at `0x63827ec2` and, only when that value is non-zero, `0xfa00ab` at `0x63827ed2`), converts with helper(PA, 0x10, 2) (`0x63d0cbb6`) and clears the cached view with `0x63ab877c` (`0x63d0cbc4`). `0x63d0cbd0` calls cache_flush_range(PA, size) (`0x63d0cbe4`). Replayed with PA `0x04000000`: the clear returned VA `0x64000000`, and the flush cleaned 8 L1 and 8 PL310 lines. With PA `0x20200000`: the flush printed the error and did nothing, and the clear converted to 0 and faulted writing VA 0 inside `0x63ab877c` (`0x63ab87b8`). The flush helper is called once, from `0x63860722` through `0x63d12c76`. The channel-1 start is reached from `0x638595b2` through the veneer `0x63d12c3e`. Their run-time order was not established.
- The other client functions of E1917 (`0x63a5d40c`, `0x63a5d4fc`, `0x63a5d730`, `0x63a5d81c`, `0x63d6e856`, `0x63d6e88e`, `0x63d0cc2c`, `0x63d0cd46`, `0x63a10bd4`, `0x636505dc`) and the message-queue copy were not followed to their buffer owners in this record. None of them reaches a cache-service thunk within three levels of the direct call graph. Calls through function pointers are not covered.

### 4.3 Fill-engine register blocks at run time

The rows 41 and 42 of the {block, register block, id} table at `0x63e2374c` ({`0xF30A1000`, `0xF30A1200`, 0} and {`0xF30A1000`, `0xF30A1280`, 0x101}, E1917) sit among rows of the same shape for other units (`0xF3501000`, `0xF30B1000`, `0xF31A1000`, `0xF31B1000`, `0xF31C1000`, ...). 28 functions in `0x639af9dc..0x639b1130` load the table base through GOT offset 0x8ed8 (43 sites). The first, `0x639af9dc`, indexes it by `r0*12` (`mla` at `0x639af9e8`). Only 3 of the 28 have direct BL/B.W callers (`0x639af9dc` 1, `0x639aff60` 4, `0x639b0480` 60). None of those 65 call sites loads an immediate into r0 for the call. A 12-byte look-back finds `movs r0,#imm` before `0x63d4e0a4`, `0x63d4e0ae`, `0x639b096a`, `0x639b0d22` and `0x639b0fc2`, but each belongs to the preceding function (`0x63d4e09c` and `0x63d4e0a8`, each followed by `pop {r3, pc}`) or to an intervening call (`0x639b095e` for BL `0x639b0960`, `0x639b0d18` for BL `0x639b0d1a`, `0x639b0fb6` for BL `0x639b0fba`), and r0 is then taken from a register (`0x639b0964`, `0x639b0d1e`, `0x639b0fbe`) or from the caller. No call site sets 41 or 42. None of the 28 functions calls a cache service directly. Whether rows 41 and 42 are programmed after boot is not established.

### 4.4 Domain note

av-cam also calls two other transfer services: dmac_mem_transfer_async (+0x2f4, thunk `0x635dd8c0`, 5 callers), defined in dmac.ko, and dma330_mem_transfer_async (+0x314, thunk `0x635dd8dc`, 1 caller), defined in dma330.ko. A scan of the 4-byte-aligned words of both modules found no `0xF0102000` or `0xF0103000` literal. Which engines they drive is not established here, and they are treated as outside this item. One caller, `0x639ad900`, calls cache_flush_range (`0x639ad94e`) before dmac_mem_transfer_async (`0x639ad956`).

## 5. Searches behind the "only", "no other" and "none" statements

- Call graph: every halfword of `0x635c6000..0x63dd6000` decoded as Thumb-2 T1 BL, T2 BLX and T4 B.W (T3 `B<c>.W` excluded from call edges), with the containing function from Phase 0 extents and callee starts normalised by up to 2 bytes (Phase 0 places some starts 2 bytes late, E1917). The downward closure of each of the 52,755 functions with at least one such call was intersected with {cache thunks} and {pbl_dmac open, set_func, set_start, set_sc_start, close and its two other entries, status and its wrapper, the channel-6 copy and its wrapper, the progress reader}. Indirect calls are not edges.
- Thunk caller counts: the same BL/BLX/B.W scan. The table-library rows: the same scan plus a look-back of up to 12 bytes for `movs/mov/movw r0,#imm`, checked against intervening writes to r0, calls and function boundaries (section 4.3).
- CP15: section 3. Barriers: halfword scan for `F3BF 8F4x/8F5x/8F6x`.
- Kernel writers of `0x604d8ca0`, `0x604f77dc+0xc` and `0x604f81a0`: aligned literal-word scan of vmlinux.bin, then every ARM `ldr rD,[pc,#]` that loads such a literal, then stores through rD in the next 11 instructions. Writers found: parse_memrsv_hook for `0x604d8ca0`, setup_uc_memtype for +0xc, none for `0x604f81a0` (its loads are in the conversion functions; the parameter core writes it through `__param_null`).
- Module definitions: ELF symbol tables of all 113 extracted `.ko` files for the two transfer services.

## 6. Replay coverage and repeatability

The scenario harness linked the av-cam image, liro.ko `.text` at `0x5f000000` (the placement E1905 used to keep BL offsets in range) and vmlinux.bin, ran the setup_arch copy, l2x0_init and parse_memrsv once per machine, and then ran: 122 conversion calls (16 PAs through three functions and 13 VAs through arch_va_to_phys, for adrs_conv.null 0 and 1) plus adrs_conv.debug 1 and 2; the 64 (addr, kind, sel) helper combinations, five cachetype-wrapper calls and three arch_va_to_phys thunk calls; 13 service cases plus 4 throttle cases; the chain client for null 0 and 1; the two SIO helpers for two PAs; and v7_coherent_kern_range. Instruction coverage: liro.ko cache_inv_range and cache_flush_range 21/21 each, v7_dma_map_area 4/4, v7_dma_clean_range 13/13, v7_dma_inv_range 18/18, v7_coherent_kern_range 27/27, l2x0_clean_range 49/49, l2x0_inv_range 93/93, l2x0_all_op 27/27, parse_memrsv_hook 36/36, arch_phys_to_cachetype 21/21, arch_phys_to_cache 40/41, arch_phys_to_noncache 39/45 and arch_va_to_phys 36/42. The unexecuted instructions are the self-branch after the forced fault (`0x6011f0f8`) and the adrs_conv.debug blocks of the last two functions, which were not run with debug set. Two complete runs produced byte-identical receipts (SHA-256 `8880538afa7a267060f4c236f8f14bcd4038d4cea296a0ce1ebf961763e845ba`).

## 7. Assessment against SPEC_READY

The repository marks a contract SPEC_READY when original instructions have been replayed over the whole contract, with only the Linux semantics behind the stubs left open (vector-3 and liro-rw-copy in E1907 and E0766, exit and timer-tick in E1905). For this item, the completion half was replayed in E1907 and E1917. For the cache-maintenance half, this record replays the services down to CP15 and PL310 operations, fixes the memory types, and shows that the boot path and the driver issue no PoC maintenance. The contract is still incomplete for three reasons: (1) the buffer ownership and maintenance of most runtime clients are not attributed (section 4.2), and the one client that flushes before starting a chain flushes PA 0 instead of its nodes; (2) the run-time use of the fill-engine register blocks is not established (section 4.3); (3) whether the work-DMA and fill engines observe data held in L1 or the PL310 cannot be decided offline, and the boot path depends on it (section 4.1). The item therefore stays DECOMPILED, and its shard entry is not changed by this record.

## Assumptions and fixtures

- Service slots other than those listed in section 1 are Thumb `bx lr` stubs returning 0. Backup_read writes a scripted value where stated. printk, __backtrace and __udelay are stubs that return 0 and record their arguments.
- The CTR read in the v7 routines returns the fixture `0x80038003` (32-byte D-cache lines). The hardware CTR was not read.
- PL310 fixture: cache ID `0x410000C8`, hardware aux `0x00060000` (8 ways of 64 KiB, so the L2 size word is 0x80000), control 0, and background-operation registers reading 0. The real way count and way size come from hardware straps that are not known offline, so the clean_all threshold is a fixture value.
- The memrsv strings are the E0401 values. mt_uc stays at its `.bss` value 0. The DMA pages in the chain-client run discard writes. The task word +0x30 and the current-task pointer are fixtures in the throttle cases.
- Unicorn executes the CP15 c7 operations without a cache model. The records show which operations the code issues, not their effect on data.

## Failures and corrections

- A first proximity census used undirected call-graph distance. Every caller of a cache thunk appeared two steps from `0x6375f04c` through the shared thunk node, so the result was meaningless and was discarded. The downward-closure census of section 4.2 replaced it.
- The first caller lookup for the table library found no callers, because Phase 0 starts most of those functions 2 bytes late. The lookup was repeated with the start minus 2.
- An attempt to run a scratch edit through a shell heredoc hung and was stopped. No receipt depended on it.
- Observation, not a correction: in the l2x0_init replay, l2x0_inv_all runs before l2x0_init stores the way count (`0x604950ac`), so with that `.bss` word at 0 the call wrote only the sync register.
- Precision on E1907: the outer_cache order (+0 inv_range, +4 clean_range) and the cpu_cache table are now read from l2x0_init and setup_arch, and the VA - 0x60000000 fixture equals arch_va_to_phys on `0x60000000..0x9fffffff`. Precision on E1917: cache_flush_range with PA 0 cleans 0xf0 bytes at VA `0x60000000` when adrs_conv.null is 0 and does nothing when it is set.

## Not established

- Whether the work-DMA (`0xF0102000`/`0xF0103000`) and fill-engine masters snoop L1 or read through the PL310, and therefore whether the boot fill and copy see stale lines.
- Buffer ownership, address kind and maintenance order for the clients listed in section 4.2, and the run-time order of the SIO flush helper against the channel-1 start.
- The callers of the message queue 0x7302f0 (outside av-cam or not found, E1917) and their maintenance practice.
- The live values of mt_uc, adrs_conv.null, adrs_conv.debug, cache_l2x0.wait and cache_l2x0.prio, the real L2 geometry and CTR, and whether `0x6375f04c` runs on the camera.
- Run-time use of the `0xF30A1200` and `0xF30A1280` register blocks after boot.

## Next boundary

Follow each remaining client function to the code that allocates its buffer, and record the address kind (0x10, 0x11 or 0x12 in the helper's terms) and the cachetype of the result. For the table library, trace the register-held row numbers back to their sources to decide whether rows 41 and 42 are used after boot. A live read of `/proc/cmdline` in full would fix the five parameters above.

## Reproduction

Set `image`, `module` and `kernel` to the extracted av-cam.bin, liro.ko and vmlinux.bin.

```sh
python -m tools.research.decode_kernel_kallsyms --input "$kernel" --sha256 12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707 --output kallsyms.json
python -m tools.research.bl_disasm dis 0x63c01d7c 0x5c --base 0x635c6000 --file "$image"   # address-kind helper
python -m tools.research.bl_disasm dis 0x635dd7fc 0x38 --base 0x635c6000 --file "$image"   # flush and inv thunks
python -m tools.research.bl_disasm dis 0x6375f04c 0x140 --base 0x635c6000 --file "$image"  # chain client
python -m tools.research.bl_disasm dis 0x63d0cb9e 0x4c --base 0x635c6000 --file "$image"   # SIO buffer helpers
llvm-objdump -dr --section=.text "$module"                                                 # cache_inv_range +0x9a4, cache_flush_range +0xa00
K="--arm --base 0x60108000 --file $kernel"
python -m tools.research.bl_disasm dis 0x6011ef9c 0x478 $K   # arch_phys_to_cachetype .. arch_va_to_phys
python -m tools.research.bl_disasm dis 0x60119de4 0x184 $K   # v7_coherent_kern_range .. v7_dma_unmap_area
python -m tools.research.bl_disasm dis 0x6011a4a0 0x5d0 $K   # outer_cache_fc_open .. l2x0_inv_range
python -m tools.research.bl_disasm dis 0x60494fc0 0x184 $K   # l2x0_init
python -m tools.research.bl_disasm dis 0x60492d54 0x1f4 $K   # parse_memrsv
python -m tools.research.bl_disasm dis 0x60495530 0x1b4 $K   # parse_memrsv_hook, setup_l2off, cxd900x0_map_io
python -m tools.research.bl_disasm dis 0x60491a58 0x50 $K    # setup_arch cpu_cache copy
python -m tools.research.bl_disasm dis 0x604932d0 0x80 $K    # bootmem_init memrsv remap
python -m tools.research.bl_disasm hex 0x603c7ae8 0x34 --base 0x60108000 --file "$kernel"   # Cortex-A5 proc_info
```

The replay below loads the three inputs from the paths the reader gives (`python -I e1965.py "$image" "$module" "$kernel"`, about 1 s). It runs the setup_arch copy, l2x0_init and parse_memrsv on the E0401 entries, prints the resulting pointers and limits, six PA conversions, flush and inv through the av-cam thunks, and the chain client for adrs_conv.null 0 and 1. The relocation offsets and names are the `.rel.text` entries of section 1. Its stdout was identical in two runs (SHA-256 `89e9056377f18eddb585e00690483c0d7fb6d3b72df706cd7e0724125388c1d1`). The other scenarios change only the arguments, the fixture words or the stub returns listed above. The scenario harness behind the section 6 receipt `8880538afa7a267060f4c236f8f14bcd4038d4cea296a0ce1ebf961763e845ba` is not included in this record, so that receipt cannot be reproduced from the record alone.

```python
import hashlib, struct, sys
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import *
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

IMG, KO, KER = (open(p, "rb").read() for p in sys.argv[1:4])     # av-cam.bin, liro.ko, vmlinux.bin
for b, h in ((IMG, "90d515cfec8b936f"), (KO, "72cb5700d34ecac6"), (KER, "12eeec829407595e")):
    assert hashlib.sha256(b).hexdigest().startswith(h)
BASE, KB, LIRO, STUB, SP, SENT, PL310 = 0x635C6000, 0x60108000, 0x5F000000, 0x20000000, 0x10001F00, 0x0F000000, 0xF8002000
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
k32 = lambda a: struct.unpack_from("<I", KER, a - KB)[0]
APC, NONC, VA2P, CTYPE, CPU_CACHE, OUTER = 0x6011F07C, 0x6011F130, 0x6011F410, 0x6011EF9C, 0x604C92A4, 0x604C92D0
for e, v in ((0x604733A0, APC), (0x604733C0, NONC), (0x60473C28, CPU_CACHE), (0x60475D38, OUTER)):
    assert k32(e) == v                                         # __ksymtab values of the liro.ko imports
PRINTK, UDELAY, BACKTRACE = 0x603C44B8, 0x60257EFC, 0x60256B78
sh, = struct.unpack_from("<I", KO, 0x20); n_sh, shstr = struct.unpack_from("<HH", KO, 0x30)
secs = [struct.unpack_from("<10I", KO, sh + 40 * i) for i in range(n_sh)]
nm = lambda s: KO[secs[shstr][4] + s[0]:].split(b"\0")[0]
t = [s for s in secs if nm(s) == b".text"][0]; text = bytearray(KO[t[4]:t[4] + t[5]])
for off, typ, tgt in ((0x9B8, 28, APC), (0xA14, 28, APC), (0x9F8, 2, CPU_CACHE), (0xA54, 2, CPU_CACHE), (0x9FC, 2, OUTER), (0xA58, 2, OUTER)):
    w = struct.unpack_from("<I", text, off)[0]                  # relocations named by .rel.text
    struct.pack_into("<I", text, off, (w & 0xFF000000) | (((tgt - LIRO - off - 8) >> 2) & 0xFFFFFF) if typ == 28 else tgt + w)
SLOT = {0x2D8: LIRO + 0xA00, 0x2DC: LIRO + 0x9A4, 0x2E0: NONC, 0x2E4: APC, 0x2E8: VA2P, 0x30C: CTYPE}
DEC = {i.address: i for i in Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(KER[0x60119C80 - KB:0x60119F70 - KB], 0x60119C80)}
OPS = {"c7, c10, #1": "DCCMVAC", "c7, c14, #1": "DCCIMVAC", "c7, c6, #1": "DCIMVAC", "c7, c11, #1": "DCCMVAU", "c7, c5, #1": "ICIMVAU"}

def machine(null=0):
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM); ev = []
    u.mem_map(0x60000000, 0x600000); u.mem_write(KB, KER)
    u.mem_map(BASE, 0x64700000 - BASE); u.mem_write(BASE, IMG)
    u.mem_map(LIRO, 0x10000); u.mem_write(LIRO, bytes(text))
    for b in (STUB, SENT, 0x10000000): u.mem_map(b, 0x10000)
    for i in range(0x100):                                      # stand-in for the liro.ko .init.data copy
        u.mem_write(STUB + 4 * i, b"\x70\x47\x00\xbf"); u.mem_write(0x635C60D8 + 4 * i, struct.pack("<I", SLOT.get(4 * i, STUB + 4 * i + 1)))
    def kstub(uc, a, s, _):                                     # printk / __udelay / __backtrace return 0
        if a == PRINTK: ev.append(("printk", bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R0), 24)).split(b"\0")[0].decode()))
        uc.reg_write(UC_ARM_REG_R0, 0); uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
    for a in (PRINTK, UDELAY, BACKTRACE): u.hook_add(UC_HOOK_CODE, kstub, begin=a, end=a)
    def cp15(uc, a, s, _):
        i = DEC.get(a)
        if i is None: return
        if i.mnemonic == "mrc":                                 # CTR fixture: 32-byte D-cache lines
            uc.reg_write(UC_ARM_REG_R3, 0x80038003); uc.reg_write(UC_ARM_REG_PC, a + 4)
        elif i.mnemonic.startswith("mcr"):
            z = uc.reg_read(UC_ARM_REG_CPSR) >> 30 & 1
            if i.mnemonic == "mcr" or z == 0:                   # only mcrne is conditional here
                reg = {"r0": UC_ARM_REG_R0, "r1": UC_ARM_REG_R1, "ip": UC_ARM_REG_R12}[i.op_str.split(", ")[2]]
                ev.append((OPS.get(", ".join(i.op_str.split(", ")[3:]), i.op_str), hex(uc.reg_read(reg))))
    u.hook_add(UC_HOOK_CODE, cp15, begin=0x60119C80, end=0x60119F70)
    regs = {0x0: 0x410000C8, 0x104: 0x00060000}                 # PL310 fixture: cache id, aux (8 ways x 64 KiB)
    u.mmio_map(PL310, 0x1000, lambda uc, o, s, _: 0 if o in (0x77C, 0x7BC, 0x7FC) else regs.get(o, 0), None,
               lambda uc, o, s, v, _: (regs.__setitem__(o, v), ev.append(("PL310+%#x" % o, hex(v)))), None)
    u.mem_write(0x604F81A0, struct.pack("<I", null))           # adrs_conv.null
    return u, ev

def call(u, fn, *a, thumb=False):
    for r, v in zip(ARGS, a): u.reg_write(r, v)
    u.reg_write(UC_ARM_REG_SP, SP); u.reg_write(UC_ARM_REG_LR, SENT | thumb)
    try: u.emu_start(fn | thumb, SENT, count=5_000_000); err = None
    except UcError as e: err = str(e)
    return hex(u.reg_read(UC_ARM_REG_R0)), hex(u.reg_read(UC_ARM_REG_PC)), err

def boot(u):
    u.reg_write(UC_ARM_REG_R4, 0x603C7AE8); u.reg_write(UC_ARM_REG_SP, SP)
    u.emu_start(0x60491A58, 0x60491AA4)                          # setup_arch: cpu_cache = Cortex-A5 proc_info->cache
    call(u, 0x60494FC0, PL310, 0x2400000, 0xF0000)               # l2x0_init as cxd900x0_map_io calls it
    for i, s in enumerate(("1M@0", "0x8000@0xF00000", "0x1A5E000@0x02E68000", "0xA6EB000@0x09915000",
                           "704M@0x14000000:uc", "14M@0x80000000:uc", "242M@0x80e00000:uc")):
        u.mem_write(0x10008000 + 64 * i, s.encode() + b"\0"); call(u, 0x60492D54, 0x10008000 + 64 * i)   # parse_memrsv

r32 = lambda u, a: struct.unpack("<I", u.mem_read(a, 4))[0]
u, ev = machine(); boot(u)
print("cpu_cache+0x1c", hex(r32(u, CPU_CACHE + 0x1C)), "outer_cache+0/+4", hex(r32(u, OUTER)), hex(r32(u, OUTER + 4)))
print("limits", [hex(r32(u, 0x604D8CA0 + 4 * i)) for i in range(4)], "types", [r32(u, 0x604F7788 + 8 * i) for i in range(7)])
for pa in (0x035C6000, 0x044D3380, 0x13FFFFE0, 0x14000000, 0x20200000, 0x80000000):
    print("pa %#x" % pa, "cache", call(u, APC, pa)[0], "noncache", call(u, NONC, pa)[0], "type", call(u, CTYPE, pa)[0])
for args in ((0x044D3380, 0x100, 0x635DD7FC), (0x044D3384, 0x40, 0x635DD818), (0x20200000, 0x40, 0x635DD7FC)):
    ev.clear(); r = call(u, args[2], args[0], args[1], thumb=True)
    print("flush" if args[2] == 0x635DD7FC else "inv", hex(args[0]), hex(args[1]), r[1:], ev)
for null in (0, 1):                                              # chain client 0x6375f04c, E1917 one-segment fixture
    u, ev = machine(null); boot(u); ev.clear(); S = 0x10004000
    u.mem_write(0x64496C2E + 7, b"\x01"); u.mem_write(S + 0x100, struct.pack("<I", 7))
    u.mem_write(S + 0x200, struct.pack("<4I", S + 0x240, 0, 0, 0)); u.mem_write(S + 0x240, struct.pack("<3I", 0x05000000, 0x0D000000, 0x100))
    for p in (0xF0102000, 0xF0103000): u.mmio_map(p, 0x1000, lambda uc, o, s, _: 0, None, lambda uc, o, s, v, _: None, None)
    print("chain null=%d" % null, call(u, 0x6375F04C, S + 0x100, S + 0x200, 1, thumb=True)[1:], ev)
```

The scenario harness behind sections 1, 2, 4 and 6 adds the remaining cases, a Backup_read fixture, the throttle fixtures and an instruction-coverage hook. The census and the CP15 scans are capstone and byte scans over the same image.
