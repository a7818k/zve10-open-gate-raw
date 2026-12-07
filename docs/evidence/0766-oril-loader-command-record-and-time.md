# E0766 — ILCE-6400 loader, copy, command record, task services and time readout

2026-11-28. Offline analysis of the packaged ILCE-6400 2.00 firmware. All addresses are image virtual addresses unless qualified by an ELF section. The module is relocatable.

| Input | SHA-256 |
| --- | --- |
| av-cam.bin | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| liro.ko | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| vmlinux.bin | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |

## Loader entry and the RW copy

The module's tsk_entry checks the ORIL magic and version 4 at `.init.text+0x294..0x2b0`. After preparing the descriptor described in [E0765](0765-oril-header-loader-roles.md), it calls the header's +0x0c entry, and tsk_entry_2nd calls the +0x10 entry. Two original ARM slices, `.init.text+0x434..0x440` and `.text+0xb44..0xb50`, were replayed with r4 pointing to a fixture whose +0x2c word holds the ORIL base. Starting with a nonzero r0, both calls established r0=0, ARM state, and the expected target (0x635c6044 and 0x635c6058 respectively). Other incoming registers are outside the observed argument contract.

Starting independently at the image base 0x635c6000 exercises a different path. The ARM branch to +0x30 writes one byte, 0xff to 0xfff07d21, then transfers to 0xffff0000 in ARM with r0=0xffff0000 and r1=0xff. The probe supplied a scratch page for the store and stopped before executing the external target. Its hardware meaning and a physical reset handoff remain open.

| Path | Source VA | Destination VA | Size | Evidence |
| --- | --- | --- | ---: | --- |
| entry(pre), work DMA | 0x644d3380 | 0x645acf00 | 0xcee64 | E0640 recorded 52 programmed chunks, with physical addresses advancing by 0x4000 for each full chunk. E0644 confirmed the stock entry(pre) path. |
| suspend, CPU | 0x645acf00 | 0x644d3380 | 0xcee64 | Original Thumb 0x635dcab8..0x635dcac6 established the ARM call arguments. The full ARM copy read the high buffer and wrote the low buffer. |

For the CPU path, seed r4 with the word at 0x635dcae4 plus 0x635dca9c, as produced by its PIC setup. The preceding 0x635dcaa8..0x635dcab4 window formed (0x6403a000, 0, 0x497a26) for the fill. The copy window then formed (destination, source, length) for 0x63ab8098. Replay the latter ARM routine with mapped original code, a stack and separate scratch buffers at those addresses. Seeding the source with a repeating 251-byte pattern and the destination with 0xcc gave exactly 847,460 matching bytes. Both destination guard bytes and the source were preserved. The register setup windows stopped at the callee entry. The separate full copy used a 400,000-instruction ceiling and returned to LR. [E0640](0640-a6400-work-dma-0xf0102000-contract.md) and [E0644](0644-a6400-liro-ram-section-is-avcam-data.md) supply the prior QEMU observations for startup. The role of the data's later consumers is open.

## Command-record contract

The Thumb lookup at 0x63bdb174 compares r0 with a little-endian halfword at 0x645773c8 + 16 × index. It scans 285 rows. A bounded run from the original entry for **every stored ID** returned its own index (0..284). Each call had an independent stack/return sentinel and a 3,000-instruction limit. The static miss path calls the logger and then returns 0xffff. The miss logger was outside the replay.

| Offset | Original consumer |
| --- | --- |
| +0x00 | Lookup reads the low halfword as command ID. |
| +0x04 | Thumb handler pointer. Both dispatch paths pass the original message pointer in r0. |
| +0x08 | Unsigned policy byte (0 or 1 in this image). At 0x63be0d56..0x63be0d60 zero selects the additional call at 0x637b16c0 before returning 1. |
| +0x09 | Mutable byte passed as r1 to the first callback. The helper at 0x63bdfbb0 sets it to 1 for a looked-up record. The post-handler call at 0x63be06e0 can clear it. |
| +0x0c | First Thumb callback, called with the message in r0 and the +9 byte in r1. Both paths then call the +4 handler regardless of the callback's r0 return value. |

For a second test, call 0x63be0c88 with r0=0x40bd and r1 pointing at a scratch message. Original execution stopped at the first callback (0x63bd9248, r0=message, r1=0) for row 0xa6. Starting the next window at 0x63be0cac, with the preserved row/message registers, reached the second callback (0x63be0648, r0=message). No callback response was injected. The message-based dispatcher at 0x63be0cd4 independently confirms the offsets at 0x63be0d42 through 0x63be0d56. These results describe record dispatch. Each callback's application behavior requires its own evidence.

Phase 0 generated the S1B and SQLite columns named checker and flag in reversed order. The original record places the policy bytes at +8 and the pointer at +12. Use the raw row and the consumers above when reading that older index.

## Task services and timer

The paired module copies a 209-word service table into the image at 0x635c60d8. Its `.rel.init.data` entries identify the following offsets relative to that address.

| Service family | Offsets and symbol names |
| --- | --- |
| Task | +0x04 cre_tsk, +0x18 sta_tsk, +0x1c ext_tsk |
| Semaphore | +0x50 cre_sem, +0x5c sig_sem, +0x60 twai_sem |
| Event flag | +0x6c cre_flg, +0x78 set_flg, +0x80 twai_flg |
| Clock | +0xf8 get_tim |

The cre_tsk entry at `.text+0x264c` retains the ID from r0 and descriptor from r1 and requests a 152-byte object. The ext_tsk entry at +0x2a28 obtains the current task using CP15 c13. This locates the services. Scheduler transitions and object lifetimes remain open.

In get_tim at `.text+0x761c`, r0 is the output pointer. The original module calls hwtimer_read_clock, divides its unsigned 32-bit return by 1000 through __aeabi_uidiv, writes one word and returns zero. In the packaged kernel, hwtimer_read_clock at 0x60124cb4 obtains the CPU ID from the aligned stack's thread-info +0x14, selects the pointer at 0x604be020 + 20 × cpu, then reads its register at +0x0c. This defines a quantized 32-bit counter reading. Physical timer frequency and interrupt timing are separate properties.

The linked replay applied only the two R_ARM_CALL relocations at +0x762c and +0x7634 to the packaged kernel symbols 0x60124cb4 and 0x60258800. A pointer-only export search was ambiguous for the division routine. The kernel's own kallsyms table resolved the text symbol. With four CPU fixtures, each supplied counter sequence (0, 999, 1000, 0xfffffffe, 0xffffffff, 0) produced (0, 0, 1, 4294967, 4294967, 0). All 24 returned zero with a 400-instruction cap. Each counter was scratch memory. No clock advancement was synthesized.

## Reproduction

The entry addresses, register fixtures, bounds, and stop conditions above specify the Unicorn 2.1.4 windows. These commands independently expose the instruction and relocation evidence. Set image, module and kernel to the three extracted input paths.

```sh
python -m tools.research.bl_disasm dis 0x63bdb174 0x2a --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63be0c88 0x44 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63ab8098 0x50 --arm --base 0x635c6000 --file "$image"
llvm-objdump -dr "$module"
llvm-objdump -r --section=.init.data "$module"
python -m tools.research.decode_kernel_kallsyms --input "$kernel" --sha256 12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707 --output artifacts/analysis/packaged-kallsyms.json
```
