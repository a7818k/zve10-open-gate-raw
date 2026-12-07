# E8144 — The stock kernel mapping for 0xfc0e1100

ILCE-6400 2.00 `vmlinux.bin`, SHA-256
`12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707`,
loaded at `0x60108000`. The module corpus contains 107 unique SHA-256
identities among 113 files in the updater's application partition,
root filesystem and initramfs. The last two include six additional
module identities: devno, dmac, emmc, ldec, lld and nand. The digest of
the sorted, newline-terminated list of all 107 hexadecimal SHA-256
identities is `e75878d80fe08d38882db305c21ebbc8f6bb81f6d5892dae1686e3de17520317`.

```sh
python -m unittest -v tests.test_dfeout_standalone_kernel_mapping
```

Both tests passed with the local firmware, Unicorn 2.1.4 and Capstone 5.
The test obtains the board entry and mapping routine from the stock kernel
kallsyms. Original Cortex-A9 ARM code runs from `cxd900x0_map_io`
(`0x60495638`) across its call to `iotable_init` (`0x604943b8`). All eight
rows at `0x604b4af0..0x604b4b60` enter `create_mapping` (`0x601183d0`).
The run reaches `0x6049567c`, immediately after the original call returns.
There are zero stubbed calls. The fixture supplies RAM including cleared
page-table storage and a stack. This does not execute the rest of board
initialization. An exploratory continuation beyond the measured interval
ended at an unrelated board-peripheral read at `0x60494fd8`, address
`0xf8002000`.

Descriptor 5 supplies VA `0xfa000000`, PFN `0xfa000`, length `0x04000000`.
For the 1 MiB section at `0xfc000000`, the original mapping code stores
`0xfc010402` to first-level descriptor address `0x60107f00` at PC
`0x6011868c`. With descriptor type 2, the base comes from bits 31:20
and the section offset comes from the virtual address. Consequently the
specific VA **0xfc0e1100 maps to PA 0xfc0e1100**. E8136 independently
checks the retained successful zero-valued 256-byte physical read
starting at that address. The kernel descriptor covers the entire 1 MiB
section without assigning a function to the individual 4 KiB page.

## Bounded search for an original driver

Every defined ELF function symbol in the 107 module images has an even
A32 entry address. The additional search uses ARM instructions, complementing
E8104's Thumb immediate scan. It covers each module executable section and
all aligned words of the kernel image (including pools and embedded data).
It checks the A32 MOVT high-half encoding and propagates absolute device
addresses seeded by unconditional A32 PC-relative literal loads or
rotated-immediate MOV instructions. The subsequent window covers up to
16 instructions, including register copies and immediate ADD/SUB/ORR/AND/BIC.
A control transfer, conditional operation or loss of the known base ends
the corresponding chain. The test only resolves simple base-plus-immediate
memory operands.

There are zero matched MOVT immediates of 0xfc0e and zero resolved device
memory operands targeting `0xfc000000..0xfc0fffff`. The same scan resolves
positive controls on the kernel timer page `0xf2403000` and the board
register page `0xf8002000`. Object-held addresses, relocations to imported
data, cross-block register values, other ARM address constructions and DMA
programs are outside the search. E8104, E8136 and E8140 document the other
literal, application, MMIO and cross-model checks.

The kernel's identity mapping and the M-mode read establish guest and
physical addressability. A stock ILCE-6400 writer attributable to this
particular page remains unidentified. The timer-page positive control and
the mapping store are excluded from writer credits. The query touched no
camera.
